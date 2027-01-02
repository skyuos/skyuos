//! `IT02-first-boot`: end-to-end QEMU first boot of Partition 0 (`p0-kernel`)
//! and one agent (`agent-kernel`) from an encrypted `FS28` SnapFS root image
//! served over a real PCI `virtio-blk-pci` device via `L0_SWIOTLB` bounce I/O.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use cvm_hv::address_space::{AddressSpaceSet, AsidRoot, P0ProtLayout};
use cvm_hv::bounce_io::arch::{VolatileBounceMem, VolatileMmioBus};
use cvm_hv::bounce_io::{
    discover_virtio_pci_device_for_map, BounceIoBusExtHandler, BounceIoService,
    DiscoveredVirtioTransport, MmioBus, PciBarWindow, PciBdf, PciConfigSpace,
};
use cvm_hv::context_switch::{
    CoreEntryStacks, SavedGprs, SegmentBases, XsaveArea, XsaveConfig, XCR0_SSE, XCR0_X87,
};
use cvm_hv::dma_notify::{DmaNotifyError, DoorbellIpiSender, WorkerDoorbellTable};
use cvm_hv::elf_loader::{stage_elf_into_ram, validate_elf64, ElfError, PartitionRam};
use cvm_hv::events_timer::{
    arch::rdtsc, AtomicVcpuSharedState, HaltCpuBackend, PvClockParams, SharedStateOps, TscScale,
};
use cvm_hv::gdt_idt;
use cvm_hv::lapic::LapicError;
use cvm_hv::mmu_batch::{decode_mmu_op_words, DmaOpReader};
use cvm_hv::mmu_map::{InvpcidDescriptor, InvpcidKind, TlbInvalidator};
use cvm_hv::p0_gate::{
    dispatch_unified_hypercall, ActiveUserTracker, ConsoleSink, DmaArenaReader, EventIpiSender,
    P0GateError, P0MemIo, SnapAckQueueTable, UnifiedDispatchCtx,
};
use cvm_hv::page_table::{
    pd_index, pdpt_index, FrameId, PageTableMemory, ENTRIES_PER_TABLE, PTE_ADDR_MASK,
    PTE_CACHE_DISABLE, PTE_PRESENT, PTE_WRITABLE,
};
use cvm_hv::partition_map::{
    HpaRange, PartitionKind, PartitionSlice, PtFramePool, StaticPartitionMap, AGENT_DMA_ARENA_SIZE,
    MAX_P0_WORKERS, MAX_PARTITIONS,
};
use cvm_hv::run_user::{
    arch::execute_user_asid_via_trampoline, UserExitTrap, UserRunBackend, USER_REGS_SIZE,
};
use cvm_hv::scheduler::{CoreScheduler, QuantumTimerBackend};
use cvm_hv::serial::SerialPort;
use cvm_hv::syscall::{sanitize_sysret_rflags, HypercallRegs, RFLAGS_ALWAYS_1, RFLAGS_IF};
use hv_abi::{
    BootInfo, HvCallNumber, HvStatus, MmuOp, P0BootInfo, UserExitReason, BOOT_INFO_MAGIC,
    BOOT_INFO_VERSION, LARGE_PAGE_SIZE, P0_BOOT_INFO_MAGIC, P0_BOOT_INFO_VERSION, PAGE_SIZE,
};

#[cfg(not(it02_has_images))]
compile_error!(
    "feature `it02-first-boot` requires IT02_P0_ELF, IT02_AGENT_ELF, and IT02_DEK_HEX; run ./scripts/run-qemu-it02.sh"
);

#[cfg(not(it02_has_images))]
static IT02_P0_ELF: &[u8] = &[];
#[cfg(not(it02_has_images))]
static IT02_AGENT_ELF: &[u8] = &[];
#[cfg(not(it02_has_images))]
const IT02_DEK_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[cfg(it02_has_images)]
static IT02_P0_ELF: &[u8] = include_bytes!(env!("IT02_P0_ELF"));
#[cfg(it02_has_images)]
static IT02_AGENT_ELF: &[u8] = include_bytes!(env!("IT02_AGENT_ELF"));
#[cfg(it02_has_images)]
const IT02_DEK_HEX: &str = env!("IT02_DEK_HEX");

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("IT02_DEK_HEX must be 64 hex characters"),
    }
}

const fn parse_dek_hex(hex: &str) -> [u8; 32] {
    let bytes = hex.as_bytes();
    assert!(
        bytes.len() == 64,
        "IT02_DEK_HEX must be exactly 64 hex characters"
    );
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (hex_nibble(bytes[2 * i]) << 4) | hex_nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

const IT02_FIXTURE_DEK: [u8; 32] = parse_dek_hex(IT02_DEK_HEX);
const IT02_FIXTURE_VOLUME_ID: u64 = 1;

// Physical/virtual layout for IT02 (fits comfortably inside QEMU `-m 256M`).
const IT02_P0_RAM_LEN: usize = 32 * 1024 * 1024; // 32 MiB
const IT02_P0_STAGING_GPA: u64 = 0x0100_0000; // 16 MiB
#[cfg(not(feature = "lx32-build-guest"))]
const IT02_P0_STAGING_LEN: u64 = 0x0010_0000; // 1 MiB
#[cfg(feature = "lx32-build-guest")]
const IT02_P0_STAGING_LEN: u64 = 0x0020_0000; // 2 MiB
const IT02_P0_STACK_TOP: u64 = 0x0128_0000; // 512 KiB stack at 0x0120_0000..0x0128_0000
const IT02_P0_BOOT_INFO_GPA: u64 = 0x0128_0000;
const IT02_P0_SHARED_GPA: u64 = 0x0128_1000;
const IT02_P0_DMA_WINDOW_VA: u64 = IT02_P0_RAM_LEN as u64; // 0x0200_0000

#[cfg(not(feature = "lx31b-large-guest"))]
const IT02_AGENT_KERNEL_LEN: u64 = 16 * 1024 * 1024; // 16 MiB
#[cfg(all(feature = "lx31b-large-guest", not(feature = "lx32-build-guest")))]
const IT02_AGENT_KERNEL_LEN: u64 = 24 * 1024 * 1024; // 24 MiB (8 MiB large-heap + code + stack)
#[cfg(feature = "lx32-build-guest")]
const IT02_AGENT_KERNEL_LEN: u64 = 48 * 1024 * 1024; // 48 MiB (32 MiB xl-heap + code + stack)
#[cfg(not(feature = "lx31b-large-guest"))]
const IT02_AGENT_USER_UNTYPED_LEN: u64 = 16 * 1024 * 1024; // 16 MiB
#[cfg(all(feature = "lx31b-large-guest", not(feature = "lx32-build-guest")))]
const IT02_AGENT_USER_UNTYPED_LEN: u64 = 216 * 1024 * 1024; // 216 MiB for Python 3.12 / Node 22
#[cfg(feature = "lx32-build-guest")]
const IT02_AGENT_USER_UNTYPED_LEN: u64 = 768 * 1024 * 1024; // 768 MiB for gcc / rustc / cargo / pip / npm
const IT02_AGENT_RAM_LEN: usize =
    (IT02_AGENT_KERNEL_LEN + AGENT_DMA_ARENA_SIZE + IT02_AGENT_USER_UNTYPED_LEN) as usize; // 48 MiB default, 256 MiB large, 832 MiB build
const IT02_AGENT_BOOT_INFO_GPA: u64 = 0x0000_2000;
const IT02_AGENT_SHARED_GPA: u64 = 0x0000_1000;
const IT02_AGENT_INITIAL_RSP: u64 = IT02_AGENT_KERNEL_LEN; // top of [KERNEL_TYPED_MEM]

const IT02_SWIOTLB_LEN: usize = 4 * 1024 * 1024; // 4 MiB
#[cfg(not(feature = "lx31b-large-guest"))]
const IT02_PT_POOL_FRAMES: usize = 4096; // 16 MiB
#[cfg(all(feature = "lx31b-large-guest", not(feature = "lx32-build-guest")))]
const IT02_PT_POOL_FRAMES: usize = 8192; // 32 MiB
#[cfg(feature = "lx32-build-guest")]
const IT02_PT_POOL_FRAMES: usize = 16384; // 64 MiB
const IT02_PT_POOL_BYTES: usize = IT02_PT_POOL_FRAMES * (PAGE_SIZE as usize);
#[cfg(not(feature = "lx31b-large-guest"))]
const IT02_PT_QUOTA_FRAMES: u32 = 2048;
#[cfg(all(feature = "lx31b-large-guest", not(feature = "lx32-build-guest")))]
const IT02_PT_QUOTA_FRAMES: u32 = 6144;
#[cfg(feature = "lx32-build-guest")]
const IT02_PT_QUOTA_FRAMES: u32 = 12288;

const IT02_USER_XSAVE_SLOT_COUNT: usize = 64;

const PCI_CONFIG_ADDR: u16 = 0x0CF8;
const PCI_CONFIG_DATA: u16 = 0x0CFC;
const VIRTIO_PCI_VENDOR_ID: u16 = 0x1AF4;
const VIRTIO_PCI_NET_MODERN_ID: u16 = 0x1041;
const VIRTIO_PCI_NET_TRANSITIONAL_ID: u16 = 0x1000;
const VIRTIO_PCI_BLK_MODERN_ID: u16 = 0x1042;
const VIRTIO_PCI_BLK_TRANSITIONAL_ID: u16 = 0x1001;
const IT02_NET_DEVICE_ID: u16 = 1;
const IT02_NET_PREFIX_LEN: u8 = 24;
const IT02_NET_EXT_MTU: u16 = 1500;
const IT02_NET_IPV4: [u8; 4] = [192, 168, 76, 15];
const IT02_NET_GATEWAY_IPV4: [u8; 4] = [192, 168, 76, 2];
const PCI_MMIO_WINDOW_BASE: u64 = 0xC000_0000;
const PCI_MMIO_WINDOW_LEN: u64 = 0x0020_0000; // 2 MiB
const PTE_WRITE_THROUGH: u64 = 1 << 3;
const PTE_PAGE_SIZE: u64 = 1 << 7;

#[repr(C, align(2097152))]
struct Aligned2M<const N: usize>(UnsafeCell<[u8; N]>);
unsafe impl<const N: usize> Sync for Aligned2M<N> {}

#[repr(C, align(4096))]
struct Aligned4K<const N: usize>(UnsafeCell<[u8; N]>);
unsafe impl<const N: usize> Sync for Aligned4K<N> {}

#[repr(C, align(64))]
struct XsaveBuf(UnsafeCell<MaybeUninit<XsaveArea>>);
unsafe impl Sync for XsaveBuf {}

struct Slot<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Slot<T> {}

static IT02_P0_RAM: Aligned2M<IT02_P0_RAM_LEN> = Aligned2M(UnsafeCell::new([0u8; IT02_P0_RAM_LEN]));
static IT02_AGENT_RAM: Aligned2M<IT02_AGENT_RAM_LEN> =
    Aligned2M(UnsafeCell::new([0u8; IT02_AGENT_RAM_LEN]));
static IT02_SWIOTLB: Aligned2M<IT02_SWIOTLB_LEN> =
    Aligned2M(UnsafeCell::new([0u8; IT02_SWIOTLB_LEN]));
static IT02_PT_POOL: Aligned2M<IT02_PT_POOL_BYTES> =
    Aligned2M(UnsafeCell::new([0u8; IT02_PT_POOL_BYTES]));
static IT02_PCI_PD_FALLBACK: Aligned4K<4096> = Aligned4K(UnsafeCell::new([0u8; 4096]));
static IT02_SCRUB_BUF: Aligned4K<4096> = Aligned4K(UnsafeCell::new([0u8; 4096]));

static IT02_P0_XSAVE: XsaveBuf = XsaveBuf(UnsafeCell::new(MaybeUninit::uninit()));
static IT02_P0_OUT_XSAVE: XsaveBuf = XsaveBuf(UnsafeCell::new(MaybeUninit::uninit()));
static IT02_AGENT_XSAVE: XsaveBuf = XsaveBuf(UnsafeCell::new(MaybeUninit::uninit()));
static IT02_AGENT_OUT_XSAVE: XsaveBuf = XsaveBuf(UnsafeCell::new(MaybeUninit::uninit()));
static IT02_USER_XSAVE_SLOTS: [XsaveBuf; IT02_USER_XSAVE_SLOT_COUNT] =
    [const { XsaveBuf(UnsafeCell::new(MaybeUninit::uninit())) }; IT02_USER_XSAVE_SLOT_COUNT];
static IT02_USER_XSAVE_TABLE: Slot<
    cvm_hv::context_switch::UserXsaveSlotTable<IT02_USER_XSAVE_SLOT_COUNT>,
> = Slot(UnsafeCell::new(
    cvm_hv::context_switch::UserXsaveSlotTable::new(),
));
static IT02_USER_OUT_XSAVE: XsaveBuf = XsaveBuf(UnsafeCell::new(MaybeUninit::uninit()));

static IT02_DOORBELLS: WorkerDoorbellTable = WorkerDoorbellTable::new();
static IT02_ACK_QUEUES: SnapAckQueueTable = SnapAckQueueTable::new();
static IT02_ACTIVE_USERS: ActiveUserTracker = ActiveUserTracker::new();

static IT02_MAP: Slot<StaticPartitionMap> = Slot(UnsafeCell::new(
    StaticPartitionMap::reference_64_agent_layout(0),
));
static IT02_SPACE_SET: Slot<AddressSpaceSet> = Slot(UnsafeCell::new(AddressSpaceSet::new()));
static IT02_BOUNCE_SVC: Slot<BounceIoService> = Slot(UnsafeCell::new(BounceIoService::empty()));
static IT02_SCHEDULER: Slot<CoreScheduler> = Slot(UnsafeCell::new(CoreScheduler::new(1)));
static IT02_BOOT_INFO: Slot<BootInfo> = Slot(UnsafeCell::new(BootInfo::zeroed()));
static IT02_PT_MEM: Slot<It02PtMem> = Slot(UnsafeCell::new(It02PtMem {
    pool_base: 0,
    used: [false; IT02_PT_POOL_FRAMES],
    live: [0; IT02_PT_POOL_FRAMES],
}));

// ---- Minimal PCI Type-1 PIO config space (`0xCF8`/`0xCFC`) ----

struct PioPciConfig;

impl PioPciConfig {
    fn cfg_addr(bdf: PciBdf, offset: u16) -> u32 {
        0x8000_0000
            | (u32::from(bdf.bus) << 16)
            | (u32::from(bdf.dev & 0x1F) << 11)
            | (u32::from(bdf.func & 0x07) << 8)
            | (u32::from(offset) & 0xFC)
    }

    unsafe fn outl(port: u16, val: u32) {
        unsafe {
            asm!("out dx, eax", in("dx") port, in("eax") val, options(nostack, preserves_flags));
        }
    }

    unsafe fn inl(port: u16) -> u32 {
        let val: u32;
        unsafe {
            asm!("in eax, dx", in("dx") port, out("eax") val, options(nostack, preserves_flags));
        }
        val
    }

    fn write_u32(&self, bdf: PciBdf, offset: u16, val: u32) {
        let addr = Self::cfg_addr(bdf, offset);
        // SAFETY: x86 PCI Type-1 configuration space PIO ports `0xCF8`/`0xCFC`.
        unsafe {
            Self::outl(PCI_CONFIG_ADDR, addr);
            Self::outl(PCI_CONFIG_DATA, val);
        }
    }

    fn write_u16(&self, bdf: PciBdf, offset: u16, val: u16) {
        let aligned = offset & !3;
        let shift = ((offset & 2) * 8) as u32;
        let cur = self.read_u32(bdf, aligned).unwrap_or(0);
        let next = (cur & !(0xFFFFu32 << shift)) | (u32::from(val) << shift);
        self.write_u32(bdf, aligned, next);
    }
}

impl PciConfigSpace for PioPciConfig {
    fn read_u8(&self, bdf: PciBdf, offset: u16) -> Option<u8> {
        let word = self.read_u32(bdf, offset & !3)?;
        let shift = ((offset & 3) * 8) as u32;
        Some((word >> shift) as u8)
    }

    fn read_u16(&self, bdf: PciBdf, offset: u16) -> Option<u16> {
        let word = self.read_u32(bdf, offset & !3)?;
        let shift = ((offset & 2) * 8) as u32;
        Some((word >> shift) as u16)
    }

    fn read_u32(&self, bdf: PciBdf, offset: u16) -> Option<u32> {
        let addr = Self::cfg_addr(bdf, offset);
        // SAFETY: x86 PCI Type-1 configuration space PIO ports `0xCF8`/`0xCFC`.
        let val = unsafe {
            Self::outl(PCI_CONFIG_ADDR, addr);
            Self::inl(PCI_CONFIG_DATA)
        };
        Some(val)
    }
}

struct VirtioPciMatch {
    bdf: PciBdf,
    bars: [Option<PciBarWindow>; 6],
}

fn program_pci_bars(
    pci: &PioPciConfig,
    bdf: PciBdf,
    next_mmio: &mut u64,
    window_end: u64,
) -> [Option<PciBarWindow>; 6] {
    let mut bars = [None; 6];
    let mut bar_idx = 0usize;
    while bar_idx < 6 {
        let off = (0x10 + bar_idx * 4) as u16;
        let orig_lo = pci.read_u32(bdf, off).unwrap_or(0);
        if (orig_lo & 1) != 0 {
            bar_idx += 1;
            continue;
        }
        let is_64 = ((orig_lo >> 1) & 3) == 2;
        pci.write_u32(bdf, off, 0xFFFF_FFFF);
        let mask_lo = pci.read_u32(bdf, off).unwrap_or(0);
        let size_mask = mask_lo & !0xFu32;
        if size_mask == 0 {
            pci.write_u32(bdf, off, orig_lo);
            bar_idx += if is_64 { 2 } else { 1 };
            continue;
        }
        let size = u64::from((!size_mask).wrapping_add(1));
        let aligned_base = (*next_mmio + size - 1) & !(size - 1);
        assert!(
            aligned_base + size <= window_end,
            "IT02: PCI BAR exceeds 2 MiB MMIO window"
        );
        pci.write_u32(bdf, off, aligned_base as u32);
        if is_64 && bar_idx + 1 < 6 {
            pci.write_u32(bdf, off + 4, (aligned_base >> 32) as u32);
        }
        bars[bar_idx] = Some(PciBarWindow {
            base: aligned_base,
            len: size,
            is_io: false,
        });
        *next_mmio = aligned_base + size;
        bar_idx += if is_64 { 2 } else { 1 };
    }
    // Enable Memory Space (bit 1) and Bus Master (bit 2).
    let cmd = pci.read_u16(bdf, 0x04).unwrap_or(0);
    pci.write_u16(bdf, 0x04, cmd | (1 << 1) | (1 << 2));
    bars
}

fn find_and_program_virtio_pci_devices(
    pci: &PioPciConfig,
) -> (VirtioPciMatch, Option<VirtioPciMatch>) {
    let mut blk: Option<VirtioPciMatch> = None;
    let mut net: Option<VirtioPciMatch> = None;
    let mut next_mmio = PCI_MMIO_WINDOW_BASE;
    let window_end = PCI_MMIO_WINDOW_BASE + PCI_MMIO_WINDOW_LEN;

    for dev in 0..32u8 {
        let bdf = PciBdf {
            bus: 0,
            dev,
            func: 0,
        };
        let vendor = pci.read_u16(bdf, 0x00).unwrap_or(0xFFFF);
        if vendor != VIRTIO_PCI_VENDOR_ID {
            continue;
        }
        let dev_id = pci.read_u16(bdf, 0x02).unwrap_or(0xFFFF);
        if blk.is_none()
            && (dev_id == VIRTIO_PCI_BLK_MODERN_ID || dev_id == VIRTIO_PCI_BLK_TRANSITIONAL_ID)
        {
            let bars = program_pci_bars(pci, bdf, &mut next_mmio, window_end);
            blk = Some(VirtioPciMatch { bdf, bars });
        } else if net.is_none()
            && (dev_id == VIRTIO_PCI_NET_MODERN_ID || dev_id == VIRTIO_PCI_NET_TRANSITIONAL_ID)
        {
            let bars = program_pci_bars(pci, bdf, &mut next_mmio, window_end);
            net = Some(VirtioPciMatch { bdf, bars });
        }
        if blk.is_some() && net.is_some() {
            break;
        }
    }
    let blk = blk.expect("IT02: no virtio-blk-pci device found on PCI bus 0");
    (blk, net)
}

fn map_pci_mmio_window(boot_pdpt_hpa: u64) {
    let pdpt_idx = pdpt_index(PCI_MMIO_WINDOW_BASE);
    let pd_idx = pd_index(PCI_MMIO_WINDOW_BASE);
    // SAFETY: `__boot_pdpt` is identity-mapped and exclusively owned by BSP.
    unsafe {
        let pdpt_ptr = boot_pdpt_hpa as *mut u64;
        let mut pd_entry = *pdpt_ptr.add(pdpt_idx);
        if (pd_entry & PTE_PRESENT) == 0 {
            let pd_hpa = IT02_PCI_PD_FALLBACK.0.get() as u64;
            pd_entry = pd_hpa | PTE_PRESENT | PTE_WRITABLE;
            *pdpt_ptr.add(pdpt_idx) = pd_entry;
        }
        let pd_ptr = (pd_entry & PTE_ADDR_MASK) as *mut u64;
        let leaf = PCI_MMIO_WINDOW_BASE
            | PTE_PRESENT
            | PTE_WRITABLE
            | PTE_WRITE_THROUGH
            | PTE_CACHE_DISABLE
            | PTE_PAGE_SIZE;
        *pd_ptr.add(pd_idx) = leaf;
        let cr3 = gdt_idt::read_cr3();
        gdt_idt::write_cr3(cr3);
    }
}

// ---- Page-table memory pool ----

struct It02PtMem {
    pool_base: FrameId,
    used: [bool; IT02_PT_POOL_FRAMES],
    live: [u16; IT02_PT_POOL_FRAMES],
}

impl It02PtMem {
    fn idx(&self, hpa: FrameId) -> usize {
        let off = hpa
            .checked_sub(self.pool_base)
            .expect("It02PtMem: HPA below pool_base");
        assert_eq!(off & (PAGE_SIZE - 1), 0, "It02PtMem: unaligned HPA");
        let idx = (off / PAGE_SIZE) as usize;
        assert!(idx < IT02_PT_POOL_FRAMES, "It02PtMem: HPA out of pool");
        idx
    }
}

impl PageTableMemory for It02PtMem {
    fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
        let Some(idx) = self.used.iter().position(|&u| !u) else {
            return Err(HvStatus::Enomem);
        };
        self.used[idx] = true;
        self.live[idx] = 0;
        let hpa = self.pool_base + (idx as u64) * PAGE_SIZE;
        // SAFETY: identity-mapped `.bss` pool owned exclusively by core 0.
        unsafe {
            core::ptr::write_bytes(hpa as *mut u8, 0, PAGE_SIZE as usize);
        }
        Ok(hpa)
    }

    fn free_frame(&mut self, frame_hpa: FrameId) {
        let idx = self.idx(frame_hpa);
        assert_eq!(self.live[idx], 0, "It02PtMem: freed non-empty table");
        self.used[idx] = false;
    }

    fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
        assert!(index < ENTRIES_PER_TABLE);
        assert_eq!(table_hpa & (PAGE_SIZE - 1), 0);
        assert!(table_hpa != 0 && table_hpa < 0x4000_0000);
        // SAFETY: validated 4 KiB-aligned frame inside the 1 GiB boot identity map.
        unsafe { *(table_hpa as *const u64).add(index) }
    }

    fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
        assert!(index < ENTRIES_PER_TABLE);
        let _ = self.idx(table_hpa);
        // SAFETY: validated aligned HPA inside identity-mapped `IT02_PT_POOL`.
        unsafe {
            *(table_hpa as *mut u64).add(index) = entry;
        }
    }

    fn live_count(&self, table_hpa: FrameId) -> u16 {
        self.live[self.idx(table_hpa)]
    }

    fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
        let idx = self.idx(table_hpa);
        self.live[idx] = count;
    }
}

// ---- RAM / DMA / P0Mem adapters ----

struct DirectRam {
    base: *mut u8,
    len: u64,
}

impl PartitionRam for DirectRam {
    fn len(&self) -> u64 {
        self.len
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> Result<(), ElfError> {
        let end = offset
            .checked_add(len)
            .ok_or(ElfError::RamWriteOutOfBounds)?;
        if end > self.len {
            return Err(ElfError::RamWriteOutOfBounds);
        }
        // SAFETY: validated slice within identity-mapped RAM owned by core 0.
        unsafe {
            core::ptr::write_bytes(self.base.add(offset as usize), 0, len as usize);
        }
        Ok(())
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), ElfError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(ElfError::RamWriteOutOfBounds)?;
        if end > self.len {
            return Err(ElfError::RamWriteOutOfBounds);
        }
        // SAFETY: validated range within identity-mapped RAM owned by core 0.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.base.add(offset as usize),
                data.len(),
            );
        }
        Ok(())
    }
}

struct DirectP0Mem {
    base: *mut u8,
    len: usize,
}

impl P0MemIo for DirectP0Mem {
    fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
        let off = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
        let end = off.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
        if end > self.len {
            return Err(HvStatus::Efault);
        }
        // SAFETY: bounds checked against identity-mapped `IT02_P0_RAM`.
        unsafe {
            core::ptr::copy_nonoverlapping(self.base.add(off), dst.as_mut_ptr(), dst.len());
        }
        Ok(())
    }

    fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
        let off = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
        let end = off.checked_add(src.len()).ok_or(HvStatus::Efault)?;
        if end > self.len {
            return Err(HvStatus::Efault);
        }
        // SAFETY: bounds checked against identity-mapped `IT02_P0_RAM`.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), self.base.add(off), src.len());
        }
        Ok(())
    }
}

struct DirectDmaOps {
    dma_base: *const u8,
}

impl DmaOpReader for DirectDmaOps {
    fn copy_mmu_ops(&mut self, batch_dma_off: u32, dst: &mut [MmuOp]) -> Result<(), HvStatus> {
        let byte_len = dst.len().checked_mul(24).ok_or(HvStatus::Einval)?;
        let end = (batch_dma_off as usize)
            .checked_add(byte_len)
            .ok_or(HvStatus::Einval)?;
        if end > AGENT_DMA_ARENA_SIZE as usize || !(batch_dma_off as usize).is_multiple_of(8) {
            return Err(HvStatus::Einval);
        }
        for (i, slot) in dst.iter_mut().enumerate() {
            let off = (batch_dma_off as usize) + i * 24;
            let mut words = [0u32; 6];
            for (wi, word) in words.iter_mut().enumerate() {
                // SAFETY: `off + wi * 4` is 4-byte aligned and strictly inside `STATIC_DMA_ARENA`.
                let raw = unsafe {
                    AtomicU32::from_ptr(self.dma_base.add(off + wi * 4) as *mut u32)
                        .load(Ordering::Acquire)
                };
                *word = u32::from_le(raw);
            }
            *slot = decode_mmu_op_words(words);
        }
        Ok(())
    }
}

impl DmaArenaReader for DirectDmaOps {
    fn copy_arena_bytes(&self, arena_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
        let end = arena_offset
            .checked_add(dst.len())
            .ok_or(HvStatus::Einval)?;
        if end > AGENT_DMA_ARENA_SIZE as usize {
            return Err(HvStatus::Einval);
        }
        for (i, byte) in dst.iter_mut().enumerate() {
            // SAFETY: `arena_offset + i` is strictly inside `STATIC_DMA_ARENA`.
            *byte = unsafe {
                AtomicU8::from_ptr(self.dma_base.add(arena_offset + i) as *mut u8)
                    .load(Ordering::Acquire)
            };
        }
        Ok(())
    }
}

/// Splits the time of the LX32 builds between user code, the kernels and
/// `cvm-hv`, and prints the split at the end of each command.
#[cfg(feature = "lx32-build-guest")]
mod timing {
    use super::{rdtsc, Slot, UnsafeCell};
    use cvm_hv::time_split::TimeSplit;
    pub use cvm_hv::time_split::{Bucket, Cause};

    const RUN_PREFIX: &[u8] = b"LX32_RUN ";

    struct State {
        split: TimeSplit,
        tsc_khz: u64,
        line: [u8; 48],
        line_len: usize,
    }

    static STATE: Slot<State> = Slot(UnsafeCell::new(State {
        split: TimeSplit::new(),
        tsc_khz: 1,
        line: [0; 48],
        line_len: 0,
    }));

    fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
        // SAFETY: only core 0 runs the IT02 loop, and no `f` below calls `with`.
        f(unsafe { &mut *STATE.0.get() })
    }

    pub fn start(tsc_khz: u64) {
        with(|s| {
            s.tsc_khz = tsc_khz;
            s.split.restart(b"boot", rdtsc());
        });
    }

    pub fn switch_to(bucket: Bucket) {
        with(|s| s.split.switch_to(bucket, rdtsc()));
    }

    pub fn user_exit(cause: Cause) {
        with(|s| s.split.user_exit(cause));
    }

    pub fn agent_halts() {
        with(|s| s.split.agent_halts());
    }

    pub fn print() {
        with(|s| cvm_hv::serial::write_fmt(format_args!("{}", s.split.report(s.tsc_khz))));
    }

    /// Starts a new phase at each `LX32_RUN <command>` line of the guest.
    pub fn console_byte(byte: u8) {
        let starts_phase = with(|s| {
            if byte != b'\n' {
                if let Some(slot) = s.line.get_mut(s.line_len) {
                    *slot = byte;
                    s.line_len += 1;
                }
                return false;
            }
            let found = s.line[..s.line_len].starts_with(RUN_PREFIX);
            if !found {
                s.line_len = 0;
            }
            found
        });
        if starts_phase {
            print();
            with(|s| {
                let label = &s.line[RUN_PREFIX.len()..s.line_len];
                s.split.restart(label, rdtsc());
                s.line_len = 0;
            });
        }
    }
}

#[cfg(not(feature = "lx32-build-guest"))]
mod timing {
    pub enum Bucket {
        User,
        Kernel,
        HvRunUser,
        HvAgent,
        P0,
    }
    pub enum Cause {
        Syscall(u64),
        PageFault,
        Other,
    }
    pub fn start(_tsc_khz: u64) {}
    pub fn switch_to(_bucket: Bucket) {}
    pub fn user_exit(_cause: Cause) {}
    pub fn agent_halts() {}
    pub fn print() {}
    pub fn console_byte(_byte: u8) {}
}

struct It02Tlb {
    hv_cr3: u64,
}

impl TlbInvalidator for It02Tlb {
    fn invpcid(&mut self, _kind: InvpcidKind, _desc: InvpcidDescriptor) {
        // SAFETY: reloading the already-active `hv_cr3` preserves all mappings.
        unsafe {
            gdt_idt::write_cr3(self.hv_cr3);
        }
    }
}

struct It02UserRun<'a> {
    agent_base: *mut u8,
    agent_shared: &'a AtomicVcpuSharedState,
    hv_cr3: u64,
    user_out_xsave: &'a mut XsaveArea,
    xsave_cfg: &'a XsaveConfig,
    scrub_buf: &'a mut [u8; 4096],
}

impl UserRunBackend for It02UserRun<'_> {
    fn read_user_regs(
        &self,
        regs_gpa: u64,
        out: &mut [u8; USER_REGS_SIZE],
    ) -> Result<(), HvStatus> {
        let end = regs_gpa
            .checked_add(USER_REGS_SIZE as u64)
            .ok_or(HvStatus::Einval)?;
        if end > IT02_AGENT_KERNEL_LEN {
            return Err(HvStatus::Einval);
        }
        // SAFETY: bounds checked inside `IT02_AGENT_RAM`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.agent_base.add(regs_gpa as usize),
                out.as_mut_ptr(),
                USER_REGS_SIZE,
            );
        }
        Ok(())
    }

    fn write_user_regs(
        &mut self,
        regs_gpa: u64,
        data: &[u8; USER_REGS_SIZE],
    ) -> Result<(), HvStatus> {
        let end = regs_gpa
            .checked_add(USER_REGS_SIZE as u64)
            .ok_or(HvStatus::Einval)?;
        if end > IT02_AGENT_KERNEL_LEN {
            return Err(HvStatus::Einval);
        }
        // SAFETY: bounds checked inside `IT02_AGENT_RAM`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.agent_base.add(regs_gpa as usize),
                USER_REGS_SIZE,
            );
        }
        Ok(())
    }

    fn read_event_state(&self) -> (u32, u32) {
        (
            self.agent_shared.load_pending_events(Ordering::Acquire),
            u32::from(self.agent_shared.load_evt_masked()),
        )
    }

    fn active_cr3(&self) -> u64 {
        self.hv_cr3
    }

    fn entry_stacks_mut(&mut self) -> CoreEntryStacks<'_> {
        let (s0, rest) = self.scrub_buf.split_at_mut(64);
        let (s1, rest) = rest.split_at_mut(64);
        let (s2, rest) = rest.split_at_mut(64);
        let (s3, rest) = rest.split_at_mut(64);
        let (s4, s5) = rest.split_at_mut(64);
        CoreEntryStacks {
            entry_stack: s0,
            ist_nmi: s1,
            ist_db: s2,
            ist_df: s3,
            ist_mc: s4,
            ist_vc_ve: Some(&mut s5[..64]),
        }
    }

    fn enter_user_asid(
        &mut self,
        user_root: AsidRoot,
        gprs: &SavedGprs,
        segments: &SegmentBases,
        xsave: &XsaveArea,
    ) -> UserExitTrap {
        timing::switch_to(timing::Bucket::User);
        // SAFETY: core 0 runs on `hv_cr3[0]` with IF=0 and HV04/HV06/HV07/HV14 installed.
        let captured = unsafe {
            execute_user_asid_via_trampoline(
                user_root,
                gprs,
                segments,
                xsave,
                self.user_out_xsave,
                self.xsave_cfg,
            )
        }
        .expect("IT02: nested execute_user_asid_via_trampoline failed");
        timing::switch_to(timing::Bucket::HvRunUser);
        timing::user_exit(match captured.reason {
            UserExitReason::Syscall => timing::Cause::Syscall(captured.gprs.rax),
            UserExitReason::PageFault => timing::Cause::PageFault,
            _ => timing::Cause::Other,
        });
        let out_xsave = *self.user_out_xsave;
        match captured.reason {
            UserExitReason::Syscall => UserExitTrap::Syscall {
                gprs: captured.gprs,
                segments: captured.segments,
                xsave: out_xsave,
            },
            UserExitReason::PageFault => UserExitTrap::PageFault {
                gprs: captured.gprs,
                segments: captured.segments,
                xsave: out_xsave,
                cr2: captured.frame.cr2,
                error_code: captured.frame.error_code,
            },
            UserExitReason::Exception => UserExitTrap::Exception {
                gprs: captured.gprs,
                segments: captured.segments,
                xsave: out_xsave,
                frame: captured.frame,
            },
            UserExitReason::PendingEvent => UserExitTrap::PendingEvent {
                gprs: captured.gprs,
                segments: captured.segments,
                xsave: out_xsave,
            },
        }
    }
}

struct NoopIpi;
impl DoorbellIpiSender for NoopIpi {
    fn send_doorbell_ipi(&mut self, _worker_core_id: u16) -> Result<(), DmaNotifyError> {
        Ok(())
    }
}
impl EventIpiSender for NoopIpi {
    fn send_event_ipi(&mut self, _target_core_id: u16) -> Result<(), P0GateError> {
        Ok(())
    }
}

struct NoopTimer;
impl QuantumTimerBackend for NoopTimer {
    fn arm_deadline_ns(&mut self, _now_ns: u64, _deadline_ns: u64) -> Result<(), LapicError> {
        Ok(())
    }
    fn send_eoi(&mut self) {}
}

struct NoopHalt;
impl HaltCpuBackend for NoopHalt {
    fn cli(&mut self) {}
    fn sti_hlt_cli(&mut self) {}
}

// ---- Serial console sink that detects marker + exit 42 ----

struct It02SerialConsoleSink {
    tail: [u8; 256],
    tail_len: usize,
    saw_marker: bool,
    saw_exit42: bool,
}

impl It02SerialConsoleSink {
    const fn new() -> Self {
        Self {
            tail: [0u8; 256],
            tail_len: 0,
            saw_marker: false,
            saw_exit42: false,
        }
    }

    fn push_and_scan(&mut self, bytes: &[u8]) {
        const MARKER: &[u8] = b"IT02_FIRST_BOOT_MARKER";
        const EXIT42: &[u8] = b"exited with status 42\n";
        for &b in bytes {
            if self.tail_len < self.tail.len() {
                self.tail[self.tail_len] = b;
                self.tail_len += 1;
            } else {
                self.tail.copy_within(1.., 0);
                self.tail[self.tail.len() - 1] = b;
            }
        }
        let window = &self.tail[..self.tail_len];
        if !self.saw_marker && window.windows(MARKER.len()).any(|w| w == MARKER) {
            self.saw_marker = true;
        }
        if !self.saw_exit42 && window.windows(EXIT42.len()).any(|w| w == EXIT42) {
            self.saw_exit42 = true;
        }
    }

    fn is_complete(&self) -> bool {
        self.saw_marker && self.saw_exit42
    }
}

impl ConsoleSink for It02SerialConsoleSink {
    fn write_console(&mut self, _agent_partition: u16, bytes: &[u8]) -> Result<(), HvStatus> {
        let mut com1 = SerialPort::com1();
        for &b in bytes {
            if b == b'\n' {
                com1.write_byte(b'\r');
            }
            com1.write_byte(b);
            timing::console_byte(b);
        }
        self.push_and_scan(bytes);
        Ok(())
    }
}

fn align_up_2m(val: u64) -> u64 {
    (val + LARGE_PAGE_SIZE - 1) & !(LARGE_PAGE_SIZE - 1)
}

fn init_clean_xsave(slot: &XsaveBuf) -> &'static mut XsaveArea {
    const XSAVE_OFF_MXCSR: usize = 24;
    const XSAVE_OFF_MXCSR_MASK: usize = 28;
    const XSAVE_OFF_XSTATE_BV: usize = 512;
    // SAFETY: exclusively owned by core 0 during IT02 first boot.
    let area = unsafe {
        let ptr = slot.0.get();
        core::ptr::write_bytes(ptr, 0, 1);
        (*ptr).assume_init_mut()
    };
    let b = area.as_bytes_mut();
    b[XSAVE_OFF_MXCSR..XSAVE_OFF_MXCSR + 4].copy_from_slice(&0x1F80u32.to_le_bytes());
    b[XSAVE_OFF_MXCSR_MASK..XSAVE_OFF_MXCSR_MASK + 4].copy_from_slice(&0xFFFFu32.to_le_bytes());
    b[XSAVE_OFF_XSTATE_BV..XSAVE_OFF_XSTATE_BV + 8]
        .copy_from_slice(&(XCR0_X87 | XCR0_SSE).to_le_bytes());
    area
}

/// Runs the `IT02` first-boot sequence on core 0.
pub fn run_first_boot(hv_cr3_0: u64, entry_area_pdpt_hpa: u64, boot_pdpt_hpa: u64, tsc_khz: u64) {
    cvm_hv::serial::write_str("cvm-hv: IT02 first boot starting\n");

    map_pci_mmio_window(boot_pdpt_hpa);
    let pci = PioPciConfig;
    let (blk_pci, net_pci) = find_and_program_virtio_pci_devices(&pci);
    let bdf = blk_pci.bdf;
    let bars = blk_pci.bars;
    cvm_hv::serial::write_fmt(format_args!(
        "cvm-hv: IT02 virtio-blk-pci at {:02x}:{:02x}.{}\n",
        bdf.bus, bdf.dev, bdf.func
    ));
    if let Some(ref np) = net_pci {
        cvm_hv::serial::write_fmt(format_args!(
            "cvm-hv: IT02 virtio-net-pci at {:02x}:{:02x}.{}\n",
            np.bdf.bus, np.bdf.dev, np.bdf.func
        ));
    }

    let p0_hpa = IT02_P0_RAM.0.get() as u64;
    let agent_hpa = IT02_AGENT_RAM.0.get() as u64;
    let swiotlb_hpa = IT02_SWIOTLB.0.get() as u64;
    let pt_pool_hpa = IT02_PT_POOL.0.get() as u64;
    let dma_base_hpa = agent_hpa + IT02_AGENT_KERNEL_LEN;

    // SAFETY: core 0 owns all IT02_* static slots exclusively during boot.
    let (map, space_set, bounce_svc, scheduler, boot_info, pt_mem) = unsafe {
        (
            &mut *IT02_MAP.0.get(),
            &mut *IT02_SPACE_SET.0.get(),
            &mut *IT02_BOUNCE_SVC.0.get(),
            &mut *IT02_SCHEDULER.0.get(),
            &mut *IT02_BOOT_INFO.0.get(),
            &mut *IT02_PT_MEM.0.get(),
        )
    };

    pt_mem.pool_base = pt_pool_hpa;
    map.hv_reserved = HpaRange::new(0x0020_0000, 0x0020_0000);
    map.swiotlb = HpaRange::new(swiotlb_hpa, IT02_SWIOTLB_LEN as u64);
    map.pt_pool = PtFramePool::new(HpaRange::new(pt_pool_hpa, IT02_PT_POOL_BYTES as u64));
    map.p0_worker_cores = [0; MAX_P0_WORKERS];
    map.p0_worker_count = 1;
    map.total_cores = 2;
    map.partitions = [None; MAX_PARTITIONS];
    map.partition_count = 2;
    map.partitions[0] = Some(PartitionSlice {
        partition_id: 0,
        kind: PartitionKind::Partition0,
        hpa: HpaRange::new(p0_hpa, IT02_P0_RAM_LEN as u64),
        core_id: 0,
        p0_worker_id: 0,
        kernel_typed_len: 0,
        dma_offset: 0,
        pt_quota_frames: 2048,
    });
    map.partitions[1] = Some(PartitionSlice {
        partition_id: 1,
        kind: PartitionKind::Agent,
        hpa: HpaRange::new(agent_hpa, IT02_AGENT_RAM_LEN as u64),
        core_id: 1,
        p0_worker_id: 0,
        kernel_typed_len: IT02_AGENT_KERNEL_LEN,
        dma_offset: IT02_AGENT_KERNEL_LEN,
        pt_quota_frames: IT02_PT_QUOTA_FRAMES,
    });
    map.validate().expect("IT02: StaticPartitionMap valid");

    // Discover virtio-blk-pci capacity from modern DEVICE_CFG capability.
    let discovered = discover_virtio_pci_device_for_map(&pci, bdf, &bars, map)
        .expect("IT02: discover_virtio_pci_device_for_map failed")
        .expect("IT02: virtio-blk-pci device not recognized");
    let dev_cfg_addr = match discovered.transport {
        DiscoveredVirtioTransport::PciModern { device_cfg, .. } => device_cfg.phys_addr,
        _ => panic!("IT02: expected modern virtio-pci transport"),
    };
    // SAFETY: PCI MMIO window is mapped uncacheable and validated against `map`.
    let mut mmio_bus = unsafe { VolatileMmioBus::new(PCI_MMIO_WINDOW_BASE, PCI_MMIO_WINDOW_LEN) };
    // SAFETY: `IT02_SWIOTLB` is identity-mapped and exclusively owned by `bounce_svc`.
    let mut bounce_mem =
        unsafe { VolatileBounceMem::new(swiotlb_hpa as *mut u8, IT02_SWIOTLB_LEN) };
    let cap_lo = mmio_bus
        .read_u32(dev_cfg_addr)
        .expect("IT02: read virtio-blk capacity lo");
    let cap_hi = mmio_bus
        .read_u32(dev_cfg_addr + 4)
        .expect("IT02: read virtio-blk capacity hi");
    let capacity_sectors = (u64::from(cap_hi) << 32) | u64::from(cap_lo);
    assert!(capacity_sectors > 0, "IT02: virtio-blk capacity is zero");
    cvm_hv::serial::write_fmt(format_args!(
        "cvm-hv: IT02 virtio-blk capacity={capacity_sectors} sectors\n"
    ));

    // Read optional virtio-net-pci MAC from modern DEVICE_CFG capability.
    let mut net_mac = [0u8; 6];
    if let Some(ref np) = net_pci {
        let net_disc = discover_virtio_pci_device_for_map(&pci, np.bdf, &np.bars, map)
            .expect("IT02: discover virtio-net-pci failed")
            .expect("IT02: virtio-net-pci device not recognized");
        let net_cfg_addr = match net_disc.transport {
            DiscoveredVirtioTransport::PciModern { device_cfg, .. } => device_cfg.phys_addr,
            _ => panic!("IT02: expected modern virtio-net-pci transport"),
        };
        for (i, b) in net_mac.iter_mut().enumerate() {
            *b = mmio_bus
                .read_u8(net_cfg_addr + i as u64)
                .expect("IT02: read virtio-net MAC byte");
        }
        cvm_hv::serial::write_fmt(format_args!(
            "cvm-hv: IT02 virtio-net mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
            net_mac[0], net_mac[1], net_mac[2], net_mac[3], net_mac[4], net_mac[5]
        ));
    }

    // Validate and stage both p0-kernel and agent-kernel ELF64 images.
    let p0_elf = validate_elf64(IT02_P0_ELF).expect("IT02: p0-kernel ELF64 invalid");
    let agent_elf = validate_elf64(IT02_AGENT_ELF).expect("IT02: agent-kernel ELF64 invalid");

    let p0_segs = p0_elf.segments();
    let p0_text_end = p0_segs[0].page_end;
    let p0_rodata_end = p0_segs[1].page_end;
    let p0_typed_len = align_up_2m(p0_elf.max_page_end());
    assert!(
        p0_typed_len <= IT02_P0_STAGING_GPA,
        "IT02: p0-kernel overlaps bounce staging"
    );

    let mut p0_ram = DirectRam {
        base: p0_hpa as *mut u8,
        len: IT02_P0_RAM_LEN as u64,
    };
    for seg in p0_segs {
        p0_ram
            .zero_range(seg.page_start, seg.page_end - seg.page_start)
            .expect("IT02: zero p0-kernel segment");
        let bytes = p0_elf
            .segment_bytes(seg)
            .expect("IT02: p0-kernel segment bytes");
        p0_ram
            .write_bytes(seg.vaddr, bytes)
            .expect("IT02: copy p0-kernel segment");
    }

    // Build Agent 1 BootInfo and stage agent-kernel.
    let scale = TscScale::from_tsc_khz(tsc_khz).expect("IT02: valid TSC scale");
    *boot_info = BootInfo::zeroed();
    boot_info.magic = BOOT_INFO_MAGIC;
    boot_info.version = BOOT_INFO_VERSION;
    boot_info.partition_id = 1;
    boot_info.ram_len = IT02_AGENT_RAM_LEN as u64;
    boot_info.kernel_typed_base = 0;
    boot_info.kernel_typed_len = IT02_AGENT_KERNEL_LEN;
    boot_info.dma_arena_base = IT02_AGENT_KERNEL_LEN;
    boot_info.dma_arena_len = AGENT_DMA_ARENA_SIZE;
    boot_info.user_untyped_base = IT02_AGENT_KERNEL_LEN + AGENT_DMA_ARENA_SIZE;
    boot_info.user_untyped_len = IT02_AGENT_USER_UNTYPED_LEN;
    boot_info.vcpu_shared_state_gpa = IT02_AGENT_SHARED_GPA;
    boot_info.ipv4_addr = [10, 0, 2, 2];
    boot_info.ipv4_prefix_len = 30;
    boot_info.ipv4_gateway = [10, 0, 2, 1];
    boot_info.ext_mtu = 1500;
    boot_info.ext_mss = 1460;
    boot_info.blk_capacity_sectors = capacity_sectors;
    boot_info.tsc_mult = scale.mult;
    boot_info.tsc_shift = scale.shift;
    boot_info.tsc_khz = tsc_khz;
    let cmd = b"/init\0";
    boot_info.init_cmdline_len = cmd.len() as u32;
    boot_info.init_cmdline[..cmd.len()].copy_from_slice(cmd);
    boot_info.lineage_id = [
        0x53, 0x4B, 0x59, 0x55, 0x4C, 0x49, 0x4E, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];
    boot_info.validate().expect("IT02: BootInfo valid");

    let mut agent_ram = DirectRam {
        base: agent_hpa as *mut u8,
        len: IT02_AGENT_RAM_LEN as u64,
    };
    let agent_loaded = stage_elf_into_ram(
        &agent_elf,
        boot_info,
        IT02_AGENT_BOOT_INFO_GPA,
        IT02_AGENT_INITIAL_RSP,
        &mut agent_ram,
    )
    .expect("IT02: stage agent-kernel");

    // Initialize Partition 0 and Agent 1 address spaces.
    let p0_prot = P0ProtLayout {
        typed_len: p0_typed_len,
        text_end: p0_text_end,
        rodata_end: p0_rodata_end,
    };
    space_set
        .init_partition0(pt_mem, map, &[entry_area_pdpt_hpa], p0_prot)
        .expect("IT02: init_partition0");
    space_set
        .init_agent(pt_mem, map, 1, entry_area_pdpt_hpa, |gpa| {
            agent_elf.prot_for_kernel_page(gpa, IT02_AGENT_BOOT_INFO_GPA)
        })
        .expect("IT02: init_agent 1");
    let p0_root = space_set
        .get(0)
        .expect("IT02: P0 space")
        .kernel_root(0)
        .expect("IT02: P0 worker 0 root");
    let agent_root = space_set
        .get(1)
        .expect("IT02: agent 1 space")
        .kernel_root(0)
        .expect("IT02: agent 1 kernel root");

    // Initialize BounceIoService and attach real virtio-blk-pci (and optional virtio-net-pci).
    bounce_svc
        .init_from_partition_map(map, p0_rodata_end)
        .expect("IT02: BounceIoService init");
    bounce_svc
        .set_p0_staging_range(IT02_P0_STAGING_GPA, IT02_P0_STAGING_LEN)
        .expect("IT02: set_p0_staging_range");
    bounce_svc
        .attach_virtio_pci_device(
            0,
            capacity_sectors,
            64,
            &pci,
            bdf,
            &bars,
            map,
            &mut mmio_bus,
            &mut bounce_mem,
        )
        .expect("IT02: attach_virtio_pci_device");

    let mut net_features = 0u64;
    if let Some(ref np) = net_pci {
        bounce_svc
            .attach_virtio_pci_device(
                IT02_NET_DEVICE_ID,
                0,
                64,
                &pci,
                np.bdf,
                &np.bars,
                map,
                &mut mmio_bus,
                &mut bounce_mem,
            )
            .expect("IT02: attach virtio-net-pci");
        net_features = bounce_svc
            .device_negotiated_features(IT02_NET_DEVICE_ID)
            .expect("IT02: virtio-net negotiated features");
        cvm_hv::serial::write_fmt(format_args!(
            "cvm-hv: IT02 virtio-net features={net_features:#x}\n"
        ));
    }

    // Write P0BootInfo at IT02_P0_BOOT_INFO_GPA after attaching upstream devices.
    let mut p0_boot_info = P0BootInfo {
        magic: P0_BOOT_INFO_MAGIC,
        version: P0_BOOT_INFO_VERSION,
        worker_id: 0,
        agent_count: 1,
        shared_state_gpa: IT02_P0_SHARED_GPA,
        staging_base_gpa: IT02_P0_STAGING_GPA,
        staging_len: IT02_P0_STAGING_LEN,
        agent1_arena_va: IT02_P0_DMA_WINDOW_VA,
        agent1_arena_len: AGENT_DMA_ARENA_SIZE,
        blk_capacity_sectors: capacity_sectors,
        blk_volume_id: IT02_FIXTURE_VOLUME_ID,
        fixture_dek: IT02_FIXTURE_DEK,
        ..P0BootInfo::zeroed()
    };
    if net_pci.is_some() {
        p0_boot_info.net_device_id = IT02_NET_DEVICE_ID;
        p0_boot_info.net_enabled = 1;
        p0_boot_info.net_prefix_len = IT02_NET_PREFIX_LEN;
        p0_boot_info.net_ext_mtu = IT02_NET_EXT_MTU;
        p0_boot_info.net_mac = net_mac;
        p0_boot_info.net_ipv4 = IT02_NET_IPV4;
        p0_boot_info.net_gateway_ipv4 = IT02_NET_GATEWAY_IPV4;
        p0_boot_info.net_features = net_features;
    }
    #[cfg(all(feature = "test-console", not(feature = "lx31b-large-guest")))]
    {
        p0_boot_info.ckpt_enabled = 1;
        p0_boot_info.ckpt_lineage_id = boot_info.lineage_id;
        if net_pci.is_some() {
            p0_boot_info.ckpt_server_ipv4 = IT02_NET_GATEWAY_IPV4;
            p0_boot_info.ckpt_s3_port = 19443;
            p0_boot_info.ckpt_coord_port = 19444;
            p0_boot_info.ckpt_kms_port = 19445;
        }
    }
    p0_boot_info.validate().expect("IT02: P0BootInfo valid");
    // SAFETY: `p0_boot_info` is `#[repr(C)]` Copy inside P0 RAM bounds.
    unsafe {
        core::ptr::write(
            (p0_hpa + IT02_P0_BOOT_INFO_GPA) as *mut P0BootInfo,
            p0_boot_info,
        );
    }

    // Initialize shared states and pv-clock.
    // SAFETY: both shared state pages reside in zeroed, aligned RAM slots.
    let p0_shared = unsafe { &*((p0_hpa + IT02_P0_SHARED_GPA) as *const AtomicVcpuSharedState) };
    let agent_shared =
        unsafe { &*((agent_hpa + IT02_AGENT_SHARED_GPA) as *const AtomicVcpuSharedState) };
    p0_shared.reset_zeroed();
    agent_shared.reset_zeroed();

    let t0 = rdtsc();
    let pv_clock = PvClockParams::new(scale, t0, 1_000_000, 0).expect("IT02: PvClockParams");
    pv_clock
        .publish_to(p0_shared)
        .expect("IT02: publish P0 pv-clock");
    pv_clock
        .publish_to(agent_shared)
        .expect("IT02: publish agent pv-clock");

    scheduler.register(1).expect("IT02: register agent 1");
    let _ = scheduler.start(1_000_000).expect("IT02: start scheduler");

    let xsave_cfg = XsaveConfig::sse_default();
    let mut p0_xsave = init_clean_xsave(&IT02_P0_XSAVE);
    let mut p0_out_xsave = init_clean_xsave(&IT02_P0_OUT_XSAVE);
    let mut agent_xsave = init_clean_xsave(&IT02_AGENT_XSAVE);
    let mut agent_out_xsave = init_clean_xsave(&IT02_AGENT_OUT_XSAVE);
    let user_xsave_table = unsafe { &mut *IT02_USER_XSAVE_TABLE.0.get() };
    user_xsave_table.clear();
    let _ = init_clean_xsave(&IT02_USER_XSAVE_SLOTS[0]);
    let user_out_xsave = init_clean_xsave(&IT02_USER_OUT_XSAVE);
    let scrub_buf = unsafe { &mut *IT02_SCRUB_BUF.0.get() };
    scrub_buf.fill(0);

    let mut p0_gprs = SavedGprs::new_user_entry(
        p0_elf.entry_point(),
        IT02_P0_STACK_TOP - 8,
        RFLAGS_IF | RFLAGS_ALWAYS_1,
    );
    p0_gprs.rdi = IT02_P0_BOOT_INFO_GPA;
    let mut p0_segs = SegmentBases::zeroed();

    let mut agent_gprs = SavedGprs::new_user_entry(
        agent_loaded.entry_point,
        IT02_AGENT_INITIAL_RSP,
        RFLAGS_IF | RFLAGS_ALWAYS_1,
    );
    agent_gprs.rdi = IT02_AGENT_BOOT_INFO_GPA;
    let mut agent_segs = SegmentBases::zeroed();

    let mut tlb = It02Tlb { hv_cr3: hv_cr3_0 };
    let mut dma_ops = DirectDmaOps {
        dma_base: dma_base_hpa as *const u8,
    };
    let arena_reader = DirectDmaOps {
        dma_base: dma_base_hpa as *const u8,
    };
    let mut p0_mem = DirectP0Mem {
        base: p0_hpa as *mut u8,
        len: IT02_P0_RAM_LEN,
    };
    let mut user_run = It02UserRun {
        agent_base: agent_hpa as *mut u8,
        agent_shared,
        hv_cr3: hv_cr3_0,
        user_out_xsave,
        xsave_cfg: &xsave_cfg,
        scrub_buf,
    };
    let worker_shared: [&AtomicVcpuSharedState; 1] = [p0_shared];
    let agent_shared_slice: [Option<&AtomicVcpuSharedState>; 2] = [None, Some(agent_shared)];
    let mut doorbell_ipi = NoopIpi;
    let mut event_ipi = NoopIpi;
    let mut timer_backend = NoopTimer;
    let mut halt_cpu = NoopHalt;
    let mut console = It02SerialConsoleSink::new();
    let mut now_ns = 1_000_000u64;
    let mut now_fn = || -> u64 {
        now_ns = now_ns.saturating_add(1_000);
        now_ns
    };

    // Cooperative round-robin between Partition 0 (0) and Agent 1 (1).
    let mut current_partition: u16 = 0;
    let mut slice_calls: usize = 0;
    const MAX_SLICE_CALLS: usize = 32;
    #[cfg(not(feature = "lx31b-large-guest"))]
    const MAX_TOTAL_STEPS: usize = 1_000_000;
    #[cfg(all(feature = "lx31b-large-guest", not(feature = "lx32-build-guest")))]
    const MAX_TOTAL_STEPS: usize = 2_000_000;
    #[cfg(feature = "lx32-build-guest")]
    const MAX_TOTAL_STEPS: usize = 50_000_000;

    timing::start(tsc_khz);
    for _step in 0..MAX_TOTAL_STEPS {
        let (root, gprs, segs, xsave, out_xsave, caller_shared, caller_worker_id) =
            if current_partition == 0 {
                (
                    p0_root,
                    &mut p0_gprs,
                    &mut p0_segs,
                    &mut p0_xsave,
                    &mut p0_out_xsave,
                    p0_shared,
                    0u16,
                )
            } else {
                (
                    agent_root,
                    &mut agent_gprs,
                    &mut agent_segs,
                    &mut agent_xsave,
                    &mut agent_out_xsave,
                    agent_shared,
                    0u16,
                )
            };

        timing::switch_to(if current_partition == 0 {
            timing::Bucket::P0
        } else {
            timing::Bucket::Kernel
        });
        // SAFETY: core 0 runs on `hv_cr3_0` with IF=0 and HV04/HV06/HV07/HV14 installed.
        let exit = unsafe {
            execute_user_asid_via_trampoline(root, gprs, segs, xsave, out_xsave, &xsave_cfg)
        }
        .expect("IT02: execute_user_asid_via_trampoline failed");
        if current_partition != 0 {
            let is_call = |call: HvCallNumber| {
                exit.reason == UserExitReason::Syscall && exit.gprs.rax == call.as_u64()
            };
            timing::switch_to(if is_call(HvCallNumber::RunUserAsid) {
                timing::Bucket::HvRunUser
            } else {
                timing::Bucket::HvAgent
            });
            if is_call(HvCallNumber::PollOrHalt) {
                timing::agent_halts();
            }
        }
        core::mem::swap(xsave, out_xsave);
        *segs = exit.segments;

        match exit.reason {
            UserExitReason::Syscall => {
                let mut regs = HypercallRegs {
                    rax: exit.gprs.rax,
                    rdi: exit.gprs.rdi,
                    rsi: exit.gprs.rsi,
                    rdx: exit.gprs.rdx,
                    r10: exit.gprs.r10,
                    rcx: exit.gprs.rcx,
                    r11: exit.gprs.r11,
                    r8: exit.gprs.r8,
                    r9: exit.gprs.r9,
                };
                if cvm_hv::context_switch::xsave_sync_caller_allowed(current_partition).is_ok() {
                    if let Some(sync_res) = match hv_abi::RunUserXsaveSyncOp::decode_regs(
                        regs.rax, regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9,
                    ) {
                        Err(status) => Some(status),
                        Ok(None) => None,
                        Ok(Some((op, buf_gpa))) => {
                            let end_ok = buf_gpa
                                .checked_add(hv_abi::XSAVE_SYNC_BYTES as u64)
                                .is_some_and(|end| end <= IT02_AGENT_KERNEL_LEN);
                            if !end_ok {
                                Some(HvStatus::Einval)
                            } else {
                                match op {
                                    hv_abi::RunUserXsaveSyncOp::Read { ctx_id } => {
                                        let mut tmp = [0u8; hv_abi::XSAVE_SYNC_BYTES];
                                        user_xsave_table.read_sync_bytes(
                                            ctx_id,
                                            &mut tmp,
                                            |idx, dst| {
                                                // SAFETY: single-core IT02 runner; slot initialized on alloc/reset/clone/write.
                                                unsafe {
                                                    let src = (*IT02_USER_XSAVE_SLOTS[idx].0.get())
                                                        .assume_init_ref();
                                                    dst.copy_from_slice(
                                                        &src.as_bytes()[..hv_abi::XSAVE_SYNC_BYTES],
                                                    );
                                                }
                                            },
                                        );
                                        // SAFETY: `buf_gpa..buf_gpa + XSAVE_SYNC_BYTES` verified inside agent kernel RAM.
                                        unsafe {
                                            let dst = (agent_hpa + buf_gpa) as *mut u8;
                                            core::ptr::copy_nonoverlapping(
                                                tmp.as_ptr(),
                                                dst,
                                                hv_abi::XSAVE_SYNC_BYTES,
                                            );
                                        }
                                        Some(HvStatus::Ok)
                                    }
                                    hv_abi::RunUserXsaveSyncOp::Write { ctx_id } => {
                                        let mut staged = XsaveArea::new_clean();
                                        // SAFETY: `buf_gpa..buf_gpa + XSAVE_SYNC_BYTES` verified inside agent kernel RAM.
                                        unsafe {
                                            let src = (agent_hpa + buf_gpa) as *const u8;
                                            core::ptr::copy_nonoverlapping(
                                                src,
                                                staged.as_bytes_mut().as_mut_ptr(),
                                                hv_abi::XSAVE_SYNC_BYTES,
                                            );
                                        }
                                        // Strictly validate against `xsave_cfg` before installing
                                        // so `XRSTOR` can never `#GP` the hypervisor.
                                        if staged.validate(&xsave_cfg).is_err() {
                                            Some(HvStatus::Einval)
                                        } else if let Some((idx, _)) =
                                            user_xsave_table.select_or_alloc(ctx_id, false)
                                        {
                                            // SAFETY: single-core IT02 runner; slot is 64-byte aligned static BSS.
                                            unsafe {
                                                (*IT02_USER_XSAVE_SLOTS[idx].0.get()).write(staged);
                                            }
                                            Some(HvStatus::Ok)
                                        } else {
                                            Some(HvStatus::Enomem)
                                        }
                                    }
                                }
                            }
                        }
                    } {
                        *gprs = exit.gprs;
                        gprs.rip = exit.gprs.rcx;
                        gprs.rflags = sanitize_sysret_rflags(exit.gprs.r11);
                        gprs.rax = sync_res.as_u64();
                        gprs.rdi = 0;
                        gprs.rsi = 0;
                        gprs.rdx = 0;
                        gprs.r8 = 0;
                        gprs.r9 = 0;
                        gprs.r10 = 0;
                        continue;
                    }
                }

                let user_xsave_slot = if current_partition != 0
                    && regs.rax == HvCallNumber::RunUserAsid.as_u64()
                {
                    let tag =
                        match hv_abi::RunUserXsaveTag::decode_r10_r8_r9(regs.r10, regs.r8, regs.r9)
                        {
                            Ok(t) => t,
                            Err(status) => {
                                *gprs = exit.gprs;
                                gprs.rip = exit.gprs.rcx;
                                gprs.rflags = sanitize_sysret_rflags(exit.gprs.r11);
                                gprs.rax = status.as_u64();
                                gprs.rdi = 0;
                                gprs.rsi = 0;
                                gprs.rdx = 0;
                                gprs.r8 = 0;
                                gprs.r9 = 0;
                                gprs.r10 = 0;
                                continue;
                            }
                        };
                    let (_, _, clone_pair) = tag.encode_r10_r8_r9();
                    regs.r10 = 0;
                    regs.r8 = 0;
                    regs.r9 = 0;
                    if tag.ctx_id == 0 {
                        // Legacy caller without per-task ctx_id: dedicated slot 0.
                        init_clean_xsave(&IT02_USER_XSAVE_SLOTS[0])
                    } else {
                        let Some((idx, needs_init)) = user_xsave_table.apply_run_user_tags(
                            tag.ctx_id,
                            tag.reset,
                            tag.free_ctx_id,
                            clone_pair,
                            |pidx, cidx| {
                                // SAFETY: single-core IT02 runner; `pidx != cidx`, both are
                                // distinct 64-byte-aligned `XsaveArea`s inside static BSS, and
                                // `pidx` was initialized when allocated or reset.
                                unsafe {
                                    let src = (*IT02_USER_XSAVE_SLOTS[pidx].0.get()).as_ptr();
                                    let dst = (*IT02_USER_XSAVE_SLOTS[cidx].0.get()).as_mut_ptr();
                                    core::ptr::copy_nonoverlapping(src, dst, 1);
                                }
                            },
                        ) else {
                            gprs.rax = HvStatus::Enomem.as_u64();
                            gprs.rdi = 0;
                            gprs.rsi = 0;
                            gprs.rdx = 0;
                            continue;
                        };
                        if needs_init {
                            init_clean_xsave(&IT02_USER_XSAVE_SLOTS[idx])
                        } else {
                            // SAFETY: single-core IT02 runner; slot initialized on alloc/reset/clone.
                            unsafe { (*IT02_USER_XSAVE_SLOTS[idx].0.get()).assume_init_mut() }
                        }
                    }
                } else {
                    // Non-RunUserAsid hypercalls do not touch user XSAVE state.
                    unsafe { (*IT02_USER_XSAVE_SLOTS[0].0.get()).assume_init_mut() }
                };
                let res = {
                    let mut p0_mem_ext = DirectP0Mem {
                        base: p0_hpa as *mut u8,
                        len: IT02_P0_RAM_LEN,
                    };
                    let mut p0_ext = BounceIoBusExtHandler::new(
                        bounce_svc,
                        map,
                        &mut p0_mem_ext,
                        &mut bounce_mem,
                        &mut mmio_bus,
                    );
                    let mut ctx = UnifiedDispatchCtx {
                        map,
                        p0_rodata_end,
                        space_set,
                        pt_mem,
                        tlb: &mut tlb,
                        dma_ops: &mut dma_ops,
                        arena_reader: &arena_reader,
                        user_run: &mut user_run,
                        user_xsave: user_xsave_slot,
                        xsave_config: &xsave_cfg,
                        scheduler,
                        caller_shared,
                        worker_shared: &worker_shared,
                        agent_shared: &agent_shared_slice,
                        doorbells: &IT02_DOORBELLS,
                        ack_queues: &IT02_ACK_QUEUES,
                        active_users: &IT02_ACTIVE_USERS,
                        p0_mem: &mut p0_mem,
                        doorbell_ipi: &mut doorbell_ipi,
                        event_ipi: &mut event_ipi,
                        timer_backend: &mut timer_backend,
                        halt_cpu: &mut halt_cpu,
                        now_fn: &mut now_fn,
                        p0_ext: &mut p0_ext,
                        console: &mut console,
                    };
                    dispatch_unified_hypercall(
                        current_partition,
                        current_partition,
                        caller_worker_id,
                        &regs,
                        &mut ctx,
                    )
                };

                *gprs = exit.gprs;
                gprs.rip = exit.gprs.rcx;
                gprs.rflags = sanitize_sysret_rflags(exit.gprs.r11);
                gprs.rax = res.rax;
                gprs.rdx = res.rdx;
                gprs.rsi = res.rsi;
                gprs.rdi = res.rdi;
                gprs.r8 = 0;
                gprs.r9 = 0;
                gprs.r10 = 0;

                if console.is_complete() {
                    timing::print();
                    cvm_hv::serial::write_str("cvm-hv: IT02 first boot ok\n");
                    return;
                }

                slice_calls += 1;
                let yield_now = regs.rax == HvCallNumber::PollOrHalt.as_u64()
                    || regs.rax == HvCallNumber::DmaNotify.as_u64()
                    || slice_calls >= MAX_SLICE_CALLS;
                if yield_now {
                    slice_calls = 0;
                    current_partition = if current_partition == 0 { 1 } else { 0 };
                }
            }
            UserExitReason::PendingEvent => {
                *gprs = exit.gprs;
                slice_calls = 0;
                current_partition = if current_partition == 0 { 1 } else { 0 };
            }
            other => {
                panic!(
                    "IT02: unexpected exit in partition {current_partition}: {other:?} vec={} cr2={:#x} err={:#x} rip={:#x}",
                    exit.frame.vector, exit.frame.cr2, exit.frame.error_code, exit.gprs.rip
                );
            }
        }
    }

    panic!(
        "IT02: exceeded step budget (saw_marker={}, saw_exit42={})",
        console.saw_marker, console.saw_exit42
    );
}
