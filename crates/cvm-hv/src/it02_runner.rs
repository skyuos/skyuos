//! `IT02-first-boot`: end-to-end QEMU first boot of Partition 0 (`p0-kernel`)
//! and one agent (`agent-kernel`) from an encrypted `FS28` SnapFS root image
//! served over a real PCI `virtio-blk-pci` device via `L0_SWIOTLB` bounce I/O.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};

use cvm_hv::address_space::{AddressSpaceSet, AsidRoot, P0ProtLayout};
use cvm_hv::bounce_io::arch::{VolatileBounceMem, VolatileMmioBus};
use cvm_hv::bounce_io::{
    discover_virtio_pci_device_for_map, BounceIoBusExtHandler, BounceIoService,
    DiscoveredVirtioTransport, MmioBus, PciBarWindow, PciBdf, PciConfigSpace,
};
use cvm_hv::context_switch::{
    is_canonical_user_va, xsave_sync_caller_allowed, CoreEntryStacks, SavedGprs, SegmentBases,
    UserXsaveSlotTable, XsaveArea, XsaveConfig, XCR0_SSE, XCR0_X87,
};
use cvm_hv::core_root::{CoreRoot, TableEntries};
use cvm_hv::dma_notify::{
    dispatch_dma_notify_call, send_fixed_ipi_with, DmaNotifyError, DoorbellIpiSender,
    WorkerDoorbellTable, DEFAULT_IPI_IDLE_SPINS, DOORBELL_IPI_VECTOR,
};
use cvm_hv::elf_loader::{stage_elf_into_ram, validate_elf64, ElfError, PartitionRam};
use cvm_hv::events_timer::{
    arch::rdtsc, dispatch_timer_or_halt_call, halt_until, handle_set_timer,
    valid_event_mask_for_partition, AtomicVcpuSharedState, HaltCpuBackend, PvClockParams,
    SharedStateOps, TscScale,
};
use cvm_hv::exceptions::{ExceptionFrame, SavedExceptionGprs};
use cvm_hv::gdt_idt;
use cvm_hv::lapic::{
    ns_to_lapic_ticks, Lapic, LapicError, TimerMode, DCR_DIV_BY_16, LAPIC_DEFAULT_BASE,
    LAPIC_TIMER_VECTOR,
};
use cvm_hv::mmu_batch::{decode_mmu_op_words, DmaOpReader};
use cvm_hv::mmu_map::{InvpcidDescriptor, InvpcidKind, TlbInvalidator};
use cvm_hv::p0_gate::{
    arch::register_event_irq_handler, check_caller_permission, dispatch_mmu_call, dispatch_p0_call,
    handle_interrupt_vcpu, handle_snap_commit_ack, run_unless_event_pending, ActiveUserTracker,
    ConsoleSink, DmaArenaReader, EventIpiSender, P0GateError, P0MemIo, SnapAckQueueTable,
    EVENT_INJECT_IPI_VECTOR,
};
use cvm_hv::page_table::{
    pd_index, pdpt_index, FrameId, PageTableMemory, PTE_ADDR_MASK, PTE_CACHE_DISABLE, PTE_PRESENT,
    PTE_WRITABLE,
};
use cvm_hv::partition_map::{
    HpaRange, PartitionKind, PartitionSlice, PtFramePool, StaticPartitionMap, AGENT_DMA_ARENA_SIZE,
    MAX_P0_WORKERS, MAX_PARTITIONS,
};
use cvm_hv::run_user::{
    arch::{
        current_core_id, execute_user_asid_via_trampoline, halt_until_interrupt, CapturedUserExit,
    },
    has_unmasked_pending_event, resolve_user_root, run_user_result_to_hypercall, run_user_root,
    UserExitTrap, UserRunBackend, USER_REGS_SIZE,
};
use cvm_hv::scheduler::{CoreScheduler, QuantumTimerBackend};
use cvm_hv::serial::SerialPort;
use cvm_hv::shared_copy::{read_shared, write_shared};
use cvm_hv::shootdown::{FramePool, UserCores};
use cvm_hv::smp::PerCoreState;
use cvm_hv::spin_lock::SpinLock;
use cvm_hv::syscall::{
    sanitize_sysret_rflags, HypercallRegs, HypercallResult, RFLAGS_ALWAYS_1, RFLAGS_IF,
};
use hv_abi::{
    BootInfo, HvCall, HvCallNumber, HvStatus, MmuOp, P0BootInfo, P0CallNumber, RunUserXsaveSyncOp,
    RunUserXsaveTag, UserExitInfo, UserExitReason, BOOT_INFO_MAGIC, BOOT_INFO_VERSION,
    LARGE_PAGE_SIZE, MAX_AGENT_VCPUS, MAX_USER_THREADS, P0_BOOT_INFO_MAGIC, P0_BOOT_INFO_VERSION,
    PAGE_SIZE, XSAVE_SYNC_BYTES,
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
const IT02_AGENT_KERNEL_LEN: u64 = 24 * 1024 * 1024; // 24 MiB
#[cfg(all(feature = "lx31b-large-guest", not(feature = "lx32-build-guest")))]
const IT02_AGENT_KERNEL_LEN: u64 = 28 * 1024 * 1024; // 28 MiB (8 MiB large-heap + code + stacks)
#[cfg(feature = "lx32-build-guest")]
const IT02_AGENT_KERNEL_LEN: u64 = 52 * 1024 * 1024; // 52 MiB (32 MiB xl-heap + code + stacks)
#[cfg(not(feature = "lx31b-large-guest"))]
const IT02_AGENT_USER_UNTYPED_LEN: u64 = 16 * 1024 * 1024; // 16 MiB
#[cfg(all(feature = "lx31b-large-guest", not(feature = "lx32-build-guest")))]
const IT02_AGENT_USER_UNTYPED_LEN: u64 = 216 * 1024 * 1024; // 216 MiB for Python 3.12 / Node 22
#[cfg(feature = "lx32-build-guest")]
const IT02_AGENT_USER_UNTYPED_LEN: u64 = 768 * 1024 * 1024; // 768 MiB for gcc / rustc / cargo / pip / npm
const IT02_AGENT_RAM_LEN: usize =
    (IT02_AGENT_KERNEL_LEN + AGENT_DMA_ARENA_SIZE + IT02_AGENT_USER_UNTYPED_LEN) as usize; // 56 MiB default, 260 MiB large, 836 MiB build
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

const IT02_USER_XSAVE_SLOT_COUNT: usize = MAX_USER_THREADS;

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
/// Partition 0 runs on core 0. Each vCPU of the agent has one of the next cores, if there are any.
pub const MAX_RUN_CORES: usize = 1 + MAX_AGENT_VCPUS;
const P0_CORE: usize = 0;
/// The core of vCPU 0 of the agent.
const AGENT_CORE: usize = 1;

static IT02_SCRUB_BUFS: [Aligned4K<4096>; MAX_RUN_CORES] =
    [const { Aligned4K(UnsafeCell::new([0u8; 4096])) }; MAX_RUN_CORES];
/// State of user code that has just stopped, for each core.
static IT02_USER_OUT_XSAVE: [XsaveBuf; MAX_RUN_CORES] =
    [const { XsaveBuf(UnsafeCell::new(MaybeUninit::uninit())) }; MAX_RUN_CORES];

/// State of each vCPU, and a second buffer that takes its next state.
static IT02_VCPU_XSAVE: [[XsaveBuf; 2]; MAX_RUN_CORES] =
    [const { [const { XsaveBuf(UnsafeCell::new(MaybeUninit::uninit())) }; 2] }; MAX_RUN_CORES];
static IT02_SCHEDULERS: [Slot<CoreScheduler>; MAX_RUN_CORES] = [
    Slot(UnsafeCell::new(CoreScheduler::new(0))),
    Slot(UnsafeCell::new(CoreScheduler::new(1))),
    Slot(UnsafeCell::new(CoreScheduler::new(2))),
    Slot(UnsafeCell::new(CoreScheduler::new(3))),
    Slot(UnsafeCell::new(CoreScheduler::new(4))),
];
/// The state of the threads of the agent. [`Memory::user_xsave`] tells whose is where.
static IT02_USER_XSAVE_SLOTS: [XsaveBuf; IT02_USER_XSAVE_SLOT_COUNT] =
    [const { XsaveBuf(UnsafeCell::new(MaybeUninit::uninit())) }; IT02_USER_XSAVE_SLOT_COUNT];
/// Whether a core runs the thread of a slot now, so that no other core can use the slot. Only
/// changes to `true` with the lock of [`Memory`].
static IT02_USER_XSAVE_IN_USE: [AtomicBool; IT02_USER_XSAVE_SLOT_COUNT] =
    [const { AtomicBool::new(false) }; IT02_USER_XSAVE_SLOT_COUNT];
/// The state of a thread without a slot, for each core.
static IT02_NO_SLOT_XSAVE: [XsaveBuf; MAX_RUN_CORES] =
    [const { XsaveBuf(UnsafeCell::new(MaybeUninit::uninit())) }; MAX_RUN_CORES];

/// The top-level page tables with which each core runs the kernel and the user code of the agent.
static IT02_KERNEL_ROOTS: [CoreRoot; MAX_RUN_CORES] = [const { CoreRoot::new() }; MAX_RUN_CORES];
static IT02_USER_ROOTS: [CoreRoot; MAX_RUN_CORES] = [const { CoreRoot::new() }; MAX_RUN_CORES];
/// The user code that each core runs. Only changes to a user with the lock of [`Memory`].
static IT02_USER_CORES: UserCores<MAX_RUN_CORES> = UserCores::new();

static IT02_DOORBELLS: WorkerDoorbellTable = WorkerDoorbellTable::new();
static IT02_ACK_QUEUES: SnapAckQueueTable = SnapAckQueueTable::new();
static IT02_ACTIVE_USERS: ActiveUserTracker = ActiveUserTracker::new();

/// What the cores share. The boot core fills it in before the others start.
static IT02_MACHINE: Slot<Option<Machine>> = Slot(UnsafeCell::new(None));
/// The vCPU for each core besides core 0.
static IT02_VCPUS: [VcpuSlot; MAX_RUN_CORES] = [const { VcpuSlot::new() }; MAX_RUN_CORES];
/// Set when the machine is ready.
static IT02_READY: AtomicBool = AtomicBool::new(false);
static IT02_MEMORY: SpinLock<Memory> = SpinLock::new(Memory {
    space_set: AddressSpaceSet::new(),
    pt_mem: It02PtMem {
        pool_base: 0,
        frames: FramePool::new(),
        live: [0; IT02_PT_POOL_FRAMES],
        lost_mapping: false,
    },
    user_xsave: UserXsaveSlotTable::new(),
});
static IT02_CONSOLE: SpinLock<It02SerialConsoleSink> = SpinLock::new(It02SerialConsoleSink::new());
/// Whether the timer of a core has gone off since the core last looked.
static IT02_TIMER_FIRED: [AtomicBool; MAX_RUN_CORES] =
    [const { AtomicBool::new(false) }; MAX_RUN_CORES];

static IT02_MAP: Slot<StaticPartitionMap> = Slot(UnsafeCell::new(
    StaticPartitionMap::reference_64_agent_layout(0),
));
static IT02_BOUNCE_SVC: Slot<BounceIoService> = Slot(UnsafeCell::new(BounceIoService::empty()));
static IT02_BOOT_INFO: Slot<BootInfo> = Slot(UnsafeCell::new(BootInfo::zeroed()));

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
    frames: FramePool<IT02_PT_POOL_FRAMES>,
    live: [u16; IT02_PT_POOL_FRAMES],
    /// Whether an entry that was present has changed, so that another core can have the old one
    /// in its TLB.
    lost_mapping: bool,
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

    /// Returns the entries of a table.
    fn table(&self, table_hpa: FrameId) -> &TableEntries {
        assert_eq!(table_hpa & (PAGE_SIZE - 1), 0);
        assert!(table_hpa != 0 && table_hpa < 0x4000_0000);
        // SAFETY: an aligned frame inside the identity map of the first 1 GiB. Everything that
        // changes a table, the processor included, does so atomically.
        unsafe { &*(table_hpa as *const TableEntries) }
    }

    /// Makes the last changes visible to the other cores that run `asid` of `partition`. After
    /// that, no TLB has anything that they removed.
    fn flush_other_cores(&mut self, machine: &Machine, core: usize, partition: u16, asid: u16) {
        if core::mem::take(&mut self.lost_mapping) {
            IT02_USER_CORES.stop_others(core, partition, asid, |core| machine.interrupt(core));
        }
        self.frames.reuse_freed();
    }
}

impl PageTableMemory for It02PtMem {
    fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
        let idx = self.frames.alloc()?;
        self.live[idx] = 0;
        let hpa = self.pool_base + (idx as u64) * PAGE_SIZE;
        // SAFETY: identity-mapped `.bss` pool, and only the owner of `self` uses a free frame.
        unsafe {
            core::ptr::write_bytes(hpa as *mut u8, 0, PAGE_SIZE as usize);
        }
        Ok(hpa)
    }

    fn free_frame(&mut self, frame_hpa: FrameId) {
        let idx = self.idx(frame_hpa);
        assert_eq!(self.live[idx], 0, "It02PtMem: freed non-empty table");
        self.frames.free(idx);
    }

    fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
        self.table(table_hpa)[index].load(Ordering::Relaxed)
    }

    fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
        let _ = self.idx(table_hpa);
        let old = self.table(table_hpa)[index].swap(entry, Ordering::Release);
        self.lost_mapping |= old & PTE_PRESENT != 0 && old != entry;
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
        // SAFETY: `[arena_offset, arena_offset + dst.len())` lies inside `STATIC_DMA_ARENA`.
        unsafe { read_shared(self.dma_base.add(arena_offset), dst) };
        fence(Ordering::Acquire);
        Ok(())
    }
}

/// Splits the time of the LX32 builds between user code, the kernels and
/// `cvm-hv`, and prints the split at the end of each command.
#[cfg(feature = "lx32-build-guest")]
mod timing {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{rdtsc, SpinLock};
    use cvm_hv::context_switch::SavedGprs;
    use cvm_hv::time_split::{phase_name, TimeSplit};
    pub use cvm_hv::time_split::{Bucket, Cause};

    struct State {
        split: TimeSplit,
        tsc_khz: u64,
    }

    /// The core that keeps the time: that of vCPU 0 of the agent, or the only one.
    static CORE: AtomicUsize = AtomicUsize::new(0);

    // The core of Partition 0 prints the last phase.
    static STATE: SpinLock<State> = SpinLock::new(State {
        split: TimeSplit::new(),
        tsc_khz: 1,
    });

    fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut STATE.lock())
    }

    fn with_on<R>(core: usize, f: impl FnOnce(&mut State) -> R) -> Option<R> {
        (core == CORE.load(Ordering::Relaxed)).then(|| with(f))
    }

    pub fn start(core: usize, tsc_khz: u64) {
        CORE.store(core, Ordering::Relaxed);
        with(|s| {
            s.tsc_khz = tsc_khz;
            s.split.restart(b"boot", rdtsc());
        });
    }

    pub fn switch_to(core: usize, bucket: Bucket) {
        with_on(core, |s| s.split.switch_to(bucket, rdtsc()));
    }

    pub fn user_exit(core: usize, cause: Cause) {
        with_on(core, |s| s.split.user_exit(cause));
    }

    pub fn agent_halts(core: usize) {
        with_on(core, |s| s.split.agent_halts());
    }

    /// Prints the current phase, up to now.
    pub fn print() {
        with(|s| {
            s.split.charge_until(rdtsc());
            super::print_between_lines(format_args!("{}", s.split.report(s.tsc_khz)));
        });
    }

    /// Starts a new phase if that is what the system call of user code asks for.
    pub fn user_syscall(gprs: &SavedGprs) {
        if let Some(name) = phase_name(gprs.rax, [gprs.rdi, gprs.rsi, gprs.rdx]) {
            print();
            with(|s| s.split.restart(&name, rdtsc()));
        }
    }
}

#[cfg(not(feature = "lx32-build-guest"))]
mod timing {
    pub use cvm_hv::time_split::{Bucket, Cause};

    pub fn start(_core: usize, _tsc_khz: u64) {}
    pub fn switch_to(_core: usize, _bucket: Bucket) {}
    pub fn user_exit(_core: usize, _cause: Cause) {}
    pub fn agent_halts(_core: usize) {}
    pub fn print() {}
    pub fn user_syscall(_gprs: &cvm_hv::context_switch::SavedGprs) {}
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
    machine: &'a Machine,
    core: &'a mut Core,
    shared: &'a AtomicVcpuSharedState,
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
            read_shared(self.machine.agent_ram().add(regs_gpa as usize), out);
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
            write_shared(self.machine.agent_ram().add(regs_gpa as usize), data);
        }
        Ok(())
    }

    fn read_event_state(&self) -> (u32, u32) {
        (
            self.shared.load_pending_events(Ordering::Acquire),
            u32::from(self.shared.load_evt_masked()),
        )
    }

    fn active_cr3(&self) -> u64 {
        self.core.hv_cr3
    }

    fn entry_stacks_mut(&mut self) -> CoreEntryStacks<'_> {
        let (s0, rest) = self.core.scrub_buf.split_at_mut(64);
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
        let core = self.core.id;
        timing::switch_to(core, timing::Bucket::User);
        // SAFETY: this core runs on its `hv_cr3[c]` with IF=0 and HV04/HV06/HV07/HV14 installed.
        let captured = unsafe {
            execute_user_asid_via_trampoline(
                user_root,
                gprs,
                segments,
                xsave,
                self.core.user_out_xsave,
                &XSAVE_CONFIG,
            )
        }
        .expect("IT02: nested execute_user_asid_via_trampoline failed");
        timing::switch_to(core, timing::Bucket::HvRunUser);
        let cause = match captured.reason {
            UserExitReason::Syscall => {
                timing::user_syscall(&captured.gprs);
                timing::Cause::Syscall(captured.gprs.rax)
            }
            UserExitReason::PageFault => timing::Cause::PageFault,
            _ => timing::Cause::Other,
        };
        timing::user_exit(core, cause);
        let out_xsave = *self.core.user_out_xsave;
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

const XSAVE_CONFIG: XsaveConfig = XsaveConfig::sse_default();

/// What the cores share and never change.
struct Machine {
    map: &'static StaticPartitionMap,
    cores: [&'static PerCoreState; MAX_RUN_CORES],
    /// Partition 0 and the agent each have a core of their own. Otherwise they take turns on one
    /// core, which never halts.
    parallel: bool,
    clock: PvClockParams,
    apic_timer_hz: u64,
    p0_hpa: u64,
    p0_rodata_end: u64,
    p0_shared: &'static AtomicVcpuSharedState,
    agent_hpa: u64,
    agent_vcpus: usize,
    agent_states: [&'static AtomicVcpuSharedState; MAX_AGENT_VCPUS],
}

impl Machine {
    /// The state of each vCPU of the agent.
    fn agent_shared(&self) -> &[&'static AtomicVcpuSharedState] {
        &self.agent_states[..self.agent_vcpus]
    }

    /// The time that guests see too.
    fn now_ns(&self) -> u64 {
        self.clock
            .monotonic_ns_from_tsc(rdtsc())
            .expect("IT02: the clock runs out after centuries")
    }

    fn agent_ram(&self) -> *mut u8 {
        self.agent_hpa as *mut u8
    }

    fn agent_dma(&self) -> DirectDmaOps {
        DirectDmaOps {
            dma_base: (self.agent_hpa + IT02_AGENT_KERNEL_LEN) as *const u8,
        }
    }

    fn p0_mem(&self) -> DirectP0Mem {
        DirectP0Mem {
            base: self.p0_hpa as *mut u8,
            len: IT02_P0_RAM_LEN,
        }
    }

    /// Interrupts `core`.
    fn send_ipi(&self, core: u16, vector: u8) -> Result<(), DmaNotifyError> {
        let core = self
            .cores
            .get(usize::from(core))
            .ok_or(DmaNotifyError::InvalidTargetCore { core_id: core })?;
        let apic_id = u8::try_from(core.apic_id).expect("IT02: xAPIC ID");
        send_fixed_ipi_with(&local_apic(), apic_id, vector, DEFAULT_IPI_IDLE_SPINS)
    }

    /// Interrupts `core`, which is online, however long the local APIC is busy.
    fn interrupt(&self, core: usize) {
        loop {
            match self.send_ipi(core as u16, EVENT_INJECT_IPI_VECTOR) {
                Ok(()) => return,
                Err(DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout)) => {}
                Err(err) => panic!("IT02: interrupt core {core}: {err:?}"),
            }
        }
    }
}

/// What the calls that change the agent's memory work on.
///
/// While a core holds the lock, it can wait for others to leave user mode. So between
/// [`UserCores::enter`] and [`UserCores::leave`], a core must not wait for the lock.
struct Memory {
    space_set: AddressSpaceSet,
    pt_mem: It02PtMem,
    /// Which of [`IT02_USER_XSAVE_SLOTS`] belongs to which thread.
    user_xsave: UserXsaveSlotTable<IT02_USER_XSAVE_SLOT_COUNT>,
}

/// What only the calls of Partition 0 use.
struct Devices {
    bounce: &'static mut BounceIoService,
    bounce_mem: VolatileBounceMem,
    mmio: VolatileMmioBus,
}

/// A processor core, for the code that runs on it.
struct Core {
    id: usize,
    hv_cr3: u64,
    /// The time for which the timer is set.
    timer_ns: Option<u64>,
    user_out_xsave: &'static mut XsaveArea,
    no_slot_xsave: &'static XsaveBuf,
    scrub_buf: &'static mut [u8; 4096],
}

impl Core {
    /// # Safety
    ///
    /// Must run on core `id`, once.
    unsafe fn new(id: usize, state: &PerCoreState) -> Self {
        Self {
            id,
            hv_cr3: state.hv_cr3,
            timer_ns: None,
            user_out_xsave: init_clean_xsave(&IT02_USER_OUT_XSAVE[id]),
            no_slot_xsave: &IT02_NO_SLOT_XSAVE[id],
            scrub_buf: &mut *IT02_SCRUB_BUFS[id].0.get(),
        }
    }

    /// Returns whether the timer has gone off since the last call.
    fn take_timer_fired(&mut self) -> bool {
        let fired = &IT02_TIMER_FIRED[self.id];
        if !fired.load(Ordering::Relaxed) {
            return false;
        }
        fired.store(false, Ordering::Relaxed);
        self.timer_ns = None;
        true
    }

    /// Makes sure that the timer goes off at `at_ns` or earlier.
    ///
    /// A hypervisor below has to handle each change of the timer, which is slow. So a timer that
    /// is already set for an earlier time stays. Whoever it wakes calls this again.
    fn arm_timer(&mut self, machine: &Machine, now_ns: u64, at_ns: u64) {
        let _ = self.take_timer_fired();
        if self.timer_ns.is_some_and(|set| set <= at_ns) {
            return;
        }
        let wait_ns = at_ns.saturating_sub(now_ns).clamp(1, MAX_TIMER_NS);
        // If the time is too long for the timer, it goes off too early, as with `MAX_TIMER_NS`.
        let ticks = ns_to_lapic_ticks(wait_ns, machine.apic_timer_hz).unwrap_or(u32::MAX);
        local_apic()
            .configure_timer(
                DCR_DIV_BY_16,
                LAPIC_TIMER_VECTOR,
                TimerMode::OneShot,
                false,
                ticks.max(1),
            )
            .expect("IT02: LAPIC timer");
        self.timer_ns = Some(at_ns);
    }
}

/// The longest time for which [`Core::arm_timer`] sets the timer.
const MAX_TIMER_NS: u64 = 1_000_000_000;

/// A virtual CPU: the one of Partition 0, or one of the agent.
struct Vcpu {
    partition: u16,
    /// Its number in the partition.
    index: u16,
    /// Its core in the partition map. If there is only one core, it runs there instead.
    core: u16,
    root: AsidRoot,
    gprs: SavedGprs,
    segs: SegmentBases,
    xsave: &'static mut XsaveArea,
    out_xsave: &'static mut XsaveArea,
    shared: &'static AtomicVcpuSharedState,
    /// Holds the time of the guest's own timer.
    scheduler: &'static mut CoreScheduler,
    /// How often Partition 0 has halted in a row without finding work.
    idle_halts: u32,
}

impl Vcpu {
    /// vCPU `index` of the agent, which starts at `gprs`.
    ///
    /// # Safety
    ///
    /// This can be called once for each vCPU.
    unsafe fn new_agent(machine: &Machine, index: usize, gprs: SavedGprs) -> Self {
        let core = AGENT_CORE + index;
        let root = AsidRoot {
            asid: 0,
            pcid: 0,
            root_hpa: IT02_KERNEL_ROOTS[if machine.parallel { core } else { P0_CORE }].hpa(),
        };
        // SAFETY: the caller guarantees it, and Partition 0 has another core.
        unsafe { Self::new(1, index, core, root, gprs, machine.agent_states[index]) }
    }

    /// A vCPU that starts at `gprs`, for `core` in the partition map.
    ///
    /// # Safety
    ///
    /// Only one vCPU can have the same `core`.
    unsafe fn new(
        partition: u16,
        index: usize,
        core: usize,
        root: AsidRoot,
        gprs: SavedGprs,
        shared: &'static AtomicVcpuSharedState,
    ) -> Self {
        let scheduler = &mut *IT02_SCHEDULERS[core].0.get();
        scheduler.register(partition).expect("IT02: register vCPU");
        Self {
            partition,
            index: index as u16,
            core: core as u16,
            root,
            gprs,
            segs: SegmentBases::zeroed(),
            xsave: init_clean_xsave(&IT02_VCPU_XSAVE[core][0]),
            out_xsave: init_clean_xsave(&IT02_VCPU_XSAVE[core][1]),
            shared,
            scheduler,
            idle_halts: 0,
        }
    }

    fn is_agent(&self) -> bool {
        self.partition != 0
    }

    /// When the guest wants its next `EV_TIMER`.
    fn timer_ns(&self) -> Option<u64> {
        self.scheduler
            .slot(self.partition)
            .and_then(|slot| slot.guest_timer_deadline_ns)
    }

    /// Sends the guest `EV_TIMER` if its time has come. Otherwise sets the timer of `core` for it.
    fn service_timer(&mut self, machine: &Machine, core: &mut Core) {
        let Some(at_ns) = self.timer_ns() else {
            return;
        };
        let now_ns = machine.now_ns();
        if at_ns <= now_ns {
            handle_set_timer(self.scheduler, self.partition, self.shared, now_ns, at_ns)
                .expect("IT02: expire the timer of a registered vCPU");
        } else {
            core.arm_timer(machine, now_ns, at_ns);
        }
    }

    /// Lets the guest continue after its hypercall.
    fn finish_hypercall(&mut self, exit: &CapturedUserExit, result: HypercallResult) {
        self.gprs = exit.gprs;
        self.gprs.rip = exit.gprs.rcx;
        self.gprs.rflags = sanitize_sysret_rflags(exit.gprs.r11);
        self.gprs.rax = result.rax;
        self.gprs.rdx = result.rdx;
        self.gprs.rsi = result.rsi;
        self.gprs.rdi = result.rdi;
        self.gprs.r8 = 0;
        self.gprs.r9 = 0;
        self.gprs.r10 = 0;
    }
}

/// Hands a vCPU to the core that runs it.
struct VcpuSlot {
    /// Whether someone has started the vCPU.
    is_started: AtomicBool,
    /// Whether the core can take it.
    is_ready: AtomicBool,
    vcpu: UnsafeCell<Option<Vcpu>>,
}

// SAFETY: one core puts the vCPU in, and then another takes it out. `is_started` makes sure that
// there is just one, and `is_ready` that the other waits for it.
unsafe impl Sync for VcpuSlot {}

impl VcpuSlot {
    const fn new() -> Self {
        Self {
            is_started: AtomicBool::new(false),
            is_ready: AtomicBool::new(false),
            vcpu: UnsafeCell::new(None),
        }
    }

    /// Puts in what `make` returns, and returns `false` if that has been done before.
    fn start(&self, make: impl FnOnce() -> Vcpu) -> bool {
        if self.is_started.swap(true, Ordering::Relaxed) {
            return false;
        }
        // SAFETY: only one core gets here, once, and the other still waits for `is_ready`.
        unsafe { *self.vcpu.get() = Some(make()) };
        self.is_ready.store(true, Ordering::Release);
        true
    }

    /// Takes out the vCPU, or returns `None` if it isn't there yet.
    ///
    /// # Safety
    ///
    /// Only the core of the vCPU can call this.
    unsafe fn take(&self) -> Option<Vcpu> {
        if !self.is_ready.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: after `is_ready`, only this core uses it.
        unsafe { (*self.vcpu.get()).take() }
    }
}

fn local_apic() -> Lapic {
    // SAFETY: each `hv_cr3[c]` maps the xAPIC page at its usual address.
    unsafe { Lapic::from_mmio_base(LAPIC_DEFAULT_BASE) }
}

/// Handles the timer and the interrupts from other cores.
///
/// It stops the guest that runs, and then [`run_vcpus`] looks at what has happened.
fn on_interrupt(vector: u8, frame: &ExceptionFrame, _gprs: &SavedExceptionGprs) -> bool {
    if vector == LAPIC_TIMER_VECTOR {
        // SAFETY: interrupts only come in on `hv_cr3[c]` or on tables that share its entry area.
        let core = unsafe { current_core_id() }.expect("IT02: core ID");
        IT02_TIMER_FIRED[core].store(true, Ordering::Relaxed);
    }
    local_apic().send_eoi();
    frame.from_user == 1
}

/// Interrupts the core of a partition for a doorbell or an event.
struct Ipi<'a>(&'a Machine);

impl DoorbellIpiSender for Ipi<'_> {
    fn send_doorbell_ipi(&mut self, worker_core_id: u16) -> Result<(), DmaNotifyError> {
        // The doorbell is already among the pending events of Partition 0. The fence makes sure
        // that either this core sees its mark, or it sees the doorbell before it halts.
        fence(Ordering::SeqCst);
        if self.0.parallel && IT02_ACTIVE_USERS.is_halted(0, 0) {
            self.0.send_ipi(worker_core_id, DOORBELL_IPI_VECTOR)?;
        }
        Ok(())
    }
}

impl EventIpiSender for Ipi<'_> {
    fn send_event_ipi(&mut self, target_core_id: u16) -> Result<(), P0GateError> {
        if self.0.parallel {
            self.0
                .send_ipi(target_core_id, EVENT_INJECT_IPI_VECTOR)
                .map_err(|_| P0GateError::InvalidTargetCore {
                    core_id: target_core_id,
                })?;
        }
        Ok(())
    }
}

/// [`Vcpu::service_timer`] sets the timer instead.
struct NoTimer;
impl QuantumTimerBackend for NoTimer {
    fn arm_deadline_ns(&mut self, _now_ns: u64, _deadline_ns: u64) -> Result<(), LapicError> {
        Ok(())
    }
    fn send_eoi(&mut self) {}
}

/// How long a vCPU waits in a loop before it halts. Halting and waking up again takes several
/// exits to the hypervisor below, which is more than most waits for Partition 0.
const SPIN_NS: u64 = 100_000;
/// How long Partition 0 halts at most, first and after many times without work. Its network
/// device sends no interrupts, so it has to look.
const MIN_P0_HALT_NS: u64 = 50_000;
const MAX_P0_HALT_SHIFT: u32 = 5;

/// Waits for an event of a vCPU that has nothing to do.
struct Wait<'a> {
    machine: &'a Machine,
    core: &'a mut Core,
    partition: u16,
    vcpu: u16,
    shared: &'a AtomicVcpuSharedState,
    /// When the wait must end.
    until_ns: Option<u64>,
    spins: bool,
}

fn has_event(partition: u16, shared: &AtomicVcpuSharedState) -> bool {
    (shared.load_pending_events(Ordering::Acquire) & valid_event_mask_for_partition(partition)) != 0
}

impl HaltCpuBackend for Wait<'_> {
    fn cli(&mut self) {}

    fn sti_hlt_cli(&mut self) {
        if !self.machine.parallel {
            return;
        }
        let start_ns = self.machine.now_ns();
        let mut now_ns = start_ns;
        loop {
            if has_event(self.partition, self.shared)
                || self.until_ns.is_some_and(|until| until <= now_ns)
            {
                return;
            }
            if !self.spins || now_ns.saturating_sub(start_ns) >= SPIN_NS {
                break;
            }
            core::hint::spin_loop();
            now_ns = self.machine.now_ns();
        }
        halt_until(
            self.until_ns,
            || self.machine.now_ns(),
            || has_event(self.partition, self.shared),
            |now_ns, at_ns| {
                self.core.arm_timer(self.machine, now_ns, at_ns);
                // Whoever sends an event first publishes it and then looks for the mark. With a
                // fence on both sides, either the sender sees the mark, or this core sees the
                // event.
                IT02_ACTIVE_USERS.mark_halted(self.partition, self.vcpu);
                fence(Ordering::SeqCst);
                if !has_event(self.partition, self.shared) {
                    // SAFETY: interrupts are off, and nothing here holds a lock.
                    unsafe { halt_until_interrupt() };
                }
                IT02_ACTIVE_USERS.clear_halted(self.partition, self.vcpu);
            },
        );
    }
}

// ---- Console sink ----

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
        }
        self.push_and_scan(bytes);
        Ok(())
    }
}

/// Prints `text`, which has whole lines, where the output of the guests has no unfinished line.
///
/// Partition 0 finishes its line on another core. If it takes long, or if there is just one core,
/// this doesn't wait.
#[cfg(feature = "lx32-build-guest")]
fn print_between_lines(text: core::fmt::Arguments<'_>) {
    // SAFETY: the boot core has filled this in before any guest runs.
    let machine = unsafe { (*IT02_MACHINE.0.get()).as_ref() };
    let give_up_ns = machine
        .filter(|machine| machine.parallel)
        .map(|machine| (machine, machine.now_ns() + 10_000_000));
    loop {
        let console = IT02_CONSOLE.lock();
        let waits = give_up_ns.is_some_and(|(machine, end_ns)| machine.now_ns() < end_ns);
        let between_lines = console.tail[..console.tail_len]
            .last()
            .is_none_or(|&b| b == b'\n');
        if between_lines || !waits {
            cvm_hv::serial::write_fmt(text);
            return;
        }
        drop(console);
        core::hint::spin_loop();
    }
}

fn align_up_2m(val: u64) -> u64 {
    (val + LARGE_PAGE_SIZE - 1) & !(LARGE_PAGE_SIZE - 1)
}

fn init_clean_xsave(slot: &XsaveBuf) -> &'static mut XsaveArea {
    const XSAVE_OFF_MXCSR: usize = 24;
    const XSAVE_OFF_MXCSR_MASK: usize = 28;
    const XSAVE_OFF_XSTATE_BV: usize = 512;
    // SAFETY: only the core that runs the vCPU or thread of this buffer uses it.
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

/// Runs the `IT02` first-boot sequence on core 0, and returns when the agent has finished.
///
/// `cores` are those that are online, in order. The agent gets a vCPU for each of them besides
/// core 0, or one that shares core 0 if there are no others.
pub fn run_first_boot(cores: &[&'static PerCoreState], boot_pdpt_hpa: u64, tsc_khz: u64) {
    let parallel = cores.len() > AGENT_CORE;
    let agent_vcpus = if parallel {
        cores.len() - AGENT_CORE
    } else {
        1
    };
    let p0_entry_area_hpa = cores[P0_CORE].entry_area_pdpt_hpa;
    let agent_entry_area_hpa =
        cores[if parallel { AGENT_CORE } else { P0_CORE }].entry_area_pdpt_hpa;
    cvm_hv::serial::write_str("cvm-hv: IT02 first boot starting\n");
    match (parallel, agent_vcpus) {
        (false, _) => {
            cvm_hv::serial::write_str("cvm-hv: IT02 Partition 0 and agent on core 0\n");
        }
        (true, 1) => {
            cvm_hv::serial::write_str("cvm-hv: IT02 Partition 0 on core 0, agent on core 1\n");
        }
        (true, vcpus) => cvm_hv::serial::write_fmt(format_args!(
            "cvm-hv: IT02 Partition 0 on core 0, agent on cores 1 to {vcpus}\n"
        )),
    }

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

    // SAFETY: core 0 owns these static slots exclusively during boot.
    let (map, bounce_svc, boot_info) = unsafe {
        (
            &mut *IT02_MAP.0.get(),
            &mut *IT02_BOUNCE_SVC.0.get(),
            &mut *IT02_BOOT_INFO.0.get(),
        )
    };
    let mut memory = IT02_MEMORY.lock();
    let Memory {
        space_set, pt_mem, ..
    } = &mut *memory;

    pt_mem.pool_base = pt_pool_hpa;
    map.hv_reserved = HpaRange::new(0x0020_0000, 0x0020_0000);
    map.swiotlb = HpaRange::new(swiotlb_hpa, IT02_SWIOTLB_LEN as u64);
    map.pt_pool = PtFramePool::new(HpaRange::new(pt_pool_hpa, IT02_PT_POOL_BYTES as u64));
    map.p0_worker_cores = [0; MAX_P0_WORKERS];
    map.p0_worker_count = 1;
    map.total_cores = (AGENT_CORE + agent_vcpus) as u16;
    map.partitions = [None; MAX_PARTITIONS];
    map.partition_count = 2;
    map.partitions[0] = Some(PartitionSlice {
        partition_id: 0,
        kind: PartitionKind::Partition0,
        hpa: HpaRange::new(p0_hpa, IT02_P0_RAM_LEN as u64),
        core_id: 0,
        vcpu_count: 1,
        p0_worker_id: 0,
        kernel_typed_len: 0,
        dma_offset: 0,
        pt_quota_frames: 2048,
    });
    map.partitions[1] = Some(PartitionSlice {
        partition_id: 1,
        kind: PartitionKind::Agent,
        hpa: HpaRange::new(agent_hpa, IT02_AGENT_RAM_LEN as u64),
        core_id: AGENT_CORE as u16,
        vcpu_count: agent_vcpus as u16,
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
    boot_info.extra_vcpus = agent_vcpus as u32 - 1;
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
        .init_partition0(pt_mem, map, &[p0_entry_area_hpa], p0_prot)
        .expect("IT02: init_partition0");
    space_set
        .init_agent(pt_mem, map, 1, agent_entry_area_hpa, |gpa| {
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
    // The kernel's memory stays as it is from here on.
    for ((kernel_root, user_root), core) in
        (IT02_KERNEL_ROOTS.iter().zip(&IT02_USER_ROOTS)).zip(cores)
    {
        kernel_root.link_entry_area(core.entry_area_pdpt_hpa);
        kernel_root.copy_guest_half(pt_mem.table(agent_root.root_hpa));
        user_root.link_entry_area(core.entry_area_pdpt_hpa);
    }
    drop(memory);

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
    // SAFETY: both shared state pages reside in zeroed, aligned RAM slots, and a page has space for
    // the states of all vCPUs.
    let p0_shared = unsafe { &*((p0_hpa + IT02_P0_SHARED_GPA) as *const AtomicVcpuSharedState) };
    let agent_states: [&AtomicVcpuSharedState; MAX_AGENT_VCPUS] = {
        let first = (agent_hpa + IT02_AGENT_SHARED_GPA) as *const AtomicVcpuSharedState;
        core::array::from_fn(|vcpu| unsafe { &*first.add(vcpu) })
    };
    p0_shared.reset_zeroed();

    let t0 = rdtsc();
    let pv_clock = PvClockParams::new(scale, t0, 1_000_000, 0).expect("IT02: PvClockParams");
    pv_clock
        .publish_to(p0_shared)
        .expect("IT02: publish P0 pv-clock");
    for shared in agent_states {
        shared.reset_zeroed();
        pv_clock
            .publish_to(shared)
            .expect("IT02: publish agent pv-clock");
    }

    let apic_timer_hz = local_apic()
        .measure_timer_hz(DCR_DIV_BY_16, LAPIC_TIMER_VECTOR, || {
            pv_clock.monotonic_ns_from_tsc(rdtsc()).unwrap_or(0)
        })
        .expect("IT02: LAPIC timer frequency");
    register_event_irq_handler(on_interrupt);

    let machine = Machine {
        map,
        cores: core::array::from_fn(|core| cores[core.min(cores.len() - 1)]),
        parallel,
        clock: pv_clock,
        apic_timer_hz,
        p0_hpa,
        p0_rodata_end,
        p0_shared,
        agent_hpa,
        agent_vcpus,
        agent_states,
    };
    // SAFETY: no other core looks at this before `IT02_READY` is set.
    let machine: &'static Machine = unsafe { (*IT02_MACHINE.0.get()).insert(machine) };

    let mut p0_gprs = SavedGprs::new_user_entry(
        p0_elf.entry_point(),
        IT02_P0_STACK_TOP - 8,
        RFLAGS_IF | RFLAGS_ALWAYS_1,
    );
    p0_gprs.rdi = IT02_P0_BOOT_INFO_GPA;
    let mut agent_gprs = SavedGprs::new_user_entry(
        agent_loaded.entry_point,
        IT02_AGENT_INITIAL_RSP,
        RFLAGS_IF | RFLAGS_ALWAYS_1,
    );
    agent_gprs.rdi = IT02_AGENT_BOOT_INFO_GPA;
    // SAFETY: this is the only vCPU of Partition 0.
    let p0 = unsafe { Vcpu::new(0, 0, P0_CORE, p0_root, p0_gprs, p0_shared) };
    // SAFETY: the slot takes only one vCPU 0.
    IT02_VCPUS[AGENT_CORE].start(|| unsafe { Vcpu::new_agent(machine, 0, agent_gprs) });
    // SAFETY: this is core 0.
    let mut core = unsafe { Core::new(P0_CORE, cores[P0_CORE]) };
    let mut devices = Devices {
        bounce: bounce_svc,
        bounce_mem,
        mmio: mmio_bus,
    };

    timing::start(if parallel { AGENT_CORE } else { P0_CORE }, tsc_khz);
    if parallel {
        IT02_READY.store(true, Ordering::Release);
        run_vcpus(machine, &mut core, &mut [p0], Some(&mut devices));
    } else {
        // SAFETY: this core runs the agent too.
        let agent = unsafe { IT02_VCPUS[AGENT_CORE].take() }.expect("IT02: started above");
        run_vcpus(machine, &mut core, &mut [p0, agent], Some(&mut devices));
    }
    timing::print();
    cvm_hv::serial::write_str("cvm-hv: IT02 first boot ok\n");
}

/// Runs the vCPU of a core that [`run_first_boot`] doesn't run on, once it has been started.
pub fn run_ap(state: &PerCoreState) -> ! {
    while !IT02_READY.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    let id = usize::from(state.core_id);
    // SAFETY: the boot core has set `IT02_READY`, and this is core `id`.
    let (machine, mut core) = unsafe { ((*IT02_MACHINE.0.get()).as_ref(), Core::new(id, state)) };
    let machine = machine.expect("IT02: the machine is set up");
    let vcpu = loop {
        // SAFETY: this is the core of this vCPU. Interrupts are off, and nothing here holds a
        // lock. The interrupt for a vCPU comes after the vCPU, and wakes up `hlt` even if it
        // arrives before that.
        unsafe {
            if let Some(vcpu) = IT02_VCPUS[id].take() {
                break vcpu;
            }
            halt_until_interrupt();
        }
    };
    run_vcpus(machine, &mut core, &mut [vcpu], None);
    cvm_hv::halt_loop()
}

/// Runs `vcpus` on this core until the agent has finished. Only the core of Partition 0 notices
/// that, because it prints the output of the agent.
///
/// If there are several, they take turns: the next one runs when one waits for an event or has
/// sent a doorbell, and after a number of calls.
fn run_vcpus(
    machine: &Machine,
    core: &mut Core,
    vcpus: &mut [Vcpu],
    mut devices: Option<&mut Devices>,
) {
    const MAX_SLICE_CALLS: usize = 32;
    let mut current = 0;
    let mut slice_calls = 0;
    loop {
        let vcpu = &mut vcpus[current];
        if core.take_timer_fired() {
            vcpu.service_timer(machine, core);
        }
        let yields = match run_vcpu(machine, core, vcpu, devices.as_deref_mut()) {
            Stop::Call(call) => {
                slice_calls += 1;
                call == HvCallNumber::PollOrHalt.as_u64()
                    || call == HvCallNumber::DmaNotify.as_u64()
                    || slice_calls >= MAX_SLICE_CALLS
            }
            Stop::Interrupt => true,
            Stop::Finished => return,
        };
        if yields && vcpus.len() > 1 {
            slice_calls = 0;
            current = (current + 1) % vcpus.len();
            vcpus[current].service_timer(machine, core);
        }
    }
}

/// Why [`run_vcpu`] returned.
enum Stop {
    /// The guest made the hypercall with this number.
    Call(u64),
    Interrupt,
    /// The console shows that the agent has finished.
    Finished,
}

/// Runs `vcpu` until its next hypercall, and handles that, or until an interrupt.
fn run_vcpu(
    machine: &Machine,
    core: &mut Core,
    vcpu: &mut Vcpu,
    devices: Option<&mut Devices>,
) -> Stop {
    let bucket = if vcpu.is_agent() {
        timing::Bucket::Kernel
    } else {
        timing::Bucket::P0
    };
    timing::switch_to(core.id, bucket);
    // SAFETY: this core runs on its `hv_cr3[c]` with IF=0 and HV04/HV06/HV07/HV14 installed.
    let exit = unsafe {
        execute_user_asid_via_trampoline(
            vcpu.root,
            &vcpu.gprs,
            &vcpu.segs,
            vcpu.xsave,
            vcpu.out_xsave,
            &XSAVE_CONFIG,
        )
    }
    .expect("IT02: execute_user_asid_via_trampoline failed");
    let is_syscall = exit.reason == UserExitReason::Syscall;
    if vcpu.is_agent() {
        let runs_user = is_syscall && exit.gprs.rax == HvCallNumber::RunUserAsid.as_u64();
        let bucket = if runs_user {
            timing::Bucket::HvRunUser
        } else {
            timing::Bucket::HvAgent
        };
        timing::switch_to(core.id, bucket);
    }
    core::mem::swap(&mut vcpu.xsave, &mut vcpu.out_xsave);
    vcpu.segs = exit.segments;

    match exit.reason {
        UserExitReason::Syscall => {
            let result = hypercall(machine, core, vcpu, devices, &exit.gprs);
            vcpu.finish_hypercall(&exit, result);
            if !vcpu.is_agent() && IT02_CONSOLE.lock().is_complete() {
                return Stop::Finished;
            }
            Stop::Call(exit.gprs.rax)
        }
        UserExitReason::PendingEvent => {
            vcpu.gprs = exit.gprs;
            Stop::Interrupt
        }
        other => panic!(
            "IT02: unexpected exit in partition {}: {other:?} vec={} cr2={:#x} err={:#x} rip={:#x}",
            vcpu.partition, exit.frame.vector, exit.frame.cr2, exit.frame.error_code, exit.gprs.rip
        ),
    }
}

/// Handles the hypercall that `vcpu` made with the registers `gprs`.
fn hypercall(
    machine: &Machine,
    core: &mut Core,
    vcpu: &mut Vcpu,
    devices: Option<&mut Devices>,
    gprs: &SavedGprs,
) -> HypercallResult {
    let regs = HypercallRegs {
        rax: gprs.rax,
        rdi: gprs.rdi,
        rsi: gprs.rsi,
        rdx: gprs.rdx,
        r10: gprs.r10,
        rcx: gprs.rcx,
        r11: gprs.r11,
        r8: gprs.r8,
        r9: gprs.r9,
    };
    if check_caller_permission(vcpu.partition, regs.rax).is_err() {
        return HypercallResult::status(HvStatus::Eperm);
    }
    if !vcpu.is_agent()
        && regs.rax != HvCallNumber::SetTimer.as_u64()
        && regs.rax != HvCallNumber::PollOrHalt.as_u64()
    {
        let devices = devices.expect("IT02: Partition 0 runs on the core with the devices");
        return p0_call(machine, vcpu, devices, &regs);
    }
    if regs.rax == HvCallNumber::RunUserAsid.as_u64() {
        return run_user(machine, core, vcpu, regs);
    }
    if regs.rax == HvCallNumber::PollOrHalt.as_u64() {
        return wait(machine, core, vcpu, devices, &regs);
    }
    let call_nr = match HvCallNumber::try_from(regs.rax) {
        Ok(nr) => nr,
        Err(_) => return HypercallResult::status(HvStatus::Enosys),
    };
    if call_nr == HvCallNumber::SetTimer {
        // Doesn't halt, so this needs no other backend than `NoTimer`.
        let mut halt = NeverHalts;
        let res = dispatch_timer_or_halt_call(
            vcpu.scheduler,
            vcpu.partition,
            vcpu.shared,
            &regs,
            &mut || machine.now_ns(),
            &mut NoTimer,
            &mut halt,
        );
        vcpu.service_timer(machine, core);
        return res.unwrap_or(HypercallResult::status(HvStatus::Enosys));
    }
    let call = match HvCall::from_raw_regs(regs.as_raw_args()) {
        Ok(call) => call,
        Err(status) => return HypercallResult::status(status),
    };
    match call {
        HvCall::DmaNotify { .. } => dispatch_dma_notify_call(
            machine.map,
            &IT02_DOORBELLS,
            &[machine.p0_shared],
            vcpu.partition,
            &regs,
            &mut Ipi(machine),
        )
        .unwrap_or(HypercallResult::status(HvStatus::Enosys)),
        HvCall::SnapCommitAck { ack_dma_off } => HypercallResult::status(
            match handle_snap_commit_ack(
                machine.map,
                vcpu.partition,
                ack_dma_off,
                &machine.agent_dma(),
                &IT02_ACK_QUEUES,
                &[machine.p0_shared],
                &mut Ipi(machine),
            ) {
                Ok(_) => HvStatus::Ok,
                Err(err) => err.into(),
            },
        ),
        HvCall::StartVcpu {
            vcpu: index,
            entry,
            stack,
            arg,
        } => HypercallResult::status(start_vcpu(machine, index, entry, stack, arg)),
        HvCall::InterruptVcpu { vcpu: index } => HypercallResult::status(
            handle_interrupt_vcpu(
                machine.map,
                vcpu.partition,
                vcpu.core,
                index,
                machine.agent_shared(),
                &IT02_ACTIVE_USERS,
                &mut Ipi(machine),
            )
            .err()
            .unwrap_or(HvStatus::Ok),
        ),
        HvCall::MmuMap { asid, .. }
        | HvCall::MmuUnmap { asid, .. }
        | HvCall::MmuBatch { asid, .. } => {
            let Memory {
                space_set, pt_mem, ..
            } = &mut *IT02_MEMORY.lock();
            let result = dispatch_mmu_call(
                space_set,
                pt_mem,
                &mut machine.agent_dma(),
                &mut It02Tlb {
                    hv_cr3: core.hv_cr3,
                },
                vcpu.partition,
                &call,
            );
            pt_mem.flush_other_cores(machine, core.id, vcpu.partition, asid);
            result.unwrap_or(HypercallResult::status(HvStatus::Enosys))
        }
        _ => HypercallResult::status(HvStatus::Enosys),
    }
}

/// Handles `StartVcpu`.
fn start_vcpu(machine: &Machine, index: u16, entry: u64, stack: u64, arg: u64) -> HvStatus {
    let index = usize::from(index);
    if index >= machine.agent_vcpus || !is_canonical_user_va(entry) || !is_canonical_user_va(stack)
    {
        return HvStatus::Einval;
    }
    let mut gprs = SavedGprs::new_user_entry(entry, stack, RFLAGS_IF | RFLAGS_ALWAYS_1);
    gprs.rdi = arg;
    let core = AGENT_CORE + index;
    // SAFETY: the slot takes only one vCPU with this number.
    if !IT02_VCPUS[core].start(|| unsafe { Vcpu::new_agent(machine, index, gprs) }) {
        return HvStatus::Ebusy;
    }
    machine.interrupt(core);
    HvStatus::Ok
}

/// Handles `PollOrHalt`.
fn wait(
    machine: &Machine,
    core: &mut Core,
    vcpu: &mut Vcpu,
    devices: Option<&mut Devices>,
    regs: &HypercallRegs,
) -> HypercallResult {
    let core_id = core.id;
    let mut until_ns = vcpu.timer_ns();
    let mut spins = true;
    if vcpu.is_agent() {
        timing::agent_halts(core.id);
        if machine.parallel {
            timing::switch_to(core.id, timing::Bucket::P0);
        }
    } else {
        // The disk sends no interrupts either, and it is fast.
        let waits_for_disk = devices.is_some_and(|d| d.bounce.device_in_flight_count(0) > 0);
        let halt_ns = if waits_for_disk {
            0
        } else {
            MIN_P0_HALT_NS << vcpu.idle_halts.min(MAX_P0_HALT_SHIFT)
        };
        let end_ns = machine.now_ns().saturating_add(halt_ns);
        until_ns = Some(until_ns.map_or(end_ns, |at_ns| at_ns.min(end_ns)));
        spins = vcpu.idle_halts == 0;
        vcpu.idle_halts = vcpu.idle_halts.saturating_add(1);
    }
    let result = dispatch_timer_or_halt_call(
        vcpu.scheduler,
        vcpu.partition,
        vcpu.shared,
        regs,
        &mut || machine.now_ns(),
        &mut NoTimer,
        &mut Wait {
            machine,
            core,
            partition: vcpu.partition,
            vcpu: vcpu.index,
            shared: vcpu.shared,
            until_ns,
            spins,
        },
    );
    if vcpu.is_agent() && machine.parallel {
        timing::switch_to(core_id, timing::Bucket::HvAgent);
    }
    result.unwrap_or(HypercallResult::status(HvStatus::Enosys))
}

/// For calls that don't halt.
struct NeverHalts;
impl HaltCpuBackend for NeverHalts {
    fn cli(&mut self) {}
    fn sti_hlt_cli(&mut self) {}
}

/// Handles the calls that only Partition 0 can make.
fn p0_call(
    machine: &Machine,
    vcpu: &mut Vcpu,
    devices: &mut Devices,
    regs: &HypercallRegs,
) -> HypercallResult {
    let mut console = IT02_CONSOLE.lock();
    let mut p0_mem = machine.p0_mem();
    let mut ext = BounceIoBusExtHandler::new(
        devices.bounce,
        machine.map,
        &mut p0_mem,
        &mut devices.bounce_mem,
        &mut devices.mmio,
    );
    let result = dispatch_p0_call(
        machine.map,
        vcpu.partition,
        vcpu.core,
        0,
        machine.p0_rodata_end,
        regs,
        &[&[], machine.agent_shared()],
        None,
        &IT02_ACTIVE_USERS,
        &IT02_ACK_QUEUES,
        &mut machine.p0_mem(),
        &mut Ipi(machine),
        &mut ext,
        &mut *console,
    );
    let found_nothing = matches!(
        P0CallNumber::try_from(regs.rax),
        Ok(P0CallNumber::BounceIoPoll | P0CallNumber::PollSnapCommitAcks)
    ) && result.rdx == 0;
    if !found_nothing {
        vcpu.idle_halts = 0;
    }
    result
}

/// Handles `RunUserAsid`, and the calls that read or write the `XSAVE` state of a thread.
fn run_user(
    machine: &Machine,
    core: &mut Core,
    vcpu: &mut Vcpu,
    mut regs: HypercallRegs,
) -> HypercallResult {
    match RunUserXsaveTag::decode_update(
        regs.rax, regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9,
    ) {
        Err(status) => return HypercallResult::status(status),
        Ok(Some(tag)) => {
            let result = clone_and_free_user_xsave(&mut IT02_MEMORY.lock().user_xsave, &tag);
            return HypercallResult::status(result.err().unwrap_or(HvStatus::Ok));
        }
        Ok(None) => {}
    }
    match RunUserXsaveSyncOp::decode_regs(
        regs.rax, regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9,
    ) {
        Err(status) => return HypercallResult::status(status),
        Ok(Some((op, buf_gpa))) => {
            return HypercallResult::status(sync_user_xsave(machine, vcpu, op, buf_gpa))
        }
        Ok(None) => {}
    }
    let tag = match RunUserXsaveTag::decode_r10_r8_r9(regs.r10, regs.r8, regs.r9) {
        Ok(tag) => tag,
        Err(status) => return HypercallResult::status(status),
    };
    regs.r10 = 0;
    regs.r8 = 0;
    regs.r9 = 0;
    let (asid, regs_gpa) = match HvCall::from_raw_regs(regs.as_raw_args()) {
        Ok(HvCall::RunUserAsid { asid, regs_gpa }) => (asid, regs_gpa),
        Ok(_) => return HypercallResult::status(HvStatus::Einval),
        Err(status) => return HypercallResult::status(status),
    };

    let slot = take_user_xsave(&mut IT02_MEMORY.lock().user_xsave, &tag);
    let result = match slot {
        Err(status) => Err(status),
        Ok(None) => {
            let xsave = init_clean_xsave(core.no_slot_xsave);
            run_user_asid(machine, core, vcpu, asid, regs_gpa, xsave)
        }
        Ok(Some(slot)) => {
            // SAFETY: the buffer was filled in when it was allocated, reset or cloned. It is
            // marked as in use, so no other core touches it until the mark is gone.
            let xsave = unsafe { (*IT02_USER_XSAVE_SLOTS[slot].0.get()).assume_init_mut() };
            let result = run_user_asid(machine, core, vcpu, asid, regs_gpa, xsave);
            IT02_USER_XSAVE_IN_USE[slot].store(false, Ordering::Release);
            result
        }
    };
    run_user_result_to_hypercall(result)
}

/// Runs user code of the agent until it needs the guest kernel, or there is an event for it.
fn run_user_asid(
    machine: &Machine,
    core: &mut Core,
    vcpu: &mut Vcpu,
    asid: u16,
    regs_gpa: u64,
    xsave: &mut XsaveArea,
) -> Result<UserExitInfo, HvStatus> {
    loop {
        let root = {
            let memory = IT02_MEMORY.lock();
            let root = resolve_user_root(
                &memory.space_set,
                machine.map,
                vcpu.partition,
                asid,
                regs_gpa,
            )?;
            let core_root = &IT02_USER_ROOTS[core.id];
            core_root.copy_guest_half(memory.pt_mem.table(root.root_hpa));
            IT02_USER_CORES.enter(core.id, vcpu.partition, asid);
            AsidRoot {
                root_hpa: core_root.hpa(),
                ..root
            }
        };
        let result = run_unless_event_pending(
            &IT02_ACTIVE_USERS,
            vcpu.core,
            vcpu.partition,
            vcpu.shared,
            || {
                let mut backend = It02UserRun {
                    machine,
                    core,
                    shared: vcpu.shared,
                };
                run_user_root(&mut backend, root, regs_gpa, xsave, &XSAVE_CONFIG)
            },
        );
        IT02_USER_CORES.leave(core.id);
        // If the timer has stopped the user code, its event has to be there when the guest looks.
        if core.take_timer_fired() {
            vcpu.service_timer(machine, core);
        }
        let was_interrupted =
            result.is_ok_and(|exit| exit.reason == UserExitReason::PendingEvent as u32);
        let has_event = has_unmasked_pending_event(
            vcpu.shared.load_pending_events(Ordering::Acquire),
            u32::from(vcpu.shared.load_evt_masked()),
        );
        // Other cores also interrupt this one when they change page tables. The guest doesn't need
        // to know that.
        if !machine.parallel || !was_interrupted || has_event {
            return result;
        }
    }
}

/// Copies and frees `XSAVE` states as `tag` says. No core can run one of the threads meanwhile.
fn clone_and_free_user_xsave(
    table: &mut UserXsaveSlotTable<IT02_USER_XSAVE_SLOT_COUNT>,
    tag: &RunUserXsaveTag,
) -> Result<(), HvStatus> {
    let in_use = |ctx_id| {
        let slot = table.slot_of(ctx_id);
        slot.is_some_and(|slot| IT02_USER_XSAVE_IN_USE[slot].load(Ordering::Acquire))
    };
    let (_, _, clone_pair) = tag.encode_r10_r8_r9();
    let others = [clone_pair >> 32, clone_pair & 0xFFFF_FFFF, tag.free_ctx_id];
    if in_use(tag.ctx_id) || others.into_iter().any(in_use) {
        return Err(HvStatus::Ebusy);
    }
    let has_slot = table.clone_and_free(tag.free_ctx_id, clone_pair, |parent, child| {
        // SAFETY: two different buffers, which no core uses. The one of `parent` was filled in
        // when it was allocated or reset.
        unsafe {
            let src = (*IT02_USER_XSAVE_SLOTS[parent].0.get()).as_ptr();
            let dst = (*IT02_USER_XSAVE_SLOTS[child].0.get()).as_mut_ptr();
            core::ptr::copy_nonoverlapping(src, dst, 1);
        }
    });
    if has_slot {
        Ok(())
    } else {
        Err(HvStatus::Enomem)
    }
}

/// Does what `tag` says, and returns the slot with the state of its thread, marked as in use. The
/// thread has none if it has no ID.
fn take_user_xsave(
    table: &mut UserXsaveSlotTable<IT02_USER_XSAVE_SLOT_COUNT>,
    tag: &RunUserXsaveTag,
) -> Result<Option<usize>, HvStatus> {
    clone_and_free_user_xsave(table, tag)?;
    if tag.ctx_id == 0 {
        return Ok(None);
    }
    let (slot, needs_init) = table
        .select_or_alloc(tag.ctx_id, tag.reset)
        .ok_or(HvStatus::Enomem)?;
    if needs_init {
        init_clean_xsave(&IT02_USER_XSAVE_SLOTS[slot]);
    }
    IT02_USER_XSAVE_IN_USE[slot].store(true, Ordering::Relaxed);
    Ok(Some(slot))
}

/// Copies the `XSAVE` state of a stopped thread from or to the kernel memory of the agent.
fn sync_user_xsave(
    machine: &Machine,
    vcpu: &Vcpu,
    op: RunUserXsaveSyncOp,
    buf_gpa: u64,
) -> HvStatus {
    if let Err(status) = xsave_sync_caller_allowed(vcpu.partition) {
        return status;
    }
    let in_kernel_memory = buf_gpa
        .checked_add(XSAVE_SYNC_BYTES as u64)
        .is_some_and(|end| end <= IT02_AGENT_KERNEL_LEN);
    if !in_kernel_memory {
        return HvStatus::Einval;
    }
    let mut memory = IT02_MEMORY.lock();
    let (RunUserXsaveSyncOp::Read { ctx_id } | RunUserXsaveSyncOp::Write { ctx_id }) = op;
    let slot = memory.user_xsave.slot_of(ctx_id);
    if slot.is_some_and(|slot| IT02_USER_XSAVE_IN_USE[slot].load(Ordering::Acquire)) {
        return HvStatus::Ebusy;
    }
    match op {
        RunUserXsaveSyncOp::Read { .. } => {
            let mut bytes = [0u8; XSAVE_SYNC_BYTES];
            memory
                .user_xsave
                .read_sync_bytes(ctx_id, &mut bytes, |slot, dst| {
                    // SAFETY: filled in when it was allocated, and no core uses it now.
                    let src = unsafe { (*IT02_USER_XSAVE_SLOTS[slot].0.get()).assume_init_ref() };
                    dst.copy_from_slice(&src.as_bytes()[..XSAVE_SYNC_BYTES]);
                });
            // SAFETY: checked above that the range is in the kernel memory of the agent.
            unsafe {
                write_shared(machine.agent_ram().add(buf_gpa as usize), &bytes);
            }
            HvStatus::Ok
        }
        RunUserXsaveSyncOp::Write { .. } => {
            let mut staged = XsaveArea::new_clean();
            // SAFETY: checked above that the range is in the kernel memory of the agent.
            unsafe {
                read_shared(
                    machine.agent_ram().add(buf_gpa as usize),
                    &mut staged.as_bytes_mut()[..XSAVE_SYNC_BYTES],
                );
            }
            // `XRSTOR` must never fault in the hypervisor.
            if staged.validate(&XSAVE_CONFIG).is_err() {
                return HvStatus::Einval;
            }
            let Some((slot, _)) = memory.user_xsave.select_or_alloc(ctx_id, false) else {
                return HvStatus::Enomem;
            };
            // SAFETY: no core uses it now.
            unsafe { (*IT02_USER_XSAVE_SLOTS[slot].0.get()).write(staged) };
            HvStatus::Ok
        }
    }
}
