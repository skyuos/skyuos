//! Ring 0 / VMPL0 micro-hypervisor enforcing partition isolation and scheduling.

#![no_std]

pub mod address_space;
pub mod bounce_io;
pub mod context_switch;
pub mod core_root;
pub mod dma_notify;
pub mod elf_loader;
pub mod entry_area;
pub mod events_timer;
pub mod exceptions;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod gdt_idt;
pub mod iommu;
pub mod lapic;
pub mod measured_p0;
pub mod mmu_batch;
pub mod mmu_map;
pub mod p0_gate;
pub mod page_table;
pub mod partition_lifecycle;
pub mod partition_map;
pub mod run_user;
pub mod scheduler;
pub mod serial;
#[path = "../../ostd-hv/src/shared_copy.rs"]
pub mod shared_copy;
pub mod shootdown;
pub mod smp;
#[cfg(feature = "tee")]
pub mod snp;
#[cfg(feature = "tee")]
pub mod snp_attestation;
pub mod spin_lock;
pub mod syscall;
pub mod tdx;
pub mod tdx_report;
#[cfg(any(kani, test))]
mod tee_kani;
pub mod time_split;
pub mod uefi_acpi;

pub use address_space::{
    p0_dma_window_va, split_code_data_prot, verify_partition_isolation, verify_root_isolation,
    verify_static_root_isolation, AddressSpaceError, AddressSpaceSet, AsidRoot, IsolationError,
    KernelTypedProtLayout, P0ProtLayout, PartitionAddressSpace, StaticRootExpectation,
    USER_ASID_SLOTS, USER_PML4_ENTRIES,
};
pub use bounce_io::{
    collect_forbidden_mmio_ranges, decode_bounce_desc_le, discover_virtio_pci_device,
    discover_virtio_pci_device_for_map, encode_blk_req_header_le, encode_bounce_comp_le,
    encode_bounce_desc_le, init_virtio_mmio_device, init_virtio_pci_device,
    is_hpa_range_in_swiotlb, is_range_disjoint_from_private_regions,
    negotiate_upstream_blk_features, negotiate_upstream_net_features, probe_virtio_mmio_device,
    swiotlb_contains_pfn, validate_p0_bounce_buffer, verify_swiotlb_disjoint, BounceArena,
    BounceDirection, BounceExtent, BounceIoBusExtHandler, BounceIoError, BounceIoExtHandler,
    BounceIoService, BounceMem, BounceSlotState, BounceSubmission, DiscoveredVirtioDevice,
    DiscoveredVirtioTransport, InFlightBounceEntry, InitializedVirtioDevice, MmioBus, PciBarWindow,
    PciBdf, PciConfigSpace, SplitVirtqueue, SplitVirtqueueLayout, UpstreamDeviceEntry,
    UpstreamDeviceKind, UsedCompletion, VirtioDeviceTransport, VirtioNotifyWidth,
    VirtioPciCapRegion, VirtqSegment, BOUNCE_COMP_WIRE_LEN, BOUNCE_DESC_WIRE_LEN,
    MAX_BOUNCE_COMPLETIONS, MAX_BOUNCE_DEVICES, MAX_BOUNCE_EXTENTS, MAX_BOUNCE_SUBMIT_BATCH,
    MAX_BOUNCE_TRANSFER_LEN, MAX_IN_FLIGHT_BOUNCE, MAX_IN_FLIGHT_PER_DEVICE, MAX_PCI_CAPS_WALKED,
    MAX_VIRTQ_SIZE, PCI_CAP_ID_VENDOR_SPECIFIC, PCI_CAP_MIN_OFFSET, PCI_STATUS_CAP_LIST,
    SWIOTLB_BITMAP_WORDS, SWIOTLB_FRAME_SIZE, SWIOTLB_MAX_FRAMES, VIRTIO_BLK_F_CONFIG_WCE,
    VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_REQ_HDR_LEN, VIRTIO_BLK_SECTOR_SIZE, VIRTIO_BLK_S_IOERR,
    VIRTIO_BLK_S_OK, VIRTIO_BLK_S_UNINIT, VIRTIO_BLK_S_UNSUPP, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTIO_DEVICE_ID_BLK, VIRTIO_DEVICE_ID_NET, VIRTIO_F_ACCESS_PLATFORM,
    VIRTIO_F_VERSION_1, VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_MIN_WINDOW, VIRTIO_MMIO_REG_DEVICE_ID,
    VIRTIO_MMIO_REG_DEV_FEATURES, VIRTIO_MMIO_REG_DEV_FEATURES_SEL, VIRTIO_MMIO_REG_DRV_FEATURES,
    VIRTIO_MMIO_REG_DRV_FEATURES_SEL, VIRTIO_MMIO_REG_INTERRUPT_ACK,
    VIRTIO_MMIO_REG_INTERRUPT_STATUS, VIRTIO_MMIO_REG_MAGIC, VIRTIO_MMIO_REG_QUEUE_AVAIL_HIGH,
    VIRTIO_MMIO_REG_QUEUE_AVAIL_LOW, VIRTIO_MMIO_REG_QUEUE_DESC_HIGH,
    VIRTIO_MMIO_REG_QUEUE_DESC_LOW, VIRTIO_MMIO_REG_QUEUE_NOTIFY, VIRTIO_MMIO_REG_QUEUE_NUM,
    VIRTIO_MMIO_REG_QUEUE_NUM_MAX, VIRTIO_MMIO_REG_QUEUE_READY, VIRTIO_MMIO_REG_QUEUE_SEL,
    VIRTIO_MMIO_REG_QUEUE_USED_HIGH, VIRTIO_MMIO_REG_QUEUE_USED_LOW, VIRTIO_MMIO_REG_STATUS,
    VIRTIO_MMIO_REG_VENDOR_ID, VIRTIO_MMIO_REG_VERSION, VIRTIO_MMIO_VERSION_MODERN,
    VIRTIO_NET_F_CSUM, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_RX_QUEUE, VIRTIO_NET_TX_QUEUE,
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_COMMON_CFG_MIN_LEN, VIRTIO_PCI_COMMON_DF,
    VIRTIO_PCI_COMMON_DFSELECT, VIRTIO_PCI_COMMON_GF, VIRTIO_PCI_COMMON_GFSELECT,
    VIRTIO_PCI_COMMON_Q_AVAILHI, VIRTIO_PCI_COMMON_Q_AVAILLO, VIRTIO_PCI_COMMON_Q_DESCHI,
    VIRTIO_PCI_COMMON_Q_DESCLO, VIRTIO_PCI_COMMON_Q_ENABLE, VIRTIO_PCI_COMMON_Q_NOFF,
    VIRTIO_PCI_COMMON_Q_SELECT, VIRTIO_PCI_COMMON_Q_SIZE, VIRTIO_PCI_COMMON_Q_USEDHI,
    VIRTIO_PCI_COMMON_Q_USEDLO, VIRTIO_PCI_COMMON_STATUS, VIRTIO_PCI_DEV_BLK_MODERN,
    VIRTIO_PCI_DEV_MODERN_BASE, VIRTIO_PCI_DEV_NET_MODERN, VIRTIO_PCI_ISR_CFG_MIN_LEN,
    VIRTIO_PCI_NOTIFY_CFG_MIN_LEN, VIRTIO_PCI_VENDOR_ID, VIRTIO_STATUS_ACKNOWLEDGE,
    VIRTIO_STATUS_DEVICE_NEEDS_RESET, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK, VIRTIO_STATUS_RESET, VIRTQ_DESC_LEN,
    VIRTQ_USED_ELEM_LEN, VRING_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
pub use context_switch::{
    scrub_entry_and_ist_stacks, scrub_raw_region, scrub_slice_volatile, switch_partition_context,
    ContextSwitchBackends, ContextSwitchError, CoreEntryStacks, GprBackend, MsrBackend,
    PartitionContext, SavedGprs, SegmentBases, XsaveArea, XsaveBackend, XsaveConfig,
    IA32_FS_BASE_MSR, IA32_GS_BASE_MSR, IA32_KERNEL_GS_BASE_MSR,
};
pub use dma_notify::{
    agent_bit_for_partition, dispatch_dma_notify_call, encode_fixed_ipi_icr, handle_dma_notify,
    handle_dma_notify_with_valid_mask, resolve_dma_notify_route, ring_index_to_mask,
    send_fixed_ipi_with, validate_doorbell_ipi_vector, validate_queue_mask, DmaNotifyError,
    DmaNotifyOutcome, DmaNotifyRoute, DoorbellIpiSender, DrainedDoorbells, LapicDoorbellIpiSender,
    WorkerDoorbellSlot, WorkerDoorbellTable, DEFAULT_IPI_IDLE_SPINS, DMA_NOTIFY_VALID_QUEUE_MASK,
    DOORBELL_IPI_VECTOR, MAX_DOORBELL_RINGS,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use elf_loader::enter_cpl3;
pub use elf_loader::{
    build_cpl3_entry_frame, decode_boot_info_page, encode_boot_info_page, load_elf_image,
    stage_elf_into_ram, validate_elf64, Elf64Header, ElfError, LoadSegment, LoadedPartition,
    PartitionRam, ValidatedElf, MAX_LOAD_SEGMENTS,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use events_timer::arch::{detect_tsc_khz, rdtsc, HardwareHaltCpu};
pub use events_timer::{
    deliver_timer_tick_events, dispatch_timer_or_halt_call, handle_set_timer,
    handle_set_timer_with_backend, has_unmasked_pending_events, inject_guest_event,
    map_vcpu_shared_state_page, poll_or_halt_with_backend, tsc_khz_from_cpuid, tsc_khz_from_pit,
    valid_event_mask_for_partition, validate_vcpu_shared_state_gpa,
    verify_vcpu_shared_state_mapping, AtomicVcpuSharedState, EventsError, HaltCpuBackend,
    PitSample, PollOrHaltOutcome, PvClockParams, RawVcpuSharedState, SetTimerOutcome,
    SharedStateOps, TscScale, DEFAULT_FALLBACK_TSC_KHZ,
};
pub use iommu::*;
pub use lapic::*;
pub use measured_p0::{
    ct_eq_digest, load_partition0_image, load_partition_image_checked, sha256_digest,
    stage_partition0_image, MeasuredP0Descriptor, MeasuredP0Error, MeasuredRegion, P0ImageDigest,
    MEASURED_P0_SECTION, P0_IMAGE_DIGEST_LEN,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use measured_p0::{embedded_p0_bytes_from_linker, measured_p0_descriptor_from_linker};
pub use mmu_batch::{
    decode_mmu_op_words, mmu_batch, mmu_batch_progress, mmu_unmap, mmu_unmap_progress, DmaOpReader,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use mmu_map::HardwareInvpcid;
pub use mmu_map::{
    mmu_map, mmu_map_progress, validate_user_prot_bits, InvpcidDescriptor, InvpcidKind,
    TlbInvalidator, PCID_MASK,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use p0_gate::arch::{default_event_irq_handler, set_default_irq_lapic_base};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use p0_gate::send_event_ipi_via_lapic;
#[cfg(all(feature = "test-console", target_arch = "x86_64", target_os = "none"))]
pub use p0_gate::SerialConsoleSink;
pub use p0_gate::{
    check_caller_permission, dispatch_p0_call, dispatch_unified_hypercall,
    encode_snap_ack_notice_le, handle_inject_agent_event, handle_poll_snap_commit_acks,
    handle_snap_commit_ack, validate_event_ipi_vector, validate_snap_ack_dma_off,
    ActiveUserTracker, DmaArenaReader, EventIpiSender, InjectEventOutcome, LapicEventIpiSender,
    NoP0Extension, P0ExtensionHandler, P0GateError, P0MemIo, SnapAckQueue, SnapAckQueueTable,
    SnapCommitAckOutcome, UnifiedDispatchCtx, EVENT_INJECT_IPI_VECTOR, EVENT_IRQ_DOORBELL_STUB_VA,
    EVENT_IRQ_INJECT_STUB_VA, EVENT_IRQ_STUB_MAX_LEN, EVENT_IRQ_STUB_OFFSET, EVENT_IRQ_STUB_STRIDE,
    EVENT_IRQ_TIMER_STUB_VA, SNAP_ACK_NOTICE_LEN,
};
#[cfg(feature = "test-console")]
pub use p0_gate::{handle_console_write, ConsoleSink, MAX_CONSOLE_WRITE_LEN};
pub use page_table::*;
pub use partition_lifecycle::{
    check_p0_caller, decode_load_spec_le, encode_load_spec_le, validate_p0_read_buffer,
    validate_target_agent, BounceIoQuiesceAdapter, BounceQuiesceTracker, CoreTlbInvalidator,
    LifecycleError, LifecycleSlotState, LocalCoreTlbInvalidator, NoBounceActivity,
    PartitionBounceQuiesce, PartitionLifecycleExtHandler, PartitionLifecycleTable,
    PartitionSlotEntry, PartitionSlotMemory, ScrubOutcome, ScrubPhase, SlotLoadLayout,
    PARTITION_LOAD_SPEC_LEN, PARTITION_ZERO_ID,
};
pub use run_user::{
    decode_user_regs_le, encode_user_regs_le, has_unmasked_pending_event, run_user_asid,
    run_user_result_to_hypercall, validate_regs_gpa, validate_user_regs_frame, PerCoreGuardTable,
    RunUserResumeCtx, UserExitTrap, UserRunBackend, USER_REGS_ALIGN, USER_REGS_SIZE,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use scheduler::LapicQuantumTimer;
pub use scheduler::{
    deadline_delta_to_lapic_ticks, deadline_delta_to_lapic_ticks_clamped,
    effective_lapic_deadline_ns, evt_masked_from_shared, validate_lapic_timer_vector,
    CoreScheduler, PartitionRunState, PartitionSlot, QuantumTimerBackend, SchedulerError,
    TimerTickOutcome, MAX_CORE_PARTITIONS,
};
pub use smp::*;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use tdx::arch::{current_core_id_from_entry_area, is_tdx_guest, HardwareTdcallBackend};
pub use tdx::{
    accept_private_range, accept_private_range_strict, accept_private_range_with_policy,
    handle_ve_with_backend, has_shared_gpa_bit, install_ve_exception_hook, is_allowed_tdx_cpuid,
    is_allowed_tdx_io_port, is_allowed_tdx_msr, is_tdx_guest_with, is_valid_shared_gpa_bit,
    map_gpa_range, map_swiotlb_to_shared, reclaim_swiotlb_to_private, sanitize_vmcall_args,
    strip_shared_gpa_bit, td_ve_info_get, td_vmcall, td_vp_info, tdvmcall_get_info, tdx_boot_init,
    tdx_shared_gpa_bit, tdx_status_code, validate_map_gpa_request,
    validate_private_page_table_tree, validate_private_pte, validate_pte_shared_bit_policy,
    ve_exception_gprs_hook, ve_outcome_to_exception_action, AcceptStats, DenyAllMmioDecoder,
    MapGpaStats, MmioAccess, MmioAccessDecoder, MmioDstReg, TdVeInfo, TdVmCallInfo, TdVpInfo,
    TdcallArgs, TdcallBackend, TdxError, VeNestingGuard, VeNestingTracker, VeOutcome, VePolicy,
    DEFAULT_MAX_PT_SCAN_ENTRIES, MAX_ACCEPT_BUSY_RETRIES, MAX_MAP_GPA_RETRIES, MAX_X86_INSTR_LEN,
    MSR_IA32_APIC_BASE, MSR_IA32_TSC_DEADLINE, MSR_IA32_X2APIC_CUR_COUNT, MSR_IA32_X2APIC_DIV_CONF,
    MSR_IA32_X2APIC_EOI, MSR_IA32_X2APIC_ESR, MSR_IA32_X2APIC_ICR, MSR_IA32_X2APIC_ID,
    MSR_IA32_X2APIC_INIT_COUNT, MSR_IA32_X2APIC_LVT_TIMER, MSR_IA32_X2APIC_SIVR,
    MSR_IA32_X2APIC_TPR, MSR_IA32_X2APIC_VERSION, PAGES_PER_2M, TDG_MEM_PAGE_ACCEPT, TDG_MR_REPORT,
    TDG_VP_INFO, TDG_VP_VEINFO_GET, TDG_VP_VMCALL, TDVMCALL_ALLOWED_EXPOSE_MASK,
    TDVMCALL_GET_QUOTE, TDVMCALL_GET_TD_VM_CALL_INFO, TDVMCALL_IO_READ, TDVMCALL_IO_WRITE,
    TDVMCALL_MAP_GPA, TDVMCALL_MMIO_READ, TDVMCALL_MMIO_WRITE, TDVMCALL_REG_R10, TDVMCALL_REG_R11,
    TDVMCALL_REG_R12, TDVMCALL_REG_R13, TDVMCALL_REG_R14, TDVMCALL_REG_R15, TDVMCALL_REG_R8,
    TDVMCALL_REG_R9, TDVMCALL_REG_RBX, TDVMCALL_REG_RDI, TDVMCALL_REG_RDX, TDVMCALL_REG_RSI,
    TDVMCALL_STATUS_ALIGN_ERROR, TDVMCALL_STATUS_INVALID_OPERAND, TDVMCALL_STATUS_RETRY,
    TDVMCALL_STATUS_SUBFUNC_UNSUPPORTED, TDVMCALL_STATUS_SUCCESS, TDX_ATTR_DEBUG,
    TDX_ATTR_SEPT_VE_DISABLE, TDX_CPUID_EBX, TDX_CPUID_ECX, TDX_CPUID_EDX, TDX_CPUID_LEAF,
    TDX_GPAW_48, TDX_GPAW_52, TDX_HYPERCALL_STANDARD, TDX_OPERAND_BUSY, TDX_OPERAND_INVALID,
    TDX_PAGE_ALREADY_ACCEPTED, TDX_PAGE_LEVEL_2M, TDX_PAGE_LEVEL_4K, TDX_PAGE_SIZE_MISMATCH,
    TDX_STATUS_CODE_MASK, TDX_SUCCESS, VMX_EXIT_BASIC_REASON_MASK, VMX_EXIT_CPUID,
    VMX_EXIT_CR_ACCESS, VMX_EXIT_DR_ACCESS, VMX_EXIT_EPT_VIOLATION, VMX_EXIT_FAILED_VMENTRY_BIT,
    VMX_EXIT_HLT, VMX_EXIT_IO_INSTRUCTION, VMX_EXIT_MONITOR, VMX_EXIT_MSR_READ, VMX_EXIT_MSR_WRITE,
    VMX_EXIT_MWAIT, VMX_EXIT_VMCALL, VMX_EXIT_WBINVD,
};
pub use tdx_report::{
    check_partition0_only, compute_report_data, ct_eq_report_data, decode_attestation_req_le,
    encode_attestation_resp_header_le, handle_tdx_get_attestation_report, report_data_for_req,
    scrub_zeroize, sha512_digest, tdg_mr_report, tdx_get_quote, tdx_get_quote_with_sink,
    validate_private_tdcall_buffer, validate_swiotlb_quote_buffer, GetQuoteHeader,
    PrivateTdcallMem, QuoteBounceState, TdxReportConfig, TdxReportError, TdxReportExtHandler,
    ATTESTATION_REQ_LEN, ATTESTATION_RESP_HEADER_LEN, GET_QUOTE_ERROR, GET_QUOTE_HEADER_LEN,
    GET_QUOTE_HEADER_VERSION, GET_QUOTE_INVALID_PARAM, GET_QUOTE_IN_FLIGHT,
    GET_QUOTE_SERVICE_UNAVAILABLE, GET_QUOTE_SUCCESS, MAX_GET_QUOTE_BUF_LEN,
    MAX_GET_QUOTE_IN_FLIGHT_POLLS, MAX_GET_QUOTE_RETRIES, MAX_MR_REPORT_BUSY_RETRIES,
    MIN_GET_QUOTE_BUF_LEN, PARTITION0_ID, REPORT_DATA_ALIGN, REPORT_DATA_SIZE, TDREPORT_ALIGN,
    TDREPORT_REPORT_DATA_OFFSET, TDREPORT_SIZE, TDREPORT_SUBTYPE_STANDARD,
};
pub use uefi_acpi::{
    discover_acpi_tables, parse_dmar, parse_madt, parse_mcfg, parse_rsdp_with,
    parse_uefi_memory_map, uefi_mem_type, AcpiTableReader, AcpiTablesSummary,
    BareMetalPlatformInfo, BootPlatformSession, DiscardedBootPlatform, DmarDeviceScope, DmarDrhd,
    DmarPciPathHop, DmarRmrr, DmarSummary, MadtInterruptOverride, MadtIoApic, MadtLocalApic,
    MadtLocalX2Apic, MadtSummary, McfgEntry, McfgSummary, RootSdtKind, RsdpInfo, UefiAcpiError,
    UefiMemoryDescriptor, UefiMemoryMapSummary, ACPI_MADT_FLAG_PCAT_COMPAT,
    ACPI_MADT_TYPE_INT_SRC_OVERRIDE, ACPI_MADT_TYPE_IO_APIC, ACPI_MADT_TYPE_LAPIC_ADDR_OVERRIDE,
    ACPI_MADT_TYPE_LOCAL_X2APIC, DMAR_FLAG_DMA_CTRL_PLATFORM_OPT_IN, DMAR_FLAG_INTR_REMAP,
    DMAR_FLAG_X2APIC_OPT_OUT, DMAR_HEADER_LEN, DMAR_SCOPE_ACPI_NAMESPACE, DMAR_SCOPE_IOAPIC,
    DMAR_SCOPE_MSI_CAPABLE_HPET, DMAR_SCOPE_PCI_ENDPOINT, DMAR_SCOPE_PCI_SUB_HIERARCHY,
    DMAR_SIGNATURE, DMAR_STRUCT_TYPE_DRHD, DMAR_STRUCT_TYPE_RMRR, DRHD_FLAG_INCLUDE_PCI_ALL,
    DRHD_REGISTER_SIZE, ECAM_BYTES_PER_BUS, IVRS_SIGNATURE, MAX_ACPI_TABLE_LEN,
    MAX_DMAR_DEVICE_SCOPES, MAX_DMAR_DRHDS, MAX_DMAR_RMRRS, MAX_DMAR_SCOPE_PATH,
    MAX_INTERRUPT_OVERRIDES, MAX_IO_APICS, MAX_MADT_APICS, MAX_MCFG_ENTRIES, MAX_SDT_ENTRIES,
    MAX_UEFI_DESCRIPTOR_SIZE, MAX_UEFI_MMAP_ENTRIES, MCFG_ALLOC_ENTRY_LEN, MCFG_HEADER_LEN,
    MCFG_SIGNATURE, MIN_UEFI_DESCRIPTOR_SIZE, RSDP_ERROR_TAG, RSDP_V1_LEN, RSDP_V2_MAX_LEN,
    RSDP_V2_MIN_LEN, RSDT_SIGNATURE, UEFI_MEMORY_DESCRIPTOR_VERSION, UEFI_MMAP_ERROR_TAG,
    XSDT_SIGNATURE,
};

/// I/O port base for the primary PC serial console (COM1 / 16550 UART).
pub const COM1_PORT: u16 = 0x3F8;

/// I/O port for QEMU's `isa-debug-exit` device (`iobase=0xf4,iosize=0x04`).
pub const DEBUG_EXIT_PORT: u16 = 0xF4;

/// Guest exit status written to [`DEBUG_EXIT_PORT`] on clean completion.
///
/// QEMU reports `(EXIT_SUCCESS << 1) | 1 == 33`.
pub const EXIT_SUCCESS: u32 = 0x10;

/// Guest exit status written to [`DEBUG_EXIT_PORT`] on failure or panic.
///
/// QEMU reports `(EXIT_FAILURE << 1) | 1 == 35`.
pub const EXIT_FAILURE: u32 = 0x11;

/// Serial banner printed once 64-bit long-mode boot completes.
pub const BOOT_BANNER: &str = "cvm-hv: PVH boot ok (64-bit long mode)";

/// Serial banner printed once core 0's entry area, `hv_cr3[0]`, and GDT/IDT/TSS
/// are loaded and verified.
pub const ENTRY_AREA_BANNER: &str = "cvm-hv: entry area core 0 ok";

/// Serial banner printed once the `SYSCALL`/`SYSRETQ` trampoline and MSRs are
/// installed and verified on core 0.
pub const SYSCALL_BANNER: &str = "cvm-hv: syscall trampoline ok";

/// Serial banner printed once core 0's `nosmt` check, LAPIC SVR/timer config,
/// and `PerCoreState[0]` are initialized.
pub const SMP_BANNER: &str = "cvm-hv: smp core 0 ok";

/// Serial banner printed once Application Processor 1 completes bring-up and
/// publishes a distinct APIC ID.
pub const AP1_ONLINE_BANNER: &str = "cvm-hv: smp ap 1 online";

/// Serial banner printed once the bare-metal `HV14` `RunUserAsid` trampoline
/// completes live CPL3 `SYSCALL` and `#PF` round-trips back to `hv_cr3[0]`.
pub const RUN_USER_BANNER: &str = "cvm-hv: run_user_asid cpl3 ok";

/// Serial banner printed once `VcpuSharedState`, paravirtual TSC clock
/// parameters, `SetTimer`/`EV_TIMER`, and `PollOrHalt` pass boot smoke checks.
pub const EVENTS_TIMER_BANNER: &str = "cvm-hv: events/timer/pv-clock ok";

/// Serial banner printed once the Partition 0 call gate (`Eperm` check) and
/// live user-ASID unmasked event injection check pass on core 0.
pub const P0_GATE_BANNER: &str = "cvm-hv: p0 gate/event inject ok";

/// Serial banner printed once `L0_SWIOTLB` disjointness, bounce I/O submission
/// and copy isolation, non-P0 rejection, and confined split-virtqueue checks
/// pass on core 0.
pub const BOUNCE_IO_BANNER: &str = "cvm-hv: L0_SWIOTLB bounce io ok";

/// Serial banner printed once the `HV30` conformance guest passes the `FR02`
/// contract suite, all 8 agent hypercalls and error paths (including partial
/// progress, quota exhaustion, `RunUserAsid` `SYSCALL`/`#PF`/`PendingEvent`,
/// CPL3 RO-protect/unmap faults, and `SnapCommitAck` delivery to test
/// Partition 0), and Partition 0 `Eperm` rejection on `0x0100..=0x0106`.
///
/// The conformance harness uses test-local `SYSCALL` return glue around
/// `execute_user_asid_via_trampoline`, `CR3`-reload TLB invalidation, no-op
/// IPI/halt/quantum-timer backends, and a synthetic monotonic clock.
pub const HV30_CONFORMANCE_BANNER: &str = "cvm-hv: hv30 hypercall conformance ok";

/// Computes the host process exit code returned by QEMU's `isa-debug-exit`
/// device when the guest writes `status` to [`DEBUG_EXIT_PORT`].
#[must_use]
pub const fn qemu_exit_code_for_status(status: u32) -> u32 {
    (status << 1) | 1
}

/// Writes `val` to x86 I/O port `port` (8-bit).
///
/// # Safety
///
/// Caller must ensure `port` is a valid hardware or emulated I/O port and that
/// writing `val` preserves memory and machine safety.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) unsafe fn outb(port: u16, val: u8) {
    core::arch::asm!(
        "out dx, al",
        in("dx") port,
        in("al") val,
        options(nomem, nostack, preserves_flags),
    );
}

/// Reads an 8-bit value from x86 I/O port `port`.
///
/// # Safety
///
/// Caller must ensure `port` is a valid hardware or emulated I/O port whose
/// read has no unsound side effects.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    core::arch::asm!(
        "in al, dx",
        out("al") val,
        in("dx") port,
        options(nomem, nostack, preserves_flags),
    );
    val
}

/// Writes `val` to x86 I/O port `port` (32-bit).
///
/// # Safety
///
/// Caller must ensure `port` is a valid 32-bit hardware or emulated I/O port
/// and that writing `val` preserves memory and machine safety.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) unsafe fn outl(port: u16, val: u32) {
    core::arch::asm!(
        "out dx, eax",
        in("dx") port,
        in("eax") val,
        options(nomem, nostack, preserves_flags),
    );
}

/// Exits QEMU via `isa-debug-exit` with `status`, then halts forever if the
/// platform does not terminate.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn exit_qemu(status: u32) -> ! {
    // Safety: writing to QEMU's isa-debug-exit port terminates the VM cleanly
    // when configured; on other platforms we fall through to the halt loop.
    unsafe {
        outl(DEBUG_EXIT_PORT, status);
    }
    halt_loop()
}

/// Disables interrupts and halts the CPU indefinitely.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn halt_loop() -> ! {
    loop {
        // Safety: halting with interrupts disabled stops execution cleanly.
        unsafe {
            core::arch::asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_smoke() {}

    #[test]
    fn qemu_exit_codes_match_isa_debug_exit_encoding() {
        assert_eq!(COM1_PORT, 0x3F8);
        assert_eq!(DEBUG_EXIT_PORT, 0xF4);
        assert_eq!(qemu_exit_code_for_status(EXIT_SUCCESS), 33);
        assert_eq!(qemu_exit_code_for_status(EXIT_FAILURE), 35);
        assert_eq!(qemu_exit_code_for_status(0), 1);
    }

    #[test]
    fn boot_banner_matches_expected_string() {
        assert_eq!(BOOT_BANNER, "cvm-hv: PVH boot ok (64-bit long mode)");
    }
}
