//! Bare-metal PVH bootable `cvm-hv` binary.

#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]
#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_main)]

#[cfg(all(
    target_arch = "x86_64",
    target_os = "none",
    feature = "it02-first-boot"
))]
#[path = "../it02_runner.rs"]
mod it02;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[cfg_attr(feature = "it02-first-boot", allow(dead_code))]
mod boot {
    use core::arch::global_asm;
    use core::panic::PanicInfo;

    // Track linker.ld as a build input so edits trigger a rebuild and relink.
    const _: &str = include_str!("../../linker.ld");

    // Xen PVH ELF note (`XEN_ELFNOTE_PHYS32_ENTRY = 18`) plus the 32-bit
    // protected-mode to 64-bit long-mode trampoline.
    //
    // Entry invariants per the PVH boot protocol:
    // - 32-bit flat protected mode (CR0.PE = 1, CR0.PG = 0)
    // - EBX holds the physical address of `hvm_start_info`
    // - ESP is unspecified and must be initialized before any stack access
    // - Interrupts and direction flag are cleared (we enforce `cli; cld`)
    global_asm!(
        r#"
        .section .note.Xen, "a", @note
        .p2align 2
        .long 4                 // n_namesz = strlen("Xen") + 1
        .long 4                 // n_descsz = sizeof(u32)
        .long 18                // XEN_ELFNOTE_PHYS32_ENTRY
        .asciz "Xen"
        .p2align 2
        .long _start
        .p2align 2

        .section .rodata.boot, "a", @progbits
        .p2align 3
        boot_gdt:
            .quad 0x0000000000000000 // 0x00: null descriptor
            .quad 0x00af9a000000ffff // 0x08: 64-bit code (P=1, DPL=0, S=1, RX, L=1)
            .quad 0x00cf92000000ffff // 0x10: flat data  (P=1, DPL=0, S=1, RW)
        boot_gdt_end:

        boot_gdt_ptr:
            .word boot_gdt_end - boot_gdt - 1
            .long boot_gdt
            .long 0

        .section .text.boot, "ax", @progbits
        .code32
        .global _start
        _start:
            cli
            cld

            // Preserve PVH hvm_start_info pointer across `rep stosd`.
            mov esi, ebx

            // Zero .bss (includes __boot_pml4, __boot_pdpt, __boot_pd, and boot stack).
            lea edi, [__bss_start]
            lea ecx, [__bss_end]
            sub ecx, edi
            shr ecx, 2
            xor eax, eax
            rep stosd

            // PVH leaves ESP unspecified; establish the boot stack after clearing .bss
            // and strictly before the first push below.
            lea esp, [__boot_stack_top]

            // Identity-map the first 1 GiB using 512 x 2 MiB huge pages:
            //   PML4[0] -> PDPT (P | RW)
            //   PDPT[0] -> PD   (P | RW)
            //   PD[i]   -> i * 2 MiB (P | RW | PS)
            lea eax, [__boot_pdpt]
            or eax, 0x03
            mov dword ptr [__boot_pml4], eax

            lea eax, [__boot_pd]
            or eax, 0x03
            mov dword ptr [__boot_pdpt], eax

            lea edi, [__boot_pd]
            mov eax, 0x83
            mov ecx, 512
        1:
            mov dword ptr [edi], eax
            mov dword ptr [edi + 4], 0
            add eax, 0x00200000
            add edi, 8
            loop 1b

            // Load PML4 root.
            lea eax, [__boot_pml4]
            mov cr3, eax

            // Enable PAE (CR4.PAE = bit 5).
            mov eax, cr4
            or eax, (1 << 5)
            mov cr4, eax

            // Enable Long Mode (IA32_EFER.LME = bit 8).
            mov ecx, 0xC0000080
            rdmsr
            or eax, (1 << 8)
            wrmsr

            // Enable paging (CR0.PG = bit 31) and ensure protected mode (CR0.PE = bit 0).
            mov eax, cr0
            or eax, 0x80000001
            mov cr0, eax

            // Load 64-bit GDT and far-return into 64-bit code segment 0x08.
            lgdt [boot_gdt_ptr]
            push 0x08
            lea eax, [long_mode_start]
            push eax
            retf

        .code64
        long_mode_start:
            mov ax, 0x10
            mov ds, ax
            mov es, ax
            mov fs, ax
            mov gs, ax
            mov ss, ax

            // 16-byte aligned stack top before `call`.
            lea rsp, [__boot_stack_top]

            // First argument (rdi): zero-extended physical address of hvm_start_info.
            mov edi, esi
            call kmain64

        2:
            cli
            hlt
            jmp 2b

        // Temporary fault stub for HV04 before HV07 installs full IST handlers.
        // Exits QEMU with EXIT_FAILURE (status 35) rather than hanging.
        .global hv04_fault_stub
        hv04_fault_stub:
            cli
            mov dx, 0xF4
            mov eax, 0x11
            out dx, eax
        3:
            hlt
            jmp 3b

        // Real-mode (16 -> 32 -> 64) AP boot trampoline copied to physical 0x8000
        // (SIPI vector 0x08), reading its per-AP parameters from mailbox page 0x9000:
        //   +0x00: hv_cr3 (u64, must reside below 4 GiB)
        //   +0x08: stack_top (u64, 16-byte aligned)
        //   +0x10: entry_rip (u64, ap_entry64)
        //   +0x18: core_id (u64)
        .section .rodata.ap_trampoline, "a", @progbits
        .p2align 4
        .global ap_trampoline_start
        ap_trampoline_start:
        .code16
            cli
            cld
            xor ax, ax
            mov ds, ax
            mov es, ax
            mov ss, ax

            // data32 lgdt [0x8000 + (ap_gdt_ptr - ap_trampoline_start)]
            .byte 0x66, 0x0F, 0x01, 0x16
            .word 0x8000 + (ap_gdt_ptr - ap_trampoline_start)

            // Enable protected mode (CR0.PE = bit 0).
            mov eax, cr0
            or eax, 1
            mov cr0, eax

            // Far jump to 32-bit flat code segment 0x08 via m16:32 pointer.
            .byte 0x66, 0xFF, 0x2E
            .word 0x8000 + (ap_pm32_ptr - ap_trampoline_start)

        .p2align 2
        ap_pm32_ptr:
            .long 0x8000 + (ap_pm32 - ap_trampoline_start)
            .word 0x08

        ap_lm64_ptr:
            .long 0x8000 + (ap_lm64 - ap_trampoline_start)
            .word 0x18

        .p2align 3
        ap_gdt:
            .quad 0x0000000000000000 // 0x00: null descriptor
            .quad 0x00cf9a000000ffff // 0x08: 32-bit flat code (P=1, DPL=0, S=1, RX, D=1, G=1)
            .quad 0x00cf92000000ffff // 0x10: flat data        (P=1, DPL=0, S=1, RW, D=1, G=1)
            .quad 0x00af9a000000ffff // 0x18: 64-bit code      (P=1, DPL=0, S=1, RX, L=1, G=1)
        ap_gdt_end:

        ap_gdt_ptr:
            .word ap_gdt_end - ap_gdt - 1
            .long 0x8000 + (ap_gdt - ap_trampoline_start)
            .long 0

        .code32
        ap_pm32:
            mov ax, 0x10
            mov ds, ax
            mov es, ax
            mov fs, ax
            mov gs, ax
            mov ss, ax

            // Enable PAE (CR4.PAE = bit 5).
            mov eax, cr4
            or eax, (1 << 5)
            mov cr4, eax

            // Load hv_cr3[1] from mailbox 0x9000 + 0x00.
            mov eax, dword ptr [0x9000]
            mov cr3, eax

            // Enable Long Mode and NXE before CR0.PG (hv_cr3[1] contains PTE_NX).
            mov ecx, 0xC0000080
            rdmsr
            or eax, (1 << 8) | (1 << 11)
            wrmsr

            // Enable paging (CR0.PG = bit 31) and the caches, which INIT leaves off
            // (CR0.CD = bit 30, CR0.NW = bit 29).
            mov eax, cr0
            and eax, 0x9fffffff
            or eax, 0x80000001
            mov cr0, eax

            // Far jump into 64-bit code segment 0x18 via m16:32 pointer (no stack needed).
            .byte 0xFF, 0x2D
            .long 0x8000 + (ap_lm64_ptr - ap_trampoline_start)

        .code64
        ap_lm64:
            mov ax, 0x10
            mov ds, ax
            mov es, ax
            mov fs, ax
            mov gs, ax
            mov ss, ax

            mov rsp, qword ptr [0x9008]
            mov rdi, qword ptr [0x9018]
            mov rax, qword ptr [0x9010]
            call rax

        4:
            cli
            hlt
            jmp 4b
        .global ap_trampoline_end
        ap_trampoline_end:
        "#,
    );

    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};
    use cvm_hv::entry_area::{
        build_entry_area_tables, verify_entry_area_invariants, EntryAreaFrames, Gdt, Idt,
        TrampolineMeta, Tss64, ENTRY_AREA_GDT_VA, ENTRY_AREA_IDT_VA, ENTRY_AREA_MAPPED_PAGES,
        ENTRY_AREA_META_VA, ENTRY_AREA_TSS_VA, GDT_OFFSET_IN_PAGE, HV_CODE64_SELECTOR,
        HV_DATA_SELECTOR, STACK_PAGES, TSS_OFFSET_IN_PAGE, TSS_SELECTOR,
    };
    use cvm_hv::gdt_idt;
    use cvm_hv::lapic::{
        ns_to_lapic_ticks, read_apic_base_msr, Lapic, TimerMode, DCR_DIV_BY_16,
        IA32_APIC_BASE_ADDR_MASK, IA32_APIC_BASE_ENABLE, IA32_APIC_BASE_X2APIC, LAPIC_DEFAULT_BASE,
        LAPIC_REG_DCR, LAPIC_REG_SVR, LAPIC_TIMER_VECTOR, SVR_APIC_ENABLE, SVR_SPURIOUS_VECTOR,
    };
    use cvm_hv::page_table::{
        encode_intermediate, pd_index, pdpt_index, pt_index, FrameId, PageTableMemory,
        ENTRIES_PER_TABLE, PTE_ADDR_MASK, PTE_CACHE_DISABLE, PTE_HUGE, PTE_NX, PTE_PRESENT,
        PTE_WRITABLE, PTE_WRITE_THROUGH,
    };
    use cvm_hv::smp::{
        acpi_checksum_valid, ap_signal_online, parse_madt_local_apic_ids, select_secondary_apic_id,
        start_ap, verify_distinct_core_id, verify_nosmt_topology, CoreState, NosmtTopology,
        PerCoreState, HOST_QUANTUM_NS, MADT_HEADER_LEN, MADT_SIGNATURE, MAX_CORES, RSDP_SIGNATURE,
        SDT_HEADER_LEN, XEN_HVM_START_MAGIC_VALUE,
    };
    use hv_abi::{HvStatus, LARGE_PAGE_SIZE, PAGE_SIZE};

    extern "C" {
        static __boot_pdpt: u8;
        static __boot_stack_top: u8;
        static hv04_fault_stub: u8;
        static ap_trampoline_start: u8;
        static ap_trampoline_end: u8;
    }

    const CORE0_PT_POOL_FRAMES: usize = 12;
    const AP_TRAMPOLINE_PHYS: u64 = 0x8000;
    const AP_MAILBOX_PHYS: u64 = 0x9000;
    const AP_WAIT_SPINS: u64 = 50_000_000;
    const AP_STACK_SIZE: usize = 512 * 1024;

    #[repr(C, align(64))]
    struct ApMailbox {
        hv_cr3: u64,
        stack_top: u64,
        entry_rip: u64,
        core_id: u64,
        _reserved: [u64; 4],
    }

    #[repr(C, align(4096))]
    struct AlignedPage([u64; ENTRIES_PER_TABLE]);

    #[repr(C, align(16))]
    struct AlignedStack([u8; AP_STACK_SIZE]);

    struct StaticPageBuf<const N: usize>(UnsafeCell<[AlignedPage; N]>);

    // Safety: each core's page-table and entry-area buffer is initialized exclusively by BSP before SIPI.
    unsafe impl<const N: usize> Sync for StaticPageBuf<N> {}

    struct StaticStackBuf(UnsafeCell<AlignedStack>);

    // Safety: only the AP that an `AP_STACK` is for uses it, after SIPI.
    unsafe impl Sync for StaticStackBuf {}

    struct StaticPerCoreBuf([UnsafeCell<PerCoreState>; MAX_CORES]);

    impl StaticPerCoreBuf {
        const fn new() -> Self {
            let mut slots = [const { UnsafeCell::new(PerCoreState::new(0)) }; MAX_CORES];
            let mut i = 0;
            while i < MAX_CORES {
                slots[i] = UnsafeCell::new(PerCoreState::new(i as u16));
                i += 1;
            }
            Self(slots)
        }
    }

    // Safety: Each slot is independently wrapped in UnsafeCell; BSP writes non-atomic fields
    // strictly before Offline -> Starting CAS + Release fence + SIPI, after which both cores
    // hold only `&PerCoreState`.
    unsafe impl Sync for StaticPerCoreBuf {}

    static CORE0_HV_PML4: StaticPageBuf<1> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; 1],
    ));

    static CORE0_PT_POOL: StaticPageBuf<CORE0_PT_POOL_FRAMES> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; CORE0_PT_POOL_FRAMES],
    ));

    static CORE0_ENTRY_BACKING: StaticPageBuf<ENTRY_AREA_MAPPED_PAGES> = StaticPageBuf(
        UnsafeCell::new([const { AlignedPage([0; ENTRIES_PER_TABLE]) }; ENTRY_AREA_MAPPED_PAGES]),
    );

    /// The most cores that can run besides core 0.
    const MAX_APS: usize = 4;

    /// Memory for core `i + 1`.
    static AP_HV_PML4: [StaticPageBuf<1>; MAX_APS] = [const {
        StaticPageBuf(UnsafeCell::new(
            [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; 1],
        ))
    }; MAX_APS];

    static AP_PT_POOL: [StaticPageBuf<CORE0_PT_POOL_FRAMES>; MAX_APS] = [const {
        StaticPageBuf(UnsafeCell::new(
            [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; CORE0_PT_POOL_FRAMES],
        ))
    }; MAX_APS];

    static AP_ENTRY_BACKING: [StaticPageBuf<ENTRY_AREA_MAPPED_PAGES>; MAX_APS] = [const {
        StaticPageBuf(UnsafeCell::new(
            [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; ENTRY_AREA_MAPPED_PAGES],
        ))
    }; MAX_APS];

    static AP_STACK: [StaticStackBuf; MAX_APS] =
        [const { StaticStackBuf(UnsafeCell::new(AlignedStack([0; AP_STACK_SIZE]))) }; MAX_APS];

    static PER_CORE_STATES: StaticPerCoreBuf = StaticPerCoreBuf::new();
    static BSP_APIC_ID: AtomicU32 = AtomicU32::new(0);
    static BSP_SMT_SHIFT: AtomicU8 = AtomicU8::new(0);

    struct BootPtMem {
        root_hpa: FrameId,
        root_live: u16,
        pool_base: FrameId,
        used: [bool; CORE0_PT_POOL_FRAMES],
        live: [u16; CORE0_PT_POOL_FRAMES],
    }

    impl BootPtMem {
        fn new(root_hpa: FrameId, pool_base: FrameId) -> Self {
            Self {
                root_hpa,
                root_live: 0,
                pool_base,
                used: [false; CORE0_PT_POOL_FRAMES],
                live: [0; CORE0_PT_POOL_FRAMES],
            }
        }

        fn pool_index(&self, hpa: FrameId) -> Option<usize> {
            let off = hpa.checked_sub(self.pool_base)?;
            if (off & (PAGE_SIZE - 1)) != 0 {
                return None;
            }
            let idx = (off / PAGE_SIZE) as usize;
            (idx < CORE0_PT_POOL_FRAMES).then_some(idx)
        }
    }

    impl PageTableMemory for BootPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            let Some(idx) = self.used.iter().position(|&u| !u) else {
                return Err(HvStatus::Enomem);
            };
            self.used[idx] = true;
            self.live[idx] = 0;
            let hpa = self.pool_base + (idx as u64) * PAGE_SIZE;
            // Safety: identity-mapped `.bss` pool owned exclusively by core 0 during boot.
            unsafe {
                core::ptr::write_bytes(hpa as *mut u8, 0, PAGE_SIZE as usize);
            }
            Ok(hpa)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            let idx = self
                .pool_index(frame_hpa)
                .expect("BootPtMem::free_frame unknown HPA");
            assert_eq!(self.live[idx], 0, "BootPtMem freed non-empty frame");
            self.used[idx] = false;
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            assert!(index < ENTRIES_PER_TABLE);
            assert!(table_hpa == self.root_hpa || self.pool_index(table_hpa).is_some());
            // Safety: table_hpa is an aligned identity-mapped frame in CORE0_HV_PML4/CORE0_PT_POOL.
            unsafe { *(table_hpa as *const u64).add(index) }
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            assert!(index < ENTRIES_PER_TABLE);
            assert!(table_hpa == self.root_hpa || self.pool_index(table_hpa).is_some());
            // Safety: table_hpa is an aligned identity-mapped frame in CORE0_HV_PML4/CORE0_PT_POOL.
            unsafe {
                *(table_hpa as *mut u64).add(index) = entry;
            }
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            if table_hpa == self.root_hpa {
                self.root_live
            } else {
                let idx = self
                    .pool_index(table_hpa)
                    .expect("BootPtMem::live_count unknown HPA");
                self.live[idx]
            }
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            if table_hpa == self.root_hpa {
                self.root_live = count;
            } else {
                let idx = self
                    .pool_index(table_hpa)
                    .expect("BootPtMem::set_live_count unknown HPA");
                self.live[idx] = count;
            }
        }
    }

    fn init_core0_entry_area() -> (u64, u64) {
        let hv_cr3_0 = CORE0_HV_PML4.0.get() as u64;
        let pool_base = CORE0_PT_POOL.0.get() as u64;
        let backing_base = CORE0_ENTRY_BACKING.0.get() as u64;
        let frame_at = |slot: usize| backing_base + (slot as u64) * PAGE_SIZE;
        let stack_at = |start: usize| -> [FrameId; STACK_PAGES] {
            [
                frame_at(start),
                frame_at(start + 1),
                frame_at(start + 2),
                frame_at(start + 3),
            ]
        };

        let frames = EntryAreaFrames {
            trampoline_hpa: frame_at(0),
            gdt_tss_hpa: frame_at(1),
            idt_hpa: frame_at(2),
            meta_hpa: frame_at(3),
            syscall_stack_hpas: stack_at(4),
            ist_nmi_stack_hpas: stack_at(4 + STACK_PAGES),
            ist_db_stack_hpas: stack_at(4 + 2 * STACK_PAGES),
            ist_df_stack_hpas: stack_at(4 + 3 * STACK_PAGES),
            ist_mc_stack_hpas: stack_at(4 + 4 * STACK_PAGES),
            ist_vc_ve_stack_hpas: stack_at(4 + 5 * STACK_PAGES),
        };

        // Link boot identity-mapped 1 GiB PDPT (supervisor-only, U/S=0) into hv_cr3[0] slot 0.
        let boot_pdpt_hpa = core::ptr::addr_of!(__boot_pdpt) as u64;
        // Boot-smoke only: a live CPL3 SYSCALL overwrites kmain64's stack frames here;
        // HV09 must point hv_stack_top at a dedicated private per-core stack before entering CPL3.
        let hv_stack_top = core::ptr::addr_of!(__boot_stack_top) as u64;
        let stub_va = core::ptr::addr_of!(hv04_fault_stub) as u64;

        let mut pt_mem = BootPtMem::new(hv_cr3_0, pool_base);
        pt_mem.write_entry(hv_cr3_0, 0, encode_intermediate(boot_pdpt_hpa, false));
        pt_mem.set_live_count(hv_cr3_0, 1);

        // Map the 4 KiB xAPIC MMIO page (0xFEE0_0000) supervisor-only, RW-, NX, PCD, PWT.
        let lapic_pd_hpa = pt_mem
            .alloc_zeroed_frame()
            .expect("allocate LAPIC MMIO PD frame");
        let lapic_pt_hpa = pt_mem
            .alloc_zeroed_frame()
            .expect("allocate LAPIC MMIO PT frame");
        let lapic_pte = (LAPIC_DEFAULT_BASE & PTE_ADDR_MASK)
            | PTE_PRESENT
            | PTE_WRITABLE
            | PTE_NX
            | PTE_CACHE_DISABLE
            | PTE_WRITE_THROUGH;
        pt_mem.write_entry(lapic_pt_hpa, pt_index(LAPIC_DEFAULT_BASE), lapic_pte);
        pt_mem.write_entry(
            lapic_pd_hpa,
            pd_index(LAPIC_DEFAULT_BASE),
            encode_intermediate(lapic_pt_hpa, false),
        );
        // Safety: __boot_pdpt is a 4 KiB-aligned identity-mapped .bss table exclusively owned by core 0.
        unsafe {
            *(boot_pdpt_hpa as *mut u64).add(pdpt_index(LAPIC_DEFAULT_BASE)) =
                encode_intermediate(lapic_pd_hpa, false);
        }

        build_entry_area_tables(&mut pt_mem, hv_cr3_0, &frames)
            .expect("build core 0 entry area tables");
        verify_entry_area_invariants(&pt_mem, hv_cr3_0)
            .expect("verify core 0 entry area invariants");
        let entry_area_pdpt_hpa =
            pt_mem.read_entry(hv_cr3_0, cvm_hv::entry_area::ENTRY_AREA_PML4_INDEX) & PTE_ADDR_MASK;

        // Populate GDT, TSS64, SYSCALL trampoline, HV07 exception/IST stubs, IDT, and TrampolineMeta.
        let gdt = Gdt::new(ENTRY_AREA_TSS_VA);
        let tss = Tss64::for_entry_area();
        let meta = TrampolineMeta::new(hv_cr3_0, hv_stack_top, 0);

        let gdt_direct_va = frames.gdt_tss_hpa + GDT_OFFSET_IN_PAGE;
        let tss_direct_va = frames.gdt_tss_hpa + TSS_OFFSET_IN_PAGE;

        // Safety: backing frames are valid, 4 KiB-aligned, exclusively owned identity-mapped `.bss`.
        unsafe {
            cvm_hv::syscall::install_trampoline(frames.trampoline_hpa)
                .expect("install core 0 syscall trampoline");
            let exc_handlers = cvm_hv::exceptions::install_exception_stubs(frames.trampoline_hpa)
                .expect("install core 0 exception stubs");
            cvm_hv::run_user::arch::install_run_user_trampoline(frames.trampoline_hpa)
                .expect("install core 0 run_user trampoline");
            cvm_hv::p0_gate::arch::install_event_irq_stubs(frames.trampoline_hpa)
                .expect("install core 0 event IRQ stubs");
            let mut idt = cvm_hv::exceptions::build_core_idt(&exc_handlers, stub_va);
            cvm_hv::p0_gate::arch::register_tlb_shootdown_hook(cvm_hv_tlb_shootdown_handler);
            cvm_hv::p0_gate::arch::install_event_irq_gates(&mut idt);
            cvm_hv::exceptions::verify_entry_area_exception_idt(&idt)
                .expect("verify core 0 exception IDT");
            core::ptr::write(gdt_direct_va as *mut Gdt, gdt);
            core::ptr::write(tss_direct_va as *mut Tss64, tss);
            core::ptr::write(frames.idt_hpa as *mut Idt, idt);
            core::ptr::write(frames.meta_hpa as *mut TrampolineMeta, meta);
        }

        let gdt_direct_ptr = Gdt::pointer(gdt_direct_va);
        let gdt_entry_ptr = Gdt::pointer(ENTRY_AREA_GDT_VA);
        let idt_entry_ptr = Idt::pointer(ENTRY_AREA_IDT_VA);

        // Safety: IA32_EFER.NXE must be enabled before CR3 loads PTEs with PTE_NX set.
        // hv_cr3_0 maps both the 1 GiB identity region and core 0's ENTRY_AREA_VA subtree.
        unsafe {
            gdt_idt::enable_nxe();
            gdt_idt::write_cr3(hv_cr3_0);
            assert_eq!(gdt_idt::read_cr3(), hv_cr3_0);
            gdt_idt::load_core_tables(
                &gdt_direct_ptr,
                &gdt_entry_ptr,
                &idt_entry_ptr,
                HV_CODE64_SELECTOR,
                HV_DATA_SELECTOR,
                TSS_SELECTOR,
            );
            // Read back TrampolineMeta through ENTRY_AREA_META_VA to prove live translation.
            let mapped_meta = core::ptr::read_volatile(ENTRY_AREA_META_VA as *const TrampolineMeta);
            assert_eq!(mapped_meta.hv_cr3, hv_cr3_0);
            assert_eq!(mapped_meta.hv_stack_top, hv_stack_top);
            assert_eq!(mapped_meta.core_id, 0);
            assert_eq!(mapped_meta.saved_guest_rsp, 0);
        }

        (hv_cr3_0, entry_area_pdpt_hpa)
    }

    fn build_entry_area_frames(backing_base: u64) -> EntryAreaFrames {
        let frame_at = |slot: usize| backing_base + (slot as u64) * PAGE_SIZE;
        let stack_at = |start: usize| -> [FrameId; STACK_PAGES] {
            [
                frame_at(start),
                frame_at(start + 1),
                frame_at(start + 2),
                frame_at(start + 3),
            ]
        };
        EntryAreaFrames {
            trampoline_hpa: frame_at(0),
            gdt_tss_hpa: frame_at(1),
            idt_hpa: frame_at(2),
            meta_hpa: frame_at(3),
            syscall_stack_hpas: stack_at(4),
            ist_nmi_stack_hpas: stack_at(4 + STACK_PAGES),
            ist_db_stack_hpas: stack_at(4 + 2 * STACK_PAGES),
            ist_df_stack_hpas: stack_at(4 + 3 * STACK_PAGES),
            ist_mc_stack_hpas: stack_at(4 + 4 * STACK_PAGES),
            ist_vc_ve_stack_hpas: stack_at(4 + 5 * STACK_PAGES),
        }
    }

    fn init_ap_entry_area(core: usize, stack_top: u64) -> (u64, u64) {
        let hv_cr3 = AP_HV_PML4[core - 1].0.get() as u64;
        let pool_base = AP_PT_POOL[core - 1].0.get() as u64;
        let backing_base = AP_ENTRY_BACKING[core - 1].0.get() as u64;
        let frames = build_entry_area_frames(backing_base);
        let boot_pdpt_hpa = core::ptr::addr_of!(__boot_pdpt) as u64;
        let stub_va = core::ptr::addr_of!(hv04_fault_stub) as u64;

        let mut pt_mem = BootPtMem::new(hv_cr3, pool_base);
        // Copy boot identity PDPT[0] (1 GiB RAM) and PDPT[3] (LAPIC MMIO) into a private PDPT.
        let ap_pdpt_hpa = pt_mem
            .alloc_zeroed_frame()
            .expect("allocate AP identity PDPT");
        // Safety: __boot_pdpt is identity-mapped and initialized by core 0 before SIPI.
        let (pdpt0, pdpt3) = unsafe {
            let base = boot_pdpt_hpa as *const u64;
            (*base, *base.add(pdpt_index(LAPIC_DEFAULT_BASE)))
        };
        pt_mem.write_entry(ap_pdpt_hpa, 0, pdpt0);
        pt_mem.write_entry(ap_pdpt_hpa, pdpt_index(LAPIC_DEFAULT_BASE), pdpt3);
        pt_mem.write_entry(hv_cr3, 0, encode_intermediate(ap_pdpt_hpa, false));
        pt_mem.set_live_count(hv_cr3, 1);

        build_entry_area_tables(&mut pt_mem, hv_cr3, &frames).expect("build AP entry area tables");
        verify_entry_area_invariants(&pt_mem, hv_cr3).expect("verify AP entry area invariants");
        let entry_area_pdpt_hpa =
            pt_mem.read_entry(hv_cr3, cvm_hv::entry_area::ENTRY_AREA_PML4_INDEX) & PTE_ADDR_MASK;

        let gdt = Gdt::new(ENTRY_AREA_TSS_VA);
        let tss = Tss64::for_entry_area();
        let meta = TrampolineMeta::new(hv_cr3, stack_top, core as u64);

        let gdt_direct_va = frames.gdt_tss_hpa + GDT_OFFSET_IN_PAGE;
        let tss_direct_va = frames.gdt_tss_hpa + TSS_OFFSET_IN_PAGE;

        // Safety: the BSP owns the backing frames of a core until SIPI.
        unsafe {
            cvm_hv::syscall::install_trampoline(frames.trampoline_hpa)
                .expect("install AP syscall trampoline");
            let exc_handlers = cvm_hv::exceptions::install_exception_stubs(frames.trampoline_hpa)
                .expect("install AP exception stubs");
            cvm_hv::run_user::arch::install_run_user_trampoline(frames.trampoline_hpa)
                .expect("install AP run_user trampoline");
            cvm_hv::p0_gate::arch::install_event_irq_stubs(frames.trampoline_hpa)
                .expect("install AP event IRQ stubs");
            let mut idt = cvm_hv::exceptions::build_core_idt(&exc_handlers, stub_va);
            cvm_hv::p0_gate::arch::install_event_irq_gates(&mut idt);
            cvm_hv::exceptions::verify_entry_area_exception_idt(&idt)
                .expect("verify AP exception IDT");
            core::ptr::write(gdt_direct_va as *mut Gdt, gdt);
            core::ptr::write(tss_direct_va as *mut Tss64, tss);
            core::ptr::write(frames.idt_hpa as *mut Idt, idt);
            core::ptr::write(frames.meta_hpa as *mut TrampolineMeta, meta);
        }

        (hv_cr3, entry_area_pdpt_hpa)
    }

    fn init_core0_smp(hv_cr3_0: u64, entry_area_pdpt_hpa: u64) -> (Lapic, u32, NosmtTopology) {
        let topo = verify_nosmt_topology().expect("HV05 nosmt enforcement failed");
        assert_eq!(topo.threads_per_core, 1);
        assert_eq!(topo.smt_shift, 0);

        // Safety: running at CPL0 on a CPU with a Local APIC.
        let apic_base = unsafe { read_apic_base_msr() };
        assert!(
            (apic_base & IA32_APIC_BASE_ENABLE) != 0,
            "Local APIC must be enabled in IA32_APIC_BASE"
        );
        assert!(
            (apic_base & IA32_APIC_BASE_X2APIC) == 0,
            "expected xAPIC mode during BSP boot"
        );
        let mmio_base = apic_base & IA32_APIC_BASE_ADDR_MASK;
        assert_eq!(mmio_base, LAPIC_DEFAULT_BASE);

        // Safety: init_core0_entry_area mapped LAPIC_DEFAULT_BASE RW-, NX, PCD, PWT, U/S=0.
        let lapic = unsafe { Lapic::from_mmio_base(mmio_base) };
        let bsp_apic_id = u32::from(lapic.apic_id());
        lapic.enable_svr(SVR_SPURIOUS_VECTOR);
        assert!((lapic.read_reg(LAPIC_REG_SVR) & SVR_APIC_ENABLE) != 0);

        let initial_ticks =
            ns_to_lapic_ticks(HOST_QUANTUM_NS, 62_500_000).expect("valid quantum tick count");
        // Program timer masked one-shot until HV07 installs the timer IDT handler.
        lapic
            .configure_timer(
                DCR_DIV_BY_16,
                LAPIC_TIMER_VECTOR,
                TimerMode::OneShot,
                true,
                initial_ticks,
            )
            .expect("configure LAPIC timer");
        assert_eq!(lapic.read_reg(LAPIC_REG_DCR) & 0x0B, DCR_DIV_BY_16);

        BSP_APIC_ID.store(bsp_apic_id, Ordering::Release);
        BSP_SMT_SHIFT.store(topo.smt_shift, Ordering::Release);

        // Safety: slot 0 has its own UnsafeCell and is exclusively initialized by core 0
        // before Release publication.
        unsafe {
            let core0 = &mut *PER_CORE_STATES.0[0].get();
            assert_eq!(core0.core_id, 0);
            core0.configure(bsp_apic_id, hv_cr3_0, entry_area_pdpt_hpa);
            core0.mark_starting().expect("core 0 Offline -> Starting");
            ap_signal_online(core0, bsp_apic_id).expect("core 0 Starting -> Online");
            assert!(core0.is_online());
            assert_eq!(core0.reported_apic_id(), bsp_apic_id);
            assert_eq!(core0.quantum_ns, HOST_QUANTUM_NS);
        }

        (lapic, bsp_apic_id, topo)
    }

    const GIB: u64 = 0x4000_0000;
    /// The boot page tables map the first GiB, and [`discover_apic_ids`] the next two. QEMU puts
    /// the ACPI tables at the end of the RAM below 4 GiB, which is never above 3 GiB.
    const ACPI_MAP_LIMIT: u64 = 3 * GIB;
    const MAX_ACPI_TABLE_LEN: usize = 65_536;

    static ACPI_PDS: StaticPageBuf<2> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; 2],
    ));

    /// Maps the memory from 1 to 3 GiB at its own address, read-only, or removes that mapping.
    fn map_acpi_memory(present: bool) {
        // Safety: only core 0 runs, and it uses these tables just here. The boot page tables leave
        // the two entries of `__boot_pdpt` empty. The load of the root that is already active
        // drops the old entries.
        unsafe {
            let pdpt = core::ptr::addr_of!(__boot_pdpt) as *mut u64;
            for (pd, page) in (*ACPI_PDS.0.get()).iter_mut().enumerate() {
                let base = (pd as u64 + 1) * GIB;
                for (entry, leaf) in page.0.iter_mut().enumerate() {
                    *leaf =
                        (base + entry as u64 * LARGE_PAGE_SIZE) | PTE_PRESENT | PTE_HUGE | PTE_NX;
                }
                *pdpt.add(pdpt_index(base)) = if present {
                    page.0.as_ptr() as u64 | PTE_PRESENT
                } else {
                    0
                };
            }
            gdt_idt::write_cr3(gdt_idt::read_cr3());
        }
    }

    fn read_phys_slice(addr: u64, len: usize) -> Option<&'static [u8]> {
        if addr == 0 {
            return None;
        }
        let end = addr.checked_add(len as u64)?;
        if end > ACPI_MAP_LIMIT {
            return None;
        }
        // Safety: `discover_apic_ids` has mapped all memory below the limit. The caller validates
        // the checksums and lengths of the firmware tables.
        Some(unsafe { core::slice::from_raw_parts(addr as *const u8, len) })
    }

    fn discover_madt_from_sdt(sdt_paddr: u64, entry_size: usize) -> Option<&'static [u8]> {
        let hdr = read_phys_slice(sdt_paddr, SDT_HEADER_LEN)?;
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if !(SDT_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&len) {
            return None;
        }
        let table = read_phys_slice(sdt_paddr, len)?;
        if !acpi_checksum_valid(table) {
            return None;
        }
        let entries = &table[SDT_HEADER_LEN..];
        if entry_size == 0 || !entries.len().is_multiple_of(entry_size) {
            return None;
        }
        let mut off = 0usize;
        while off < entries.len() {
            let entry_paddr = if entry_size == 8 {
                u64::from_le_bytes([
                    entries[off],
                    entries[off + 1],
                    entries[off + 2],
                    entries[off + 3],
                    entries[off + 4],
                    entries[off + 5],
                    entries[off + 6],
                    entries[off + 7],
                ])
            } else {
                u64::from(u32::from_le_bytes([
                    entries[off],
                    entries[off + 1],
                    entries[off + 2],
                    entries[off + 3],
                ]))
            };
            if let Some(madt_hdr) = read_phys_slice(entry_paddr, SDT_HEADER_LEN) {
                if madt_hdr[0..4] == MADT_SIGNATURE {
                    let madt_len =
                        u32::from_le_bytes([madt_hdr[4], madt_hdr[5], madt_hdr[6], madt_hdr[7]])
                            as usize;
                    if (MADT_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&madt_len) {
                        if let Some(madt) = read_phys_slice(entry_paddr, madt_len) {
                            if acpi_checksum_valid(madt) {
                                return Some(madt);
                            }
                        }
                    }
                }
            }
            off += entry_size;
        }
        None
    }

    /// Reads the APIC IDs of all processors from the ACPI tables, and returns how many there are.
    fn discover_apic_ids(start_info_phys: u64, ids: &mut [u32; MAX_CORES]) -> Option<usize> {
        map_acpi_memory(true);
        let count = read_apic_ids(start_info_phys, ids);
        map_acpi_memory(false);
        count
    }

    fn read_apic_ids(start_info_phys: u64, ids: &mut [u32; MAX_CORES]) -> Option<usize> {
        let info = read_phys_slice(start_info_phys, 40)?;
        let magic = u32::from_le_bytes([info[0], info[1], info[2], info[3]]);
        if magic != XEN_HVM_START_MAGIC_VALUE {
            return None;
        }
        let rsdp_paddr = u64::from_le_bytes([
            info[32], info[33], info[34], info[35], info[36], info[37], info[38], info[39],
        ]);
        let rsdp20 = read_phys_slice(rsdp_paddr, 20)?;
        if rsdp20[0..8] != RSDP_SIGNATURE || !acpi_checksum_valid(rsdp20) {
            return None;
        }
        let revision = rsdp20[15];
        let madt = if revision >= 2 {
            let rsdp36 = read_phys_slice(rsdp_paddr, 36)?;
            let ext_len =
                u32::from_le_bytes([rsdp36[20], rsdp36[21], rsdp36[22], rsdp36[23]]) as usize;
            if !(36..=1024).contains(&ext_len) {
                return None;
            }
            let full_rsdp = read_phys_slice(rsdp_paddr, ext_len)?;
            if !acpi_checksum_valid(full_rsdp) {
                return None;
            }
            let xsdt_paddr = u64::from_le_bytes([
                rsdp36[24], rsdp36[25], rsdp36[26], rsdp36[27], rsdp36[28], rsdp36[29], rsdp36[30],
                rsdp36[31],
            ]);
            if xsdt_paddr != 0 {
                discover_madt_from_sdt(xsdt_paddr, 8)
            } else {
                let rsdt_paddr = u64::from(u32::from_le_bytes([
                    rsdp20[16], rsdp20[17], rsdp20[18], rsdp20[19],
                ]));
                discover_madt_from_sdt(rsdt_paddr, 4)
            }
        } else {
            let rsdt_paddr = u64::from(u32::from_le_bytes([
                rsdp20[16], rsdp20[17], rsdp20[18], rsdp20[19],
            ]));
            discover_madt_from_sdt(rsdt_paddr, 4)
        }?;

        let count = parse_madt_local_apic_ids(madt, ids).ok()?;
        Some(count.min(ids.len()))
    }

    /// Starts up to `wanted` cores besides core 0, and returns their APIC IDs.
    fn bring_up_aps(
        lapic: &Lapic,
        start_info_phys: u64,
        bsp_apic_id: u32,
        topo: NosmtTopology,
        wanted: usize,
    ) -> ([u32; MAX_APS], usize) {
        let mut ids = [0u32; MAX_CORES];
        let count =
            discover_apic_ids(start_info_phys, &mut ids).expect("HV05: no usable ACPI MADT");
        let mut left = &ids[..count];
        let mut reported = [0; MAX_APS];
        let mut started = 0;
        while started < wanted.min(MAX_APS) {
            let Some(id) = select_secondary_apic_id(bsp_apic_id, left, topo.smt_shift) else {
                break;
            };
            let at = left
                .iter()
                .position(|&i| i == id)
                .expect("selected from it");
            left = &left[at + 1..];
            let id = u8::try_from(id).expect("selected IDs fit an xAPIC destination");
            reported[started] = bring_up_ap(lapic, bsp_apic_id, started + 1, id, topo);
            started += 1;
        }
        (reported, started)
    }

    /// Starts core number `core`, which has the APIC ID `target_apic_id`.
    fn bring_up_ap(
        lapic: &Lapic,
        bsp_apic_id: u32,
        core: usize,
        target_apic_id: u8,
        topo: NosmtTopology,
    ) -> u32 {
        let _ = verify_distinct_core_id(bsp_apic_id, u32::from(target_apic_id), topo.smt_shift)
            .expect("distinct AP core ID");

        let stack_base = AP_STACK[core - 1].0.get() as u64;
        let stack_top = (stack_base + AP_STACK_SIZE as u64) & !0xFu64;
        let (hv_cr3, entry_area_pdpt_hpa) = init_ap_entry_area(core, stack_top);
        assert!(hv_cr3 < (1u64 << 32), "hv_cr3 must fit in 32-bit CR3 load");

        // Copy real-mode AP trampoline to 0x8000 (SIPI vector 0x08).
        let tramp_start = core::ptr::addr_of!(ap_trampoline_start);
        let tramp_end = core::ptr::addr_of!(ap_trampoline_end);
        let tramp_len = (tramp_end as usize) - (tramp_start as usize);
        assert!(tramp_len > 0 && tramp_len <= PAGE_SIZE as usize);

        let mailbox = ApMailbox {
            hv_cr3,
            stack_top,
            entry_rip: ap_entry64 as *const () as usize as u64,
            core_id: core as u64,
            _reserved: [0; 4],
        };

        // Safety: 0x8000 and 0x9000 are free identity-mapped low-RAM pages (kernel loads at 2 MiB).
        unsafe {
            core::ptr::copy_nonoverlapping(tramp_start, AP_TRAMPOLINE_PHYS as *mut u8, tramp_len);
            core::ptr::write_volatile(AP_MAILBOX_PHYS as *mut ApMailbox, mailbox);
        }

        // Write non-atomic fields strictly before Offline -> Starting CAS + Release fence + SIPI.
        // Safety: the core is offline and has not received SIPI yet.
        unsafe {
            let state = &mut *PER_CORE_STATES.0[core].get();
            assert_eq!(usize::from(state.core_id), core);
            state.configure(u32::from(target_apic_id), hv_cr3, entry_area_pdpt_hpa);
        }

        // After this point, both BSP and AP hold only `&PerCoreState`.
        // Safety: the slot's UnsafeCell is now only accessed through shared `&PerCoreState`.
        let state: &PerCoreState = unsafe { &*PER_CORE_STATES.0[core].get() };
        start_ap(
            lapic,
            state,
            bsp_apic_id as u8,
            target_apic_id,
            AP_TRAMPOLINE_PHYS,
            AP_WAIT_SPINS,
        )
        .expect("HV05 AP startup failed");

        assert_eq!(state.state(), CoreState::Online);
        let reported_apic_id = state.reported_apic_id();
        assert_ne!(reported_apic_id, bsp_apic_id);
        let _ = verify_distinct_core_id(bsp_apic_id, reported_apic_id, topo.smt_shift)
            .expect("AP reported distinct physical core ID");
        reported_apic_id
    }

    #[no_mangle]
    extern "C" fn ap_entry64(core_id: u64) -> ! {
        let core = core_id as usize;
        assert!((1..=MAX_APS).contains(&core));
        // Safety: the BSP initialized the slot and the backing frames of this core before SIPI.
        let state: &PerCoreState = unsafe { &*PER_CORE_STATES.0[core].get() };
        let frames = build_entry_area_frames(AP_ENTRY_BACKING[core - 1].0.get() as u64);
        let gdt_direct_ptr = Gdt::pointer(frames.gdt_tss_hpa + GDT_OFFSET_IN_PAGE);
        let gdt_entry_ptr = Gdt::pointer(ENTRY_AREA_GDT_VA);
        let idt_entry_ptr = Idt::pointer(ENTRY_AREA_IDT_VA);

        // Safety: hv_cr3[c] is active with NXE enabled and maps both identity RAM and ENTRY_AREA_VA.
        unsafe {
            gdt_idt::load_core_tables(
                &gdt_direct_ptr,
                &gdt_entry_ptr,
                &idt_entry_ptr,
                HV_CODE64_SELECTOR,
                HV_DATA_SELECTOR,
                TSS_SELECTOR,
            );
            let mapped_meta = core::ptr::read_volatile(ENTRY_AREA_META_VA as *const TrampolineMeta);
            assert_eq!(mapped_meta.core_id, core_id);
        }

        let Ok(topo) = verify_nosmt_topology() else {
            state.mark_failed();
            cvm_hv::halt_loop();
        };
        let bsp_apic_id = BSP_APIC_ID.load(Ordering::Acquire);
        let smt_shift = BSP_SMT_SHIFT.load(Ordering::Acquire);
        if topo.threads_per_core != 1 || topo.smt_shift != smt_shift {
            state.mark_failed();
            cvm_hv::halt_loop();
        }

        // Safety: hv_cr3[c] maps LAPIC_DEFAULT_BASE RW-, NX, PCD, PWT, U/S=0.
        let lapic = unsafe { Lapic::from_mmio_base(LAPIC_DEFAULT_BASE) };
        let hw_apic_id = u32::from(lapic.apic_id());
        if verify_distinct_core_id(bsp_apic_id, hw_apic_id, smt_shift).is_err()
            || hw_apic_id != state.apic_id
        {
            state.mark_failed();
            cvm_hv::halt_loop();
        }

        lapic.enable_svr(SVR_SPURIOUS_VECTOR);
        if ap_signal_online(state, hw_apic_id).is_err() {
            state.mark_failed();
            cvm_hv::halt_loop();
        }
        #[cfg(feature = "it02-first-boot")]
        {
            enable_xsave_sse();
            // Safety: this core runs at CPL0 with its GDT and trampoline in place.
            unsafe {
                cvm_hv::syscall::configure_syscall_msrs(
                    cvm_hv::entry_area::ENTRY_AREA_TRAMPOLINE_VA,
                )
                .expect("configure AP syscall MSRs");
            }
            crate::it02::run_ap(state)
        }
        // Enable maskable interrupts so the AP services TLB_SHOOTDOWN_VECTOR IPIs.
        // Safety: its IDT is loaded with valid DPL=0 shootdown gate and LAPIC is enabled.
        #[cfg(not(feature = "it02-first-boot"))]
        unsafe {
            loop {
                core::arch::asm!("sti; hlt", options(nomem, nostack));
            }
        }
    }

    fn init_core0_syscall() {
        use cvm_hv::entry_area::ENTRY_AREA_TRAMPOLINE_VA;
        use cvm_hv::syscall::{
            configure_syscall_msrs, dispatch_hypercall, rdmsr, validate_sysret_frame,
            HypercallRegs, HypercallResult, DEFAULT_IA32_STAR, EFER_NXE, EFER_SCE, IA32_EFER_MSR,
            IA32_FMASK_MSR, IA32_LSTAR_MSR, IA32_STAR_MSR, RFLAGS_ALWAYS_1, RFLAGS_IF,
            SYSCALL_FMASK,
        };

        // Safety: core 0 runs at CPL0 with HV04's GDT loaded and the trampoline
        // already copied into ENTRY_AREA_TRAMPOLINE_VA's backing frame.
        unsafe {
            configure_syscall_msrs(ENTRY_AREA_TRAMPOLINE_VA)
                .expect("configure core 0 syscall MSRs");
            let efer = rdmsr(IA32_EFER_MSR);
            assert_ne!(efer & EFER_SCE, 0);
            assert_ne!(efer & EFER_NXE, 0);
            assert_eq!(rdmsr(IA32_STAR_MSR), DEFAULT_IA32_STAR);
            assert_eq!(rdmsr(IA32_LSTAR_MSR), ENTRY_AREA_TRAMPOLINE_VA);
            assert_eq!(rdmsr(IA32_FMASK_MSR), SYSCALL_FMASK);
        }

        // Verify default dispatch returns Enosys and safe-return gate rejects bad frames.
        assert_eq!(
            dispatch_hypercall(&HypercallRegs::default()),
            HypercallResult::status(HvStatus::Enosys)
        );
        assert_eq!(
            validate_sysret_frame(0x4000, RFLAGS_IF | RFLAGS_ALWAYS_1),
            Ok(())
        );
        assert_eq!(
            validate_sysret_frame(hv_abi::USER_VA_LIMIT, RFLAGS_IF | RFLAGS_ALWAYS_1),
            Err(HvStatus::Einval)
        );
    }

    const USER_SMOKE_FRAMES: usize = 6; // PML4 + PDPT + PD + PT + code + stack
    static USER_SMOKE_PAGES: StaticPageBuf<USER_SMOKE_FRAMES> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; USER_SMOKE_FRAMES],
    ));

    struct FixedSmokePtMem {
        base: FrameId,
        next: usize,
        live: [u16; USER_SMOKE_FRAMES],
    }

    impl FixedSmokePtMem {
        fn new(base: FrameId) -> Self {
            Self {
                base,
                next: 0,
                live: [0; USER_SMOKE_FRAMES],
            }
        }

        fn idx(&self, hpa: FrameId) -> usize {
            ((hpa - self.base) / PAGE_SIZE) as usize
        }
    }

    impl PageTableMemory for FixedSmokePtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            if self.next >= 4 {
                return Err(HvStatus::Enomem);
            }
            let hpa = self.base + (self.next as u64) * PAGE_SIZE;
            self.live[self.next] = 0;
            self.next += 1;
            // Safety: identity-mapped `.bss` buffer owned exclusively by core 0.
            unsafe {
                core::ptr::write_bytes(hpa as *mut u8, 0, PAGE_SIZE as usize);
            }
            Ok(hpa)
        }

        fn free_frame(&mut self, _frame_hpa: FrameId) {}

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            // Safety: table_hpa is an aligned frame inside USER_SMOKE_PAGES.
            unsafe { *(table_hpa as *const u64).add(index) }
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            // Safety: table_hpa is an aligned frame inside USER_SMOKE_PAGES.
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

    fn enable_xsave_sse() {
        use cvm_hv::context_switch::{XCR0_SSE, XCR0_X87};

        let ecx: u32;
        // Safety: CPUID leaf 1 is architecturally safe on x86-64.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 1u32 => _,
                out("ecx") ecx,
                out("edx") _,
                options(nomem, preserves_flags),
            );
        }
        assert_ne!(ecx & (1 << 26), 0, "QEMU CPU must advertise XSAVE");

        // Safety: running at CPL0 on core 0. Clear CR0.EM/TS, set CR0.MP,
        // enable CR4.OSFXSR | OSXMMEXCPT | OSXSAVE, and set XCR0 = X87 | SSE.
        unsafe {
            let mut cr0: u64;
            core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            cr0 = (cr0 & !((1 << 2) | (1 << 3))) | (1 << 1);
            core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));

            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            cr4 |= (1 << 9) | (1 << 10) | (1 << 18);
            core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));

            let xcr0 = XCR0_X87 | XCR0_SSE;
            core::arch::asm!(
                "xsetbv",
                in("ecx") 0u32,
                in("eax") xcr0 as u32,
                in("edx") (xcr0 >> 32) as u32,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    fn read_u64_le_at(bytes: &[u8], off: usize) -> u64 {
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

    fn write_xmm0_raw(pair: &[u64; 2]) {
        // Safety: CR4.OSFXSR is enabled before calling this helper.
        unsafe {
            core::arch::asm!(
                "movdqu xmm0, [{ptr}]",
                ptr = in(reg) pair.as_ptr(),
                options(readonly, nostack, preserves_flags),
            );
        }
    }

    fn read_xmm0_raw() -> [u64; 2] {
        let mut out = [0u64; 2];
        // Safety: CR4.OSFXSR is enabled before calling this helper.
        unsafe {
            core::arch::asm!(
                "movdqu [{ptr}], xmm0",
                ptr = in(reg) out.as_mut_ptr(),
                options(nostack, preserves_flags),
            );
        }
        out
    }

    struct StaticXsaveBuf(UnsafeCell<core::mem::MaybeUninit<cvm_hv::context_switch::XsaveArea>>);
    // Safety: accessed exclusively by core 0 during boot smoke testing.
    unsafe impl Sync for StaticXsaveBuf {}
    static SMOKE_USER_XSAVE: StaticXsaveBuf =
        StaticXsaveBuf(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));
    static SMOKE_OUT_XSAVE: StaticXsaveBuf =
        StaticXsaveBuf(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));

    fn mask_legacy_pic() {
        // SeaBIOS leaves the legacy 8259A PIC unmasked with IRQ0 mapped to
        // vector 0x08 (colliding with #DF in long mode). Mask both PICs before
        // entering CPL3 with RFLAGS.IF = 1.
        // Safety: writing 0xFF to master/slave PIC IMR ports (0x21/0xA1) at CPL0.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") 0x21u16,
                in("al") 0xFFu8,
                options(nomem, nostack, preserves_flags),
            );
            core::arch::asm!(
                "out dx, al",
                in("dx") 0xA1u16,
                in("al") 0xFFu8,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    fn read_mxcsr_raw() -> u32 {
        let mut out = 0u32;
        // Safety: CR4.OSFXSR is enabled before calling this helper.
        unsafe {
            core::arch::asm!(
                "stmxcsr [{ptr}]",
                ptr = in(reg) &mut out,
                options(nostack, preserves_flags),
            );
        }
        out
    }

    fn test_core0_run_user_asid(
        hv_cr3_0: u64,
        entry_area_pdpt_hpa: u64,
    ) -> cvm_hv::address_space::AsidRoot {
        use cvm_hv::address_space::AsidRoot;
        use cvm_hv::context_switch::{
            HardwareMsrBackend, SavedGprs, SegmentBases, XsaveConfig, XCR0_SSE, XCR0_X87,
        };
        use cvm_hv::entry_area::{link_entry_area, USER_CODE64_SELECTOR};
        use cvm_hv::page_table::PageTableRoot;
        use cvm_hv::run_user::arch::execute_user_asid_via_trampoline;
        use cvm_hv::syscall::{RFLAGS_ALWAYS_1, RFLAGS_IF};
        use hv_abi::{ProtFlags, UserExitReason};

        const USER_CODE_VA: u64 = 0x0040_0000;
        const USER_PF_VA: u64 = 0x0040_0100;
        const USER_STACK_VA: u64 = 0x0040_1000;
        const USER_STACK_RSP: u64 = USER_STACK_VA + 0xF00;
        const FAULT_TARGET_VA: u64 = 0x0050_0040;
        const FXSAVE_OFF_FCW: usize = 0x00;
        const FXSAVE_OFF_MXCSR: usize = 0x18;
        const FXSAVE_OFF_MXCSR_MASK: usize = 0x1C;
        const FXSAVE_OFF_XMM0: usize = 0xA0;
        const FXSAVE_OFF_XMM1: usize = 0xB0;
        const FXSAVE_OFF_XMM2: usize = 0xC0;
        const XSAVE_OFF_XSTATE_BV: usize = 512;
        const HV_FS_SENTINEL: u64 = 0x0000_0000_0070_1111;
        const HV_GS_SENTINEL: u64 = 0x0000_0000_0070_2222;
        const HV_XMM0_SENTINEL: [u64; 2] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
        const HV_MXCSR_SENTINEL: u32 = 0x1F80;
        const USER_FS_BASE: u64 = 0x0000_0000_0080_ABCD;
        const USER_GS_BASE: u64 = 0x0000_0000_0081_EF01;
        const USER_XMM0_INIT: [u64; 2] = [0x0102_0304_0506_0708, 0x1112_1314_1516_1718];
        const USER_XMM1_DELTA: u64 = 0xA5A5_5A5A_DEAD_BEEF;
        const USER_XMM2_SYSCALL: u64 = 0x0F1E_2D3C_4B5A_6978;
        const USER_MXCSR_SYSCALL: u32 = 0x3FA0; // RC=round-down, PE=1
        const USER_XMM2_PF: u64 = 0x7766_5544_3322_1100;
        const USER_MXCSR_PF: u32 = 0x5FA1; // RC=round-up, PE=1, IE=1

        mask_legacy_pic();
        enable_xsave_sse();

        let base = USER_SMOKE_PAGES.0.get() as u64;
        let code_hpa = base + 4 * PAGE_SIZE;
        let stack_hpa = base + 5 * PAGE_SIZE;

        // Build a minimal user-ASID root with zero mapping of cvm-hv .text/.bss.
        let mut pt_mem = FixedSmokePtMem::new(base);
        let user_pml4 = pt_mem.alloc_zeroed_frame().expect("alloc user PML4");
        link_entry_area(&mut pt_mem, user_pml4, entry_area_pdpt_hpa)
            .expect("link entry area into user PML4");

        PageTableRoot::map_4k(
            &mut pt_mem,
            user_pml4,
            USER_CODE_VA,
            code_hpa,
            ProtFlags::READ.union(ProtFlags::EXEC),
        )
        .expect("map user code page");
        PageTableRoot::map_4k(
            &mut pt_mem,
            user_pml4,
            USER_STACK_VA,
            stack_hpa,
            ProtFlags::READ.union(ProtFlags::WRITE),
        )
        .expect("map user stack page");
        verify_entry_area_invariants(&pt_mem, user_pml4)
            .expect("verify user root entry area invariants");

        // Write tiny CPL3 test snippets into the user code page:
        //   +0x000: mutate rbx/rbp/r12..r15 + eax/edi + xmm0/xmm1/xmm2 + mxcsr, then syscall
        //   +0x100: mutate rbx/rbp/rdi/rsi/rdx/r12/r13 + xmm0/xmm1/xmm2 + mxcsr, then #PF
        let delta = USER_XMM1_DELTA.to_le_bytes();
        let x2s = USER_XMM2_SYSCALL.to_le_bytes();
        let mxs = USER_MXCSR_SYSCALL.to_le_bytes();
        let syscall_code: [u8; 92] = [
            0xB8, 0x2A, 0x00, 0x00, 0x00, // mov eax, 0x2A
            0xBF, 0x34, 0x12, 0x00, 0x00, // mov edi, 0x1234
            0xBB, 0xB1, 0xB2, 0xB3, 0xB4, // mov ebx, 0xB4B3B2B1
            0xBD, 0xC1, 0xC2, 0xC3, 0xC4, // mov ebp, 0xC4C3C2C1
            0x41, 0xBC, 0xD1, 0xD2, 0xD3, 0xD4, // mov r12d, 0xD4D3D2D1
            0x41, 0xBD, 0xE1, 0xE2, 0xE3, 0xE4, // mov r13d, 0xE4E3E2E1
            0x41, 0xBE, 0xF1, 0xF2, 0xF3, 0xF4, // mov r14d, 0xF4F3F2F1
            0x41, 0xBF, 0x11, 0x22, 0x33, 0x44, // mov r15d, 0x44332211
            0x49, 0xB8, delta[0], delta[1], delta[2], delta[3], delta[4], delta[5], delta[6],
            delta[7], // movabs r8, USER_XMM1_DELTA
            0x66, 0x49, 0x0F, 0x6E, 0xC8, // movq xmm1, r8
            0x66, 0x0F, 0xD4, 0xC1, // paddq xmm0, xmm1
            0x49, 0xB9, x2s[0], x2s[1], x2s[2], x2s[3], x2s[4], x2s[5], x2s[6],
            x2s[7], // movabs r9, USER_XMM2_SYSCALL
            0x66, 0x49, 0x0F, 0x6E, 0xD1, // movq xmm2, r9
            0xC7, 0x04, 0x24, mxs[0], mxs[1], mxs[2], mxs[3], // mov dword [rsp], mxcsr
            0x0F, 0xAE, 0x14, 0x24, // ldmxcsr [rsp]
            0x0F, 0x05, // syscall
            0xCC, // pad check
        ];
        let x2p = USER_XMM2_PF.to_le_bytes();
        let mxp = USER_MXCSR_PF.to_le_bytes();
        let pf_code: [u8; 87] = [
            0xBB, 0x11, 0x00, 0x00, 0x00, // mov ebx, 0x11
            0xBD, 0x22, 0x00, 0x00, 0x00, // mov ebp, 0x22
            0xBF, 0x33, 0x00, 0x00, 0x00, // mov edi, 0x33
            0xBE, 0x44, 0x00, 0x00, 0x00, // mov esi, 0x44
            0xBA, 0x55, 0x00, 0x00, 0x00, // mov edx, 0x55
            0x41, 0xBC, 0x66, 0x00, 0x00, 0x00, // mov r12d, 0x66
            0x41, 0xBD, 0x77, 0x00, 0x00, 0x00, // mov r13d, 0x77
            0x49, 0xB8, delta[0], delta[1], delta[2], delta[3], delta[4], delta[5], delta[6],
            delta[7], // movabs r8, USER_XMM1_DELTA
            0x66, 0x49, 0x0F, 0x6E, 0xC8, // movq xmm1, r8
            0x66, 0x0F, 0xD4, 0xC1, // paddq xmm0, xmm1
            0x49, 0xB9, x2p[0], x2p[1], x2p[2], x2p[3], x2p[4], x2p[5], x2p[6],
            x2p[7], // movabs r9, USER_XMM2_PF
            0x66, 0x49, 0x0F, 0x6E, 0xD1, // movq xmm2, r9
            0xC7, 0x04, 0x24, mxp[0], mxp[1], mxp[2], mxp[3], // mov dword [rsp], mxcsr
            0x0F, 0xAE, 0x14, 0x24, // ldmxcsr [rsp]
            0xB8, 0x40, 0x00, 0x50, 0x00, // mov eax, 0x0050_0040
        ];
        let pf_fault_insn: [u8; 3] = [0x48, 0x8B, 0x00]; // mov rax, [rax]
                                                         // Safety: code_hpa and stack_hpa are identity-mapped `.bss` pages owned by core 0.
        unsafe {
            core::ptr::write_bytes(code_hpa as *mut u8, 0xCC, PAGE_SIZE as usize);
            core::ptr::write_bytes(stack_hpa as *mut u8, 0, PAGE_SIZE as usize);
            core::ptr::copy_nonoverlapping(
                syscall_code.as_ptr(),
                code_hpa as *mut u8,
                syscall_code.len(),
            );
            core::ptr::copy_nonoverlapping(
                pf_code.as_ptr(),
                (code_hpa + 0x100) as *mut u8,
                pf_code.len(),
            );
            core::ptr::copy_nonoverlapping(
                pf_fault_insn.as_ptr(),
                (code_hpa + 0x100 + pf_code.len() as u64) as *mut u8,
                pf_fault_insn.len(),
            );
        }

        let user_root = AsidRoot {
            asid: 1,
            pcid: 1,
            root_hpa: user_pml4,
        };
        let xsave_cfg = XsaveConfig::sse_default();
        // Safety: core 0 owns SMOKE_USER_XSAVE and SMOKE_OUT_XSAVE exclusively in `.bss`.
        let (user_xsave, out_xsave) = unsafe {
            let u = (*SMOKE_USER_XSAVE.0.get()).assume_init_mut();
            let o = (*SMOKE_OUT_XSAVE.0.get()).assume_init_mut();
            let ub = u.as_bytes_mut();
            ub[FXSAVE_OFF_FCW..FXSAVE_OFF_FCW + 2].copy_from_slice(&0x037Fu16.to_le_bytes());
            ub[FXSAVE_OFF_MXCSR..FXSAVE_OFF_MXCSR + 4].copy_from_slice(&0x1F80u32.to_le_bytes());
            ub[FXSAVE_OFF_MXCSR_MASK..FXSAVE_OFF_MXCSR_MASK + 4]
                .copy_from_slice(&0xFFFFu32.to_le_bytes());
            ub[XSAVE_OFF_XSTATE_BV..XSAVE_OFF_XSTATE_BV + 8]
                .copy_from_slice(&(XCR0_X87 | XCR0_SSE).to_le_bytes());
            ub[FXSAVE_OFF_XMM0..FXSAVE_OFF_XMM0 + 8]
                .copy_from_slice(&USER_XMM0_INIT[0].to_le_bytes());
            ub[FXSAVE_OFF_XMM0 + 8..FXSAVE_OFF_XMM0 + 16]
                .copy_from_slice(&USER_XMM0_INIT[1].to_le_bytes());
            (u, o)
        };

        let user_segments = SegmentBases {
            fs_base: USER_FS_BASE,
            gs_base: USER_GS_BASE,
            kernel_gs_base: 0,
        };
        let hv_segments = SegmentBases {
            fs_base: HV_FS_SENTINEL,
            gs_base: HV_GS_SENTINEL,
            kernel_gs_base: 0,
        };

        // Safety: core 0 runs at CPL0 with SSE/XSAVE enabled.
        let mut msr = unsafe { HardwareMsrBackend::new() };
        hv_segments
            .restore(&mut msr)
            .expect("seed HV segment bases");
        write_xmm0_raw(&HV_XMM0_SENTINEL);
        assert_eq!(read_mxcsr_raw(), HV_MXCSR_SENTINEL);

        // 1. Live CPL3 SYSCALL round-trip with ALL callee-saved GPRs + RIP/RFLAGS
        //    + FS/GS + pre-Rust XSAVE64 (XMM0/XMM1/XMM2/MXCSR) capture.
        let entry_gprs =
            SavedGprs::new_user_entry(USER_CODE_VA, USER_STACK_RSP, RFLAGS_IF | RFLAGS_ALWAYS_1);
        // Safety: core 0 runs on hv_cr3[0] with HV04/HV06/HV07/HV14 installed and IF=0.
        let exit = unsafe {
            execute_user_asid_via_trampoline(
                user_root,
                &entry_gprs,
                &user_segments,
                user_xsave,
                out_xsave,
                &xsave_cfg,
            )
        }
        .expect("HV14 QEMU SYSCALL round-trip");
        // Safety: reading CR3 at CPL0.
        assert_eq!(unsafe { gdt_idt::read_cr3() }, hv_cr3_0);
        assert_eq!(SegmentBases::save(&msr), hv_segments);
        assert_eq!(read_xmm0_raw(), HV_XMM0_SENTINEL);
        assert_eq!(read_mxcsr_raw(), HV_MXCSR_SENTINEL);

        let expected_next_rip = USER_CODE_VA + (syscall_code.len() - 1) as u64;
        assert_eq!(exit.reason, UserExitReason::Syscall);
        assert_eq!(exit.gprs.rax, 0x2A);
        assert_eq!(exit.gprs.rdi, 0x1234);
        assert_eq!(exit.gprs.rbx, 0xB4B3_B2B1);
        assert_eq!(exit.gprs.rbp, 0xC4C3_C2C1);
        assert_eq!(exit.gprs.r12, 0xD4D3_D2D1);
        assert_eq!(exit.gprs.r13, 0xE4E3_E2E1);
        assert_eq!(exit.gprs.r14, 0xF4F3_F2F1);
        assert_eq!(exit.gprs.r15, 0x4433_2211);
        assert_eq!(exit.gprs.rcx, expected_next_rip);
        assert_eq!(exit.gprs.rip, expected_next_rip);
        assert_eq!(exit.gprs.r11, RFLAGS_IF | RFLAGS_ALWAYS_1);
        assert_eq!(exit.gprs.rflags, RFLAGS_IF | RFLAGS_ALWAYS_1);
        assert_eq!(exit.gprs.rsp, USER_STACK_RSP);
        let user_regs = exit
            .gprs
            .to_user_regs(exit.segments.fs_base, exit.segments.gs_base);
        assert_eq!(user_regs.rip, expected_next_rip);
        assert_eq!(user_regs.rflags, RFLAGS_IF | RFLAGS_ALWAYS_1);
        assert_eq!(exit.segments.fs_base, USER_FS_BASE);
        assert_eq!(exit.segments.gs_base, USER_GS_BASE);
        let bytes = out_xsave.as_bytes();
        assert_eq!(
            u32::from_le_bytes([
                bytes[FXSAVE_OFF_MXCSR],
                bytes[FXSAVE_OFF_MXCSR + 1],
                bytes[FXSAVE_OFF_MXCSR + 2],
                bytes[FXSAVE_OFF_MXCSR + 3],
            ]),
            USER_MXCSR_SYSCALL
        );
        assert_eq!(
            read_u64_le_at(bytes, FXSAVE_OFF_XMM0),
            USER_XMM0_INIT[0].wrapping_add(USER_XMM1_DELTA)
        );
        assert_eq!(
            read_u64_le_at(bytes, FXSAVE_OFF_XMM0 + 8),
            USER_XMM0_INIT[1]
        );
        assert_eq!(read_u64_le_at(bytes, FXSAVE_OFF_XMM1), USER_XMM1_DELTA);
        assert_eq!(read_u64_le_at(bytes, FXSAVE_OFF_XMM1 + 8), 0);
        assert_eq!(read_u64_le_at(bytes, FXSAVE_OFF_XMM2), USER_XMM2_SYSCALL);
        assert_eq!(read_u64_le_at(bytes, FXSAVE_OFF_XMM2 + 8), 0);

        // 2. Live CPL3 #PF round-trip verifying ALL live mutated GPRs + CR2
        //    + FS/GS + pre-Rust XSAVE64 (XMM0/XMM1/XMM2/MXCSR) capture.
        let pf_gprs =
            SavedGprs::new_user_entry(USER_PF_VA, USER_STACK_RSP, RFLAGS_IF | RFLAGS_ALWAYS_1);
        // Safety: core 0 runs on hv_cr3[0] with HV04/HV06/HV07/HV14 installed and IF=0.
        let pf_exit = unsafe {
            execute_user_asid_via_trampoline(
                user_root,
                &pf_gprs,
                &user_segments,
                user_xsave,
                out_xsave,
                &xsave_cfg,
            )
        }
        .expect("HV14 QEMU #PF round-trip");
        // Safety: reading CR3 at CPL0.
        assert_eq!(unsafe { gdt_idt::read_cr3() }, hv_cr3_0);
        assert_eq!(SegmentBases::save(&msr), hv_segments);
        assert_eq!(read_xmm0_raw(), HV_XMM0_SENTINEL);
        assert_eq!(read_mxcsr_raw(), HV_MXCSR_SENTINEL);

        assert_eq!(pf_exit.reason, UserExitReason::PageFault);
        assert_eq!(pf_exit.frame.cr2, FAULT_TARGET_VA);
        assert_eq!(pf_exit.frame.error_code, 0x4); // P=0, W=0, U=1
        assert_eq!(pf_exit.gprs.rax, FAULT_TARGET_VA);
        assert_eq!(pf_exit.gprs.rbx, 0x11);
        assert_eq!(pf_exit.gprs.rbp, 0x22);
        assert_eq!(pf_exit.gprs.rdi, 0x33);
        assert_eq!(pf_exit.gprs.rsi, 0x44);
        assert_eq!(pf_exit.gprs.rdx, 0x55);
        assert_eq!(pf_exit.gprs.r12, 0x66);
        assert_eq!(pf_exit.gprs.r13, 0x77);
        assert_eq!(pf_exit.segments.fs_base, USER_FS_BASE);
        assert_eq!(pf_exit.segments.gs_base, USER_GS_BASE);
        let pf_bytes = out_xsave.as_bytes();
        assert_eq!(
            u32::from_le_bytes([
                pf_bytes[FXSAVE_OFF_MXCSR],
                pf_bytes[FXSAVE_OFF_MXCSR + 1],
                pf_bytes[FXSAVE_OFF_MXCSR + 2],
                pf_bytes[FXSAVE_OFF_MXCSR + 3],
            ]),
            USER_MXCSR_PF
        );
        assert_eq!(
            read_u64_le_at(pf_bytes, FXSAVE_OFF_XMM0),
            USER_XMM0_INIT[0].wrapping_add(USER_XMM1_DELTA)
        );
        assert_eq!(
            read_u64_le_at(pf_bytes, FXSAVE_OFF_XMM0 + 8),
            USER_XMM0_INIT[1]
        );
        assert_eq!(read_u64_le_at(pf_bytes, FXSAVE_OFF_XMM1), USER_XMM1_DELTA);
        assert_eq!(read_u64_le_at(pf_bytes, FXSAVE_OFF_XMM1 + 8), 0);
        assert_eq!(read_u64_le_at(pf_bytes, FXSAVE_OFF_XMM2), USER_XMM2_PF);
        assert_eq!(read_u64_le_at(pf_bytes, FXSAVE_OFF_XMM2 + 8), 0);

        SegmentBases::zeroed()
            .restore(&mut msr)
            .expect("restore zero HV segment bases");
        assert_eq!(USER_CODE64_SELECTOR, 0x23);
        user_root
    }

    static CORE0_SHARED_STATE: cvm_hv::events_timer::AtomicVcpuSharedState =
        cvm_hv::events_timer::AtomicVcpuSharedState::new();

    fn init_core0_events_timer() {
        use cvm_hv::events_timer::{
            arch::{detect_tsc_khz, rdtsc, HardwareHaltCpu},
            handle_set_timer, poll_or_halt_with_backend, PvClockParams, SharedStateOps, TscScale,
        };
        use cvm_hv::scheduler::CoreScheduler;
        use hv_abi::EV_TIMER;

        let tsc_khz = detect_tsc_khz();
        let scale = TscScale::from_tsc_khz(tsc_khz).expect("valid TSC scale");
        let t0_tsc = rdtsc();
        let params = PvClockParams::new(scale, t0_tsc, 0, 0).expect("valid pv clock params");
        params
            .publish_to(&CORE0_SHARED_STATE)
            .expect("publish pv clock params");

        let read_back = CORE0_SHARED_STATE.read_time_params();
        assert_eq!(read_back.scale.mult, scale.mult);
        assert_eq!(read_back.scale.shift, scale.shift);
        assert_eq!(read_back.tsc_epoch_raw, t0_tsc);
        assert_eq!(
            CORE0_SHARED_STATE.load_seq(Ordering::Acquire) & 1,
            0,
            "seqlock must be even after publish"
        );

        let t1_tsc = rdtsc();
        let now_ns = read_back
            .monotonic_ns_from_tsc(t1_tsc)
            .expect("monotonic conversion");

        let mut sched = CoreScheduler::new(0);
        sched.register(1).expect("register smoke partition");
        let base_ns = now_ns.saturating_add(1_000_000);
        let host_dl = sched.start(base_ns).expect("start core 0 scheduler");
        assert_eq!(host_dl, base_ns.saturating_add(HOST_QUANTUM_NS));

        // Far-future SetTimer must not postpone the 2 ms host quantum.
        let far = handle_set_timer(
            &mut sched,
            1,
            &CORE0_SHARED_STATE,
            base_ns,
            base_ns.saturating_add(100_000_000),
        )
        .expect("far-future SetTimer");
        assert_eq!(far.effective_lapic_deadline_ns, Some(host_dl));
        assert_eq!(sched.host_quantum_deadline_ns(), host_dl);

        // Past nonzero SetTimer immediately latches EV_TIMER without halting.
        let expired = handle_set_timer(
            &mut sched,
            1,
            &CORE0_SHARED_STATE,
            base_ns,
            base_ns.saturating_sub(1),
        )
        .expect("immediate SetTimer");
        assert!(expired.expired_immediately);
        assert_eq!(
            CORE0_SHARED_STATE.load_pending_events(Ordering::Acquire),
            EV_TIMER
        );

        // PollOrHalt runs CLI, sees EV_TIMER pending, and returns without STI; HLT.
        let mut cpu = HardwareHaltCpu;
        let poll_out = poll_or_halt_with_backend(
            &mut sched,
            1,
            &CORE0_SHARED_STATE,
            &mut || base_ns,
            &mut cpu,
        )
        .expect("PollOrHalt immediate return");
        assert!(!poll_out.halted());
        assert_eq!(poll_out.events(), EV_TIMER);
        CORE0_SHARED_STATE.reset_zeroed();
    }

    static CORE0_ACTIVE_USERS: cvm_hv::p0_gate::ActiveUserTracker =
        cvm_hv::p0_gate::ActiveUserTracker::new();
    static IRQ_INJECT_FIRED: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    struct NoopEventIpi;
    impl cvm_hv::p0_gate::EventIpiSender for NoopEventIpi {
        fn send_event_ipi(
            &mut self,
            _target_core_id: u16,
        ) -> Result<(), cvm_hv::p0_gate::P0GateError> {
            Ok(())
        }
    }

    struct SmokeP0Mem;
    impl cvm_hv::p0_gate::P0MemIo for SmokeP0Mem {
        fn read_p0_bytes(&self, _gpa: u64, _dst: &mut [u8]) -> Result<(), HvStatus> {
            Err(HvStatus::Efault)
        }
        fn write_p0_bytes(&mut self, _gpa: u64, _src: &[u8]) -> Result<(), HvStatus> {
            Err(HvStatus::Efault)
        }
    }

    fn build_core0_p0_smoke_map() -> cvm_hv::partition_map::StaticPartitionMap {
        use cvm_hv::partition_map::{
            HpaRange, PartitionKind, PartitionSlice, PtFramePool, StaticPartitionMap,
            AGENT_FIXED_KERNEL_MEM, MAX_P0_WORKERS, MAX_PARTITIONS,
        };
        let mut map = StaticPartitionMap {
            hv_reserved: HpaRange::new(0x0200_0000, 0x0080_0000),
            swiotlb: HpaRange::new(0x0280_0000, 0x0080_0000),
            pt_pool: PtFramePool::new(HpaRange::new(0x0300_0000, 0x0100_0000)),
            p0_worker_cores: [0; MAX_P0_WORKERS],
            p0_worker_count: 1,
            total_cores: 1,
            partitions: [None; MAX_PARTITIONS],
            partition_count: 2,
        };
        map.partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(0x0400_0000, 0x0100_0000),
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            kernel_typed_len: 0,
            dma_offset: 0,
            pt_quota_frames: 64,
        });
        map.partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0500_0000, 0x0300_0000),
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            pt_quota_frames: 64,
        });
        map
    }

    fn test_event_irq_handler(
        vector: u8,
        _frame: &cvm_hv::exceptions::ExceptionFrame,
        _gprs: &cvm_hv::exceptions::SavedExceptionGprs,
    ) -> bool {
        // Safety: hv_cr3[0] maps LAPIC_DEFAULT_BASE RW-, NX, PCD, PWT, U/S=0.
        let lapic = unsafe { Lapic::from_mmio_base(LAPIC_DEFAULT_BASE) };
        lapic.send_eoi();

        if vector != LAPIC_TIMER_VECTOR {
            return false;
        }

        let map = build_core0_p0_smoke_map();
        let agent_shared: [&[&cvm_hv::events_timer::AtomicVcpuSharedState]; 2] =
            [&[], &[&CORE0_SHARED_STATE]];
        let queues = cvm_hv::p0_gate::SnapAckQueueTable::new();
        let mut p0_mem = SmokeP0Mem;
        let mut no_ipi = NoopEventIpi;
        let mut ext = cvm_hv::p0_gate::NoP0Extension;
        #[cfg(feature = "test-console")]
        let mut console = cvm_hv::p0_gate::SerialConsoleSink;
        let regs = cvm_hv::syscall::HypercallRegs {
            rax: hv_abi::P0CallNumber::InjectAgentEvent.as_u64(),
            rdi: 1, // target agent 1 (running user ASID on core 0)
            rsi: u64::from(hv_abi::EV_VIRTIO_BLK),
            ..cvm_hv::syscall::HypercallRegs::default()
        };
        let res = cvm_hv::p0_gate::dispatch_p0_call(
            &map,
            0, // Partition 0 caller
            0, // core 0
            0, // worker 0
            0x0010_0000,
            &regs,
            &agent_shared,
            None,
            &CORE0_ACTIVE_USERS,
            &queues,
            &mut p0_mem,
            &mut no_ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console,
        );
        assert_eq!(res, cvm_hv::syscall::HypercallResult::status(HvStatus::Ok));
        assert!(CORE0_ACTIVE_USERS.take_local_interrupt(0));
        IRQ_INJECT_FIRED.store(true, Ordering::Release);

        // Clear custom override so the real hardware self-IPI on vector 0x42
        // runs through the default production `default_event_irq_handler`, which
        // sends EOI and unwinds CPL3 `user_root` with `UserExitReason::PendingEvent`.
        cvm_hv::p0_gate::arch::clear_event_irq_handler();
        // Safety: slot 0 is initialized and only read via shared `&PerCoreState` after boot.
        let core0: &PerCoreState = unsafe { &*PER_CORE_STATES.0[0].get() };
        cvm_hv::p0_gate::send_event_ipi_via_lapic(&lapic, core::slice::from_ref(core0), 0)
            .expect("HV17 real xAPIC self-IPI on vector 0x42");
        false
    }

    fn test_core0_p0_gate_and_event_inject(
        hv_cr3_0: u64,
        user_root: cvm_hv::address_space::AsidRoot,
        lapic: &Lapic,
    ) {
        use cvm_hv::context_switch::{HardwareMsrBackend, SavedGprs, SegmentBases, XsaveConfig};
        use cvm_hv::events_timer::SharedStateOps;
        use cvm_hv::p0_gate::{dispatch_p0_call, NoP0Extension, SnapAckQueueTable};
        use cvm_hv::run_user::arch::execute_user_asid_via_trampoline;
        use cvm_hv::syscall::{HypercallRegs, HypercallResult, RFLAGS_ALWAYS_1, RFLAGS_IF};
        use hv_abi::{UserExitReason, EV_VIRTIO_BLK};

        const USER_CODE_VA: u64 = 0x0040_0000;
        const USER_SPIN_OFF: u64 = 0x200;
        const USER_SPIN_VA: u64 = USER_CODE_VA + USER_SPIN_OFF;
        const USER_STACK_RSP: u64 = 0x0040_1F00;
        const HV_FS_SENTINEL: u64 = 0x0000_0000_0071_3333;
        const HV_GS_SENTINEL: u64 = 0x0000_0000_0071_4444;
        const HV_XMM0_SENTINEL: [u64; 2] = [0x2222_3333_4444_5555, 0x6666_7777_8888_9999];
        const HV_MXCSR_SENTINEL: u32 = 0x1F80;

        // 1. Verify Partition 0 call gate rejects agent callers uniformly with Eperm
        //    across 0x0100..=0x0107 (including 0x0106 regardless of `test-console`).
        let map = build_core0_p0_smoke_map();
        let agent_shared: [&[&cvm_hv::events_timer::AtomicVcpuSharedState]; 2] =
            [&[], &[&CORE0_SHARED_STATE]];
        let queues = SnapAckQueueTable::new();
        let mut p0_mem = SmokeP0Mem;
        let mut ipi = NoopEventIpi;
        let mut ext = NoP0Extension;
        #[cfg(feature = "test-console")]
        let mut console = cvm_hv::p0_gate::SerialConsoleSink;

        for call_nr in 0x0100u64..=0x0107u64 {
            let regs = HypercallRegs {
                rax: call_nr,
                rdi: 0xDEAD_BEEF,
                rsi: 0xCAFE,
                rdx: 0x1234,
                r10: 0x5678,
                ..HypercallRegs::default()
            };
            let res = dispatch_p0_call(
                &map,
                1, // agent caller
                0,
                0,
                0x0010_0000,
                &regs,
                &agent_shared,
                None,
                &CORE0_ACTIVE_USERS,
                &queues,
                &mut p0_mem,
                &mut ipi,
                &mut ext,
                #[cfg(feature = "test-console")]
                &mut console,
            );
            assert_eq!(res, HypercallResult::status(HvStatus::Eperm));
        }

        #[cfg(not(feature = "test-console"))]
        {
            let regs = HypercallRegs {
                rax: 0x0106,
                ..HypercallRegs::default()
            };
            let res = dispatch_p0_call(
                &map,
                0, // Partition 0 caller
                0,
                0,
                0x0010_0000,
                &regs,
                &agent_shared,
                None,
                &CORE0_ACTIVE_USERS,
                &queues,
                &mut p0_mem,
                &mut ipi,
                &mut ext,
            );
            assert_eq!(res, HypercallResult::status(HvStatus::Enosys));
        }

        // 2. Write a tiny CPL3 loop into USER_SMOKE_PAGES code page (+0x200):
        //      mov ebx, 0x12345678   (5 bytes)
        //      mov r12d, 0xCAFEBABE  (6 bytes)
        //      1: jmp 1b             (2 bytes)
        let spin_code: [u8; 13] = [
            0xBB, 0x78, 0x56, 0x34, 0x12, // mov ebx, 0x12345678
            0x41, 0xBC, 0xBE, 0xBA, 0xFE, 0xCA, // mov r12d, 0xCAFEBABE
            0xEB, 0xFE, // jmp .
        ];
        let code_hpa = (USER_SMOKE_PAGES.0.get() as u64) + 4 * PAGE_SIZE;
        // Safety: code_hpa is an identity-mapped `.bss` page owned exclusively by core 0.
        unsafe {
            core::ptr::copy_nonoverlapping(
                spin_code.as_ptr(),
                (code_hpa + USER_SPIN_OFF) as *mut u8,
                spin_code.len(),
            );
        }

        CORE0_SHARED_STATE.reset_zeroed();
        IRQ_INJECT_FIRED.store(false, Ordering::Release);
        assert!(CORE0_ACTIVE_USERS
            .try_enter_user_asid(0, 1, &CORE0_SHARED_STATE)
            .expect("enter user ASID tracking"));

        // Safety: core 0 runs at CPL0 with SSE/XSAVE enabled.
        let mut msr = unsafe { HardwareMsrBackend::new() };
        let hv_segments = SegmentBases {
            fs_base: HV_FS_SENTINEL,
            gs_base: HV_GS_SENTINEL,
            kernel_gs_base: 0,
        };
        hv_segments
            .restore(&mut msr)
            .expect("seed HV segment bases for HV17");
        write_xmm0_raw(&HV_XMM0_SENTINEL);
        assert_eq!(read_mxcsr_raw(), HV_MXCSR_SENTINEL);

        let xsave_cfg = XsaveConfig::sse_default();
        // Safety: core 0 owns SMOKE_USER_XSAVE and SMOKE_OUT_XSAVE exclusively.
        let (user_xsave, out_xsave) = unsafe {
            let u = (*SMOKE_USER_XSAVE.0.get()).assume_init_mut();
            let o = (*SMOKE_OUT_XSAVE.0.get()).assume_init_mut();
            (u, o)
        };

        // Install IRQ handler and arm unmasked one-shot LAPIC timer (~1 ms) so
        // the timer ISR fires while core 0 executes CPL3 inside `user_root`.
        cvm_hv::p0_gate::arch::register_event_irq_handler(test_event_irq_handler);
        let ticks = ns_to_lapic_ticks(1_000_000, 62_500_000).expect("valid timer ticks");
        lapic
            .configure_timer(
                DCR_DIV_BY_16,
                LAPIC_TIMER_VECTOR,
                TimerMode::OneShot,
                false, // unmasked!
                ticks,
            )
            .expect("arm unmasked LAPIC timer for HV17");

        let spin_gprs =
            SavedGprs::new_user_entry(USER_SPIN_VA, USER_STACK_RSP, RFLAGS_IF | RFLAGS_ALWAYS_1);
        // Safety: core 0 runs on hv_cr3[0] with IF=0; iretq enables IF=1 in CPL3.
        let exit = unsafe {
            execute_user_asid_via_trampoline(
                user_root,
                &spin_gprs,
                &SegmentBases::zeroed(),
                user_xsave,
                out_xsave,
                &xsave_cfg,
            )
        }
        .expect("HV17 QEMU event-injection round-trip");

        // Re-mask timer and clear handler immediately after returning to hv_cr3[0].
        lapic
            .configure_timer(
                DCR_DIV_BY_16,
                LAPIC_TIMER_VECTOR,
                TimerMode::OneShot,
                true,
                0,
            )
            .expect("remask LAPIC timer");
        cvm_hv::p0_gate::arch::clear_event_irq_handler();

        // Safety: reading CR3 at CPL0.
        assert_eq!(unsafe { gdt_idt::read_cr3() }, hv_cr3_0);
        assert!(IRQ_INJECT_FIRED.load(Ordering::Acquire));
        assert_eq!(exit.reason, UserExitReason::PendingEvent);
        assert!(
            exit.gprs.rip >= USER_SPIN_VA && exit.gprs.rip <= USER_SPIN_VA + 11,
            "unexpected interrupted RIP {:#x}",
            exit.gprs.rip
        );
        if exit.gprs.rip == USER_SPIN_VA + 11 {
            assert_eq!(exit.gprs.rbx, 0x1234_5678);
            assert_eq!(exit.gprs.r12, 0xCAFE_BABE);
        }
        assert_eq!(
            CORE0_SHARED_STATE.load_pending_events(Ordering::Acquire) & EV_VIRTIO_BLK,
            EV_VIRTIO_BLK
        );
        assert_eq!(SegmentBases::save(&msr), hv_segments);
        assert_eq!(read_xmm0_raw(), HV_XMM0_SENTINEL);
        assert_eq!(read_mxcsr_raw(), HV_MXCSR_SENTINEL);

        CORE0_ACTIVE_USERS.exit_user_asid(0, 1);
        assert!(
            !CORE0_ACTIVE_USERS
                .try_enter_user_asid(0, 1, &CORE0_SHARED_STATE)
                .expect("re-check pending event blocks reentry"),
            "must refuse user ASID re-entry while unmasked EV_VIRTIO_BLK is pending"
        );
        CORE0_SHARED_STATE.reset_zeroed();
        SegmentBases::zeroed()
            .restore(&mut msr)
            .expect("restore zero HV segment bases");
    }

    #[repr(C, align(4096))]
    struct StaticBounceBuf(UnsafeCell<[u8; 32 * 1024]>);
    // Safety: accessed exclusively by core 0 during boot smoke test.
    unsafe impl Sync for StaticBounceBuf {}

    static CORE0_BOUNCE_BYTES: StaticBounceBuf = StaticBounceBuf(UnsafeCell::new([0u8; 32 * 1024]));

    struct StaticBounceSvcSlot(UnsafeCell<cvm_hv::bounce_io::BounceIoService>);
    // Safety: accessed exclusively by core 0 during boot smoke test.
    unsafe impl Sync for StaticBounceSvcSlot {}

    static CORE0_BOUNCE_SVC: StaticBounceSvcSlot =
        StaticBounceSvcSlot(UnsafeCell::new(cvm_hv::bounce_io::BounceIoService::empty()));

    struct SmokeBounceP0Mem {
        buf: [u8; 1024],
        base_gpa: u64,
    }

    impl cvm_hv::p0_gate::P0MemIo for SmokeBounceP0Mem {
        fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            let off = gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)? as usize;
            let end = off.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
            if end > self.buf.len() {
                return Err(HvStatus::Efault);
            }
            dst.copy_from_slice(&self.buf[off..end]);
            Ok(())
        }
        fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            let off = gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)? as usize;
            let end = off.checked_add(src.len()).ok_or(HvStatus::Efault)?;
            if end > self.buf.len() {
                return Err(HvStatus::Efault);
            }
            self.buf[off..end].copy_from_slice(src);
            Ok(())
        }
    }

    fn test_core0_bounce_io() {
        use cvm_hv::bounce_io::{
            arch::VolatileBounceMem, encode_bounce_desc_le, BounceIoError, SplitVirtqueue,
            UpstreamDeviceEntry, UpstreamDeviceKind, VirtqSegment, BOUNCE_DESC_WIRE_LEN,
            VIRTIO_BLK_F_FLUSH, VIRTIO_F_VERSION_1, VIRTQ_USED_ELEM_LEN,
        };
        use hv_abi::{BounceIoDesc, BounceIoOp};

        const P0_RODATA_END: u64 = 0x0010_0000;
        let mut map = build_core0_p0_smoke_map();
        map.total_cores = 2;
        if let Some(agent) = map.partitions[1].as_mut() {
            agent.core_id = 1;
        }

        // Safety: core 0 owns CORE0_BOUNCE_SVC exclusively during boot smoke check.
        let svc = unsafe { &mut *CORE0_BOUNCE_SVC.0.get() };
        svc.init_from_partition_map(&map, P0_RODATA_END)
            .expect("HV18 BounceIoService");

        // Verify confinement predicates distinguish L0_SWIOTLB from private RAM.
        assert!(svc.arena().is_swiotlb_range(map.swiotlb.base, PAGE_SIZE));
        assert!(!svc
            .arena()
            .is_swiotlb_range(map.hv_reserved.base, PAGE_SIZE));
        assert!(!svc
            .arena()
            .is_swiotlb_range(map.pt_pool.hpa.base, PAGE_SIZE));
        assert!(!svc
            .arena()
            .is_swiotlb_range(map.p0_slice().unwrap().hpa.base, PAGE_SIZE));
        assert!(svc.arena().contains_frame(map.swiotlb.base / PAGE_SIZE));
        assert!(!svc.arena().contains_frame(map.pt_pool.hpa.base / PAGE_SIZE));

        svc.register_device(UpstreamDeviceEntry {
            device_id: 0,
            kind: UpstreamDeviceKind::Blk,
            capacity_sectors: 256,
            negotiated_features: VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
            online: true,
        })
        .expect("register smoke blk device");

        // Safety: CORE0_BOUNCE_BYTES is a static 32 KiB page-aligned `.bss` buffer owned by core 0.
        let mut bounce_mem =
            unsafe { VolatileBounceMem::new(CORE0_BOUNCE_BYTES.0.get() as *mut u8, 32 * 1024) };
        let mut p0_mem = SmokeBounceP0Mem {
            buf: [0; 1024],
            base_gpa: P0_RODATA_END,
        };

        // Non-P0 caller must be rejected with Eperm.
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 1, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Err(BounceIoError::NotPartition0 {
                caller_partition_id: 1
            })
        );

        // Exercise Write loopback + copy-in isolation + zeroize-on-free.
        p0_mem.buf[0x100..0x300].fill(0x5A);
        let write_desc = BounceIoDesc {
            req_id: 1,
            buf_gpa: P0_RODATA_END + 0x100,
            lba: 0,
            op: BounceIoOp::Write.as_u16(),
            device_id: 0,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.buf[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(write_desc));
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Ok(1)
        );
        p0_mem.buf[0x100..0x300].fill(0xEE);
        let mut check = [0u8; 4];
        <VolatileBounceMem as cvm_hv::bounce_io::BounceMem>::read_swiotlb(
            &bounce_mem,
            0,
            &mut check,
        )
        .expect("read bounce slot");
        assert_eq!(check, [0x5A; 4]);

        let comp = svc
            .complete_in_flight(1, HvStatus::Ok, 512, &mut p0_mem, &mut bounce_mem)
            .expect("complete write");
        assert_eq!(comp.status, HvStatus::Ok as u32);
        <VolatileBounceMem as cvm_hv::bounce_io::BounceMem>::read_swiotlb(
            &bounce_mem,
            0,
            &mut check,
        )
        .expect("read zeroized slot");
        assert_eq!(check, [0u8; 4]);
        assert_eq!(
            svc.handle_bounce_io_poll(&map, 0, P0_RODATA_END + 0x380, 2, &mut p0_mem),
            Ok(1)
        );

        // Exercise L0_SWIOTLB-confined split virtqueue + private-RAM segment rejection.
        // Keep vq_arena in static storage to avoid placing it on the boot stack.
        struct StaticArenaSlot(UnsafeCell<cvm_hv::bounce_io::BounceArena>);
        // Safety: accessed exclusively by core 0 during boot smoke test.
        unsafe impl Sync for StaticArenaSlot {}
        static CORE0_VQ_ARENA: StaticArenaSlot =
            StaticArenaSlot(UnsafeCell::new(cvm_hv::bounce_io::BounceArena::empty()));
        // Safety: core 0 owns CORE0_VQ_ARENA exclusively.
        let vq_arena = unsafe { &mut *CORE0_VQ_ARENA.0.get() };
        vq_arena
            .init_from_partition_map(&map)
            .expect("init vq arena");
        let mut vq = SplitVirtqueue::init_in_swiotlb(vq_arena, 4, &mut bounce_mem)
            .expect("init split virtqueue");
        assert!(matches!(
            vq.push_chain(
                vq_arena,
                &[VirtqSegment {
                    hpa: map.p0_slice().unwrap().hpa.base,
                    len: 512,
                    device_writable: false,
                }],
                &mut bounce_mem,
            ),
            Err(BounceIoError::AddressOutsideSwiotlb { .. })
        ));
        let data = vq_arena
            .alloc_extent(512, &mut bounce_mem)
            .expect("alloc vq data extent");
        let head = vq
            .push_chain(
                vq_arena,
                &[VirtqSegment {
                    hpa: data.hpa,
                    len: 512,
                    device_writable: true,
                }],
                &mut bounce_mem,
            )
            .expect("push confined chain");
        let used_base = vq.ring_extent().swiotlb_offset() + vq.layout().used_offset;
        let mut elem = [0u8; VIRTQ_USED_ELEM_LEN];
        elem[0..4].copy_from_slice(&u32::from(head).to_le_bytes());
        elem[4..8].copy_from_slice(&512u32.to_le_bytes());
        <VolatileBounceMem as cvm_hv::bounce_io::BounceMem>::write_swiotlb(
            &mut bounce_mem,
            used_base + 4,
            &elem,
        )
        .expect("write mock used elem");
        <VolatileBounceMem as cvm_hv::bounce_io::BounceMem>::write_swiotlb(
            &mut bounce_mem,
            used_base + 2,
            &1u16.to_le_bytes(),
        )
        .expect("write mock used idx");
        let popped = vq.pop_used(&bounce_mem).expect("pop used").expect("some");
        assert_eq!(popped.head_desc, head);
        assert_eq!(popped.bytes_written, 512);
        vq_arena
            .free_extent(data, &mut bounce_mem)
            .expect("free data extent");
        vq.quarantine_ring(vq_arena, 0).expect("quarantine ring");
        vq.release_ring(vq_arena, &mut bounce_mem)
            .expect("release ring");
        assert_eq!(vq_arena.used_frames(), 0);
        assert_eq!(svc.arena().used_frames(), 0);
    }

    #[cfg(feature = "hv30-conformance")]
    mod hv30 {
        use core::cell::UnsafeCell;
        use core::mem::offset_of;
        use core::sync::atomic::{fence, AtomicU32, Ordering};

        use cvm_hv::address_space::AddressSpaceSet;
        use cvm_hv::context_switch::{
            CoreEntryStacks, SavedGprs, SegmentBases, XsaveArea, XsaveConfig, XCR0_SSE, XCR0_X87,
        };
        use cvm_hv::dma_notify::{DmaNotifyError, DoorbellIpiSender, WorkerDoorbellTable};
        use cvm_hv::elf_loader::{stage_elf_into_ram, validate_elf64, ElfError, PartitionRam};
        use cvm_hv::events_timer::{
            arch::{detect_tsc_khz, rdtsc},
            AtomicVcpuSharedState, HaltCpuBackend, PvClockParams, SharedStateOps, TscScale,
        };
        use cvm_hv::gdt_idt;
        use cvm_hv::lapic::LapicError;
        use cvm_hv::mmu_batch::{decode_mmu_op_words, DmaOpReader};
        use cvm_hv::mmu_map::{InvpcidDescriptor, InvpcidKind, TlbInvalidator};
        use cvm_hv::p0_gate::{
            dispatch_unified_hypercall, ActiveUserTracker, DmaArenaReader, EventIpiSender,
            NoP0Extension, P0GateError, P0MemIo, SnapAckQueueTable, UnifiedDispatchCtx,
        };
        use cvm_hv::page_table::{FrameId, PageTableMemory, ENTRIES_PER_TABLE};
        use cvm_hv::partition_map::{
            HpaRange, PartitionKind, PartitionSlice, PtFramePool, StaticPartitionMap,
            AGENT_DMA_ARENA_SIZE, MAX_P0_WORKERS, MAX_PARTITIONS,
        };
        use cvm_hv::run_user::{
            arch::execute_user_asid_via_trampoline, UserExitTrap, UserRunBackend, USER_REGS_SIZE,
        };
        use cvm_hv::scheduler::{CoreScheduler, QuantumTimerBackend};
        use cvm_hv::syscall::{
            sanitize_sysret_rflags, HypercallRegs, HypercallResult, RFLAGS_ALWAYS_1, RFLAGS_IF,
        };
        use hv_abi::arena::{
            ConsoleRingHeader, CONSOLE_RING, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN,
        };
        use hv_abi::{
            snap_ctrl_g2p_slot_offset, BootInfo, HvCallNumber, HvStatus, MmuOp, P0CallNumber,
            SnapAck, SnapCommitAckNotice, UserExitReason, BOOT_INFO_MAGIC, BOOT_INFO_VERSION,
            LARGE_PAGE_SIZE, P0_EV_AGENT_DOORBELL, P0_EV_SNAP_ACK, PAGE_SIZE, SNAP_ACK_LEN,
        };

        #[cfg(not(hv30_has_guest_elf))]
        compile_error!(
            "feature `hv30-conformance` requires HV30_GUEST_ELF pointing to the built `hv30-guest` ELF; run ./scripts/run-qemu-hv.sh"
        );
        #[cfg(not(hv30_has_guest_elf))]
        static HV30_GUEST_ELF: &[u8] = &[];
        /// Embedded `hv30-guest` static `ET_EXEC` ELF64 (`ostd-hv` + `frame-mock::contract`).
        #[cfg(hv30_has_guest_elf)]
        static HV30_GUEST_ELF: &[u8] = include_bytes!(env!("HV30_GUEST_ELF"));

        const HV30_AGENT_KERNEL_LEN: u64 = 4 * 1024 * 1024; // 4 MiB (BootInfo + VcpuSharedState + ELF + stack)
        const HV30_AGENT_USER_UNTYPED_LEN: u64 = LARGE_PAGE_SIZE; // 2 MiB
        const HV30_AGENT_RAM_LEN: usize =
            (HV30_AGENT_KERNEL_LEN + AGENT_DMA_ARENA_SIZE + HV30_AGENT_USER_UNTYPED_LEN) as usize; // 22 MiB
        const HV30_PT_POOL_FRAMES: usize = 512; // 2 MiB
        const HV30_PT_POOL_BYTES: usize = HV30_PT_POOL_FRAMES * (PAGE_SIZE as usize);
        const HV30_PT_QUOTA_FRAMES: u32 = 64;
        const HV30_BOOT_INFO_GPA: u64 = PAGE_SIZE;
        const HV30_VCPU_SHARED_GPA: u64 = 2 * PAGE_SIZE;
        const HV30_INITIAL_RSP: u64 = HV30_AGENT_KERNEL_LEN - 0x1000;
        const HV30_P0_RODATA_END: u64 = 0x1000;
        const HV30_P0_MEM_LEN: usize = 16 * 1024;

        /// Expected `SnapAck` published by `frame_mock::contract::check_events_clock_and_snap_ack`.
        const CONTRACT_SNAP_TXG: u64 = 0x0102_0304_0506_0708;
        const CONTRACT_SNAP_HOLD_ID: u64 = 0x1122_3344_5566_7788;

        /// Expected second `SnapAck` published explicitly by `hv30-guest`.
        const GUEST_SNAP_TXG: u64 = 0x0000_0000_0000_0042;
        const GUEST_SNAP_HOLD_ID: u64 = 0x0000_0000_0000_0007;
        const GUEST_SNAP_LINEAGE: [u8; 16] = [
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D,
            0x3E, 0x3F,
        ];
        const GUEST_SNAP_ROOT: [u8; 64] = [0xC3; 64];

        const CONSOLE_HEAD_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, head);
        const CONSOLE_TAIL_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, tail);
        const CONSOLE_EXIT_VALID_OFF: usize =
            CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status_valid);
        const CONSOLE_EXIT_STATUS_OFF: usize =
            CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status);

        const FXSAVE_OFF_FCW: usize = 0x00;
        const FXSAVE_OFF_MXCSR: usize = 0x18;
        const FXSAVE_OFF_MXCSR_MASK: usize = 0x1C;
        const XSAVE_OFF_XSTATE_BV: usize = 512;

        #[repr(C, align(2097152))]
        struct Aligned2M<const N: usize>(UnsafeCell<[u8; N]>);
        // Safety: accessed exclusively by core 0 during HV30 conformance boot check.
        unsafe impl<const N: usize> Sync for Aligned2M<N> {}

        #[repr(C, align(4096))]
        struct Aligned4K<const N: usize>(UnsafeCell<[u8; N]>);
        // Safety: accessed exclusively by core 0 during HV30 conformance boot check.
        unsafe impl<const N: usize> Sync for Aligned4K<N> {}

        struct Hv30XsaveBuf(UnsafeCell<core::mem::MaybeUninit<XsaveArea>>);
        // Safety: accessed exclusively by core 0 during HV30 conformance boot check.
        unsafe impl Sync for Hv30XsaveBuf {}

        static HV30_AGENT_RAM: Aligned2M<HV30_AGENT_RAM_LEN> =
            Aligned2M(UnsafeCell::new([0u8; HV30_AGENT_RAM_LEN]));
        static HV30_PT_POOL: Aligned2M<HV30_PT_POOL_BYTES> =
            Aligned2M(UnsafeCell::new([0u8; HV30_PT_POOL_BYTES]));
        static HV30_P0_MEM_BUF: Aligned4K<HV30_P0_MEM_LEN> =
            Aligned4K(UnsafeCell::new([0u8; HV30_P0_MEM_LEN]));
        static HV30_P0_SHARED: AtomicVcpuSharedState = AtomicVcpuSharedState::new();
        static HV30_DOORBELLS: WorkerDoorbellTable = WorkerDoorbellTable::new();
        static HV30_ACK_QUEUES: SnapAckQueueTable = SnapAckQueueTable::new();
        static HV30_ACTIVE_USERS: ActiveUserTracker = ActiveUserTracker::new();
        static HV30_AGENT_XSAVE: Hv30XsaveBuf =
            Hv30XsaveBuf(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));
        static HV30_AGENT_OUT_XSAVE: Hv30XsaveBuf =
            Hv30XsaveBuf(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));
        static HV30_USER_XSAVE: Hv30XsaveBuf =
            Hv30XsaveBuf(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));
        static HV30_USER_OUT_XSAVE: Hv30XsaveBuf =
            Hv30XsaveBuf(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));
        static HV30_SCRUB_BUF: Aligned4K<4096> = Aligned4K(UnsafeCell::new([0u8; 4096]));

        struct StaticSpaceSetSlot(UnsafeCell<AddressSpaceSet>);
        // Safety: accessed exclusively by core 0 during HV30 conformance boot check.
        unsafe impl Sync for StaticSpaceSetSlot {}
        static HV30_SPACE_SET: StaticSpaceSetSlot =
            StaticSpaceSetSlot(UnsafeCell::new(AddressSpaceSet::new()));

        struct StaticSlot<T>(UnsafeCell<T>);
        // Safety: accessed exclusively by core 0 during HV30 conformance boot check.
        unsafe impl<T> Sync for StaticSlot<T> {}

        static HV30_MAP: StaticSlot<StaticPartitionMap> =
            StaticSlot(UnsafeCell::new(StaticPartitionMap {
                hv_reserved: HpaRange::new(0, 0),
                swiotlb: HpaRange::new(0, 0),
                pt_pool: PtFramePool::new(HpaRange::new(0, 0)),
                p0_worker_cores: [0; MAX_P0_WORKERS],
                p0_worker_count: 0,
                total_cores: 0,
                partitions: [None; MAX_PARTITIONS],
                partition_count: 0,
            }));
        static HV30_BOOT_INFO: StaticSlot<BootInfo> =
            StaticSlot(UnsafeCell::new(BootInfo::zeroed()));
        static HV30_PT_MEM: StaticSlot<Hv30PtMem> = StaticSlot(UnsafeCell::new(Hv30PtMem {
            pool_base: 0,
            used: [false; HV30_PT_POOL_FRAMES],
            live: [0; HV30_PT_POOL_FRAMES],
        }));
        static HV30_SCHEDULER: StaticSlot<CoreScheduler> =
            StaticSlot(UnsafeCell::new(CoreScheduler::new(0)));

        fn init_clean_xsave(slot: &Hv30XsaveBuf) -> &'static mut XsaveArea {
            // Safety: core 0 owns the static XSAVE buffer exclusively.
            let area = unsafe { (*slot.0.get()).assume_init_mut() };
            let b = area.as_bytes_mut();
            b.fill(0);
            b[FXSAVE_OFF_FCW..FXSAVE_OFF_FCW + 2].copy_from_slice(&0x037Fu16.to_le_bytes());
            b[FXSAVE_OFF_MXCSR..FXSAVE_OFF_MXCSR + 4].copy_from_slice(&0x1F80u32.to_le_bytes());
            b[FXSAVE_OFF_MXCSR_MASK..FXSAVE_OFF_MXCSR_MASK + 4]
                .copy_from_slice(&0xFFFFu32.to_le_bytes());
            b[XSAVE_OFF_XSTATE_BV..XSAVE_OFF_XSTATE_BV + 8]
                .copy_from_slice(&(XCR0_X87 | XCR0_SSE).to_le_bytes());
            area
        }

        struct Hv30PtMem {
            pool_base: FrameId,
            used: [bool; HV30_PT_POOL_FRAMES],
            live: [u16; HV30_PT_POOL_FRAMES],
        }

        impl Hv30PtMem {
            fn idx(&self, hpa: FrameId) -> usize {
                let off = hpa
                    .checked_sub(self.pool_base)
                    .expect("Hv30PtMem: HPA below pool_base");
                assert_eq!(off & (PAGE_SIZE - 1), 0, "Hv30PtMem: unaligned HPA");
                let idx = (off / PAGE_SIZE) as usize;
                assert!(idx < HV30_PT_POOL_FRAMES, "Hv30PtMem: HPA out of pool");
                idx
            }
        }

        impl PageTableMemory for Hv30PtMem {
            fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
                let Some(idx) = self.used.iter().position(|&u| !u) else {
                    return Err(HvStatus::Enomem);
                };
                self.used[idx] = true;
                self.live[idx] = 0;
                let hpa = self.pool_base + (idx as u64) * PAGE_SIZE;
                // Safety: identity-mapped `.bss` pool owned exclusively by core 0.
                unsafe {
                    core::ptr::write_bytes(hpa as *mut u8, 0, PAGE_SIZE as usize);
                }
                Ok(hpa)
            }

            fn free_frame(&mut self, frame_hpa: FrameId) {
                let idx = self.idx(frame_hpa);
                assert_eq!(self.live[idx], 0, "Hv30PtMem: freed non-empty table");
                self.used[idx] = false;
            }

            fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
                assert!(index < ENTRIES_PER_TABLE);
                assert_eq!(table_hpa & (PAGE_SIZE - 1), 0);
                assert!(table_hpa != 0 && table_hpa < 0x4000_0000);
                // Safety: validated 4 KiB-aligned frame inside the 1 GiB boot identity map
                // (HV30_PT_POOL or core 0's shared ENTRY_AREA_VA tables during isolation verification).
                unsafe { *(table_hpa as *const u64).add(index) }
            }

            fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
                assert!(index < ENTRIES_PER_TABLE);
                let _ = self.idx(table_hpa);
                // Safety: validated aligned HPA inside identity-mapped HV30_PT_POOL.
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

        struct Hv30Ram {
            base: *mut u8,
            len: u64,
        }

        impl PartitionRam for Hv30Ram {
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
                // Safety: validated slice within HV30_AGENT_RAM owned by core 0.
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
                // Safety: validated range within HV30_AGENT_RAM owned by core 0.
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

        struct Hv30DmaReader {
            dma_base: *const u8,
        }

        impl DmaOpReader for Hv30DmaReader {
            fn copy_mmu_ops(
                &mut self,
                batch_dma_off: u32,
                dst: &mut [MmuOp],
            ) -> Result<(), HvStatus> {
                let byte_len = dst.len().checked_mul(24).ok_or(HvStatus::Einval)?;
                let end = (batch_dma_off as usize)
                    .checked_add(byte_len)
                    .ok_or(HvStatus::Einval)?;
                if end > AGENT_DMA_ARENA_SIZE as usize
                    || !(batch_dma_off as usize).is_multiple_of(8)
                {
                    return Err(HvStatus::Einval);
                }
                for (i, slot) in dst.iter_mut().enumerate() {
                    let off = (batch_dma_off as usize) + i * 24;
                    let mut words = [0u32; 6];
                    for (wi, word) in words.iter_mut().enumerate() {
                        // Safety: `off + wi * 4` is 4-byte aligned and strictly inside `STATIC_DMA_ARENA`.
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

        impl DmaArenaReader for Hv30DmaReader {
            fn copy_arena_bytes(
                &self,
                arena_offset: usize,
                dst: &mut [u8],
            ) -> Result<(), HvStatus> {
                let end = arena_offset
                    .checked_add(dst.len())
                    .ok_or(HvStatus::Einval)?;
                if end > AGENT_DMA_ARENA_SIZE as usize {
                    return Err(HvStatus::Einval);
                }
                // Safety: `[arena_offset, arena_offset + dst.len())` lies inside
                // `STATIC_DMA_ARENA`.
                unsafe { cvm_hv::shared_copy::read_shared(self.dma_base.add(arena_offset), dst) };
                fence(Ordering::Acquire);
                Ok(())
            }
        }

        struct Hv30P0Mem {
            base_gpa: u64,
            buf: &'static mut [u8; HV30_P0_MEM_LEN],
        }

        impl P0MemIo for Hv30P0Mem {
            fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
                let off = gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)? as usize;
                let end = off.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
                if end > self.buf.len() {
                    return Err(HvStatus::Efault);
                }
                dst.copy_from_slice(&self.buf[off..end]);
                Ok(())
            }

            fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
                let off = gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)? as usize;
                let end = off.checked_add(src.len()).ok_or(HvStatus::Efault)?;
                if end > self.buf.len() {
                    return Err(HvStatus::Efault);
                }
                self.buf[off..end].copy_from_slice(src);
                Ok(())
            }
        }

        struct Hv30Tlb {
            hv_cr3: u64,
        }

        impl TlbInvalidator for Hv30Tlb {
            fn invpcid(&mut self, _kind: InvpcidKind, _desc: InvpcidDescriptor) {
                // Reload CR3 to flush non-global TLB entries unconditionally on TCG
                // without requiring CR4.PCIDE.
                // Safety: reloading the already-active `hv_cr3` preserves all mappings.
                unsafe {
                    gdt_idt::write_cr3(self.hv_cr3);
                }
            }
        }

        struct Hv30UserRun<'a> {
            agent_base: *mut u8,
            agent_shared: &'a AtomicVcpuSharedState,
            hv_cr3: u64,
            user_out_xsave: &'a mut XsaveArea,
            xsave_cfg: &'a XsaveConfig,
            scrub_buf: &'a mut [u8; 4096],
        }

        impl UserRunBackend for Hv30UserRun<'_> {
            fn read_user_regs(
                &self,
                regs_gpa: u64,
                out: &mut [u8; USER_REGS_SIZE],
            ) -> Result<(), HvStatus> {
                let end = regs_gpa
                    .checked_add(USER_REGS_SIZE as u64)
                    .ok_or(HvStatus::Einval)?;
                if end > HV30_AGENT_KERNEL_LEN {
                    return Err(HvStatus::Einval);
                }
                // Safety: validated range inside HV30_AGENT_RAM.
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
                if end > HV30_AGENT_KERNEL_LEN {
                    return Err(HvStatus::Einval);
                }
                // Safety: validated range inside HV30_AGENT_RAM.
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
                user_root: cvm_hv::address_space::AsidRoot,
                gprs: &SavedGprs,
                segments: &SegmentBases,
                xsave: &XsaveArea,
            ) -> UserExitTrap {
                // Safety: core 0 runs on hv_cr3[0] with IF=0 and HV04/HV06/HV07/HV14 installed.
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
                .expect("HV30 nested execute_user_asid_via_trampoline failed");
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

        struct Hv30NoopIpi;
        impl DoorbellIpiSender for Hv30NoopIpi {
            fn send_doorbell_ipi(&mut self, _worker_core_id: u16) -> Result<(), DmaNotifyError> {
                Ok(())
            }
        }
        impl EventIpiSender for Hv30NoopIpi {
            fn send_event_ipi(&mut self, _target_core_id: u16) -> Result<(), P0GateError> {
                Ok(())
            }
        }

        struct Hv30QuantumTimer;
        impl QuantumTimerBackend for Hv30QuantumTimer {
            fn arm_deadline_ns(
                &mut self,
                _now_ns: u64,
                _deadline_ns: u64,
            ) -> Result<(), LapicError> {
                Ok(())
            }
            fn send_eoi(&mut self) {}
        }

        struct Hv30HaltCpu;
        impl HaltCpuBackend for Hv30HaltCpu {
            fn cli(&mut self) {}
            fn sti_hlt_cli(&mut self) {}
        }

        fn read_console_exit(dma_base: *const u8) -> Option<u32> {
            // Safety: `CONSOLE_RING` header lies strictly inside `STATIC_DMA_ARENA`.
            unsafe {
                let valid = AtomicU32::from_ptr(dma_base.add(CONSOLE_EXIT_VALID_OFF) as *mut u32)
                    .load(Ordering::Acquire);
                if valid == 0 {
                    return None;
                }
                let code = AtomicU32::from_ptr(dma_base.add(CONSOLE_EXIT_STATUS_OFF) as *mut u32)
                    .load(Ordering::Acquire);
                Some(code)
            }
        }

        fn dump_console_ring(dma_base: *const u8) {
            // Safety: `CONSOLE_RING` header and data lie strictly inside `STATIC_DMA_ARENA`.
            unsafe {
                let head = AtomicU32::from_ptr(dma_base.add(CONSOLE_HEAD_OFF) as *mut u32)
                    .load(Ordering::Acquire);
                let tail = AtomicU32::from_ptr(dma_base.add(CONSOLE_TAIL_OFF) as *mut u32)
                    .load(Ordering::Acquire);
                let used = (head.wrapping_sub(tail) as usize).min(CONSOLE_RING_DATA_LEN);
                let mut buf = [0u8; 256];
                let mut idx = 0usize;
                while idx < used {
                    let chunk = (used - idx).min(buf.len());
                    for (i, slot) in buf[..chunk].iter_mut().enumerate() {
                        let ring_idx = (tail.wrapping_add((idx + i) as u32) as usize)
                            & (CONSOLE_RING_DATA_LEN - 1);
                        *slot = core::ptr::read_volatile(
                            dma_base.add(CONSOLE_RING_DATA.offset + ring_idx),
                        );
                    }
                    if let Ok(s) = core::str::from_utf8(&buf[..chunk]) {
                        cvm_hv::serial::write_str(s);
                    }
                    idx += chunk;
                }
                AtomicU32::from_ptr(dma_base.add(CONSOLE_TAIL_OFF) as *mut u32)
                    .store(head, Ordering::Release);
            }
        }

        fn make_contract_pattern<const N: usize>(seed: u8) -> [u8; N] {
            let mut buf = [0u8; N];
            let mut i = 0usize;
            while i < N {
                let x = i as u8;
                buf[i] = x.wrapping_mul(53).wrapping_add(seed) ^ x.rotate_left(3);
                i += 1;
            }
            buf
        }

        fn read_notice_le(buf: &[u8]) -> SnapCommitAckNotice {
            SnapCommitAckNotice {
                partition_id: u16::from_le_bytes([buf[0], buf[1]]),
                reserved: u16::from_le_bytes([buf[2], buf[3]]),
                ack_dma_off: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            }
        }

        pub fn run_conformance(hv_cr3_0: u64, entry_area_pdpt_hpa: u64) {
            let agent_hpa = HV30_AGENT_RAM.0.get() as u64;
            let pt_pool_hpa = HV30_PT_POOL.0.get() as u64;
            let dma_base_hpa = agent_hpa + HV30_AGENT_KERNEL_LEN;
            let dma_base_ptr = dma_base_hpa as *const u8;

            // Choose disjoint synthetic 2 MiB-aligned metadata ranges strictly above
            // `__bss_end` (all linked static buffers in both debug and release ELFs).
            extern "C" {
                static __bss_end: u8;
            }
            let align_up_2m =
                |v: u64| -> u64 { (v + LARGE_PAGE_SIZE - 1) & !(LARGE_PAGE_SIZE - 1) };
            let bss_end = core::ptr::addr_of!(__bss_end) as u64;
            let meta_base = align_up_2m(bss_end);
            let hv_reserved_base = meta_base;
            let swiotlb_base = hv_reserved_base + 0x0080_0000;
            let p0_hpa = swiotlb_base + 0x0080_0000;
            assert!(
                p0_hpa + LARGE_PAGE_SIZE <= 256 * 1024 * 1024,
                "HV30 synthetic regions exceed 256 MiB QEMU RAM (end={:#x})",
                p0_hpa + LARGE_PAGE_SIZE
            );
            // Safety: core 0 owns all HV30_* static slots exclusively during boot conformance check.
            let (map, boot_info, pt_mem, scheduler) = unsafe {
                (
                    &mut *HV30_MAP.0.get(),
                    &mut *HV30_BOOT_INFO.0.get(),
                    &mut *HV30_PT_MEM.0.get(),
                    &mut *HV30_SCHEDULER.0.get(),
                )
            };
            map.hv_reserved = HpaRange::new(hv_reserved_base, 0x0080_0000);
            map.swiotlb = HpaRange::new(swiotlb_base, 0x0080_0000);
            map.pt_pool = PtFramePool::new(HpaRange::new(pt_pool_hpa, HV30_PT_POOL_BYTES as u64));
            map.p0_worker_cores = [0; MAX_P0_WORKERS];
            map.p0_worker_count = 1;
            map.total_cores = 2;
            map.partitions = [None; MAX_PARTITIONS];
            map.partition_count = 2;
            map.partitions[0] = Some(PartitionSlice {
                partition_id: 0,
                kind: PartitionKind::Partition0,
                hpa: HpaRange::new(p0_hpa, LARGE_PAGE_SIZE),
                core_id: 0,
                vcpu_count: 1,
                p0_worker_id: 0,
                kernel_typed_len: 0,
                dma_offset: 0,
                pt_quota_frames: HV30_PT_QUOTA_FRAMES,
            });
            map.partitions[1] = Some(PartitionSlice {
                partition_id: 1,
                kind: PartitionKind::Agent,
                hpa: HpaRange::new(agent_hpa, HV30_AGENT_RAM_LEN as u64),
                core_id: 1,
                vcpu_count: 1,
                p0_worker_id: 0,
                kernel_typed_len: HV30_AGENT_KERNEL_LEN,
                dma_offset: HV30_AGENT_KERNEL_LEN,
                pt_quota_frames: HV30_PT_QUOTA_FRAMES,
            });
            map.validate().expect("HV30 StaticPartitionMap valid");

            let tsc_khz = detect_tsc_khz();
            let scale = TscScale::from_tsc_khz(tsc_khz).expect("HV30 valid TSC scale");
            let elf = validate_elf64(HV30_GUEST_ELF).expect("HV30 hv30-guest ELF64 valid");
            boot_info.magic = BOOT_INFO_MAGIC;
            boot_info.version = BOOT_INFO_VERSION;
            boot_info.partition_id = 1;
            boot_info.ram_len = HV30_AGENT_RAM_LEN as u64;
            boot_info.kernel_typed_base = 0;
            boot_info.kernel_typed_len = HV30_AGENT_KERNEL_LEN;
            boot_info.dma_arena_base = HV30_AGENT_KERNEL_LEN;
            boot_info.dma_arena_len = AGENT_DMA_ARENA_SIZE;
            boot_info.user_untyped_base = HV30_AGENT_KERNEL_LEN + AGENT_DMA_ARENA_SIZE;
            boot_info.user_untyped_len = HV30_AGENT_USER_UNTYPED_LEN;
            boot_info.vcpu_shared_state_gpa = HV30_VCPU_SHARED_GPA;
            boot_info.ext_mtu = 1500;
            boot_info.ext_mss = 1460;
            boot_info.tsc_mult = scale.mult;
            boot_info.tsc_shift = scale.shift;
            boot_info.validate().expect("HV30 BootInfo valid");

            let mut ram = Hv30Ram {
                base: agent_hpa as *mut u8,
                len: HV30_AGENT_RAM_LEN as u64,
            };
            let loaded = stage_elf_into_ram(
                &elf,
                boot_info,
                HV30_BOOT_INFO_GPA,
                HV30_INITIAL_RSP,
                &mut ram,
            )
            .expect("HV30 stage hv30-guest ELF");

            pt_mem.pool_base = pt_pool_hpa;
            pt_mem.used.fill(false);
            pt_mem.live.fill(0);
            // Safety: core 0 owns HV30_SPACE_SET exclusively during HV30 conformance boot check.
            let space_set = unsafe { &mut *HV30_SPACE_SET.0.get() };
            let agent_root = {
                let agent_space = space_set
                    .init_agent(pt_mem, map, 1, entry_area_pdpt_hpa, |gpa| {
                        elf.prot_for_kernel_page(gpa, HV30_BOOT_INFO_GPA)
                    })
                    .expect("HV30 AddressSpaceSet::init_agent");
                let _user_root = agent_space
                    .create_user_asid(pt_mem, 1)
                    .expect("HV30 create user ASID 1");
                agent_space
                    .agent_kernel_root()
                    .expect("HV30 agent kernel root")
            };

            // Initialize agent VcpuSharedState directly inside the mapped guest page.
            // Safety: HV30_AGENT_RAM is 2 MiB-aligned and zeroed in .bss; offset 0x1000 is
            // 4 KiB-aligned and mapped RW-/NX into agent_root.
            let agent_shared: &AtomicVcpuSharedState =
                unsafe { &*((agent_hpa + HV30_VCPU_SHARED_GPA) as *const AtomicVcpuSharedState) };
            agent_shared.reset_zeroed();
            HV30_P0_SHARED.reset_zeroed();

            let t0 = rdtsc();
            let pv_params =
                PvClockParams::new(scale, t0, 1_000_000, 0).expect("HV30 PvClockParams");
            pv_params
                .publish_to(agent_shared)
                .expect("HV30 publish pv-clock to agent");

            scheduler.register(1).expect("HV30 register agent 1");
            let base_ns = 1_000_000u64;
            let _ = scheduler.start(base_ns).expect("HV30 start scheduler");

            let xsave_cfg = XsaveConfig::sse_default();
            let agent_xsave = init_clean_xsave(&HV30_AGENT_XSAVE);
            // Safety: exclusively owned static XSAVE scratch buffers.
            let (agent_out_xsave, user_out_xsave, user_xsave_slot, p0_buf, scrub_buf) = unsafe {
                (
                    (*HV30_AGENT_OUT_XSAVE.0.get()).assume_init_mut(),
                    (*HV30_USER_OUT_XSAVE.0.get()).assume_init_mut(),
                    init_clean_xsave(&HV30_USER_XSAVE),
                    &mut *HV30_P0_MEM_BUF.0.get(),
                    &mut *HV30_SCRUB_BUF.0.get(),
                )
            };
            p0_buf.fill(0);
            scrub_buf.fill(0);

            let mut tlb = Hv30Tlb { hv_cr3: hv_cr3_0 };
            let mut dma_ops = Hv30DmaReader {
                dma_base: dma_base_ptr,
            };
            let arena_reader = Hv30DmaReader {
                dma_base: dma_base_ptr,
            };
            let mut p0_mem = Hv30P0Mem {
                base_gpa: 0,
                buf: p0_buf,
            };
            let mut doorbell_ipi = Hv30NoopIpi;
            let mut event_ipi = Hv30NoopIpi;
            let mut timer_backend = Hv30QuantumTimer;
            let mut halt_cpu = Hv30HaltCpu;
            let mut ext = NoP0Extension;
            let mut user_run = Hv30UserRun {
                agent_base: agent_hpa as *mut u8,
                agent_shared,
                hv_cr3: hv_cr3_0,
                user_out_xsave,
                xsave_cfg: &xsave_cfg,
                scrub_buf,
            };
            let worker_shared: [&AtomicVcpuSharedState; 1] = [&HV30_P0_SHARED];
            let agent_shared_slice: [&[&cvm_hv::events_timer::AtomicVcpuSharedState]; 2] =
                [&[], &[agent_shared]];
            let mut now_ns = base_ns;
            let mut now_fn = || -> u64 {
                now_ns = now_ns.saturating_add(1_000);
                now_ns
            };

            let mut gprs = SavedGprs::new_user_entry(
                loaded.entry_point,
                HV30_INITIAL_RSP,
                RFLAGS_IF | RFLAGS_ALWAYS_1,
            );
            gprs.rdi = HV30_BOOT_INFO_GPA;
            let mut segments = SegmentBases::zeroed();

            // Telemetry asserted after hv30-guest finishes.
            let mut agent_ok_mask = 0u8;
            let mut p0_eperm_mask = 0u8;
            let mut quota_enomem_count = 0u32;
            let mut partial_unmap_count = 0u32;
            let mut partial_batch_count = 0u32;
            let mut snap_ack_err_count = 0u32;
            let mut guest_exit_code: Option<u32> = None;

            const MAX_HYPERCALLS: usize = 5000;
            for _step in 0..MAX_HYPERCALLS {
                // Safety: core 0 runs on hv_cr3[0] with HV04/HV06/HV07/HV14 installed and IF=0.
                let exit = unsafe {
                    execute_user_asid_via_trampoline(
                        agent_root,
                        &gprs,
                        &segments,
                        agent_xsave,
                        agent_out_xsave,
                        &xsave_cfg,
                    )
                }
                .expect("HV30 execute hv30-guest failed");
                core::mem::swap(agent_xsave, agent_out_xsave);
                segments = exit.segments;

                match exit.reason {
                    UserExitReason::Syscall => {
                        let regs = HypercallRegs {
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
                        let res = {
                            let mut ctx = UnifiedDispatchCtx {
                                map,
                                p0_rodata_end: HV30_P0_RODATA_END,
                                space_set,
                                pt_mem,
                                tlb: &mut tlb,
                                dma_ops: &mut dma_ops,
                                arena_reader: &arena_reader,
                                user_run: &mut user_run,
                                user_xsave: user_xsave_slot,
                                xsave_config: &xsave_cfg,
                                scheduler,
                                caller_shared: agent_shared,
                                worker_shared: &worker_shared,
                                agent_shared: &agent_shared_slice,
                                doorbells: &HV30_DOORBELLS,
                                ack_queues: &HV30_ACK_QUEUES,
                                active_users: &HV30_ACTIVE_USERS,
                                p0_mem: &mut p0_mem,
                                doorbell_ipi: &mut doorbell_ipi,
                                event_ipi: &mut event_ipi,
                                timer_backend: &mut timer_backend,
                                halt_cpu: &mut halt_cpu,
                                now_fn: &mut now_fn,
                                p0_ext: &mut ext,
                                #[cfg(feature = "test-console")]
                                console: &mut cvm_hv::p0_gate::SerialConsoleSink,
                            };
                            dispatch_unified_hypercall(1, 1, 0, &regs, &mut ctx)
                        };

                        if regs.rax < 8 {
                            if res.rax == HvStatus::Ok.as_u64() {
                                agent_ok_mask |= 1u8 << (regs.rax as u8);
                            }
                            if regs.rax == HvCallNumber::MmuMap.as_u64()
                                && res.rax == HvStatus::Enomem.as_u64()
                            {
                                quota_enomem_count += 1;
                            }
                            if regs.rax == HvCallNumber::MmuUnmap.as_u64()
                                && res.rax == HvStatus::Ok.as_u64()
                                && regs.rdx > 0
                            {
                                if let Some(end) = regs.rsi.checked_add(regs.rdx) {
                                    if res.rsi > regs.rsi && res.rsi < end {
                                        partial_unmap_count += 1;
                                    }
                                }
                            }
                            if regs.rax == HvCallNumber::MmuBatch.as_u64()
                                && res.rdx > 0
                                && res.rdx < regs.rdx
                            {
                                partial_batch_count += 1;
                            }
                            if regs.rax == HvCallNumber::SnapCommitAck.as_u64()
                                && res.rax != HvStatus::Ok.as_u64()
                            {
                                snap_ack_err_count += 1;
                            }
                        } else if (0x0100..=0x0106).contains(&regs.rax) {
                            assert_eq!(
                                res,
                                HypercallResult::status(HvStatus::Eperm),
                                "HV30: agent call {:#x} was not rejected with Eperm",
                                regs.rax
                            );
                            p0_eperm_mask |= 1u8 << ((regs.rax - 0x0100) as u8);
                        }

                        if regs.rax == HvCallNumber::PollOrHalt.as_u64() {
                            if let Some(code) = read_console_exit(dma_base_ptr) {
                                guest_exit_code = Some(code);
                                break;
                            }
                        }

                        gprs = exit.gprs;
                        gprs.rip = exit.gprs.rcx;
                        gprs.rflags = sanitize_sysret_rflags(exit.gprs.r11);
                        gprs.rax = res.rax;
                        gprs.rdx = res.rdx;
                        gprs.rsi = res.rsi;
                        gprs.rdi = res.rdi;
                        gprs.r8 = 0;
                        gprs.r9 = 0;
                        gprs.r10 = 0;
                    }
                    other => {
                        dump_console_ring(dma_base_ptr);
                        panic!(
                            "HV30: unexpected hv30-guest exit {other:?} vec={} cr2={:#x} err={:#x} rip={:#x}",
                            exit.frame.vector, exit.frame.cr2, exit.frame.error_code, exit.gprs.rip
                        );
                    }
                }
            }

            dump_console_ring(dma_base_ptr);
            assert_eq!(
                guest_exit_code,
                Some(0),
                "HV30: hv30-guest failed or exceeded hypercall step budget (exit={guest_exit_code:?})"
            );
            assert_eq!(
                agent_ok_mask, 0xFF,
                "HV30: expected all 8 agent hypercalls to succeed (mask={agent_ok_mask:#x})"
            );
            assert_eq!(
                p0_eperm_mask, 0x7F,
                "HV30: expected all P0 calls 0x0100..=0x0106 rejected with Eperm (mask={p0_eperm_mask:#x})"
            );
            assert!(
                quota_enomem_count >= 1,
                "HV30: expected PT quota Enomem at least once"
            );
            assert!(
                partial_unmap_count >= 1,
                "HV30: expected partial MmuUnmap progress at least once"
            );
            assert!(
                partial_batch_count >= 1,
                "HV30: expected partial MmuBatch progress at least once"
            );
            assert!(
                snap_ack_err_count >= 5,
                "HV30: expected >= 5 invalid SnapCommitAck rejections, got {snap_ack_err_count}"
            );

            // Verify test Partition 0 observes P0_EV_SNAP_ACK & P0_EV_AGENT_DOORBELL and
            // drains both delivered SnapCommitAck notices cleanly via dispatch_unified_hypercall.
            let p0_events = HV30_P0_SHARED.load_pending_events(Ordering::Acquire);
            assert_ne!(
                p0_events & P0_EV_SNAP_ACK,
                0,
                "HV30: P0_EV_SNAP_ACK was not raised"
            );
            assert_ne!(
                p0_events & P0_EV_AGENT_DOORBELL,
                0,
                "HV30: P0_EV_AGENT_DOORBELL was not raised"
            );
            let drained_db = HV30_DOORBELLS
                .slot(0)
                .expect("HV30 doorbell slot 0")
                .drain_pending();
            assert_eq!(drained_db.agents, 1);
            assert_ne!(drained_db.queues & 1, 0);

            let out_gpa = HV30_P0_RODATA_END;
            let poll_regs = HypercallRegs {
                rax: P0CallNumber::PollSnapCommitAcks.as_u64(),
                rdi: out_gpa,
                rsi: 4,
                ..HypercallRegs::default()
            };
            let poll_res = {
                let mut ctx = UnifiedDispatchCtx {
                    map,
                    p0_rodata_end: HV30_P0_RODATA_END,
                    space_set,
                    pt_mem,
                    tlb: &mut tlb,
                    dma_ops: &mut dma_ops,
                    arena_reader: &arena_reader,
                    user_run: &mut user_run,
                    user_xsave: user_xsave_slot,
                    xsave_config: &xsave_cfg,
                    scheduler,
                    caller_shared: &HV30_P0_SHARED,
                    worker_shared: &worker_shared,
                    agent_shared: &agent_shared_slice,
                    doorbells: &HV30_DOORBELLS,
                    ack_queues: &HV30_ACK_QUEUES,
                    active_users: &HV30_ACTIVE_USERS,
                    p0_mem: &mut p0_mem,
                    doorbell_ipi: &mut doorbell_ipi,
                    event_ipi: &mut event_ipi,
                    timer_backend: &mut timer_backend,
                    halt_cpu: &mut halt_cpu,
                    now_fn: &mut now_fn,
                    p0_ext: &mut ext,
                    #[cfg(feature = "test-console")]
                    console: &mut cvm_hv::p0_gate::SerialConsoleSink,
                };
                dispatch_unified_hypercall(0, 0, 0, &poll_regs, &mut ctx)
            };
            assert_eq!(poll_res.rax, HvStatus::Ok.as_u64());
            assert_eq!(poll_res.rdx, 2, "HV30: expected 2 SnapCommitAck notices");

            let notice0 = read_notice_le(&p0_mem.buf[HV30_P0_RODATA_END as usize..]);
            let notice1 = read_notice_le(&p0_mem.buf[HV30_P0_RODATA_END as usize + 8..]);
            assert_eq!(notice0.partition_id, 1);
            assert_eq!(notice0.ack_dma_off, snap_ctrl_g2p_slot_offset(0) as u32);
            assert_eq!(notice1.partition_id, 1);
            assert_eq!(notice1.ack_dma_off, snap_ctrl_g2p_slot_offset(1) as u32);

            let mut raw0 = [0u8; SNAP_ACK_LEN];
            let mut raw1 = [0u8; SNAP_ACK_LEN];
            arena_reader
                .copy_arena_bytes(notice0.ack_dma_off as usize, &mut raw0)
                .expect("read slot 0 SnapAck");
            arena_reader
                .copy_arena_bytes(notice1.ack_dma_off as usize, &mut raw1)
                .expect("read slot 1 SnapAck");
            let ack0 = SnapAck::decode(&raw0).expect("decode slot 0 SnapAck");
            let ack1 = SnapAck::decode(&raw1).expect("decode slot 1 SnapAck");
            assert_eq!(
                ack0,
                SnapAck::committed(
                    make_contract_pattern::<16>(0x21),
                    CONTRACT_SNAP_TXG,
                    CONTRACT_SNAP_HOLD_ID,
                    make_contract_pattern::<64>(0x9B),
                )
            );
            assert_eq!(
                ack1,
                SnapAck::committed(
                    GUEST_SNAP_LINEAGE,
                    GUEST_SNAP_TXG,
                    GUEST_SNAP_HOLD_ID,
                    GUEST_SNAP_ROOT,
                )
            );
        }
    }

    #[no_mangle]
    extern "C" fn kmain64(start_info_phys: u64) -> ! {
        cvm_hv::serial::init_com1();
        let (hv_cr3_0, entry_area_pdpt_hpa) = init_core0_entry_area();
        init_core0_syscall();
        let (lapic, bsp_apic_id, topo) = init_core0_smp(hv_cr3_0, entry_area_pdpt_hpa);
        // HV22: runtime TDX probe via CPUID(0x21) (safe no-op on plain QEMU TCG).
        if cvm_hv::is_tdx_guest() {
            cvm_hv::serial::write_str("cvm-hv: TDX guest detected\n");
        }
        init_core0_events_timer();

        cvm_hv::serial::write_str(cvm_hv::BOOT_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::ENTRY_AREA_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::SYSCALL_BANNER);
        cvm_hv::serial::write_str("\n");

        let user_root = test_core0_run_user_asid(hv_cr3_0, entry_area_pdpt_hpa);
        cvm_hv::serial::write_str(cvm_hv::RUN_USER_BANNER);
        cvm_hv::serial::write_str("\n");

        test_core0_p0_gate_and_event_inject(hv_cr3_0, user_root, &lapic);
        test_core0_bounce_io();
        #[cfg(feature = "it02-first-boot")]
        {
            let tsc_khz = cvm_hv::events_timer::arch::detect_tsc_khz();
            cvm_hv::serial::write_fmt(format_args!("cvm-hv: TSC {tsc_khz} kHz\n"));
            let wanted = crate::it02::MAX_RUN_CORES.min(topo.logical_cpus as usize) - 1;
            let started = if wanted == 0 {
                0
            } else {
                bring_up_aps(&lapic, start_info_phys, bsp_apic_id, topo, wanted).1
            };
            let cores: [&'static PerCoreState; crate::it02::MAX_RUN_CORES] =
                // Safety: nobody writes to the non-atomic fields of a slot any more, whether its
                // core is online or stays offline.
                core::array::from_fn(|core| unsafe { &*PER_CORE_STATES.0[core].get() });
            crate::it02::run_first_boot(
                &cores[..=started],
                core::ptr::addr_of!(__boot_pdpt) as u64,
                tsc_khz,
            );
            cvm_hv::exit_qemu(cvm_hv::EXIT_SUCCESS)
        }
        #[cfg(not(feature = "it02-first-boot"))]
        {
            #[cfg(feature = "hv30-conformance")]
            hv30::run_conformance(hv_cr3_0, entry_area_pdpt_hpa);
            #[cfg(feature = "tee")]
            {
                // Plain QEMU TCG reports Inactive; full SNP launch bring-up (PSP-validated
                // CPUID page, GHCB allocation in L0_SWIOTLB, install_vc_exception_hook,
                // and validate_boot_private_ram) is wired in IT07.
                let mut snp_ops = cvm_hv::snp::BareMetalSnpOps::uninitialized();
                match cvm_hv::snp::detect_sev_snp(&mut snp_ops)
                    .expect("HV20: SEV-SNP detection must not fail")
                {
                    cvm_hv::snp::SnpDetection::Inactive => {}
                    cvm_hv::snp::SnpDetection::Active { c_bit_pos, .. } => {
                        cvm_hv::serial::write_fmt(format_args!(
                            "cvm-hv: SEV-SNP active (c_bit={c_bit_pos}; IT07 completes full GHCB/PVALIDATE bring-up)\n"
                        ));
                    }
                }
            }

            if topo.logical_cpus >= 2 {
                let (ids, started) = bring_up_aps(&lapic, start_info_phys, bsp_apic_id, topo, 1);
                assert_eq!(
                    started, 1,
                    "HV05: no usable secondary APIC ID in the ACPI MADT"
                );
                let ap1_apic_id = ids[0];
                cvm_hv::serial::write_fmt(format_args!(
                    "{} (apic_id={ap1_apic_id}, bsp_apic_id={bsp_apic_id})\n",
                    cvm_hv::AP1_ONLINE_BANNER
                ));
                test_smp_partition_control_lifecycle(hv_cr3_0, entry_area_pdpt_hpa, &lapic);
            }

            cvm_hv::serial::write_str(cvm_hv::SMP_BANNER);
            cvm_hv::serial::write_str("\n");
            cvm_hv::serial::write_str(cvm_hv::EVENTS_TIMER_BANNER);
            cvm_hv::serial::write_str("\n");
            cvm_hv::serial::write_str(cvm_hv::P0_GATE_BANNER);
            cvm_hv::serial::write_str("\n");
            cvm_hv::serial::write_str(cvm_hv::BOUNCE_IO_BANNER);
            cvm_hv::serial::write_str("\n");
            #[cfg(feature = "hv30-conformance")]
            {
                cvm_hv::serial::write_str(cvm_hv::HV30_CONFORMANCE_BANNER);
                cvm_hv::serial::write_str("\n");
            }
            cvm_hv::exit_qemu(cvm_hv::EXIT_SUCCESS)
        }
    }

    static CORE_TLB_MAILBOXES: [cvm_hv::partition_lifecycle::TlbShootdownMailbox; 2] = [
        cvm_hv::partition_lifecycle::TlbShootdownMailbox::new(),
        cvm_hv::partition_lifecycle::TlbShootdownMailbox::new(),
    ];

    extern "C" fn cvm_hv_tlb_shootdown_handler() {
        const META_CORE_ID_OFF: u64 = 24; // offset_of!(TrampolineMeta, core_id)
        const CR4_PCIDE_BIT: u64 = 1 << 17;
        // Safety: called strictly via HV17 entry-area CR3-switching trampoline on hv_cr3[c].
        let core_id = unsafe {
            core::ptr::read_volatile((ENTRY_AREA_META_VA + META_CORE_ID_OFF) as *const u64)
        } as usize;
        if let Some(mb) = CORE_TLB_MAILBOXES.get(core_id) {
            mb.handle_local_irq(|pcid| {
                // Safety: running at CPL0 with valid hv_cr3[c].
                let cr4: u64;
                unsafe {
                    core::arch::asm!("mov {cr4}, cr4", cr4 = out(reg) cr4, options(nomem, nostack));
                }
                if (cr4 & CR4_PCIDE_BIT) != 0 {
                    // PCID enabled: MUST issue targeted SingleContext INVPCID (fail closed if absent).
                    let leaf7 = cvm_hv::smp::cpuid_count(7, 0);
                    assert!(
                        (leaf7.ebx & (1 << 10)) != 0,
                        "TLB shootdown requires INVPCID when CR4.PCIDE == 1"
                    );
                    let desc = cvm_hv::mmu_map::InvpcidDescriptor::for_context(pcid);
                    let kind: u64 = 1; // INVPCID SingleContext
                                       // Safety: INVPCID support checked above, CPL0, valid 128-bit descriptor.
                    unsafe {
                        core::arch::asm!(
                            "invpcid {kind}, [{desc}]",
                            kind = in(reg) kind,
                            desc = in(reg) &desc,
                            options(nostack, readonly),
                        );
                    }
                } else {
                    // Precondition: CR4.PCIDE == 0, so reloading CR3 invalidates all non-global TLB entries.
                    assert_eq!(cr4 & CR4_PCIDE_BIT, 0);
                    // Safety: running at CPL0 with active valid hypervisor CR3.
                    unsafe {
                        let cr3 = gdt_idt::read_cr3();
                        gdt_idt::write_cr3(cr3);
                    }
                }
            });
        }
        // Safety: LAPIC_DEFAULT_BASE is mapped RW- uncachable in core 0/1 hv_cr3.
        unsafe {
            let lapic = Lapic::from_mmio_base(LAPIC_DEFAULT_BASE);
            lapic.send_eoi();
        }
    }

    #[cfg(not(feature = "it02-first-boot"))]
    fn test_smp_partition_control_lifecycle(
        _hv_cr3_0: u64,
        entry_area_pdpt_hpa: u64,
        lapic: &Lapic,
    ) {
        use cvm_hv::address_space::{AddressSpaceSet, P0ProtLayout};
        use cvm_hv::context_switch::{PartitionContext, XsaveConfig};
        use cvm_hv::dma_notify::WorkerDoorbellTable;
        use cvm_hv::events_timer::AtomicVcpuSharedState;
        use cvm_hv::mmu_map::{InvpcidDescriptor, InvpcidKind, TlbInvalidator};
        use cvm_hv::p0_gate::{
            dispatch_p0_call, ActiveUserTracker, NoP0Extension, P0MemIo, SnapAckQueueTable,
        };
        use cvm_hv::page_table::{FrameId, PageTableMemory};
        use cvm_hv::partition_lifecycle::{
            BareMetalPartitionSlotMemory, LifecycleSlotState, NoBounceActivity,
            PartitionLifecycleExtHandler, PartitionLifecycleTable, SlotLoadLayout,
            SmpCoreTlbInvalidator, DEFAULT_TLB_SHOOTDOWN_MAX_SPINS,
        };
        use cvm_hv::partition_map::{
            HpaRange, PartitionKind, PartitionSlice, PtFramePool, StaticPartitionMap,
            AGENT_DMA_ARENA_SIZE, MAX_P0_WORKERS, MAX_PARTITIONS,
        };
        use cvm_hv::scheduler::CoreScheduler;
        use cvm_hv::syscall::HypercallRegs;
        use hv_abi::{
            BootInfo, HvStatus, P0Call, PartitionLoadSpec, PartitionOp, PartitionState,
            BOOT_INFO_MAGIC, BOOT_INFO_VERSION, PAGE_SIZE,
        };

        const LC_AGENT_RAM_LEN: usize = 24 * 1024 * 1024;
        const LC_KERNEL_LEN: u64 = 4 * 1024 * 1024;
        const LC_DMA_OFF: u64 = 4 * 1024 * 1024;
        const LC_BOOT_INFO_GPA: u64 = 0x2000;
        const LC_INITIAL_RSP: u64 = 0x8000;
        const LC_PT_POOL_FRAMES: usize = 512;
        const LC_PT_POOL_BYTES: usize = LC_PT_POOL_FRAMES * (PAGE_SIZE as usize);
        const LC_P0_MEM_LEN: usize = 32 * 1024;
        const LC_ELF_GPA: u64 = 0x2000;
        const LC_P0_BOOT_INFO_GPA: u64 = 0x4000;
        const LC_LOAD_SPEC_GPA: u64 = 0x5000;
        const LC_CANARY: u8 = 0xA5;

        #[repr(C, align(2097152))]
        struct LcAligned2M<const N: usize>(UnsafeCell<[u8; N]>);
        unsafe impl<const N: usize> Sync for LcAligned2M<N> {}

        #[repr(C, align(4096))]
        struct LcAligned4K<const N: usize>(UnsafeCell<[u8; N]>);
        unsafe impl<const N: usize> Sync for LcAligned4K<N> {}

        struct LcSlot<T>(UnsafeCell<T>);
        unsafe impl<T> Sync for LcSlot<T> {}

        static LC_AGENT_RAM: LcAligned2M<LC_AGENT_RAM_LEN> =
            LcAligned2M(UnsafeCell::new([0u8; LC_AGENT_RAM_LEN]));
        static LC_PT_POOL: LcAligned2M<LC_PT_POOL_BYTES> =
            LcAligned2M(UnsafeCell::new([0u8; LC_PT_POOL_BYTES]));
        static LC_P0_BUF: LcAligned2M<LC_P0_MEM_LEN> =
            LcAligned2M(UnsafeCell::new([0u8; LC_P0_MEM_LEN]));
        static LC_VCPU_BUF: LcAligned4K<4096> = LcAligned4K(UnsafeCell::new([0u8; 4096]));
        static LC_ELF_BUF: LcAligned4K<0x1010> = LcAligned4K(UnsafeCell::new([0u8; 0x1010]));
        static LC_ELF_SCRATCH: LcAligned4K<8192> = LcAligned4K(UnsafeCell::new([0u8; 8192]));
        static LC_AGENT_SHARED: AtomicVcpuSharedState = AtomicVcpuSharedState::new();
        static LC_DOORBELLS: WorkerDoorbellTable = WorkerDoorbellTable::new();
        static LC_ACK_QUEUES: SnapAckQueueTable = SnapAckQueueTable::new();
        static LC_ACTIVE_USERS: ActiveUserTracker = ActiveUserTracker::new();
        static LC_ADDR_SPACES: LcSlot<AddressSpaceSet> =
            LcSlot(UnsafeCell::new(AddressSpaceSet::new()));
        static LC_SCHEDULER: LcSlot<CoreScheduler> = LcSlot(UnsafeCell::new(CoreScheduler::new(1)));
        static LC_LIFECYCLE: LcSlot<PartitionLifecycleTable> =
            LcSlot(UnsafeCell::new(PartitionLifecycleTable::new()));
        static LC_MAP: LcSlot<StaticPartitionMap> = LcSlot(UnsafeCell::new(StaticPartitionMap {
            hv_reserved: HpaRange::new(0, 0),
            swiotlb: HpaRange::new(0, 0),
            pt_pool: PtFramePool::new(HpaRange::new(0, 0)),
            total_cores: 0,
            p0_worker_count: 0,
            p0_worker_cores: [0u16; MAX_P0_WORKERS],
            partition_count: 0,
            partitions: [None; MAX_PARTITIONS],
        }));
        static LC_CONTEXTS: LcSlot<core::mem::MaybeUninit<[PartitionContext; 2]>> =
            LcSlot(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
        static LC_BOOT_INFO: LcSlot<BootInfo> = LcSlot(UnsafeCell::new(BootInfo::zeroed()));
        static LC_PT_COUNTS: LcSlot<[u16; LC_PT_POOL_FRAMES]> =
            LcSlot(UnsafeCell::new([0u16; LC_PT_POOL_FRAMES]));

        struct LcPtMem<'a> {
            base: u64,
            next: usize,
            total: usize,
            counts: &'a mut [u16; LC_PT_POOL_FRAMES],
        }
        impl LcPtMem<'_> {
            fn slot(&self, frame: FrameId) -> Option<usize> {
                let off = frame.checked_sub(self.base)?;
                if off % PAGE_SIZE != 0 {
                    return None;
                }
                let idx = (off / PAGE_SIZE) as usize;
                (idx < self.total).then_some(idx)
            }
        }
        impl PageTableMemory for LcPtMem<'_> {
            fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
                if self.next >= self.total {
                    return Err(HvStatus::Enomem);
                }
                let idx = self.next;
                let hpa = self.base + (idx as u64) * PAGE_SIZE;
                self.next += 1;
                self.counts[idx] = 0;
                // Safety: exclusive zero-init slice inside LC_PT_POOL.
                unsafe {
                    core::ptr::write_bytes(hpa as *mut u8, 0, PAGE_SIZE as usize);
                }
                Ok(hpa)
            }
            fn free_frame(&mut self, _frame: FrameId) {}
            fn read_entry(&self, table: FrameId, index: usize) -> u64 {
                // Safety: valid aligned table frame.
                unsafe { core::ptr::read_volatile((table as *const u64).add(index)) }
            }
            fn write_entry(&mut self, table: FrameId, index: usize, value: u64) {
                // Safety: valid aligned table frame.
                unsafe { core::ptr::write_volatile((table as *mut u64).add(index), value) }
            }
            fn live_count(&self, table: FrameId) -> u16 {
                self.slot(table).map_or(0, |i| self.counts[i])
            }
            fn set_live_count(&mut self, table: FrameId, count: u16) {
                if let Some(i) = self.slot(table) {
                    self.counts[i] = count;
                }
            }
        }

        struct LcP0Mem {
            base: *mut u8,
            len: usize,
        }
        impl P0MemIo for LcP0Mem {
            fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
                let start = usize::try_from(gpa).map_err(|_| HvStatus::Einval)?;
                let end = start.checked_add(dst.len()).ok_or(HvStatus::Einval)?;
                if end > self.len {
                    return Err(HvStatus::Einval);
                }
                // Safety: exclusive LC_P0_BUF bounds checked above.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.base.add(start),
                        dst.as_mut_ptr(),
                        dst.len(),
                    );
                }
                Ok(())
            }
            fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
                let start = usize::try_from(gpa).map_err(|_| HvStatus::Einval)?;
                let end = start.checked_add(src.len()).ok_or(HvStatus::Einval)?;
                if end > self.len {
                    return Err(HvStatus::Einval);
                }
                // Safety: exclusive LC_P0_BUF bounds checked above.
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), self.base.add(start), src.len());
                }
                Ok(())
            }
        }

        struct LocalCr3Tlb;
        impl TlbInvalidator for LocalCr3Tlb {
            fn invpcid(&mut self, _kind: InvpcidKind, _desc: InvpcidDescriptor) {
                // Safety: running at CPL0 on valid hv_cr3_0.
                unsafe {
                    let cr3 = gdt_idt::read_cr3();
                    gdt_idt::write_cr3(cr3);
                }
            }
        }

        let agent_hpa = LC_AGENT_RAM.0.get() as u64;
        let pt_pool_hpa = LC_PT_POOL.0.get() as u64;
        let p0_buf_ptr = LC_P0_BUF.0.get() as *mut u8;
        let vcpu_buf_ptr = LC_VCPU_BUF.0.get() as *mut u8;

        // Build minimal valid static ET_EXEC ELF64 (1 PT_LOAD PF_R|PF_X at VA 0x1000).
        const ELF_LEN: usize = 0x1010;
        // Safety: exclusive single-core access on BSP.
        let elf: &mut [u8; ELF_LEN] = unsafe { &mut *LC_ELF_BUF.0.get() };
        elf.fill(0);
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
                                                          // PT_LOAD program header at offset 64:
        elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf[72..80].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
        elf[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
        elf[88..96].copy_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
        elf[96..104].copy_from_slice(&16u64.to_le_bytes()); // p_filesz
        elf[104..112].copy_from_slice(&16u64.to_le_bytes()); // p_memsz
        elf[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        elf[0x1000] = 0xF4; // hlt

        // Safety: exclusive single-core access on BSP.
        let bi: &mut BootInfo = unsafe { &mut *LC_BOOT_INFO.0.get() };
        *bi = BootInfo::zeroed();
        bi.magic = BOOT_INFO_MAGIC;
        bi.version = BOOT_INFO_VERSION;
        bi.partition_id = 1;
        bi.ram_len = LC_AGENT_RAM_LEN as u64;
        bi.kernel_typed_base = 0;
        bi.kernel_typed_len = LC_KERNEL_LEN;
        bi.dma_arena_base = LC_DMA_OFF;
        bi.dma_arena_len = AGENT_DMA_ARENA_SIZE;
        bi.user_untyped_base = LC_DMA_OFF + AGENT_DMA_ARENA_SIZE;
        bi.user_untyped_len = (LC_AGENT_RAM_LEN as u64) - bi.user_untyped_base;
        bi.vcpu_shared_state_gpa = 0x4000;
        bi.ipv4_addr = [10, 0, 2, 2];
        bi.ipv4_prefix_len = 30;
        bi.ipv4_gateway = [10, 0, 2, 1];
        bi.ext_mtu = 1500;
        bi.ext_mss = 1460;
        bi.tsc_mult = 1_000_000;
        bi.tsc_shift = 20;
        bi.tsc_khz = 3_000_000;
        let test_lineage = [0xC1u8; 16];
        bi.lineage_id = test_lineage;
        bi.validate().expect("lifecycle test BootInfo valid");

        let spec = PartitionLoadSpec {
            elf_gpa: LC_ELF_GPA,
            elf_len: ELF_LEN as u64,
            boot_info_gpa: LC_P0_BOOT_INFO_GPA,
            ram_len: LC_AGENT_RAM_LEN as u64,
        };
        let spec_raw = cvm_hv::partition_lifecycle::encode_load_spec_le(&spec);

        let mut p0_mem = LcP0Mem {
            base: p0_buf_ptr,
            len: LC_P0_MEM_LEN,
        };
        p0_mem.write_p0_bytes(LC_ELF_GPA, elf).unwrap();
        // Safety: `BootInfo` is `#[repr(C)]` exact 4096-byte page matching `encode_boot_info_page`.
        let bi_bytes: &[u8] = unsafe {
            core::slice::from_raw_parts(
                bi as *const BootInfo as *const u8,
                core::mem::size_of::<BootInfo>(),
            )
        };
        p0_mem
            .write_p0_bytes(LC_P0_BOOT_INFO_GPA, bi_bytes)
            .unwrap();
        p0_mem.write_p0_bytes(LC_LOAD_SPEC_GPA, &spec_raw).unwrap();

        // Safety: exclusive single-core access on BSP.
        let map: &mut StaticPartitionMap = unsafe { &mut *LC_MAP.0.get() };
        map.hv_reserved = HpaRange::new(0x0020_0000, 0x0020_0000);
        map.swiotlb = HpaRange::new(0x0040_0000, 0x0020_0000);
        map.pt_pool = PtFramePool::new(HpaRange::new(pt_pool_hpa, LC_PT_POOL_BYTES as u64));
        map.total_cores = 2;
        map.p0_worker_count = 1;
        map.p0_worker_cores = [0u16; MAX_P0_WORKERS];
        map.partition_count = 2;
        map.partitions = [None; MAX_PARTITIONS];
        map.partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(p0_buf_ptr as u64, 2 * 1024 * 1024),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 64,
        });
        map.partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(agent_hpa, LC_AGENT_RAM_LEN as u64),
            dma_offset: LC_DMA_OFF,
            kernel_typed_len: LC_KERNEL_LEN,
            core_id: 1, // Pinned to AP 1 for real remote-core shootdown IPI!
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 256,
        });
        map.validate().expect("lifecycle test map valid");
        let map: &StaticPartitionMap = map;

        // Write canary bytes into RAM, DMA arena, and vcpu_state.
        // Safety: exclusive LC_AGENT_RAM and LC_VCPU_BUF.
        unsafe {
            core::ptr::write_bytes(agent_hpa as *mut u8, LC_CANARY, LC_AGENT_RAM_LEN);
            core::ptr::write_bytes(vcpu_buf_ptr, LC_CANARY, 64);
        }

        // Safety: exclusive single-core access on BSP.
        let pt_counts = unsafe { &mut *LC_PT_COUNTS.0.get() };
        pt_counts.fill(0);
        let mut pt_mem = LcPtMem {
            base: pt_pool_hpa,
            next: 0,
            total: LC_PT_POOL_FRAMES,
            counts: pt_counts,
        };
        let address_spaces = unsafe { &mut *LC_ADDR_SPACES.0.get() };
        let xsave_cfg = XsaveConfig::sse_default();
        let scheduler = unsafe { &mut *LC_SCHEDULER.0.get() };
        scheduler.register_halted(1).unwrap();
        let contexts = unsafe {
            let slot = &mut *LC_CONTEXTS.0.get();
            let ptr = slot.as_mut_ptr() as *mut PartitionContext;
            ptr.write(PartitionContext::new_clean(&xsave_cfg).unwrap());
            ptr.add(1)
                .write(PartitionContext::new_clean(&xsave_cfg).unwrap());
            slot.assume_init_mut()
        };
        let mut vcpu_slots: [Option<(*mut u8, usize)>; 2] = [None, Some((vcpu_buf_ptr, 64))];
        // Safety: exclusively owned static test buffers matching `map`.
        let mut slot_mem = unsafe { BareMetalPartitionSlotMemory::new(map, &mut vcpu_slots) };
        let table = unsafe { &mut *LC_LIFECYCLE.0.get() };
        table
            .configure_slot(
                map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: LC_BOOT_INFO_GPA,
                    initial_rsp: LC_INITIAL_RSP,
                    entry_area_pdpt_hpa,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();

        let core0_ref: &PerCoreState = unsafe { &*PER_CORE_STATES.0[0].get() };
        let core1_ref: &PerCoreState = unsafe { &*PER_CORE_STATES.0[1].get() };
        let core_refs: [Option<&PerCoreState>; 2] = [Some(core0_ref), Some(core1_ref)];
        let mailboxes: [Option<&cvm_hv::partition_lifecycle::TlbShootdownMailbox>; 2] =
            [Some(&CORE_TLB_MAILBOXES[0]), Some(&CORE_TLB_MAILBOXES[1])];
        let mut local_tlb = LocalCr3Tlb;
        let mut tlb = SmpCoreTlbInvalidator::new(
            0,
            lapic,
            &core_refs,
            &mailboxes,
            &mut local_tlb,
            DEFAULT_TLB_SHOOTDOWN_MAX_SPINS,
        );
        let agent_shared: [Option<&AtomicVcpuSharedState>; 2] = [None, Some(&LC_AGENT_SHARED)];
        let bounce = NoBounceActivity;
        let mut ipi = NoopEventIpi;
        let mut ipi_gate = NoopEventIpi;
        let mut p0_mem_gate = LcP0Mem {
            base: p0_buf_ptr,
            len: LC_P0_MEM_LEN,
        };
        let elf_scratch: &mut [u8; 8192] = unsafe { &mut *LC_ELF_SCRATCH.0.get() };
        let mut inner = NoP0Extension;
        let p0_prot = P0ProtLayout {
            typed_len: 2 * 1024 * 1024,
            text_end: 0x1000,
            rodata_end: 0x2000,
        };
        let handled_before = CORE_TLB_MAILBOXES[1].handled_count();

        let mut invoke = |caller_pid: u16, call: P0Call| {
            let mut ext = PartitionLifecycleExtHandler {
                table,
                map,
                p0_prot,
                caller_core_id: 0,
                address_spaces,
                pt_mem: &mut pt_mem,
                tlb: &mut tlb,
                slot_mem: &mut slot_mem,
                p0_mem: &mut p0_mem,
                agent_shared: &agent_shared,
                contexts,
                scheduler,
                active_users: &LC_ACTIVE_USERS,
                doorbells: &LC_DOORBELLS,
                ack_queues: &LC_ACK_QUEUES,
                bounce_quiesce: &bounce,
                event_ipi: &mut ipi,
                xsave_config: &xsave_cfg,
                elf_scratch,
                inner: &mut inner,
            };
            let raw = call.to_raw_regs();
            let regs = HypercallRegs {
                rax: raw[0],
                rdi: raw[1],
                rsi: raw[2],
                rdx: raw[3],
                r10: raw[4],
                ..HypercallRegs::default()
            };
            dispatch_p0_call(
                map,
                caller_pid,
                0,
                1,
                0,
                &regs,
                &[] as &[&[&AtomicVcpuSharedState]],
                None,
                &LC_ACTIVE_USERS,
                &LC_ACK_QUEUES,
                &mut p0_mem_gate,
                &mut ipi_gate,
                &mut ext,
            )
        };

        // 1. Agent caller MUST be rejected with Eperm.
        let denied = invoke(
            1,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::QueryState,
                arg_gpa: 0,
            },
        );
        assert_eq!(denied.rax, HvStatus::Eperm.as_u64());

        // 2. LoadElf -> Ready (preserving BootInfo + non-zero lineage_id).
        let ld0 = invoke(
            0,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::LoadElf,
                arg_gpa: LC_LOAD_SPEC_GPA,
            },
        );
        assert_eq!(ld0.rax, HvStatus::Ok.as_u64());

        // 3. Start -> Running.
        let st0 = invoke(
            0,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::Start,
                arg_gpa: 0,
            },
        );
        assert_eq!(st0.rax, HvStatus::Ok.as_u64());

        // Write canary bytes into RAM, DMA arena, and vcpu_state while Running.
        // Safety: exclusive LC_AGENT_RAM and LC_VCPU_BUF.
        unsafe {
            core::ptr::write_bytes(agent_hpa as *mut u8, LC_CANARY, LC_AGENT_RAM_LEN);
            core::ptr::write_bytes(vcpu_buf_ptr, LC_CANARY, 64);
        }

        // 4. QueryState -> Running.
        let q1 = invoke(
            0,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::QueryState,
                arg_gpa: 0,
            },
        );
        assert_eq!(q1.rax, HvStatus::Ok.as_u64());
        assert_eq!(q1.rdx, PartitionState::Running.as_u32() as u64);

        // 5. Stop -> first returns EBUSY (agent 1 is current on core 1), then core 1
        //    parks it via scheduler.mark_halted(1), and retry Stop succeeds -> Stopped.
        let st_busy = {
            let mut ext = PartitionLifecycleExtHandler {
                table,
                map,
                p0_prot,
                caller_core_id: 0,
                address_spaces,
                pt_mem: &mut pt_mem,
                tlb: &mut tlb,
                slot_mem: &mut slot_mem,
                p0_mem: &mut p0_mem,
                agent_shared: &agent_shared,
                contexts,
                scheduler,
                active_users: &LC_ACTIVE_USERS,
                doorbells: &LC_DOORBELLS,
                ack_queues: &LC_ACK_QUEUES,
                bounce_quiesce: &bounce,
                event_ipi: &mut ipi,
                xsave_config: &xsave_cfg,
                elf_scratch,
                inner: &mut inner,
            };
            let raw = (P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::Stop,
                arg_gpa: 0,
            })
            .to_raw_regs();
            let regs = HypercallRegs {
                rax: raw[0],
                rdi: raw[1],
                rsi: raw[2],
                rdx: raw[3],
                r10: raw[4],
                ..HypercallRegs::default()
            };
            dispatch_p0_call(
                map,
                0,
                0,
                1,
                0,
                &regs,
                &[] as &[&[&AtomicVcpuSharedState]],
                None,
                &LC_ACTIVE_USERS,
                &LC_ACK_QUEUES,
                &mut p0_mem_gate,
                &mut ipi_gate,
                &mut ext,
            )
        };
        assert_eq!(st_busy.rax, HvStatus::Ebusy.as_u64());
        let _ = scheduler.mark_halted(1).unwrap();

        let mut invoke = |caller_pid: u16, call: P0Call| {
            let mut ext = PartitionLifecycleExtHandler {
                table,
                map,
                p0_prot,
                caller_core_id: 0,
                address_spaces,
                pt_mem: &mut pt_mem,
                tlb: &mut tlb,
                slot_mem: &mut slot_mem,
                p0_mem: &mut p0_mem,
                agent_shared: &agent_shared,
                contexts,
                scheduler,
                active_users: &LC_ACTIVE_USERS,
                doorbells: &LC_DOORBELLS,
                ack_queues: &LC_ACK_QUEUES,
                bounce_quiesce: &bounce,
                event_ipi: &mut ipi,
                xsave_config: &xsave_cfg,
                elf_scratch,
                inner: &mut inner,
            };
            let raw = call.to_raw_regs();
            let regs = HypercallRegs {
                rax: raw[0],
                rdi: raw[1],
                rsi: raw[2],
                rdx: raw[3],
                r10: raw[4],
                ..HypercallRegs::default()
            };
            dispatch_p0_call(
                map,
                caller_pid,
                0,
                1,
                0,
                &regs,
                &[] as &[&[&AtomicVcpuSharedState]],
                None,
                &LC_ACTIVE_USERS,
                &LC_ACK_QUEUES,
                &mut p0_mem_gate,
                &mut ipi_gate,
                &mut ext,
            )
        };

        let st = invoke(
            0,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::Stop,
                arg_gpa: 0,
            },
        );
        assert_eq!(st.rax, HvStatus::Ok.as_u64());
        assert_eq!(
            invoke(
                0,
                P0Call::PartitionControl {
                    target_partition: 1,
                    op: PartitionOp::QueryState,
                    arg_gpa: 0,
                },
            )
            .rdx,
            PartitionState::Stopped.as_u32() as u64
        );

        // 6. Scrub -> live remote-core TLB shootdown IPI to AP 1 + volatile-zero all canaries!
        let sc = invoke(
            0,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::Scrub,
                arg_gpa: 0,
            },
        );
        assert_eq!(sc.rax, HvStatus::Ok.as_u64());
        assert!(
            CORE_TLB_MAILBOXES[1].handled_count() > handled_before,
            "AP 1 must have handled remote TLB shootdown IPI"
        );
        // Safety: inspect exclusively owned 2 MiB-aligned static buffers.
        unsafe {
            let words = core::slice::from_raw_parts(agent_hpa as *const u64, LC_AGENT_RAM_LEN / 8);
            let mut i = 0usize;
            while i < words.len() {
                assert_eq!(words[i], 0, "agent RAM/DMA must be zeroed");
                i += 1;
            }
            let vcpu = core::slice::from_raw_parts(vcpu_buf_ptr as *const u64, 8);
            let mut j = 0usize;
            while j < vcpu.len() {
                assert_eq!(vcpu[j], 0, "vcpu_state must be zeroed");
                j += 1;
            }
        }
        assert_eq!(
            invoke(
                0,
                P0Call::PartitionControl {
                    target_partition: 1,
                    op: PartitionOp::QueryState,
                    arg_gpa: 0,
                },
            )
            .rdx,
            PartitionState::Empty.as_u32() as u64
        );

        // 5. LoadElf -> Ready (preserving BootInfo + non-zero lineage_id).
        let ld = invoke(
            0,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::LoadElf,
                arg_gpa: LC_LOAD_SPEC_GPA,
            },
        );
        assert_eq!(ld.rax, HvStatus::Ok.as_u64());
        // Safety: inspect exclusively owned agent RAM BootInfo page.
        unsafe {
            let page = core::slice::from_raw_parts(
                (agent_hpa + LC_BOOT_INFO_GPA) as *const u8,
                core::mem::size_of::<BootInfo>(),
            );
            let mut arr = [0u8; 4096];
            arr.copy_from_slice(page);
            let decoded =
                cvm_hv::elf_loader::decode_boot_info_page(&arr).expect("loaded BootInfo decodes");
            assert_eq!(decoded.lineage_id, test_lineage);
        }
        assert_eq!(
            invoke(
                0,
                P0Call::PartitionControl {
                    target_partition: 1,
                    op: PartitionOp::QueryState,
                    arg_gpa: 0,
                },
            )
            .rdx,
            PartitionState::Ready.as_u32() as u64
        );

        // 6. Start -> Running.
        let sr = invoke(
            0,
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::Start,
                arg_gpa: 0,
            },
        );
        assert_eq!(sr.rax, HvStatus::Ok.as_u64());
        assert_eq!(
            invoke(
                0,
                P0Call::PartitionControl {
                    target_partition: 1,
                    op: PartitionOp::QueryState,
                    arg_gpa: 0,
                },
            )
            .rdx,
            PartitionState::Running.as_u32() as u64
        );

        // Also exercise a non-current, nonzero PCID (pcid = 5) explicitly across cores.
        cvm_hv::partition_lifecycle::CoreTlbInvalidator::invpcid_single_context_on_core(
            &mut tlb, 1, 5,
        )
        .expect("AP 1 remote shootdown for nonzero PCID=5");
        assert_eq!(CORE_TLB_MAILBOXES[1].last_pcid(), 5);
        assert!(
            CORE_TLB_MAILBOXES[1].handled_count() - handled_before >= 2,
            "AP 1 must have handled at least 2 shootdowns (Scrub + PCID=5)"
        );

        cvm_hv::serial::write_fmt(format_args!(
            "cvm-hv: partition lifecycle ok (ap1_shootdowns={}, last_pcid={})\n",
            CORE_TLB_MAILBOXES[1].handled_count() - handled_before,
            CORE_TLB_MAILBOXES[1].last_pcid()
        ));
    }

    #[panic_handler]
    fn panic(info: &PanicInfo<'_>) -> ! {
        cvm_hv::serial::write_fmt(format_args!("cvm-hv: PANIC: {info}\n"));
        cvm_hv::exit_qemu(cvm_hv::EXIT_FAILURE)
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
