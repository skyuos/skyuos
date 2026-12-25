//! Bare-metal PVH bootable `cvm-hv` binary.

#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]
#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_main)]

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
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

            // Enable paging (CR0.PG = bit 31).
            mov eax, cr0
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
        ENTRIES_PER_TABLE, PTE_ADDR_MASK, PTE_CACHE_DISABLE, PTE_NX, PTE_PRESENT, PTE_WRITABLE,
        PTE_WRITE_THROUGH,
    };
    use cvm_hv::smp::{
        acpi_checksum_valid, ap_signal_online, parse_madt_local_apic_ids, select_secondary_apic_id,
        start_ap, verify_distinct_core_id, verify_nosmt_topology, CoreState, NosmtTopology,
        PerCoreState, HOST_QUANTUM_NS, MADT_HEADER_LEN, MADT_SIGNATURE, MAX_CORES, RSDP_SIGNATURE,
        SDT_HEADER_LEN, XEN_HVM_START_MAGIC_VALUE,
    };
    use hv_abi::{HvStatus, PAGE_SIZE};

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
    const AP_STACK_SIZE: usize = 65_536;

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

    // Safety: CORE1_STACK is used exclusively by AP 1 after SIPI.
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

    static CORE1_HV_PML4: StaticPageBuf<1> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; 1],
    ));

    static CORE1_PT_POOL: StaticPageBuf<CORE0_PT_POOL_FRAMES> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; CORE0_PT_POOL_FRAMES],
    ));

    static CORE1_ENTRY_BACKING: StaticPageBuf<ENTRY_AREA_MAPPED_PAGES> = StaticPageBuf(
        UnsafeCell::new([const { AlignedPage([0; ENTRIES_PER_TABLE]) }; ENTRY_AREA_MAPPED_PAGES]),
    );

    static CORE1_STACK: StaticStackBuf =
        StaticStackBuf(UnsafeCell::new(AlignedStack([0; AP_STACK_SIZE])));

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

    fn init_core1_entry_area(stack_top: u64) -> (u64, u64) {
        let hv_cr3_1 = CORE1_HV_PML4.0.get() as u64;
        let pool_base = CORE1_PT_POOL.0.get() as u64;
        let backing_base = CORE1_ENTRY_BACKING.0.get() as u64;
        let frames = build_entry_area_frames(backing_base);
        let boot_pdpt_hpa = core::ptr::addr_of!(__boot_pdpt) as u64;
        let stub_va = core::ptr::addr_of!(hv04_fault_stub) as u64;

        let mut pt_mem = BootPtMem::new(hv_cr3_1, pool_base);
        // Copy boot identity PDPT[0] (1 GiB RAM) and PDPT[3] (LAPIC MMIO) into a private PDPT.
        let core1_pdpt_hpa = pt_mem
            .alloc_zeroed_frame()
            .expect("allocate core 1 identity PDPT");
        // Safety: __boot_pdpt is identity-mapped and initialized by core 0 before SIPI.
        let (pdpt0, pdpt3) = unsafe {
            let base = boot_pdpt_hpa as *const u64;
            (*base, *base.add(pdpt_index(LAPIC_DEFAULT_BASE)))
        };
        pt_mem.write_entry(core1_pdpt_hpa, 0, pdpt0);
        pt_mem.write_entry(core1_pdpt_hpa, pdpt_index(LAPIC_DEFAULT_BASE), pdpt3);
        pt_mem.write_entry(hv_cr3_1, 0, encode_intermediate(core1_pdpt_hpa, false));
        pt_mem.set_live_count(hv_cr3_1, 1);

        build_entry_area_tables(&mut pt_mem, hv_cr3_1, &frames)
            .expect("build core 1 entry area tables");
        verify_entry_area_invariants(&pt_mem, hv_cr3_1)
            .expect("verify core 1 entry area invariants");
        let entry_area_pdpt_hpa =
            pt_mem.read_entry(hv_cr3_1, cvm_hv::entry_area::ENTRY_AREA_PML4_INDEX) & PTE_ADDR_MASK;

        let gdt = Gdt::new(ENTRY_AREA_TSS_VA);
        let tss = Tss64::for_entry_area();
        let meta = TrampolineMeta::new(hv_cr3_1, stack_top, 1);

        let gdt_direct_va = frames.gdt_tss_hpa + GDT_OFFSET_IN_PAGE;
        let tss_direct_va = frames.gdt_tss_hpa + TSS_OFFSET_IN_PAGE;

        // Safety: core 1 backing frames are owned exclusively by BSP until SIPI.
        unsafe {
            cvm_hv::syscall::install_trampoline(frames.trampoline_hpa)
                .expect("install core 1 syscall trampoline");
            let exc_handlers = cvm_hv::exceptions::install_exception_stubs(frames.trampoline_hpa)
                .expect("install core 1 exception stubs");
            let idt = cvm_hv::exceptions::build_core_idt(&exc_handlers, stub_va);
            cvm_hv::exceptions::verify_entry_area_exception_idt(&idt)
                .expect("verify core 1 exception IDT");
            core::ptr::write(gdt_direct_va as *mut Gdt, gdt);
            core::ptr::write(tss_direct_va as *mut Tss64, tss);
            core::ptr::write(frames.idt_hpa as *mut Idt, idt);
            core::ptr::write(frames.meta_hpa as *mut TrampolineMeta, meta);
        }

        (hv_cr3_1, entry_area_pdpt_hpa)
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

    const IDENTITY_MAP_LIMIT: u64 = 0x4000_0000; // 1 GiB boot identity map
    const MAX_ACPI_TABLE_LEN: usize = 65_536;

    fn read_phys_slice(addr: u64, len: usize) -> Option<&'static [u8]> {
        if addr == 0 {
            return None;
        }
        let end = addr.checked_add(len as u64)?;
        if end > IDENTITY_MAP_LIMIT {
            return None;
        }
        // Safety: boot identity-maps [0, 1 GiB); caller validates firmware table checksums/lengths.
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

    fn discover_secondary_apic_id(
        start_info_phys: u64,
        bsp_apic_id: u32,
        smt_shift: u8,
    ) -> Option<u8> {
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

        let mut enabled_ids = [0u32; MAX_CORES];
        let count = parse_madt_local_apic_ids(madt, &mut enabled_ids).ok()?;
        let capped = count.min(enabled_ids.len());
        let selected = select_secondary_apic_id(bsp_apic_id, &enabled_ids[..capped], smt_shift)?;
        u8::try_from(selected).ok()
    }

    fn bring_up_ap1(
        lapic: &Lapic,
        bsp_apic_id: u32,
        target_apic_id: u8,
        topo: NosmtTopology,
    ) -> u32 {
        let _ = verify_distinct_core_id(bsp_apic_id, u32::from(target_apic_id), topo.smt_shift)
            .expect("distinct AP 1 core ID");

        let stack_base = CORE1_STACK.0.get() as u64;
        let stack_top = (stack_base + AP_STACK_SIZE as u64) & !0xFu64;
        let (hv_cr3_1, entry_area_pdpt_hpa) = init_core1_entry_area(stack_top);
        assert!(
            hv_cr3_1 < (1u64 << 32),
            "hv_cr3[1] must fit in 32-bit CR3 load"
        );

        // Copy real-mode AP trampoline to 0x8000 (SIPI vector 0x08).
        let tramp_start = core::ptr::addr_of!(ap_trampoline_start);
        let tramp_end = core::ptr::addr_of!(ap_trampoline_end);
        let tramp_len = (tramp_end as usize) - (tramp_start as usize);
        assert!(tramp_len > 0 && tramp_len <= PAGE_SIZE as usize);

        let mailbox = ApMailbox {
            hv_cr3: hv_cr3_1,
            stack_top,
            entry_rip: ap_entry64 as *const () as usize as u64,
            core_id: 1,
            _reserved: [0; 4],
        };

        // Safety: 0x8000 and 0x9000 are free identity-mapped low-RAM pages (kernel loads at 2 MiB).
        unsafe {
            core::ptr::copy_nonoverlapping(tramp_start, AP_TRAMPOLINE_PHYS as *mut u8, tramp_len);
            core::ptr::write_volatile(AP_MAILBOX_PHYS as *mut ApMailbox, mailbox);
        }

        // Write non-atomic fields strictly before Offline -> Starting CAS + Release fence + SIPI.
        // Safety: core 1 is offline and has not received SIPI yet.
        unsafe {
            let core1_mut = &mut *PER_CORE_STATES.0[1].get();
            assert_eq!(core1_mut.core_id, 1);
            core1_mut.configure(u32::from(target_apic_id), hv_cr3_1, entry_area_pdpt_hpa);
        }

        // After this point, both BSP and AP 1 hold only `&PerCoreState`.
        // Safety: slot 1's UnsafeCell is now only accessed through shared `&PerCoreState`.
        let core1_ref: &PerCoreState = unsafe { &*PER_CORE_STATES.0[1].get() };
        start_ap(
            lapic,
            core1_ref,
            bsp_apic_id as u8,
            target_apic_id,
            AP_TRAMPOLINE_PHYS,
            AP_WAIT_SPINS,
        )
        .expect("HV05 AP 1 startup failed");

        assert_eq!(core1_ref.state(), CoreState::Online);
        let reported_apic_id = core1_ref.reported_apic_id();
        assert_ne!(reported_apic_id, bsp_apic_id);
        let _ = verify_distinct_core_id(bsp_apic_id, reported_apic_id, topo.smt_shift)
            .expect("AP 1 reported distinct physical core ID");
        reported_apic_id
    }

    #[no_mangle]
    extern "C" fn ap_entry64(core_id: u64) -> ! {
        assert_eq!(core_id, 1);
        // Safety: AP 1 is exclusively executing on core 1 using core 1's initialized backing frames.
        let core1_ref: &PerCoreState = unsafe { &*PER_CORE_STATES.0[1].get() };
        let frames = build_entry_area_frames(CORE1_ENTRY_BACKING.0.get() as u64);
        let gdt_direct_ptr = Gdt::pointer(frames.gdt_tss_hpa + GDT_OFFSET_IN_PAGE);
        let gdt_entry_ptr = Gdt::pointer(ENTRY_AREA_GDT_VA);
        let idt_entry_ptr = Idt::pointer(ENTRY_AREA_IDT_VA);

        // Safety: hv_cr3[1] is active with NXE enabled and maps both identity RAM and ENTRY_AREA_VA.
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
            assert_eq!(mapped_meta.core_id, 1);
        }

        let Ok(topo) = verify_nosmt_topology() else {
            core1_ref.mark_failed();
            cvm_hv::halt_loop();
        };
        let bsp_apic_id = BSP_APIC_ID.load(Ordering::Acquire);
        let smt_shift = BSP_SMT_SHIFT.load(Ordering::Acquire);
        if topo.threads_per_core != 1 || topo.smt_shift != smt_shift {
            core1_ref.mark_failed();
            cvm_hv::halt_loop();
        }

        // Safety: hv_cr3[1] maps LAPIC_DEFAULT_BASE RW-, NX, PCD, PWT, U/S=0.
        let lapic = unsafe { Lapic::from_mmio_base(LAPIC_DEFAULT_BASE) };
        let hw_apic_id = u32::from(lapic.apic_id());
        if verify_distinct_core_id(bsp_apic_id, hw_apic_id, smt_shift).is_err()
            || hw_apic_id != core1_ref.apic_id
        {
            core1_ref.mark_failed();
            cvm_hv::halt_loop();
        }

        lapic.enable_svr(SVR_SPURIOUS_VECTOR);
        if ap_signal_online(core1_ref, hw_apic_id).is_err() {
            core1_ref.mark_failed();
        }
        cvm_hv::halt_loop()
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

    fn enable_xsave_sse_core0() {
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
        enable_xsave_sse_core0();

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
        let agent_shared = [None, Some(&CORE0_SHARED_STATE)];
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
        let agent_shared = [None, Some(&CORE0_SHARED_STATE)];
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
            let target_apic_id =
                discover_secondary_apic_id(start_info_phys, bsp_apic_id, topo.smt_shift)
                    .expect("HV05: no usable secondary APIC ID discovered in ACPI MADT");
            let ap1_apic_id = bring_up_ap1(&lapic, bsp_apic_id, target_apic_id, topo);
            cvm_hv::serial::write_fmt(format_args!(
                "{} (apic_id={ap1_apic_id}, bsp_apic_id={bsp_apic_id})\n",
                cvm_hv::AP1_ONLINE_BANNER
            ));
        }

        cvm_hv::serial::write_str(cvm_hv::SMP_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::EVENTS_TIMER_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::P0_GATE_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::BOUNCE_IO_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::exit_qemu(cvm_hv::EXIT_SUCCESS)
    }

    #[panic_handler]
    fn panic(info: &PanicInfo<'_>) -> ! {
        cvm_hv::serial::write_fmt(format_args!("cvm-hv: PANIC: {info}\n"));
        cvm_hv::exit_qemu(cvm_hv::EXIT_FAILURE)
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
