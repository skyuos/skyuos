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
        "#,
    );

    use core::cell::UnsafeCell;
    use cvm_hv::entry_area::{
        build_entry_area_tables, verify_entry_area_invariants, EntryAreaFrames, Gdt, Idt,
        IstHandlers, TrampolineMeta, Tss64, ENTRY_AREA_GDT_VA, ENTRY_AREA_IDT_VA,
        ENTRY_AREA_MAPPED_PAGES, ENTRY_AREA_META_VA, ENTRY_AREA_TSS_VA, GDT_OFFSET_IN_PAGE,
        HV_CODE64_SELECTOR, HV_DATA_SELECTOR, STACK_PAGES, TSS_OFFSET_IN_PAGE, TSS_SELECTOR,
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
    use cvm_hv::smp::{verify_nosmt, PerCoreState, HOST_QUANTUM_NS, MAX_CORES};
    use hv_abi::{HvStatus, PAGE_SIZE};

    extern "C" {
        static __boot_pdpt: u8;
        static __boot_stack_top: u8;
        static hv04_fault_stub: u8;
    }

    const CORE0_PT_POOL_FRAMES: usize = 12;

    #[repr(C, align(4096))]
    struct AlignedPage([u64; ENTRIES_PER_TABLE]);

    struct StaticPageBuf<const N: usize>(UnsafeCell<[AlignedPage; N]>);

    // Safety: HV05 BSP init runs exclusively on core 0 before APs are started.
    unsafe impl<const N: usize> Sync for StaticPageBuf<N> {}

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

    // Safety: Each slot is independently wrapped in UnsafeCell and exclusively
    // configured by its owning core before Release/Acquire publication.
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

    static PER_CORE_STATES: StaticPerCoreBuf = StaticPerCoreBuf::new();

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

        // Populate GDT, TSS64, IDT, and TrampolineMeta in core 0's backing frames.
        let gdt = Gdt::new(ENTRY_AREA_TSS_VA);
        let tss = Tss64::for_entry_area();
        let handlers = IstHandlers {
            default_handler: stub_va,
            db: stub_va,
            nmi: stub_va,
            df: stub_va,
            mc: stub_va,
            ve: stub_va,
            vc: stub_va,
        };
        let idt = Idt::new_with_ist_handlers(&handlers);
        let meta = TrampolineMeta::new(hv_cr3_0, hv_stack_top, 0);

        let gdt_direct_va = frames.gdt_tss_hpa + GDT_OFFSET_IN_PAGE;
        let tss_direct_va = frames.gdt_tss_hpa + TSS_OFFSET_IN_PAGE;

        // Safety: backing frames are valid, 4 KiB-aligned, exclusively owned identity-mapped `.bss`.
        unsafe {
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

    fn init_core0_smp(hv_cr3_0: u64, entry_area_pdpt_hpa: u64) {
        let threads_per_core = verify_nosmt().expect("HV05 nosmt enforcement failed");
        assert_eq!(threads_per_core, 1);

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

        // Safety: slot 0 has its own UnsafeCell and is exclusively initialized by core 0
        // before Release publication.
        unsafe {
            let core0 = &mut *PER_CORE_STATES.0[0].get();
            assert_eq!(core0.core_id, 0);
            core0.configure(bsp_apic_id, hv_cr3_0, entry_area_pdpt_hpa);
            core0.mark_online();
            assert!(core0.is_online());
            assert_eq!(core0.quantum_ns, HOST_QUANTUM_NS);
        }
    }

    #[no_mangle]
    extern "C" fn kmain64(_start_info_phys: u64) -> ! {
        cvm_hv::serial::init_com1();
        let (hv_cr3_0, entry_area_pdpt_hpa) = init_core0_entry_area();
        init_core0_smp(hv_cr3_0, entry_area_pdpt_hpa);
        cvm_hv::serial::write_str(cvm_hv::BOOT_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::ENTRY_AREA_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::SMP_BANNER);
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
