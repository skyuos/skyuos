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
        TrampolineMeta, Tss64, ENTRY_AREA_GDT_VA, ENTRY_AREA_IDT_VA, ENTRY_AREA_MAPPED_PAGES,
        ENTRY_AREA_META_VA, ENTRY_AREA_TSS_VA, GDT_OFFSET_IN_PAGE, HV_CODE64_SELECTOR,
        HV_DATA_SELECTOR, STACK_PAGES, TSS_OFFSET_IN_PAGE, TSS_SELECTOR,
    };
    use cvm_hv::gdt_idt;
    use cvm_hv::page_table::{encode_intermediate, FrameId, PageTableMemory, ENTRIES_PER_TABLE};
    use hv_abi::{HvStatus, PAGE_SIZE};

    extern "C" {
        static __boot_pdpt: u8;
        static __boot_stack_top: u8;
        static hv04_fault_stub: u8;
    }

    const CORE0_PT_POOL_FRAMES: usize = 8;

    #[repr(C, align(4096))]
    struct AlignedPage([u64; ENTRIES_PER_TABLE]);

    struct StaticPageBuf<const N: usize>(UnsafeCell<[AlignedPage; N]>);

    // Safety: HV04 runs single-core before SMP bring-up (HV05).
    unsafe impl<const N: usize> Sync for StaticPageBuf<N> {}

    static CORE0_HV_PML4: StaticPageBuf<1> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; 1],
    ));

    static CORE0_PT_POOL: StaticPageBuf<CORE0_PT_POOL_FRAMES> = StaticPageBuf(UnsafeCell::new(
        [const { AlignedPage([0; ENTRIES_PER_TABLE]) }; CORE0_PT_POOL_FRAMES],
    ));

    static CORE0_ENTRY_BACKING: StaticPageBuf<ENTRY_AREA_MAPPED_PAGES> = StaticPageBuf(
        UnsafeCell::new([const { AlignedPage([0; ENTRIES_PER_TABLE]) }; ENTRY_AREA_MAPPED_PAGES]),
    );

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

    fn init_core0_entry_area() {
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

        build_entry_area_tables(&mut pt_mem, hv_cr3_0, &frames)
            .expect("build core 0 entry area tables");
        verify_entry_area_invariants(&pt_mem, hv_cr3_0)
            .expect("verify core 0 entry area invariants");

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
            let idt = cvm_hv::exceptions::build_core_idt(&exc_handlers, stub_va);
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

    #[no_mangle]
    extern "C" fn kmain64(_start_info_phys: u64) -> ! {
        cvm_hv::serial::init_com1();
        init_core0_entry_area();
        init_core0_syscall();
        cvm_hv::serial::write_str(cvm_hv::BOOT_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::ENTRY_AREA_BANNER);
        cvm_hv::serial::write_str("\n");
        cvm_hv::serial::write_str(cvm_hv::SYSCALL_BANNER);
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
