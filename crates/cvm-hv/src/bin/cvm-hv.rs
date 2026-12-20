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
        "#,
    );

    #[no_mangle]
    extern "C" fn kmain64(_start_info_phys: u64) -> ! {
        cvm_hv::serial::init_com1();
        cvm_hv::serial::write_str(cvm_hv::BOOT_BANNER);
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
