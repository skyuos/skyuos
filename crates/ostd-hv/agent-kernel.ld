/* Static ET_EXEC ELF64 linker script for SkyuOS `agent-kernel` (`LX18`).
 *
 * Matches `crates/cvm-hv/src/elf_loader.rs` (`HV09`) validation rules:
 * - Static `ET_EXEC` (`EM_X86_64`, `ELFCLASS64`, `ELFDATA2LSB`)
 * - Strict W^X `PT_LOAD` segments:
 *     text   : PF_R | PF_X (5)
 *     rodata : PF_R        (4)
 *     data   : PF_R | PF_W (6)
 * - Every `PT_LOAD` segment is 4 KiB page-aligned in both VA and file offset
 *   (`(p_vaddr ^ p_offset) & 0xFFF == 0`), pairwise non-overlapping, canonical,
 *   and strictly below `USER_VA_LIMIT` (`0x0000_8000_0000_0000`).
 * - Placed starting at `0x0020_0000` (2 MiB) so `[0, 2 MiB)` remains clear
 *   for `BootInfo` and `VcpuSharedState` inside `[KERNEL_TYPED_MEM]`.
 * - Entry symbol `_start` resides at the start of the executable `text` segment.
 */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x200000;

    .text : ALIGN(4096)
    {
        __text_start = .;
        KEEP(*(.text.entry))
        *(.text .text.*)
        __text_end = .;
    } :text

    .rodata : ALIGN(4096)
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
        __rodata_end = .;
    } :rodata

    .data : ALIGN(4096)
    {
        __data_start = .;
        *(.data .data.*)
        *(.got .got.*)
        __data_end = .;
    } :data

    .bss (NOLOAD) : ALIGN(4096)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __bss_end = .;
    } :data

    /DISCARD/ :
    {
        *(.eh_frame .eh_frame.*)
        *(.comment)
        *(.note .note.*)
        *(.rela .rela.*)
    }
}
