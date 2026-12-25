/* Static ET_EXEC ELF64 linker script for SkyuOS `p0-kernel` (`IT02`).
 *
 * Matches `crates/cvm-hv/src/elf_loader.rs` (`HV09`) validation rules:
 * - Static `ET_EXEC` (`EM_X86_64`, `ELFCLASS64`, `ELFDATA2LSB`)
 * - Strict W^X `PT_LOAD` segments:
 *     text   : PF_R | PF_X (5)
 *     rodata : PF_R        (4)
 *     data   : PF_R | PF_W (6)
 * - Every `PT_LOAD` segment is 4 KiB page-aligned in both VA and file offset
 *   (`(p_vaddr ^ p_offset) & 0xFFF == 0`), pairwise non-overlapping, canonical.
 * - Starts at `0x0020_0000` (2 MiB). `P0BootInfo` (`0x0118_0000`) and
 *   `VcpuSharedState` (`0x0118_1000`) sit in the 2 MiB `RW-` tail above the
 *   512 KiB stack (`0x0110_0000..0x0118_0000`).
 * - `__rodata_end` marks the `p0_rodata_end` boundary passed to `cvm-hv` so
 *   all `.data`/`.bss`, bounce staging (`0x0100_0000`), and stack (`0x0110_0000`)
 *   reside strictly at `>= p0_rodata_end`.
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
        . = ALIGN(4096);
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
