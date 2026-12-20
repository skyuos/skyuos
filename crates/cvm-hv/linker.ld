ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
    note   PT_NOTE FLAGS(4); /* PF_R */
}

SECTIONS
{
    . = 0x200000;

    .text : ALIGN(4096)
    {
        *(.text.boot)
        *(.text .text.*)
    } :text

    .rodata : ALIGN(4096)
    {
        *(.rodata .rodata.*)
    } :rodata

    .note.Xen : ALIGN(4)
    {
        KEEP(*(.note.Xen))
    } :rodata :note

    .data : ALIGN(4096)
    {
        *(.data .data.*)
        *(.got .got.*)
    } :data

    .bss (NOLOAD) : ALIGN(4096)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __boot_pml4 = .;
        . += 4096;
        __boot_pdpt = .;
        . += 4096;
        __boot_pd = .;
        . += 4096;
        . = ALIGN(16);
        __boot_stack_bottom = .;
        . += 65536;
        __boot_stack_top = .;
        . = ALIGN(8);
        __bss_end = .;
    } :data

    /DISCARD/ :
    {
        *(.eh_frame .eh_frame.*)
        *(.comment)
    }
}
