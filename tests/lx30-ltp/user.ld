/* Explicit page-separated W^X static linker script for LX30 freestanding ELFs. */
ENTRY(_start)

SECTIONS {
    . = 0x401000;

    .text ALIGN(4096) : {
        *(.text._start)
        *(.text .text.*)
    }

    .rodata ALIGN(4096) : {
        *(.rodata .rodata.*)
        *(.rodata.str1.1 .rodata.str1.8)
    }

    .data ALIGN(4096) : {
        *(.data .data.*)
    }

    .bss ALIGN(4096) : {
        *(.bss .bss.*)
        *(COMMON)
    }

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.gnu.hash)
        *(.interp)
        *(.dynamic)
        *(.dynsym)
        *(.dynstr)
        *(.rela*)
        *(.got*)
        *(.plt*)
    }
}
