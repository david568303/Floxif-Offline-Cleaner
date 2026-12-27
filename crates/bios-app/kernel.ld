ENTRY(_start)
SECTIONS {
    . = 0x00100000;
    .text : {
        KEEP(*(.text._start))
        *(.text*)
    }
    .rodata : ALIGN(16) {
        *(.rodata*)
    }
    .data : ALIGN(16) {
        *(.data*)
    }
    .bss : ALIGN(16) {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        __bss_end = .;
    }
    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
        *(.debug*)
    }
}
