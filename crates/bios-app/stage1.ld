ENTRY(_start)
SECTIONS {
    . = 0x7C00;
    .text : {
        KEEP(*(.text._start))
        *(.text*)
        *(.rodata*)
    }
    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
        *(.debug*)
    }
}
