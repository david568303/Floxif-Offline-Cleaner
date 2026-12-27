ENTRY(_start)
SECTIONS {
    . = 0x8000;
    .header : {
        KEEP(*(.text.stage2_header))
    }
    . = 0x8100;
    .trampoline : {
        KEEP(*(.text.bios_call_64))
    }
    .text : {
        KEEP(*(.text.stage2_body))
        *(.text*)
        *(.rodata*)
        *(.data*)
        *(.bss*)
    }
    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
        *(.debug*)
    }
}
