//! Stage 1 Legacy BIOS MBR Boot Code (LBA 0, bytes 0..440).
//!
//! Loaded by Legacy BIOS at `0x0000:0x7C00` with `DL = boot drive`.
//! Loads Stage 2 (`LBA 1..8`, 4 KiB) to `0x0000:0x8000` via BIOS `INT 13h AH=42h` and jumps to it.
//! Bytes 440..512 (Windows disk signature + 4 MBR partition entries + 0x55AA) are preserved untouched.

#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text._start, "ax"
    .code16
    .global _start
_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7B00
    # Canonicalize CS:IP to 0000:canon using explicit 16-bit far jump (no 66 prefix!)
    .byte 0xEA
    .word canon
    .word 0x0000
canon:
    sti
    # Save BIOS boot drive number at 0x0500
    mov byte ptr [0x0500], dl

    # Print boot banner via BIOS INT 10h AH=0Eh
    mov si, offset msg_boot
1:
    lodsb
    test al, al
    jz 2f
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    jmp 1b
2:
    # Load Stage 2 (8 sectors = 4 KiB from LBA 1 -> 0x0000:0x8000)
    mov ah, 0x42
    mov dl, byte ptr [0x0500]
    mov si, offset dap
    int 0x13
    jc disk_fail

    # Jump to Stage 2 at 0x0000:0x8000 with DL = boot drive (explicit 16-bit far jump)
    mov dl, byte ptr [0x0500]
    .byte 0xEA
    .word 0x8000
    .word 0x0000

disk_fail:
    mov si, offset msg_err
3:
    lodsb
    test al, al
    jz halt_loop
    mov ah, 0x0E
    xor bx, bx
    int 0x10
    jmp 3b
halt_loop:
    cli
    hlt
    jmp halt_loop

    .align 4
dap:
    .byte 0x10          # DAP size (16 bytes)
    .byte 0x00          # Reserved
    .word 8             # Sectors to read (4 KiB Stage 2)
    .word 0x8000        # Destination offset
    .word 0x0000        # Destination segment
    .quad 1             # Starting LBA = 1

msg_boot:
    .asciz "WinRestore BIOS: Loading Stage 2...\r\n"
msg_err:
    .asciz "WinRestore BIOS: INT13 Stage 2 read error!\r\n"
"#
);

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
