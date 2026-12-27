//! Stage 2 Legacy BIOS Loader + 64-bit <-> 16-bit Real-Mode BIOS Call Trampoline.
//!
//! Loaded at `0x0000:0x8000` (4 KiB, LBA 1..8):
//! - `0x8000`: Header (`WRB2` magic + `kernel_lba` + `kernel_sectors` patched at build time)
//! - `0x8100`: `bios_call_64(regs: *mut BiosCallRegs)` — callable from 64-bit Rust to execute
//!             BIOS `INT 13h` (disk LBA read/query), `INT 16h` (keyboard), `INT 15h`, `INT 10h`
//! - Loads the 64-bit `bios-kernel` from `LBA 9..` into `0x0010_0000` (1 MiB), builds identity
//!   page tables for 0..4 GiB at `0x20000..0x25FFF`, enables SSE2 + 64-bit Long Mode, and jumps
//!   to `0x0010_0000` (`_start(boot_drive: u64)`).

#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(
    r#"
    .section .text.stage2_header, "ax"
    .code16
    .global _start
_start:
    jmp stage2_main
    .balign 4
    .ascii "WRB2"           # 0x8004: Stage 2 magic
    .balign 8
kernel_lba:
    .quad 9                 # 0x8008: Starting LBA of bios-kernel.bin
kernel_sectors:
    .long 0                 # 0x8010: Patched by media-builder/build.rs
kernel_reserved:
    .long 0                 # 0x8014

    # ========================================================================
    # Fixed-address 64-bit -> 16-bit Real Mode BIOS Call Trampoline at 0x8100
    # Signature: extern "C" fn bios_call_64()  (operates on BiosCallRegs at 0x0520)
    #
    # BiosCallRegs layout at 0x0520:
    #   +0x00: int_num (u32)  [0x13, 0x16, 0x15, 0x10]
    #   +0x04: eax     (u32)
    #   +0x08: ebx     (u32)
    #   +0x0C: ecx     (u32)
    #   +0x10: edx     (u32)
    #   +0x14: esi     (u32)
    #   +0x18: edi     (u32)
    #   +0x1C: ds      (u16)
    #   +0x1E: es      (u16)
    #   +0x20: eflags  (u32)  [bit 0 = Carry Flag]
    # ========================================================================
    .section .text.bios_call_64, "ax"
    .code64
    .global bios_call_64
bios_call_64:
    cli
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [rip + saved_rsp64], rsp

    # Drop from 64-bit Long Mode -> 32-bit Compatibility Mode (CS = 0x18)
    push 0x18
    lea rax, [rip + tramp_compat32]
    push rax
    retfq

    .code32
tramp_compat32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    # Disable Paging (CR0.PG = 0)
    mov eax, cr0
    and eax, 0x7FFFFFFF
    mov cr0, eax

    # Clear EFER.LME (bit 8)
    mov ecx, 0xC0000080
    rdmsr
    and eax, 0xFFFFFEFF
    wrmsr

    # Clear CR4.PAE (bit 5)
    mov eax, cr4
    and eax, 0xFFFFFFDF
    mov cr4, eax

    # Switch to 16-bit Protected Mode (CS = 0x20)
    .byte 0xEA
    .long tramp_pm16
    .word 0x20

    .code16
tramp_pm16:
    mov ax, 0x28
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    # Disable Protected Mode (CR0.PE = 0)
    mov eax, cr0
    and al, 0xFE
    mov cr0, eax

    # Far jump to 16-bit Real Mode (CS = 0x0000)
    .byte 0xEA
    .word tramp_rm16
    .word 0x0000

tramp_rm16:
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov sp, 0x7B00
    lidt [rm_idt_desc]

    # Load registers from BiosCallRegs at 0x0520
    mov eax, dword ptr [0x0524]
    mov ebx, dword ptr [0x0528]
    mov ecx, dword ptr [0x052C]
    mov edx, dword ptr [0x0530]
    mov esi, dword ptr [0x0534]
    mov edi, dword ptr [0x0538]
    mov bp, word ptr [0x053C]   # desired DS
    push word ptr [0x053E]      # desired ES
    pop es

    # Dispatch BIOS interrupt by int_num at 0x0520
    cmp byte ptr [0x0520], 0x13
    je do_int13
    cmp byte ptr [0x0520], 0x16
    je do_int16
    cmp byte ptr [0x0520], 0x15
    je do_int15
    cmp byte ptr [0x0520], 0x10
    je do_int10
    jmp after_int

do_int13:
    mov ds, bp
    sti
    int 0x13
    cli
    jmp after_int
do_int16:
    mov ds, bp
    sti
    int 0x16
    cli
    jmp after_int
do_int15:
    mov ds, bp
    sti
    int 0x15
    cli
    jmp after_int
do_int10:
    mov ds, bp
    sti
    int 0x10
    cli

after_int:
    pushfd
    push ds
    xor bp, bp
    mov ds, bp
    mov dword ptr [0x0524], eax
    mov dword ptr [0x0528], ebx
    mov dword ptr [0x052C], ecx
    mov dword ptr [0x0530], edx
    mov dword ptr [0x0534], esi
    mov dword ptr [0x0538], edi
    pop word ptr [0x053C]
    mov word ptr [0x053E], es
    pop dword ptr [0x0540]      # saved EFLAGS (bit 0 = CF)

    # Re-enter 32-bit Protected Mode first, then enable 64-bit Long Mode (max BIOS/VMware compatibility)
    lgdt [gdt64_desc]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    .byte 0x66, 0xEA
    .long tramp_reenter32
    .word 0x18

    .code32
tramp_reenter32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    mov eax, cr4
    or eax, 0x620               # PAE (5) | OSFXSR (9) | OSXMMEXCPT (10)
    mov cr4, eax
    mov eax, 0x20000
    mov cr3, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x100               # EFER.LME
    wrmsr
    mov eax, cr0
    and eax, 0xFFFFFFFB         # Clear CR0.EM (enable SSE)
    or eax, 0x80000003          # Set PG | PE | MP
    mov cr0, eax

    # Far jump into 64-bit Long Mode (CS = 0x08)
    .byte 0xEA
    .long tramp_back64
    .word 0x08

    .code64
tramp_back64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    mov rsp, qword ptr [rip + saved_rsp64]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

    # ========================================================================
    # Stage 2 Real-Mode Startup: A20 -> Load bios-kernel -> Build Page Tables -> Long Mode
    # ========================================================================
    .section .text.stage2_body, "ax"
    .code16
stage2_main:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7B00
    sti
    mov byte ptr [0x0500], dl

    # 1. Enable A20 Gate (BIOS INT 15h AX=2401h + Fast A20 port 0x92)
    mov ax, 0x2401
    int 0x15
    in al, 0x92
    or al, 2
    and al, 0xFE
    out 0x92, al

    # 2. Load bios-kernel.bin from LBA 9.. in 32-sector (16 KiB) chunks to 0x0010_0000
    mov eax, dword ptr [kernel_sectors]
    test eax, eax
    jz s2_err
    mov dword ptr [rem_sectors], eax
    mov eax, dword ptr [kernel_lba]
    mov dword ptr [cur_lba], eax
    mov dword ptr [cur_dst], 0x00100000

load_loop:
    mov eax, dword ptr [rem_sectors]
    test eax, eax
    jz load_done
    cmp eax, 32
    jbe chunk_ok
    mov eax, 32
chunk_ok:
    mov word ptr [chunk_cnt], ax
    mov word ptr [s2_dap_cnt], ax
    mov eax, dword ptr [cur_lba]
    mov dword ptr [s2_dap_lba], eax
    mov dword ptr [s2_dap_lba + 4], 0

    mov ah, 0x42
    mov dl, byte ptr [0x0500]
    mov si, offset s2_dap
    int 0x13
    jc s2_err

    # Copy chunk_cnt * 512 bytes from 0x10000 -> [cur_dst] in 32-bit Protected Mode
    cli
    lgdt [gdt64_desc]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    .byte 0x66, 0xEA
    .long copy_pm32
    .word 0x18

    .code32
copy_pm32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esi, 0x00010000
    mov edi, dword ptr [cur_dst]
    movzx ecx, word ptr [chunk_cnt]
    shl ecx, 7                  # sectors * 128 dwords = sectors * 512 bytes
    cld
    rep movsd
    mov dword ptr [cur_dst], edi

    # Return to 16-bit Real Mode for next INT 13h read
    .byte 0xEA
    .long copy_pm16
    .word 0x20

    .code16
copy_pm16:
    mov ax, 0x28
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, cr0
    and al, 0xFE
    mov cr0, eax
    .byte 0xEA
    .word copy_rm16
    .word 0x0000

copy_rm16:
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7B00
    sti

    movzx eax, word ptr [chunk_cnt]
    add dword ptr [cur_lba], eax
    sub dword ptr [rem_sectors], eax
    jmp load_loop

load_done:
    # 3. Enter 32-bit Protected Mode to build 4 GiB identity 2 MiB page tables at 0x20000
    cli
    lgdt [gdt64_desc]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    .byte 0x66, 0xEA
    .long build_pt32
    .word 0x18

    .code32
build_pt32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x0007F000

    # Zero 24 KiB at 0x20000..0x25FFF (PML4 + PDPT + 4 PDs)
    mov edi, 0x20000
    xor eax, eax
    mov ecx, 6144
    cld
    rep stosd

    # PML4[0] -> PDPT at 0x21000 (Present + Write)
    mov dword ptr [0x20000], 0x21003
    # PDPT[0..3] -> PD0..PD3 at 0x22000..0x25000 (maps 0..4 GiB)
    mov dword ptr [0x21000], 0x22003
    mov dword ptr [0x21008], 0x23003
    mov dword ptr [0x21010], 0x24003
    mov dword ptr [0x21018], 0x25003

    # Fill 2048 2 MiB page entries (0..4 GiB) at 0x22000..0x25FFF
    mov edi, 0x22000
    mov eax, 0x00000083         # Present | Write | PageSize (2 MiB)
    mov ecx, 2048
pt_loop:
    mov dword ptr [edi], eax
    mov dword ptr [edi + 4], 0
    add eax, 0x00200000
    add edi, 8
    dec ecx
    jnz pt_loop

    # Enable PAE + SSE (OSFXSR | OSXMMEXCPT)
    mov eax, cr4
    or eax, 0x620
    mov cr4, eax

    # Load PML4
    mov eax, 0x20000
    mov cr3, eax

    # Enable Long Mode (EFER.LME)
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x100
    wrmsr

    # Enable Paging + MP, clear EM
    mov eax, cr0
    and eax, 0xFFFFFFFB
    or eax, 0x80000003
    mov cr0, eax

    # Far jump to 64-bit Long Mode (CS = 0x08)
    .byte 0xEA
    .long enter_kernel64
    .word 0x08

    .code64
enter_kernel64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    mov rsp, 0x00400000         # 1 MiB dedicated kernel stack at 4 MiB
    movzx rdi, byte ptr [0x0500]
    mov rax, 0x00100000
    call rax
halt64:
    cli
    hlt
    jmp halt64

    .code16
s2_err:
    mov ah, 0x0E
    mov al, 'E'
    int 0x10
    mov al, '2'
    int 0x10
    cli
    hlt
    jmp s2_err

    # ========================================================================
    # Data & Descriptor Tables (all inside low memory < 64 KiB)
    # ========================================================================
    .align 8
gdt64:
    .quad 0x0000000000000000    # 0x00: Null
    .quad 0x00AF9A000000FFFF    # 0x08: 64-bit Code
    .quad 0x00CF92000000FFFF    # 0x10: 32/64-bit Data
    .quad 0x00CF9A000000FFFF    # 0x18: 32-bit Code
    .quad 0x000F9A000000FFFF    # 0x20: 16-bit Code (base 0, limit 64K)
    .quad 0x000F92000000FFFF    # 0x28: 16-bit Data (base 0, limit 64K)
gdt64_end:

gdt64_desc:
    .word gdt64_end - gdt64 - 1
    .long gdt64

rm_idt_desc:
    .word 0x03FF
    .long 0x00000000

    .align 8
saved_rsp64:
    .quad 0
rem_sectors:
    .long 0
cur_lba:
    .long 0
cur_dst:
    .long 0
chunk_cnt:
    .word 0

    .align 4
s2_dap:
    .byte 0x10
    .byte 0x00
s2_dap_cnt:
    .word 32
    .word 0x0000                # Offset 0
    .word 0x1000                # Segment 0x1000 => physical 0x10000
s2_dap_lba:
    .quad 9
"#
);

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
