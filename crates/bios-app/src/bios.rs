//! Safe Rust interface to the Stage 2 64-bit <-> 16-bit Real-Mode BIOS Trampoline at `0x8100`.
//!
//! Provides BIOS `INT 13h` disk discovery & 64-bit LBA reads (works on IDE, SATA, AHCI,
//! VMware SCSI, NVMe CSM, and USB flash drives), `INT 16h` keyboard input (PS/2 + USB legacy),
//! cold reboot, and APM shutdown.

use core::arch::asm;

use recovery_core::RecoveryError;

const BIOS_CALL_TRAMPOLINE: usize = 0x8100;
const BIOS_REGS_ADDR: usize = 0x0520;
const BIOS_DAP_ADDR: usize = 0x0560;
const BIOS_DRIVE_PARAMS_ADDR: usize = 0x0580;
const BIOS_E820_ENTRY_ADDR: usize = 0x05D0; // 24 bytes for INT 15h AX=E820h
const BIOS_BOUNCE_ADDR: usize = 0x0001_0000; // Segment 0x1000:0x0000 (32 KiB)
const MAX_SECTORS_PER_READ: u16 = 64; // 64 * 512 = 32 KiB

#[repr(C)]
struct BiosCallRegs {
    int_num: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    esi: u32,
    edi: u32,
    ds: u16,
    es: u16,
    eflags: u32,
}

#[repr(C, packed)]
struct DiskAddressPacket {
    size: u8,
    reserved: u8,
    count: u16,
    offset: u16,
    segment: u16,
    lba: u64,
}

fn invoke_bios(regs: &mut BiosCallRegs) {
    unsafe {
        let slot = BIOS_REGS_ADDR as *mut BiosCallRegs;
        core::ptr::write_volatile(slot, core::ptr::read(regs));
        let tramp: extern "C" fn() = core::mem::transmute(BIOS_CALL_TRAMPOLINE);
        tramp();
        *regs = core::ptr::read_volatile(slot);
    }
}

/// Queries the BIOS E820 memory map (`INT 15h AX=E820h`) to find the largest usable RAM
/// region within our identity-mapped 16 MiB .. 3.5 GiB window (capped at 512 MiB).
pub fn detect_largest_usable_heap() -> (usize, usize) {
    const MIN_BASE: u64 = 0x0100_0000; // 16 MiB (keeps kernel + 4 MiB stack safe)
    const MAX_END: u64 = 0xD000_0000; // Stay safely below 3.5 GiB PCI MMIO hole
    const MAX_HEAP: u64 = 512 * 1024 * 1024; // 512 MiB cap

    let mut best_base: u64 = MIN_BASE;
    let mut best_len: u64 = 32 * 1024 * 1024; // Safe 32 MiB fallback if E820 fails
    let mut found_e820 = false;

    let mut cont: u32 = 0;
    for _ in 0..64 {
        unsafe {
            core::ptr::write_bytes(BIOS_E820_ENTRY_ADDR as *mut u8, 0, 24);
        }
        let mut r = BiosCallRegs {
            int_num: 0x15,
            eax: 0x0000_E820,
            ebx: cont,
            ecx: 24,
            edx: 0x534D_4150, // "SMAP"
            esi: 0,
            edi: BIOS_E820_ENTRY_ADDR as u32,
            ds: 0,
            es: 0,
            eflags: 0,
        };
        invoke_bios(&mut r);
        if (r.eflags & 1) != 0 || r.eax != 0x534D_4150 {
            break;
        }

        let (base, len, ty) = unsafe {
            let p = BIOS_E820_ENTRY_ADDR as *const u8;
            let base = core::ptr::read_unaligned(p as *const u64);
            let len = core::ptr::read_unaligned(p.add(8) as *const u64);
            let ty = core::ptr::read_unaligned(p.add(16) as *const u32);
            (base, len, ty)
        };

        // Type 1 == Usable RAM
        if ty == 1 && len > 0 {
            let start = base.max(MIN_BASE);
            let end = base.saturating_add(len).min(MAX_END);
            if end > start {
                let avail = (end - start).min(MAX_HEAP);
                if !found_e820 || avail > best_len {
                    found_e820 = true;
                    best_base = (start + 0xFFF) & !0xFFF;
                    best_len = avail & !0xFFF;
                }
            }
        }

        cont = r.ebx;
        if cont == 0 {
            break;
        }
    }

    (best_base as usize, best_len as usize)
}

/// Checks if BIOS drive `drive` (e.g. `0x80`, `0x81`, ...) exists and supports LBA extensions,
/// returning `(total_sectors, bytes_per_sector)`.
pub fn query_drive_params(drive: u8) -> Option<(u64, u16)> {
    // 1. Check INT 13h AH=41h (Extensions Present)
    let mut r = BiosCallRegs {
        int_num: 0x13,
        eax: 0x4100,
        ebx: 0x55AA,
        ecx: 0,
        edx: drive as u32,
        esi: 0,
        edi: 0,
        ds: 0,
        es: 0,
        eflags: 0,
    };
    invoke_bios(&mut r);
    if (r.eflags & 1) != 0 || (r.ebx & 0xFFFF) != 0xAA55 {
        return None;
    }

    // 2. INT 13h AH=48h (Extended Get Drive Parameters)
    unsafe {
        let buf = BIOS_DRIVE_PARAMS_ADDR as *mut u8;
        core::ptr::write_bytes(buf, 0, 66);
        *(buf as *mut u16) = 66; // buffer size
    }
    let mut r2 = BiosCallRegs {
        int_num: 0x13,
        eax: 0x4800,
        ebx: 0,
        ecx: 0,
        edx: drive as u32,
        esi: BIOS_DRIVE_PARAMS_ADDR as u32,
        edi: 0,
        ds: 0,
        es: 0,
        eflags: 0,
    };
    invoke_bios(&mut r2);
    if (r2.eflags & 1) != 0 {
        return None;
    }

    unsafe {
        let buf = BIOS_DRIVE_PARAMS_ADDR as *const u8;
        let total_sectors = core::ptr::read_unaligned(buf.add(16) as *const u64);
        let bps = core::ptr::read_unaligned(buf.add(24) as *const u16);
        let sector_size = if bps == 512 || bps == 2048 || bps == 4096 {
            bps
        } else {
            512
        };
        if total_sectors == 0 {
            return None;
        }
        Some((total_sectors, sector_size))
    }
}

/// Reads `count` sectors starting at 64-bit `lba` from BIOS `drive` into `dst`.
pub fn read_sectors_lba(
    drive: u8,
    mut lba: u64,
    mut count: u16,
    sector_size: usize,
    dst: &mut [u8],
) -> Result<(), RecoveryError> {
    let mut dst_pos = 0usize;
    let max_per_call = ((32768 / sector_size).min(MAX_SECTORS_PER_READ as usize)).max(1) as u16;

    while count > 0 {
        let chunk = count.min(max_per_call);
        let chunk_bytes = (chunk as usize) * sector_size;
        if dst_pos + chunk_bytes > dst.len() {
            return Err(RecoveryError::IoError("BIOS read buffer too small"));
        }

        unsafe {
            let dap = BIOS_DAP_ADDR as *mut DiskAddressPacket;
            core::ptr::write_volatile(
                dap,
                DiskAddressPacket {
                    size: 16,
                    reserved: 0,
                    count: chunk,
                    offset: 0x0000,
                    segment: 0x1000, // Physical 0x10000
                    lba,
                },
            );
        }

        let mut r = BiosCallRegs {
            int_num: 0x13,
            eax: 0x4200,
            ebx: 0,
            ecx: 0,
            edx: drive as u32,
            esi: BIOS_DAP_ADDR as u32,
            edi: 0,
            ds: 0,
            es: 0,
            eflags: 0,
        };
        invoke_bios(&mut r);
        if (r.eflags & 1) != 0 {
            return Err(RecoveryError::IoError("BIOS INT 13h AH=42h read failed"));
        }

        unsafe {
            let src = BIOS_BOUNCE_ADDR as *const u8;
            core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr().add(dst_pos), chunk_bytes);
        }

        lba += chunk as u64;
        count -= chunk;
        dst_pos += chunk_bytes;
    }

    Ok(())
}

/// Writes `count` sectors starting at 64-bit `lba` to BIOS `drive` via `INT 13h AH=43h`.
pub fn write_sectors_lba(
    drive: u8,
    mut lba: u64,
    mut count: u16,
    sector_size: usize,
    src: &[u8],
) -> Result<(), RecoveryError> {
    let mut src_pos = 0usize;
    let max_per_call = ((32768 / sector_size).min(MAX_SECTORS_PER_READ as usize)).max(1) as u16;

    while count > 0 {
        let chunk = count.min(max_per_call);
        let chunk_bytes = (chunk as usize) * sector_size;
        if src_pos + chunk_bytes > src.len() {
            return Err(RecoveryError::IoError("BIOS write buffer too small"));
        }

        unsafe {
            let bounce = BIOS_BOUNCE_ADDR as *mut u8;
            core::ptr::copy_nonoverlapping(src.as_ptr().add(src_pos), bounce, chunk_bytes);

            let dap = BIOS_DAP_ADDR as *mut DiskAddressPacket;
            core::ptr::write_volatile(
                dap,
                DiskAddressPacket {
                    size: 16,
                    reserved: 0,
                    count: chunk,
                    offset: 0x0000,
                    segment: 0x1000,
                    lba,
                },
            );
        }

        let mut r = BiosCallRegs {
            int_num: 0x13,
            eax: 0x4300, // Extended Write Sectors (AL=00 write without verify)
            ebx: 0,
            ecx: 0,
            edx: drive as u32,
            esi: BIOS_DAP_ADDR as u32,
            edi: 0,
            ds: 0,
            es: 0,
            eflags: 0,
        };
        invoke_bios(&mut r);
        if (r.eflags & 1) != 0 {
            return Err(RecoveryError::IoError("BIOS INT 13h AH=43h write failed"));
        }

        lba += chunk as u64;
        count -= chunk;
        src_pos += chunk_bytes;
    }

    Ok(())
}

/// Blocks until a key is pressed via BIOS `INT 16h AH=00h`, returning `(scancode, ascii)`.
pub fn read_key() -> (u8, u8) {
    let mut r = BiosCallRegs {
        int_num: 0x16,
        eax: 0x0000,
        ebx: 0,
        ecx: 0,
        edx: 0,
        esi: 0,
        edi: 0,
        ds: 0,
        es: 0,
        eflags: 0,
    };
    invoke_bios(&mut r);
    let ax = (r.eax & 0xFFFF) as u16;
    ((ax >> 8) as u8, (ax & 0xFF) as u8)
}

/// Triggers a hardware cold reboot via keyboard controller reset (port `0x64` <- `0xFE`)
/// with PCI reset port `0xCF9` fallback.
pub fn cold_reboot() -> ! {
    unsafe {
        // PS/2 8042 pulse CPU reset line
        asm!("out 0x64, al", in("al") 0xFEu8, options(nomem, nostack));
        // PCI reset control register fallback
        asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x06u8, options(nomem, nostack));
        loop {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

/// Attempts APM 1.2 BIOS power-off (works in VMware BIOS, VirtualBox, QEMU, and legacy PCs),
/// falling back to a clean halted state.
pub fn shutdown() -> ! {
    // 1. APM Connect Real-Mode Interface (INT 15h AX=5301h BX=0)
    let mut r1 = BiosCallRegs {
        int_num: 0x15,
        eax: 0x5301,
        ebx: 0,
        ecx: 0,
        edx: 0,
        esi: 0,
        edi: 0,
        ds: 0,
        es: 0,
        eflags: 0,
    };
    invoke_bios(&mut r1);

    // 2. APM Driver Version 1.2 (INT 15h AX=530Eh BX=0 CX=0102h)
    let mut r2 = BiosCallRegs {
        int_num: 0x15,
        eax: 0x530E,
        ebx: 0,
        ecx: 0x0102,
        edx: 0,
        esi: 0,
        edi: 0,
        ds: 0,
        es: 0,
        eflags: 0,
    };
    invoke_bios(&mut r2);

    // 3. APM Set Power State: All Devices -> Off (INT 15h AX=5307h BX=1 CX=3)
    let mut r3 = BiosCallRegs {
        int_num: 0x15,
        eax: 0x5307,
        ebx: 0x0001,
        ecx: 0x0003,
        edx: 0,
        esi: 0,
        edi: 0,
        ds: 0,
        es: 0,
        eflags: 0,
    };
    invoke_bios(&mut r3);

    // Fallback: ACPI / QEMU / Bochs shutdown ports then clean halt
    unsafe {
        asm!("out dx, ax", in("dx") 0x0604u16, in("ax") 0x2000u16, options(nomem, nostack));
        asm!("out dx, ax", in("dx") 0xB004u16, in("ax") 0x2000u16, options(nomem, nostack));
        loop {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
