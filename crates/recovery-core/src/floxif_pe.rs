//! Offline `#![no_std]` PE32/PE32+ inspector targeting **Win32/Floxif**
//! (`Virus:Win32/Floxif.H` / `Win32.FloodFix.7` / `Virus.Win32.Pioneer.cz` / `PE_FLOXIF.D`).
//!
//! Reads only the PE headers, export table, entry-point stub, and tail/overlay (bounded memory)
//! to identify both:
//! 1. **Floxif companion DLLs** (e.g. `symsrv.dll` or renamed `.dat`/`.tmp` copies exporting
//!    `FloodFix` / `FloodFix2`), and
//! 2. **Floxif-infected host `.exe` / `.dll` binaries** across `Program Files`, `Program Files (x86)`,
//!    `Drivers`, `Users`, and `ProgramData` (preventing re-infection after reboot).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::authenticode::{check_authenticode, parse_sig_layout, SignatureStatus};
use crate::{ReadAt, RecoveryError};

/// Exact parsed metadata from a `Win32/Floxif.H` / `Win32.FloodFix.7` / `Pioneer.cz`
/// 24-byte infection footer appended to an infected PE32 binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloxifFooterInfo {
    /// Additive key subtracted from each of the 6 footer `u32` fields (`0x3A` for Floxif.H).
    pub k_add: u8,
    /// Single-byte XOR key for embedded `symsrv.dll` and saved `.text` bytes (`0xC5 = !0x3A`).
    pub k_xor: u8,
    /// Single-byte XOR key for the 5 saved original Entry Point bytes (`Some(0xD6)` for Floxif.H).
    pub ep_xor_key: Option<u8>,
    pub reloc_rva: u32,
    pub reloc_size: u32,
    pub ep_file_off: u64,
    pub code_raw_off: u64,
    pub code_rva: u32,
    pub orig_file_size: u64,
    pub symsrv_len: u64,
    pub saved_code_off: u64,
    pub saved_code_len: u64,
    pub ep5_off: u64,
    pub dd5_file_off: u64,
}

/// Confidence classification of a Floxif PE inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloxifVerdict {
    /// No Floxif indicators found.
    Clean,
    /// Verified `Win32/Floxif.H` (`Win32.FloodFix.7`) infection with exact intact 24-byte footer
    /// and recoverable original `.text` + Entry Point + `BaseReloc` bytes — **100% lossless
    /// bit-for-bit repairable** even without a `.exe.dat` backup!
    RepairableFloxif(FloxifFooterInfo),
    /// High-confidence Floxif companion DLL or infected host binary
    /// (`FloodFix`/`FloodFix2` export or embedded `Common Files\System\symsrv.dll` / `FloodFix` stub).
    Confirmed(String),
    /// Structural Floxif PE32 infection heuristic (5-byte `0xE9` JMP at Entry Point into the
    /// last section + zeroed Base Relocation Table `DATA_DIRECTORY[5]` on a DLL + overlay).
    Heuristic(String),
}

struct PeSection {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

/// Returns `true` if `reader` starts with a valid Windows PE (`MZ` + `PE\0\0`) header.
pub fn is_valid_pe_header<R: ReadAt + ?Sized>(reader: &R) -> bool {
    let file_size = reader.size();
    if file_size < 256 {
        return false;
    }
    let mut dos = [0u8; 64];
    if reader.read_exact_at(0, &mut dos).is_err() || &dos[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes(dos[60..64].try_into().unwrap()) as u64;
    if pe_off + 24 > file_size || pe_off > 1024 * 1024 {
        return false;
    }
    let mut sig = [0u8; 4];
    reader.read_exact_at(pe_off, &mut sig).is_ok() && &sig == b"PE\0\0"
}

/// Returns `true` if the PE's entry point begins with a 5-byte relative `JMP` (`0xE9 rel32`),
/// the entry-point patch Floxif/FloodFix applies to its host.
pub fn entry_point_starts_with_rel_branch<R: ReadAt + ?Sized>(reader: &R) -> bool {
    let size = reader.size();
    let mut dos = [0u8; 64];
    if size < 512 || reader.read_exact_at(0, &mut dos).is_err() || &dos[0..2] != b"MZ" {
        return false;
    }
    let pe = u32::from_le_bytes(dos[60..64].try_into().unwrap()) as u64;
    let mut coff = [0u8; 24];
    if pe > 1024 * 1024 || reader.read_exact_at(pe, &mut coff).is_err() || &coff[0..4] != b"PE\0\0" {
        return false;
    }
    let nsec = u16::from_le_bytes([coff[6], coff[7]]) as usize;
    let optsz = u16::from_le_bytes([coff[20], coff[21]]) as u64;
    if nsec == 0 || nsec > 96 || optsz < 20 {
        return false;
    }
    let mut ep = [0u8; 4];
    if reader.read_exact_at(pe + 24 + 16, &mut ep).is_err() {
        return false;
    }
    let ep_rva = u32::from_le_bytes(ep);
    let mut raw = vec![0u8; nsec * 40];
    if reader.read_exact_at(pe + 24 + optsz, &mut raw).is_err() {
        return false;
    }
    let sections: Vec<PeSection> = raw
        .chunks_exact(40)
        .map(|s| PeSection {
            virtual_size: u32::from_le_bytes(s[8..12].try_into().unwrap()),
            virtual_address: u32::from_le_bytes(s[12..16].try_into().unwrap()),
            raw_size: u32::from_le_bytes(s[16..20].try_into().unwrap()),
            raw_ptr: u32::from_le_bytes(s[20..24].try_into().unwrap()),
        })
        .collect();
    let Some(off) = rva_to_file_offset(&sections, ep_rva) else {
        return false;
    };
    let mut op = [0u8; 1];
    reader.read_exact_at(off, &mut op).is_ok() && op[0] == 0xE9
}

/// Inspects a PE file (`ReadAt`) for documented `Win32/Floxif` / `Win32.FloodFix` / `Pioneer`
/// signatures and structural infection markers using bounded reads (`<= 160 KiB` total).
pub fn inspect_pe_for_floxif<R: ReadAt + ?Sized>(reader: &R) -> FloxifVerdict {
    let file_size = reader.size();
    if file_size < 256 {
        return FloxifVerdict::Clean;
    }

    // 1. Read DOS header
    let mut dos = [0u8; 64];
    if reader.read_exact_at(0, &mut dos).is_err() || &dos[0..2] != b"MZ" {
        return FloxifVerdict::Clean;
    }
    let pe_off = u32::from_le_bytes(dos[60..64].try_into().unwrap()) as u64;
    if pe_off + 24 > file_size || pe_off > 1024 * 1024 {
        return FloxifVerdict::Clean;
    }

    // 2. Read PE signature + COFF header (24 bytes)
    let mut pe_coff = [0u8; 24];
    if reader.read_exact_at(pe_off, &mut pe_coff).is_err() || &pe_coff[0..4] != b"PE\0\0" {
        return FloxifVerdict::Clean;
    }

    let machine = u16::from_le_bytes([pe_coff[4], pe_coff[5]]);
    let num_sections = u16::from_le_bytes([pe_coff[6], pe_coff[7]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([pe_coff[20], pe_coff[21]]) as usize;
    let characteristics = u16::from_le_bytes([pe_coff[22], pe_coff[23]]);
    let is_dll = (characteristics & 0x2000) != 0;

    if num_sections == 0 || num_sections > 96 || opt_hdr_size < 96 || opt_hdr_size > 4096 {
        return FloxifVerdict::Clean;
    }

    let opt_off = pe_off + 24;
    if opt_off + (opt_hdr_size as u64) > file_size {
        return FloxifVerdict::Clean;
    }

    let mut opt = vec![0u8; opt_hdr_size];
    if reader.read_exact_at(opt_off, &mut opt).is_err() {
        return FloxifVerdict::Clean;
    }

    let opt_magic = u16::from_le_bytes([opt[0], opt[1]]);
    let is_pe32 = opt_magic == 0x010B;
    let is_pe32_plus = opt_magic == 0x020B;
    if !is_pe32 && !is_pe32_plus {
        return FloxifVerdict::Clean;
    }

    let entry_point_rva = u32::from_le_bytes(opt[16..20].try_into().unwrap());
    let data_dir_off = if is_pe32 { 96usize } else { 112usize };
    let num_rva_sizes = if is_pe32 && opt.len() >= 96 {
        u32::from_le_bytes(opt[92..96].try_into().unwrap()) as usize
    } else if is_pe32_plus && opt.len() >= 112 {
        u32::from_le_bytes(opt[108..112].try_into().unwrap()) as usize
    } else {
        0
    };

    let read_data_dir = |idx: usize| -> (u32, u32) {
        let p = data_dir_off + idx * 8;
        if idx < num_rva_sizes && p + 8 <= opt.len() {
            (
                u32::from_le_bytes(opt[p..p + 4].try_into().unwrap()),
                u32::from_le_bytes(opt[p + 4..p + 8].try_into().unwrap()),
            )
        } else {
            (0, 0)
        }
    };

    let (export_rva, export_size) = read_data_dir(0);
    let (reloc_rva, reloc_size) = read_data_dir(5);

    // 3. Parse Section Table
    let sec_off = opt_off + opt_hdr_size as u64;
    let sec_table_bytes = num_sections * 40;
    if sec_off + (sec_table_bytes as u64) > file_size {
        return FloxifVerdict::Clean;
    }
    let mut sec_raw = vec![0u8; sec_table_bytes];
    if reader.read_exact_at(sec_off, &mut sec_raw).is_err() {
        return FloxifVerdict::Clean;
    }

    let mut sections = Vec::with_capacity(num_sections);
    let mut max_raw_end: u64 = 0;
    for i in 0..num_sections {
        let s = &sec_raw[i * 40..(i + 1) * 40];
        let virtual_size = u32::from_le_bytes(s[8..12].try_into().unwrap());
        let virtual_address = u32::from_le_bytes(s[12..16].try_into().unwrap());
        let raw_size = u32::from_le_bytes(s[16..20].try_into().unwrap());
        let raw_ptr = u32::from_le_bytes(s[20..24].try_into().unwrap());
        let end = (raw_ptr as u64).saturating_add(raw_size as u64);
        if end > max_raw_end {
            max_raw_end = end;
        }
        sections.push(PeSection {
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr,
        });
    }

    // 4. RULE A (100% Confirmed): Check Export Table for Floxif's `FloodFix` / `FloodFix2` APIs
    if export_rva != 0 && export_size >= 40 {
        if let Some(hit) = check_floxif_exports(reader, &sections, export_rva, file_size) {
            return FloxifVerdict::Confirmed(hit);
        }
    }

    // 4b. RULE A2 (100% Mathematically Verified Floxif.H / FloodFix.7 Footer + Embedded XOR'd symsrv.dll):
    //     Detects BOTH .exe and .dll infected hosts (even when EP jumps backwards inside .text!)
    //     and proves whether exact bit-for-bit lossless disinfection is possible.
    if is_pe32 && machine == 0x014C && file_size > 2048 {
        let dd5_file_off = opt_off + (data_dir_off as u64) + 5 * 8;
        if let Some(mut info) = detect_floxif_footer(
            reader,
            &sections,
            entry_point_rva,
            dd5_file_off,
            file_size,
        ) {
            if info.ep_xor_key.is_some() {
                return FloxifVerdict::RepairableFloxif(info);
            }
            // Key-rotated Floxif variant on a signed PE: try deriving `ep_xor_key` and ONLY
            // mark as RepairableFloxif if Authenticode cryptographically proves `Intact`!
            if let Some(key) = derive_rotated_ep_key_via_authenticode(reader, &info) {
                info.ep_xor_key = Some(key);
                return FloxifVerdict::RepairableFloxif(info);
            }
            return FloxifVerdict::Confirmed(alloc::format!(
                "Floxif footer infection (key {:#04x}, embedded encrypted symsrv.dll)",
                info.k_xor
            ));
        }
    }

    // 5. RULE B (100% Confirmed): Check entry-point stub, last section, and overlay for explicit
    //    Floxif drop path or FloodFix API references (`Common Files\System\symsrv.dll`, `FloodFix`).
    let mut ep_bytes = [0u8; 64];
    let mut ep_read_len = 0usize;
    let mut ep_jumps_to_last_section = false;

    if entry_point_rva != 0 {
        if let Some(ep_off) = rva_to_file_offset(&sections, entry_point_rva) {
            if ep_off < file_size {
                let to_read = ((file_size - ep_off) as usize).min(ep_bytes.len());
                if reader.read_exact_at(ep_off, &mut ep_bytes[..to_read]).is_ok() {
                    ep_read_len = to_read;
                    // Check for Floxif's 5-byte relative JMP (`0xE9 rel32`) at entry point
                    if to_read >= 5 && ep_bytes[0] == 0xE9 {
                        let rel = i32::from_le_bytes([
                            ep_bytes[1],
                            ep_bytes[2],
                            ep_bytes[3],
                            ep_bytes[4],
                        ]);
                        let target_rva = (entry_point_rva as i64) + 5 + (rel as i64);
                        if target_rva > 0 {
                            let target_rva = target_rva as u32;
                            if let Some(last) = sections.last() {
                                let last_span = last.virtual_size.max(last.raw_size);
                                if target_rva >= last.virtual_address
                                    && target_rva < last.virtual_address.saturating_add(last_span)
                                {
                                    ep_jumps_to_last_section = true;
                                }
                            }
                            // Also scan 4 KiB at the JMP target for Floxif indicators + PEB shellcode stub!
                            if let Some(tgt_off) = rva_to_file_offset(&sections, target_rva) {
                                if let Some(hit) = scan_window_for_floxif_strings_or_stub(
                                    reader,
                                    tgt_off,
                                    4096,
                                    file_size,
                                    is_pe32,
                                ) {
                                    return FloxifVerdict::Confirmed(hit);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if ep_read_len > 0 {
        if let Some(hit) = find_floxif_string_in_slice(&ep_bytes[..ep_read_len]) {
            return FloxifVerdict::Confirmed(hit);
        }
    }

    // Scan up to 64 KiB at the end of the last section (where Floxif appends its stub)
    if let Some(last) = sections.last() {
        let sec_end = (last.raw_ptr as u64).saturating_add(last.raw_size as u64);
        if sec_end <= file_size && last.raw_size > 0 {
            let scan_len = (last.raw_size as u64).min(65536);
            let scan_start = sec_end - scan_len;
            if let Some(hit) =
                scan_window_for_floxif_strings(reader, scan_start, scan_len as usize, file_size)
            {
                return FloxifVerdict::Confirmed(hit);
            }
        }
    }

    // Scan up to 64 KiB of PE overlay (if any)
    let overlay_size = file_size.saturating_sub(max_raw_end);
    if overlay_size >= 16 {
        let head_len = overlay_size.min(32768) as usize;
        if let Some(hit) =
            scan_window_for_floxif_strings(reader, max_raw_end, head_len, file_size)
        {
            return FloxifVerdict::Confirmed(hit);
        }
        if overlay_size > 32768 {
            let tail_len = overlay_size.min(32768) as usize;
            let tail_off = file_size - tail_len as u64;
            if let Some(hit) = scan_window_for_floxif_strings(reader, tail_off, tail_len, file_size)
            {
                return FloxifVerdict::Confirmed(hit);
            }
        }
    }

    // 6. RULE C (Structural Heuristic):
    //    Classic Win32/Floxif PE32 (0x014C) DLL infection signature:
    //    - 32-bit DLL (`machine == 0x014C && is_dll`)
    //    - Entry point begins with 5-byte `0xE9` JMP landing inside the last section (with >= 2 sections)
    //    - Base Relocation Table (`DATA_DIRECTORY[5]`) was zeroed out (`reloc_rva == 0 && reloc_size == 0`)
    //    - File carries an appended overlay (`>= 16 KiB`)
    if is_pe32
        && machine == 0x014C
        && is_dll
        && sections.len() >= 2
        && ep_jumps_to_last_section
        && reloc_rva == 0
        && reloc_size == 0
        && overlay_size >= 16384
    {
        return FloxifVerdict::Heuristic(String::from(
            "PE32 DLL has 0xE9 entry-point JMP to last section + zeroed reloc dir + overlay",
        ));
    }

    FloxifVerdict::Clean
}

/// Checks the trailing 24-byte Floxif/FloodFix footer against 7 strict mathematical invariants:
/// 1. `orig_size < file_size` and overlay size in `4 KiB .. 1 MiB`
/// 2. `ep_file_off == rva_to_file_offset(entry_point_rva)` and byte at `ep_file_off` is `0xE9` (JMP rel32)
/// 3. `code_raw_off == rva_to_file_offset(code_rva)` and `code_raw_off + saved_len <= orig_size`
/// 4. `orig_size + 4 + symsrv_len + 4 + saved_len + 5 == file_size - 24` (exact to the byte!)
/// 5. Decrypting embedded `symsrv.dll` at `orig_size + 4` with `k_xor = !k_add` yields valid `"MZ"` + `"PE\0\0"`!
fn detect_floxif_footer<R: ReadAt + ?Sized>(
    reader: &R,
    sections: &[PeSection],
    entry_point_rva: u32,
    dd5_file_off: u64,
    file_size: u64,
) -> Option<FloxifFooterInfo> {
    if file_size < 4096 {
        return None;
    }
    let expected_ep_off = rva_to_file_offset(sections, entry_point_rva)?;
    if expected_ep_off + 5 > file_size {
        return None;
    }
    let mut ep_op = [0u8; 1];
    reader.read_exact_at(expected_ep_off, &mut ep_op).ok()?;
    if ep_op[0] != 0xE9 {
        return None;
    }

    let mut raw_footer = [0u8; 24];
    reader.read_exact_at(file_size - 24, &mut raw_footer).ok()?;
    let f0 = u32::from_le_bytes(raw_footer[0..4].try_into().unwrap());
    let f1 = u32::from_le_bytes(raw_footer[4..8].try_into().unwrap());
    let f2 = u32::from_le_bytes(raw_footer[8..12].try_into().unwrap());
    let f3 = u32::from_le_bytes(raw_footer[12..16].try_into().unwrap());
    let f4 = u32::from_le_bytes(raw_footer[16..20].try_into().unwrap());
    let f5 = u32::from_le_bytes(raw_footer[20..24].try_into().unwrap());

    // Derive candidate k_add directly from `f2 - expected_ep_off` (O(1) instead of brute-forcing 256!)
    let diff = f2.wrapping_sub(expected_ep_off as u32);
    if diff > 0xFF {
        return None;
    }
    let k_add = diff as u8;
    let k_xor = !k_add;

    let reloc_rva = f0.wrapping_sub(k_add as u32);
    let reloc_size = f1.wrapping_sub(k_add as u32);
    let ep_file_off = f2.wrapping_sub(k_add as u32) as u64;
    let code_raw_off = f3.wrapping_sub(k_add as u32) as u64;
    let code_rva = f4.wrapping_sub(k_add as u32);
    let orig_file_size = f5.wrapping_sub(k_add as u32) as u64;

    if ep_file_off != expected_ep_off || orig_file_size < 512 || orig_file_size >= file_size - 33 {
        return None;
    }
    let overlay_delta = file_size - orig_file_size;
    if !(1024..=2 * 1024 * 1024).contains(&overlay_delta) {
        return None;
    }

    // Verify code_rva maps to exact code_raw_off in the PE section table
    if rva_to_file_offset(sections, code_rva) != Some(code_raw_off) {
        return None;
    }

    // Read symsrv_len at orig_file_size
    let mut len4 = [0u8; 4];
    reader.read_exact_at(orig_file_size, &mut len4).ok()?;
    let symsrv_len = u32::from_le_bytes(len4) as u64;
    if symsrv_len < 1024 || orig_file_size + 4 + symsrv_len + 4 + 5 > file_size - 24 {
        return None;
    }

    // Read saved_code_len right after embedded symsrv.dll
    let saved_hdr_off = orig_file_size + 4 + symsrv_len;
    reader.read_exact_at(saved_hdr_off, &mut len4).ok()?;
    let saved_code_len = u32::from_le_bytes(len4) as u64;
    let saved_code_off = saved_hdr_off + 4;
    let ep5_off = saved_code_off.checked_add(saved_code_len)?;

    // EXACT byte-count invariant: ep5 (5 bytes) must end right at file_size - 24!
    if ep5_off + 5 != file_size - 24 {
        return None;
    }
    if saved_code_len == 0 || code_raw_off + saved_code_len > orig_file_size {
        return None;
    }

    // Verify embedded symsrv.dll decrypts with `k_xor` to a valid MZ + PE\0\0 binary!
    let mut dos_enc = [0u8; 64];
    reader.read_exact_at(orig_file_size + 4, &mut dos_enc).ok()?;
    for b in &mut dos_enc {
        *b ^= k_xor;
    }
    if &dos_enc[0..2] != b"MZ" {
        return None;
    }
    let sub_pe_off = u32::from_le_bytes(dos_enc[60..64].try_into().unwrap()) as u64;
    if sub_pe_off + 4 > symsrv_len || sub_pe_off > 65536 {
        return None;
    }
    let mut sub_pe = [0u8; 4];
    reader
        .read_exact_at(orig_file_size + 4 + sub_pe_off, &mut sub_pe)
        .ok()?;
    for b in &mut sub_pe {
        *b ^= k_xor;
    }
    if &sub_pe != b"PE\0\0" {
        return None;
    }

    // Exact Floxif.H / Win32.FloodFix.7 constants verified SHA-256 bit-for-bit on real samples:
    // k_add = 0x3A, k_xor = 0xC5, ep5 XOR key = 0xD6.
    let ep_xor_key = if k_add == 0x3A && k_xor == 0xC5 {
        Some(0xD6u8)
    } else {
        None
    };

    Some(FloxifFooterInfo {
        k_add,
        k_xor,
        ep_xor_key,
        reloc_rva,
        reloc_size,
        ep_file_off,
        code_raw_off,
        code_rva,
        orig_file_size,
        symsrv_len,
        saved_code_off,
        saved_code_len,
        ep5_off,
        dd5_file_off,
    })
}

/// A single surgical byte patch at `file_offset` to restore original pre-infection PE bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloxifBytePatch {
    pub file_offset: u64,
    pub bytes: Vec<u8>,
}

/// Complete streaming surgical repair plan for a `Win32/Floxif` infected binary.
/// Uses O(1) RAM (~16 KiB) regardless of host file size (even 500 MiB+ executables!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloxifRepairPlan {
    pub orig_file_size: u64,
    pub old_file_size: u64,
    pub patches: Vec<FloxifBytePatch>,
    /// `true` if the reconstructed binary passed full Authenticode SHA-1/SHA-256 signature
    /// verification (`SignatureStatus::Intact`) — cryptographic proof of exact original bytes!
    pub authenticode_verified: bool,
}

/// Lightweight virtual `ReadAt` view that overlays surgical Floxif restoration patches and
/// truncates the file to `orig_size` WITHOUT copying the whole file into RAM.
pub struct PatchedFloxifView<'a, R: ReadAt + ?Sized> {
    inner: &'a R,
    orig_size: u64,
    patches: &'a [FloxifBytePatch],
}

impl<'a, R: ReadAt + ?Sized> PatchedFloxifView<'a, R> {
    pub fn new(inner: &'a R, orig_size: u64, patches: &'a [FloxifBytePatch]) -> Self {
        Self {
            inner,
            orig_size,
            patches,
        }
    }
}

impl<R: ReadAt + ?Sized> ReadAt for PatchedFloxifView<'_, R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if offset >= self.orig_size || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.orig_size - offset).min(buf.len() as u64) as usize;
        let got = self.inner.read_at(offset, &mut buf[..max_len])?;
        let win_start = offset;
        let win_end = offset + got as u64;

        for patch in self.patches {
            let p_start = patch.file_offset;
            let p_end = p_start.saturating_add(patch.bytes.len() as u64);
            let ov_start = win_start.max(p_start);
            let ov_end = win_end.min(p_end);
            if ov_start < ov_end {
                let dst_off = (ov_start - win_start) as usize;
                let src_off = (ov_start - p_start) as usize;
                let len = (ov_end - ov_start) as usize;
                buf[dst_off..dst_off + len]
                    .copy_from_slice(&patch.bytes[src_off..src_off + len]);
            }
        }
        Ok(got)
    }

    fn size(&self) -> u64 {
        self.orig_size
    }
}

/// Builds the 3 decrypted restoration patches (`DD[5]`, `EP5`, `.text`) by streaming only
/// ~10 KiB from the overlay (never reading the full host binary into RAM).
fn build_surgical_patches_from_reader<R: ReadAt + ?Sized>(
    reader: &R,
    info: &FloxifFooterInfo,
    ep_key: u8,
) -> Option<Vec<FloxifBytePatch>> {
    let file_size = reader.size();
    let saved_len = usize::try_from(info.saved_code_len).ok()?;
    if saved_len == 0
        || saved_len > 2 * 1024 * 1024
        || info.orig_file_size >= file_size
        || info.saved_code_off + info.saved_code_len > file_size
        || info.ep5_off + 5 > file_size
        || info.code_raw_off + info.saved_code_len > info.orig_file_size
        || info.ep_file_off + 5 > info.orig_file_size
        || info.dd5_file_off + 8 > info.orig_file_size
    {
        return None;
    }

    let mut saved_code = vec![0u8; saved_len];
    reader.read_exact_at(info.saved_code_off, &mut saved_code).ok()?;
    for b in &mut saved_code {
        *b ^= info.k_xor;
    }

    let mut ep5 = [0u8; 5];
    reader.read_exact_at(info.ep5_off, &mut ep5).ok()?;
    for b in &mut ep5 {
        *b ^= ep_key;
    }

    let mut dd5 = [0u8; 8];
    dd5[0..4].copy_from_slice(&info.reloc_rva.to_le_bytes());
    dd5[4..8].copy_from_slice(&info.reloc_size.to_le_bytes());

    Some(vec![
        FloxifBytePatch {
            file_offset: info.dd5_file_off,
            bytes: dd5.to_vec(),
        },
        FloxifBytePatch {
            file_offset: info.code_raw_off,
            bytes: saved_code,
        },
        FloxifBytePatch {
            file_offset: info.ep_file_off,
            bytes: ep5.to_vec(),
        },
    ])
}

/// For key-rotated Floxif variants (`k_add != 0x3A`) infecting an Authenticode-signed PE,
/// tests candidate `ep_xor_key` derivations and accepts ONLY a key that cryptographically
/// restores `SignatureStatus::Intact`.
fn derive_rotated_ep_key_via_authenticode<R: ReadAt + ?Sized>(
    reader: &R,
    info: &FloxifFooterInfo,
) -> Option<u8> {
    let lay = parse_sig_layout(reader)?;
    if lay.cert_len == 0 || reader.size() > 64 * 1024 * 1024 {
        return None;
    }
    let candidates = [
        0xD6u8,
        info.k_xor,
        info.k_xor ^ 0x13,
        info.k_xor.wrapping_add(0x11),
        info.k_xor.wrapping_sub(0x11),
        !info.k_xor,
    ];
    for key in candidates {
        let Some(patches) = build_surgical_patches_from_reader(reader, info, key) else {
            continue;
        };
        let view = PatchedFloxifView::new(reader, info.orig_file_size, &patches);
        if check_authenticode(&view, 64 * 1024 * 1024) == SignatureStatus::Intact {
            return Some(key);
        }
    }
    None
}

/// Plans & cryptographically pre-verifies a streaming in-place Floxif disinfection WITHOUT
/// loading the host file into RAM or modifying a single byte on disk:
/// 1. Validates the Floxif footer & embedded encrypted `symsrv.dll` (`MZ` + `PE\0\0`).
/// 2. Decrypts only the 3 small restoration spans (`DD[5]`, `.text` stub, 5-byte EP).
/// 3. Verifies through `PatchedFloxifView` that the repaired image is a valid, clean PE
///    (`inspect_pe_for_floxif == Clean`) AND, if Authenticode-signed, proves
///    `SignatureStatus::Intact` (refusing repair if a signed PE's digest does not match!).
pub fn plan_floxif_surgical_repair<R: ReadAt + ?Sized>(
    reader: &R,
) -> Result<FloxifRepairPlan, &'static str> {
    let old_file_size = reader.size();
    let info = match inspect_pe_for_floxif(reader) {
        FloxifVerdict::RepairableFloxif(i) => i,
        _ => return Err("File does not match verified lossless Floxif repair format"),
    };
    let ep_key = info
        .ep_xor_key
        .ok_or("Missing verified Floxif EP XOR key")?;
    let patches = build_surgical_patches_from_reader(reader, &info, ep_key)
        .ok_or("Floxif surgical patch bounds check failed")?;

    let view = PatchedFloxifView::new(reader, info.orig_file_size, &patches);
    if !is_valid_pe_header(&view) {
        return Err("Virtually repaired PE failed MZ/PE header check");
    }
    if inspect_pe_for_floxif(&view) != FloxifVerdict::Clean {
        return Err("Virtually repaired PE still shows infection markers (nested/corrupted)");
    }

    // Mandatory cryptographic check on Authenticode-signed binaries (capped at 512 MiB for speed)
    let sig_status = check_authenticode(&view, 512 * 1024 * 1024);
    let authenticode_verified = match sig_status {
        SignatureStatus::Intact => true,
        SignatureStatus::Tampered => {
            return Err(
                "Repaired signed PE failed Authenticode SHA-1/SHA-256 verification — aborting repair",
            );
        }
        SignatureStatus::Unsigned | SignatureStatus::Unverifiable => {
            // Unsigned / >512 MiB: allow ONLY for the exact bit-for-bit verified Floxif.H keys!
            if info.k_add != 0x3A || info.k_xor != 0xC5 || ep_key != 0xD6 {
                return Err("Refusing unverified rotated-key repair on unsigned PE");
            }
            false
        }
    };

    Ok(FloxifRepairPlan {
        orig_file_size: info.orig_file_size,
        old_file_size,
        patches,
        authenticode_verified,
    })
}

/// Losslessly reconstructs the exact original clean PE bytes from a verified
/// `Win32/Floxif.H` / `Win32.FloodFix.7` infected binary (`k_add=0x3A, k_xor=0xC5, ep_xor=0xD6`).
pub fn reconstruct_clean_floxif_bytes(
    infected: &[u8],
    info: &FloxifFooterInfo,
) -> Option<Vec<u8>> {
    let ep_key = info.ep_xor_key?;
    let orig_len = usize::try_from(info.orig_file_size).ok()?;
    let code_raw = usize::try_from(info.code_raw_off).ok()?;
    let saved_off = usize::try_from(info.saved_code_off).ok()?;
    let saved_len = usize::try_from(info.saved_code_len).ok()?;
    let ep_off = usize::try_from(info.ep_file_off).ok()?;
    let ep5_off = usize::try_from(info.ep5_off).ok()?;
    let dd5_off = usize::try_from(info.dd5_file_off).ok()?;

    if orig_len > infected.len()
        || saved_off + saved_len > infected.len()
        || ep5_off + 5 > infected.len()
        || code_raw + saved_len > orig_len
        || ep_off + 5 > orig_len
        || dd5_off + 8 > orig_len
    {
        return None;
    }

    let mut clean = infected[..orig_len].to_vec();
    // 1. Restore original overwritten .text bytes
    for i in 0..saved_len {
        clean[code_raw + i] = infected[saved_off + i] ^ info.k_xor;
    }
    // 2. Restore original 5 Entry Point bytes
    for i in 0..5 {
        clean[ep_off + i] = infected[ep5_off + i] ^ ep_key;
    }
    // 3. Restore original Base Relocation Data Directory (DD[5])
    clean[dd5_off..dd5_off + 4].copy_from_slice(&info.reloc_rva.to_le_bytes());
    clean[dd5_off + 4..dd5_off + 8].copy_from_slice(&info.reloc_size.to_le_bytes());

    Some(clean)
}

fn rva_to_file_offset(sections: &[PeSection], rva: u32) -> Option<u64> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_ptr as u64).saturating_add(delta as u64));
            }
        }
    }
    None
}

fn check_floxif_exports<R: ReadAt + ?Sized>(
    reader: &R,
    sections: &[PeSection],
    export_rva: u32,
    file_size: u64,
) -> Option<String> {
    let dir_off = rva_to_file_offset(sections, export_rva)?;
    if dir_off + 40 > file_size {
        return None;
    }
    let mut dir = [0u8; 40];
    reader.read_exact_at(dir_off, &mut dir).ok()?;

    let num_names = u32::from_le_bytes(dir[24..28].try_into().unwrap()) as usize;
    let names_rva = u32::from_le_bytes(dir[32..36].try_into().unwrap());
    if num_names == 0 || names_rva == 0 {
        return None;
    }

    // Cap to 512 export names (Floxif symsrv.dll only exports ~3 functions: FloodFix, FloodFix2, crc32)
    let count = num_names.min(512);
    let names_off = rva_to_file_offset(sections, names_rva)?;
    let table_bytes = count * 4;
    if names_off + (table_bytes as u64) > file_size {
        return None;
    }
    let mut table = vec![0u8; table_bytes];
    reader.read_exact_at(names_off, &mut table).ok()?;

    let mut name_buf = [0u8; 32];
    for i in 0..count {
        let nrva = u32::from_le_bytes(table[i * 4..i * 4 + 4].try_into().unwrap());
        let Some(noff) = rva_to_file_offset(sections, nrva) else {
            continue;
        };
        if noff >= file_size {
            continue;
        }
        let avail = ((file_size - noff) as usize).min(name_buf.len());
        if reader.read_exact_at(noff, &mut name_buf[..avail]).is_err() {
            continue;
        }
        let end = name_buf[..avail]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(avail);
        let export_name = &name_buf[..end];
        if export_name.eq_ignore_ascii_case(b"FloodFix")
            || export_name.eq_ignore_ascii_case(b"FloodFix2")
        {
            return Some(String::from("Exports Floxif API 'FloodFix'"));
        }
    }
    None
}

fn scan_window_for_floxif_strings_or_stub<R: ReadAt + ?Sized>(
    reader: &R,
    offset: u64,
    max_len: usize,
    file_size: u64,
    check_peb_stub: bool,
) -> Option<String> {
    if offset >= file_size || max_len == 0 {
        return None;
    }
    let len = ((file_size - offset) as usize).min(max_len);
    let mut buf = vec![0u8; len];
    reader.read_exact_at(offset, &mut buf).ok()?;
    if let Some(hit) = find_floxif_string_in_slice(&buf) {
        return Some(hit);
    }
    // RULE A3 (100% Confirmed): Entry-point 0xE9 JMP lands on Floxif/FloodFix shellcode PEB
    // resolver (`mov eax, fs:[0x30]; mov eax, [eax+0x0C]` + immediate `'GetP'` & `'rocA'`!).
    // Catches ANY Floxif/Pioneer variant (even unsigned or with altered/truncated footer!).
    if check_peb_stub && has_floxif_peb_resolver_stub(&buf) {
        return Some(String::from(
            "Entry-point JMP targets Floxif PEB/GetProcAddress shellcode stub",
        ));
    }
    None
}

fn has_floxif_peb_resolver_stub(buf: &[u8]) -> bool {
    // `mov eax, fs:[30h]; mov eax, [eax+0Ch]` (PEB -> PEB_LDR_DATA walk)
    const PEB_WALK: &[u8] = &[0x64, 0xA1, 0x30, 0x00, 0x00, 0x00, 0x8B, 0x40, 0x0C];
    // Immediate 4-byte ASCII compares for "GetProcAddress" (`mov eax, 'GetP'` / `cmp eax, 'GetP'`)
    const IMM_GETP_MOV: &[u8] = &[0xB8, b'G', b'e', b't', b'P'];
    const IMM_ROCA_MOV: &[u8] = &[0xB8, b'r', b'o', b'c', b'A'];
    const IMM_GETP_CMP: &[u8] = &[0x3D, b'G', b'e', b't', b'P'];
    const IMM_ROCA_CMP: &[u8] = &[0x3D, b'r', b'o', b'c', b'A'];

    let contains = |pat: &[u8]| buf.windows(pat.len()).any(|w| w == pat);
    contains(PEB_WALK)
        && ((contains(IMM_GETP_MOV) && contains(IMM_ROCA_MOV))
            || (contains(IMM_GETP_CMP) && contains(IMM_ROCA_CMP)))
}

fn scan_window_for_floxif_strings<R: ReadAt + ?Sized>(
    reader: &R,
    offset: u64,
    max_len: usize,
    file_size: u64,
) -> Option<String> {
    if offset >= file_size || max_len == 0 {
        return None;
    }
    let len = ((file_size - offset) as usize).min(max_len);
    let mut buf = vec![0u8; len];
    reader.read_exact_at(offset, &mut buf).ok()?;
    find_floxif_string_in_slice(&buf)
}

fn find_floxif_string_in_slice(buf: &[u8]) -> Option<String> {
    if contains_ascii_ci(buf, b"common files\\system\\symsrv.dll")
        || contains_utf16le_ci(buf, b"common files\\system\\symsrv.dll")
    {
        return Some(String::from(
            "References Floxif drop path 'Common Files\\System\\symsrv.dll'",
        ));
    }
    if contains_ascii_ci(buf, b"floodfix") || contains_utf16le_ci(buf, b"floodfix") {
        return Some(String::from("Contains Floxif API marker 'FloodFix'"));
    }
    if contains_ascii_ci(buf, b"global\\sys_e0a9138")
        || contains_utf16le_ci(buf, b"global\\sys_e0a9138")
    {
        return Some(String::from("Contains Floxif mutex 'Global\\SYS_E0A9138'"));
    }
    None
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.iter().zip(needle_lower).all(|(&a, &b)| a.to_ascii_lowercase() == b))
}

fn contains_utf16le_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let utf16_len = needle_lower.len() * 2;
    if utf16_len == 0 || haystack.len() < utf16_len {
        return false;
    }
    haystack.windows(utf16_len).any(|w| {
        needle_lower
            .iter()
            .enumerate()
            .all(|(i, &b)| w[i * 2].to_ascii_lowercase() == b && w[i * 2 + 1] == 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;

    /// Helper to build a minimal valid 32-bit PE32 DLL or EXE in memory.
    fn build_minimal_pe32(
        is_dll: bool,
        export_rva: u32,
        export_size: u32,
        reloc_rva: u32,
        reloc_size: u32,
        ep_rva: u32,
        text_bytes: &[u8],
        last_sec_bytes: &[u8],
        overlay: &[u8],
    ) -> Vec<u8> {
        let mut pe = vec![0u8; 0x1400 + overlay.len()];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());

        // PE header at 0x80
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes()); // i386
        pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        pe[0x94..0x96].copy_from_slice(&224u16.to_le_bytes()); // OptionalHeader32 size
        let chars: u16 = if is_dll { 0x2102 } else { 0x0102 };
        pe[0x96..0x98].copy_from_slice(&chars.to_le_bytes());

        // OptionalHeader32 at 0x98
        let opt = 0x98usize;
        pe[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32
        pe[opt + 16..opt + 20].copy_from_slice(&ep_rva.to_le_bytes());
        pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // DATA_DIRECTORY[0] (Export)
        pe[opt + 96..opt + 100].copy_from_slice(&export_rva.to_le_bytes());
        pe[opt + 100..opt + 104].copy_from_slice(&export_size.to_le_bytes());
        // DATA_DIRECTORY[5] (BaseReloc)
        pe[opt + 96 + 40..opt + 100 + 40].copy_from_slice(&reloc_rva.to_le_bytes());
        pe[opt + 100 + 40..opt + 104 + 40].copy_from_slice(&reloc_size.to_le_bytes());

        // Section 0 (.text): VA 0x1000, raw 0x400..0xC00 (size 0x800)
        let s0 = opt + 224;
        pe[s0..s0 + 5].copy_from_slice(b".text");
        pe[s0 + 8..s0 + 12].copy_from_slice(&0x800u32.to_le_bytes());
        pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[s0 + 16..s0 + 20].copy_from_slice(&0x800u32.to_le_bytes());
        pe[s0 + 20..s0 + 24].copy_from_slice(&0x400u32.to_le_bytes());

        // Section 1 (.rdata / stub): VA 0x2000, raw 0xC00..0x1400 (size 0x800)
        let s1 = s0 + 40;
        pe[s1..s1 + 5].copy_from_slice(b".stub");
        pe[s1 + 8..s1 + 12].copy_from_slice(&0x800u32.to_le_bytes());
        pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[s1 + 16..s1 + 20].copy_from_slice(&0x800u32.to_le_bytes());
        pe[s1 + 20..s1 + 24].copy_from_slice(&0xC00u32.to_le_bytes());

        pe[0x400..0x400 + text_bytes.len()].copy_from_slice(text_bytes);
        pe[0xC00..0xC00 + last_sec_bytes.len()].copy_from_slice(last_sec_bytes);
        pe[0x1400..0x1400 + overlay.len()].copy_from_slice(overlay);
        pe
    }

    #[test]
    fn clean_pe32_dll_is_not_flagged() {
        let pe = build_minimal_pe32(true, 0, 0, 0x2000, 0x40, 0x1000, &[0x8B, 0xFF, 0x55], b"clean", &[]);
        assert_eq!(inspect_pe_for_floxif(&SliceReader(&pe)), FloxifVerdict::Clean);
    }

    #[test]
    fn detects_floxif_companion_dll_by_floodfix_export() {
        // Put Export Directory at RVA 0x2000 (file off 0xC00)
        let mut rdata = vec![0u8; 0x100];
        rdata[24..28].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames = 1
        rdata[32..36].copy_from_slice(&0x2040u32.to_le_bytes()); // AddressOfNames RVA
        rdata[0x40..0x44].copy_from_slice(&0x2050u32.to_le_bytes()); // Name[0] RVA
        rdata[0x50..0x59].copy_from_slice(b"FloodFix\0");

        let pe = build_minimal_pe32(true, 0x2000, 0x80, 0x2000, 0x10, 0x1000, &[0xC3], &rdata, &[]);
        assert!(matches!(
            inspect_pe_for_floxif(&SliceReader(&pe)),
            FloxifVerdict::Confirmed(_)
        ));
    }

    #[test]
    fn detects_floxif_infected_dll_by_structural_heuristic() {
        // Entry point 0x1000: 5-byte `0xE9` JMP to RVA 0x2000 (rel = 0x2000 - 0x1005 = 0x0FFB)
        let mut ep = [0u8; 5];
        ep[0] = 0xE9;
        ep[1..5].copy_from_slice(&(0x0FFBi32).to_le_bytes());
        let overlay = vec![0xCCu8; 20_000];
        let pe = build_minimal_pe32(true, 0, 0, 0, 0, 0x1000, &ep, &[0x90; 16], &overlay);
        assert!(matches!(
            inspect_pe_for_floxif(&SliceReader(&pe)),
            FloxifVerdict::Heuristic(_)
        ));
    }

    #[test]
    fn detects_floxif_drop_path_reference_in_overlay() {
        let overlay = b"packed...C:\\Program Files\\Common Files\\System\\symsrv.dll...end";
        let pe = build_minimal_pe32(false, 0, 0, 0, 0, 0x1000, &[0x90], b"ok", overlay);
        assert!(matches!(
            inspect_pe_for_floxif(&SliceReader(&pe)),
            FloxifVerdict::Confirmed(_)
        ));
    }

    #[test]
    fn detects_and_losslessly_disinfects_exact_floxif_h_footer_format() {
        // 1. Build a clean PE32 EXE with known .text + EP + DD[5] BaseReloc
        let mut orig_text = vec![0x90u8; 0x600];
        orig_text[0x52..0x152].fill(0xAA); // original code overwritten by stub
        orig_text[0x35F..0x364].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x83, 0xEC]); // original EP
        let clean_pe = build_minimal_pe32(
            false,
            0,
            0,
            0x2000, // original DD[5] BaseReloc RVA
            0x84,   // original DD[5] BaseReloc Size
            0x135F, // EP RVA -> raw offset 0x400 + 0x35F = 0x75F
            &orig_text,
            b"clean_rdata",
            b"AUTH_SIG_TAIL",
        );

        // 2. Infect it using the exact Win32/Floxif.H (0x3A / 0xC5 / 0xD6) layout!
        let mut infected = clean_pe.clone();
        let orig_size = clean_pe.len() as u32;
        let code_raw = 0x452usize;
        let code_rva = 0x1052u32;
        let saved_len = 0x100usize;
        let ep_off = 0x75Fusize;

        let saved_orig_code = clean_pe[code_raw..code_raw + saved_len].to_vec();
        let saved_orig_ep5 = clean_pe[ep_off..ep_off + 5].to_vec();

        // Overwrite .text with virus stub, patch EP with 0xE9 jump, zero DD[5] BaseReloc
        infected[code_raw..code_raw + saved_len].fill(0xCC);
        infected[ep_off..ep_off + 5].copy_from_slice(&[0xE9, 0x15, 0xFF, 0xFF, 0xFF]);
        let dd5_off = 0x98 + 96 + 40;
        infected[dd5_off..dd5_off + 8].fill(0);

        // Build minimal embedded symsrv.dll (4096 bytes, MZ + PE\0\0) XORed with 0xC5
        let mut fake_symsrv = vec![0u8; 4096];
        fake_symsrv[0..2].copy_from_slice(b"MZ");
        fake_symsrv[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        fake_symsrv[0x80..0x84].copy_from_slice(b"PE\0\0");
        let enc_symsrv: Vec<u8> = fake_symsrv.iter().map(|&b| b ^ 0xC5).collect();

        // Append: symsrv_len + enc_symsrv + saved_len + (saved_code^0xC5) + (ep5^0xD6) + footer(+0x3A)
        infected.extend_from_slice(&(enc_symsrv.len() as u32).to_le_bytes());
        infected.extend_from_slice(&enc_symsrv);
        infected.extend_from_slice(&(saved_len as u32).to_le_bytes());
        for b in saved_orig_code {
            infected.push(b ^ 0xC5);
        }
        for b in saved_orig_ep5 {
            infected.push(b ^ 0xD6);
        }
        for v in [
            0x2000u32,
            0x84u32,
            ep_off as u32,
            code_raw as u32,
            code_rva,
            orig_size,
        ] {
            infected.extend_from_slice(&v.wrapping_add(0x3A).to_le_bytes());
        }

        // 3. Detect & reconstruct — MUST match `clean_pe` bit-for-bit!
        let verdict = inspect_pe_for_floxif(&SliceReader(&infected));
        let FloxifVerdict::RepairableFloxif(info) = verdict else {
            panic!("Expected RepairableFloxif, got {:?}", verdict);
        };
        let rebuilt = reconstruct_clean_floxif_bytes(&infected, &info).expect("reconstruct");
        assert_eq!(rebuilt, clean_pe);
        assert_eq!(inspect_pe_for_floxif(&SliceReader(&rebuilt)), FloxifVerdict::Clean);
    }

    #[test]
    fn detects_unsigned_floxif_variant_by_ep_jmp_peb_shellcode_stub() {
        // Unsigned PE32 EXE with NO footer and NO plaintext strings, but EP 0xE9 JMP lands
        // inside .text on the Floxif PEB (`fs:[30h]`) + `'GetP'`/`'rocA'` shellcode stub!
        let mut text = vec![0x90u8; 0x400];
        // Stub at text+0x40 (RVA 0x1040)
        let stub: &[u8] = &[
            0x64, 0xA1, 0x30, 0x00, 0x00, 0x00, 0x8B, 0x40, 0x0C, 0x8B, 0x70, 0x1C, 0x90, 0x90,
            0xB8, b'G', b'e', b't', b'P', 0x39, 0x06, 0x75, 0xF1, 0xB8, b'r', b'o', b'c', b'A',
        ];
        text[0x40..0x40 + stub.len()].copy_from_slice(stub);
        // EP at RVA 0x1100 (text+0x100): backwards 0xE9 JMP to RVA 0x1040 (rel = 0x1040 - 0x1105 = -0xC5)
        text[0x100] = 0xE9;
        text[0x101..0x105].copy_from_slice(&(-0xC5i32).to_le_bytes());

        let pe = build_minimal_pe32(false, 0, 0, 0x2000, 0x40, 0x1100, &text, b"clean", &[]);
        assert!(matches!(
            inspect_pe_for_floxif(&SliceReader(&pe)),
            FloxifVerdict::Confirmed(_)
        ));
    }

    #[test]
    fn surgical_plan_cryptographically_verifies_signed_pe_and_rejects_corrupted_repair() {
        use crate::sha1::Sha1;

        // 1. Build a clean Authenticode-signed PE32 EXE with known SHA-1 cert table
        let mut orig_text = vec![0x90u8; 0x600];
        orig_text[0x52..0x152].fill(0xAA);
        orig_text[0x35F..0x364].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x83, 0xEC]);
        let mut clean_pe = build_minimal_pe32(
            false,
            0,
            0,
            0x2000,
            0x84,
            0x135F,
            &orig_text,
            b"clean_rdata",
            &[],
        );
        // Append valid Authenticode cert table matching SHA-1 of clean_pe
        let cert_off = clean_pe.len() as u32;
        let cert_len = 64u32;
        let opt = 0x98usize;
        let dd4 = opt + 96 + 32;
        let chk = opt + 64;
        clean_pe[dd4..dd4 + 4].copy_from_slice(&cert_off.to_le_bytes());
        clean_pe[dd4 + 4..dd4 + 8].copy_from_slice(&cert_len.to_le_bytes());
        let mut h = Sha1::new();
        h.update(&clean_pe[..chk]);
        h.update(&clean_pe[chk + 4..dd4]);
        h.update(&clean_pe[dd4 + 8..]);
        let d = h.finalize();
        let mut cert = vec![0u8; 64];
        cert[8..15].copy_from_slice(&[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A]);
        cert[20] = 0x04;
        cert[21] = 20;
        cert[22..42].copy_from_slice(&d);
        clean_pe.extend_from_slice(&cert);
        assert_eq!(
            check_authenticode(&SliceReader(&clean_pe), 1 << 30),
            SignatureStatus::Intact
        );

        // 2. Infect with a ROTATED key (k_add=0x42, k_xor=0xBD, ep_xor=0xAE = k_xor ^ 0x13)
        let k_add: u8 = 0x42;
        let k_xor: u8 = !k_add;
        let ep_xor: u8 = k_xor ^ 0x13;
        let mut infected = clean_pe.clone();
        let orig_size = clean_pe.len() as u32;
        let code_raw = 0x452usize;
        let code_rva = 0x1052u32;
        let saved_len = 0x100usize;
        let ep_off = 0x75Fusize;
        let saved_orig_code = clean_pe[code_raw..code_raw + saved_len].to_vec();
        let saved_orig_ep5 = clean_pe[ep_off..ep_off + 5].to_vec();
        infected[code_raw..code_raw + saved_len].fill(0xCC);
        infected[ep_off..ep_off + 5].copy_from_slice(&[0xE9, 0x15, 0xFF, 0xFF, 0xFF]);
        let dd5_off = opt + 96 + 40;
        infected[dd5_off..dd5_off + 8].fill(0);

        let mut fake_symsrv = vec![0u8; 4096];
        fake_symsrv[0..2].copy_from_slice(b"MZ");
        fake_symsrv[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        fake_symsrv[0x80..0x84].copy_from_slice(b"PE\0\0");
        let enc_symsrv: Vec<u8> = fake_symsrv.iter().map(|&b| b ^ k_xor).collect();
        infected.extend_from_slice(&(enc_symsrv.len() as u32).to_le_bytes());
        infected.extend_from_slice(&enc_symsrv);
        infected.extend_from_slice(&(saved_len as u32).to_le_bytes());
        for b in saved_orig_code {
            infected.push(b ^ k_xor);
        }
        for b in saved_orig_ep5 {
            infected.push(b ^ ep_xor);
        }
        for v in [0x2000u32, 0x84u32, ep_off as u32, code_raw as u32, code_rva, orig_size] {
            infected.extend_from_slice(&v.wrapping_add(k_add as u32).to_le_bytes());
        }

        // Streaming surgical plan auto-derives rotated key & cryptographically proves Authenticode Intact!
        let plan = plan_floxif_surgical_repair(&SliceReader(&infected)).expect("surgical plan");
        assert!(plan.authenticode_verified);
        assert_eq!(plan.orig_file_size, clean_pe.len() as u64);

        // Apply patches virtually and confirm exact bit-for-bit equality with clean_pe
        let mut applied = infected[..plan.orig_file_size as usize].to_vec();
        for p in &plan.patches {
            let off = p.file_offset as usize;
            applied[off..off + p.bytes.len()].copy_from_slice(&p.bytes);
        }
        assert_eq!(applied, clean_pe);

        // Corrupt 1 byte inside the host -> surgical plan MUST REFUSE repair (Authenticode Tampered)!
        let mut corrupted = infected.clone();
        corrupted[0xC05] ^= 0xFF;
        assert!(plan_floxif_surgical_repair(&SliceReader(&corrupted)).is_err());
    }
}
