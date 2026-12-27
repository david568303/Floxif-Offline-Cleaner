//! Hardened, zero-wrong-drive **Windows 7 / 8 / 10 / 11 native** USB flash drive preparer
//! using pure Win32 `DeviceIoControl` + `diskpart.exe` (zero PowerShell `Get-Disk` dependency!).
//!
//! Safety layers preventing accidental wipes of any unintended drive:
//! 1. Explicitly resolves and hard-excludes the OS disk (`%SystemRoot%`) and the disk hosting
//!    the running `WinRestore-Builder.exe` via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
//! 2. Enumerates ONLY `BusType == BusTypeUsb (7)` via `IOCTL_STORAGE_QUERY_PROPERTY`, writable
//!    (`IOCTL_DISK_IS_WRITABLE`), and NOT in the blocked OS/self disk list.
//! 3. Captures the full immutable hardware fingerprint (`UniqueId`, `SerialNumber`, exact
//!    `size_bytes`, `friendly_name`, `mounted_volumes`) when selected.
//! 4. Immediately before `diskpart` AND immediately before raw BIOS sector write, re-queries
//!    all physical drives via `DeviceIoControl`, verifies exact `UniqueId` count == 1, exact
//!    `disk_number`, `BusType == USB`, exact `size_bytes`, exact `serial_number`, writable,
//!    and non-OS/non-self.
//! 5. Automatically handles Windows 7's removable-USB single-partition limitation: tries
//!    Dual-Boot 2-partition MBR (`FAT32 WINRESTORE` + `NTFS WINISOS`) first, and if Windows 7
//!    rejects Partition 2 on a removable stick, falls back cleanly to single-partition MBR
//!    `NTFS WINISOS` (offset=1024 -> 100% Legacy BIOS bootable + `>4 GiB` ISOs!).
//! 6. Verifies `BOOTX64.EFI`, MBR Stage 1, and Stage 2 + 64-bit BIOS kernel by SHA-256 read-back.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};

use crate::sha256::{to_hex, Sha256};
use crate::win32_rt::{self, *};

const BUS_TYPE_USB: u32 = 7;

/// Complete hardware fingerprint of a safe removable USB disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDiskInfo {
    pub number: u32,
    pub friendly_name: String,
    pub serial_number: String,
    pub unique_id: String,
    pub size_bytes: u64,
    pub size_gb: String,
    pub bus_type: String,
    pub partition_style: String,
    pub mounted_volumes: String,
    pub removable_media: bool,
}

impl UsbDiskInfo {
    pub fn display_label(&self) -> String {
        let vols = if self.mounted_volumes.is_empty() {
            String::from("no drive letter")
        } else {
            self.mounted_volumes.clone()
        };
        format!(
            "Disk {} - {} ({} GB) [{}]",
            self.number, self.friendly_name, self.size_gb, vols
        )
    }

    pub fn security_log_lines(&self) -> Vec<String> {
        vec![
            format!(
                "[SELECTED DEVICE] Disk #{} | '{}' | {} GB ({} bytes) | Bus={} | Style={}",
                self.number,
                self.friendly_name,
                self.size_gb,
                self.size_bytes,
                self.bus_type,
                self.partition_style
            ),
            format!(
                "                  Serial='{}' | UniqueId='{}' | Volumes=[{}]",
                if self.serial_number.is_empty() {
                    "<none>"
                } else {
                    &self.serial_number
                },
                self.unique_id,
                if self.mounted_volumes.is_empty() {
                    "none"
                } else {
                    &self.mounted_volumes
                }
            ),
        ]
    }
}

/// Embedded dual-boot payloads (UEFI Secure Boot Shim/MOK + Legacy BIOS) written to the USB drive.
pub struct DualBootPayloads<'a> {
    pub efi_bytes: &'a [u8],
    pub efi_sha256: &'a [u8; 32],
    pub shim_bytes: &'a [u8],
    pub shim_sha256: &'a [u8; 32],
    pub mm_bytes: &'a [u8],
    pub mm_sha256: &'a [u8; 32],
    pub mok_cer_bytes: &'a [u8],
    pub mok_cer_sha256: &'a [u8; 32],
    pub bios_mbr_bytes: &'a [u8],
    pub bios_mbr_sha256: &'a [u8; 32],
    pub bios_gap_bytes: &'a [u8],
    pub bios_gap_sha256: &'a [u8; 32],
}

impl<'a> DualBootPayloads<'a> {
    pub fn has_secure_boot_shim(&self) -> bool {
        !self.shim_bytes.is_empty() && !self.mm_bytes.is_empty() && !self.mok_cer_bytes.is_empty()
    }
}

/// Validates a `UsbDiskInfo` struct before any storage write is allowed.
pub fn validate_disk_fingerprint(disk: &UsbDiskInfo) -> Result<(), String> {
    if !disk.bus_type.eq_ignore_ascii_case("USB") {
        return Err(format!(
            "SAFETY BLOCK: BusType is '{}', NOT 'USB'. Refusing to touch disk #{}.",
            disk.bus_type, disk.number
        ));
    }
    if disk.unique_id.trim().is_empty() {
        return Err(format!(
            "SAFETY BLOCK: Disk #{} has no hardware UniqueId. Refusing to wipe without hardware lock.",
            disk.number
        ));
    }
    if disk.size_bytes < 256 * 1024 * 1024 {
        return Err(format!(
            "SAFETY BLOCK: Disk #{} is smaller than 256 MB ({} bytes) — too small for recovery media.",
            disk.number, disk.size_bytes
        ));
    }
    Ok(())
}

/// Returns `true` if the current process has Administrator privileges (works on Win7-11).
pub fn is_elevated_admin() -> bool {
    let w = to_wide(r"\\.\PhysicalDrive0");
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(h) };
        true
    } else {
        // Error 5 = ACCESS_DENIED (not admin); Error 2 = FILE_NOT_FOUND (no disk 0)
        unsafe { GetLastError() != 5 }
    }
}

#[derive(Debug, Clone)]
struct MountedVol {
    letter: char,
    disk_number: u32,
    label: String,
    fs_name: String,
}

fn drive_letter_from_path(path: &str) -> Option<char> {
    let trimmed = path.strip_prefix(r"\\?\").unwrap_or(path);
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Queries all mounted drive letters and maps each to its physical disk number via
/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (available since Windows XP / Windows 7).
fn enumerate_mounted_volumes() -> Vec<MountedVol> {
    let mut buf = [0u16; 512];
    let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n >= buf.len() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < n {
        let end = buf[pos..n]
            .iter()
            .position(|&c| c == 0)
            .map(|rel| pos + rel)
            .unwrap_or(n);
        if end > pos {
            let root = String::from_utf16_lossy(&buf[pos..end]);
            if let Some(letter) = drive_letter_from_path(&root) {
                if let Some(disk_num) = query_volume_disk_number(letter) {
                    let (label, fs_name) = query_volume_label_and_fs(letter);
                    out.push(MountedVol {
                        letter,
                        disk_number: disk_num,
                        label,
                        fs_name,
                    });
                }
            }
        }
        pos = end + 1;
    }
    out
}

fn query_volume_disk_number(letter: char) -> Option<u32> {
    let dev = format!(r"\\.\{}:", letter);
    let w = to_wide(&dev);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut out_buf = [0u8; 512];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            out_buf.as_mut_ptr() as *mut c_void,
            out_buf.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    unsafe { CloseHandle(h) };

    if ok == 0 || returned < 12 {
        return None;
    }
    let count = u32::from_le_bytes(out_buf[0..4].try_into().unwrap());
    if count == 0 {
        return None;
    }
    // DISK_EXTENT[0].DiskNumber sits at byte offset 8..12 on x64
    let disk_num = u32::from_le_bytes(out_buf[8..12].try_into().unwrap());
    Some(disk_num)
}

fn query_volume_label_and_fs(letter: char) -> (String, String) {
    let root = to_wide(&format!("{}:\\", letter));
    let mut lbl = [0u16; 128];
    let mut fs = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            lbl.as_mut_ptr(),
            lbl.len() as u32,
            null_mut(),
            null_mut(),
            null_mut(),
            fs.as_mut_ptr(),
            fs.len() as u32,
        )
    };
    if ok == 0 {
        return (String::new(), String::new());
    }
    (from_wide(&lbl), from_wide(&fs))
}

fn blocked_disk_numbers(vols: &[MountedVol]) -> Vec<u32> {
    let mut blocked = Vec::new();
    let win_dir = win32_rt::get_windows_dir();
    if let Some(sys_letter) = drive_letter_from_path(&win_dir) {
        if let Some(v) = vols.iter().find(|v| v.letter == sys_letter) {
            blocked.push(v.disk_number);
        }
    }
    if let Ok(exe_path) = win32_rt::get_current_exe_path() {
        if let Some(self_letter) = drive_letter_from_path(&exe_path) {
            if let Some(v) = vols.iter().find(|v| v.letter == self_letter) {
                if !blocked.contains(&v.disk_number) {
                    blocked.push(v.disk_number);
                }
            }
        }
    }
    // Extra fallback: always check disk hosting C: if Windows dir lookup failed
    if blocked.is_empty() {
        if let Some(c_disk) = query_volume_disk_number('C') {
            blocked.push(c_disk);
        }
    }
    blocked
}

fn cstr_at(buf: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let end = buf[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|rel| off + rel)
        .unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[off..end]).trim().into()
}

fn format_gb(size_bytes: u64) -> String {
    let hundredths = (size_bytes as u128 * 100) / (1024u128 * 1024 * 1024);
    let whole = (hundredths / 100) as u64;
    let frac = (hundredths % 100) as u64;
    format!("{}.{:02}", whole, frac)
}

/// Probes a single `\\.\PhysicalDriveN` via Win32 `DeviceIoControl` and returns `Some(UsbDiskInfo)`
/// ONLY if it is a safe, writable USB disk not hosting Windows or `WinRestore-Builder.exe`.
fn probe_physical_usb_disk(
    disk_num: u32,
    blocked: &[u32],
    vols: &[MountedVol],
) -> Option<UsbDiskInfo> {
    if blocked.contains(&disk_num) {
        return None;
    }

    let dev = format!(r"\\.\PhysicalDrive{}", disk_num);
    let w = to_wide(&dev);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }

    // 1. Query STORAGE_DEVICE_DESCRIPTOR (BusType MUST be BusTypeUsb == 7!)
    let mut query = [0u8; 12];
    query[0..4].copy_from_slice(&0u32.to_le_bytes()); // StorageDeviceProperty
    query[4..8].copy_from_slice(&0u32.to_le_bytes()); // PropertyStandardQuery
    let mut desc = [0u8; 1024];
    let mut ret = 0u32;
    let ok_prop = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            query.as_ptr() as *const c_void,
            query.len() as u32,
            desc.as_mut_ptr() as *mut c_void,
            desc.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    if ok_prop == 0 || ret < 36 {
        unsafe { CloseHandle(h) };
        return None;
    }

    let bus_type_id = u32::from_le_bytes(desc[28..32].try_into().unwrap());
    if bus_type_id != BUS_TYPE_USB {
        unsafe { CloseHandle(h) };
        return None;
    }
    let removable_media = desc[10] != 0;

    // 2. Verify disk is writable (not hardware write-protected / CD-ROM)
    let mut dummy = 0u32;
    let writable = unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_IS_WRITABLE,
            null(),
            0,
            null_mut(),
            0,
            &mut dummy,
            null_mut(),
        )
    };
    if writable == 0 {
        unsafe { CloseHandle(h) };
        return None;
    }

    // 3. Query exact physical byte length
    let mut len_buf = [0u8; 8];
    let ok_len = unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            len_buf.as_mut_ptr() as *mut c_void,
            len_buf.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    if ok_len == 0 || ret < 8 {
        unsafe { CloseHandle(h) };
        return None;
    }
    let size_bytes = i64::from_le_bytes(len_buf) as u64;

    // 4. Query partition style (MBR / GPT / RAW)
    let mut layout = vec![0u8; 4096];
    let ok_lay = unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
            null(),
            0,
            layout.as_mut_ptr() as *mut c_void,
            layout.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    unsafe { CloseHandle(h) };

    let partition_style = if ok_lay != 0 && ret >= 8 {
        match u32::from_le_bytes(layout[0..4].try_into().unwrap()) {
            0 => String::from("MBR"),
            1 => String::from("GPT"),
            _ => String::from("RAW"),
        }
    } else {
        String::from("RAW")
    };

    let vendor = cstr_at(&desc, u32::from_le_bytes(desc[12..16].try_into().unwrap()));
    let product = cstr_at(&desc, u32::from_le_bytes(desc[16..20].try_into().unwrap()));
    let rev = cstr_at(&desc, u32::from_le_bytes(desc[20..24].try_into().unwrap()));
    let serial = cstr_at(&desc, u32::from_le_bytes(desc[24..28].try_into().unwrap()));

    let friendly_name = match (vendor.is_empty(), product.is_empty()) {
        (false, false) => format!("{} {}", vendor, product),
        (true, false) => product.clone(),
        (false, true) => vendor.clone(),
        (true, true) => String::from("USB Mass Storage"),
    };

    // Immutable hardware fingerprint (survives diskpart clean / reformatting!)
    let unique_id = format!(
        "USB|{}|{}|{}|SN:{}|SZ:{}",
        vendor, product, rev, serial, size_bytes
    );

    let mut vol_tags = Vec::new();
    for v in vols.iter().filter(|v| v.disk_number == disk_num) {
        let lbl = if v.label.is_empty() {
            "unlabeled"
        } else {
            &v.label
        };
        vol_tags.push(format!("{}:({})", v.letter, lbl));
    }

    let info = UsbDiskInfo {
        number: disk_num,
        friendly_name,
        serial_number: serial,
        unique_id,
        size_bytes,
        size_gb: format_gb(size_bytes),
        bus_type: String::from("USB"),
        partition_style,
        mounted_volumes: vol_tags.join(", "),
        removable_media,
    };
    if validate_disk_fingerprint(&info).is_ok() {
        Some(info)
    } else {
        None
    }
}

/// Enumerates ONLY safe removable USB drives (`BusType == USB`, writable, and NOT hosting
/// Windows or `WinRestore-Builder.exe`) — works identically on Windows 7, 8, 10, and 11!
pub fn enumerate_usb_disks() -> Result<Vec<UsbDiskInfo>, String> {
    let vols = enumerate_mounted_volumes();
    let blocked = blocked_disk_numbers(&vols);
    let mut disks = Vec::new();
    for n in 0..32u32 {
        if let Some(info) = probe_physical_usb_disk(n, &blocked, &vols) {
            disks.push(info);
        }
    }
    Ok(disks)
}

/// Re-asserts ALL hardware-lock invariants right before any destructive diskpart or raw write.
fn reverify_hardware_lock(expected: &UsbDiskInfo) -> Result<(), String> {
    let all = enumerate_usb_disks()?;
    let matches: Vec<&UsbDiskInfo> = all
        .iter()
        .filter(|d| d.unique_id == expected.unique_id)
        .collect();
    if matches.len() != 1 {
        return Err(format!(
            "SAFETY ABORT: Expected exactly 1 USB disk matching UniqueId '{}', found {}. Zero changes made.",
            expected.unique_id,
            matches.len()
        ));
    }
    let cur = matches[0];
    if cur.number != expected.number {
        return Err(format!(
            "SAFETY ABORT: Disk number shifted from #{} to #{}. Refresh USB list and retry.",
            expected.number, cur.number
        ));
    }
    if cur.size_bytes != expected.size_bytes {
        return Err(format!(
            "SAFETY ABORT: Disk #{} size mismatch ({} != {}). Zero changes made.",
            cur.number, cur.size_bytes, expected.size_bytes
        ));
    }
    if cur.serial_number != expected.serial_number {
        return Err(format!(
            "SAFETY ABORT: Disk #{} SerialNumber mismatch. Zero changes made.",
            cur.number
        ));
    }
    Ok(())
}

/// Queries Partition 1 starting byte offset and partition style of `\\.\PhysicalDriveN`.
fn query_mbr_partition1_offset(disk_num: u32) -> Result<u64, String> {
    let dev = format!(r"\\.\PhysicalDrive{}", disk_num);
    let w = to_wide(&dev);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!("Could not open {} to verify partition layout.", dev));
    }
    let mut layout = vec![0u8; 4096];
    let mut ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
            null(),
            0,
            layout.as_mut_ptr() as *mut c_void,
            layout.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    unsafe { CloseHandle(h) };
    if ok == 0 || ret < 48 + 144 {
        return Err(String::from("Could not read MBR partition layout from USB."));
    }
    let style = u32::from_le_bytes(layout[0..4].try_into().unwrap());
    if style != 0 {
        return Err(String::from("USB disk is not MBR partitioned."));
    }
    let count = u32::from_le_bytes(layout[4..8].try_into().unwrap()) as usize;
    let mut min_offset = u64::MAX;
    for i in 0..count.min(4) {
        let base = 48 + i * 144;
        if base + 36 > ret as usize {
            break;
        }
        let start = i64::from_le_bytes(layout[base + 8..base + 16].try_into().unwrap()) as u64;
        let len = i64::from_le_bytes(layout[base + 16..base + 24].try_into().unwrap()) as u64;
        let ptype = layout[base + 32];
        if ptype != 0 && len > 0 && start < min_offset {
            min_offset = start;
        }
    }
    if min_offset == u64::MAX {
        return Err(String::from("No active MBR partition found on USB disk."));
    }
    Ok(min_offset)
}

/// Enumerates ALL NTFS/FAT/RAW/hidden volumes belonging to `disk_number` via `FindFirstVolumeW`,
/// returning `(vol_guid_with_trailing_backslash, starting_offset_bytes, extent_length_bytes)`.
/// Unlike `GetLogicalDriveStringsW`, this ALSO finds volumes with NO drive letter (such as Linux /
/// Winux ISO-hybrid / EFI partitions and newly created RAW partitions!).
fn enum_disk_volume_guids(disk_number: u32) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    let mut name_buf = [0u16; 260];
    let fh = unsafe { FindFirstVolumeW(name_buf.as_mut_ptr(), name_buf.len() as u32) };
    if fh == INVALID_HANDLE_VALUE {
        return out;
    }

    loop {
        let len = name_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_buf.len());
        if len > 4 {
            let guid_slash = String::from_utf16_lossy(&name_buf[..len]);
            let guid_no_slash = guid_slash.trim_end_matches('\\');
            let w = to_wide(guid_no_slash);
            let vh = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if vh != INVALID_HANDLE_VALUE {
                let mut ext_buf = [0u8; 512];
                let mut ret = 0u32;
                let ok = unsafe {
                    DeviceIoControl(
                        vh,
                        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                        null(),
                        0,
                        ext_buf.as_mut_ptr() as *mut c_void,
                        ext_buf.len() as u32,
                        &mut ret,
                        null_mut(),
                    )
                };
                unsafe { CloseHandle(vh) };
                if ok != 0 && ret >= 32 {
                    let count = u32::from_le_bytes(ext_buf[0..4].try_into().unwrap());
                    if count > 0 {
                        let dnum = u32::from_le_bytes(ext_buf[8..12].try_into().unwrap());
                        if dnum == disk_number {
                            let start = i64::from_le_bytes(ext_buf[16..24].try_into().unwrap()) as u64;
                            let elen = i64::from_le_bytes(ext_buf[24..32].try_into().unwrap()) as u64;
                            out.push((guid_slash, start, elen));
                        }
                    }
                }
            }
        }
        if unsafe { FindNextVolumeW(fh, name_buf.as_mut_ptr(), name_buf.len() as u32) } == 0 {
            break;
        }
    }
    unsafe { FindVolumeClose(fh) };
    out
}

/// Returns the first drive letter currently assigned to `vol_guid_slash` (`\\?\Volume{...}\`), if any.
fn get_volume_drive_letter(vol_guid_slash: &str) -> Option<char> {
    let w = to_wide(vol_guid_slash);
    let mut buf = [0u16; 260];
    let mut ret = 0u32;
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut ret)
    };
    if ok == 0 || ret == 0 {
        return None;
    }
    let mut pos = 0usize;
    let n = (ret as usize).min(buf.len());
    while pos < n {
        let end = buf[pos..n]
            .iter()
            .position(|&c| c == 0)
            .map(|rel| pos + rel)
            .unwrap_or(n);
        if end == pos {
            break;
        }
        let s = String::from_utf16_lossy(&buf[pos..end]);
        if let Some(ch) = drive_letter_from_path(&s) {
            return Some(ch);
        }
        pos = end + 1;
    }
    None
}

/// Picks `count` unused drive letters (from Z: downwards, never A:/B:/C:).
fn pick_free_drive_letters(count: usize) -> Result<Vec<char>, String> {
    let used = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in (3u32..26).rev() {
        if used & (1 << i) == 0 {
            out.push((b'A' + i as u8) as char);
            if out.len() == count {
                return Ok(out);
            }
        }
    }
    Err(String::from("No free drive letters available to mount the USB partitions."))
}

/// Zeroes `len` bytes at `byte_offset` on an already-open raw `PhysicalDriveN` handle.
fn zero_disk_region(disk_h: HANDLE, byte_offset: u64, len: usize) -> Result<(), String> {
    let mut new_pos = 0i64;
    if unsafe { SetFilePointerEx(disk_h, byte_offset as i64, &mut new_pos, FILE_BEGIN) } == 0 {
        return Err(format!(
            "SetFilePointerEx({}) failed (Win32 err {})",
            byte_offset,
            unsafe { GetLastError() }
        ));
    }
    let chunk = vec![0u8; 65536];
    let mut rem = len;
    while rem > 0 {
        let n = rem.min(chunk.len());
        let mut written = 0u32;
        if unsafe {
            WriteFile(
                disk_h,
                chunk.as_ptr() as *const c_void,
                n as u32,
                &mut written,
                null_mut(),
            )
        } == 0
            || written != n as u32
        {
            let err = unsafe { GetLastError() };
            if err == ERROR_WRITE_PROTECT {
                return Err(String::from(
                    "USB drive is HARDWARE write-protected (check for a physical lock switch, or the flash controller entered permanent read-only mode).",
                ));
            }
            return Err(format!(
                "Raw wipe at offset {} failed (Win32 err {}) — close any Explorer windows or tools using the USB and retry.",
                byte_offset, err
            ));
        }
        rem -= n;
    }
    Ok(())
}

/// Partitions the USB drive directly via Win32 kernel `DeviceIoControl`
/// (`IOCTL_DISK_DELETE_DRIVE_LAYOUT` + raw wipe of Winux/Linux ISO-hybrid/GPT headers +
/// `IOCTL_DISK_CREATE_DISK` + `IOCTL_DISK_SET_DRIVE_LAYOUT_EX` + `IOCTL_DISK_UPDATE_PROPERTIES`).
///
/// Completely bypasses `diskpart.exe` and Windows 7's Virtual Disk Service (`vds.exe`),
/// which hang indefinitely on infected Win7 machines or ISO-hybrid LiveUSB drives!
fn partition_disk_native_mbr<F: FnMut(&str)>(
    disk: &UsbDiskInfo,
    dual_boot: bool,
    log: &mut F,
) -> Result<Vec<(u64, &'static str, &'static str)>, String> {
    const ONE_MIB: u64 = 1024 * 1024;
    const FAT32_SIZE: u64 = 128 * ONE_MIB;
    // Clamp MBR partition end to max 32-bit LBA (2 TiB - 2 MiB)
    let usable_end = disk.size_bytes.min((0xFFFF_F000u64) * 512) & !(ONE_MIB - 1);
    if usable_end < 200 * ONE_MIB {
        return Err(String::from("USB drive is too small (< 200 MiB)."));
    }

    reverify_hardware_lock(disk)?;

    // 1. Lock & dismount ALL existing volumes (including hidden Linux/Winux/EFI partitions!)
    log("Locking and dismounting all existing volumes on USB...");
    let old_vol_handles = lock_disk_volumes(disk.number);

    let dev_path = format!(r"\\.\PhysicalDrive{}", disk.number);
    let dev_w = to_wide(&dev_path);
    let disk_h = unsafe {
        CreateFileW(
            dev_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_WRITE_THROUGH,
            null_mut(),
        )
    };
    if disk_h == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        for vh in old_vol_handles {
            unsafe { CloseHandle(vh) };
        }
        if err == ERROR_WRITE_PROTECT {
            return Err(String::from(
                "USB drive is HARDWARE write-protected (physical lock switch or failed NAND controller).",
            ));
        }
        return Err(format!(
            "Failed opening {} for partitioning (Win32 err {}). Close Explorer/AV handles on the USB and retry.",
            dev_path, err
        ));
    }

    let result: Result<Vec<(u64, &'static str, &'static str)>, String> = (|| {
        // 2. Explicit hardware write-protect check BEFORE wiping anything!
        let mut ret = 0u32;
        if unsafe {
            DeviceIoControl(
                disk_h,
                IOCTL_DISK_IS_WRITABLE,
                null(),
                0,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            )
        } == 0
        {
            let err = unsafe { GetLastError() };
            if err == ERROR_WRITE_PROTECT {
                return Err(String::from(
                    "USB drive is HARDWARE write-protected (check for a physical lock switch; if none, the USB stick's flash chip has locked itself read-only due to wear).",
                ));
            }
        }

        // 3. Delete existing partition layout + wipe first 2 MiB & backup GPT tail
        //    (cleanly clears Winux / Linux ISO-hybrid, Ventoy, GPT, or stale VBR headers!)
        log("Wiping old partition table / ISO-hybrid headers directly via kernel IOCTL...");
        unsafe {
            DeviceIoControl(
                disk_h,
                IOCTL_DISK_DELETE_DRIVE_LAYOUT,
                null(),
                0,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            );
        }
        zero_disk_region(disk_h, 0, 2 * 1024 * 1024)?;
        if dual_boot && usable_end > ONE_MIB + FAT32_SIZE + 65536 {
            let _ = zero_disk_region(disk_h, ONE_MIB + FAT32_SIZE, 65536);
        }
        if disk.size_bytes > 4 * ONE_MIB {
            let tail_off = (disk.size_bytes - 65536) & !511;
            let _ = zero_disk_region(disk_h, tail_off, 65536);
        }

        // 4. Initialize fresh MBR via IOCTL_DISK_CREATE_DISK (24-byte CREATE_DISK struct)
        let sig: u32 = 0x5752_0001u32 ^ (unsafe { GetTickCount() } & 0xFFFF) ^ (disk.number << 8);
        let sig = if sig == 0 { 0x5752_5354 } else { sig };
        let mut create_disk = [0u8; 24];
        create_disk[0..4].copy_from_slice(&0u32.to_le_bytes()); // PARTITION_STYLE_MBR
        create_disk[4..8].copy_from_slice(&sig.to_le_bytes());
        if unsafe {
            DeviceIoControl(
                disk_h,
                IOCTL_DISK_CREATE_DISK,
                create_disk.as_ptr() as *const c_void,
                create_disk.len() as u32,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            )
        } == 0
        {
            let err = unsafe { GetLastError() };
            return Err(format!("IOCTL_DISK_CREATE_DISK failed (Win32 err {})", err));
        }

        // 5. Write exact 1 MiB-aligned MBR partition table via IOCTL_DISK_SET_DRIVE_LAYOUT_EX
        //    DRIVE_LAYOUT_INFORMATION_EX = 48-byte header + 4 * 144-byte PARTITION_INFORMATION_EX = 624 bytes
        let mut layout = [0u8; 48 + 4 * 144];
        layout[0..4].copy_from_slice(&0u32.to_le_bytes()); // PARTITION_STYLE_MBR
        layout[4..8].copy_from_slice(&4u32.to_le_bytes()); // PartitionCount = 4
        layout[8..12].copy_from_slice(&sig.to_le_bytes()); // Mbr.Signature

        let write_entry = |buf: &mut [u8],
                           idx: usize,
                           start: u64,
                           len: u64,
                           pnum: u32,
                           ptype: u8,
                           bootable: bool| {
            let b = 48 + idx * 144;
            buf[b..b + 4].copy_from_slice(&0u32.to_le_bytes()); // MBR
            buf[b + 8..b + 16].copy_from_slice(&(start as i64).to_le_bytes());
            buf[b + 16..b + 24].copy_from_slice(&(len as i64).to_le_bytes());
            buf[b + 24..b + 28].copy_from_slice(&pnum.to_le_bytes());
            buf[b + 28] = 1; // RewritePartition = TRUE
            buf[b + 32] = ptype;
            buf[b + 33] = if bootable { 1 } else { 0 };
            buf[b + 34] = if ptype != 0 { 1 } else { 0 }; // RecognizedPartition
            buf[b + 36..b + 40].copy_from_slice(&((start / 512) as u32).to_le_bytes());
        };

        let expected: Vec<(u64, &'static str, &'static str)> = if dual_boot {
            let p1_start = ONE_MIB;
            let p2_start = ONE_MIB + FAT32_SIZE;
            let p2_len = usable_end.saturating_sub(p2_start);
            write_entry(&mut layout, 0, p1_start, FAT32_SIZE, 1, 0x0C, true);
            write_entry(&mut layout, 1, p2_start, p2_len, 2, 0x07, false);
            write_entry(&mut layout, 2, 0, 0, 0, 0x00, false);
            write_entry(&mut layout, 3, 0, 0, 0, 0x00, false);
            vec![
                (p1_start, "FAT32", "WINRESTORE"),
                (p2_start, "NTFS", "WINISOS"),
            ]
        } else {
            let p1_start = ONE_MIB;
            let p1_len = usable_end.saturating_sub(p1_start);
            write_entry(&mut layout, 0, p1_start, p1_len, 1, 0x07, true);
            write_entry(&mut layout, 1, 0, 0, 0, 0x00, false);
            write_entry(&mut layout, 2, 0, 0, 0, 0x00, false);
            write_entry(&mut layout, 3, 0, 0, 0, 0x00, false);
            vec![(p1_start, "NTFS", "WINISOS")]
        };

        if unsafe {
            DeviceIoControl(
                disk_h,
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                layout.as_ptr() as *const c_void,
                layout.len() as u32,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            )
        } == 0
        {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "IOCTL_DISK_SET_DRIVE_LAYOUT_EX failed (Win32 err {})",
                err
            ));
        }

        unsafe { FlushFileBuffers(disk_h) };
        Ok(expected)
    })();

    // Release old dismounted volume handles FIRST, then refresh disk PnP properties!
    for vh in old_vol_handles {
        unsafe { CloseHandle(vh) };
    }
    let mut ret = 0u32;
    unsafe {
        DeviceIoControl(
            disk_h,
            IOCTL_DISK_UPDATE_PROPERTIES,
            null(),
            0,
            null_mut(),
            0,
            &mut ret,
            null_mut(),
        );
        CloseHandle(disk_h);
    }

    if result.is_ok() {
        log("[OK] MBR partition table written directly in kernel (bypassed diskpart/VDS!).");
    }
    result
}

/// Waits for Windows PnP to expose the newly created partition volume(s) on `disk_number`,
/// reusing any auto-assigned drive letter or mounting a free letter via `SetVolumeMountPointW`.
fn wait_and_assign_partition_letters<F: FnMut(&str)>(
    disk_number: u32,
    expected: &[(u64, &'static str, &'static str)],
    log: &mut F,
) -> Result<Vec<(char, &'static str, &'static str)>, String> {
    log("Waiting for Windows to mount new USB partition(s)...");
    let mut matched: Vec<(String, &'static str, &'static str)> = Vec::new();

    for attempt in 0..24 {
        unsafe { Sleep(500) };
        let guids = enum_disk_volume_guids(disk_number);
        matched.clear();
        for &(start_off, fs, label) in expected {
            if let Some((g, _, _)) = guids.iter().find(|(_, off, _)| *off == start_off) {
                matched.push((g.clone(), fs, label));
            }
        }
        if matched.len() == expected.len() {
            break;
        }
        // Nudge PnP once at 3s if Windows 7 hasn't refreshed volume device objects yet
        if attempt == 5 {
            let dev = format!(r"\\.\PhysicalDrive{}", disk_number);
            let w = to_wide(&dev);
            let h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                let mut ret = 0u32;
                unsafe {
                    DeviceIoControl(
                        h,
                        IOCTL_DISK_UPDATE_PROPERTIES,
                        null(),
                        0,
                        null_mut(),
                        0,
                        &mut ret,
                        null_mut(),
                    );
                    CloseHandle(h);
                }
            }
        }
    }

    if matched.len() != expected.len() {
        return Err(format!(
            "Windows mounted only {}/{} new USB partition(s) after 12s.",
            matched.len(),
            expected.len()
        ));
    }

    // Give MountMgr ~1.5s to finish any automatic drive-letter assignment
    unsafe { Sleep(1500) };

    let mut assigned = Vec::new();
    for (vol_guid, fs, label) in matched {
        let letter = if let Some(existing) = get_volume_drive_letter(&vol_guid) {
            existing
        } else {
            let free = pick_free_drive_letters(1)?[0];
            let mp = format!("{}:\\", free);
            let mp_w = to_wide(&mp);
            let vg_w = to_wide(&vol_guid);
            if unsafe { SetVolumeMountPointW(mp_w.as_ptr(), vg_w.as_ptr()) } == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "SetVolumeMountPointW('{}', '{}') failed (Win32 err {})",
                    mp, vol_guid, err
                ));
            }
            log(&format!("  Assigned drive letter {}: to '{}'", free, label));
            free
        };
        assigned.push((letter, fs, label));
    }
    Ok(assigned)
}

/// Formats an already-assigned USB partition directly via `format.com /X` (ZERO `diskpart.exe`,
/// ZERO `vds.exe`, ZERO `cmd.exe`!), pre-feeding `\r\n` on stdin so Windows 7's removable-media
/// prompt never stalls.
fn format_usb_volume<F: FnMut(&str)>(
    letter: char,
    fs: &str,
    label: &str,
    log: &mut F,
) -> Result<(), String> {
    let win_dir = win32_rt::get_windows_dir();
    log(&format!("Formatting {}: as {} ('{}')...", letter, fs, label));
    let cmd = format!(
        r#""{w}\System32\format.com" {l}: /FS:{fs} /Q /V:{lab} /Y /X"#,
        w = win_dir,
        l = letter,
        fs = fs,
        lab = label
    );
    let res = win32_rt::run_hidden_process_streaming(&cmd, Some(b"\r\n\r\n"), 300, |line| {
        if !line.contains('%') {
            log(&format!("  [format] {}", line));
        }
    });
    match res {
        Ok((0, _)) => Ok(()),
        Ok((code, out)) => {
            log(&format!(
                "[WARN] format.com /Y exited with code {} ({}), retrying interactively...",
                code,
                out.trim().lines().last().unwrap_or("")
            ));
            let cmd2 = format!(
                r#""{w}\System32\format.com" {l}: /FS:{fs} /Q /V:{lab} /X"#,
                w = win_dir,
                l = letter,
                fs = fs,
                lab = label
            );
            let (c2, o2) = win32_rt::run_hidden_process_streaming(
                &cmd2,
                Some(b"\r\nY\r\nS\r\n\r\n"),
                300,
                |line| {
                    if !line.contains('%') {
                        log(&format!("  [format] {}", line));
                    }
                },
            )?;
            if c2 != 0 {
                return Err(format!("format.com failed (code {}):\n{}", c2, o2.trim()));
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Prepares the EXACT hardware-locked USB flash drive as a Dual-Boot (BIOS + UEFI) recovery drive
/// on Windows 10/11 (and USB HDDs on Windows 7), or automatically uses Single-Partition NTFS
/// (`WINISOS`, 1 MiB aligned -> Legacy BIOS boot + >4 GiB ISOs) on Windows 7 removable sticks!
///
/// Uses pure Win32 kernel `DeviceIoControl` partitioning + `format.com` — completely bypasses
/// `diskpart.exe` and Windows 7's Virtual Disk Service (`vds.exe`), and cleanly wipes Linux /
/// Winux ISO-hybrid liveboot USB drives!
pub fn prepare_usb_drive<F: FnMut(&str)>(
    disk: &UsbDiskInfo,
    payloads: &DualBootPayloads<'_>,
    mut log: F,
) -> Result<String, String> {
    verify_payload_digests(payloads)?;
    validate_disk_fingerprint(disk)?;

    if !is_elevated_admin() {
        return Err(String::from(
            "Administrator privileges are required to format a USB drive.",
        ));
    }

    for line in disk.security_log_lines() {
        log(&line);
    }
    log("[LOCK] Re-verifying physical USB hardware via DeviceIoControl before formatting...");
    reverify_hardware_lock(disk)?;

    let mut single_ntfs_mode = false;
    let mounted_parts: Vec<(char, &'static str, &'static str)> =
        if win32_rt::is_windows_7_or_older() && disk.removable_media {
            log(&format!(
                "[WIN7] Removable USB on Windows 7 — creating Single-Partition NTFS on Disk #{} (bypassing diskpart/VDS)...",
                disk.number
            ));
            let expected = partition_disk_native_mbr(disk, false, &mut log)?;
            single_ntfs_mode = true;
            wait_and_assign_partition_letters(disk.number, &expected, &mut log)?
        } else {
            log(&format!(
                "Partitioning Disk #{} (Dual-Boot FAT32 + NTFS via kernel IOCTL)...",
                disk.number
            ));
            match partition_disk_native_mbr(disk, true, &mut log)
                .and_then(|exp| wait_and_assign_partition_letters(disk.number, &exp, &mut log))
            {
                Ok(parts) => parts,
                Err(first_err) => {
                    log(&format!(
                        "[INFO] Dual-partition setup unavailable ({}) — falling back to Single-Partition NTFS...",
                        first_err
                    ));
                    reverify_hardware_lock(disk)?;
                    let exp = partition_disk_native_mbr(disk, false, &mut log).map_err(|e2| {
                        format!(
                            "Dual-partition failed:\n{}\n\nSingle-NTFS fallback also failed:\n{}",
                            first_err, e2
                        )
                    })?;
                    single_ntfs_mode = true;
                    wait_and_assign_partition_letters(disk.number, &exp, &mut log)?
                }
            }
        };

    // Re-assert hardware lock AND verify every assigned drive letter belongs to THIS USB disk!
    reverify_hardware_lock(disk)?;
    for &(letter, fs, label) in &mounted_parts {
        let owner = query_volume_disk_number(letter);
        if owner != Some(disk.number) {
            return Err(format!(
                "SAFETY BLOCK: {}: is not on USB Disk #{} (found {:?}) — refusing to format.",
                letter, disk.number, owner
            ));
        }
        format_usb_volume(letter, fs, label, &mut log)?;
    }

    // Give Windows PnP a moment to mount newly assigned drive letter(s)
    unsafe { Sleep(1000) };

    let vols = enumerate_mounted_volumes();
    let fat_vol = vols
        .iter()
        .find(|v| v.disk_number == disk.number && v.fs_name.eq_ignore_ascii_case("FAT32"))
        .cloned();
    let ntfs_vol = vols
        .iter()
        .find(|v| v.disk_number == disk.number && v.fs_name.eq_ignore_ascii_case("NTFS"))
        .cloned();

    let ntfs_letter = ntfs_vol
        .as_ref()
        .map(|v| format!("{}", v.letter))
        .unwrap_or_default();

    // Write UEFI boot files (Secure Boot Shim 16.1 + MokManager + signed grubx64.efi + root MOK cert!)
    if let Some(fv) = fat_vol {
        write_and_verify_uefi_boot_files(fv.letter, ntfs_letter.as_str(), payloads, &mut log)?;
    } else if !single_ntfs_mode {
        return Err(String::from(
            "FAT32 WINRESTORE partition did not receive a drive letter after formatting.",
        ));
    }

    // Verify 1 MiB MBR gap before Partition 1 and install Legacy BIOS boot sectors (LBA 0..N)
    let p1_offset = query_mbr_partition1_offset(disk.number)?;
    let bios_needed_bytes = 512u64 + payloads.bios_gap_bytes.len() as u64;
    if p1_offset < bios_needed_bytes {
        return Err(format!(
            "SAFETY BLOCK: Partition 1 starts at byte {}, smaller than BIOS payload ({} bytes).",
            p1_offset, bios_needed_bytes
        ));
    }

    reverify_hardware_lock(disk)?;
    write_and_verify_bios_sectors(
        disk.number,
        payloads.bios_mbr_bytes,
        payloads.bios_mbr_sha256,
        payloads.bios_gap_bytes,
        payloads.bios_gap_sha256,
        &mut log,
    )?;

    if single_ntfs_mode {
        log("SUCCESS! Legacy BIOS USB recovery drive ready (Windows 7 single-NTFS layout):");
        log(&format!(
            "  Legacy BIOS : MBR (LBA 0) + 64-bit kernel (LBA 1..{})",
            payloads.bios_gap_bytes.len() / 512
        ));
        log(&format!(
            "  ISO Storage : {}: (NTFS WINISOS) — copy your Windows *.iso file(s) here!",
            ntfs_letter
        ));
    } else {
        log("SUCCESS! Dual-Boot (Legacy BIOS + UEFI) USB recovery drive is ready!");
        log(&format!(
            "  ISO Storage : {}: (NTFS WINISOS) — copy your Windows *.iso file(s) here!",
            ntfs_letter
        ));
    }
    Ok(ntfs_letter)
}

/// Non-destructively updates ONLY the boot payloads on an ALREADY-prepared WinRestore USB drive
/// (supports both Dual-Boot FAT32+NTFS and Windows 7 single-NTFS USB layouts; NEVER touches ISOs!).
pub fn update_usb_boot_files<F: FnMut(&str)>(
    disk: &UsbDiskInfo,
    payloads: &DualBootPayloads<'_>,
    mut log: F,
) -> Result<String, String> {
    verify_payload_digests(payloads)?;
    validate_disk_fingerprint(disk)?;

    if !is_elevated_admin() {
        return Err(String::from(
            "Administrator privileges are required to update USB boot sectors.",
        ));
    }

    for line in disk.security_log_lines() {
        log(&line);
    }
    log("[UPDATE] Hardware-locking USB drive (copied *.iso files will NOT be touched)...");
    reverify_hardware_lock(disk)?;

    let p1_offset = query_mbr_partition1_offset(disk.number)?;
    let bios_needed_bytes = 512u64 + payloads.bios_gap_bytes.len() as u64;
    if p1_offset < bios_needed_bytes {
        return Err(format!(
            "SAFETY BLOCK: Partition 1 starts at byte {}, smaller than BIOS payload ({} bytes). Use 'Prepare New USB (Format)' first.",
            p1_offset, bios_needed_bytes
        ));
    }

    let vols = enumerate_mounted_volumes();
    let fat_vol = vols
        .iter()
        .find(|v| v.disk_number == disk.number && v.fs_name.eq_ignore_ascii_case("FAT32"))
        .cloned();
    let ntfs_letter = vols
        .iter()
        .find(|v| v.disk_number == disk.number && v.fs_name.eq_ignore_ascii_case("NTFS"))
        .map(|v| format!("{}", v.letter))
        .unwrap_or_default();

    if let Some(fv) = fat_vol {
        write_and_verify_uefi_boot_files(fv.letter, ntfs_letter.as_str(), payloads, &mut log)?;
    } else {
        log("[INFO] Single-NTFS USB detected (no FAT32 partition) — updating Legacy BIOS boot sectors.");
    }

    reverify_hardware_lock(disk)?;
    write_and_verify_bios_sectors(
        disk.number,
        payloads.bios_mbr_bytes,
        payloads.bios_mbr_sha256,
        payloads.bios_gap_bytes,
        payloads.bios_gap_sha256,
        &mut log,
    )?;

    log("SUCCESS! Boot files updated WITHOUT touching WINISOS or any .iso files!");
    Ok(ntfs_letter)
}

fn write_file_verified(dst: &str, bytes: &[u8], expected_sha256: &[u8; 32]) -> Result<(), String> {
    win32_rt::write_entire_file(dst, bytes)?;
    let rb = win32_rt::read_entire_file(dst)?;
    if &Sha256::digest(&rb) != expected_sha256 {
        return Err(format!("POST-WRITE SHA-256 MISMATCH on '{}'", dst));
    }
    Ok(())
}

/// Writes UEFI boot files to FAT32 Partition 1 (`fat_letter`):
/// - When Secure Boot Shim + MOK is bundled:
///   - `\EFI\BOOT\BOOTX64.EFI` = Microsoft-signed `shimx64.efi`
///   - `\EFI\BOOT\mmx64.efi`   = Microsoft/Debian-signed MokManager
///   - `\EFI\BOOT\grubx64.efi` = Authenticode-signed WinRestore EFI (with `.sbat`)
///   - `\WinRestore-MOK.cer`   = MOK enrollment cert placed right on FAT32 root (and WINISOS root)
/// - Otherwise: writes WinRestore EFI directly to `\EFI\BOOT\BOOTX64.EFI`.
fn write_and_verify_uefi_boot_files<F: FnMut(&str)>(
    fat_letter: char,
    ntfs_letter: &str,
    payloads: &DualBootPayloads<'_>,
    log: &mut F,
) -> Result<(), String> {
    let efi_dir = format!("{}:\\EFI\\BOOT", fat_letter);
    win32_rt::create_dir_all_win32(&efi_dir);

    if payloads.has_secure_boot_shim() {
        log(&format!(
            "Installing UEFI Secure Boot Shim + MOK onto {}:\\EFI\\BOOT\\ & root...",
            fat_letter
        ));
        write_file_verified(
            &format!("{}\\BOOTX64.EFI", efi_dir),
            payloads.shim_bytes,
            payloads.shim_sha256,
        )?;
        write_file_verified(
            &format!("{}\\mmx64.efi", efi_dir),
            payloads.mm_bytes,
            payloads.mm_sha256,
        )?;
        write_file_verified(
            &format!("{}\\grubx64.efi", efi_dir),
            payloads.efi_bytes,
            payloads.efi_sha256,
        )?;
        // Place MOK cert directly on FAT32 root (and WINISOS root if mounted) for easy MokManager enrollment!
        write_file_verified(
            &format!("{}:\\WinRestore-MOK.cer", fat_letter),
            payloads.mok_cer_bytes,
            payloads.mok_cer_sha256,
        )?;
        if !ntfs_letter.is_empty() {
            let _ = write_file_verified(
                &format!("{}:\\WinRestore-MOK.cer", ntfs_letter),
                payloads.mok_cer_bytes,
                payloads.mok_cer_sha256,
            );
        }
        log(&format!(
            "[OK] Secure Boot Shim+MOK verified on {}: (BOOTX64=Shim | grubx64=WinRestore | \\WinRestore-MOK.cer)",
            fat_letter
        ));
    } else {
        let efi_dst = format!("{}\\BOOTX64.EFI", efi_dir);
        write_file_verified(&efi_dst, payloads.efi_bytes, payloads.efi_sha256)?;
        log(&format!(
            "[OK] UEFI BOOTX64.EFI verified on {}: (SHA-256: {}...)",
            fat_letter,
            &to_hex(payloads.efi_sha256)[..16]
        ));
    }
    Ok(())
}

fn verify_payload_digests(payloads: &DualBootPayloads<'_>) -> Result<(), String> {
    if &Sha256::digest(payloads.efi_bytes) != payloads.efi_sha256 {
        return Err(String::from(
            "INTEGRITY ERROR: Built-in UEFI binary failed SHA-256 verification! Aborting.",
        ));
    }
    if payloads.has_secure_boot_shim() {
        if &Sha256::digest(payloads.shim_bytes) != payloads.shim_sha256
            || &Sha256::digest(payloads.mm_bytes) != payloads.mm_sha256
            || &Sha256::digest(payloads.mok_cer_bytes) != payloads.mok_cer_sha256
        {
            return Err(String::from(
                "INTEGRITY ERROR: Built-in Secure Boot Shim/MOK payload failed SHA-256! Aborting.",
            ));
        }
    }
    if payloads.bios_mbr_bytes.len() != 440
        || &Sha256::digest(payloads.bios_mbr_bytes) != payloads.bios_mbr_sha256
    {
        return Err(String::from(
            "INTEGRITY ERROR: Built-in BIOS MBR failed SHA-256 verification! Aborting.",
        ));
    }
    if payloads.bios_gap_bytes.len() % 512 != 0
        || &Sha256::digest(payloads.bios_gap_bytes) != payloads.bios_gap_sha256
    {
        return Err(String::from(
            "INTEGRITY ERROR: Built-in BIOS kernel failed SHA-256 verification! Aborting.",
        ));
    }
    Ok(())
}

/// Locks & dismounts ALL volumes on `disk_number` (both drive-letter mounts AND hidden /
/// unmounted Linux/Winux/EFI `\\?\Volume{GUID}` partitions) via `FSCTL_LOCK_VOLUME` +
/// `FSCTL_DISMOUNT_VOLUME` so Windows 7/8/10/11 permits raw partitioning and LBA 0..N writes!
fn lock_disk_volumes(disk_number: u32) -> Vec<HANDLE> {
    let mut paths: Vec<String> = Vec::new();
    for (guid_slash, _, _) in enum_disk_volume_guids(disk_number) {
        paths.push(String::from(guid_slash.trim_end_matches('\\')));
    }
    for v in enumerate_mounted_volumes()
        .into_iter()
        .filter(|v| v.disk_number == disk_number)
    {
        paths.push(format!(r"\\.\{}:", v.letter));
    }

    let mut handles = Vec::new();
    for dev in paths {
        let w = to_wide(&dev);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            let mut ret = 0u32;
            for _ in 0..5 {
                if unsafe {
                    DeviceIoControl(h, FSCTL_LOCK_VOLUME, null(), 0, null_mut(), 0, &mut ret, null_mut())
                } != 0
                {
                    break;
                }
                unsafe { Sleep(150) };
            }
            unsafe {
                DeviceIoControl(
                    h,
                    FSCTL_DISMOUNT_VOLUME,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut ret,
                    null_mut(),
                );
            }
            handles.push(h);
        }
    }
    handles
}

fn write_and_verify_bios_sectors<F: FnMut(&str)>(
    disk_number: u32,
    mbr_code: &[u8],
    expected_mbr_sha256: &[u8; 32],
    gap_payload: &[u8],
    expected_gap_sha256: &[u8; 32],
    log: &mut F,
) -> Result<(), String> {
    let dev_path = format!(r"\\.\PhysicalDrive{}", disk_number);
    log(&format!(
        "Installing Legacy BIOS boot sectors ({} KB) onto {} ...",
        (512 + gap_payload.len()) / 1024,
        dev_path
    ));

    let locked_vols = lock_disk_volumes(disk_number);

    let w = to_wide(&dev_path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_WRITE_THROUGH,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        for vh in locked_vols {
            unsafe { CloseHandle(vh) };
        }
        return Err(format!(
            "Failed opening '{}' for BIOS sector install (Win32 error {})",
            dev_path, err
        ));
    }

    let result = (|| -> Result<(), String> {
        let mut mbr = [0u8; 512];
        let mut got = 0u32;
        if unsafe { SetFilePointerEx(h, 0, null_mut(), FILE_BEGIN) } == 0
            || unsafe { ReadFile(h, mbr.as_mut_ptr() as *mut c_void, 512, &mut got, null_mut()) } == 0
            || got != 512
        {
            return Err(format!("Failed reading MBR LBA 0 (err {})", unsafe {
                GetLastError()
            }));
        }
        if mbr[510] != 0x55 || mbr[511] != 0xAA {
            return Err(String::from("Existing MBR missing 0x55AA signature!"));
        }
        mbr[0..440].copy_from_slice(mbr_code);

        let mut full_write = Vec::with_capacity(512 + gap_payload.len());
        full_write.extend_from_slice(&mbr);
        full_write.extend_from_slice(gap_payload);

        if unsafe { SetFilePointerEx(h, 0, null_mut(), FILE_BEGIN) } == 0 {
            return Err(String::from("Seek LBA 0 for write failed"));
        }
        let mut written_total = 0usize;
        while written_total < full_write.len() {
            let chunk = (full_write.len() - written_total).min(65536) as u32;
            let mut wlen = 0u32;
            if unsafe {
                WriteFile(
                    h,
                    full_write[written_total..].as_ptr() as *const c_void,
                    chunk,
                    &mut wlen,
                    null_mut(),
                )
            } == 0
                || wlen == 0
            {
                return Err(format!("Write BIOS sectors failed (err {})", unsafe {
                    GetLastError()
                }));
            }
            written_total += wlen as usize;
        }
        unsafe { FlushFileBuffers(h) };

        // Read back and verify BOTH MBR boot code (0..440) and Stage2+Kernel (LBA 1..N)
        let mut verify_buf = vec![0u8; full_write.len()];
        if unsafe { SetFilePointerEx(h, 0, null_mut(), FILE_BEGIN) } == 0 {
            return Err(String::from("Seek LBA 0 for verify failed"));
        }
        let mut read_total = 0usize;
        while read_total < verify_buf.len() {
            let chunk = (verify_buf.len() - read_total).min(65536) as u32;
            let mut rlen = 0u32;
            if unsafe {
                ReadFile(
                    h,
                    verify_buf[read_total..].as_mut_ptr() as *mut c_void,
                    chunk,
                    &mut rlen,
                    null_mut(),
                )
            } == 0
                || rlen == 0
            {
                return Err(String::from("Read-back BIOS sectors failed"));
            }
            read_total += rlen as usize;
        }

        let rb_mbr_hash = Sha256::digest(&verify_buf[0..440]);
        let rb_gap_hash = Sha256::digest(&verify_buf[512..]);
        if &rb_mbr_hash != expected_mbr_sha256 || &rb_gap_hash != expected_gap_sha256 {
            return Err(String::from(
                "POST-WRITE INTEGRITY ERROR: BIOS boot sectors failed SHA-256 read-back!",
            ));
        }
        if verify_buf[510] != 0x55 || verify_buf[511] != 0xAA {
            return Err(String::from("MBR 0x55AA signature verification failed!"));
        }

        log(&format!(
            "[OK] Legacy BIOS boot verified on USB (MBR {}... | Kernel {}...)",
            &to_hex(&rb_mbr_hash)[..12],
            &to_hex(&rb_gap_hash)[..12]
        ));
        Ok(())
    })();

    unsafe { CloseHandle(h) };
    for vh in locked_vols {
        unsafe { CloseHandle(vh) };
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_usb() -> UsbDiskInfo {
        UsbDiskInfo {
            number: 2,
            friendly_name: String::from("SanDisk Ultra USB 3.0"),
            serial_number: String::from("4C530001120519109352"),
            unique_id: String::from("USB|SanDisk|Ultra|1.0|SN:4C530001120519109352|SZ:34359738368"),
            size_bytes: 32 * 1024 * 1024 * 1024,
            size_gb: String::from("32.00"),
            bus_type: String::from("USB"),
            partition_style: String::from("MBR"),
            mounted_volumes: String::from("E:(USB)"),
            removable_media: true,
        }
    }

    #[test]
    fn rejects_non_usb_or_missing_unique_id() {
        let valid = sample_usb();
        assert!(validate_disk_fingerprint(&valid).is_ok());

        let mut nvme = sample_usb();
        nvme.bus_type = String::from("NVMe");
        assert!(validate_disk_fingerprint(&nvme).is_err());

        let mut sata = sample_usb();
        sata.bus_type = String::from("SATA");
        assert!(validate_disk_fingerprint(&sata).is_err());

        let mut no_uid = sample_usb();
        no_uid.unique_id.clear();
        assert!(validate_disk_fingerprint(&no_uid).is_err());

        let mut tiny = sample_usb();
        tiny.size_bytes = 64 * 1024 * 1024;
        assert!(validate_disk_fingerprint(&tiny).is_err());
    }
}
