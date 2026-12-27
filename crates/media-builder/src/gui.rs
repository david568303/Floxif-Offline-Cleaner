//! `WinRestore-Builder.exe` — Pure `#![no_std]` **Windows 7 / 8 / 10 / 11 Native** Single-EXE
//! USB Recovery Drive Maker & Permanent Floxif Immunization Patch
//! (imports ONLY `kernel32.dll`, `user32.dll`, `gdi32.dll`, `advapi32.dll`!).
//!
//! - Zero `VCRUNTIME140.dll`, zero `api-ms-win-crt-*`, zero Windows 8+ `api-ms-win-core-synch-l1-2-0.dll`
//! - Built-in UEFI Secure Boot (`Shim 16.1 + MOK + BOOTX64.EFI`) + Legacy BIOS (`LBA 0..N`) payloads
//! - Built-in 2-layer surgical Win32/Floxif.H permanent vaccine (GUI + `--immunize`)
//! - Embedded UAC `requireAdministrator` manifest + startup PE SHA-256 self-integrity verification
//! - 7-layer hardware-locked USB discovery (`DeviceIoControl`) + direct kernel partitioner

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr::{null, null_mut};

use media_builder::embedded_efi::{
    EMBEDDED_BIOS_GAP_BYTES, EMBEDDED_BIOS_GAP_SHA256, EMBEDDED_BIOS_MBR_BYTES,
    EMBEDDED_BIOS_MBR_SHA256, EMBEDDED_EFI_BYTES, EMBEDDED_EFI_SHA256, EMBEDDED_MM_BYTES,
    EMBEDDED_MM_SHA256, EMBEDDED_MOK_CER_BYTES, EMBEDDED_MOK_CER_SHA256, EMBEDDED_SHIM_BYTES,
    EMBEDDED_SHIM_SHA256,
};
use media_builder::immunize;
use media_builder::integrity::{verify_self_and_embedded_efi, IntegrityStatus};
use media_builder::usb::{self, DualBootPayloads, UsbDiskInfo};
use media_builder::win32_rt::*;

// ============================================================================
// Pure Win32 `#![no_std]` Runtime (Win7/8/10/11 — zero CRT dependencies!)
// ============================================================================

#[no_mangle]
pub static _fltused: i32 = 0;

#[no_mangle]
pub extern "C" fn __CxxFrameHandler3() -> i32 {
    0
}

// Standard x86_64 Windows stack probe for functions with >= 4 KiB stack frames.
global_asm!(
    ".global __chkstk",
    "__chkstk:",
    "  sub rsp, 0x10",
    "  mov [rsp], r10",
    "  mov [rsp+8], r11",
    "  xor r11, r11",
    "  lea r10, [rsp+0x18]",
    "  sub r10, rax",
    "  cmovb r10, r11",
    "  mov r11, gs:[0x10]",
    "  cmp r10, r11",
    "  jnb 2f",
    "  and r10, -0x1000",
    "1:",
    "  lea r11, [r11-0x1000]",
    "  mov byte ptr [r11], 0",
    "  cmp r10, r11",
    "  jne 1b",
    "2:",
    "  mov r10, [rsp]",
    "  mov r11, [rsp+8]",
    "  add rsp, 0x10",
    "  ret",
);

// Pure assembly memcpy/memmove/memset/memcmp (immune to LLVM LoopIdiomRecognize self-recursion!)
global_asm!(
    ".global memcpy",
    "memcpy:",
    "  mov rax, rcx",
    "  push rdi",
    "  push rsi",
    "  mov rdi, rcx",
    "  mov rsi, rdx",
    "  mov rcx, r8",
    "  cld",
    "  rep movsb",
    "  pop rsi",
    "  pop rdi",
    "  ret",
    ".global memmove",
    "memmove:",
    "  mov rax, rcx",
    "  push rdi",
    "  push rsi",
    "  mov rdi, rcx",
    "  mov rsi, rdx",
    "  mov rcx, r8",
    "  cmp rdi, rsi",
    "  jbe 1f",
    "  lea rdi, [rdi + rcx - 1]",
    "  lea rsi, [rsi + rcx - 1]",
    "  std",
    "  rep movsb",
    "  cld",
    "  jmp 2f",
    "1:",
    "  cld",
    "  rep movsb",
    "2:",
    "  pop rsi",
    "  pop rdi",
    "  ret",
    ".global memset",
    "memset:",
    "  push rdi",
    "  mov rdi, rcx",
    "  mov al, dl",
    "  mov rcx, r8",
    "  mov r9, rdi",
    "  cld",
    "  rep stosb",
    "  mov rax, r9",
    "  pop rdi",
    "  ret",
    ".global memcmp",
    "memcmp:",
    "  xor eax, eax",
    "  test r8, r8",
    "  jz 4f",
    "3:",
    "  movzx r9d, byte ptr [rcx]",
    "  movzx r10d, byte ptr [rdx]",
    "  sub r9d, r10d",
    "  jnz 5f",
    "  inc rcx",
    "  inc rdx",
    "  dec r8",
    "  jnz 3b",
    "4:",
    "  ret",
    "5:",
    "  mov eax, r9d",
    "  ret",
);

struct Win32HeapAllocator;

unsafe impl GlobalAlloc for Win32HeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let heap = GetProcessHeap();
        if layout.align() <= 16 {
            HeapAlloc(heap, 0, layout.size().max(1)) as *mut u8
        } else {
            let total = layout.size() + layout.align() + core::mem::size_of::<usize>();
            let raw = HeapAlloc(heap, 0, total) as usize;
            if raw == 0 {
                return null_mut();
            }
            let aligned = (raw + core::mem::size_of::<usize>() + layout.align() - 1)
                & !(layout.align() - 1);
            *((aligned - core::mem::size_of::<usize>()) as *mut usize) = raw;
            aligned as *mut u8
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let heap = GetProcessHeap();
        if layout.align() <= 16 {
            HeapFree(heap, 0, ptr as *mut c_void);
        } else {
            let raw = *((ptr as usize - core::mem::size_of::<usize>()) as *const usize);
            HeapFree(heap, 0, raw as *mut c_void);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= 16 {
            HeapReAlloc(GetProcessHeap(), 0, ptr as *mut c_void, new_size.max(1)) as *mut u8
        } else {
            let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
            let new_ptr = self.alloc(new_layout);
            if !new_ptr.is_null() {
                core::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new_ptr
        }
    }
}

#[global_allocator]
static ALLOCATOR: Win32HeapAllocator = Win32HeapAllocator;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let title = to_wide("WinRestore Fatal Error");
    let msg = to_wide("An unexpected internal error occurred. Please restart WinRestore-Builder.");
    unsafe {
        MessageBoxW(null_mut(), msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
        ExitProcess(1);
    }
}

// ============================================================================
// GUI State & Win32 Window
// ============================================================================

const ID_USB_COMBO: usize = 101;
const ID_USB_REFRESH: usize = 102;
const ID_USB_PREPARE: usize = 103;
const ID_USB_UPDATE: usize = 104;
const ID_LOG_EDIT: usize = 105;
const ID_IMMUNIZE: usize = 106;
const ID_UNDO_IMMUNIZE: usize = 107;
const ID_CHECK_IMMUNIZE: usize = 108;

const WM_APP_LOG: u32 = WM_APP + 1;
const WM_APP_DONE: u32 = WM_APP + 2;

struct GuiState {
    hwnd_usb_combo: HWND,
    hwnd_log: HWND,
    hwnd_btn_usb: HWND,
    hwnd_btn_update: HWND,
    hwnd_btn_refresh: HWND,
    hwnd_btn_immunize: HWND,
    hwnd_btn_undo_immunize: HWND,
    hwnd_btn_check_immunize: HWND,
    font_normal: HFONT,
    font_bold: HFONT,
    font_mono: HFONT,
    usb_disks: Vec<UsbDiskInfo>,
    integrity_summary: String,
}

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static UI_STATE: SyncCell<Option<GuiState>> = SyncCell(UnsafeCell::new(None));
static SHARED_LOG: SyncCell<Option<WinMutex<Vec<String>>>> = SyncCell(UnsafeCell::new(None));
static SHARED_DRIVE: SyncCell<Option<WinMutex<Option<String>>>> = SyncCell(UnsafeCell::new(None));

fn with_ui<R>(f: impl FnOnce(&mut GuiState) -> R) -> R {
    unsafe { f((*UI_STATE.0.get()).as_mut().unwrap()) }
}

fn push_shared_log(msg: String) {
    unsafe {
        if let Some(m) = (*SHARED_LOG.0.get()).as_ref() {
            m.with_lock(|q| q.push(msg));
        }
    }
}

fn drain_shared_logs() -> Vec<String> {
    unsafe {
        if let Some(m) = (*SHARED_LOG.0.get()).as_ref() {
            m.with_lock(|q| core::mem::take(q))
        } else {
            Vec::new()
        }
    }
}

fn set_shared_drive(val: Option<String>) {
    unsafe {
        if let Some(m) = (*SHARED_DRIVE.0.get()).as_ref() {
            m.with_lock(|slot| *slot = val);
        }
    }
}

fn take_shared_drive() -> Option<String> {
    unsafe {
        if let Some(m) = (*SHARED_DRIVE.0.get()).as_ref() {
            m.with_lock(|slot| slot.take())
        } else {
            None
        }
    }
}

fn set_font(hwnd: HWND, font: HFONT) {
    unsafe {
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
    }
}

fn append_log_ui(hwnd_log: HWND, line: &str) {
    let text = to_wide(&format!("{}\r\n", line));
    unsafe {
        SendMessageW(hwnd_log, EM_SETSEL, usize::MAX, isize::MAX);
        SendMessageW(hwnd_log, EM_REPLACESEL, 0, text.as_ptr() as LPARAM);
    }
}

#[allow(clippy::too_many_arguments)]
fn create_control(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: usize,
    font: HFONT,
) -> HWND {
    let class_w = to_wide(class);
    let text_w = to_wide(text);
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_w.as_ptr(),
            text_w.as_ptr(),
            style | WS_CHILD | WS_VISIBLE,
            x,
            y,
            w,
            h,
            parent,
            id as HMENU,
            GetModuleHandleW(null()),
            null(),
        )
    };
    set_font(hwnd, font);
    hwnd
}

fn show_msg(parent: HWND, title: &str, body: &str, flags: u32) -> i32 {
    let t = to_wide(title);
    let b = to_wide(body);
    unsafe { MessageBoxW(parent, b.as_ptr(), t.as_ptr(), flags) }
}

fn log_selected_device() {
    with_ui(|st| {
        let sel = unsafe { SendMessageW(st.hwnd_usb_combo, CB_GETCURSEL, 0, 0) } as isize;
        if sel >= 1 && ((sel - 1) as usize) < st.usb_disks.len() {
            for line in st.usb_disks[(sel - 1) as usize].security_log_lines() {
                append_log_ui(st.hwnd_log, &line);
            }
        } else {
            append_log_ui(
                st.hwnd_log,
                "[SELECTED DEVICE] None (select a USB drive from the dropdown)",
            );
        }
    });
}

fn refresh_usb_list() {
    let result = usb::enumerate_usb_disks();
    with_ui(|st| {
        unsafe {
            SendMessageW(st.hwnd_usb_combo, CB_RESETCONTENT, 0, 0);
        }
        st.usb_disks.clear();

        match result {
            Ok(disks) if disks.is_empty() => {
                let msg = to_wide("(No removable USB flash drives detected)");
                unsafe {
                    SendMessageW(st.hwnd_usb_combo, CB_ADDSTRING, 0, msg.as_ptr() as LPARAM);
                    SendMessageW(st.hwnd_usb_combo, CB_SETCURSEL, 0, 0);
                }
                append_log_ui(
                    st.hwnd_log,
                    "[USB SCAN] No safe removable USB drives detected (OS/internal drives excluded).",
                );
            }
            Ok(disks) => {
                append_log_ui(
                    st.hwnd_log,
                    &format!(
                        "[USB SCAN] Found {} USB drive(s) (OS/internal/self drives excluded). Select one to inspect.",
                        disks.len()
                    ),
                );
                let placeholder = to_wide("-- Select a USB flash drive --");
                unsafe {
                    SendMessageW(
                        st.hwnd_usb_combo,
                        CB_ADDSTRING,
                        0,
                        placeholder.as_ptr() as LPARAM,
                    );
                }
                for d in &disks {
                    let label = to_wide(&d.display_label());
                    unsafe {
                        SendMessageW(st.hwnd_usb_combo, CB_ADDSTRING, 0, label.as_ptr() as LPARAM);
                    }
                }
                unsafe {
                    SendMessageW(st.hwnd_usb_combo, CB_SETCURSEL, 0, 0);
                }
                st.usb_disks = disks;
            }
            Err(e) => {
                append_log_ui(st.hwnd_log, &format!("[USB SCAN ERROR] {}", e));
            }
        }
    });
}

fn set_busy(busy: bool) {
    with_ui(|st| {
        let enable = if busy { 0 } else { 1 };
        unsafe {
            EnableWindow(st.hwnd_btn_usb, enable);
            EnableWindow(st.hwnd_btn_update, enable);
            EnableWindow(st.hwnd_btn_refresh, enable);
            EnableWindow(st.hwnd_btn_immunize, enable);
            EnableWindow(st.hwnd_btn_undo_immunize, enable);
            EnableWindow(st.hwnd_btn_check_immunize, enable);
        }
    });
}

fn handle_immunize(hwnd: HWND) {
    let confirm = "Install the 2-Layer Surgical Win32/Floxif.H Vaccine on this Windows PC?\n\n\
         Runs ONCE (0% CPU/RAM, zero background process, preserves signed drivers):\n\
         1. Locks immutable 'Common Files\\System\\symsrv.dll\\' vaccine folders\n\
            (if a live unsigned Floxif symsrv.dll is already present, neutralizes it\n\
            & schedules deletion on reboot to halt spreading immediately!)\n\
         2. Enforces RequireSignedAppInit_DLLs = 1 (64-bit & 32-bit) and strips only\n\
            any malicious symsrv.dll entry while keeping signed drivers intact.\n\n\
         Reversible anytime via 'Undo Immunization'. Apply now?";
    if show_msg(
        hwnd,
        "Confirm Floxif Surgical Vaccine",
        confirm,
        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON1,
    ) != IDYES
    {
        return;
    }

    let mut logs: Vec<String> = Vec::new();
    let res = immunize::apply_floxif_immunization(|line| logs.push(String::from(line)));
    with_ui(|st| {
        for line in &logs {
            append_log_ui(st.hwnd_log, line);
        }
        let st_now = immunize::check_immunization_status();
        append_log_ui(st.hwnd_log, &st_now.summary_line());
    });

    match res {
        Ok(rep) => {
            if rep.neutralized_active_drops > 0 {
                show_msg(
                    hwnd,
                    "Active Floxif Neutralized & Vaccine Installed",
                    "Active Floxif symsrv.dll was neutralized (scheduled for deletion on reboot)\n\
                     and the 2-layer surgical vaccine is now LOCKED in place to stop spreading!\n\n\
                     NEXT STEP: Reboot, then boot from the WinRestore USB to clean any\n\
                     already-infected .exe files offline.",
                    MB_OK | MB_ICONWARNING,
                );
            } else {
                show_msg(
                    hwnd,
                    "PC Immunized",
                    "2-Layer Surgical Win32/Floxif.H Vaccine installed (2/2 layers active)!\n\n\
                     - Zero background process / zero performance impact\n\
                     - Normal apps and signed drivers run completely untouched\n\
                     - Survives reboots permanently (reversible via 'Undo Immunization')",
                    MB_OK | MB_ICONINFORMATION,
                );
            }
        }
        Err(e) => {
            with_ui(|st| append_log_ui(st.hwnd_log, &format!("[IMMUNIZE ERROR] {}", e)));
            show_msg(
                hwnd,
                "Immunization Blocked / Failed",
                &e,
                MB_OK | MB_ICONWARNING,
            );
        }
    }
}

fn handle_undo_immunize(hwnd: HWND) {
    let confirm = "Remove the 2-Layer Surgical Floxif Vaccine from this PC?\n\n\
         This unlocks and deletes the 'symsrv.dll\\' vaccine directories and resets\n\
         RequireSignedAppInit_DLLs = 0.\n\n\
         Proceed?";
    if show_msg(
        hwnd,
        "Undo Floxif Vaccine",
        confirm,
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
    ) != IDYES
    {
        return;
    }

    let mut logs: Vec<String> = Vec::new();
    let res = immunize::remove_floxif_immunization(|line| logs.push(String::from(line)));
    with_ui(|st| {
        for line in &logs {
            append_log_ui(st.hwnd_log, line);
        }
        let st_now = immunize::check_immunization_status();
        append_log_ui(st.hwnd_log, &st_now.summary_line());
    });

    match res {
        Ok(()) => {
            show_msg(
                hwnd,
                "Vaccine Removed",
                "Floxif surgical vaccine cleanly removed.",
                MB_OK | MB_ICONINFORMATION,
            );
        }
        Err(e) => {
            with_ui(|st| append_log_ui(st.hwnd_log, &format!("[UNDO ERROR] {}", e)));
            show_msg(hwnd, "Undo Failed", &e, MB_OK | MB_ICONERROR);
        }
    }
}

fn handle_check_immunize() {
    let st_now = immunize::check_immunization_status();
    with_ui(|st| {
        append_log_ui(st.hwnd_log, &st_now.summary_line());
        append_log_ui(
            st.hwnd_log,
            &format!(
                "  Layer 1 (symsrv.dll\\ Dir Lock): {}",
                if st_now.live_symsrv_file_present {
                    "ACTIVE MALWARE FILE PRESENT!"
                } else if st_now.dir_vaccine_ok {
                    "ACTIVE"
                } else {
                    "inactive"
                }
            ),
        );
        append_log_ui(
            st.hwnd_log,
            &format!(
                "  Layer 2 (Signed AppInit_DLLs) : {}",
                if st_now.appinit_signed_only { "ACTIVE" } else { "inactive" }
            ),
        );
    });
}

struct WorkerArgs {
    hwnd_raw: usize,
    disk: UsbDiskInfo,
    update_only: bool,
}

unsafe extern "system" fn usb_worker_thread(param: *mut c_void) -> u32 {
    let args = Box::from_raw(param as *mut WorkerArgs);
    let hwnd = args.hwnd_raw as HWND;

    let post_log = |msg: &str| {
        push_shared_log(String::from(msg));
        PostMessageW(hwnd, WM_APP_LOG, 0, 0);
    };

    let payloads = DualBootPayloads {
        efi_bytes: EMBEDDED_EFI_BYTES,
        efi_sha256: &EMBEDDED_EFI_SHA256,
        shim_bytes: EMBEDDED_SHIM_BYTES,
        shim_sha256: &EMBEDDED_SHIM_SHA256,
        mm_bytes: EMBEDDED_MM_BYTES,
        mm_sha256: &EMBEDDED_MM_SHA256,
        mok_cer_bytes: EMBEDDED_MOK_CER_BYTES,
        mok_cer_sha256: &EMBEDDED_MOK_CER_SHA256,
        bios_mbr_bytes: EMBEDDED_BIOS_MBR_BYTES,
        bios_mbr_sha256: &EMBEDDED_BIOS_MBR_SHA256,
        bios_gap_bytes: EMBEDDED_BIOS_GAP_BYTES,
        bios_gap_sha256: &EMBEDDED_BIOS_GAP_SHA256,
    };

    let res = if args.update_only {
        usb::update_usb_boot_files(&args.disk, &payloads, post_log)
    } else {
        usb::prepare_usb_drive(&args.disk, &payloads, post_log)
    };

    match res {
        Ok(letter) => {
            set_shared_drive(Some(if args.update_only {
                format!("UPDATED|{}", letter)
            } else {
                letter
            }));
            PostMessageW(hwnd, WM_APP_DONE, 1, 0);
        }
        Err(e) => {
            post_log(&format!("ERROR: {}", e));
            PostMessageW(hwnd, WM_APP_DONE, 0, 0);
        }
    }
    0
}

fn start_usb_action(hwnd: HWND, update_only: bool) {
    let selected_disk = with_ui(|st| {
        let sel = unsafe { SendMessageW(st.hwnd_usb_combo, CB_GETCURSEL, 0, 0) } as isize;
        if sel >= 1 && ((sel - 1) as usize) < st.usb_disks.len() {
            Some(st.usb_disks[(sel - 1) as usize].clone())
        } else {
            None
        }
    });

    let Some(disk) = selected_disk else {
        show_msg(
            hwnd,
            "No USB Drive Selected",
            "Select your USB flash drive from the dropdown first.",
            MB_OK | MB_ICONWARNING,
        );
        return;
    };

    let (title, confirm_text) = if update_only {
        (
            "Confirm Non-Destructive Boot Update",
            format!(
                "UPDATE BOOT FILES ONLY (KEEPS ALL .ISO FILES!):\n\n\
                 Disk Number : #{}\n\
                 Device Name : {}\n\
                 Size        : {} GB ({} bytes)\n\
                 Serial      : {}\n\
                 UniqueId    : {}\n\
                 Volumes     : {}\n\n\
                 Proceed?",
                disk.number,
                disk.friendly_name,
                disk.size_gb,
                disk.size_bytes,
                if disk.serial_number.is_empty() {
                    "<none>"
                } else {
                    &disk.serial_number
                },
                disk.unique_id,
                if disk.mounted_volumes.is_empty() {
                    "none"
                } else {
                    &disk.mounted_volumes
                },
            ),
        )
    } else {
        (
            "Confirm Hardware-Locked USB Format",
            format!(
                "SECURITY CONFIRMATION — VERIFY EXACT USB HARDWARE:\n\n\
                 Disk Number : #{}\n\
                 Device Name : {}\n\
                 Size        : {} GB ({} bytes)\n\
                 Bus Type    : {}\n\
                 Serial      : {}\n\
                 UniqueId    : {}\n\
                 Volumes     : {}\n\n\
                 ALL DATA on this USB device will be ERASED.\n\
                 Proceed ONLY if this exact hardware matches your USB stick?",
                disk.number,
                disk.friendly_name,
                disk.size_gb,
                disk.size_bytes,
                disk.bus_type,
                if disk.serial_number.is_empty() {
                    "<none>"
                } else {
                    &disk.serial_number
                },
                disk.unique_id,
                if disk.mounted_volumes.is_empty() {
                    "none"
                } else {
                    &disk.mounted_volumes
                },
            ),
        )
    };

    if show_msg(
        hwnd,
        title,
        &confirm_text,
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
    ) != IDYES
    {
        with_ui(|st| {
            append_log_ui(st.hwnd_log, "[CANCELLED] Cancelled by user — zero changes made.");
        });
        return;
    }

    set_busy(true);
    let args = Box::new(WorkerArgs {
        hwnd_raw: hwnd as usize,
        disk,
        update_only,
    });
    let raw = Box::into_raw(args) as *mut c_void;
    let th = unsafe { CreateThread(null(), 0, usb_worker_thread, raw, 0, null_mut()) };
    if th.is_null() {
        unsafe { drop(Box::from_raw(raw as *mut WorkerArgs)) };
        set_busy(false);
        show_msg(
            hwnd,
            "Thread Error",
            "Failed to start USB worker thread.",
            MB_OK | MB_ICONERROR,
        );
    } else {
        unsafe { CloseHandle(th) };
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let font_name = to_wide("Segoe UI");
            let font_normal = CreateFontW(
                -14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, font_name.as_ptr(),
            );
            let font_bold = CreateFontW(
                -15, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, font_name.as_ptr(),
            );
            let mono_name = to_wide("Consolas");
            let font_mono = CreateFontW(
                -12, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, mono_name.as_ptr(),
            );

            create_control(
                hwnd,
                "BUTTON",
                "USB Recovery Drive Setup (Win7-11 Native | Dual-Boot BIOS + UEFI)",
                BS_GROUPBOX,
                14, 14, 676, 116, 0, font_bold,
            );
            let hwnd_usb_combo = create_control(
                hwnd,
                "COMBOBOX",
                "",
                CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL,
                26, 44, 542, 200, ID_USB_COMBO, font_normal,
            );
            let hwnd_btn_refresh = create_control(
                hwnd,
                "BUTTON",
                "Refresh USB",
                BS_PUSHBUTTON | WS_TABSTOP,
                576, 43, 102, 28, ID_USB_REFRESH, font_normal,
            );
            let hwnd_btn_usb = create_control(
                hwnd,
                "BUTTON",
                "Prepare New USB (Format)",
                BS_PUSHBUTTON | WS_TABSTOP,
                26, 84, 210, 30, ID_USB_PREPARE, font_bold,
            );
            let hwnd_btn_update = create_control(
                hwnd,
                "BUTTON",
                "Update Boot Files (Keep ISOs)",
                BS_PUSHBUTTON | WS_TABSTOP,
                248, 84, 230, 30, ID_USB_UPDATE, font_bold,
            );

            create_control(
                hwnd,
                "BUTTON",
                "Floxif 2-Layer Surgical Vaccine (Win7-11 | Zero Background Process)",
                BS_GROUPBOX,
                14, 140, 676, 68, 0, font_bold,
            );
            let hwnd_btn_immunize = create_control(
                hwnd,
                "BUTTON",
                "Immunize This PC",
                BS_PUSHBUTTON | WS_TABSTOP,
                26, 166, 190, 30, ID_IMMUNIZE, font_bold,
            );
            let hwnd_btn_undo_immunize = create_control(
                hwnd,
                "BUTTON",
                "Undo Immunization",
                BS_PUSHBUTTON | WS_TABSTOP,
                228, 166, 178, 30, ID_UNDO_IMMUNIZE, font_normal,
            );
            let hwnd_btn_check_immunize = create_control(
                hwnd,
                "BUTTON",
                "Check Patch Status",
                BS_PUSHBUTTON | WS_TABSTOP,
                418, 166, 156, 30, ID_CHECK_IMMUNIZE, font_normal,
            );

            create_control(
                hwnd,
                "BUTTON",
                "Security & Debug Console (Selected Hardware Fingerprint)",
                BS_GROUPBOX,
                14, 218, 676, 244, 0, font_bold,
            );
            let hwnd_log = create_control(
                hwnd,
                "EDIT",
                "",
                WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY,
                26, 244, 652, 206, ID_LOG_EDIT, font_mono,
            );

            let integrity_msg = with_ui(|st| {
                st.hwnd_usb_combo = hwnd_usb_combo;
                st.hwnd_log = hwnd_log;
                st.hwnd_btn_usb = hwnd_btn_usb;
                st.hwnd_btn_update = hwnd_btn_update;
                st.hwnd_btn_refresh = hwnd_btn_refresh;
                st.hwnd_btn_immunize = hwnd_btn_immunize;
                st.hwnd_btn_undo_immunize = hwnd_btn_undo_immunize;
                st.hwnd_btn_check_immunize = hwnd_btn_check_immunize;
                st.font_normal = font_normal;
                st.font_bold = font_bold;
                st.font_mono = font_mono;
                st.integrity_summary.clone()
            });

            append_log_ui(hwnd_log, &integrity_msg);
            append_log_ui(
                hwnd_log,
                &format!(
                    "Payloads ready: UEFI Secure Boot Shim+MOK ({} KB) + Legacy BIOS ({} KB).",
                    (EMBEDDED_EFI_BYTES.len()
                        + EMBEDDED_SHIM_BYTES.len()
                        + EMBEDDED_MM_BYTES.len()
                        + EMBEDDED_MOK_CER_BYTES.len())
                        / 1024,
                    (512 + EMBEDDED_BIOS_GAP_BYTES.len()) / 1024
                ),
            );
            append_log_ui(hwnd_log, &immunize::check_immunization_status().summary_line());
            refresh_usb_list();
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let notify_code = ((wparam >> 16) & 0xFFFF) as u32;
            match id {
                ID_USB_COMBO if notify_code == CBN_SELCHANGE => log_selected_device(),
                ID_USB_REFRESH => refresh_usb_list(),
                ID_USB_PREPARE => start_usb_action(hwnd, false),
                ID_USB_UPDATE => start_usb_action(hwnd, true),
                ID_IMMUNIZE => handle_immunize(hwnd),
                ID_UNDO_IMMUNIZE => handle_undo_immunize(hwnd),
                ID_CHECK_IMMUNIZE => handle_check_immunize(),
                _ => {}
            }
            0
        }
        WM_APP_LOG => {
            let lines = drain_shared_logs();
            with_ui(|st| {
                for line in lines {
                    append_log_ui(st.hwnd_log, &line);
                }
            });
            0
        }
        WM_APP_DONE => {
            let lines = drain_shared_logs();
            with_ui(|st| {
                for line in lines {
                    append_log_ui(st.hwnd_log, &line);
                }
            });
            let drive = take_shared_drive();
            set_busy(false);
            if wparam == 1 {
                let msg_text = match drive {
                    Some(ref s) if s.starts_with("UPDATED|") => String::from(
                        "USB boot files updated & SHA-256 verified!\n\nAll copied *.iso files on WINISOS were preserved untouched.",
                    ),
                    Some(d) if !d.is_empty() => format!(
                        "USB recovery drive ready!\n\nNow copy your Windows *.iso file(s) into {}:\\ (WINISOS).",
                        d
                    ),
                    _ => String::from(
                        "USB recovery drive ready!\n\nNow copy your Windows *.iso file(s) onto WINISOS.",
                    ),
                };
                show_msg(hwnd, "USB Ready", &msg_text, MB_OK | MB_ICONINFORMATION);
            } else {
                show_msg(
                    hwnd,
                    "USB Setup Failed",
                    "Could not prepare the USB drive. Check the Debug Console for details.",
                    MB_OK | MB_ICONERROR,
                );
            }
            0
        }
        WM_DESTROY => {
            with_ui(|st| {
                if !st.font_normal.is_null() {
                    DeleteObject(st.font_normal);
                }
                if !st.font_bold.is_null() {
                    DeleteObject(st.font_bold);
                }
                if !st.font_mono.is_null() {
                    DeleteObject(st.font_mono);
                }
            });
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[no_mangle]
pub extern "C" fn WinMainCRTStartup() -> ! {
    unsafe {
        *SHARED_LOG.0.get() = Some(WinMutex::new(Vec::new()));
        *SHARED_DRIVE.0.get() = Some(WinMutex::new(None));
    }

    // Run startup self-integrity check BEFORE opening the main window!
    let status = verify_self_and_embedded_efi(EMBEDDED_EFI_BYTES, &EMBEDDED_EFI_SHA256);
    let summary = match status {
        IntegrityStatus::Verified {
            exe_sha256,
            efi_sha256,
        } => format!(
            "[OK] Self-integrity CLEAN (EXE {}... | EFI {}...)",
            &exe_sha256[..16],
            &efi_sha256[..16]
        ),
        IntegrityStatus::UnsealedBuild { reason } => {
            let warn = format!("UNSEALED BUILD WARNING\n\n{}\n\nContinue anyway?", reason);
            if show_msg(
                null_mut(),
                "WinRestore — Unsealed Build",
                &warn,
                MB_YESNO | MB_ICONWARNING,
            ) == IDNO
            {
                unsafe { ExitProcess(0) };
            }
            format!("[WARN] Unsealed build: {}", reason)
        }
        IntegrityStatus::Tampered { reason } => {
            let alert = format!(
                "SECURITY ALERT — POSSIBLE INFECTION OR TAMPERING!\n\n\
                 {}\n\n\
                 Do NOT use a tampered WinRestore-Builder.exe — copy a clean binary from a clean PC.\n\n\
                 Exit immediately? (Recommended: YES)",
                reason
            );
            if show_msg(
                null_mut(),
                "WinRestore — INTEGRITY CHECK FAILED",
                &alert,
                MB_YESNO | MB_ICONERROR | MB_DEFBUTTON1,
            ) == IDYES
            {
                unsafe { ExitProcess(1) };
            }
            format!("[CRITICAL WARNING] INTEGRITY CHECK FAILED: {}", reason)
        }
    };

    // Optional one-shot CLI mode: `WinRestore-Builder.exe --immunize [--silent]` or `--undo-immunize`
    let cmd_raw = unsafe { GetCommandLineW() };
    if !cmd_raw.is_null() {
        let mut len = 0usize;
        while len < 4096 && unsafe { *cmd_raw.add(len) } != 0 {
            len += 1;
        }
        let cmd_lower =
            String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(cmd_raw, len) })
                .to_ascii_lowercase();
        let silent = cmd_lower.contains("--silent");
        if cmd_lower.contains("--undo-immunize") {
            let res = immunize::remove_floxif_immunization(|_| {});
            match res {
                Ok(()) => {
                    if !silent {
                        show_msg(
                            null_mut(),
                            "WinRestore — Immunization Removed",
                            "WinRestore Floxif immunization patch cleanly removed.",
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    unsafe { ExitProcess(0) };
                }
                Err(e) => {
                    if !silent {
                        show_msg(null_mut(), "WinRestore — Undo Failed", &e, MB_OK | MB_ICONERROR);
                    }
                    unsafe { ExitProcess(1) };
                }
            }
        } else if cmd_lower.contains("--immunize") {
            let res = immunize::apply_floxif_immunization(|_| {});
            match res {
                Ok(rep) => {
                    if !silent {
                        let msg = if rep.neutralized_active_drops > 0 {
                            "Active Floxif symsrv.dll neutralized (delete scheduled on reboot) and vaccine locked!\n\
                             Reboot, then run the offline WinRestore USB to clean existing .exe files."
                        } else {
                            "2-Layer Surgical Win32/Floxif.H Vaccine installed (2/2 layers active)!\n\n\
                             Zero background process. Normal apps and signed drivers run untouched.\n\
                             Reversible anytime with '--undo-immunize' or the GUI button."
                        };
                        show_msg(
                            null_mut(),
                            "WinRestore — PC Immunized",
                            msg,
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    unsafe { ExitProcess(0) };
                }
                Err(e) => {
                    if !silent {
                        show_msg(
                            null_mut(),
                            "WinRestore — Immunization Blocked / Failed",
                            &e,
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                    unsafe { ExitProcess(1) };
                }
            }
        }
    }

    unsafe {
        *UI_STATE.0.get() = Some(GuiState {
            hwnd_usb_combo: null_mut(),
            hwnd_log: null_mut(),
            hwnd_btn_usb: null_mut(),
            hwnd_btn_update: null_mut(),
            hwnd_btn_refresh: null_mut(),
            hwnd_btn_immunize: null_mut(),
            hwnd_btn_undo_immunize: null_mut(),
            hwnd_btn_check_immunize: null_mut(),
            font_normal: null_mut(),
            font_bold: null_mut(),
            font_mono: null_mut(),
            usb_disks: Vec::new(),
            integrity_summary: summary,
        });

        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide("WinRestoreUsbBuilderWnd");
        let title = to_wide("WinRestore — USB Maker & Floxif Immunization (Win7-11)");

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: LoadIconW(hinstance, 1 as *const u16),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            720,
            516,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        ShowWindow(hwnd, SW_SHOW);

        let mut msg = MSG {
            hwnd: null_mut(),
            message: 0,
            wParam: 0,
            lParam: 0,
            time: 0,
            pt: POINT { x: 0, y: 0 },
        };
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        ExitProcess(0);
    }
}
