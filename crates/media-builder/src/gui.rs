//! `WinRestore-Builder.exe` — Polished **Windows 7 SP1 – Windows 11** Native Single-EXE
//! Dual-Boot USB Recovery Drive Maker & Built-In 2-Layer Surgical Floxif Vaccine.
//!
//! - Pure `#![no_std]` Win32 GUI (`subsystem 6.01`, zero CRT, ComCtl32 v6 Visual Styles)
//! - Imports ONLY `KERNEL32`, `USER32`, `GDI32`, `ADVAPI32`, `COMCTL32` (Win7 SP1–11 native)
//! - Built-in UEFI Secure Boot (`Shim 16.1 + MokManager + MOK + signed BOOTX64.EFI`) + Legacy BIOS
//! - Built-in 2-layer surgical Win32/Floxif.H vaccine (GUI + `--immunize` / `--undo-immunize`)
//! - Embedded UAC `requireAdministrator` manifest + startup PE & EFI SHA-256 self-integrity check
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
use media_builder::immunize::{self, ImmunizationStatus};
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
// Extra Win7+ Standard Win32 FFI (ComCtl32 v6 + GDI Painting)
// ============================================================================

#[allow(non_snake_case, non_camel_case_types)]
mod builder_ffi {
    use core::ffi::c_void;
    use media_builder::win32_rt::{BOOL, HBRUSH, HGDIOBJ, HWND};

    pub type HDC = *mut c_void;
    pub type HPEN = *mut c_void;

    pub const SM_CXSCREEN: i32 = 0;
    pub const SM_CYSCREEN: i32 = 1;
    pub const WM_PAINT: u32 = 0x000F;
    pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
    pub const SS_LEFT: u32 = 0x0000;
    pub const SS_ENDELLIPSIS: u32 = 0x4000;
    pub const TRANSPARENT: i32 = 1;
    pub const PS_SOLID: i32 = 0;
    pub const DT_LEFT: u32 = 0x0000;
    pub const DT_CENTER: u32 = 0x0001;
    pub const DT_VCENTER: u32 = 0x0004;
    pub const DT_SINGLELINE: u32 = 0x0020;

    pub const ICC_PROGRESS_CLASS: u32 = 0x0000_0020;
    pub const ICC_STANDARD_CLASSES: u32 = 0x0000_4000;
    pub const PBS_SMOOTH: u32 = 0x01;
    pub const PBS_MARQUEE: u32 = 0x08;
    pub const PBM_SETRANGE32: u32 = 0x0406;
    pub const PBM_SETPOS: u32 = 0x0402;
    pub const PBM_SETMARQUEE: u32 = 0x040A;
    pub const GWL_STYLE: i32 = -16;

    pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RECT {
        pub left: i32,
        pub top: i32,
        pub right: i32,
        pub bottom: i32,
    }

    #[repr(C)]
    pub struct PAINTSTRUCT {
        pub hdc: HDC,
        pub fErase: BOOL,
        pub rcPaint: RECT,
        pub fRestore: BOOL,
        pub fIncUpdate: BOOL,
        pub rgbReserved: [u8; 32],
    }

    #[repr(C)]
    pub struct INITCOMMONCONTROLSEX {
        pub dwSize: u32,
        pub dwICC: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn GetSystemMetrics(nIndex: i32) -> i32;
        pub fn BeginPaint(hWnd: HWND, lpPaint: *mut PAINTSTRUCT) -> HDC;
        pub fn EndPaint(hWnd: HWND, lpPaint: *const PAINTSTRUCT) -> BOOL;
        pub fn FillRect(hDC: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
        pub fn InvalidateRect(hWnd: HWND, lpRect: *const RECT, bErase: BOOL) -> BOOL;
        pub fn SetWindowTextW(hWnd: HWND, lpString: *const u16) -> BOOL;
        pub fn DrawTextW(
            hdc: HDC,
            lpchText: *const u16,
            cchText: i32,
            lprc: *mut RECT,
            format: u32,
        ) -> i32;
        pub fn GetWindowLongPtrW(hWnd: HWND, nIndex: i32) -> isize;
        pub fn SetWindowLongPtrW(hWnd: HWND, nIndex: i32, dwNewLong: isize) -> isize;
    }

    #[link(name = "gdi32")]
    extern "system" {
        pub fn CreateSolidBrush(color: u32) -> HBRUSH;
        pub fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> HPEN;
        pub fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
        pub fn SetBkMode(hdc: HDC, mode: i32) -> i32;
        pub fn SetTextColor(hdc: HDC, color: u32) -> u32;
        pub fn RoundRect(
            hdc: HDC,
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
            width: i32,
            height: i32,
        ) -> BOOL;
    }

    #[link(name = "comctl32")]
    extern "system" {
        pub fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> BOOL;
    }
}

use builder_ffi::*;

// ============================================================================
// GUI State & Palette
// ============================================================================

const ID_USB_COMBO: usize = 101;
const ID_USB_REFRESH: usize = 102;
const ID_USB_PREPARE: usize = 103;
const ID_USB_UPDATE: usize = 104;
const ID_LOG_EDIT: usize = 105;
const ID_IMMUNIZE: usize = 106;
const ID_UNDO_IMMUNIZE: usize = 107;
const ID_CHECK_IMMUNIZE: usize = 108;
const ID_PROGRESS: usize = 109;
const ID_STATUS_LABEL: usize = 110;
const ID_HW_LABEL: usize = 111;

const WM_APP_LOG: u32 = WM_APP + 1;
const WM_APP_DONE: u32 = WM_APP + 2;

const COL_BG: u32 = rgb(243, 246, 250);
const COL_HEADER_BG: u32 = rgb(22, 27, 34);
const COL_ACCENT_BLUE: u32 = rgb(47, 129, 247);
const COL_CARD_BG: u32 = rgb(255, 255, 255);
const COL_CARD_BORDER: u32 = rgb(216, 222, 228);
const COL_TEXT_MUTED: u32 = rgb(101, 109, 118);
const COL_GREEN: u32 = rgb(26, 127, 55);
const COL_AMBER: u32 = rgb(191, 135, 0);
const COL_RED: u32 = rgb(207, 34, 46);
const COL_SLATE: u32 = rgb(110, 119, 129);

struct GuiState {
    hwnd_usb_combo: HWND,
    hwnd_log: HWND,
    hwnd_btn_usb: HWND,
    hwnd_btn_update: HWND,
    hwnd_btn_refresh: HWND,
    hwnd_btn_immunize: HWND,
    hwnd_btn_undo_immunize: HWND,
    hwnd_btn_check_immunize: HWND,
    hwnd_progress: HWND,
    hwnd_status: HWND,
    hwnd_hw_label: HWND,
    font_title: HFONT,
    font_sub: HFONT,
    font_normal: HFONT,
    font_bold: HFONT,
    font_metric: HFONT,
    font_mono: HFONT,
    brush_bg: HBRUSH,
    usb_disks: Vec<UsbDiskInfo>,
    selected_idx: Option<usize>,
    vaccine_status: ImmunizationStatus,
    integrity_ok: bool,
    integrity_badge: String,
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
    unsafe { SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1) };
}

fn set_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    unsafe { SetWindowTextW(hwnd, w.as_ptr()) };
}

fn append_log_ui(hwnd_log: HWND, line: &str) {
    let text = to_wide(&format!("{}\r\n", line));
    unsafe {
        SendMessageW(hwnd_log, EM_SETSEL, usize::MAX, isize::MAX);
        SendMessageW(hwnd_log, EM_REPLACESEL, 0, text.as_ptr() as LPARAM);
    }
}

fn invalidate_cards(hwnd: HWND) {
    let rc = RECT {
        left: 0,
        top: 68,
        right: 780,
        bottom: 132,
    };
    unsafe { InvalidateRect(hwnd, &rc, 1) };
}

fn set_progress_marquee(hwnd_pb: HWND, on: bool) {
    unsafe {
        let style = GetWindowLongPtrW(hwnd_pb, GWL_STYLE) as u32;
        if on {
            SetWindowLongPtrW(hwnd_pb, GWL_STYLE, (style | PBS_MARQUEE) as isize);
            SendMessageW(hwnd_pb, PBM_SETMARQUEE, 1, 30);
        } else {
            SendMessageW(hwnd_pb, PBM_SETMARQUEE, 0, 0);
            SetWindowLongPtrW(hwnd_pb, GWL_STYLE, (style & !PBS_MARQUEE) as isize);
        }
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

fn log_selected_device(hwnd: HWND) {
    with_ui(|st| {
        let sel = unsafe { SendMessageW(st.hwnd_usb_combo, CB_GETCURSEL, 0, 0) } as isize;
        if sel >= 1 && ((sel - 1) as usize) < st.usb_disks.len() {
            let idx = (sel - 1) as usize;
            st.selected_idx = Some(idx);
            let d = &st.usb_disks[idx];
            let serial = if d.serial_number.is_empty() {
                "<none>"
            } else {
                &d.serial_number
            };
            let vols = if d.mounted_volumes.is_empty() {
                "unmounted"
            } else {
                &d.mounted_volumes
            };
            set_text(
                st.hwnd_hw_label,
                &format!(
                    "Hardware Lock: Disk #{} | {} | {} GB | Bus={} | Serial={} | Volumes=[{}]",
                    d.number, d.friendly_name, d.size_gb, d.bus_type, serial, vols
                ),
            );
            for line in d.security_log_lines() {
                append_log_ui(st.hwnd_log, &line);
            }
        } else {
            st.selected_idx = None;
            set_text(
                st.hwnd_hw_label,
                "Hardware Lock: No USB selected (OS, internal & self-hosted drives excluded)",
            );
            append_log_ui(
                st.hwnd_log,
                "[SELECTED DEVICE] None (select a USB drive from the dropdown)",
            );
        }
    });
    invalidate_cards(hwnd);
}

fn refresh_usb_list(hwnd: HWND) {
    let result = usb::enumerate_usb_disks();
    with_ui(|st| {
        unsafe { SendMessageW(st.hwnd_usb_combo, CB_RESETCONTENT, 0, 0) };
        st.usb_disks.clear();
        st.selected_idx = None;
        set_text(
            st.hwnd_hw_label,
            "Hardware Lock: No USB selected (OS, internal & self-hosted drives excluded)",
        );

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
                unsafe { SendMessageW(st.hwnd_usb_combo, CB_SETCURSEL, 0, 0) };
                st.usb_disks = disks;
            }
            Err(e) => {
                append_log_ui(st.hwnd_log, &format!("[USB SCAN ERROR] {}", e));
            }
        }
    });
    invalidate_cards(hwnd);
}

fn set_busy(busy: bool) {
    with_ui(|st| {
        let enable = if busy { 0 } else { 1 };
        unsafe {
            EnableWindow(st.hwnd_btn_usb, enable);
            EnableWindow(st.hwnd_btn_update, enable);
            EnableWindow(st.hwnd_btn_refresh, enable);
            EnableWindow(st.hwnd_usb_combo, enable);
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
        st.vaccine_status = immunize::check_immunization_status();
        append_log_ui(st.hwnd_log, &st.vaccine_status.summary_line());
    });
    invalidate_cards(hwnd);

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
        st.vaccine_status = immunize::check_immunization_status();
        append_log_ui(st.hwnd_log, &st.vaccine_status.summary_line());
    });
    invalidate_cards(hwnd);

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

fn handle_check_immunize(hwnd: HWND) {
    let st_now = immunize::check_immunization_status();
    with_ui(|st| {
        st.vaccine_status = st_now.clone();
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
    invalidate_cards(hwnd);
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
    with_ui(|st| {
        set_progress_marquee(st.hwnd_progress, true);
        set_text(
            st.hwnd_status,
            if update_only {
                "Updating Dual-Boot BIOS + UEFI payloads (keeping ISOs)..."
            } else {
                "Hardware-locked partitioning, formatting & writing boot payloads..."
            },
        );
    });

    let args = Box::new(WorkerArgs {
        hwnd_raw: hwnd as usize,
        disk,
        update_only,
    });
    let raw = Box::into_raw(args) as *mut c_void;
    let th = unsafe { CreateThread(null(), 0, usb_worker_thread, raw, 0, null_mut()) };
    if th.is_null() {
        unsafe { drop(Box::from_raw(raw as *mut WorkerArgs)) };
        with_ui(|st| {
            set_progress_marquee(st.hwnd_progress, false);
            set_text(st.hwnd_status, "Failed to start worker thread.");
        });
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

// ============================================================================
// Custom Painting (Dark-Slate Header Banner + 3 Live Status Cards)
// ============================================================================

fn paint_window(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = unsafe { core::mem::zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };

    with_ui(|st| unsafe {
        // 1. Dark-Slate Top Header Banner (0..64) + Sapphire Accent Bar (64..67)
        let rc_hdr = RECT {
            left: 0,
            top: 0,
            right: 780,
            bottom: 64,
        };
        let br_hdr = CreateSolidBrush(COL_HEADER_BG);
        FillRect(hdc, &rc_hdr, br_hdr);
        DeleteObject(br_hdr);

        let rc_acc = RECT {
            left: 0,
            top: 64,
            right: 780,
            bottom: 67,
        };
        let br_acc = CreateSolidBrush(COL_ACCENT_BLUE);
        FillRect(hdc, &rc_acc, br_acc);
        DeleteObject(br_acc);

        SetBkMode(hdc, TRANSPARENT);
        let old_font = SelectObject(hdc, st.font_title);
        SetTextColor(hdc, rgb(255, 255, 255));
        let mut rc_t = RECT {
            left: 20,
            top: 10,
            right: 560,
            bottom: 36,
        };
        let t_w = to_wide("WinRestore USB Builder");
        DrawTextW(hdc, t_w.as_ptr(), -1, &mut rc_t, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, st.font_sub);
        SetTextColor(hdc, rgb(158, 172, 188));
        let mut rc_s = RECT {
            left: 20,
            top: 38,
            right: 560,
            bottom: 58,
        };
        let s_w = to_wide(
            "Dual-Boot Legacy BIOS + UEFI Secure Boot (Shim 16.1 / MOK) Creator  |  Win7-11 Native",
        );
        DrawTextW(hdc, s_w.as_ptr(), -1, &mut rc_s, DT_LEFT | DT_SINGLELINE);

        // Integrity Badge Pill
        let pill_col = if st.integrity_ok { COL_GREEN } else { COL_RED };
        let br_pill = CreateSolidBrush(pill_col);
        let pen_pill = CreatePen(PS_SOLID, 1, pill_col);
        let ob = SelectObject(hdc, br_pill);
        let op = SelectObject(hdc, pen_pill);
        RoundRect(hdc, 566, 18, 728, 46, 10, 10);
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(br_pill);
        DeleteObject(pen_pill);

        SelectObject(hdc, st.font_bold);
        SetTextColor(hdc, rgb(255, 255, 255));
        let mut rc_p = RECT {
            left: 566,
            top: 18,
            right: 728,
            bottom: 46,
        };
        let p_w = to_wide(&st.integrity_badge);
        DrawTextW(
            hdc,
            p_w.as_ptr(),
            -1,
            &mut rc_p,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        // 2. Three Live Status Cards (y = 76..126)
        let (usb_col, usb_val) = match st.selected_idx.and_then(|i| st.usb_disks.get(i)) {
            Some(d) => (COL_GREEN, format!("Disk #{} ({} GB)", d.number, d.size_gb)),
            None => (
                COL_SLATE,
                if st.usb_disks.is_empty() {
                    String::from("No USB Found")
                } else {
                    format!("{} USB Ready", st.usb_disks.len())
                },
            ),
        };

        let (vax_col, vax_val) = if st.vaccine_status.live_symsrv_file_present {
            (COL_RED, String::from("LIVE DROP!"))
        } else if st.vaccine_status.active_layers() == 2 {
            (COL_GREEN, String::from("ACTIVE (2/2)"))
        } else if st.vaccine_status.active_layers() == 1 {
            (COL_AMBER, String::from("PARTIAL (1/2)"))
        } else {
            (COL_SLATE, String::from("NOT INSTALLED"))
        };

        let cards: [(&str, String, u32); 3] = [
            ("BOOT PAYLOADS", String::from("BIOS + UEFI MOK"), COL_ACCENT_BLUE),
            ("TARGET USB DRIVE", usb_val, usb_col),
            ("LOCAL PC VACCINE", vax_val, vax_col),
        ];

        let card_w = 228;
        let gap = 13;
        let start_x = 18;
        let br_card = CreateSolidBrush(COL_CARD_BG);
        let pen_border = CreatePen(PS_SOLID, 1, COL_CARD_BORDER);

        for (i, (label, val, accent)) in cards.iter().enumerate() {
            let x = start_x + (i as i32) * (card_w + gap);
            let y = 76;
            let h = 48;

            let obc = SelectObject(hdc, br_card);
            let opc = SelectObject(hdc, pen_border);
            RoundRect(hdc, x, y, x + card_w, y + h, 8, 8);
            SelectObject(hdc, obc);
            SelectObject(hdc, opc);

            let rc_bar = RECT {
                left: x + 1,
                top: y + 1,
                right: x + 6,
                bottom: y + h - 1,
            };
            let br_a = CreateSolidBrush(*accent);
            FillRect(hdc, &rc_bar, br_a);
            DeleteObject(br_a);

            SelectObject(hdc, st.font_sub);
            SetTextColor(hdc, COL_TEXT_MUTED);
            let mut rc_l = RECT {
                left: x + 15,
                top: y + 6,
                right: x + card_w - 8,
                bottom: y + 22,
            };
            let lw = to_wide(label);
            DrawTextW(hdc, lw.as_ptr(), -1, &mut rc_l, DT_LEFT | DT_SINGLELINE);

            SelectObject(hdc, st.font_metric);
            SetTextColor(hdc, *accent);
            let mut rc_v = RECT {
                left: x + 15,
                top: y + 22,
                right: x + card_w - 8,
                bottom: y + h - 4,
            };
            let vw = to_wide(val);
            DrawTextW(hdc, vw.as_ptr(), -1, &mut rc_v, DT_LEFT | DT_SINGLELINE);
        }

        DeleteObject(br_card);
        DeleteObject(pen_border);
        SelectObject(hdc, old_font);
    });

    unsafe { EndPaint(hwnd, &ps) };
}

// ============================================================================
// Main Window Procedure
// ============================================================================

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let segoe = to_wide("Segoe UI");
            let font_title = CreateFontW(
                -22, 0, 0, 0, 700, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_sub = CreateFontW(
                -11, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_normal = CreateFontW(
                -14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_bold = CreateFontW(
                -14, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_metric = CreateFontW(
                -17, 0, 0, 0, 700, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let mono = to_wide("Consolas");
            let font_mono = CreateFontW(
                -12, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, mono.as_ptr(),
            );

            // Section 1: USB Recovery Drive Setup (y = 134..280)
            create_control(
                hwnd,
                "BUTTON",
                "USB Recovery Drive Setup (7-Layer Hardware-Locked | Dual-Boot BIOS + UEFI)",
                BS_GROUPBOX,
                18, 134, 710, 148, 0, font_bold,
            );
            let hwnd_usb_combo = create_control(
                hwnd,
                "COMBOBOX",
                "",
                CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL,
                30, 160, 566, 220, ID_USB_COMBO, font_normal,
            );
            let hwnd_btn_refresh = create_control(
                hwnd,
                "BUTTON",
                "Refresh USB",
                BS_PUSHBUTTON | WS_TABSTOP,
                606, 159, 108, 27, ID_USB_REFRESH, font_normal,
            );
            let hwnd_hw_label = create_control(
                hwnd,
                "STATIC",
                "Hardware Lock: No USB selected (OS, internal & self-hosted drives excluded)",
                SS_LEFT | SS_ENDELLIPSIS,
                32, 193, 682, 18, ID_HW_LABEL, font_sub,
            );
            let hwnd_btn_usb = create_control(
                hwnd,
                "BUTTON",
                "Prepare New USB (Format)",
                BS_PUSHBUTTON | WS_TABSTOP,
                30, 218, 204, 34, ID_USB_PREPARE, font_bold,
            );
            let hwnd_btn_update = create_control(
                hwnd,
                "BUTTON",
                "Update Boot Files (Keep ISOs)",
                BS_PUSHBUTTON | WS_TABSTOP,
                244, 218, 222, 34, ID_USB_UPDATE, font_bold,
            );
            let hwnd_progress = create_control(
                hwnd,
                "msctls_progress32",
                "",
                PBS_SMOOTH,
                478, 219, 236, 14, ID_PROGRESS, font_normal,
            );
            let hwnd_status = create_control(
                hwnd,
                "STATIC",
                "Ready — copy *.iso files to WINISOS after setup.",
                SS_LEFT | SS_ENDELLIPSIS,
                478, 237, 236, 18, ID_STATUS_LABEL, font_sub,
            );
            create_control(
                hwnd,
                "STATIC",
                "Tip: Format defaults to No until you confirm exact disk serial & UniqueId.",
                SS_LEFT,
                32, 258, 682, 16, 0, font_sub,
            );

            // Section 2: Built-In 2-Layer Surgical Floxif Vaccine (y = 290..356)
            create_control(
                hwnd,
                "BUTTON",
                "Built-In Floxif 2-Layer Surgical Vaccine (Win7-11 | Zero Background Process)",
                BS_GROUPBOX,
                18, 290, 710, 68, 0, font_bold,
            );
            let hwnd_btn_immunize = create_control(
                hwnd,
                "BUTTON",
                "Immunize This PC",
                BS_PUSHBUTTON | WS_TABSTOP,
                30, 316, 168, 32, ID_IMMUNIZE, font_bold,
            );
            let hwnd_btn_undo_immunize = create_control(
                hwnd,
                "BUTTON",
                "Undo Immunization",
                BS_PUSHBUTTON | WS_TABSTOP,
                208, 316, 164, 32, ID_UNDO_IMMUNIZE, font_normal,
            );
            let hwnd_btn_check_immunize = create_control(
                hwnd,
                "BUTTON",
                "Check Patch Status",
                BS_PUSHBUTTON | WS_TABSTOP,
                382, 316, 154, 32, ID_CHECK_IMMUNIZE, font_normal,
            );
            create_control(
                hwnd,
                "STATIC",
                "0% CPU/RAM | Signed drivers kept",
                SS_LEFT,
                548, 325, 170, 18, 0, font_sub,
            );

            // Section 3: Security & Debug Console (y = 366..548)
            create_control(
                hwnd,
                "BUTTON",
                "Security & Debug Console (Hardware Fingerprint & Verification Log)",
                BS_GROUPBOX,
                18, 366, 710, 182, 0, font_bold,
            );
            let hwnd_log = create_control(
                hwnd,
                "EDIT",
                "",
                WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY,
                30, 390, 686, 146, ID_LOG_EDIT, font_mono,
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
                st.hwnd_progress = hwnd_progress;
                st.hwnd_status = hwnd_status;
                st.hwnd_hw_label = hwnd_hw_label;
                st.font_title = font_title;
                st.font_sub = font_sub;
                st.font_normal = font_normal;
                st.font_bold = font_bold;
                st.font_metric = font_metric;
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
            with_ui(|st| {
                append_log_ui(st.hwnd_log, &st.vaccine_status.summary_line());
            });
            refresh_usb_list(hwnd);
            0
        }
        WM_PAINT => {
            paint_window(hwnd);
            0
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wparam as HDC;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COL_TEXT_MUTED);
            with_ui(|st| st.brush_bg as LRESULT)
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let notify_code = ((wparam >> 16) & 0xFFFF) as u32;
            match id {
                ID_USB_COMBO if notify_code == CBN_SELCHANGE => log_selected_device(hwnd),
                ID_USB_REFRESH => refresh_usb_list(hwnd),
                ID_USB_PREPARE => start_usb_action(hwnd, false),
                ID_USB_UPDATE => start_usb_action(hwnd, true),
                ID_IMMUNIZE => handle_immunize(hwnd),
                ID_UNDO_IMMUNIZE => handle_undo_immunize(hwnd),
                ID_CHECK_IMMUNIZE => handle_check_immunize(hwnd),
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
                set_progress_marquee(st.hwnd_progress, false);
                SendMessageW(st.hwnd_progress, PBM_SETRANGE32, 0, 100);
                SendMessageW(st.hwnd_progress, PBM_SETPOS, if wparam == 1 { 100 } else { 0 }, 0);
                set_text(
                    st.hwnd_status,
                    if wparam == 1 {
                        "Done — USB verified & ready!"
                    } else {
                        "Failed — see Debug Console below."
                    },
                );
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
                for obj in [
                    st.font_title,
                    st.font_sub,
                    st.font_normal,
                    st.font_bold,
                    st.font_metric,
                    st.font_mono,
                    st.brush_bg,
                ] {
                    if !obj.is_null() {
                        DeleteObject(obj);
                    }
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
        let icc = INITCOMMONCONTROLSEX {
            dwSize: core::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
        *SHARED_LOG.0.get() = Some(WinMutex::new(Vec::new()));
        *SHARED_DRIVE.0.get() = Some(WinMutex::new(None));
    }

    // Run startup self-integrity check BEFORE opening the main window!
    let status = verify_self_and_embedded_efi(EMBEDDED_EFI_BYTES, &EMBEDDED_EFI_SHA256);
    let (integrity_ok, integrity_badge, summary) = match status {
        IntegrityStatus::Verified {
            exe_sha256,
            efi_sha256,
        } => (
            true,
            String::from("SELF-CHECK: CLEAN"),
            format!(
                "[OK] Self-integrity CLEAN (EXE {}... | EFI {}...)",
                &exe_sha256[..16],
                &efi_sha256[..16]
            ),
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
            (
                true,
                String::from("DEV BUILD"),
                format!("[WARN] Unsealed build: {}", reason),
            )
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
            (
                false,
                String::from("INTEGRITY ALERT"),
                format!("[CRITICAL WARNING] INTEGRITY CHECK FAILED: {}", reason),
            )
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
        let brush_bg = CreateSolidBrush(COL_BG);
        *UI_STATE.0.get() = Some(GuiState {
            hwnd_usb_combo: null_mut(),
            hwnd_log: null_mut(),
            hwnd_btn_usb: null_mut(),
            hwnd_btn_update: null_mut(),
            hwnd_btn_refresh: null_mut(),
            hwnd_btn_immunize: null_mut(),
            hwnd_btn_undo_immunize: null_mut(),
            hwnd_btn_check_immunize: null_mut(),
            hwnd_progress: null_mut(),
            hwnd_status: null_mut(),
            hwnd_hw_label: null_mut(),
            font_title: null_mut(),
            font_sub: null_mut(),
            font_normal: null_mut(),
            font_bold: null_mut(),
            font_metric: null_mut(),
            font_mono: null_mut(),
            brush_bg,
            usb_disks: Vec::new(),
            selected_idx: None,
            vaccine_status: immunize::check_immunization_status(),
            integrity_ok,
            integrity_badge,
            integrity_summary: summary,
        });

        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide("WinRestoreUsbBuilderWnd");
        let title = to_wide("WinRestore USB Builder — Dual-Boot Recovery & Vaccine (Win7-11)");

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: LoadIconW(hinstance, 1 as *const u16),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: brush_bg,
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let win_w = 762;
        let win_h = 602;
        let scr_w = GetSystemMetrics(SM_CXSCREEN);
        let scr_h = GetSystemMetrics(SM_CYSCREEN);
        let x = ((scr_w - win_w) / 2).max(0);
        let y = ((scr_h - win_h) / 2).max(0);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            x,
            y,
            win_w,
            win_h,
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
