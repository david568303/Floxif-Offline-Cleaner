//! `Floxif-Vaccine.exe` — Polished Standalone **Windows 7 SP1 – Windows 11** Native GUI
//! 2-Layer Surgical Immunization Patch against `Win32/Floxif.H` (`FloodFix.7` / `Pioneer`).
//!
//! - Pure `#![no_std]` Win32 GUI (`subsystem 6.01`, zero CRT, ComCtl32 v6 Visual Styles)
//! - Works on **clean PCs** (preventive patch) AND **already-infected PCs** (neutralizes active
//!   `symsrv.dll`, schedules delete-on-reboot, locks `symsrv.dll\` immediately to halt spreading)
//! - Zero background process, zero global SRP/AutoPlay hooks, preserves signed drivers (e.g. NVIDIA Optimus)
//! - Startup PE SHA-256 self-integrity check + UAC `requireAdministrator` manifest
//! - Optional 1-shot CLI flags: `--apply [--silent]` | `--undo [--silent]`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr::{null, null_mut};

use media_builder::immunize::{self, ImmunizationStatus};
use media_builder::integrity::{verify_self_only, IntegrityStatus};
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
    let title = to_wide("Floxif-Vaccine Fatal Error");
    let msg = to_wide("An unexpected internal error occurred. Please restart Floxif-Vaccine.");
    unsafe {
        MessageBoxW(null_mut(), msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
        ExitProcess(1);
    }
}

// ============================================================================
// Extra Win7+ Standard Win32 FFI (ComCtl32 v6 + GDI Painting)
// ============================================================================

#[allow(non_snake_case, non_camel_case_types)]
mod vax_ffi {
    use core::ffi::c_void;
    use media_builder::win32_rt::{BOOL, HBRUSH, HGDIOBJ, HWND};

    pub type HDC = *mut c_void;
    pub type HPEN = *mut c_void;

    pub const SM_CXSCREEN: i32 = 0;
    pub const SM_CYSCREEN: i32 = 1;
    pub const WM_PAINT: u32 = 0x000F;
    pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
    pub const SS_LEFT: u32 = 0x0000;
    pub const TRANSPARENT: i32 = 1;
    pub const PS_SOLID: i32 = 0;
    pub const DT_LEFT: u32 = 0x0000;
    pub const DT_CENTER: u32 = 0x0001;
    pub const DT_VCENTER: u32 = 0x0004;
    pub const DT_SINGLELINE: u32 = 0x0020;
    pub const DT_WORDBREAK: u32 = 0x0010;
    pub const ICC_STANDARD_CLASSES: u32 = 0x0000_4000;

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
        pub fn DrawTextW(
            hdc: HDC,
            lpchText: *const u16,
            cchText: i32,
            lprc: *mut RECT,
            format: u32,
        ) -> i32;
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

use vax_ffi::*;

// ============================================================================
// Polished Standalone Vaccine GUI
// ============================================================================

const ID_APPLY: usize = 201;
const ID_UNDO: usize = 202;
const ID_CHECK: usize = 203;
const ID_LOG: usize = 204;

const COL_BG: u32 = rgb(243, 246, 250);
const COL_HEADER_BG: u32 = rgb(22, 27, 34);
const COL_ACCENT_RED: u32 = rgb(248, 81, 73);
const COL_CARD_BG: u32 = rgb(255, 255, 255);
const COL_CARD_BORDER: u32 = rgb(216, 222, 228);
const COL_TEXT_DARK: u32 = rgb(31, 35, 40);
const COL_TEXT_MUTED: u32 = rgb(101, 109, 118);
const COL_GREEN: u32 = rgb(26, 127, 55);
const COL_AMBER: u32 = rgb(191, 135, 0);
const COL_RED: u32 = rgb(207, 34, 46);
const COL_SLATE: u32 = rgb(110, 119, 129);

struct VaccineUi {
    hwnd_log: HWND,
    font_title: HFONT,
    font_sub: HFONT,
    font_bold: HFONT,
    font_normal: HFONT,
    font_status: HFONT,
    font_mono: HFONT,
    brush_bg: HBRUSH,
    status: ImmunizationStatus,
    integrity_ok: bool,
    integrity_badge: String,
    integrity_summary: String,
}

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static UI_STATE: SyncCell<Option<VaccineUi>> = SyncCell(UnsafeCell::new(None));

fn with_ui<R>(f: impl FnOnce(&mut VaccineUi) -> R) -> R {
    unsafe { f((*UI_STATE.0.get()).as_mut().unwrap()) }
}

fn show_msg(parent: HWND, title: &str, body: &str, flags: u32) -> i32 {
    let t = to_wide(title);
    let b = to_wide(body);
    unsafe { MessageBoxW(parent, b.as_ptr(), t.as_ptr(), flags) }
}

fn append_log(hwnd_log: HWND, line: &str) {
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
    unsafe { SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1) };
    hwnd
}

fn refresh_status_ui(hwnd: HWND, write_log: bool) {
    let st_now = immunize::check_immunization_status();
    with_ui(|ui| {
        ui.status = st_now.clone();
        if write_log {
            append_log(ui.hwnd_log, &st_now.summary_line());
            append_log(
                ui.hwnd_log,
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
            append_log(
                ui.hwnd_log,
                &format!(
                    "  Layer 2 (Signed AppInit_DLLs) : {}",
                    if st_now.appinit_signed_only { "ACTIVE" } else { "inactive" }
                ),
            );
        }
    });
    let rc = RECT {
        left: 0,
        top: 68,
        right: 720,
        bottom: 235,
    };
    unsafe { InvalidateRect(hwnd, &rc, 1) };
}

fn handle_apply(hwnd: HWND) {
    let confirm = "Install the 2-Layer Surgical Win32/Floxif.H Vaccine on this PC?\n\n\
         Runs ONCE (0% CPU/RAM, no background process, preserves signed drivers):\n\
         1. Locks immutable 'Common Files\\System\\symsrv.dll\\' vaccine folders\n\
            (if a live unsigned Floxif symsrv.dll is already present, neutralizes it\n\
            & schedules deletion on reboot to halt spreading immediately!)\n\
         2. Sets RequireSignedAppInit_DLLs = 1 (64-bit & 32-bit) and strips only\n\
            any malicious symsrv.dll entry while keeping signed drivers intact.\n\n\
         Reversible anytime via 'Remove Vaccine'. Proceed?";
    if show_msg(
        hwnd,
        "Install Floxif Surgical Vaccine",
        confirm,
        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON1,
    ) != IDYES
    {
        return;
    }

    let mut logs: Vec<String> = Vec::new();
    let res = immunize::apply_floxif_immunization(|line| logs.push(String::from(line)));
    with_ui(|ui| {
        for line in &logs {
            append_log(ui.hwnd_log, line);
        }
    });
    refresh_status_ui(hwnd, true);

    match res {
        Ok(rep) => {
            if rep.neutralized_active_drops > 0 {
                show_msg(
                    hwnd,
                    "Active Floxif Neutralized & Vaccine Installed",
                    "Active Floxif symsrv.dll was neutralized (scheduled for deletion on reboot)\n\
                     and the 2-layer surgical vaccine is now LOCKED in place to stop spreading!\n\n\
                     NEXT STEP: Reboot, then run Floxif-Scanner.exe or the offline WinRestore USB\n\
                     to clean any already-infected .exe files.",
                    MB_OK | MB_ICONWARNING,
                );
            } else {
                show_msg(
                    hwnd,
                    "PC Immunized",
                    "2-Layer Surgical Win32/Floxif.H Vaccine installed (2/2 layers active)!\n\n\
                     - Zero background process / zero performance impact\n\
                     - Normal apps and signed drivers run completely untouched\n\
                     - Survives reboots permanently (reversible via 'Remove Vaccine')",
                    MB_OK | MB_ICONINFORMATION,
                );
            }
        }
        Err(e) => {
            with_ui(|ui| append_log(ui.hwnd_log, &format!("[ERROR] {}", e)));
            show_msg(hwnd, "Vaccine Error", &e, MB_OK | MB_ICONERROR);
        }
    }
}

fn handle_undo(hwnd: HWND) {
    let confirm = "Remove the 2-Layer Surgical Floxif Vaccine from this PC?\n\n\
         This unlocks and deletes the 'symsrv.dll\\' vaccine directories and resets\n\
         RequireSignedAppInit_DLLs = 0.\n\n\
         Proceed?";
    if show_msg(
        hwnd,
        "Remove Floxif Vaccine",
        confirm,
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
    ) != IDYES
    {
        return;
    }

    let mut logs: Vec<String> = Vec::new();
    let res = immunize::remove_floxif_immunization(|line| logs.push(String::from(line)));
    with_ui(|ui| {
        for line in &logs {
            append_log(ui.hwnd_log, line);
        }
    });
    refresh_status_ui(hwnd, true);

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
            with_ui(|ui| append_log(ui.hwnd_log, &format!("[ERROR] {}", e)));
            show_msg(hwnd, "Remove Failed", &e, MB_OK | MB_ICONERROR);
        }
    }
}

// ============================================================================
// Custom Painting (Dark-Slate Header Banner + Live Protection & Layer Cards)
// ============================================================================

fn paint_window(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = unsafe { core::mem::zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };

    with_ui(|ui| unsafe {
        // 1. Dark-Slate Top Header Banner (0..64) + Crimson Vaccine Accent Bar (64..67)
        let rc_hdr = RECT {
            left: 0,
            top: 0,
            right: 720,
            bottom: 64,
        };
        let br_hdr = CreateSolidBrush(COL_HEADER_BG);
        FillRect(hdc, &rc_hdr, br_hdr);
        DeleteObject(br_hdr);

        let rc_acc = RECT {
            left: 0,
            top: 64,
            right: 720,
            bottom: 67,
        };
        let br_acc = CreateSolidBrush(COL_ACCENT_RED);
        FillRect(hdc, &rc_acc, br_acc);
        DeleteObject(br_acc);

        SetBkMode(hdc, TRANSPARENT);
        let old_font = SelectObject(hdc, ui.font_title);
        SetTextColor(hdc, rgb(255, 255, 255));
        let mut rc_t = RECT {
            left: 20,
            top: 10,
            right: 510,
            bottom: 36,
        };
        let t_w = to_wide("Floxif Surgical Vaccine");
        DrawTextW(hdc, t_w.as_ptr(), -1, &mut rc_t, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, ui.font_sub);
        SetTextColor(hdc, rgb(158, 172, 188));
        let mut rc_s = RECT {
            left: 20,
            top: 38,
            right: 510,
            bottom: 58,
        };
        let s_w = to_wide(
            "2-Layer Permanent Win32/Floxif.H (FloodFix / Pioneer) Immunization  |  Win7-11 Native",
        );
        DrawTextW(hdc, s_w.as_ptr(), -1, &mut rc_s, DT_LEFT | DT_SINGLELINE);

        // Integrity Pill on right of banner
        let pill_col = if ui.integrity_ok { COL_GREEN } else { COL_RED };
        let br_pill = CreateSolidBrush(pill_col);
        let pen_pill = CreatePen(PS_SOLID, 1, pill_col);
        let ob = SelectObject(hdc, br_pill);
        let op = SelectObject(hdc, pen_pill);
        RoundRect(hdc, 514, 18, 668, 46, 10, 10);
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(br_pill);
        DeleteObject(pen_pill);

        SelectObject(hdc, ui.font_bold);
        SetTextColor(hdc, rgb(255, 255, 255));
        let mut rc_p = RECT {
            left: 514,
            top: 18,
            right: 668,
            bottom: 46,
        };
        let p_w = to_wide(&ui.integrity_badge);
        DrawTextW(
            hdc,
            p_w.as_ptr(),
            -1,
            &mut rc_p,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        // 2. Overall Protection Status Banner Card (y = 78..126)
        let br_card = CreateSolidBrush(COL_CARD_BG);
        let pen_border = CreatePen(PS_SOLID, 1, COL_CARD_BORDER);

        let (banner_col, banner_title, banner_sub, pill_txt) = if ui.status.live_symsrv_file_present {
            (
                COL_RED,
                "ACTIVE FLOXIF SYMSRV.DLL FILE DETECTED!",
                "Click 'Install Vaccine' now to neutralize the live drop & halt spreading immediately.",
                "ALERT",
            )
        } else if ui.status.active_layers() == 2 {
            (
                COL_GREEN,
                "SYSTEM IMMUNIZED — 2/2 SURGICAL LAYERS ACTIVE",
                "Permanent kernel-level protection active. Zero background process; signed drivers preserved.",
                "PROTECTED",
            )
        } else if ui.status.active_layers() == 1 {
            (
                COL_AMBER,
                "PARTIAL PROTECTION — 1/2 LAYERS ACTIVE",
                "Click 'Install Vaccine' to complete both surgical protection layers.",
                "PARTIAL",
            )
        } else {
            (
                COL_SLATE,
                "NOT IMMUNIZED — 0/2 LAYERS ACTIVE",
                "Safe on clean PCs (preventive) and already-infected PCs (stops symsrv.dll spreading).",
                "UNPATCHED",
            )
        };

        let ob2 = SelectObject(hdc, br_card);
        let op2 = SelectObject(hdc, pen_border);
        RoundRect(hdc, 18, 78, 668, 128, 8, 8);
        SelectObject(hdc, ob2);
        SelectObject(hdc, op2);

        let rc_bar = RECT {
            left: 19,
            top: 79,
            right: 26,
            bottom: 127,
        };
        let br_b = CreateSolidBrush(banner_col);
        FillRect(hdc, &rc_bar, br_b);

        // Status pill on right of status card
        let pen_b = CreatePen(PS_SOLID, 1, banner_col);
        let ob3 = SelectObject(hdc, br_b);
        let op3 = SelectObject(hdc, pen_b);
        RoundRect(hdc, 560, 91, 654, 115, 8, 8);
        SelectObject(hdc, ob3);
        SelectObject(hdc, op3);
        DeleteObject(br_b);
        DeleteObject(pen_b);

        SelectObject(hdc, ui.font_sub);
        SetTextColor(hdc, rgb(255, 255, 255));
        let mut rc_sp = RECT {
            left: 560,
            top: 91,
            right: 654,
            bottom: 115,
        };
        let sp_w = to_wide(pill_txt);
        DrawTextW(
            hdc,
            sp_w.as_ptr(),
            -1,
            &mut rc_sp,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        SelectObject(hdc, ui.font_bold);
        SetTextColor(hdc, banner_col);
        let mut rc_bt = RECT {
            left: 36,
            top: 84,
            right: 552,
            bottom: 104,
        };
        let bt_w = to_wide(banner_title);
        DrawTextW(hdc, bt_w.as_ptr(), -1, &mut rc_bt, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, ui.font_sub);
        SetTextColor(hdc, COL_TEXT_MUTED);
        let mut rc_bs = RECT {
            left: 36,
            top: 105,
            right: 552,
            bottom: 123,
        };
        let bs_w = to_wide(banner_sub);
        DrawTextW(hdc, bs_w.as_ptr(), -1, &mut rc_bs, DT_LEFT | DT_SINGLELINE);

        // 3. Two Side-by-Side Layer Detail Cards (y = 138..226)
        let (l1_col, l1_state) = if ui.status.live_symsrv_file_present {
            (COL_RED, "LIVE DROP FOUND")
        } else if ui.status.dir_vaccine_ok {
            (COL_GREEN, "ACTIVE")
        } else {
            (COL_SLATE, "INACTIVE")
        };
        let (l2_col, l2_state) = if ui.status.appinit_signed_only {
            (COL_GREEN, "ACTIVE")
        } else {
            (COL_SLATE, "INACTIVE")
        };

        let layers = [
            (
                18,
                "LAYER 1  |  NTFS DIRECTORY LOCK",
                l1_state,
                l1_col,
                "Locks Common Files\\System\\symsrv.dll\\ (64-bit & x86) so Floxif can never drop or load FloodFix.",
            ),
            (
                348,
                "LAYER 2  |  SIGNED APPINIT_DLLS",
                l2_state,
                l2_col,
                "Sets RequireSignedAppInit_DLLs = 1 (64-bit & 32-bit); strips symsrv while preserving signed drivers.",
            ),
        ];

        for (x, hdr_txt, st_txt, col, desc) in layers {
            let w = 320;
            let y = 138;
            let h = 88;

            let obc = SelectObject(hdc, br_card);
            let opc = SelectObject(hdc, pen_border);
            RoundRect(hdc, x, y, x + w, y + h, 8, 8);
            SelectObject(hdc, obc);
            SelectObject(hdc, opc);

            let rc_lb = RECT {
                left: x + 1,
                top: y + 1,
                right: x + 6,
                bottom: y + h - 1,
            };
            let br_l = CreateSolidBrush(col);
            FillRect(hdc, &rc_lb, br_l);
            DeleteObject(br_l);

            SelectObject(hdc, ui.font_sub);
            SetTextColor(hdc, COL_TEXT_MUTED);
            let mut rc_lh = RECT {
                left: x + 16,
                top: y + 8,
                right: x + w - 12,
                bottom: y + 24,
            };
            let lh_w = to_wide(hdr_txt);
            DrawTextW(hdc, lh_w.as_ptr(), -1, &mut rc_lh, DT_LEFT | DT_SINGLELINE);

            SelectObject(hdc, ui.font_status);
            SetTextColor(hdc, col);
            let mut rc_ls = RECT {
                left: x + 16,
                top: y + 24,
                right: x + w - 12,
                bottom: y + 48,
            };
            let ls_w = to_wide(st_txt);
            DrawTextW(hdc, ls_w.as_ptr(), -1, &mut rc_ls, DT_LEFT | DT_SINGLELINE);

            SelectObject(hdc, ui.font_sub);
            SetTextColor(hdc, COL_TEXT_DARK);
            let mut rc_ld = RECT {
                left: x + 16,
                top: y + 50,
                right: x + w - 12,
                bottom: y + h - 6,
            };
            let ld_w = to_wide(desc);
            DrawTextW(hdc, ld_w.as_ptr(), -1, &mut rc_ld, DT_LEFT | DT_WORDBREAK);
        }

        DeleteObject(br_card);
        DeleteObject(pen_border);
        SelectObject(hdc, old_font);
    });

    unsafe { EndPaint(hwnd, &ps) };
}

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
            let font_bold = CreateFontW(
                -14, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_normal = CreateFontW(
                -14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_status = CreateFontW(
                -18, 0, 0, 0, 700, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let mono = to_wide("Consolas");
            let font_mono = CreateFontW(
                -12, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, mono.as_ptr(),
            );

            // Action Buttons Bar (y = 238..272)
            create_control(
                hwnd,
                "BUTTON",
                "Install Vaccine",
                BS_PUSHBUTTON | WS_TABSTOP,
                18, 238, 152, 34, ID_APPLY, font_bold,
            );
            create_control(
                hwnd,
                "BUTTON",
                "Remove Vaccine",
                BS_PUSHBUTTON | WS_TABSTOP,
                180, 238, 148, 34, ID_UNDO, font_normal,
            );
            create_control(
                hwnd,
                "BUTTON",
                "Refresh Status",
                BS_PUSHBUTTON | WS_TABSTOP,
                338, 238, 126, 34, ID_CHECK, font_normal,
            );
            create_control(
                hwnd,
                "STATIC",
                "0% CPU/RAM  |  Reversible anytime",
                SS_LEFT,
                478, 248, 192, 18, 0, font_sub,
            );

            // Activity & Verification Log (y = 284..424)
            let hwnd_log = create_control(
                hwnd,
                "EDIT",
                "",
                WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY,
                18, 284, 650, 140, ID_LOG, font_mono,
            );

            let integrity_msg = with_ui(|ui| {
                ui.hwnd_log = hwnd_log;
                ui.font_title = font_title;
                ui.font_sub = font_sub;
                ui.font_bold = font_bold;
                ui.font_normal = font_normal;
                ui.font_status = font_status;
                ui.font_mono = font_mono;
                ui.integrity_summary.clone()
            });

            append_log(hwnd_log, &integrity_msg);
            refresh_status_ui(hwnd, true);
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
            with_ui(|ui| ui.brush_bg as LRESULT)
        }
        WM_COMMAND => {
            match wparam & 0xFFFF {
                ID_APPLY => handle_apply(hwnd),
                ID_UNDO => handle_undo(hwnd),
                ID_CHECK => refresh_status_ui(hwnd, true),
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            with_ui(|ui| {
                for obj in [
                    ui.font_title,
                    ui.font_sub,
                    ui.font_bold,
                    ui.font_normal,
                    ui.font_status,
                    ui.font_mono,
                    ui.brush_bg,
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
            dwICC: ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
    }

    let status = verify_self_only();
    let (integrity_ok, integrity_badge, integrity_summary) = match status {
        IntegrityStatus::Verified { exe_sha256, .. } => (
            true,
            String::from("SELF-CHECK: CLEAN"),
            format!("[OK] Self-integrity CLEAN (EXE {}...)", &exe_sha256[..16]),
        ),
        IntegrityStatus::UnsealedBuild { reason } => (
            true,
            String::from("DEV BUILD"),
            format!("[WARN] Unsealed build: {}", reason),
        ),
        IntegrityStatus::Tampered { reason } => {
            let alert = format!(
                "SECURITY ALERT — POSSIBLE TAMPERING!\n\n{}\n\nExit immediately? (Recommended: YES)",
                reason
            );
            if show_msg(
                null_mut(),
                "Floxif-Vaccine — INTEGRITY CHECK FAILED",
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

    // Optional 1-shot CLI: `Floxif-Vaccine.exe --apply [--silent]` | `--undo [--silent]`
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
        if cmd_lower.contains("--undo") || cmd_lower.contains("--remove") {
            match immunize::remove_floxif_immunization(|_| {}) {
                Ok(()) => {
                    if !silent {
                        show_msg(
                            null_mut(),
                            "Floxif-Vaccine — Removed",
                            "2-Layer Surgical Floxif Vaccine cleanly removed.",
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    unsafe { ExitProcess(0) };
                }
                Err(e) => {
                    if !silent {
                        show_msg(null_mut(), "Floxif-Vaccine — Error", &e, MB_OK | MB_ICONERROR);
                    }
                    unsafe { ExitProcess(1) };
                }
            }
        } else if cmd_lower.contains("--apply") || cmd_lower.contains("--immunize") {
            match immunize::apply_floxif_immunization(|_| {}) {
                Ok(rep) => {
                    if !silent {
                        let msg = if rep.neutralized_active_drops > 0 {
                            "Active Floxif symsrv.dll neutralized (delete scheduled on reboot) and vaccine locked!\n\
                             Reboot, then run Floxif-Scanner.exe or the offline WinRestore USB to clean existing .exe files."
                        } else {
                            "2-Layer Surgical Floxif Vaccine installed (2/2 layers active)!\n\
                             Zero background process. Signed drivers & normal apps run untouched."
                        };
                        show_msg(
                            null_mut(),
                            "Floxif-Vaccine — Installed",
                            msg,
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    unsafe { ExitProcess(0) };
                }
                Err(e) => {
                    if !silent {
                        show_msg(null_mut(), "Floxif-Vaccine — Error", &e, MB_OK | MB_ICONERROR);
                    }
                    unsafe { ExitProcess(1) };
                }
            }
        }
    }

    unsafe {
        let brush_bg = CreateSolidBrush(COL_BG);
        *UI_STATE.0.get() = Some(VaccineUi {
            hwnd_log: null_mut(),
            font_title: null_mut(),
            font_sub: null_mut(),
            font_bold: null_mut(),
            font_normal: null_mut(),
            font_status: null_mut(),
            font_mono: null_mut(),
            brush_bg,
            status: immunize::check_immunization_status(),
            integrity_ok,
            integrity_badge,
            integrity_summary,
        });

        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide("FloxifVaccineWnd");
        let title = to_wide("Floxif Surgical Vaccine — Win32/Floxif.H Patch (Win7-11)");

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

        let win_w = 702;
        let win_h = 476;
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
