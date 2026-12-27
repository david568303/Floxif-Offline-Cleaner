//! `Floxif-Vaccine.exe` — Tiny Standalone **Windows 7 SP1 – Windows 11** Native
//! 2-Layer Surgical Immunization Patch against `Win32/Floxif.H` (`FloodFix.7` / `Pioneer`).
//!
//! - Pure `#![no_std]` Win32 GUI (`subsystem 6.01`, zero CRT, imports ONLY `kernel32/user32/gdi32/advapi32`)
//! - Works on **clean PCs** (preventive patch) AND **already-infected PCs** (neutralizes active
//!   `symsrv.dll`, schedules delete-on-reboot, locks `symsrv.dll\` immediately to halt spreading)
//! - Zero background process, zero global SRP hooks, preserves signed drivers (e.g. NVIDIA Optimus)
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

use media_builder::immunize;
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
// Standalone Compact GUI
// ============================================================================

const ID_APPLY: usize = 201;
const ID_UNDO: usize = 202;
const ID_CHECK: usize = 203;
const ID_LOG: usize = 204;

struct VaccineUi {
    hwnd_log: HWND,
    font_normal: HFONT,
    font_bold: HFONT,
    font_mono: HFONT,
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

fn log_status(hwnd_log: HWND) {
    let st = immunize::check_immunization_status();
    append_log(hwnd_log, &st.summary_line());
    append_log(
        hwnd_log,
        &format!(
            "  Layer 1 (symsrv.dll\\ Dir Lock): {}",
            if st.live_symsrv_file_present {
                "ACTIVE MALWARE FILE PRESENT!"
            } else if st.dir_vaccine_ok {
                "ACTIVE"
            } else {
                "inactive"
            }
        ),
    );
    append_log(
        hwnd_log,
        &format!(
            "  Layer 2 (Signed AppInit_DLLs) : {}",
            if st.appinit_signed_only { "ACTIVE" } else { "inactive" }
        ),
    );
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
    with_ui(|st| {
        for line in &logs {
            append_log(st.hwnd_log, line);
        }
        log_status(st.hwnd_log);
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
                     - Survives reboots permanently (reversible via 'Remove Vaccine')",
                    MB_OK | MB_ICONINFORMATION,
                );
            }
        }
        Err(e) => {
            with_ui(|st| append_log(st.hwnd_log, &format!("[ERROR] {}", e)));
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
    with_ui(|st| {
        for line in &logs {
            append_log(st.hwnd_log, line);
        }
        log_status(st.hwnd_log);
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
            with_ui(|st| append_log(st.hwnd_log, &format!("[ERROR] {}", e)));
            show_msg(hwnd, "Remove Failed", &e, MB_OK | MB_ICONERROR);
        }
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
                "Win32/Floxif.H — 2-Layer Surgical Vaccine (Win7-11 | Zero Background Process)",
                BS_GROUPBOX,
                14, 14, 548, 72, 0, font_bold,
            );
            create_control(
                hwnd,
                "BUTTON",
                "Install Vaccine",
                BS_PUSHBUTTON | WS_TABSTOP,
                26, 42, 164, 32, ID_APPLY, font_bold,
            );
            create_control(
                hwnd,
                "BUTTON",
                "Remove Vaccine",
                BS_PUSHBUTTON | WS_TABSTOP,
                202, 42, 164, 32, ID_UNDO, font_normal,
            );
            create_control(
                hwnd,
                "BUTTON",
                "Check Status",
                BS_PUSHBUTTON | WS_TABSTOP,
                378, 42, 170, 32, ID_CHECK, font_normal,
            );

            create_control(
                hwnd,
                "BUTTON",
                "Patch Status & Activity Log",
                BS_GROUPBOX,
                14, 96, 548, 212, 0, font_bold,
            );
            let hwnd_log = create_control(
                hwnd,
                "EDIT",
                "",
                WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY,
                26, 122, 524, 174, ID_LOG, font_mono,
            );

            let integrity_msg = with_ui(|st| {
                st.hwnd_log = hwnd_log;
                st.font_normal = font_normal;
                st.font_bold = font_bold;
                st.font_mono = font_mono;
                st.integrity_summary.clone()
            });

            append_log(hwnd_log, &integrity_msg);
            append_log(
                hwnd_log,
                "Safe on clean PCs (preventive) AND infected PCs (stops symsrv.dll spreading).",
            );
            log_status(hwnd_log);
            0
        }
        WM_COMMAND => {
            match wparam & 0xFFFF {
                ID_APPLY => handle_apply(hwnd),
                ID_UNDO => handle_undo(hwnd),
                ID_CHECK => with_ui(|st| log_status(st.hwnd_log)),
                _ => {}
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
    let status = verify_self_only();
    let summary = match status {
        IntegrityStatus::Verified { exe_sha256, .. } => {
            format!("[OK] Self-integrity CLEAN (EXE {}...)", &exe_sha256[..16])
        }
        IntegrityStatus::UnsealedBuild { reason } => {
            format!("[WARN] Unsealed build: {}", reason)
        }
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
            format!("[CRITICAL WARNING] INTEGRITY CHECK FAILED: {}", reason)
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
                             Reboot, then run the offline WinRestore USB to disinfect existing .exe files."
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
        *UI_STATE.0.get() = Some(VaccineUi {
            hwnd_log: null_mut(),
            font_normal: null_mut(),
            font_bold: null_mut(),
            font_mono: null_mut(),
            integrity_summary: summary,
        });

        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide("FloxifVaccineWnd");
        let title = to_wide("Floxif-Vaccine — Win32/Floxif.H Surgical Patch (Win7-11)");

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
            592,
            360,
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
