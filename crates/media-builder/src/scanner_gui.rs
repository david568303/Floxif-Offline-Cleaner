//! `Floxif-Scanner.exe` — Polished **Windows 7 SP1 – Windows 11** Native GUI
//! Drive, Folder & File Disinfection Scanner for `Win32/Floxif.H` (`FloodFix` / `Pioneer`).
//!
//! - Pure `#![no_std]` Win32 (`subsystem 6.01`, zero CRT, ComCtl32 v6 Visual Styles)
//! - Scans any **Drive**, **Folder**, or **Single File** using O(1)-RAM streaming PE analysis
//! - Lossless surgical disinfection (`PatchedFloxifView` + Authenticode / SHA-1 read-back verify),
//!   `.exe.dat` clean backup restoration, and safe `.infected` quarantine with `MZ` disarming
//! - Startup SHA-256 self-integrity verification + UAC `requireAdministrator` manifest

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
use core::sync::atomic::{AtomicBool, Ordering};

use media_builder::integrity::{verify_self_only, IntegrityStatus};
use media_builder::scanner::{
    self, DriveEntry, FindingStatus, ScanEvent, ScanFinding, ScanOptions, ThreatKind,
};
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
    let title = to_wide("Floxif-Scanner Fatal Error");
    let msg = to_wide("An unexpected internal error occurred. Please restart Floxif-Scanner.");
    unsafe {
        MessageBoxW(null_mut(), msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
        ExitProcess(1);
    }
}

// ============================================================================
// Extra Win7+ Standard Win32 FFI (ComCtl32, ComDlg32, Shell32, Ole32, GDI)
// ============================================================================

#[allow(non_snake_case, non_camel_case_types)]
mod ui_ffi {
    use core::ffi::c_void;
    use media_builder::win32_rt::{BOOL, HBRUSH, HGDIOBJ, HINSTANCE, HWND, LPARAM, WPARAM};

    pub type HDC = *mut c_void;
    pub type HPEN = *mut c_void;

    pub const SM_CXSCREEN: i32 = 0;
    pub const SM_CYSCREEN: i32 = 1;
    pub const WM_PAINT: u32 = 0x000F;
    pub const WM_NOTIFY: u32 = 0x004E;
    pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
    pub const WM_CTLCOLORBTN: u32 = 0x0135;

    pub const BS_AUTOCHECKBOX: u32 = 0x0003;
    pub const BM_GETCHECK: u32 = 0x00F0;
    pub const BM_SETCHECK: u32 = 0x00F1;
    pub const BST_CHECKED: usize = 1;
    pub const ES_AUTOHSCROLL: u32 = 0x0080;
    pub const SS_LEFT: u32 = 0x0000;
    pub const SS_ENDELLIPSIS: u32 = 0x4000;

    pub const TRANSPARENT: i32 = 1;
    pub const PS_SOLID: i32 = 0;
    pub const DT_LEFT: u32 = 0x0000;
    pub const DT_CENTER: u32 = 0x0001;
    pub const DT_VCENTER: u32 = 0x0004;
    pub const DT_SINGLELINE: u32 = 0x0020;

    // ComCtl32 v6
    pub const ICC_LISTVIEW_CLASSES: u32 = 0x0000_0001;
    pub const ICC_PROGRESS_CLASS: u32 = 0x0000_0020;
    pub const ICC_STANDARD_CLASSES: u32 = 0x0000_4000;

    // Progress bar
    pub const PBS_SMOOTH: u32 = 0x01;
    pub const PBS_MARQUEE: u32 = 0x08;
    pub const PBM_SETRANGE32: u32 = 0x0406;
    pub const PBM_SETPOS: u32 = 0x0402;
    pub const PBM_SETMARQUEE: u32 = 0x040A;

    // ListView
    pub const LVS_REPORT: u32 = 0x0001;
    pub const LVS_SHOWSELALWAYS: u32 = 0x0008;
    pub const LVS_EX_GRIDLINES: usize = 0x0000_0001;
    pub const LVS_EX_FULLROWSELECT: usize = 0x0000_0020;
    pub const LVS_EX_DOUBLEBUFFER: usize = 0x0001_0000;
    pub const LVM_FIRST: u32 = 0x1000;
    pub const LVM_DELETEALLITEMS: u32 = LVM_FIRST + 9;
    pub const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = LVM_FIRST + 54;
    pub const LVM_INSERTITEMW: u32 = LVM_FIRST + 77;
    pub const LVM_SETITEMW: u32 = LVM_FIRST + 76;
    pub const LVM_INSERTCOLUMNW: u32 = LVM_FIRST + 97;
    pub const LVM_ENSUREVISIBLE: u32 = LVM_FIRST + 19;
    pub const LVCF_FMT: u32 = 0x0001;
    pub const LVCF_WIDTH: u32 = 0x0002;
    pub const LVCF_TEXT: u32 = 0x0004;
    pub const LVCF_SUBITEM: u32 = 0x0008;
    pub const LVCFMT_LEFT: i32 = 0x0000;
    pub const LVIF_TEXT: u32 = 0x0001;

    // NM_CUSTOMDRAW
    pub const NM_CUSTOMDRAW: u32 = 0u32.wrapping_sub(12);
    pub const CDDS_PREPAINT: u32 = 0x0000_0001;
    pub const CDDS_ITEM: u32 = 0x0001_0000;
    pub const CDDS_ITEMPREPAINT: u32 = CDDS_ITEM | CDDS_PREPAINT;
    pub const CDRF_DODEFAULT: isize = 0x0000_0000;
    pub const CDRF_NEWFONT: isize = 0x0000_0002;
    pub const CDRF_NOTIFYITEMDRAW: isize = 0x0000_0020;

    // Open/Save & BrowseForFolder
    pub const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    pub const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    pub const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    pub const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    pub const BIF_RETURNONLYFSDIRS: u32 = 0x0000_0001;
    pub const BIF_NEWDIALOGSTYLE: u32 = 0x0000_0040;
    pub const BIF_NONEWFOLDERBUTTON: u32 = 0x0000_0200;
    pub const COINIT_APARTMENTTHREADED: u32 = 0x2;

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

    #[repr(C)]
    pub struct LVCOLUMNW {
        pub mask: u32,
        pub fmt: i32,
        pub cx: i32,
        pub pszText: *mut u16,
        pub cchTextMax: i32,
        pub iSubItem: i32,
        pub iImage: i32,
        pub iOrder: i32,
        pub cxMin: i32,
        pub cxDefault: i32,
        pub cxIdeal: i32,
    }

    #[repr(C)]
    pub struct LVITEMW {
        pub mask: u32,
        pub iItem: i32,
        pub iSubItem: i32,
        pub state: u32,
        pub stateMask: u32,
        pub pszText: *mut u16,
        pub cchTextMax: i32,
        pub iImage: i32,
        pub lParam: LPARAM,
        pub iIndent: i32,
        pub iGroupId: i32,
        pub cColumns: u32,
        pub puColumns: *mut u32,
        pub piColFmt: *mut i32,
        pub iGroup: i32,
    }

    #[repr(C)]
    pub struct NMHDR {
        pub hwndFrom: HWND,
        pub idFrom: usize,
        pub code: u32,
    }

    #[repr(C)]
    pub struct NMCUSTOMDRAW {
        pub hdr: NMHDR,
        pub dwDrawStage: u32,
        pub hdc: HDC,
        pub rc: RECT,
        pub dwItemSpec: usize,
        pub uItemState: u32,
        pub lItemlParam: LPARAM,
    }

    #[repr(C)]
    pub struct NMLVCUSTOMDRAW {
        pub nmcd: NMCUSTOMDRAW,
        pub clrText: u32,
        pub clrTextBk: u32,
        pub iSubItem: i32,
        pub dwItemType: u32,
        pub clrFace: u32,
        pub iIconEffect: i32,
        pub iIconPhase: i32,
        pub iPartId: i32,
        pub iStateId: i32,
        pub rcText: RECT,
        pub uAlign: u32,
    }

    #[repr(C)]
    pub struct OPENFILENAMEW {
        pub lStructSize: u32,
        pub hwndOwner: HWND,
        pub hInstance: HINSTANCE,
        pub lpstrFilter: *const u16,
        pub lpstrCustomFilter: *mut u16,
        pub nMaxCustFilter: u32,
        pub nFilterIndex: u32,
        pub lpstrFile: *mut u16,
        pub nMaxFile: u32,
        pub lpstrFileTitle: *mut u16,
        pub nMaxFileTitle: u32,
        pub lpstrInitialDir: *const u16,
        pub lpstrTitle: *const u16,
        pub Flags: u32,
        pub nFileOffset: u16,
        pub nFileExtension: u16,
        pub lpstrDefExt: *const u16,
        pub lCustData: LPARAM,
        pub lpfnHook: *const c_void,
        pub lpTemplateName: *const u16,
        pub pvReserved: *mut c_void,
        pub dwReserved: u32,
        pub FlagsEx: u32,
    }

    #[repr(C)]
    pub struct BROWSEINFOW {
        pub hwndOwner: HWND,
        pub pidlRoot: *const c_void,
        pub pszDisplayName: *mut u16,
        pub lpszTitle: *const u16,
        pub ulFlags: u32,
        pub lpfn: *const c_void,
        pub lParam: LPARAM,
        pub iImage: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn GetSystemMetrics(nIndex: i32) -> i32;
        pub fn BeginPaint(hWnd: HWND, lpPaint: *mut PAINTSTRUCT) -> HDC;
        pub fn EndPaint(hWnd: HWND, lpPaint: *const PAINTSTRUCT) -> BOOL;
        pub fn FillRect(hDC: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
        pub fn InvalidateRect(hWnd: HWND, lpRect: *const RECT, bErase: BOOL) -> BOOL;
        pub fn SetWindowTextW(hWnd: HWND, lpString: *const u16) -> BOOL;
        pub fn GetWindowTextW(hWnd: HWND, lpString: *mut u16, nMaxCount: i32) -> i32;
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

    pub const GWL_STYLE: i32 = -16;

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

    #[link(name = "comdlg32")]
    extern "system" {
        pub fn GetOpenFileNameW(lpofn: *mut OPENFILENAMEW) -> BOOL;
        pub fn GetSaveFileNameW(lpofn: *mut OPENFILENAMEW) -> BOOL;
    }

    #[link(name = "shell32")]
    extern "system" {
        pub fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut c_void;
        pub fn SHGetPathFromIDListW(pidl: *const c_void, pszPath: *mut u16) -> BOOL;
    }

    #[link(name = "ole32")]
    extern "system" {
        pub fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
        pub fn CoUninitialize();
        pub fn CoTaskMemFree(pv: *mut c_void);
    }

    #[allow(dead_code)]
    pub fn _keep_types(_: WPARAM) {}
}

use ui_ffi::*;

// ============================================================================
// Control IDs & Messages
// ============================================================================

const ID_DRIVE_COMBO: usize = 301;
const ID_DRIVE_REFRESH: usize = 302;
const ID_BROWSE_FOLDER: usize = 303;
const ID_BROWSE_FILE: usize = 304;
const ID_PATH_EDIT: usize = 305;
const ID_CHK_RECURSIVE: usize = 306;
const ID_CHK_QUARANTINE: usize = 307;
const ID_CHK_HEURISTIC: usize = 308;
const ID_BTN_SCAN: usize = 309;
const ID_BTN_DISINFECT: usize = 310;
const ID_BTN_STOP: usize = 311;
const ID_BTN_EXPORT: usize = 312;
const ID_PROGRESS: usize = 313;
const ID_STATUS_LABEL: usize = 314;
const ID_LISTVIEW: usize = 315;
const ID_LOG_EDIT: usize = 316;

const WM_APP_UPDATE: u32 = WM_APP + 10;
const WM_APP_SCAN_DONE: u32 = WM_APP + 11;
const WM_APP_CLEAN_DONE: u32 = WM_APP + 12;

// Color Palette (Clean Modern Slate + Crisp GitHub-inspired Accents)
const COL_BG: u32 = rgb(243, 246, 250);
const COL_HEADER_BG: u32 = rgb(22, 27, 34);
const COL_ACCENT: u32 = rgb(47, 129, 247);
const COL_CARD_BG: u32 = rgb(255, 255, 255);
const COL_CARD_BORDER: u32 = rgb(216, 222, 228);
const COL_TEXT_DARK: u32 = rgb(31, 35, 40);
const COL_TEXT_MUTED: u32 = rgb(101, 109, 118);
const COL_GREEN: u32 = rgb(26, 127, 55);
const COL_AMBER: u32 = rgb(191, 135, 0);
const COL_RED: u32 = rgb(207, 34, 46);

// ============================================================================
// Shared Worker Communication & UI State
// ============================================================================

enum UiMsg {
    Progress { scanned: u64, path: String },
    Finding(ScanFinding),
    UpdateRow { index: usize, finding: ScanFinding },
    CleanProgress { done: usize, total: usize, path: String },
    Log(String),
}

struct ScannerUi {
    hwnd_drive_combo: HWND,
    hwnd_path_edit: HWND,
    hwnd_chk_recursive: HWND,
    hwnd_chk_quarantine: HWND,
    hwnd_chk_heuristic: HWND,
    hwnd_btn_scan: HWND,
    hwnd_btn_disinfect: HWND,
    hwnd_btn_stop: HWND,
    hwnd_btn_export: HWND,
    hwnd_btn_refresh: HWND,
    hwnd_btn_folder: HWND,
    hwnd_btn_file: HWND,
    hwnd_progress: HWND,
    hwnd_status: HWND,
    hwnd_list: HWND,
    hwnd_log: HWND,
    font_title: HFONT,
    font_sub: HFONT,
    font_bold: HFONT,
    font_normal: HFONT,
    font_metric: HFONT,
    font_mono: HFONT,
    brush_bg: HBRUSH,
    drives: Vec<DriveEntry>,
    findings: Vec<ScanFinding>,
    scanned_count: u64,
    busy: bool,
    integrity_ok: bool,
    integrity_badge: String,
    integrity_summary: String,
}

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static UI_STATE: SyncCell<Option<ScannerUi>> = SyncCell(UnsafeCell::new(None));
static MSG_QUEUE: SyncCell<Option<WinMutex<Vec<UiMsg>>>> = SyncCell(UnsafeCell::new(None));
static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);

fn with_ui<R>(f: impl FnOnce(&mut ScannerUi) -> R) -> R {
    unsafe { f((*UI_STATE.0.get()).as_mut().unwrap()) }
}

fn push_msg(hwnd: HWND, msg: UiMsg) {
    unsafe {
        if let Some(m) = (*MSG_QUEUE.0.get()).as_ref() {
            m.with_lock(|q| q.push(msg));
        }
        PostMessageW(hwnd, WM_APP_UPDATE, 0, 0);
    }
}

fn drain_msgs() -> Vec<UiMsg> {
    unsafe {
        if let Some(m) = (*MSG_QUEUE.0.get()).as_ref() {
            m.with_lock(|q| core::mem::take(q))
        } else {
            Vec::new()
        }
    }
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

fn set_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    unsafe { SetWindowTextW(hwnd, w.as_ptr()) };
}

fn get_text(hwnd: HWND) -> String {
    let mut buf = [0u16; 1024];
    let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) } as usize;
    String::from_utf16_lossy(&buf[..n.min(buf.len())])
}

#[allow(clippy::too_many_arguments)]
fn create_ctrl(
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

fn lv_add_column(hwnd_lv: HWND, idx: i32, title: &str, width: i32) {
    let mut tw = to_wide(title);
    let col = LVCOLUMNW {
        mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
        fmt: LVCFMT_LEFT,
        cx: width,
        pszText: tw.as_mut_ptr(),
        cchTextMax: 0,
        iSubItem: idx,
        iImage: 0,
        iOrder: 0,
        cxMin: 0,
        cxDefault: 0,
        cxIdeal: 0,
    };
    unsafe {
        SendMessageW(
            hwnd_lv,
            LVM_INSERTCOLUMNW,
            idx as WPARAM,
            &col as *const LVCOLUMNW as LPARAM,
        );
    }
}

fn lv_set_subitem(hwnd_lv: HWND, row: i32, col: i32, text: &str) {
    let mut tw = to_wide(text);
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: col,
        state: 0,
        stateMask: 0,
        pszText: tw.as_mut_ptr(),
        cchTextMax: 0,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: null_mut(),
        piColFmt: null_mut(),
        iGroup: 0,
    };
    unsafe {
        SendMessageW(
            hwnd_lv,
            LVM_SETITEMW,
            0,
            &item as *const LVITEMW as LPARAM,
        );
    }
}

fn lv_insert_finding(hwnd_lv: HWND, row: i32, f: &ScanFinding) {
    let mut st_w = to_wide(f.status.label());
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: 0,
        state: 0,
        stateMask: 0,
        pszText: st_w.as_mut_ptr(),
        cchTextMax: 0,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: null_mut(),
        piColFmt: null_mut(),
        iGroup: 0,
    };
    unsafe {
        SendMessageW(
            hwnd_lv,
            LVM_INSERTITEMW,
            0,
            &item as *const LVITEMW as LPARAM,
        );
    }
    lv_set_subitem(hwnd_lv, row, 1, &f.detection);
    lv_set_subitem(hwnd_lv, row, 2, &f.planned_action);
    lv_set_subitem(hwnd_lv, row, 3, &f.path);
    unsafe {
        SendMessageW(hwnd_lv, LVM_ENSUREVISIBLE, row as WPARAM, 0);
    }
}

fn lv_update_row(hwnd_lv: HWND, row: i32, f: &ScanFinding) {
    let action_col = if f.detail_note.is_empty() {
        f.planned_action.clone()
    } else {
        format!("{} ({})", f.status.label(), f.detail_note)
    };
    lv_set_subitem(hwnd_lv, row, 0, f.status.label());
    lv_set_subitem(hwnd_lv, row, 2, &action_col);
}

fn invalidate_cards(hwnd: HWND) {
    let rc = RECT {
        left: 0,
        top: 236,
        right: 960,
        bottom: 292,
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

fn refresh_drives() {
    let drives = scanner::enumerate_drives();
    with_ui(|st| {
        unsafe { SendMessageW(st.hwnd_drive_combo, CB_RESETCONTENT, 0, 0) };
        let placeholder = to_wide("-- Quick-Select a Drive --");
        unsafe {
            SendMessageW(
                st.hwnd_drive_combo,
                CB_ADDSTRING,
                0,
                placeholder.as_ptr() as LPARAM,
            );
        }
        for d in &drives {
            let label = to_wide(&d.display_text());
            unsafe {
                SendMessageW(
                    st.hwnd_drive_combo,
                    CB_ADDSTRING,
                    0,
                    label.as_ptr() as LPARAM,
                );
            }
        }
        unsafe { SendMessageW(st.hwnd_drive_combo, CB_SETCURSEL, 0, 0) };
        st.drives = drives;
    });
}

fn current_options() -> ScanOptions {
    with_ui(|st| ScanOptions {
        recursive: unsafe { SendMessageW(st.hwnd_chk_recursive, BM_GETCHECK, 0, 0) }
            == BST_CHECKED as isize,
        quarantine_unrepairable: unsafe { SendMessageW(st.hwnd_chk_quarantine, BM_GETCHECK, 0, 0) }
            == BST_CHECKED as isize,
        include_heuristics: unsafe { SendMessageW(st.hwnd_chk_heuristic, BM_GETCHECK, 0, 0) }
            == BST_CHECKED as isize,
    })
}

fn update_buttons() {
    with_ui(|st| {
        let pending = st
            .findings
            .iter()
            .filter(|f| f.status == FindingStatus::Detected)
            .count();
        let enable_idle = if st.busy { 0 } else { 1 };
        let enable_disinfect = if !st.busy && pending > 0 { 1 } else { 0 };
        let enable_stop = if st.busy { 1 } else { 0 };
        let enable_export = if !st.busy && !st.findings.is_empty() { 1 } else { 0 };

        let disinfect_label = if pending > 0 {
            format!("Disinfect All ({})", pending)
        } else {
            String::from("Disinfect All")
        };
        set_text(st.hwnd_btn_disinfect, &disinfect_label);

        unsafe {
            EnableWindow(st.hwnd_btn_scan, enable_idle);
            EnableWindow(st.hwnd_btn_refresh, enable_idle);
            EnableWindow(st.hwnd_btn_folder, enable_idle);
            EnableWindow(st.hwnd_btn_file, enable_idle);
            EnableWindow(st.hwnd_drive_combo, enable_idle);
            EnableWindow(st.hwnd_path_edit, enable_idle);
            EnableWindow(st.hwnd_chk_recursive, enable_idle);
            EnableWindow(st.hwnd_chk_quarantine, enable_idle);
            EnableWindow(st.hwnd_chk_heuristic, enable_idle);
            EnableWindow(st.hwnd_btn_disinfect, enable_disinfect);
            EnableWindow(st.hwnd_btn_stop, enable_stop);
            EnableWindow(st.hwnd_btn_export, enable_export);
        }
    });
}

fn browse_for_folder(hwnd: HWND) {
    let title = to_wide("Select a Folder or Drive to Scan for Win32/Floxif.H");
    let mut display = [0u16; 260];
    let mut bi = BROWSEINFOW {
        hwndOwner: hwnd,
        pidlRoot: null(),
        pszDisplayName: display.as_mut_ptr(),
        lpszTitle: title.as_ptr(),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON,
        lpfn: null(),
        lParam: 0,
        iImage: 0,
    };
    let pidl = unsafe { SHBrowseForFolderW(&mut bi) };
    if !pidl.is_null() {
        let mut path_buf = [0u16; 1024];
        if unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) } != 0 {
            let p = from_wide(&path_buf);
            with_ui(|st| set_text(st.hwnd_path_edit, &p));
        }
        unsafe { CoTaskMemFree(pidl) };
    }
}

fn browse_for_file(hwnd: HWND) {
    let mut file_buf = [0u16; 1024];
    let filter: Vec<u16> = "Windows Executables & Backups (*.exe;*.dll;*.dat)\0*.exe;*.dll;*.scr;*.ocx;*.cpl;*.dat\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Select a File to Scan for Win32/Floxif.H");
    let mut ofn: OPENFILENAMEW = unsafe { core::mem::zeroed() };
    ofn.lStructSize = core::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if unsafe { GetOpenFileNameW(&mut ofn) } != 0 {
        let p = from_wide(&file_buf);
        with_ui(|st| set_text(st.hwnd_path_edit, &p));
    }
}

fn export_report(hwnd: HWND) {
    let mut file_buf = [0u16; 1024];
    let default_name = to_wide("Floxif-Scan-Report.txt");
    let copy_len = default_name.len().min(file_buf.len());
    file_buf[..copy_len].copy_from_slice(&default_name[..copy_len]);

    let filter: Vec<u16> = "Text Report (*.txt)\0*.txt\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Export Floxif Disinfection Report");
    let def_ext = to_wide("txt");

    let mut ofn: OPENFILENAMEW = unsafe { core::mem::zeroed() };
    ofn.lStructSize = core::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;

    if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
        return;
    }
    let out_path = from_wide(&file_buf);
    let report = with_ui(|st| {
        let mut s = String::from("WinRestore Floxif-Scanner Report\r\n");
        s.push_str("========================================\r\n");
        s.push_str(&format!("Target       : {}\r\n", get_text(st.hwnd_path_edit)));
        s.push_str(&format!("PE Scanned   : {}\r\n", st.scanned_count));
        s.push_str(&format!("Findings     : {}\r\n\r\n", st.findings.len()));
        for f in &st.findings {
            s.push_str(&format!(
                "[{}] {} | {} | {}\r\n",
                f.status.label(),
                f.detection,
                if f.detail_note.is_empty() {
                    &f.planned_action
                } else {
                    &f.detail_note
                },
                f.path
            ));
        }
        s
    });

    match write_entire_file(&out_path, report.as_bytes()) {
        Ok(()) => {
            with_ui(|st| append_log(st.hwnd_log, &format!("[REPORT] Exported to {}", out_path)));
            show_msg(
                hwnd,
                "Report Saved",
                &format!("Scan report saved to:\n{}", out_path),
                MB_OK | MB_ICONINFORMATION,
            );
        }
        Err(e) => {
            show_msg(hwnd, "Export Failed", &e, MB_OK | MB_ICONERROR);
        }
    }
}

// ============================================================================
// Background Worker Threads (Scan & Disinfect)
// ============================================================================

struct ScanArgs {
    hwnd_raw: usize,
    target: String,
    opts: ScanOptions,
}

unsafe extern "system" fn scan_worker(param: *mut c_void) -> u32 {
    let args = Box::from_raw(param as *mut ScanArgs);
    let hwnd = args.hwnd_raw as HWND;

    push_msg(
        hwnd,
        UiMsg::Log(format!(
            "[SCAN] Starting scan on '{}' (subfolders: {}, heuristics: {})...",
            args.target, args.opts.recursive, args.opts.include_heuristics
        )),
    );

    let res = scanner::scan_target(&args.target, args.opts, &CANCEL_FLAG, |ev| match ev {
        ScanEvent::Progress {
            scanned_files,
            current_path,
        } => push_msg(
            hwnd,
            UiMsg::Progress {
                scanned: scanned_files,
                path: current_path,
            },
        ),
        ScanEvent::Finding(f) => push_msg(hwnd, UiMsg::Finding(f)),
        ScanEvent::Log(l) => push_msg(hwnd, UiMsg::Log(l)),
    });

    match res {
        Ok(total) => {
            PostMessageW(hwnd, WM_APP_SCAN_DONE, 1, total as LPARAM);
        }
        Err(e) => {
            push_msg(hwnd, UiMsg::Log(format!("[SCAN ERROR] {}", e)));
            PostMessageW(hwnd, WM_APP_SCAN_DONE, 0, 0);
        }
    }
    0
}

struct CleanArgs {
    hwnd_raw: usize,
    items: Vec<(usize, ScanFinding)>,
    opts: ScanOptions,
}

unsafe extern "system" fn clean_worker(param: *mut c_void) -> u32 {
    let args = Box::from_raw(param as *mut CleanArgs);
    let hwnd = args.hwnd_raw as HWND;
    let total = args.items.len();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for (done, (row_idx, mut finding)) in args.items.into_iter().enumerate() {
        if CANCEL_FLAG.load(Ordering::Relaxed) {
            push_msg(hwnd, UiMsg::Log(String::from("[STOPPED] Disinfection cancelled by user.")));
            break;
        }
        push_msg(
            hwnd,
            UiMsg::CleanProgress {
                done: done + 1,
                total,
                path: finding.path.clone(),
            },
        );
        match scanner::disinfect_finding(&mut finding, args.opts) {
            Ok(msg) => {
                ok_count += 1;
                push_msg(hwnd, UiMsg::Log(msg));
            }
            Err(e) => {
                err_count += 1;
                finding.status = FindingStatus::Failed;
                finding.detail_note = String::from("Locked / Failed");
                push_msg(hwnd, UiMsg::Log(format!("[ERR] {}", e)));
            }
        }
        push_msg(
            hwnd,
            UiMsg::UpdateRow {
                index: row_idx,
                finding,
            },
        );
    }

    PostMessageW(hwnd, WM_APP_CLEAN_DONE, ok_count, err_count as LPARAM);
    0
}

fn start_scan(hwnd: HWND) {
    let target = with_ui(|st| get_text(st.hwnd_path_edit));
    if target.trim().is_empty() {
        show_msg(
            hwnd,
            "No Target Selected",
            "Select a Drive from the dropdown, click 'Browse Folder...' or 'Browse File...', or enter a path.",
            MB_OK | MB_ICONWARNING,
        );
        return;
    }

    let opts = current_options();
    CANCEL_FLAG.store(false, Ordering::SeqCst);

    with_ui(|st| {
        st.findings.clear();
        st.scanned_count = 0;
        st.busy = true;
        unsafe { SendMessageW(st.hwnd_list, LVM_DELETEALLITEMS, 0, 0) };
        set_text(st.hwnd_status, &format!("Scanning: {}", target));
        set_progress_marquee(st.hwnd_progress, true);
    });
    update_buttons();
    invalidate_cards(hwnd);

    let args = Box::new(ScanArgs {
        hwnd_raw: hwnd as usize,
        target,
        opts,
    });
    let raw = Box::into_raw(args) as *mut c_void;
    let th = unsafe { CreateThread(null(), 0, scan_worker, raw, 0, null_mut()) };
    if th.is_null() {
        unsafe { drop(Box::from_raw(raw as *mut ScanArgs)) };
        with_ui(|st| {
            st.busy = false;
            set_progress_marquee(st.hwnd_progress, false);
        });
        update_buttons();
    } else {
        unsafe { CloseHandle(th) };
    }
}

fn start_disinfect(hwnd: HWND) {
    let opts = current_options();
    let pending: Vec<(usize, ScanFinding)> = with_ui(|st| {
        st.findings
            .iter()
            .enumerate()
            .filter(|(_, f)| f.status == FindingStatus::Detected)
            .map(|(i, f)| (i, f.clone()))
            .collect()
    });
    if pending.is_empty() {
        return;
    }

    let repairable = pending
        .iter()
        .filter(|(_, f)| f.kind == ThreatKind::RepairableSurgical)
        .count();
    let backups = pending
        .iter()
        .filter(|(_, f)| {
            matches!(
                f.kind,
                ThreatKind::RestoreFromDatBackup
                    | ThreatKind::OrphanCleanBackup
                    | ThreatKind::RedundantCleanDat
            )
        })
        .count();
    let quar = pending
        .iter()
        .filter(|(_, f)| {
            matches!(
                f.kind,
                ThreatKind::CompanionMalwareDll
                    | ThreatKind::ConfirmedInfected
                    | ThreatKind::HeuristicDll
            )
        })
        .count();

    let confirm = format!(
        "Disinfect {} detected item(s)?\n\n\
         - Lossless Surgical Repairs : {}  (verified before replacing original)\n\
         - Clean .dat Restores/Clean : {}\n\
         - Unrepairable Malware      : {}  ({})\n\n\
         Proceed?",
        pending.len(),
        repairable,
        backups,
        quar,
        if opts.quarantine_unrepairable {
            "will quarantine as .infected + disarm MZ"
        } else {
            "SKIPPED because Quarantine checkbox is unchecked"
        }
    );

    if show_msg(
        hwnd,
        "Confirm Disinfection",
        &confirm,
        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON1,
    ) != IDYES
    {
        return;
    }

    CANCEL_FLAG.store(false, Ordering::SeqCst);
    with_ui(|st| {
        st.busy = true;
        set_progress_marquee(st.hwnd_progress, false);
        unsafe {
            SendMessageW(st.hwnd_progress, PBM_SETRANGE32, 0, pending.len() as LPARAM);
            SendMessageW(st.hwnd_progress, PBM_SETPOS, 0, 0);
        }
        set_text(st.hwnd_status, "Disinfecting findings...");
    });
    update_buttons();

    let args = Box::new(CleanArgs {
        hwnd_raw: hwnd as usize,
        items: pending,
        opts,
    });
    let raw = Box::into_raw(args) as *mut c_void;
    let th = unsafe { CreateThread(null(), 0, clean_worker, raw, 0, null_mut()) };
    if th.is_null() {
        unsafe { drop(Box::from_raw(raw as *mut CleanArgs)) };
        with_ui(|st| st.busy = false);
        update_buttons();
    } else {
        unsafe { CloseHandle(th) };
    }
}

// ============================================================================
// Custom Painting (Dark-Slate Header Banner + 4 Live Metric Cards)
// ============================================================================

fn paint_window(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = unsafe { core::mem::zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };

    with_ui(|st| unsafe {
        // 1. Dark-Slate Top Header Banner (0..66)
        let rc_hdr = RECT {
            left: 0,
            top: 0,
            right: 960,
            bottom: 64,
        };
        let br_hdr = CreateSolidBrush(COL_HEADER_BG);
        FillRect(hdc, &rc_hdr, br_hdr);
        DeleteObject(br_hdr);

        let rc_accent = RECT {
            left: 0,
            top: 64,
            right: 960,
            bottom: 67,
        };
        let br_acc = CreateSolidBrush(COL_ACCENT);
        FillRect(hdc, &rc_accent, br_acc);
        DeleteObject(br_acc);

        SetBkMode(hdc, TRANSPARENT);
        let old_font = SelectObject(hdc, st.font_title);
        SetTextColor(hdc, rgb(255, 255, 255));
        let mut rc_t = RECT {
            left: 20,
            top: 10,
            right: 680,
            bottom: 36,
        };
        let t_w = to_wide("Floxif Disinfection Scanner");
        DrawTextW(hdc, t_w.as_ptr(), -1, &mut rc_t, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, st.font_sub);
        SetTextColor(hdc, rgb(158, 172, 188));
        let mut rc_s = RECT {
            left: 20,
            top: 38,
            right: 700,
            bottom: 58,
        };
        let s_w = to_wide(
            "Surgical Win32/Floxif.H (FloodFix / Pioneer) Drive, Folder & File Cleaner  |  Win7-11 Native",
        );
        DrawTextW(hdc, s_w.as_ptr(), -1, &mut rc_s, DT_LEFT | DT_SINGLELINE);

        // Integrity Badge Pill on right of banner
        let pill_col = if st.integrity_ok { COL_GREEN } else { COL_RED };
        let br_pill = CreateSolidBrush(pill_col);
        let pen_pill = CreatePen(PS_SOLID, 1, pill_col);
        let old_br = SelectObject(hdc, br_pill);
        let old_pen = SelectObject(hdc, pen_pill);
        RoundRect(hdc, 742, 18, 906, 46, 10, 10);
        SelectObject(hdc, old_br);
        SelectObject(hdc, old_pen);
        DeleteObject(br_pill);
        DeleteObject(pen_pill);

        SelectObject(hdc, st.font_bold);
        SetTextColor(hdc, rgb(255, 255, 255));
        let mut rc_p = RECT {
            left: 742,
            top: 18,
            right: 906,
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

        // 2. Four Live Metric Summary Cards (y = 240..286)
        let repairable = st
            .findings
            .iter()
            .filter(|f| {
                f.status == FindingStatus::Detected
                    && matches!(
                        f.kind,
                        ThreatKind::RepairableSurgical
                            | ThreatKind::RestoreFromDatBackup
                            | ThreatKind::OrphanCleanBackup
                            | ThreatKind::RedundantCleanDat
                    )
            })
            .count();
        let malware = st
            .findings
            .iter()
            .filter(|f| {
                f.status == FindingStatus::Detected
                    && matches!(
                        f.kind,
                        ThreatKind::CompanionMalwareDll
                            | ThreatKind::ConfirmedInfected
                            | ThreatKind::HeuristicDll
                    )
            })
            .count();
        let fixed = st
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    f.status,
                    FindingStatus::Repaired
                        | FindingStatus::Restored
                        | FindingStatus::Quarantined
                        | FindingStatus::CleanedDat
                )
            })
            .count();

        let cards: [(&str, String, u32); 4] = [
            ("PE FILES SCANNED", format!("{}", st.scanned_count), COL_ACCENT),
            ("REPAIRABLE / BACKUPS", format!("{}", repairable), COL_AMBER),
            ("MALWARE / QUARANTINE", format!("{}", malware), COL_RED),
            ("CLEANED / DISINFECTED", format!("{}", fixed), COL_GREEN),
        ];

        let card_w = 212;
        let gap = 14;
        let start_x = 18;
        let br_card = CreateSolidBrush(COL_CARD_BG);
        let pen_border = CreatePen(PS_SOLID, 1, COL_CARD_BORDER);

        for (i, (label, val, accent)) in cards.iter().enumerate() {
            let x = start_x + (i as i32) * (card_w + gap);
            let y = 240;
            let h = 46;

            let ob = SelectObject(hdc, br_card);
            let op = SelectObject(hdc, pen_border);
            RoundRect(hdc, x, y, x + card_w, y + h, 6, 6);
            SelectObject(hdc, ob);
            SelectObject(hdc, op);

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
                left: x + 14,
                top: y + 5,
                right: x + card_w - 8,
                bottom: y + 21,
            };
            let lw = to_wide(label);
            DrawTextW(hdc, lw.as_ptr(), -1, &mut rc_l, DT_LEFT | DT_SINGLELINE);

            SelectObject(hdc, st.font_metric);
            SetTextColor(hdc, COL_TEXT_DARK);
            let mut rc_v = RECT {
                left: x + 14,
                top: y + 20,
                right: x + card_w - 8,
                bottom: y + h - 2,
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
            let font_bold = CreateFontW(
                -14, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_normal = CreateFontW(
                -14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let font_metric = CreateFontW(
                -20, 0, 0, 0, 700, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, segoe.as_ptr(),
            );
            let mono = to_wide("Consolas");
            let font_mono = CreateFontW(
                -12, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, mono.as_ptr(),
            );

            // Section 1: Target Picker (y = 76..152)
            create_ctrl(
                hwnd,
                "BUTTON",
                "Scan Target (Drive, Folder, or Single File)",
                BS_GROUPBOX,
                18, 74, 890, 82, 0, font_bold,
            );
            let hwnd_drive_combo = create_ctrl(
                hwnd,
                "COMBOBOX",
                "",
                CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL,
                30, 96, 444, 220, ID_DRIVE_COMBO, font_normal,
            );
            let hwnd_btn_refresh = create_ctrl(
                hwnd,
                "BUTTON",
                "Refresh Drives",
                BS_PUSHBUTTON | WS_TABSTOP,
                484, 95, 114, 26, ID_DRIVE_REFRESH, font_normal,
            );
            let hwnd_btn_folder = create_ctrl(
                hwnd,
                "BUTTON",
                "Browse Folder...",
                BS_PUSHBUTTON | WS_TABSTOP,
                608, 95, 142, 26, ID_BROWSE_FOLDER, font_bold,
            );
            let hwnd_btn_file = create_ctrl(
                hwnd,
                "BUTTON",
                "Browse File...",
                BS_PUSHBUTTON | WS_TABSTOP,
                760, 95, 134, 26, ID_BROWSE_FILE, font_bold,
            );

            create_ctrl(
                hwnd,
                "STATIC",
                "Target Path:",
                SS_LEFT,
                30, 129, 82, 20, 0, font_bold,
            );
            let hwnd_path_edit = create_ctrl(
                hwnd,
                "EDIT",
                "",
                WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                114, 126, 780, 23, ID_PATH_EDIT, font_normal,
            );

            // Section 2: Options, Actions & Progress (y = 162..232)
            let hwnd_chk_recursive = create_ctrl(
                hwnd,
                "BUTTON",
                "Include Subfolders",
                BS_AUTOCHECKBOX | WS_TABSTOP,
                22, 166, 150, 22, ID_CHK_RECURSIVE, font_normal,
            );
            let hwnd_chk_quarantine = create_ctrl(
                hwnd,
                "BUTTON",
                "Quarantine Unrepairable (.infected + Disarm MZ)",
                BS_AUTOCHECKBOX | WS_TABSTOP,
                180, 166, 330, 22, ID_CHK_QUARANTINE, font_normal,
            );
            let hwnd_chk_heuristic = create_ctrl(
                hwnd,
                "BUTTON",
                "Include Heuristic DLLs (Rule D)",
                BS_AUTOCHECKBOX | WS_TABSTOP,
                520, 166, 220, 22, ID_CHK_HEURISTIC, font_normal,
            );
            SendMessageW(hwnd_chk_recursive, BM_SETCHECK, BST_CHECKED, 0);
            SendMessageW(hwnd_chk_quarantine, BM_SETCHECK, BST_CHECKED, 0);

            let hwnd_btn_scan = create_ctrl(
                hwnd,
                "BUTTON",
                "Scan Target",
                BS_PUSHBUTTON | WS_TABSTOP,
                18, 194, 136, 34, ID_BTN_SCAN, font_bold,
            );
            let hwnd_btn_disinfect = create_ctrl(
                hwnd,
                "BUTTON",
                "Disinfect All",
                BS_PUSHBUTTON | WS_TABSTOP,
                164, 194, 156, 34, ID_BTN_DISINFECT, font_bold,
            );
            let hwnd_btn_stop = create_ctrl(
                hwnd,
                "BUTTON",
                "Stop",
                BS_PUSHBUTTON | WS_TABSTOP,
                330, 194, 82, 34, ID_BTN_STOP, font_normal,
            );
            let hwnd_btn_export = create_ctrl(
                hwnd,
                "BUTTON",
                "Export Report",
                BS_PUSHBUTTON | WS_TABSTOP,
                422, 194, 118, 34, ID_BTN_EXPORT, font_normal,
            );

            let hwnd_progress = create_ctrl(
                hwnd,
                "msctls_progress32",
                "",
                PBS_SMOOTH,
                554, 194, 354, 15, ID_PROGRESS, font_normal,
            );
            let hwnd_status = create_ctrl(
                hwnd,
                "STATIC",
                "Ready — select a Drive, Folder, or File to scan.",
                SS_LEFT | SS_ENDELLIPSIS,
                554, 212, 354, 18, ID_STATUS_LABEL, font_sub,
            );

            // Section 3: Color-Coded Findings ListView (y = 294..496)
            let hwnd_list = create_ctrl(
                hwnd,
                "SysListView32",
                "",
                WS_BORDER | WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS,
                18, 294, 890, 200, ID_LISTVIEW, font_normal,
            );
            SendMessageW(
                hwnd_list,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                0,
                (LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER) as LPARAM,
            );
            lv_add_column(hwnd_list, 0, "Status", 96);
            lv_add_column(hwnd_list, 1, "Detection / Rule", 230);
            lv_add_column(hwnd_list, 2, "Planned Action / Result", 224);
            lv_add_column(hwnd_list, 3, "File Path", 334);

            // Section 4: Verification & Activity Log (y = 502..602)
            let hwnd_log = create_ctrl(
                hwnd,
                "EDIT",
                "",
                WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY,
                18, 502, 890, 100, ID_LOG_EDIT, font_mono,
            );

            let init_summary = with_ui(|st| {
                st.hwnd_drive_combo = hwnd_drive_combo;
                st.hwnd_path_edit = hwnd_path_edit;
                st.hwnd_chk_recursive = hwnd_chk_recursive;
                st.hwnd_chk_quarantine = hwnd_chk_quarantine;
                st.hwnd_chk_heuristic = hwnd_chk_heuristic;
                st.hwnd_btn_scan = hwnd_btn_scan;
                st.hwnd_btn_disinfect = hwnd_btn_disinfect;
                st.hwnd_btn_stop = hwnd_btn_stop;
                st.hwnd_btn_export = hwnd_btn_export;
                st.hwnd_btn_refresh = hwnd_btn_refresh;
                st.hwnd_btn_folder = hwnd_btn_folder;
                st.hwnd_btn_file = hwnd_btn_file;
                st.hwnd_progress = hwnd_progress;
                st.hwnd_status = hwnd_status;
                st.hwnd_list = hwnd_list;
                st.hwnd_log = hwnd_log;
                st.font_title = font_title;
                st.font_sub = font_sub;
                st.font_bold = font_bold;
                st.font_normal = font_normal;
                st.font_metric = font_metric;
                st.font_mono = font_mono;
                st.integrity_summary.clone()
            });

            append_log(hwnd_log, &init_summary);
            append_log(
                hwnd_log,
                "Ready. Select a Drive, Folder, or Single File and click 'Scan Target' (read-only preview first).",
            );
            refresh_drives();
            update_buttons();
            0
        }
        WM_PAINT => {
            paint_window(hwnd);
            0
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let hdc = wparam as HDC;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COL_TEXT_DARK);
            with_ui(|st| st.brush_bg as LRESULT)
        }
        WM_NOTIFY => {
            let hdr = &*(lparam as *const NMHDR);
            if hdr.idFrom == ID_LISTVIEW && hdr.code == NM_CUSTOMDRAW {
                let cd = &mut *(lparam as *mut NMLVCUSTOMDRAW);
                return match cd.nmcd.dwDrawStage {
                    CDDS_PREPAINT => CDRF_NOTIFYITEMDRAW,
                    CDDS_ITEMPREPAINT => {
                        let row = cd.nmcd.dwItemSpec;
                        with_ui(|st| {
                            if let Some(f) = st.findings.get(row) {
                                let (bg, fg) = match f.status {
                                    FindingStatus::Repaired
                                    | FindingStatus::Restored
                                    | FindingStatus::Quarantined
                                    | FindingStatus::CleanedDat => {
                                        (rgb(232, 248, 238), rgb(17, 99, 41))
                                    }
                                    FindingStatus::Failed => {
                                        (rgb(253, 236, 236), rgb(164, 14, 38))
                                    }
                                    FindingStatus::Skipped => {
                                        (rgb(242, 244, 247), rgb(101, 109, 118))
                                    }
                                    FindingStatus::Detected => match f.kind {
                                        ThreatKind::RepairableSurgical => {
                                            (rgb(255, 246, 224), rgb(125, 78, 0))
                                        }
                                        ThreatKind::RestoreFromDatBackup
                                        | ThreatKind::OrphanCleanBackup
                                        | ThreatKind::RedundantCleanDat => {
                                            (rgb(235, 244, 255), rgb(10, 48, 105))
                                        }
                                        ThreatKind::CompanionMalwareDll
                                        | ThreatKind::ConfirmedInfected
                                        | ThreatKind::HeuristicDll => {
                                            (rgb(253, 236, 236), rgb(164, 14, 38))
                                        }
                                    },
                                };
                                cd.clrTextBk = bg;
                                cd.clrText = fg;
                            }
                        });
                        CDRF_NEWFONT
                    }
                    _ => CDRF_DODEFAULT,
                };
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let code = ((wparam >> 16) & 0xFFFF) as u32;
            match id {
                ID_DRIVE_COMBO if code == CBN_SELCHANGE => {
                    with_ui(|st| {
                        let sel = SendMessageW(st.hwnd_drive_combo, CB_GETCURSEL, 0, 0) as isize;
                        if sel >= 1 && ((sel - 1) as usize) < st.drives.len() {
                            let root = st.drives[(sel - 1) as usize].root.clone();
                            set_text(st.hwnd_path_edit, &root);
                        }
                    });
                }
                ID_DRIVE_REFRESH => refresh_drives(),
                ID_BROWSE_FOLDER => browse_for_folder(hwnd),
                ID_BROWSE_FILE => browse_for_file(hwnd),
                ID_BTN_SCAN => start_scan(hwnd),
                ID_BTN_DISINFECT => start_disinfect(hwnd),
                ID_BTN_STOP => {
                    CANCEL_FLAG.store(true, Ordering::SeqCst);
                    with_ui(|st| set_text(st.hwnd_status, "Stopping..."));
                }
                ID_BTN_EXPORT => export_report(hwnd),
                _ => {}
            }
            0
        }
        WM_APP_UPDATE => {
            let msgs = drain_msgs();
            let mut dirty_cards = false;
            with_ui(|st| {
                for m in msgs {
                    match m {
                        UiMsg::Progress { scanned, path } => {
                            st.scanned_count = scanned;
                            set_text(st.hwnd_status, &format!("Scanning ({}): {}", scanned, path));
                            dirty_cards = true;
                        }
                        UiMsg::Finding(f) => {
                            let idx = st.findings.len() as i32;
                            lv_insert_finding(st.hwnd_list, idx, &f);
                            append_log(
                                st.hwnd_log,
                                &format!("[FOUND] {} -> {}", f.detection, f.path),
                            );
                            st.findings.push(f);
                            dirty_cards = true;
                        }
                        UiMsg::UpdateRow { index, finding } => {
                            if index < st.findings.len() {
                                lv_update_row(st.hwnd_list, index as i32, &finding);
                                st.findings[index] = finding;
                                dirty_cards = true;
                            }
                        }
                        UiMsg::CleanProgress { done, total, path } => {
                            SendMessageW(st.hwnd_progress, PBM_SETPOS, done, 0);
                            set_text(
                                st.hwnd_status,
                                &format!("Cleaning {}/{}: {}", done, total, path),
                            );
                        }
                        UiMsg::Log(line) => append_log(st.hwnd_log, &line),
                    }
                }
            });
            if dirty_cards {
                invalidate_cards(hwnd);
                update_buttons();
            }
            0
        }
        WM_APP_SCAN_DONE => {
            // Drain any final queued items first
            SendMessageW(hwnd, WM_APP_UPDATE, 0, 0);
            let ok = wparam == 1;
            let total = lparam as u64;
            with_ui(|st| {
                st.busy = false;
                if ok {
                    st.scanned_count = total;
                }
                set_progress_marquee(st.hwnd_progress, false);
                SendMessageW(st.hwnd_progress, PBM_SETRANGE32, 0, 100);
                SendMessageW(st.hwnd_progress, PBM_SETPOS, if ok { 100 } else { 0 }, 0);

                if ok {
                    let found = st.findings.len();
                    let status_msg = if CANCEL_FLAG.load(Ordering::Relaxed) {
                        format!(
                            "Scan stopped — {} PE files checked, {} threat(s) found.",
                            total, found
                        )
                    } else if found == 0 {
                        format!("Scan complete — {} PE files checked, NO Floxif threats found!", total)
                    } else {
                        format!(
                            "Scan complete — {} PE files checked, {} threat(s) found! Click 'Disinfect All'.",
                            total, found
                        )
                    };
                    set_text(st.hwnd_status, &status_msg);
                    append_log(st.hwnd_log, &format!("[DONE] {}", status_msg));
                } else {
                    set_text(st.hwnd_status, "Scan failed — see activity log below.");
                }
            });
            invalidate_cards(hwnd);
            update_buttons();
            0
        }
        WM_APP_CLEAN_DONE => {
            SendMessageW(hwnd, WM_APP_UPDATE, 0, 0);
            let ok_cnt = wparam;
            let err_cnt = lparam as usize;
            with_ui(|st| {
                st.busy = false;
                let msg = format!(
                    "Disinfection complete — {} cleaned/repaired, {} error(s).",
                    ok_cnt, err_cnt
                );
                set_text(st.hwnd_status, &msg);
                append_log(st.hwnd_log, &format!("[COMPLETE] {}", msg));
            });
            invalidate_cards(hwnd);
            update_buttons();

            let popup = if err_cnt == 0 {
                format!(
                    "Disinfection finished cleanly!\n\nSuccessfully processed: {} file(s)\nErrors: 0\n\nAll surgical repairs passed cryptographic verification.",
                    ok_cnt
                )
            } else {
                format!(
                    "Disinfection completed with {} error(s).\n\nSuccessfully processed: {} file(s)\nFailed/Locked: {} file(s)\n\nLocked system or running files should be cleaned offline using the WinRestore bootable USB.",
                    err_cnt, ok_cnt, err_cnt
                )
            };
            show_msg(
                hwnd,
                "Disinfection Summary",
                &popup,
                MB_OK | if err_cnt == 0 { MB_ICONINFORMATION } else { MB_ICONWARNING },
            );
            0
        }
        WM_DESTROY => {
            CANCEL_FLAG.store(true, Ordering::SeqCst);
            with_ui(|st| {
                for obj in [
                    st.font_title,
                    st.font_sub,
                    st.font_bold,
                    st.font_normal,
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
        CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: core::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
        *MSG_QUEUE.0.get() = Some(WinMutex::new(Vec::new()));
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
                "Floxif-Scanner — INTEGRITY CHECK FAILED",
                &alert,
                MB_YESNO | MB_ICONERROR | MB_DEFBUTTON1,
            ) == IDYES
            {
                unsafe {
                    CoUninitialize();
                    ExitProcess(1);
                }
            }
            (
                false,
                String::from("INTEGRITY ALERT"),
                format!("[CRITICAL WARNING] INTEGRITY CHECK FAILED: {}", reason),
            )
        }
    };

    unsafe {
        let brush_bg = CreateSolidBrush(COL_BG);
        *UI_STATE.0.get() = Some(ScannerUi {
            hwnd_drive_combo: null_mut(),
            hwnd_path_edit: null_mut(),
            hwnd_chk_recursive: null_mut(),
            hwnd_chk_quarantine: null_mut(),
            hwnd_chk_heuristic: null_mut(),
            hwnd_btn_scan: null_mut(),
            hwnd_btn_disinfect: null_mut(),
            hwnd_btn_stop: null_mut(),
            hwnd_btn_export: null_mut(),
            hwnd_btn_refresh: null_mut(),
            hwnd_btn_folder: null_mut(),
            hwnd_btn_file: null_mut(),
            hwnd_progress: null_mut(),
            hwnd_status: null_mut(),
            hwnd_list: null_mut(),
            hwnd_log: null_mut(),
            font_title: null_mut(),
            font_sub: null_mut(),
            font_bold: null_mut(),
            font_normal: null_mut(),
            font_metric: null_mut(),
            font_mono: null_mut(),
            brush_bg,
            drives: Vec::new(),
            findings: Vec::new(),
            scanned_count: 0,
            busy: false,
            integrity_ok,
            integrity_badge,
            integrity_summary,
        });

        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide("FloxifScannerWnd");
        let title = to_wide("Floxif Disinfection Scanner — Win32/Floxif.H Cleaner (Win7-11)");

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

        let win_w = 942;
        let win_h = 654;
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
        CoUninitialize();
        ExitProcess(0);
    }
}
