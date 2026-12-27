//! Minimal pure-Win32 (`kernel32.dll`, `user32.dll`, `gdi32.dll` ONLY) `#![no_std]` runtime
//! for **100% native Windows 7 / 8 / 10 / 11** compatibility.
//!
//! Zero `VCRUNTIME140.dll`, zero Universal CRT (`api-ms-win-crt-*`), zero Windows 8+
//! `api-ms-win-core-synch-l1-2-0.dll`, and zero PowerShell `Get-Disk` dependencies.

#![allow(non_snake_case, non_camel_case_types, dead_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::{null, null_mut};

pub type HANDLE = *mut c_void;
pub type HWND = *mut c_void;
pub type HINSTANCE = *mut c_void;
pub type HICON = *mut c_void;
pub type HCURSOR = *mut c_void;
pub type HBRUSH = *mut c_void;
pub type HMENU = *mut c_void;
pub type HFONT = *mut c_void;
pub type HGDIOBJ = *mut c_void;
pub type WPARAM = usize;
pub type LPARAM = isize;
pub type LRESULT = isize;
pub type BOOL = i32;

pub const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;

// File / Device access & share flags
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const FILE_SHARE_READ: u32 = 0x0000_0001;
pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
pub const CREATE_ALWAYS: u32 = 2;
pub const OPEN_EXISTING: u32 = 3;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
pub const DRIVE_REMOVABLE: u32 = 2;
pub const DRIVE_FIXED: u32 = 3;
pub const DRIVE_REMOTE: u32 = 4;
pub const DRIVE_CDROM: u32 = 5;
pub const DRIVE_RAMDISK: u32 = 6;
pub const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
pub const FILE_BEGIN: u32 = 0;

// Registry & Security constants (Windows 2000 / XP / 7 / 8 / 10 / 11)
pub type HKEY = *mut c_void;
pub const HKEY_LOCAL_MACHINE: HKEY = 0x8000_0002usize as HKEY;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_WRITE: u32 = 0x0002_0006;
pub const KEY_ALL_ACCESS: u32 = 0x000F_003F;
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const KEY_WOW64_32KEY: u32 = 0x0200;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_QWORD: u32 = 11;
pub const SE_FILE_OBJECT: u32 = 1;
pub const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
pub const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
pub const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
pub const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
pub const SDDL_REVISION_1: u32 = 1;
pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
pub const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
pub const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LUID {
    pub LowPart: u32,
    pub HighPart: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LUID_AND_ATTRIBUTES {
    pub Luid: LUID,
    pub Attributes: u32,
}

#[repr(C)]
pub struct TOKEN_PRIVILEGES {
    pub PrivilegeCount: u32,
    pub Privileges: [LUID_AND_ATTRIBUTES; 1],
}

// Process / Pipe flags
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
pub const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
pub const WAIT_OBJECT_0: u32 = 0x0000_0000;
pub const WAIT_TIMEOUT: u32 = 0x0000_0102;
pub const INFINITE: u32 = 0xFFFF_FFFF;

// Storage IOCTLs (available since Windows Vista / Windows 7!)
pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
pub const IOCTL_DISK_IS_WRITABLE: u32 = 0x0007_0024;
pub const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
pub const IOCTL_DISK_SET_DRIVE_LAYOUT_EX: u32 = 0x0007_C054;
pub const IOCTL_DISK_CREATE_DISK: u32 = 0x0007_C058;
pub const IOCTL_DISK_DELETE_DRIVE_LAYOUT: u32 = 0x0007_C100;
pub const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
pub const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
pub const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
pub const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
pub const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
pub const ERROR_WRITE_PROTECT: u32 = 19;

// Win32 GUI constants
pub const WS_OVERLAPPED: u32 = 0x0000_0000;
pub const WS_CAPTION: u32 = 0x00C0_0000;
pub const WS_SYSMENU: u32 = 0x0008_0000;
pub const WS_MINIMIZEBOX: u32 = 0x0002_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_BORDER: u32 = 0x0080_0000;
pub const WS_VSCROLL: u32 = 0x0020_0000;
pub const WS_TABSTOP: u32 = 0x0001_0000;
pub const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
pub const SW_SHOW: i32 = 5;
pub const COLOR_BTNFACE: usize = 15;
pub const IDC_ARROW: *const u16 = 32512 as *const u16;

pub const BS_PUSHBUTTON: u32 = 0x0000;
pub const BS_GROUPBOX: u32 = 0x0007;
pub const CBS_DROPDOWNLIST: u32 = 0x0003;
pub const CBN_SELCHANGE: u32 = 1;
pub const CB_ADDSTRING: u32 = 0x0143;
pub const CB_GETCURSEL: u32 = 0x0147;
pub const CB_RESETCONTENT: u32 = 0x014B;
pub const CB_SETCURSEL: u32 = 0x014E;
pub const ES_MULTILINE: u32 = 0x0004;
pub const ES_READONLY: u32 = 0x0800;
pub const EM_SETSEL: u32 = 0x00B1;
pub const EM_REPLACESEL: u32 = 0x00C2;

pub const WM_CREATE: u32 = 0x0001;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_APP: u32 = 0x8000;

pub const MB_OK: u32 = 0x0000_0000;
pub const MB_YESNO: u32 = 0x0000_0004;
pub const MB_ICONERROR: u32 = 0x0000_0010;
pub const MB_ICONQUESTION: u32 = 0x0000_0020;
pub const MB_ICONWARNING: u32 = 0x0000_0030;
pub const MB_ICONINFORMATION: u32 = 0x0000_0040;
pub const MB_DEFBUTTON1: u32 = 0x0000_0000;
pub const MB_DEFBUTTON2: u32 = 0x0000_0100;
pub const IDYES: i32 = 6;
pub const IDNO: i32 = 7;

pub const FW_NORMAL: i32 = 400;
pub const FW_SEMIBOLD: i32 = 600;
pub const DEFAULT_CHARSET: u32 = 1;
pub const OUT_DEFAULT_PRECIS: u32 = 0;
pub const CLIP_DEFAULT_PRECIS: u32 = 0;
pub const CLEARTYPE_QUALITY: u32 = 5;
pub const DEFAULT_PITCH: u32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILETIME {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

#[repr(C)]
pub struct WIN32_FIND_DATAW {
    pub dwFileAttributes: u32,
    pub ftCreationTime: FILETIME,
    pub ftLastAccessTime: FILETIME,
    pub ftLastWriteTime: FILETIME,
    pub nFileSizeHigh: u32,
    pub nFileSizeLow: u32,
    pub dwReserved0: u32,
    pub dwReserved1: u32,
    pub cFileName: [u16; 260],
    pub cAlternateFileName: [u16; 14],
}

#[repr(C)]
pub struct CRITICAL_SECTION {
    _opaque: [usize; 6],
}

#[repr(C)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: u32,
    pub lpSecurityDescriptor: *mut c_void,
    pub bInheritHandle: BOOL,
}

#[repr(C)]
pub struct STARTUPINFOW {
    pub cb: u32,
    pub lpReserved: *mut u16,
    pub lpDesktop: *mut u16,
    pub lpTitle: *mut u16,
    pub dwX: u32,
    pub dwY: u32,
    pub dwXSize: u32,
    pub dwYSize: u32,
    pub dwXCountChars: u32,
    pub dwYCountChars: u32,
    pub dwFillAttribute: u32,
    pub dwFlags: u32,
    pub wShowWindow: u16,
    pub cbReserved2: u16,
    pub lpReserved2: *mut u8,
    pub hStdInput: HANDLE,
    pub hStdOutput: HANDLE,
    pub hStdError: HANDLE,
}

#[repr(C)]
pub struct PROCESS_INFORMATION {
    pub hProcess: HANDLE,
    pub hThread: HANDLE,
    pub dwProcessId: u32,
    pub dwThreadId: u32,
}

#[repr(C)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: u32,
    pub wParam: WPARAM,
    pub lParam: LPARAM,
    pub time: u32,
    pub pt: POINT,
}

pub type WNDPROC = Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>;

#[repr(C)]
pub struct WNDCLASSW {
    pub style: u32,
    pub lpfnWndProc: WNDPROC,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HINSTANCE,
    pub hIcon: HICON,
    pub hCursor: HCURSOR,
    pub hbrBackground: HBRUSH,
    pub lpszMenuName: *const u16,
    pub lpszClassName: *const u16,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetProcessHeap() -> HANDLE;
    pub fn HeapAlloc(hHeap: HANDLE, dwFlags: u32, dwBytes: usize) -> *mut c_void;
    pub fn HeapReAlloc(
        hHeap: HANDLE,
        dwFlags: u32,
        lpMem: *mut c_void,
        dwBytes: usize,
    ) -> *mut c_void;
    pub fn HeapFree(hHeap: HANDLE, dwFlags: u32, lpMem: *mut c_void) -> BOOL;
    pub fn ExitProcess(uExitCode: u32) -> !;
    pub fn GetLastError() -> u32;
    pub fn GetVersion() -> u32;
    pub fn GetTickCount() -> u32;
    pub fn Sleep(dwMilliseconds: u32);

    pub fn GetModuleHandleW(lpModuleName: *const u16) -> HINSTANCE;
    pub fn GetModuleFileNameW(hModule: HINSTANCE, lpFilename: *mut u16, nSize: u32) -> u32;
    pub fn GetWindowsDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    pub fn GetTempPathW(nBufferLength: u32, lpBuffer: *mut u16) -> u32;
    pub fn GetLogicalDriveStringsW(nBufferLength: u32, lpBuffer: *mut u16) -> u32;
    pub fn GetLogicalDrives() -> u32;
    pub fn FindFirstVolumeW(lpszVolumeName: *mut u16, cchBufferLength: u32) -> HANDLE;
    pub fn FindNextVolumeW(
        hFindVolume: HANDLE,
        lpszVolumeName: *mut u16,
        cchBufferLength: u32,
    ) -> BOOL;
    pub fn FindVolumeClose(hFindVolume: HANDLE) -> BOOL;
    pub fn GetVolumePathNamesForVolumeNameW(
        lpszVolumeName: *const u16,
        lpszVolumePathNames: *mut u16,
        cchBufferLength: u32,
        lpcchReturnLength: *mut u32,
    ) -> BOOL;
    pub fn SetVolumeMountPointW(
        lpszVolumeMountPoint: *const u16,
        lpszVolumeName: *const u16,
    ) -> BOOL;
    pub fn GetVolumeInformationW(
        lpRootPathName: *const u16,
        lpVolumeNameBuffer: *mut u16,
        nVolumeNameSize: u32,
        lpVolumeSerialNumber: *mut u32,
        lpMaximumComponentLength: *mut u32,
        lpFileSystemFlags: *mut u32,
        lpFileSystemNameBuffer: *mut u16,
        nFileSystemNameSize: u32,
    ) -> BOOL;

    pub fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    pub fn ReadFile(
        hFile: HANDLE,
        lpBuffer: *mut c_void,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    pub fn WriteFile(
        hFile: HANDLE,
        lpBuffer: *const c_void,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    pub fn GetFileSizeEx(hFile: HANDLE, lpFileSize: *mut i64) -> BOOL;
    pub fn SetFilePointerEx(
        hFile: HANDLE,
        liDistanceToMove: i64,
        lpNewFilePointer: *mut i64,
        dwMoveMethod: u32,
    ) -> BOOL;
    pub fn FlushFileBuffers(hFile: HANDLE) -> BOOL;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn CreateDirectoryW(
        lpPathName: *const u16,
        lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
    ) -> BOOL;
    pub fn RemoveDirectoryW(lpPathName: *const u16) -> BOOL;
    pub fn DeleteFileW(lpFileName: *const u16) -> BOOL;
    pub fn GetFileAttributesW(lpFileName: *const u16) -> u32;
    pub fn SetFileAttributesW(lpFileName: *const u16, dwFileAttributes: u32) -> BOOL;
    pub fn MoveFileExW(
        lpExistingFileName: *const u16,
        lpNewFileName: *const u16,
        dwFlags: u32,
    ) -> BOOL;
    pub fn FindFirstFileW(
        lpFileName: *const u16,
        lpFindFileData: *mut WIN32_FIND_DATAW,
    ) -> HANDLE;
    pub fn FindNextFileW(
        hFindFile: HANDLE,
        lpFindFileData: *mut WIN32_FIND_DATAW,
    ) -> BOOL;
    pub fn FindClose(hFindFile: HANDLE) -> BOOL;
    pub fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
    pub fn GetEnvironmentVariableW(
        lpName: *const u16,
        lpBuffer: *mut u16,
        nSize: u32,
    ) -> u32;
    pub fn GetCommandLineW() -> *const u16;
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    pub fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: u32,
        lpInBuffer: *const c_void,
        nInBufferSize: u32,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: u32,
        lpBytesReturned: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> BOOL;

    pub fn CreatePipe(
        hReadPipe: *mut HANDLE,
        hWritePipe: *mut HANDLE,
        lpPipeAttributes: *const SECURITY_ATTRIBUTES,
        nSize: u32,
    ) -> BOOL;
    pub fn PeekNamedPipe(
        hNamedPipe: HANDLE,
        lpBuffer: *mut c_void,
        nBufferSize: u32,
        lpBytesRead: *mut u32,
        lpTotalBytesAvail: *mut u32,
        lpBytesLeftThisMessage: *mut u32,
    ) -> BOOL;
    pub fn TerminateProcess(hProcess: HANDLE, uExitCode: u32) -> BOOL;
    pub fn SetHandleInformation(hObject: HANDLE, dwMask: u32, dwFlags: u32) -> BOOL;
    pub fn CreateProcessW(
        lpApplicationName: *const u16,
        lpCommandLine: *mut u16,
        lpProcessAttributes: *const SECURITY_ATTRIBUTES,
        lpThreadAttributes: *const SECURITY_ATTRIBUTES,
        bInheritHandles: BOOL,
        dwCreationFlags: u32,
        lpEnvironment: *mut c_void,
        lpCurrentDirectory: *const u16,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: u32) -> u32;
    pub fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut u32) -> BOOL;

    pub fn CreateThread(
        lpThreadAttributes: *const SECURITY_ATTRIBUTES,
        dwStackSize: usize,
        lpStartAddress: unsafe extern "system" fn(*mut c_void) -> u32,
        lpParameter: *mut c_void,
        dwCreationFlags: u32,
        lpThreadId: *mut u32,
    ) -> HANDLE;
    pub fn InitializeCriticalSection(lpCriticalSection: *mut CRITICAL_SECTION);
    pub fn EnterCriticalSection(lpCriticalSection: *mut CRITICAL_SECTION);
    pub fn LeaveCriticalSection(lpCriticalSection: *mut CRITICAL_SECTION);
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassW(lpWndClass: *const WNDCLASSW) -> u16;
    pub fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        X: i32,
        Y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: HWND,
        hMenu: HMENU,
        hInstance: HINSTANCE,
        lpParam: *const c_void,
    ) -> HWND;
    pub fn ShowWindow(hWnd: HWND, nCmdShow: i32) -> BOOL;
    pub fn GetMessageW(
        lpMsg: *mut MSG,
        hWnd: HWND,
        wMsgFilterMin: u32,
        wMsgFilterMax: u32,
    ) -> BOOL;
    pub fn TranslateMessage(lpMsg: *const MSG) -> BOOL;
    pub fn DispatchMessageW(lpMsg: *const MSG) -> LRESULT;
    pub fn DefWindowProcW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    pub fn PostMessageW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> BOOL;
    pub fn SendMessageW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    pub fn PostQuitMessage(nExitCode: i32);
    pub fn MessageBoxW(hWnd: HWND, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    pub fn LoadCursorW(hInstance: HINSTANCE, lpCursorName: *const u16) -> HCURSOR;
    pub fn LoadIconW(hInstance: HINSTANCE, lpIconName: *const u16) -> HICON;
    pub fn EnableWindow(hWnd: HWND, bEnable: BOOL) -> BOOL;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateFontW(
        cHeight: i32,
        cWidth: i32,
        cEscapement: i32,
        cOrientation: i32,
        cWeight: i32,
        bItalic: u32,
        bUnderline: u32,
        bStrikeOut: u32,
        iCharSet: u32,
        iOutPrecision: u32,
        iClipPrecision: u32,
        iQuality: u32,
        iPitchAndFamily: u32,
        pszFaceName: *const u16,
    ) -> HFONT;
    pub fn DeleteObject(ho: HGDIOBJ) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn RegCreateKeyExW(
        hKey: HKEY,
        lpSubKey: *const u16,
        Reserved: u32,
        lpClass: *const u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
        phkResult: *mut HKEY,
        lpdwDisposition: *mut u32,
    ) -> i32;
    pub fn RegOpenKeyExW(
        hKey: HKEY,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut HKEY,
    ) -> i32;
    pub fn RegSetValueExW(
        hKey: HKEY,
        lpValueName: *const u16,
        Reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> i32;
    pub fn RegQueryValueExW(
        hKey: HKEY,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> i32;
    pub fn RegDeleteValueW(hKey: HKEY, lpValueName: *const u16) -> i32;
    pub fn RegDeleteKeyW(hKey: HKEY, lpSubKey: *const u16) -> i32;
    pub fn RegCloseKey(hKey: HKEY) -> i32;

    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: *const u16,
        StringSDRevision: u32,
        SecurityDescriptor: *mut *mut c_void,
        SecurityDescriptorSize: *mut u32,
    ) -> BOOL;
    pub fn GetSecurityDescriptorDacl(
        pSecurityDescriptor: *mut c_void,
        lpbDaclPresent: *mut BOOL,
        pDacl: *mut *mut c_void,
        lpbDaclDefaulted: *mut BOOL,
    ) -> BOOL;
    pub fn SetNamedSecurityInfoW(
        pObjectName: *mut u16,
        ObjectType: u32,
        SecurityInfo: u32,
        psidOwner: *mut c_void,
        psidGroup: *mut c_void,
        pDacl: *mut c_void,
        pSacl: *mut c_void,
    ) -> u32;
    pub fn ConvertStringSidToSidW(StringSid: *const u16, Sid: *mut *mut c_void) -> BOOL;
    pub fn OpenProcessToken(
        ProcessHandle: HANDLE,
        DesiredAccess: u32,
        TokenHandle: *mut HANDLE,
    ) -> BOOL;
    pub fn LookupPrivilegeValueW(
        lpSystemName: *const u16,
        lpName: *const u16,
        lpLuid: *mut LUID,
    ) -> BOOL;
    pub fn AdjustTokenPrivileges(
        TokenHandle: HANDLE,
        DisableAllPrivileges: BOOL,
        NewState: *const TOKEN_PRIVILEGES,
        BufferLength: u32,
        PreviousState: *mut c_void,
        ReturnLength: *mut u32,
    ) -> BOOL;
}

/// Thread-safe Win32 `CRITICAL_SECTION` lock (works on Windows XP / 7 / 8 / 10 / 11).
pub struct WinMutex<T> {
    cs: UnsafeCell<CRITICAL_SECTION>,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for WinMutex<T> {}
unsafe impl<T: Send> Send for WinMutex<T> {}

impl<T> WinMutex<T> {
    pub fn new(val: T) -> Self {
        let cs = UnsafeCell::new(CRITICAL_SECTION { _opaque: [0; 6] });
        unsafe { InitializeCriticalSection(cs.get()) };
        Self {
            cs,
            data: UnsafeCell::new(val),
        }
    }

    pub fn with_lock<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        unsafe {
            EnterCriticalSection(self.cs.get());
            let res = f(&mut *self.data.get());
            LeaveCriticalSection(self.cs.get());
            res
        }
    }
}

pub fn to_wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

pub fn from_wide(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

pub fn get_current_exe_path() -> Result<String, String> {
    let mut buf = [0u16; 1024];
    let n = unsafe { GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(format!("GetModuleFileNameW failed (err {})", unsafe {
            GetLastError()
        }));
    }
    Ok(String::from_utf16_lossy(&buf[..n]))
}

pub fn get_windows_dir() -> String {
    let mut buf = [0u16; 512];
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n > 0 && n < buf.len() {
        String::from_utf16_lossy(&buf[..n])
    } else {
        String::from(r"C:\Windows")
    }
}

pub fn get_temp_dir() -> String {
    let mut buf = [0u16; 512];
    let n = unsafe { GetTempPathW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n > 0 && n < buf.len() {
        String::from_utf16_lossy(&buf[..n])
    } else {
        String::from(r"C:\Windows\Temp\")
    }
}

pub fn read_entire_file(path: &str) -> Result<Vec<u8>, String> {
    let w = to_wide(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!(
            "Could not open '{}' (Win32 error {})",
            path,
            unsafe { GetLastError() }
        ));
    }

    let mut sz: i64 = 0;
    if unsafe { GetFileSizeEx(h, &mut sz) } == 0 || sz < 0 || sz > 256 * 1024 * 1024 {
        unsafe { CloseHandle(h) };
        return Err(format!("Invalid file size for '{}'", path));
    }

    let mut data = vec![0u8; sz as usize];
    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(1024 * 1024) as u32;
        let mut got = 0u32;
        let ok = unsafe { ReadFile(h, data[off..].as_mut_ptr() as *mut c_void, chunk, &mut got, null_mut()) };
        if ok == 0 || got == 0 {
            unsafe { CloseHandle(h) };
            return Err(format!("ReadFile failed on '{}'", path));
        }
        off += got as usize;
    }
    unsafe { CloseHandle(h) };
    Ok(data)
}

pub fn write_entire_file(path: &str, data: &[u8]) -> Result<(), String> {
    let w = to_wide(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!(
            "Could not create '{}' (Win32 error {})",
            path,
            unsafe { GetLastError() }
        ));
    }

    let mut off = 0usize;
    while off < data.len() {
        let chunk = (data.len() - off).min(1024 * 1024) as u32;
        let mut wrote = 0u32;
        let ok = unsafe { WriteFile(h, data[off..].as_ptr() as *const c_void, chunk, &mut wrote, null_mut()) };
        if ok == 0 || wrote == 0 {
            let err = unsafe { GetLastError() };
            unsafe { CloseHandle(h) };
            return Err(format!("WriteFile failed on '{}' (err {})", path, err));
        }
        off += wrote as usize;
    }
    unsafe {
        FlushFileBuffers(h);
        CloseHandle(h);
    }
    Ok(())
}

pub fn create_dir_all_win32(path: &str) {
    let mut cur = String::new();
    for (idx, part) in path.split('\\').enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx > 0 {
            cur.push('\\');
        }
        cur.push_str(part);
        if cur.len() > 2 {
            let w = to_wide(&cur);
            unsafe { CreateDirectoryW(w.as_ptr(), null()) };
        }
    }
}

pub fn delete_file_win32(path: &str) {
    let w = to_wide(path);
    unsafe { DeleteFileW(w.as_ptr()) };
}

/// Returns `true` when running on Windows 7 (`6.1`) or Vista (`6.0`).
/// (Without a Win10 manifest, Win10/11 report `6.2`, whereas Win7 always reports `6.1`.)
pub fn is_windows_7_or_older() -> bool {
    let ver = unsafe { GetVersion() };
    let major = ver & 0xFF;
    let minor = (ver >> 8) & 0xFF;
    major < 6 || (major == 6 && minor <= 1)
}

/// Runs a hidden Windows command (e.g., `format.com`) with optional pre-fed stdin bytes
/// (or `NUL` when `stdin_data` is `None`), streams stdout/stderr lines live to `on_line`,
/// and enforces `timeout_secs` with periodic heartbeats.
pub fn run_hidden_process_streaming<F: FnMut(&str)>(
    cmdline: &str,
    stdin_data: Option<&[u8]>,
    timeout_secs: u32,
    mut on_line: F,
) -> Result<(u32, String), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let mut read_pipe: HANDLE = null_mut();
    let mut write_pipe: HANDLE = null_mut();
    if unsafe { CreatePipe(&mut read_pipe, &mut write_pipe, &sa, 0) } == 0 {
        return Err(format!("CreatePipe failed (err {})", unsafe { GetLastError() }));
    }
    unsafe { SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0) };

    // Build stdin handle: either a pre-loaded anonymous pipe (closed write-end -> clean EOF)
    // or an inheritable NUL handle so child processes NEVER hang waiting on console input.
    let mut stdin_handle: HANDLE = null_mut();
    if let Some(bytes) = stdin_data {
        let mut in_r: HANDLE = null_mut();
        let mut in_w: HANDLE = null_mut();
        if unsafe { CreatePipe(&mut in_r, &mut in_w, &sa, (bytes.len() as u32).max(64)) } != 0 {
            unsafe { SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0) };
            let mut written = 0u32;
            if !bytes.is_empty() {
                unsafe {
                    WriteFile(
                        in_w,
                        bytes.as_ptr() as *const c_void,
                        bytes.len() as u32,
                        &mut written,
                        null_mut(),
                    );
                }
            }
            unsafe { CloseHandle(in_w) };
            stdin_handle = in_r;
        }
    }
    if stdin_handle.is_null() {
        let nul_w = to_wide("NUL");
        let nul_in = unsafe {
            CreateFileW(
                nul_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if nul_in != INVALID_HANDLE_VALUE {
            stdin_handle = nul_in;
        }
    }

    let si = STARTUPINFOW {
        cb: core::mem::size_of::<STARTUPINFOW>() as u32,
        lpReserved: null_mut(),
        lpDesktop: null_mut(),
        lpTitle: null_mut(),
        dwX: 0,
        dwY: 0,
        dwXSize: 0,
        dwYSize: 0,
        dwXCountChars: 0,
        dwYCountChars: 0,
        dwFillAttribute: 0,
        dwFlags: STARTF_USESTDHANDLES,
        wShowWindow: 0,
        cbReserved2: 0,
        lpReserved2: null_mut(),
        hStdInput: stdin_handle,
        hStdOutput: write_pipe,
        hStdError: write_pipe,
    };
    let mut pi = PROCESS_INFORMATION {
        hProcess: null_mut(),
        hThread: null_mut(),
        dwProcessId: 0,
        dwThreadId: 0,
    };

    let mut cmd_w = to_wide(cmdline);
    let ok = unsafe {
        CreateProcessW(
            null(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_NO_WINDOW,
            null_mut(),
            null(),
            &si,
            &mut pi,
        )
    };
    unsafe {
        CloseHandle(write_pipe);
        if !stdin_handle.is_null() {
            CloseHandle(stdin_handle);
        }
    }

    if ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(read_pipe) };
        return Err(format!("CreateProcessW failed (err {}) for '{}'", err, cmdline));
    }

    let mut output_bytes = Vec::new();
    let mut line_buf = Vec::new();
    let mut buf = [0u8; 2048];
    let mut elapsed_ms: u32 = 0;
    let max_ms = timeout_secs.saturating_mul(1000);
    let mut timed_out = false;

    loop {
        // Drain any immediately available bytes without blocking
        let mut avail = 0u32;
        let peek_ok = unsafe {
            PeekNamedPipe(read_pipe, null_mut(), 0, null_mut(), &mut avail, null_mut())
        };
        if peek_ok != 0 && avail > 0 {
            let to_read = (avail as usize).min(buf.len()) as u32;
            let mut got = 0u32;
            let r = unsafe {
                ReadFile(
                    read_pipe,
                    buf.as_mut_ptr() as *mut c_void,
                    to_read,
                    &mut got,
                    null_mut(),
                )
            };
            if r != 0 && got > 0 {
                let slice = &buf[..got as usize];
                output_bytes.extend_from_slice(slice);
                for &b in slice {
                    if b == b'\n' {
                        let line = String::from_utf8_lossy(&line_buf);
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            on_line(trimmed);
                        }
                        line_buf.clear();
                    } else if b != b'\r' {
                        line_buf.push(b);
                    }
                }
                continue;
            }
        }

        // Check whether child process has exited
        let wait_res = unsafe { WaitForSingleObject(pi.hProcess, 100) };
        if wait_res == WAIT_OBJECT_0 {
            // Final pipe drain after exit
            loop {
                let mut avail2 = 0u32;
                if unsafe {
                    PeekNamedPipe(read_pipe, null_mut(), 0, null_mut(), &mut avail2, null_mut())
                } == 0
                    || avail2 == 0
                {
                    break;
                }
                let to_read = (avail2 as usize).min(buf.len()) as u32;
                let mut got = 0u32;
                if unsafe {
                    ReadFile(
                        read_pipe,
                        buf.as_mut_ptr() as *mut c_void,
                        to_read,
                        &mut got,
                        null_mut(),
                    )
                } == 0
                    || got == 0
                {
                    break;
                }
                let slice = &buf[..got as usize];
                output_bytes.extend_from_slice(slice);
                for &b in slice {
                    if b == b'\n' {
                        let line = String::from_utf8_lossy(&line_buf);
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            on_line(trimmed);
                        }
                        line_buf.clear();
                    } else if b != b'\r' {
                        line_buf.push(b);
                    }
                }
            }
            break;
        }

        elapsed_ms = elapsed_ms.saturating_add(100);
        if elapsed_ms % 15_000 == 0 {
            let hb = format!("... still working ({}s / max {}s)", elapsed_ms / 1000, timeout_secs);
            on_line(&hb);
        }
        if elapsed_ms >= max_ms {
            timed_out = true;
            unsafe { TerminateProcess(pi.hProcess, 124) };
            break;
        }
    }

    if !line_buf.is_empty() {
        let line = String::from_utf8_lossy(&line_buf);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            on_line(trimmed);
        }
    }

    let mut exit_code = 1u32;
    unsafe {
        GetExitCodeProcess(pi.hProcess, &mut exit_code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(read_pipe);
    }

    let text = String::from_utf8_lossy(&output_bytes).into_owned();
    if timed_out {
        return Err(format!(
            "Command timed out after {}s (close Explorer windows on the USB, unplug/replug it, or restart the 'Virtual Disk' service).\nLast output:\n{}",
            timeout_secs,
            text.trim()
        ));
    }
    Ok((exit_code, text))
}
