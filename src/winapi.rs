//! Raw Win32 FFI declarations, constants, and tiny shared helpers.

#![allow(non_camel_case_types)]

use std::ffi::c_void;
use std::io;

pub type HANDLE = *mut c_void;
pub type HWND = *mut c_void;
pub type HMODULE = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type UINT = u32;
pub type LONG = i32;
pub type SIZE_T = usize;
pub type LPVOID = *mut c_void;
pub type LPCVOID = *const c_void;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

// Process access rights
pub const PROCESS_VM_OPERATION: DWORD = 0x0008;
pub const PROCESS_VM_READ: DWORD = 0x0010;
pub const PROCESS_VM_WRITE: DWORD = 0x0020;
pub const PROCESS_QUERY_INFORMATION: DWORD = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;

// Thread access rights
pub const THREAD_SUSPEND_RESUME: DWORD = 0x0002;

// Toolhelp snapshot flag for thread enumeration (not used for PID/modules)
pub const TH32CS_SNAPTHREAD: DWORD = 0x00000004;

// Memory protection / allocation
pub const PAGE_EXECUTE_READ: DWORD = 0x20;
pub const PAGE_EXECUTE_READWRITE: DWORD = 0x40;
pub const MEM_COMMIT: DWORD = 0x00001000;
pub const MEM_RESERVE: DWORD = 0x00002000;
pub const MEM_RELEASE: DWORD = 0x00008000;

// RedrawWindow flags
pub const RDW_INVALIDATE: UINT = 0x0001;
pub const RDW_ERASE: UINT = 0x0004;
pub const RDW_ALLCHILDREN: UINT = 0x0080;
pub const RDW_UPDATENOW: UINT = 0x0100;

// SystemParametersInfo actions / flags
pub const SPI_GETDESKWALLPAPER: UINT = 0x0073;
pub const SPI_SETDESKWALLPAPER: UINT = 0x0014;
pub const SPIF_UPDATEINIFILE: UINT = 0x0001;
pub const SPIF_SENDCHANGE: UINT = 0x0002;

// SystemInformationClass
pub const SYSTEM_CODE_INTEGRITY_INFORMATION: u32 = 103;

pub const CODEINTEGRITY_OPTION_TESTSIGN: u32 = 0x0000_0002;
pub const CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED: u32 = 0x0000_0080;

#[repr(C)]
pub struct THREADENTRY32 {
    pub dw_size: DWORD,
    pub cnt_usage: DWORD,
    pub th32_thread_id: DWORD,
    pub th32_owner_process_id: DWORD,
    pub tp_base_pri: LONG,
    pub tp_delta_pri: LONG,
    pub dw_flags: DWORD,
}

#[repr(C)]
pub struct SYSTEM_CODEINTEGRITY_INFORMATION {
    pub length: u32,
    pub options: u32,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn OpenProcess(
        dw_desired_access: DWORD,
        b_inherit_handle: BOOL,
        dw_process_id: DWORD,
    ) -> HANDLE;
    pub fn CloseHandle(h_object: HANDLE) -> BOOL;
    pub fn GetCurrentProcessId() -> DWORD;
    pub fn ProcessIdToSessionId(dw_process_id: DWORD, p_session_id: *mut DWORD) -> BOOL;
    pub fn CreateToolhelp32Snapshot(dw_flags: DWORD, th32_process_id: DWORD) -> HANDLE;
    pub fn Thread32First(h_snapshot: HANDLE, lpte: *mut THREADENTRY32) -> BOOL;
    pub fn Thread32Next(h_snapshot: HANDLE, lpte: *mut THREADENTRY32) -> BOOL;
    pub fn OpenThread(
        dw_desired_access: DWORD,
        b_inherit_handle: BOOL,
        dw_thread_id: DWORD,
    ) -> HANDLE;
    pub fn SuspendThread(h_thread: HANDLE) -> DWORD;
    pub fn ResumeThread(h_thread: HANDLE) -> DWORD;
    pub fn LoadLibraryW(lp_lib_file_name: *const u16) -> HMODULE;
    pub fn QueryFullProcessImageNameW(
        h_process: HANDLE,
        dw_flags: DWORD,
        lp_exe_name: *mut u16,
        lpdw_size: *mut DWORD,
    ) -> BOOL;
    pub fn VirtualAllocEx(
        h_process: HANDLE,
        lp_address: LPVOID,
        dw_size: SIZE_T,
        fl_allocation_type: DWORD,
        fl_protect: DWORD,
    ) -> LPVOID;
    pub fn VirtualFreeEx(
        h_process: HANDLE,
        lp_address: LPVOID,
        dw_size: SIZE_T,
        dw_free_type: DWORD,
    ) -> BOOL;
    pub fn VirtualProtectEx(
        h_process: HANDLE,
        lp_address: LPVOID,
        dw_size: SIZE_T,
        fl_new_protect: DWORD,
        lpfl_old_protect: *mut DWORD,
    ) -> BOOL;
    pub fn WriteProcessMemory(
        h_process: HANDLE,
        lp_base_address: LPVOID,
        lp_buffer: LPCVOID,
        n_size: SIZE_T,
        lp_number_of_bytes_written: *mut SIZE_T,
    ) -> BOOL;
    pub fn ReadProcessMemory(
        h_process: HANDLE,
        lp_base_address: LPCVOID,
        lp_buffer: LPVOID,
        n_size: SIZE_T,
        lp_number_of_bytes_read: *mut SIZE_T,
    ) -> BOOL;
    pub fn FlushInstructionCache(
        h_process: HANDLE,
        lp_base_address: LPCVOID,
        dw_size: SIZE_T,
    ) -> BOOL;
    pub fn GetModuleHandleW(lp_module_name: *const u16) -> HMODULE;
    pub fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> LPVOID;
}

#[link(name = "user32")]
extern "system" {
    pub fn GetShellWindow() -> HWND;
    pub fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> HWND;
    pub fn GetWindowThreadProcessId(h_wnd: HWND, lpdw_process_id: *mut DWORD) -> DWORD;
    pub fn GetDesktopWindow() -> HWND;
    pub fn RedrawWindow(
        h_wnd: HWND,
        lprc_update: *const c_void,
        hrgn_update: HANDLE,
        flags: UINT,
    ) -> BOOL;
    pub fn SystemParametersInfoW(
        ui_action: UINT,
        ui_param: UINT,
        pv_param: LPVOID,
        f_win_ini: UINT,
    ) -> BOOL;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

pub fn last_error() -> String {
    io::Error::last_os_error().to_string()
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i != 0 {
            out.push(' ');
        }
        out.push_str(&format!("{b:02X}"));
    }
    out
}
