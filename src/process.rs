//! Target process discovery, module bases, memory access and thread control.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use crate::winapi::*;

pub struct ProcessGuard(HANDLE);

impl ProcessGuard {
    pub fn handle(&self) -> HANDLE {
        self.0
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub struct SuspendedThreads {
    pub handles: Vec<HANDLE>,
}

impl Drop for SuspendedThreads {
    fn drop(&mut self) {
        unsafe {
            for &handle in &self.handles {
                ResumeThread(handle);
                CloseHandle(handle);
            }
        }
    }
}

/// Descriptor of the target process and the modules involved in the hook.
pub struct Target {
    pub pid: u32,
    pub process: ProcessGuard,
    pub ntdll_base: usize,
    pub shell32_base: usize,
    pub query_rva: usize,
    pub query_addr: usize,
    pub local_stub: [u8; 24],
}

impl Target {
    pub fn open(pid: u32) -> Result<Self, String> {
        let raw_handle = unsafe {
            OpenProcess(
                PROCESS_VM_OPERATION
                    | PROCESS_VM_READ
                    | PROCESS_VM_WRITE
                    | PROCESS_QUERY_INFORMATION,
                0,
                pid,
            )
        };
        if raw_handle.is_null() {
            return Err(format!(
                "OpenProcess(pid={pid}) failed: {}. Explorer may be protected (PPL/EDR) or the \
                 architecture/session may differ",
                last_error()
            ));
        }
        let process = ProcessGuard(raw_handle);

        // System DLLs are shared image sections mapped at the same ASLR base
        // in all processes (the base is chosen once per boot). Use our local
        // module bases directly; no remote module enumeration is required.
        let ntdll_base = local_module_base("ntdll.dll")?;
        let shell32_base = local_module_base("shell32.dll")?;

        let local_ntdll = ntdll_base as HMODULE;
        let local_proc_name = b"NtQuerySystemInformation\0";
        let local_proc = unsafe { GetProcAddress(local_ntdll, local_proc_name.as_ptr()) };
        if local_proc.is_null() {
            return Err("GetProcAddress(ntdll!NtQuerySystemInformation) failed".to_string());
        }

        let query_rva = local_proc as usize - ntdll_base;
        let query_addr = ntdll_base + query_rva;

        // Pristine stub from our own ntdll: used for validation and --undo.
        let mut local_stub = [0u8; 24];
        unsafe {
            std::ptr::copy_nonoverlapping(local_proc as *const u8, local_stub.as_mut_ptr(), 24);
        }
        if local_stub[0..3] != [0x4C, 0x8B, 0xD1] || local_stub[3] != 0xB8 {
            return Err(format!(
                "unexpected local ntdll!NtQuerySystemInformation stub: {}",
                hex(&local_stub[..12])
            ));
        }

        Ok(Self {
            pid,
            process,
            ntdll_base,
            shell32_base,
            query_rva,
            query_addr,
            local_stub,
        })
    }
}

pub fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buffer = [0u16; 260];
        let mut size = buffer.len() as DWORD;
        let ok = QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(process);
        if ok == 0 || size == 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&buffer[..size as usize]))
        }
    }
}

pub fn find_desktop_pid() -> Result<u32, String> {
    unsafe {
        // GetShellWindow() returns the HWND of the shell's desktop window for
        // the current window station/desktop. Its owner is the desktop shell
        // process (normally the main explorer.exe), not folder-window
        // explorer.exe instances.
        let mut hwnd = GetShellWindow();
        if hwnd.is_null() {
            // Fallback for shells that do not register the shell window.
            let class = wide("Progman");
            hwnd = FindWindowW(class.as_ptr(), null());
        }
        if hwnd.is_null() {
            let class2 = wide("Shell_TrayWnd");
            hwnd = FindWindowW(class2.as_ptr(), null());
        }
        if hwnd.is_null() {
            return Err(
                "cannot find the shell desktop window (GetShellWindow/Progman/Shell_TrayWnd)"
                    .to_string(),
            );
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return Err(format!("GetWindowThreadProcessId failed: {}", last_error()));
        }
        Ok(pid)
    }
}

/// System DLL image sections are shared across processes and their ASLR base
/// is chosen once per boot, so ntdll.dll / shell32.dll have the same base in
/// our process and in explorer.exe. Load shell32.dll locally if needed and
/// use the local module handle as the target base.
pub fn local_module_base(module_name: &str) -> Result<usize, String> {
    unsafe {
        let name = wide(module_name);
        let mut module = GetModuleHandleW(name.as_ptr());
        if module.is_null() {
            module = LoadLibraryW(name.as_ptr());
        }
        if module.is_null() {
            return Err(format!(
                "cannot load {module_name} locally: {}",
                last_error()
            ));
        }
        Ok(module as usize)
    }
}

// ---------------------------------------------------------------------------
// Memory helpers
// ---------------------------------------------------------------------------

/// Reads bytes from our own address space (used to get pristine code from
/// locally mapped system DLLs).
pub fn read_local(address: usize, size: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; size];
    unsafe {
        std::ptr::copy_nonoverlapping(address as *const u8, buffer.as_mut_ptr(), size);
    }
    buffer
}

pub fn read_remote(process: HANDLE, address: usize, buffer: &mut [u8]) -> Result<(), String> {
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            address as LPCVOID,
            buffer.as_mut_ptr() as LPVOID,
            buffer.len(),
            &mut read,
        )
    };
    if ok == 0 {
        return Err(format!(
            "ReadProcessMemory(0x{address:X}, {} bytes): {}",
            buffer.len(),
            last_error()
        ));
    }
    if read != buffer.len() {
        return Err(format!(
            "ReadProcessMemory(0x{address:X}): short read {}/{}",
            read,
            buffer.len()
        ));
    }
    Ok(())
}

pub fn write_remote(process: HANDLE, address: usize, buffer: &[u8]) -> Result<(), String> {
    let mut written = 0usize;
    let ok = unsafe {
        WriteProcessMemory(
            process,
            address as LPVOID,
            buffer.as_ptr() as LPCVOID,
            buffer.len(),
            &mut written,
        )
    };
    if ok == 0 {
        return Err(format!(
            "WriteProcessMemory(0x{address:X}, {} bytes): {}",
            buffer.len(),
            last_error()
        ));
    }
    if written != buffer.len() {
        return Err(format!(
            "WriteProcessMemory(0x{address:X}): short write {}/{}",
            written,
            buffer.len()
        ));
    }
    Ok(())
}

pub fn protect_remote(
    process: HANDLE,
    address: usize,
    size: usize,
    new_protect: DWORD,
) -> Result<DWORD, String> {
    let mut old = 0u32;
    let ok = unsafe { VirtualProtectEx(process, address as LPVOID, size, new_protect, &mut old) };
    if ok == 0 {
        return Err(format!(
            "VirtualProtectEx(0x{address:X}, {}, 0x{new_protect:X}): {}",
            size,
            last_error()
        ));
    }
    Ok(old)
}

pub fn alloc_remote(process: HANDLE, size: usize, protect: DWORD) -> Result<LPVOID, String> {
    let address =
        unsafe { VirtualAllocEx(process, null_mut(), size, MEM_COMMIT | MEM_RESERVE, protect) };
    if address.is_null() {
        return Err(format!(
            "VirtualAllocEx(0x{protect:X}) failed: {}",
            last_error()
        ));
    }
    Ok(address)
}

pub fn free_remote(process: HANDLE, address: LPVOID) -> Result<(), String> {
    let ok = unsafe { VirtualFreeEx(process, address, 0, MEM_RELEASE) };
    if ok == 0 {
        return Err(format!(
            "VirtualFreeEx(0x{:X}) failed: {}",
            address as usize,
            last_error()
        ));
    }
    Ok(())
}

pub fn query_local_code_integrity_options() -> Option<u32> {
    let mut info = SYSTEM_CODEINTEGRITY_INFORMATION {
        length: size_of::<SYSTEM_CODEINTEGRITY_INFORMATION>() as u32,
        options: 0,
    };
    let mut ret = 0u32;
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_CODE_INTEGRITY_INFORMATION,
            &mut info as *mut _ as *mut c_void,
            size_of::<SYSTEM_CODEINTEGRITY_INFORMATION>() as u32,
            &mut ret,
        )
    };
    if status >= 0 {
        Some(info.options)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Thread suspension
// ---------------------------------------------------------------------------

pub fn suspend_process_threads(pid: u32) -> Result<SuspendedThreads, String> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(format!(
                "CreateToolhelp32Snapshot(threads): {}",
                last_error()
            ));
        }

        let mut entry: THREADENTRY32 = zeroed();
        entry.dw_size = size_of::<THREADENTRY32>() as u32;

        let mut handles = Vec::new();
        let mut ok = Thread32First(snapshot, &mut entry);
        while ok != 0 {
            if entry.th32_owner_process_id == pid {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32_thread_id);
                if !thread.is_null() {
                    if SuspendThread(thread) == u32::MAX {
                        CloseHandle(thread);
                    } else {
                        handles.push(thread);
                    }
                }
            }
            ok = Thread32Next(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
        Ok(SuspendedThreads { handles })
    }
}
