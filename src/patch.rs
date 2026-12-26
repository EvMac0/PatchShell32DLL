//! Locating the shell32 watermark check and applying/removing the hooks.

use std::ptr::{null, null_mut};
use std::time::Duration;

use crate::filter::{
    build_absolute_jump, build_custom_text_stub, build_filter_stub, custom_text_max_units,
    hooked_filter_address, is_custom_text_stub, matches_prologue, matches_prologue_at,
    CUSTOM_TEXT_STUB_PREFIX_LEN, PROLOGUE_PATTERN_LEN,
};
use crate::process::{
    alloc_remote, free_remote, protect_remote, read_local, read_remote, suspend_process_threads,
    write_remote, Target,
};
use crate::winapi::*;

// Known shell32.dll RVAs from Windows 11 26100.9949.
const KNOWN_TEST_SIGNING_RVA: u32 = 0x0010_2748;
// At +0x34 there is: 48 FF 15 <disp32>  (call qword ptr [shell32!__imp_NtQuerySystemInformation])
const CALL_TO_NTQUERY_OFFSET: usize = 0x34;
// Return address after that 7-byte call.
const RETURN_AFTER_CALL_OFFSET: u32 = 0x3B;

// CDesktopWatermark::s_GetTestModeString(buf) — fills the first watermark line.
// Known RVA for 26100.9949; other builds are located by signature scan.
const KNOWN_TEST_MODE_STRING_RVA: u32 = 0x0006_7088;
const TEST_MODE_STRING_PROLOGUE: &[u8] = &[
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x40, 0x33,
];
// Resource string ID "Test Mode" / "Тестовый режим" referenced by the function.
const TEST_MODE_STRING_ID: u32 = 0x8140;

const FILTER_FREE_DELAY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct PatchOptions {
    pub dry_run: bool,
    pub refresh: bool,
    /// If set, replace the "Test Mode" line with this text instead of hiding
    /// the whole watermark.
    pub text: Option<String>,
}

// ---------------------------------------------------------------------------
// State inspection helpers
// ---------------------------------------------------------------------------

enum NtdllHookState {
    Original,
    Hooked(usize),
}

fn ntdll_hook_state(target: &Target) -> Result<NtdllHookState, String> {
    let process = target.process.handle();
    let mut stub = [0u8; 24];
    read_remote(process, target.query_addr, &mut stub)?;

    if stub[..12] == target.local_stub[..12] {
        return Ok(NtdllHookState::Original);
    }
    if let Some(filter_addr) = hooked_filter_address(&stub) {
        return Ok(NtdllHookState::Hooked(filter_addr));
    }
    Err(format!(
        "unexpected ntdll!NtQuerySystemInformation bytes at 0x{:X}: {}; \
         expected our 12-byte hook or the original stub",
        target.query_addr,
        hex(&stub[..12])
    ))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// Returns `(RVA, size)` of executable sections of a locally mapped module.
fn local_executable_sections(module_base: usize) -> Result<Vec<(u32, usize)>, String> {
    let dos = read_local(module_base, 0x40);
    if dos.len() < 0x40 || &dos[0..2] != b"MZ" {
        return Err("local shell32.dll: invalid DOS header".to_string());
    }
    let pe_offset = read_u32_le(&dos, 0x3C).ok_or("truncated DOS header")? as usize;

    let nt = read_local(module_base + pe_offset, 0x18);
    if nt.len() < 0x18 || &nt[0..4] != b"PE\0\0" {
        return Err("local shell32.dll: invalid PE header".to_string());
    }
    let number_of_sections = read_u16_le(&nt, 6).ok_or("truncated COFF header")? as usize;
    let optional_header_size = read_u16_le(&nt, 20).ok_or("truncated COFF header")? as usize;
    if number_of_sections == 0 || number_of_sections > 96 {
        return Err(format!(
            "local shell32.dll: suspicious number of sections {number_of_sections}"
        ));
    }

    let sections_offset = pe_offset + 24 + optional_header_size;
    let raw_sections = read_local(module_base + sections_offset, number_of_sections * 40);
    let mut sections = Vec::new();
    for entry in raw_sections.chunks_exact(40) {
        let virtual_size = read_u32_le(entry, 8).unwrap_or(0) as usize;
        let virtual_address = read_u32_le(entry, 12).unwrap_or(0);
        let raw_size = read_u32_le(entry, 16).unwrap_or(0) as usize;
        let characteristics = read_u32_le(entry, 36).unwrap_or(0);
        let size = if virtual_size != 0 {
            virtual_size
        } else {
            raw_size
        };
        if characteristics & 0x2000_0000 != 0 && size != 0 {
            sections.push((virtual_address, size));
        }
    }
    if sections.is_empty() {
        return Err("local shell32.dll: no executable sections found".to_string());
    }
    Ok(sections)
}

/// Looks up the RUNTIME_FUNCTION entry in the local module's `.pdata` and
/// returns the function size in bytes.
fn local_function_size(module_base: usize, function_rva: u32) -> Result<usize, String> {
    let dos = read_local(module_base, 0x40);
    if dos.len() < 0x40 || &dos[0..2] != b"MZ" {
        return Err("local shell32.dll: invalid DOS header".to_string());
    }
    let pe_offset = read_u32_le(&dos, 0x3C).ok_or("truncated DOS header")? as usize;

    let nt = read_local(module_base + pe_offset, 0x100);
    if nt.len() < 0x100 || &nt[0..4] != b"PE\0\0" {
        return Err("local shell32.dll: invalid PE header".to_string());
    }
    let optional_header = 24usize;
    let magic = read_u16_le(&nt, optional_header).ok_or("truncated optional header")?;
    if magic != 0x20B {
        return Err(format!(
            "local shell32.dll: unsupported optional header magic 0x{magic:X}"
        ));
    }
    let data_directory = optional_header + 112;
    let exception_dir = data_directory + 3 * 8;
    let pdata_rva = read_u32_le(&nt, exception_dir).ok_or("truncated data directory")?;
    let pdata_size =
        read_u32_le(&nt, exception_dir + 4).ok_or("truncated data directory")? as usize;
    if pdata_rva == 0 || pdata_size < 12 {
        return Err("local shell32.dll: no .pdata exception directory".to_string());
    }

    let pdata = read_local(module_base + pdata_rva as usize, pdata_size);
    for entry in pdata.chunks_exact(12) {
        let begin = read_u32_le(entry, 0).unwrap_or(0);
        let end = read_u32_le(entry, 4).unwrap_or(0);
        if begin == function_rva && end > begin {
            return Ok((end - begin) as usize);
        }
    }
    Err(format!(
        "local shell32.dll: RVA 0x{function_rva:X} was not found in .pdata"
    ))
}

fn function_references_string_id(function_bytes: &[u8], id: u32) -> bool {
    let needle = id.to_le_bytes();
    function_bytes.windows(needle.len()).any(|w| w == needle)
}

#[derive(Debug, Clone, Copy)]
struct TestModeFunction {
    rva: u32,
    address: usize,
    size: usize,
}

fn validate_test_mode_candidate(
    target: &Target,
    rva: u32,
    prefix: &[u8],
) -> Option<TestModeFunction> {
    if prefix.len() < TEST_MODE_STRING_PROLOGUE.len()
        || prefix[..TEST_MODE_STRING_PROLOGUE.len()] != *TEST_MODE_STRING_PROLOGUE
    {
        return None;
    }
    let size = local_function_size(target.shell32_base, rva).ok()?;
    if size < CUSTOM_TEXT_STUB_PREFIX_LEN + 2 {
        return None;
    }
    let address = target.shell32_base + rva as usize;
    let function_bytes = read_local(address, size);
    if !function_references_string_id(&function_bytes, TEST_MODE_STRING_ID) {
        return None;
    }
    Some(TestModeFunction { rva, address, size })
}

/// Locates CDesktopWatermark::s_GetTestModeString:
///   1. known RVA for 26100.9949 (validated prologue + string ID + .pdata size);
///   2. fallback: scan executable sections of local shell32.dll for the
///      prologue, then validate function size via .pdata and that the function
///      references resource string ID 0x8140 ("Test Mode").
fn locate_test_mode_string(target: &Target) -> Result<TestModeFunction, String> {
    let base = target.shell32_base;

    // Fast path: known RVA.
    if let Ok(size) = local_function_size(base, KNOWN_TEST_MODE_STRING_RVA) {
        if size >= TEST_MODE_STRING_PROLOGUE.len() {
            let candidate = read_local(base + KNOWN_TEST_MODE_STRING_RVA as usize, size);
            if let Some(function) =
                validate_test_mode_candidate(target, KNOWN_TEST_MODE_STRING_RVA, &candidate)
            {
                return Ok(function);
            }
        }
    }

    // Signature scan over executable sections.
    for (section_rva, section_size) in local_executable_sections(base)? {
        let bytes = read_local(base + section_rva as usize, section_size);
        if bytes.len() < TEST_MODE_STRING_PROLOGUE.len() {
            continue;
        }
        for offset in 0..=(bytes.len() - TEST_MODE_STRING_PROLOGUE.len()) {
            if bytes[offset..offset + TEST_MODE_STRING_PROLOGUE.len()] != *TEST_MODE_STRING_PROLOGUE
            {
                continue;
            }
            let Some(rva) = section_rva.checked_add(offset as u32) else {
                continue;
            };
            if let Some(function) = validate_test_mode_candidate(target, rva, &bytes[offset..]) {
                return Ok(function);
            }
        }
    }

    Err(format!(
        "unsupported shell32.dll build: cannot locate CDesktopWatermark::s_GetTestModeString \
         (known RVA 0x{KNOWN_TEST_MODE_STRING_RVA:X} and signature scan failed)"
    ))
}

/// Returns `(function site, pristine local function bytes, custom stub installed)`.
fn custom_text_patch_state(target: &Target) -> Result<(TestModeFunction, Vec<u8>, bool), String> {
    let process = target.process.handle();
    let function = locate_test_mode_string(target)?;
    let original = read_local(function.address, function.size);

    let mut prefix = [0u8; CUSTOM_TEXT_STUB_PREFIX_LEN];
    read_remote(process, function.address, &mut prefix)?;
    if is_custom_text_stub(&prefix) {
        return Ok((function, original, true));
    }
    if prefix[..] != original[..CUSTOM_TEXT_STUB_PREFIX_LEN] {
        return Err(format!(
            "unexpected CDesktopWatermark::s_GetTestModeString bytes at 0x{:X}: {}",
            function.address,
            hex(&prefix)
        ));
    }
    Ok((function, original, false))
}

/// Writes code/data into a remote process: makes the range RWX, writes,
/// flushes the instruction cache, restores the previous page protection.
fn write_remote_code(process: HANDLE, address: usize, bytes: &[u8]) -> Result<(), String> {
    let old_protect = protect_remote(process, address, bytes.len(), PAGE_EXECUTE_READWRITE)?;
    if let Err(error) = write_remote(process, address, bytes) {
        let _ = protect_remote(process, address, bytes.len(), old_protect);
        return Err(error);
    }
    if unsafe { FlushInstructionCache(process, address as LPCVOID, bytes.len()) } == 0 {
        println!(
            "[!] warning: FlushInstructionCache failed: {}",
            last_error()
        );
    }
    if let Err(error) = protect_remote(process, address, bytes.len(), old_protect) {
        println!("[!] warning: could not restore page protection: {error}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// shell32 watermark call lookup
// ---------------------------------------------------------------------------

fn find_watermark_return_rva(target: &Target) -> Result<u32, String> {
    let process = target.process.handle();
    let shell32_base = target.shell32_base;

    // Fast path: known RVA for shell32.dll 10.0.26100.9949.
    let mut header = [0u8; 0x40];
    if read_remote(
        process,
        shell32_base + KNOWN_TEST_SIGNING_RVA as usize,
        &mut header,
    )
    .is_ok()
        && matches_prologue(&header)
        && header[CALL_TO_NTQUERY_OFFSET..CALL_TO_NTQUERY_OFFSET + 3] == [0x48, 0xFF, 0x15]
    {
        return Ok(KNOWN_TEST_SIGNING_RVA + RETURN_AFTER_CALL_OFFSET);
    }

    // Fallback: scan the first 2 MiB of shell32 for the function prologue.
    let mut image = vec![0u8; 0x20_0000];
    read_remote(process, shell32_base, &mut image)?;

    if image.len() >= PROLOGUE_PATTERN_LEN {
        for offset in 0..=(image.len() - PROLOGUE_PATTERN_LEN) {
            if !matches_prologue_at(&image, offset) {
                continue;
            }
            let call_pos = offset + CALL_TO_NTQUERY_OFFSET;
            if call_pos + 3 <= image.len() && image[call_pos..call_pos + 3] == [0x48, 0xFF, 0x15] {
                let rva = (offset as u32)
                    .checked_add(RETURN_AFTER_CALL_OFFSET)
                    .ok_or_else(|| {
                        "shell32 RVA overflow while scanning for watermark call".to_string()
                    })?;
                return Ok(rva);
            }
        }
    }

    Err(format!(
        "unsupported shell32.dll build: cannot locate CDesktopWatermark::s_IsTestSigningEnabled \
         around RVA 0x{KNOWN_TEST_SIGNING_RVA:X} and pattern scan failed"
    ))
}

// ---------------------------------------------------------------------------
// Desktop repaint
// ---------------------------------------------------------------------------

fn refresh_desktop() {
    unsafe {
        let desktop = GetDesktopWindow();
        let ok = RedrawWindow(
            desktop,
            null(),
            null_mut(),
            RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW,
        );
        println!(
            "[*] RedrawWindow(desktop): {}",
            if ok != 0 { "ok" } else { "failed" }
        );

        // Re-applying the current wallpaper is the most reliable way to make
        // CWallpaperRenderer::PaintMonitor run again.
        let mut buffer = [0u16; 260];
        let got = SystemParametersInfoW(
            SPI_GETDESKWALLPAPER,
            buffer.len() as UINT,
            buffer.as_mut_ptr() as LPVOID,
            0,
        );
        if got != 0 {
            let path_len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
            if path_len > 0 {
                let ok = SystemParametersInfoW(
                    SPI_SETDESKWALLPAPER,
                    0,
                    buffer.as_mut_ptr() as LPVOID,
                    SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                );
                println!(
                    "[*] re-apply current wallpaper: {}",
                    if ok != 0 { "ok" } else { "failed" }
                );
            } else {
                println!("[*] current wallpaper path is empty; relying on RedrawWindow/Win+D");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Apply: hide whole watermark via ntdll hook
// ---------------------------------------------------------------------------

pub fn apply(target: &Target, options: &PatchOptions) -> Result<(), String> {
    if let Some(text) = options.text.as_deref() {
        return apply_custom_text(target, options, text);
    }

    let process = target.process.handle();
    let pid = target.pid;
    let remote_query_addr = target.query_addr;

    match ntdll_hook_state(target)? {
        NtdllHookState::Hooked(filter_addr) => {
            println!(
                "[*] ntdll!NtQuerySystemInformation in pid {pid} is already hooked \
                 (filter at 0x{filter_addr:X}); use --undo to remove it, or restart explorer.exe"
            );
            return Ok(());
        }
        NtdllHookState::Original => {}
    }

    // Refuse to stack the ntdll hook on top of the custom-text patch.
    if let Ok((_, _, true)) = custom_text_patch_state(target) {
        return Err(
            "the custom Test Mode text patch is already installed; run --undo before applying \
             the hide-watermark patch"
                .to_string(),
        );
    }

    let mut stub = [0u8; 24];
    read_remote(process, remote_query_addr, &mut stub)?;
    let syscall_number = u32::from_le_bytes([stub[4], stub[5], stub[6], stub[7]]);
    println!(
        "[+] ntdll!NtQuerySystemInformation @ 0x{:X} (RVA 0x{:X}), syscall=0x{:X}",
        remote_query_addr, target.query_rva, syscall_number
    );
    println!("    stub: {}", hex(&stub[..16]));

    let return_rva = find_watermark_return_rva(target)?;
    let expected_return_address = (target.shell32_base as u64) + (return_rva as u64);
    println!(
        "[+] shell32 watermark NtQuerySystemInformation call returns to 0x{:X} (RVA 0x{:X})",
        expected_return_address, return_rva
    );

    let filter = build_filter_stub(syscall_number, expected_return_address);
    println!("[+] filter stub ({} bytes): {}", filter.len(), hex(&filter));

    if options.dry_run {
        println!("[*] dry-run: no process memory was modified");
        return Ok(());
    }

    // Suspend explorer threads while patching code so no thread executes a
    // half-written prologue.
    let suspended = suspend_process_threads(pid)?;
    println!("[*] suspended {} thread(s)", suspended.handles.len());

    // 1. Allocate executable memory inside explorer for the filter.
    let filter_addr = alloc_remote(process, 0x1000, PAGE_EXECUTE_READWRITE)?;
    let filter_addr_usize = filter_addr as usize;
    println!("[*] filter allocated at 0x{filter_addr_usize:X}");

    if let Err(error) = write_remote(process, filter_addr_usize, &filter) {
        let _ = free_remote(process, filter_addr);
        return Err(error);
    }
    // Best effort: make the filter page RX. If it fails, RWX is still executable.
    match protect_remote(process, filter_addr_usize, 0x1000, PAGE_EXECUTE_READ) {
        Ok(_) => {}
        Err(error) => println!("[!] warning: could not set filter page to RX: {error}"),
    }

    // 2. Patch the entry of ntdll!NtQuerySystemInformation with
    //    "mov rax, filter_addr; jmp rax".
    let patch = build_absolute_jump(filter_addr_usize as u64);
    if let Err(error) = write_remote_code(process, remote_query_addr, &patch) {
        let _ = free_remote(process, filter_addr);
        return Err(error);
    }

    let mut verify = [0u8; 12];
    match read_remote(process, remote_query_addr, &mut verify) {
        Ok(()) if verify == patch => {
            println!(
                "[+] ntdll!NtQuerySystemInformation patched: {}",
                hex(&verify)
            );
        }
        Ok(()) => {
            println!(
                "[!] warning: read-back differs: {} (expected {})",
                hex(&verify),
                hex(&patch)
            );
        }
        Err(error) => println!("[!] warning: could not verify patch: {error}"),
    }

    // Resume explorer threads before asking the shell to repaint.
    drop(suspended);
    println!("[*] explorer threads resumed");

    if options.refresh {
        refresh_desktop();
    } else {
        println!("[*] --no-refresh: trigger a desktop repaint manually (Win+D / wallpaper change)");
    }

    println!(
        "[done] test-signing watermark should disappear after the desktop repaint. \
         Restart explorer.exe to revert."
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Apply: custom text instead of "Test Mode"
// ---------------------------------------------------------------------------

fn apply_custom_text(target: &Target, options: &PatchOptions, text: &str) -> Result<(), String> {
    let process = target.process.handle();
    let pid = target.pid;

    match ntdll_hook_state(target)? {
        NtdllHookState::Hooked(filter_addr) => {
            return Err(format!(
                "the ntdll hook is already installed (filter at 0x{filter_addr:X}); \
                 run --undo before applying custom text"
            ));
        }
        NtdllHookState::Original => {}
    }

    let (function, _original, installed) = custom_text_patch_state(target)?;
    if installed {
        println!(
            "[*] custom Test Mode text patch is already installed at 0x{:X} (RVA 0x{:X}); \
             use --undo to remove it, or restart explorer.exe",
            function.address, function.rva
        );
        return Ok(());
    }

    let max_units = custom_text_max_units(function.size);
    let image = build_custom_text_stub(text, function.size)?;
    let units = text.encode_utf16().count();
    println!(
        "[+] custom Test Mode text: {text:?} ({units} UTF-16 code units, maximum {max_units})"
    );
    println!(
        "[+] shell32!CDesktopWatermark::s_GetTestModeString @ 0x{:X} (RVA 0x{:X}), \
         overwrite {} bytes",
        function.address, function.rva, function.size
    );

    if options.dry_run {
        println!("[*] dry-run: no process memory was modified");
        return Ok(());
    }

    let suspended = suspend_process_threads(pid)?;
    println!("[*] suspended {} thread(s)", suspended.handles.len());

    write_remote_code(process, function.address, &image)?;

    let mut verify = vec![0u8; image.len()];
    match read_remote(process, function.address, &mut verify) {
        Ok(()) if verify == image => {
            println!(
                "[+] s_GetTestModeString patched: {} bytes (stub + UTF-16 text)",
                image.len()
            );
        }
        Ok(()) => println!("[!] warning: read-back of s_GetTestModeString differs"),
        Err(error) => println!("[!] warning: could not verify patch: {error}"),
    }

    drop(suspended);
    println!("[*] explorer threads resumed");

    if options.refresh {
        refresh_desktop();
    } else {
        println!("[*] --no-refresh: trigger a desktop repaint manually (Win+D / wallpaper change)");
    }

    println!(
        "[done] custom text should replace the Test Mode line after the desktop repaint. \
         Restart explorer.exe to revert."
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Undo
// ---------------------------------------------------------------------------

pub fn undo(target: &Target, options: &PatchOptions) -> Result<(), String> {
    let process = target.process.handle();
    let pid = target.pid;
    let remote_query_addr = target.query_addr;
    let local_stub = &target.local_stub;

    let ntdll_filter = match ntdll_hook_state(target)? {
        NtdllHookState::Original => None,
        NtdllHookState::Hooked(filter_addr) => Some(filter_addr),
    };
    let (custom_function, custom_original, custom_installed) = custom_text_patch_state(target)?;

    if ntdll_filter.is_none() && !custom_installed {
        println!("[*] no patch is installed (original ntdll and s_GetTestModeString present)");
        return Ok(());
    }

    if let Some(filter_addr) = ntdll_filter {
        println!("[*] our ntdll hook is installed: filter stub at 0x{filter_addr:X}");
        println!(
            "[*] original 12 bytes to restore: {}",
            hex(&local_stub[..12])
        );
    }
    if custom_installed {
        println!(
            "[*] custom Test Mode text patch is installed at 0x{:X} (RVA 0x{:X})",
            custom_function.address, custom_function.rva
        );
        println!(
            "[*] original {} bytes of s_GetTestModeString will be restored",
            custom_function.size
        );
    }

    if options.dry_run {
        println!("[*] dry-run: no process memory was modified");
        return Ok(());
    }

    // Stop explorer threads while restoring the original code.
    let suspended = suspend_process_threads(pid)?;
    println!("[*] suspended {} thread(s)", suspended.handles.len());

    if ntdll_filter.is_some() {
        write_remote_code(process, remote_query_addr, &local_stub[..12])?;

        let mut verify = [0u8; 12];
        match read_remote(process, remote_query_addr, &mut verify) {
            Ok(()) if verify[..] == local_stub[..12] => {
                println!("[+] original ntdll stub restored: {}", hex(&verify));
            }
            Ok(()) => {
                println!(
                    "[!] warning: read-back differs: {} (expected {})",
                    hex(&verify),
                    hex(&local_stub[..12])
                );
            }
            Err(error) => println!("[!] warning: could not verify restore: {error}"),
        }
    }

    if custom_installed {
        write_remote_code(process, custom_function.address, &custom_original)?;

        let mut verify = vec![0u8; custom_original.len()];
        match read_remote(process, custom_function.address, &mut verify) {
            Ok(()) if verify == custom_original => {
                println!(
                    "[+] original s_GetTestModeString restored ({} bytes)",
                    custom_original.len()
                );
            }
            Ok(()) => println!("[!] warning: read-back of s_GetTestModeString differs"),
            Err(error) => println!("[!] warning: could not verify restore: {error}"),
        }
    }

    drop(suspended);
    println!("[*] explorer threads resumed");

    // Repaint immediately: the original code is already restored, so the
    // refresh no longer goes through the hook/filter.
    if options.refresh {
        refresh_desktop();
    }

    if let Some(filter_addr) = ntdll_filter {
        // Give any thread that was suspended inside the filter time to finish
        // the syscall and return before the filter page is released.
        println!(
            "[*] waiting {} s before freeing filter page at 0x{filter_addr:X}...",
            FILTER_FREE_DELAY.as_secs()
        );
        std::thread::sleep(FILTER_FREE_DELAY);

        match free_remote(process, filter_addr as LPVOID) {
            Ok(()) => println!("[+] filter page at 0x{filter_addr:X} freed"),
            Err(error) => println!("[!] warning: {error}"),
        }
    }

    println!(
        "[done] hook removed and original code restored; the test-signing watermark should \
         return after the desktop repaint."
    );
    Ok(())
}
