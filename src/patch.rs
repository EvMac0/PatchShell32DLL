//! Locating the shell32 watermark check and applying/removing the ntdll hook.

use std::ptr::{null, null_mut};
use std::time::Duration;

use crate::filter::{
    build_absolute_jump, build_filter_stub, hooked_filter_address, matches_prologue,
    matches_prologue_at, PROLOGUE_PATTERN_LEN,
};
use crate::process::{
    alloc_remote, free_remote, protect_remote, read_remote, suspend_process_threads, write_remote,
    Target,
};
use crate::winapi::*;

// Known shell32.dll RVA from Windows 11 26100.9949.
const KNOWN_TEST_SIGNING_RVA: u32 = 0x0010_2748;
// At +0x34 there is: 48 FF 15 <disp32>  (call qword ptr [shell32!__imp_NtQuerySystemInformation])
const CALL_TO_NTQUERY_OFFSET: usize = 0x34;
// Return address after that 7-byte call.
const RETURN_AFTER_CALL_OFFSET: u32 = 0x3B;
const FILTER_FREE_DELAY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
pub struct PatchOptions {
    pub dry_run: bool,
    pub refresh: bool,
}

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

    let pattern_len = PROLOGUE_PATTERN_LEN;
    if image.len() >= pattern_len {
        for offset in 0..=(image.len() - pattern_len) {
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

pub fn apply(target: &Target, options: PatchOptions) -> Result<(), String> {
    let process = target.process.handle();
    let pid = target.pid;
    let remote_query_addr = target.query_addr;

    let mut stub = [0u8; 24];
    read_remote(process, remote_query_addr, &mut stub)?;
    if let Some(filter_addr) = hooked_filter_address(&stub) {
        println!(
            "[*] ntdll!NtQuerySystemInformation in pid {pid} is already hooked \
             (filter at 0x{filter_addr:X}); use --undo to remove it, or restart explorer.exe"
        );
        return Ok(());
    }
    if stub[0..3] != [0x4C, 0x8B, 0xD1] || stub[3] != 0xB8 {
        return Err(format!(
            "unexpected ntdll!NtQuerySystemInformation stub at 0x{remote_query_addr:X}: {}",
            hex(&stub[..12])
        ));
    }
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
    let old_protect = match protect_remote(
        process,
        remote_query_addr,
        patch.len(),
        PAGE_EXECUTE_READWRITE,
    ) {
        Ok(old) => old,
        Err(error) => {
            let _ = free_remote(process, filter_addr);
            return Err(error);
        }
    };

    if let Err(error) = write_remote(process, remote_query_addr, &patch) {
        let _ = protect_remote(process, remote_query_addr, patch.len(), old_protect);
        let _ = free_remote(process, filter_addr);
        return Err(error);
    }

    if unsafe { FlushInstructionCache(process, remote_query_addr as LPCVOID, patch.len()) } == 0 {
        println!(
            "[!] warning: FlushInstructionCache failed: {}",
            last_error()
        );
    }
    if let Err(error) = protect_remote(process, remote_query_addr, patch.len(), old_protect) {
        // The patch is already in place and references the filter allocation,
        // so do NOT free the filter here.
        println!("[!] warning: could not restore ntdll page protection: {error}");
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

pub fn undo(target: &Target, options: PatchOptions) -> Result<(), String> {
    let process = target.process.handle();
    let pid = target.pid;
    let remote_query_addr = target.query_addr;
    let local_stub = &target.local_stub;

    let mut stub = [0u8; 24];
    read_remote(process, remote_query_addr, &mut stub)?;

    if stub[..12] == local_stub[..12] {
        println!("[*] ntdll!NtQuerySystemInformation is not patched (original stub present)");
        return Ok(());
    }

    let filter_addr = match hooked_filter_address(&stub) {
        Some(address) => address,
        None => {
            return Err(format!(
                "unexpected ntdll!NtQuerySystemInformation bytes at 0x{remote_query_addr:X}: {}; \
                 expected our 12-byte hook or the original stub",
                hex(&stub[..12])
            ));
        }
    };

    println!("[*] our hook is installed: filter stub at 0x{filter_addr:X}");
    println!(
        "[*] original 12 bytes to restore: {}",
        hex(&local_stub[..12])
    );

    if options.dry_run {
        println!("[*] dry-run: no process memory was modified");
        return Ok(());
    }

    // Stop explorer threads while restoring the original prologue.
    let suspended = suspend_process_threads(pid)?;
    println!("[*] suspended {} thread(s)", suspended.handles.len());

    let old_protect = protect_remote(process, remote_query_addr, 12, PAGE_EXECUTE_READWRITE)?;
    if let Err(error) = write_remote(process, remote_query_addr, &local_stub[..12]) {
        let _ = protect_remote(process, remote_query_addr, 12, old_protect);
        return Err(error);
    }

    if unsafe { FlushInstructionCache(process, remote_query_addr as LPCVOID, 12) } == 0 {
        println!(
            "[!] warning: FlushInstructionCache failed: {}",
            last_error()
        );
    }
    if let Err(error) = protect_remote(process, remote_query_addr, 12, old_protect) {
        println!("[!] warning: could not restore ntdll page protection: {error}");
    }

    let mut verify = [0u8; 12];
    match read_remote(process, remote_query_addr, &mut verify) {
        Ok(()) if verify[..] == local_stub[..12] => {
            println!("[+] original stub restored: {}", hex(&verify));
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

    drop(suspended);
    println!("[*] explorer threads resumed");

    // Repaint immediately: the original stub is already restored, so the
    // refresh no longer goes through the filter.
    if options.refresh {
        refresh_desktop();
    }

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

    println!(
        "[done] hook removed and filter memory released; the test-signing watermark should \
         return after the desktop repaint."
    );
    Ok(())
}
