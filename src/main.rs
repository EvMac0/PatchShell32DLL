//! Hides the Windows test-signing desktop watermark until explorer.exe restarts.
//!
//! The watermark is painted by shell32!CDesktopWatermark::s_DesktopBuildPaint.
//! `s_IsTestSigningEnabled` calls ntdll!NtQuerySystemInformation(103) and checks
//! the TESTSIGN (0x2) / DEBUGMODE (0x80) bits in SYSTEM_CODEINTEGRITY_INFORMATION.
//!
//! This tool inline-hooks ntdll!NtQuerySystemInformation inside explorer.exe.
//! The trampoline executes the original syscall and, only when the caller is
//! shell32!CDesktopWatermark::s_IsTestSigningEnabled, clears those two bits.
//! Nothing is written to disk; restarting explorer reverts the patch.

#![allow(non_camel_case_types)]
#![cfg_attr(
    not(all(target_os = "windows", target_pointer_width = "64")),
    allow(dead_code)
)]

mod filter;
mod patch;
mod process;
mod winapi;

#[cfg(not(target_os = "windows"))]
compile_error!("this program only runs on Windows");

#[cfg(not(target_pointer_width = "64"))]
compile_error!("this program must be built as a 64-bit binary (x86_64-pc-windows-msvc)");

use patch::PatchOptions;
use process::{find_desktop_pid, process_image_path, query_local_code_integrity_options, Target};
use winapi::{GetCurrentProcessId, ProcessIdToSessionId};

struct Args {
    pid: Option<u32>,
    dry_run: bool,
    no_refresh: bool,
    undo: bool,
    text: Option<String>,
}

fn usage() {
    println!(
        "patch-shell32-watermark - hide/change/restore the Windows Test Mode watermark until explorer restarts\n\
         \n\
         USAGE:\n\
         \x20 patch-shell32-watermark [--pid <PID>] [--dry-run] [--no-refresh] [--undo]\n\
         \x20 patch-shell32-watermark --text <TEXT> [--pid <PID>] [--dry-run] [--no-refresh]\n\
         \n\
         OPTIONS:\n\
         \x20 --pid <PID>     Patch/undo this process instead of the desktop shell process\n\
         \x20 --dry-run       Validate addresses/bytes and print planned changes, write nothing\n\
         \x20 --no-refresh    Do not trigger a desktop repaint after patching/undoing\n\
         \x20 --text <TEXT>   Replace the \"Test Mode\" line with custom text (max 118 UTF-16\n\
         \x20                 code units); patches shell32 s_GetTestModeString instead of ntdll\n\
         \x20 --undo          Restore the original ntdll stub / shell32 s_GetTestModeString\n\
         \x20 -h, --help      Show this help"
    );
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        pid: None,
        dry_run: false,
        no_refresh: false,
        undo: false,
        text: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }
            "--dry-run" => args.dry_run = true,
            "--no-refresh" => args.no_refresh = true,
            "--undo" | "--restore" => args.undo = true,
            "--text" => {
                let value = it
                    .next()
                    .ok_or_else(|| "--text requires a value".to_string())?;
                args.text = Some(value);
            }
            "--pid" => {
                let value = it
                    .next()
                    .ok_or_else(|| "--pid requires a value".to_string())?;
                args.pid = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| format!("invalid PID: {value}"))?,
                );
            }
            other => return Err(format!("unknown argument: {other} (use --help)")),
        }
    }
    if args.undo && args.text.is_some() {
        return Err("--undo cannot be combined with --text".to_string());
    }
    Ok(args)
}

fn run() -> Result<(), String> {
    let args = parse_args()?;

    let pid = match args.pid {
        Some(pid) => pid,
        None => find_desktop_pid()?,
    };
    println!("[*] target PID: {pid}");
    if let Some(path) = process_image_path(pid) {
        println!("[*] target image: {path}");
        if !path.to_ascii_lowercase().ends_with("\\explorer.exe") {
            println!(
                "[!] note: desktop shell window is owned by a process other than explorer.exe \
                 (custom shell?); it is still the process that paints the desktop watermark"
            );
        }
    }

    let my_session = unsafe {
        let mut sid = 0u32;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) != 0 {
            Some(sid)
        } else {
            None
        }
    };
    unsafe {
        let mut target_sid = 0u32;
        if ProcessIdToSessionId(pid, &mut target_sid) != 0 {
            println!("[*] session: current={:?}, target={target_sid}", my_session);
            if let Some(my_sid) = my_session {
                if my_sid != target_sid {
                    println!("[!] warning: current process and target are in different sessions");
                }
            }
        }
    }

    if let Some(options) = query_local_code_integrity_options() {
        println!("[*] local NtQuerySystemInformation(103): CodeIntegrityOptions=0x{options:08X}");
    }

    let target = Target::open(pid)?;
    println!(
        "[*] ntdll.dll  : base=0x{:X} (shared image base)",
        target.ntdll_base
    );
    println!(
        "[*] shell32.dll: base=0x{:X} (loaded locally, same base as in explorer)",
        target.shell32_base
    );

    let options = PatchOptions {
        dry_run: args.dry_run,
        refresh: !args.no_refresh,
        text: args.text,
    };

    if args.undo {
        patch::undo(&target, &options)
    } else {
        patch::apply(&target, &options)
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("[-] error: {error}");
        std::process::exit(1);
    }
}
