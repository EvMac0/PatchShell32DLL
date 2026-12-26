English | [Русский](README.ru.md)

# patch-shell32-watermark

A Rust tool (Windows x64) that removes the test-signing desktop watermark
("Test Mode / Windows 11 Pro / Build ...") until `explorer.exe` restarts.

It patches neither `explorer.exe` nor `shell32.dll` on disk: it modifies the
memory of the `explorer.exe` process by installing an inline hook on
`ntdll!NtQuerySystemInformation`.

## Screenshots

Default test-signing watermark (bottom-right corner, time only — no date/folders):

![Default Test Mode watermark](img/01-default-watermark.png)

All three lines hidden via the ntdll hook:

![Hidden watermark](img/02-hidden-watermark.png)

First line replaced via `--text "PlainText :D"` (product and build lines untouched):

![Custom Test Mode text](img/03-custom-text.png)

## Project layout

```text
src/
├── main.rs      // CLI and top-level orchestration
├── winapi.rs    // FFI types, constants, extern "system", last_error/wide/hex
├── process.rs   // Target, PID, module bases, memory helpers, thread suspension
├── filter.rs    // asm filter/jump generation, stub recognition, unit tests
└── patch.rs     // watermark call lookup, apply, undo, desktop repaint
```

## How it works

`shell32!CDesktopWatermark::s_IsTestSigningEnabled` calls
`NtQuerySystemInformation(SystemCodeIntegrityInformation = 103)` and checks the
`TESTSIGN (0x2)` and `DEBUGMODE (0x80)` bits in `CodeIntegrityOptions`.

1. The target PID is obtained via `GetShellWindow()` +
   `GetWindowThreadProcessId()` (fallback: `FindWindowW("Progman", NULL)` and
   `FindWindowW("Shell_TrayWnd", ...)`). `GetShellWindow()` returns the shell's
   desktop window, so when multiple `explorer.exe` processes exist (folder
   windows), the desktop-shell process is selected. Toolhelp32 is not used for
   the PID; the target image path is printed for verification.
2. `ntdll.dll` and `shell32.dll` bases are not enumerated in the target
   process: system DLLs are shared image sections whose ASLR base is chosen
   once per boot, so they have the same base in every process. `shell32.dll`
   is loaded locally with `LoadLibraryW` if needed, and the local `HMODULE` is
   used as the base in `explorer.exe`.
3. `ntdll!NtQuerySystemInformation` is resolved; its stub provides the syscall
   number (`0x36` on 26100), and the return address of the call from
   `shell32!CDesktopWatermark::s_IsTestSigningEnabled` is located
   (`shell32 + 0x102783` on 26100.9949).
4. `explorer.exe` threads are enumerated via a Toolhelp32 snapshot, suspended
   with `SuspendThread`, and resumed with `ResumeThread`.
5. An executable page is allocated inside `explorer.exe` and a 49-byte filter
   is written there:
   - it performs the original `syscall`;
   - if the class is `103` and the return address matches the call from
     `s_IsTestSigningEnabled`, it clears bits `0x2` and `0x80` in
     `CodeIntegrityOptions`;
   - all other calls return the original result unchanged.
6. The entry point of `NtQuerySystemInformation` is patched with
   `mov rax, filter; jmp rax`.
7. The instruction cache is flushed and a desktop repaint is triggered
   (`RedrawWindow` + re-applying the current wallpaper).

Restarting `explorer.exe` (or rebooting) restores the original code.

## Why the syscall ID is needed

`ntdll!NtQuerySystemInformation` is not a regular function that implements the
request itself. It is a thin wrapper (syscall stub) that switches the CPU into
kernel mode:

```asm
mov r10, rcx          ; first argument per the syscall convention
mov eax, 0x36         ; NtQuerySystemInformation system service number
syscall               ; enter the kernel
ret                   ; return to user mode
```

The kernel selects the function to call from the number in `EAX`. Syscall
numbers depend on the Windows version and are not part of a stable ABI.
Therefore the filter must use the exact number encoded in the target
`ntdll.dll` stub (`0x36` in this build); otherwise it would invoke a different
system service and return garbage or crash.

## What the generated asm filter does

The filter takes control instead of the beginning of `NtQuerySystemInformation`
when the caller executes `call [IAT]`:

```asm
push rcx                 ; save SystemInformationClass
push rdx                 ; save the output buffer pointer
mov r10, rcx             ; prepare the first syscall argument
mov eax, 0x36            ; NtQuerySystemInformation syscall number
syscall                  ; normal kernel call, NTSTATUS is returned in RAX
pop rdx                  ; restore the buffer
pop r10                  ; R10 = original information class

test eax, eax            ; NTSTATUS < 0?
js done                  ; error: leave the buffer untouched

cmp r10d, 103            ; SystemCodeIntegrityInformation?
jne done                 ; other class: return as is

mov r11, <return_addr>   ; expected return address: shell32 + 0x102783
cmp qword ptr [rsp], r11 ; call from s_IsTestSigningEnabled?
jne done                 ; other caller: do not interfere

and dword ptr [rdx+4], 0xFFFFFF7D ; clear TESTSIGN(0x2) and DEBUGMODE(0x80)
done:
ret                      ; return to the caller
```

Key points:

- `syscall` clobbers `rcx`, `r11`, and `rax`, so the `rcx`/`rdx` arguments are
  saved on the stack and restored;
- `[rsp]` inside the filter is the return address from
  `call qword ptr [shell32 IAT]`, i.e. `shell32 + 0x102783`;
- the filter does not alter results of other `NtQuerySystemInformation` calls
  in `explorer.exe`: only the class `103` query from the specific watermark
  function is modified;
- the original `NtQuerySystemInformation` stub is overwritten with
  `mov rax, <filter>; jmp rax`, so the filter executes `syscall` itself and
  does not need the original prologue.

## Build

```powershell
cd PatchShell32DLL
cargo build --release
```

Binary: `target\release\patch-shell32-watermark.exe`.

## Usage

```powershell
# Validate addresses/bytes without writing anything
.\target\release\patch-shell32-watermark.exe --dry-run

# Apply the patch to the explorer process that owns the desktop
.\target\release\patch-shell32-watermark.exe

# Apply to a specific PID
.\target\release\patch-shell32-watermark.exe --pid 1234

# Do not trigger a repaint (e.g. for Spotlight/video wallpaper)
.\target\release\patch-shell32-watermark.exe --no-refresh

# Undo the patch and restore the original ntdll stub / shell32 s_GetTestModeString
.\target\release\patch-shell32-watermark.exe --undo

# Validate undo without writing to memory
.\target\release\patch-shell32-watermark.exe --undo --dry-run

# Keep the watermark but replace "Test Mode" with custom text (max 118 UTF-16 code units)
.\target\release\patch-shell32-watermark.exe --text "Custom Test Mode"
```

`--text` does not install the ntdll hook. Instead it overwrites
`shell32!CDesktopWatermark::s_GetTestModeString` (RVA `0x67088`, 267 bytes on
26100.9949) with a small stub and an embedded UTF-16LE string. The product
name and build lines are left untouched. The maximum text length is
`(267 - 28) / 2 - 1 = 118` UTF-16 code units (narrow ASCII characters count as
one unit).

The function is located robustly using the `iced-x86` decoder: first the known
RVA is validated semantically; if that fails, all function ranges from the
local module's `.pdata` are enumerated, each function is decoded, and the one
that references string resource ID `0x8140` (`mov ..., 0x8140`) and calls
`LoadStringW` via the shell32 IAT is selected. The function size used for the
stub and for undo is taken from `.pdata`, not hardcoded. Set
`PATCH_SHELL32_FORCE_SCAN=1` to test the semantic fallback even when the known
RVA is valid.

The `NtQuerySystemInformation` stub is also decoded with `iced-x86`: the
syscall number is taken from the decoded `mov eax, imm32` preceding
`syscall`, instead of a fixed byte offset.

`--undo` detects either patch (ntdll hook, custom-text stub, or both):
suspends the threads, restores the original bytes from the local
`ntdll.dll`/`shell32.dll`, flushes the instruction cache, resumes the threads
and immediately repaints the desktop. For the ntdll hook it then waits
5 seconds (to let any thread suspended inside the filter finish `syscall` and
leave the filter) and frees the filter page with `VirtualFreeEx`.

`--dry-run` on an already patched `explorer.exe` reports that the patch is
already installed; `--undo --dry-run` shows what would be restored.

## Limitations

- Windows x64 only.
- Offsets and the signature are validated for `shell32.dll` 10.0.26100.9949;
  other versions fall back to a function signature scan, but no guarantee is
  made for future builds.
- If `explorer.exe` is protected by policy/EDR or executable memory cannot be
  allocated in the process (ACG/CIG), the tool returns an error.
- The patch only lasts until `explorer.exe` restarts.
- The tool does not affect other watermarks (e.g. "Activate Windows").
- Developed with AI assistance and tested on Windows 11 26100.9949 x64.
