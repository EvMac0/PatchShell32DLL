//! Generation and recognition of the x64 inline-hook bytes.
//!
//! Also contains small x86-64 decoding helpers (via iced-x86). No Win32 calls
//! in this module.

use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

use crate::winapi::{CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED, CODEINTEGRITY_OPTION_TESTSIGN};

/// Prologue of shell32!CDesktopWatermark::s_IsTestSigningEnabled on 26100.
/// `None` means a wildcard byte (the RIP-relative displacement).
const PROLOGUE_PATTERN: &[Option<u8>] = &[
    Some(0x4C),
    Some(0x8B),
    Some(0xDC),
    Some(0x53),
    Some(0x48),
    Some(0x83),
    Some(0xEC),
    Some(0x40),
    Some(0x48),
    Some(0x8B),
    Some(0x05),
    None,
    None,
    None,
    None,
    Some(0x48),
    Some(0x33),
    Some(0xC4),
    Some(0x48),
    Some(0x89),
    Some(0x44),
    Some(0x24),
    Some(0x30),
    Some(0x33),
    Some(0xDB),
];

pub const PROLOGUE_PATTERN_LEN: usize = 25;

/// Length of the code part of the custom-text stub (before the UTF-16 data).
pub const CUSTOM_TEXT_STUB_PREFIX_LEN: usize = 28;

/// Code part of the stub that copies an embedded UTF-16 string into the
/// destination buffer passed in RCX and returns.
///
///   lea rdx, [rip + 0x15]   ; -> string at stub + 0x1C
/// loop:
///   mov ax, word ptr [rdx]
///   mov word ptr [rcx], ax
///   add rdx, 2
///   add rcx, 2
///   test ax, ax
///   jne loop
///   ret
///   int3                     ; padding to offset 0x1C
const CUSTOM_TEXT_STUB_PREFIX: [u8; CUSTOM_TEXT_STUB_PREFIX_LEN] = [
    0x48, 0x8D, 0x15, 0x15, 0x00, 0x00, 0x00, // lea rdx, [rip + 0x15]
    0x66, 0x8B, 0x02, // mov ax, word ptr [rdx]
    0x66, 0x89, 0x01, // mov word ptr [rcx], ax
    0x48, 0x83, 0xC2, 0x02, // add rdx, 2
    0x48, 0x83, 0xC1, 0x02, // add rcx, 2
    0x66, 0x85, 0xC0, // test ax, ax
    0x75, 0xED, // jne loop
    0xC3, // ret
    0xCC, // padding
];

/// Maximum text length in UTF-16 code units that fits into `function_size`
/// bytes together with the stub prefix and the terminating NUL.
pub fn custom_text_max_units(function_size: usize) -> usize {
    (function_size.saturating_sub(CUSTOM_TEXT_STUB_PREFIX_LEN) / 2).saturating_sub(1)
}

/// Builds a replacement for shell32!CDesktopWatermark::s_GetTestModeString.
/// The whole original function is overwritten by the stub, the UTF-16LE text
/// and 0xCC padding up to `function_size`.
pub fn build_custom_text_stub(text: &str, function_size: usize) -> Result<Vec<u8>, String> {
    if text.contains('\0') {
        return Err("custom text must not contain NUL characters".to_string());
    }
    let units: Vec<u16> = text.encode_utf16().collect();
    let max_units = custom_text_max_units(function_size);
    if units.len() > max_units {
        return Err(format!(
            "custom text is too long: {} UTF-16 code units, maximum is {max_units}",
            units.len()
        ));
    }

    let mut image = vec![0xCCu8; function_size];
    image[..CUSTOM_TEXT_STUB_PREFIX_LEN].copy_from_slice(&CUSTOM_TEXT_STUB_PREFIX);
    let string_offset = CUSTOM_TEXT_STUB_PREFIX_LEN;
    for (i, unit) in units.iter().enumerate() {
        let pos = string_offset + i * 2;
        image[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let nul_pos = string_offset + units.len() * 2;
    image[nul_pos..nul_pos + 2].copy_from_slice(&0u16.to_le_bytes());
    Ok(image)
}

/// Returns true if `bytes` start with the custom-text stub prefix.
pub fn is_custom_text_stub(bytes: &[u8]) -> bool {
    bytes.len() >= CUSTOM_TEXT_STUB_PREFIX_LEN
        && bytes[..CUSTOM_TEXT_STUB_PREFIX_LEN] == CUSTOM_TEXT_STUB_PREFIX
}

/// Builds the x64 filter that replaces ntdll!NtQuerySystemInformation.
///
/// Assembly:
///   push rcx
///   push rdx
///   mov r10, rcx
///   mov eax, <syscall_number>
///   syscall
///   pop rdx
///   pop r10
///   test eax, eax
///   js done
///   cmp r10d, 103
///   jne done
///   mov r11, <expected_return_address>
///   cmp qword ptr [rsp], r11
///   jne done
///   and dword ptr [rdx+4], ~(0x2 | 0x80)
/// done:
///   ret
pub fn build_filter_stub(syscall_number: u32, expected_return_address: u64) -> Vec<u8> {
    let mut code = Vec::with_capacity(49);

    // push rcx; push rdx
    code.extend_from_slice(&[0x51, 0x52]);
    // mov r10, rcx
    code.extend_from_slice(&[0x4C, 0x8B, 0xD1]);
    // mov eax, imm32
    code.push(0xB8);
    code.extend_from_slice(&syscall_number.to_le_bytes());
    // syscall
    code.extend_from_slice(&[0x0F, 0x05]);
    // pop rdx; pop r10
    code.extend_from_slice(&[0x5A, 0x41, 0x5A]);
    // test eax, eax; js done (+0x1D)
    code.extend_from_slice(&[0x85, 0xC0, 0x78, 0x1D]);
    // cmp r10d, 103
    code.extend_from_slice(&[0x41, 0x83, 0xFA, 103]);
    // jne done (+0x17)
    code.extend_from_slice(&[0x75, 0x17]);
    // mov r11, imm64
    code.extend_from_slice(&[0x49, 0xBB]);
    code.extend_from_slice(&expected_return_address.to_le_bytes());
    // cmp qword ptr [rsp], r11
    code.extend_from_slice(&[0x4C, 0x39, 0x1C, 0x24]);
    // jne done (+0x07)
    code.extend_from_slice(&[0x75, 0x07]);
    // and dword ptr [rdx+4], imm32   ; clear TESTSIGN(0x2) and DEBUGMODE(0x80)
    let clear_mask = !(CODEINTEGRITY_OPTION_TESTSIGN | CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED);
    code.extend_from_slice(&[0x81, 0x62, 0x04]);
    code.extend_from_slice(&clear_mask.to_le_bytes());
    // done: ret
    code.push(0xC3);

    debug_assert_eq!(code.len(), 49);
    debug_assert_eq!(&code[5..6], &[0xB8]);
    debug_assert_eq!(&code[6..10], &syscall_number.to_le_bytes());
    debug_assert_eq!(&code[25..27], &[0x49, 0xBB]);
    debug_assert_eq!(&code[27..35], &expected_return_address.to_le_bytes());
    code
}

/// `mov rax, imm64; jmp rax`
pub fn build_absolute_jump(target: u64) -> [u8; 12] {
    let mut patch = [0u8; 12];
    patch[0] = 0x48;
    patch[1] = 0xB8;
    patch[2..10].copy_from_slice(&target.to_le_bytes());
    patch[10] = 0xFF;
    patch[11] = 0xE0;
    patch
}

/// Parses a Windows x64 syscall stub (`NtQuerySystemInformation`) and returns
/// the syscall number from `mov eax, imm32` preceding `syscall`.
///
/// Decoding is instruction-aware, so it tolerates extra instrumentation
/// instructions, branch layout changes, etc.
pub fn parse_syscall_stub(bytes: &[u8]) -> Result<u32, String> {
    let mut decoder = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
    let mut syscall_number: Option<u32> = None;

    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return Err(format!(
                "invalid instruction in syscall stub at +0x{:X}",
                instruction.ip()
            ));
        }

        match instruction.mnemonic() {
            Mnemonic::Mov => {
                if instruction.op0_kind() == OpKind::Register
                    && instruction.op0_register() == Register::EAX
                    && instruction.op1_kind() == OpKind::Immediate32
                {
                    syscall_number = Some(instruction.immediate32());
                }
            }
            Mnemonic::Syscall => {
                return syscall_number.ok_or_else(|| {
                    "syscall instruction found without preceding mov eax, imm32".to_string()
                });
            }
            Mnemonic::Ret => break,
            _ => {}
        }
    }

    Err("no syscall instruction found in the syscall stub".to_string())
}

/// If the first bytes are our `mov rax, imm64; jmp rax` hook, return the
/// absolute address of the filter stub.
pub fn hooked_filter_address(stub: &[u8]) -> Option<usize> {
    if stub.len() >= 12
        && stub[0] == 0x48
        && stub[1] == 0xB8
        && stub[10] == 0xFF
        && stub[11] == 0xE0
    {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&stub[2..10]);
        Some(u64::from_le_bytes(raw) as usize)
    } else {
        None
    }
}

/// Checks the shell32!s_IsTestSigningEnabled prologue at `offset`.
pub fn matches_prologue_at(bytes: &[u8], offset: usize) -> bool {
    if offset > bytes.len() || bytes.len() - offset < PROLOGUE_PATTERN.len() {
        return false;
    }
    PROLOGUE_PATTERN
        .iter()
        .enumerate()
        .all(|(i, p)| p.map_or(true, |b| bytes[offset + i] == b))
}

pub fn matches_prologue(bytes: &[u8]) -> bool {
    matches_prologue_at(bytes, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_stub_contains_syscall_and_return_address() {
        let stub = build_filter_stub(0x36, 0x7FFB_4D71_2783);
        assert_eq!(stub.len(), 49);
        assert_eq!(&stub[0..6], &[0x51, 0x52, 0x4C, 0x8B, 0xD1, 0xB8]);
        assert_eq!(&stub[6..10], &0x36u32.to_le_bytes());
        assert_eq!(&stub[10..12], &[0x0F, 0x05]);
        assert_eq!(&stub[25..27], &[0x49, 0xBB]);
        assert_eq!(&stub[27..35], &0x7FFB_4D71_2783u64.to_le_bytes());
        assert_eq!(&stub[41..48], &[0x81, 0x62, 0x04, 0x7D, 0xFF, 0xFF, 0xFF]);
        assert_eq!(stub[48], 0xC3);
    }

    #[test]
    fn absolute_jump_roundtrip() {
        let target = 0x0000_07FF_B4E4_0000u64;
        let jump = build_absolute_jump(target);
        assert_eq!(&jump[0..2], &[0x48, 0xB8]);
        assert_eq!(&jump[2..10], &target.to_le_bytes());
        assert_eq!(&jump[10..12], &[0xFF, 0xE0]);
        assert_eq!(hooked_filter_address(&jump), Some(target as usize));
    }

    #[test]
    fn original_stub_is_not_a_hook() {
        let original = [
            0x4C, 0x8B, 0xD1, 0xB8, 0x36, 0x00, 0x00, 0x00, 0xF6, 0x04, 0x25, 0x08,
        ];
        assert_eq!(hooked_filter_address(&original), None);
    }

    #[test]
    fn parses_ntquery_system_information_syscall_stub() {
        let stub = [
            0x4C, 0x8B, 0xD1, // mov r10, rcx
            0xB8, 0x36, 0x00, 0x00, 0x00, // mov eax, 0x36
            0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, // test byte [7FFE0308], 1
            0x75, 0x03, // jne +3
            0x0F, 0x05, // syscall
            0xC3, // ret
            0xCD, 0x2E, // int 0x2E
            0xC3, // ret
        ];
        assert_eq!(parse_syscall_stub(&stub), Ok(0x36));
    }

    #[test]
    fn parses_stub_with_extra_instructions() {
        // Some Windows builds have extra instructions before mov eax, imm32.
        let mut stub = Vec::new();
        stub.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]); // endbr64
        stub.extend_from_slice(&[0x4C, 0x8B, 0xD1]); // mov r10, rcx
        stub.extend_from_slice(&[0xB8, 0x55, 0x01, 0x00, 0x00]); // mov eax, 0x155
        stub.extend_from_slice(&[0x0F, 0x05, 0xC3]); // syscall; ret
        assert_eq!(parse_syscall_stub(&stub), Ok(0x155));
    }

    #[test]
    fn rejects_stub_without_syscall() {
        let junk = [0x90, 0x90, 0xC3, 0xCC];
        assert!(parse_syscall_stub(&junk).is_err());
    }

    #[test]
    fn custom_text_stub_embeds_utf16_string() {
        let image = build_custom_text_stub("My Test", 267).unwrap();
        assert_eq!(image.len(), 267);
        assert!(is_custom_text_stub(&image));
        assert_eq!(&image[..7], &[0x48, 0x8D, 0x15, 0x15, 0x00, 0x00, 0x00]);
        assert_eq!(&image[26..28], &[0xC3, 0xCC]);
        let expected: Vec<u8> = "My Test\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(&image[28..28 + expected.len()], expected.as_slice());
        assert!(image[28 + expected.len()..].iter().all(|&b| b == 0xCC));
    }

    #[test]
    fn custom_text_length_is_limited_by_function_size() {
        // (267 - 28) / 2 - 1 = 118
        assert_eq!(custom_text_max_units(267), 118);
        assert!(build_custom_text_stub(&"A".repeat(118), 267).is_ok());
        assert!(build_custom_text_stub(&"A".repeat(119), 267).is_err());
        assert!(build_custom_text_stub("bad\0text", 267).is_err());
    }
}
