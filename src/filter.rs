//! Generation and recognition of the x64 inline-hook bytes.
//!
//! Pure byte manipulation: no Win32 calls in this module.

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
}
