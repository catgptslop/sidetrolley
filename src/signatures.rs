//! # Signatures
//! Holds the signatures used to fake a patreon subscription thingy

use crate::structs::UserInfo;
use hat::process::Module;
use tracing::{info, warn};

/// Byte signature matching a Go write-barrier store that references the
/// package-global `userInfo` (`*UserInfo`), as compiled by the Go toolchain
/// into `sideloadly/gui/patreon`:
///
/// ```text
/// lea rdi, userInfo                  ; 48 8D 3D <disp32>
/// mov rax, [rsp+..]                  ; 48 8B 84 24 <disp32>
/// call runtime.gcWriteBarrier        ; E8 <rel32>
/// jmp short ..                       ; EB <rel8>
/// mov [rsp+..], 0                    ; 48 C7 84 24
/// ```
///
/// The `disp32` of the `lea` (bytes 3..7) is a RIP-relative displacement:
/// `&userInfo = match + 7 + disp32`. Decoding it keeps the pointer valid even
/// when the linker relocates `userInfo` to a new RVA between releases, which a
/// hardcoded RVA would not survive.
const USER_INFO_SIG: &[u8] = &[
    0x48, 0x8D, 0x3D, 0x00, 0x00, 0x00, 0x00, // lea rdi, userInfo
    0x48, 0x8B, 0x84, 0x24, 0x00, 0x00, 0x00, 0x00, // mov rax, [rsp+..]
    0xE8, 0x00, 0x00, 0x00, 0x00, // call runtime.gcWriteBarrier
    0xEB, 0x00, // jmp short
    0x48, 0xC7, 0x84, 0x24, // mov [rsp+..], 0
];

/// Mask for [USER_INFO_SIG]: 0xFF = must match, 0x00 = wildcard.
const USER_INFO_SIG_MASK: &[u8] = &[
    0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF,
];

/// Offset of the `disp32` displacement within [USER_INFO_SIG].
const DISP32_OFFSET: usize = 3;
/// End of the `lea` instruction (48 8D 3D + 4-byte disp32); RIP after it.
const LEA_END: usize = 7;

fn find_sig(data: &[u8], sig: &[u8], mask: &[u8]) -> Option<usize> {
    debug_assert_eq!(sig.len(), mask.len());
    let sig_len = sig.len();
    if data.len() < sig_len {
        return None;
    }
    'outer: for i in 0..=data.len() - sig_len {
        for (k, (&sig, &mask)) in sig.iter().zip(mask).enumerate() {
            if mask != 0 && data[i + k] != sig {
                continue 'outer;
            }
        }
        return Some(i);
    }
    None
}

pub fn find_user_info(module: &Module) -> Option<*const UserInfo> {
    let text = module.get_executable_data();
    let match_offset = match find_sig(text, USER_INFO_SIG, USER_INFO_SIG_MASK) {
        Some(o) => o,
        None => {
            warn!("userInfo signature not found");
            return None;
        }
    };

    // Absolute VA of the matched `lea rdi, userInfo`.
    let match_addr = text.as_ptr() as usize + match_offset;
    let disp = i32::from_le_bytes(
        text[match_offset + DISP32_OFFSET..match_offset + DISP32_OFFSET + 4]
            .try_into()
            .expect("sig slice is 4 bytes"),
    );
    let global = match_addr
        .checked_add(LEA_END)?
        .checked_add_signed(disp as isize)?;

    info!("userInfo global at {global:#x}");
    let user_info = unsafe { (global as *const *const UserInfo).read() };
    info!("userInfo -> {user_info:p}");
    if user_info.is_null() {
        return None;
    }
    Some(user_info)
}

/// Byte signature matching the head of
/// `sideloadly/gui/patreon.(*UserInfo).refreshImpl`, which decides between the
/// logged-in (network `ExchangeToken`/`VerifyToken`) and logged-out (no-op)
/// branches by testing `UserToken.len`:
///
/// ```text
/// mov rax, [rsp+0x108]            ; 48 8B 84 24 08 01 00 00   (this == *UserInfo)
/// cmp qword ptr [rax+8], 0        ; 48 83 78 08 00            (UserToken.len == 0?)
/// jz  <logged-out path>           ; 0F 84 <rel32>
/// movzx ecx, [rsp+0x110]          ; 0F B6 8C 24 10 01 00 00   (force bool)
/// test cl, cl                     ; 84 C9
/// jz  <fast path>                 ; 0F 84 <rel32>
/// ```
///
/// The first `jz` is the branch we repoint at an unconditional `jmp` so the
/// fake login is never clobbered by the real refresh machinery.
const REFRESH_IMPL_SIG: &[u8] = &[
    0x48, 0x8B, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, // mov rax, [rsp+0x108]
    0x48, 0x83, 0x78, 0x08, 0x00, // cmp qword ptr [rax+8], 0
    0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, // jz <logged-out path>
    0x0F, 0xB6, 0x8C, 0x24, 0x10, 0x01, 0x00, 0x00, // movzx ecx, [rsp+0x110]
    0x84, 0xC9, // test cl, cl
    0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, // jz <fast path>
];

/// Mask for [REFRESH_IMPL_SIG]: 0xFF = must match, 0x00 = wildcard.
const REFRESH_IMPL_SIG_MASK: &[u8] = &[
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF,
    0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
];

/// Offset of the `jz <logged-out path>` instruction within [REFRESH_IMPL_SIG].
const REFRESH_JZ_OFFSET: usize = 13;

/// Locates the `jz <logged-out path>` in `refreshImpl` and returns its
/// absolute VA. This is the branch we rewrite into an unconditional `jmp`.
pub fn find_refresh_jz(module: &Module) -> Option<usize> {
    let text = module.get_executable_data();
    let match_offset = match find_sig(text, REFRESH_IMPL_SIG, REFRESH_IMPL_SIG_MASK) {
        Some(o) => o,
        None => {
            warn!("refreshImpl signature not found");
            return None;
        }
    };
    let jz_addr = text.as_ptr() as usize + match_offset + REFRESH_JZ_OFFSET;
    info!("refreshImpl logged-out branch jz at {jz_addr:#x}");
    Some(jz_addr)
}
