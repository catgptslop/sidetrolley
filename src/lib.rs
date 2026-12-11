#[cfg(windows)]
mod console;
mod keypatch;
mod signatures;
mod structs;

use hat::memory_protector::MemoryProtector;
use hat::process::get_process_module;
use hat::process::Module;
use hat::Protection;
use tracing::{Level, error, info};
use tracing_subscriber::FmtSubscriber;

use crate::structs::UserInfo;

use {ctor::ctor, dtor::dtor};

fn init_tracing() {
    // a builder for `FmtSubscriber`.
    let subscriber = FmtSubscriber::builder()
        // all spans/events with a level higher than TRACE (e.g, debug, info, warn, etc.)
        // will be written to stdout.
        .with_max_level(Level::TRACE)
        // completes the builder.
        .finish();

    tracing::subscriber::set_global_default(subscriber).expect("setting default subscriber failed");
}

#[dtor(unsafe)]
fn uninit() {
    #[cfg(windows)]
    let _ = console::unload_console();
}

/// RS256 JWT minted with our own RSA-2048 private key (see `minted.jwt`).
/// The public key matching this private key is patched into the embedded
/// Python `tok.py` verification by [keypatch::patch_python_key], so
/// `jwt.decode` accepts this token and Sideloadly treats us as a paid user.
const MINTED_JWT: &str = "\
eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJUZXN0IiwicGFpZCI\
6dHJ1ZSwiY2lwIjp0cnVlLCJjaWMiOnRydWUsImFldCI6dHJ1ZSwiYXJmIjp0cnV\
lLCJhcnQiOnRydWUsImNlcSI6dHJ1ZSwiY3VjIjp0cnVlLCJpYXQiOjE3ODU5NjA\
4OTUsImV4cCI6MTgxNzQ5Njg5NSwidG9rZW5kYXQiOiIwMDExMjIzMzQ0NTU2Njc\
3ODg5OWFhYmJjY2RkZWVmZjAwMTEyMjMzNDQ1NTY2Nzc4ODk5YWFiYmNjZGRlZWZ\
mIn0.hebA1jiyR1dnMAu4cjMuUzwDRXXyBSJyqIPsI2-t88EVAbDpXeuSZ4cgODI\
M2CYKqLwTFyojCn6JDaHVLGhGokSyxPxZ1MWPbFPn11tPB1KuixGefoXFnWf3A3T\
0FknMztvGgI5mBPO6-VThUZdtbs7_z4ciPJ5SiXC5Y4Q0JL8dZfEl187wDXalCF9\
4wZMgpTTJ3GtJRKPBDL5QRzvRKwshlm-bsVHu-_J6PJpRwWeqoI90_LRlK_h0DLB\
HEsxFU4qUHw21aHPmE3ozLdbHAldiaDpELM5Yr0rvFU4jc-tfxUr6GTfdFn9oImA\
DV_XcrwxKg0p68ND7sLNMIx9u0Q";

fn trolley(i: *mut UserInfo) {
    unsafe {
        i.write(UserInfo {
            user_token: MINTED_JWT.into(),
            caps_token: MINTED_JWT.into(),
            error: "".into(),
            claims: structs::MyClaims {
                user_name: "Test".into(),
                is_paid: true,
                custom_info_prop: true,
                custom_icon: true,
                alt_entitlements: true,
                auto_refresh: true,
                auto_refresh_timeout: true,
                can_enqueue: true,
                custom_upload_chunk: true,
            },
        });
    }
}

/// Rewrites the logged-in/out branch in `refreshImpl` into an unconditional
/// jump to the logged-out path, which is a no-op that returns a nil error and
/// never touches `MyClaims`/`Error`. This prevents the real refresh machinery
/// from (a) calling the network `ExchangeToken` with our fake token ("Wrong
/// token"), and (b) wiping the forged claims when verification fails.
fn patch_refresh_impl(module: &Module) -> Option<()> {
    let jz = signatures::find_refresh_jz(module)?;

    // `jz rel32` is 6 bytes: 0F 84 <disp32>. Read the displacement to compute
    // the branch target, then re-encode the same target as a 5-byte `jmp
    // rel32` + trailing NOP padding.
    let old: [u8; 6] = unsafe { std::ptr::read(jz as *const [u8; 6]) };
    if old[0] != 0x0F || old[1] != 0x84 {
        error!("refreshImpl branch is not a jz (found {old:02x?})");
        return None;
    }
    let disp = i32::from_le_bytes([old[2], old[3], old[4], old[5]]);
    let target = jz as isize + 6 + disp as isize;
    let new_disp = target - (jz as isize + 5);
    let new: [u8; 6] = [
        0xE9,
        new_disp as u8,
        (new_disp >> 8) as u8,
        (new_disp >> 16) as u8,
        (new_disp >> 24) as u8,
        0x90, // NOP padding (unreachable; jmp is taken)
    ];
    info!("patching refreshImpl @ {jz:#x}: {old:02x?} -> {new:02x?}");

    let _protector =
        MemoryProtector::new(jz, new.len(), Protection::READ | Protection::WRITE | Protection::EXECUTE);
    if !_protector.is_set() {
        error!("failed to make refreshImpl branch writable");
        return None;
    }
    unsafe {
        std::ptr::write(jz as *mut [u8; 6], new);
    }
    info!("refreshImpl patch applied");
    Some(())
}

#[ctor(unsafe)]
fn main() {
    init_tracing();
    #[cfg(windows)]
    console::setup_console();
    let module = get_process_module().expect("No process module?");
    let i = signatures::find_user_info(&module);
    let Some(i) = i else {
        error!("user info signature not found");
        return;
    };
    if i == std::ptr::null_mut() {
        error!("user info pointer is nullptr");
        return;
    }
    info!("before info = {:#?}", unsafe { i.read() });
    trolley(i as *mut _);
    info!("after info = {:#?}", unsafe { i.read() });
    let _ = patch_refresh_impl(&module);
    let _ = keypatch::patch_python_key();
}
