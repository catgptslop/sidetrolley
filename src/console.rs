use windows::{
    Win32::{
        Foundation::{CloseHandle, FALSE, GENERIC_READ, GENERIC_WRITE, HANDLE, HWND, TRUE},
        Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
        System::Console::{
            ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole, CONSOLE_MODE, CTRL_CLOSE_EVENT,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, FreeConsole, GetConsoleMode, GetStdHandle,
            STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler,
            SetConsoleMode, SetConsoleTitleW, SetStdHandle,
        },
        UI::WindowsAndMessaging::{MB_OK, MessageBoxW},
    },
    core::w,
};

static mut CON_HANDLES: (HANDLE, HANDLE) =
    (HANDLE(std::ptr::null_mut()), HANDLE(std::ptr::null_mut()));

unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> windows::core::BOOL {
    if ctrl_type == CTRL_CLOSE_EVENT {
        TRUE
    } else {
        FALSE
    }
}

fn enable_ansi_colors() -> windows::core::Result<()> {
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE)?;

        let mut mode = CONSOLE_MODE(0);
        GetConsoleMode(handle, &mut mode)?;

        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)?;

        Ok(())
    }
}

pub fn setup_console() -> bool {
    unsafe {
        let has_console = AllocConsole().is_ok();
        let has_console = if !has_console {
            AttachConsole(ATTACH_PARENT_PROCESS).is_ok()
        } else {
            true
        };

        if !has_console {
            let _ = MessageBoxW(
                Some(HWND(std::ptr::null_mut())),
                w!("Console allocation failed. Debug logs might not show."),
                w!("sidetrolley"),
                MB_OK,
            );
            return false;
        }

        let _ = enable_ansi_colors();

        if let Ok(conout) = CreateFileW(
            w!("CONOUT$"),
            GENERIC_WRITE.0,
            FILE_SHARE_WRITE | FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            Default::default(),
            None,
        ) {
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, conout);
            let _ = SetStdHandle(STD_ERROR_HANDLE, conout);
        }

        if let Ok(conin) = CreateFileW(
            w!("CONIN$"),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            Default::default(),
            None,
        ) {
            CON_HANDLES = (GetStdHandle(STD_OUTPUT_HANDLE).unwrap_or_default(), conin);
            let _ = SetStdHandle(STD_INPUT_HANDLE, conin);
        } else {
            CON_HANDLES = (
                GetStdHandle(STD_OUTPUT_HANDLE).unwrap_or_default(),
                HANDLE::default(),
            );
        }

        let _ = SetConsoleCtrlHandler(Some(ctrl_handler), true);
        let _ = SetConsoleTitleW(w!("Sidetrolley"));

        true
    }
}

pub fn unload_console() -> windows::core::Result<()> {
    unsafe {
        let (conout, conin) = CON_HANDLES;
        if !conout.0.is_null() {
            let _ = CloseHandle(conout);
        }
        if !conin.0.is_null() {
            let _ = CloseHandle(conin);
        }
        CON_HANDLES = (HANDLE(std::ptr::null_mut()), HANDLE(std::ptr::null_mut()));
        FreeConsole()
    }
}
