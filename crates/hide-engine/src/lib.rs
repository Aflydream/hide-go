pub mod chrome_bridge;
pub mod daemon;
pub mod desktop;
pub mod installer;
pub mod setup;
pub mod ui_host;
pub mod web_assets;

use chrome_bridge::{ChromeHost, FfiChromeHost};
use hide_launcher::ChromeVtable;
use std::path::{Path, PathBuf};
use std::sync::Arc;

unsafe fn parse_exe_dir(ptr: *const u8, len: usize) -> Option<PathBuf> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    let text = std::str::from_utf8(std::slice::from_raw_parts(ptr, len)).ok()?.trim();
    (!text.is_empty()).then(|| PathBuf::from(text))
}

unsafe fn run_chrome_entry(
    exe_dir_ptr: *const u8,
    exe_dir_len: usize,
    chrome_ptr: *const ChromeVtable,
    entry: fn(Option<&Path>, Arc<dyn ChromeHost>) -> i32,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let exe_dir = unsafe { parse_exe_dir(exe_dir_ptr, exe_dir_len) };
        if chrome_ptr.is_null() {
            return 1;
        }
        let chrome: Arc<dyn ChromeHost> = Arc::new(FfiChromeHost::new(unsafe { *chrome_ptr }));
        entry(exe_dir.as_deref(), chrome)
    }))
    .unwrap_or(1)
}

#[no_mangle]
pub extern "C" fn hide_engine_run_daemon() -> i32 {
    use std::io::Write;
    std::panic::catch_unwind(|| match daemon::run_daemon() {
        Ok(()) => 0,
        Err(err) => {
            tracing::error!("Hide-Go daemon failed: {err}");
            let _ = writeln!(std::io::stderr(), "Hide-Go daemon failed: {err}");
            1
        }
    })
    .unwrap_or_else(|_| {
        let _ = writeln!(std::io::stderr(), "Hide-Go daemon panicked");
        1
    })
}

/// # Safety
/// `exe_dir_ptr` must be valid for `exe_dir_len` UTF-8 bytes (or null when `exe_dir_len == 0`).
/// `chrome_ptr` must point to a valid `ChromeVtable`.
#[no_mangle]
pub unsafe extern "C" fn hide_engine_run_desktop(
    exe_dir_ptr: *const u8,
    exe_dir_len: usize,
    chrome_ptr: *const ChromeVtable,
) -> i32 {
    run_chrome_entry(exe_dir_ptr, exe_dir_len, chrome_ptr, desktop::run_desktop_entry)
}

/// # Safety
/// `exe_dir_ptr` must be valid for `exe_dir_len` UTF-8 bytes (or null when `exe_dir_len == 0`).
/// `chrome_ptr` must point to a valid `ChromeVtable`.
#[no_mangle]
pub unsafe extern "C" fn hide_engine_run_setup(
    exe_dir_ptr: *const u8,
    exe_dir_len: usize,
    chrome_ptr: *const ChromeVtable,
) -> i32 {
    run_chrome_entry(exe_dir_ptr, exe_dir_len, chrome_ptr, setup::run_setup_entry)
}
