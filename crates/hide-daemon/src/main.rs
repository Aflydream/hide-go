fn main() {
    #[cfg(windows)]
    if std::env::args().any(|arg| arg == "--background") {
        #[link(name = "kernel32")]
        extern "system" {
            fn FreeConsole() -> i32;
        }
        // SAFETY: `FreeConsole` detaches any console allocated for background autostart launches.
        unsafe {
            let _ = FreeConsole();
        }
    }
    std::process::exit(hide_launcher::launch_daemon_entry(b"hide_engine_run_daemon\0"));
}
