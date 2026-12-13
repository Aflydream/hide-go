use std::path::{Path, PathBuf};
use std::process::Command;
use tao::{
    dpi::{LogicalSize, PhysicalPosition},
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::run_return::EventLoopExtRunReturn,
    window::{ResizeDirection, Theme, WindowBuilder},
};
use wry::{http::Request, WebContext, WebViewBuilder};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeWindowOptions {
    pub title: String,
    pub url: String,
    pub width: f64,
    pub height: f64,
    pub min_width: f64,
    pub min_height: f64,
    pub resizable: bool,
    pub cleanup_on_close: bool,
    pub user_data_dir: Option<PathBuf>,
}

#[derive(Debug)]
enum WindowCmd {
    Drag,
    Minimize,
    ToggleMaximize,
    Close,
    Resize(ResizeDirection),
}

const INIT_SCRIPT: &str = r#"(() => {
  if (window.__HIDE_GO_NATIVE__) return;
  window.__HIDE_GO_NATIVE__ = true;
  const post = (msg) => { try { window.ipc?.postMessage(msg); } catch (_) {} };
  window.__hideGoWin = {
    isNative: true,
    drag: () => post('win:drag'),
    minimize: () => post('win:minimize'),
    toggleMaximize: () => post('win:maximize'),
    close: () => post('win:close'),
    resize: (dir) => post('win:resize:' + dir),
  };
})();"#;

fn parse_resize_dir(dir: &str) -> Option<ResizeDirection> {
    match dir {
        "n" => Some(ResizeDirection::North),
        "s" => Some(ResizeDirection::South),
        "e" => Some(ResizeDirection::East),
        "w" => Some(ResizeDirection::West),
        "nw" => Some(ResizeDirection::NorthWest),
        "ne" => Some(ResizeDirection::NorthEast),
        "sw" => Some(ResizeDirection::SouthWest),
        "se" => Some(ResizeDirection::SouthEast),
        _ => None,
    }
}

pub fn can_open_gui() -> bool {
    let not_headless = std::env::var_os("HIDE_GO_HEADLESS").is_none();
    #[cfg(target_os = "linux")]
    {
        not_headless && (std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some())
    }
    #[cfg(not(target_os = "linux"))]
    {
        not_headless
    }
}

pub fn run_frameless_window(opts: NativeWindowOptions) -> Result<(), String> {
    try_run_frameless_window(&opts).inspect_err(|err| {
        tracing::warn!("native WebView unavailable ({err}); falling back to system browser");
        open_browser_fallback(&opts.url);
    })
}

const EMBEDDED_APP_ICON_PNG: &[u8] = include_bytes!("../../../desktop/icons/128x128.png");

fn load_default_window_icon() -> Option<tao::window::Icon> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(EMBEDDED_APP_ICON_PNG));
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::ALPHA | png::Transformations::STRIP_16,
    );
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let raw = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => raw
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|&[r, g, b]| [r, g, b, 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => raw.as_chunks::<2>().0.iter().flat_map(|&[g, a]| [g, g, g, a]).collect(),
        png::ColorType::Grayscale => raw.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    tao::window::Icon::from_rgba(rgba, info.width, info.height).ok()
}

fn notify_maximized(webview: Option<&wry::WebView>, max: bool) {
    if let Some(wv) = webview {
        let _ = wv.evaluate_script(&format!(
            "window.__hideGoMaximized = {max}; window.dispatchEvent(new CustomEvent('hidego-maximized', {{ detail: {max} }}));"
        ));
    }
}

fn try_run_frameless_window(opts: &NativeWindowOptions) -> Result<(), String> {
    let mut event_loop = EventLoopBuilder::<WindowCmd>::with_user_event().build();
    let app_icon = load_default_window_icon();
    #[cfg(windows)]
    let taskbar_icon = app_icon.clone();

    let window = WindowBuilder::new()
        .with_title(&opts.title)
        .with_window_icon(app_icon)
        .with_inner_size(LogicalSize::new(opts.width, opts.height))
        .with_min_inner_size(LogicalSize::new(opts.min_width, opts.min_height))
        .with_resizable(opts.resizable)
        .with_decorations(false)
        .with_visible(false)
        .build(&event_loop)
        .map_err(|e| format!("failed to create window: {e}"))?;

    #[cfg(windows)]
    {
        use tao::platform::windows::WindowExtWindows;
        window.set_undecorated_shadow(true);
        window.set_taskbar_icon(taskbar_icon);
    }

    if let Some(monitor) = window.primary_monitor().or_else(|| window.current_monitor()) {
        let (mon_pos, mon_size, win_size) = (monitor.position(), monitor.size(), window.outer_size());
        let x = mon_pos.x + ((mon_size.width as i32 - win_size.width as i32) / 2).max(0);
        let y = mon_pos.y + ((mon_size.height as i32 - win_size.height as i32) / 2).max(0);
        window.set_outer_position(PhysicalPosition::new(x, y));
    }

    let bg_rgba: wry::RGBA = match window.theme() {
        Theme::Dark => (20, 26, 35, 255),
        _ => (253, 252, 249, 255),
    };
    let proxy = event_loop.create_proxy();
    let ipc_handler = move |req: Request<String>| {
        let body = req.body().as_str();
        let cmd = match body {
            "win:drag" => Some(WindowCmd::Drag),
            "win:minimize" => Some(WindowCmd::Minimize),
            "win:maximize" => Some(WindowCmd::ToggleMaximize),
            "win:close" => Some(WindowCmd::Close),
            _ => body
                .strip_prefix("win:resize:")
                .and_then(parse_resize_dir)
                .map(WindowCmd::Resize),
        };
        if let Some(cmd) = cmd {
            let _ = proxy.send_event(cmd);
        }
    };

    let mut web_context = opts.user_data_dir.as_ref().map(|dir| {
        let _ = std::fs::create_dir_all(dir);
        WebContext::new(Some(dir.clone()))
    });
    let allowed_origin = url_origin(&opts.url).unwrap_or_default();
    let builder = match web_context.as_mut() {
        Some(ctx) => WebViewBuilder::new_with_web_context(ctx),
        None => WebViewBuilder::new(),
    }
    .with_url(&opts.url)
    .with_background_color(bg_rgba)
    .with_initialization_script(INIT_SCRIPT)
    .with_ipc_handler(ipc_handler)
    .with_navigation_handler(move |target| !allowed_origin.is_empty() && is_same_origin_url(&allowed_origin, &target))
    .with_new_window_req_handler(|url, _| {
        if is_allowed_project_github_url(&url) {
            open_browser_fallback(&url);
        }
        wry::NewWindowResponse::Deny
    })
    .with_drag_drop_handler(|_| true)
    .with_devtools(cfg!(debug_assertions))
    .with_accept_first_mouse(true);

    #[cfg(not(target_os = "linux"))]
    let webview = builder
        .build(&window)
        .map_err(|e| format!("failed to create WebView: {e}"))?;
    #[cfg(target_os = "linux")]
    let webview = {
        use tao::platform::unix::WindowExtUnix;
        use wry::WebViewBuilderExtUnix;
        let vbox = window
            .default_vbox()
            .ok_or_else(|| "missing default GTK container".to_string())?;
        builder
            .build_gtk(vbox)
            .map_err(|e| format!("failed to create WebKitGTK WebView: {e}"))?
    };

    window.set_visible(true);
    window.set_focus();

    let (mut webview, cleanup_on_close, resizable) = (Some(webview), opts.cleanup_on_close, opts.resizable);
    let (mut last_maximized, mut cleanup_done) = (window.is_maximized(), false);

    event_loop.run_return(|event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let mut do_cleanup = |wv: &mut Option<wry::WebView>| {
            let _ = wv.take();
            if cleanup_on_close && !cleanup_done {
                cleanup_done = true;
                terminate_other_hide_go_processes();
            }
        };
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            }
            | Event::UserEvent(WindowCmd::Close) => {
                do_cleanup(&mut webview);
                *control_flow = ControlFlow::Exit;
            }
            Event::LoopDestroyed => do_cleanup(&mut webview),
            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let max = window.is_maximized();
                if max != last_maximized {
                    last_maximized = max;
                    notify_maximized(webview.as_ref(), max);
                }
            }
            Event::UserEvent(cmd) => match cmd {
                WindowCmd::Drag => {
                    let _ = window.drag_window();
                }
                WindowCmd::Minimize => window.set_minimized(true),
                WindowCmd::ToggleMaximize if resizable => {
                    let next = !window.is_maximized();
                    window.set_maximized(next);
                    last_maximized = next;
                    notify_maximized(webview.as_ref(), next);
                }
                WindowCmd::Resize(dir) if resizable && !window.is_maximized() => {
                    let _ = window.drag_resize_window(dir);
                }
                _ => {}
            },
            _ => (),
        }
    });

    drop(web_context);
    Ok(())
}

fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if !matches!(scheme_lower.as_str(), "http" | "https") {
        return None;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains('@') || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(format!("{scheme_lower}://{}", authority.to_ascii_lowercase()))
}

pub fn is_same_origin_url(allowed_origin: &str, target: &str) -> bool {
    url_origin(target).is_some_and(|origin| origin == allowed_origin)
}

pub fn is_safe_external_http_url(url: &str) -> bool {
    url_origin(url).is_some()
        && !url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '<' | '>' | '\\' | '`' | '|'))
}

pub fn is_allowed_project_github_url(url: &str) -> bool {
    if !is_safe_external_http_url(url) || url_origin(url).as_deref() != Some("https://github.com") {
        return false;
    }
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let path = rest[rest.find('/').unwrap_or(rest.len())..]
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/aflydream/hide-go/")
        && !["%2e", "%2f", "%5c"].iter().any(|p| lower.contains(p))
        && !lower.split('/').any(|seg| matches!(seg, ".." | "."))
}

pub fn generate_csp_nonce() -> String {
    let mut buf = [0u8; 16];
    let ok = {
        #[cfg(windows)]
        {
            #[link(name = "bcrypt")]
            extern "system" {
                fn BCryptGenRandom(h: *mut core::ffi::c_void, p: *mut u8, n: u32, f: u32) -> i32;
            }
            unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), 16, 2) == 0 }
        }
        #[cfg(unix)]
        {
            use std::io::Read;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut buf))
                .is_ok()
        }
        #[cfg(not(any(windows, unix)))]
        {
            false
        }
    };
    if !ok {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        buf[..8].copy_from_slice(&RandomState::new().build_hasher().finish().to_le_bytes());
        buf[8..].copy_from_slice(&RandomState::new().build_hasher().finish().to_le_bytes());
    }
    buf.iter().fold(String::with_capacity(32), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
        s
    })
}

pub fn create_private_temp_dir(prefix: &str) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", generate_csp_nonce()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&dir)?;
    }
    Ok(dir)
}

#[cfg(windows)]
pub fn windows_system_executable(relative: &str) -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys_dir = if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else if let Some(root) = std::env::var_os("SystemRoot").filter(|v| !v.is_empty()) {
        PathBuf::from(root).join("System32")
    } else {
        PathBuf::from(r"C:\Windows\System32")
    };
    sys_dir.join(relative)
}

pub fn hidden_command_path(program: &Path) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(program);
        cmd.creation_flags(0x0800_0000);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(program)
    }
}

fn existing_initial_dir(initial_dir: Option<&Path>) -> Option<PathBuf> {
    let start = initial_dir.filter(|p| !p.to_string_lossy().trim().is_empty())?;
    start.ancestors().find(|p| p.is_dir()).map(Path::to_path_buf)
}

pub fn pick_folder(title: &str, initial_dir: Option<&Path>) -> Option<PathBuf> {
    let init = existing_initial_dir(initial_dir);
    #[cfg(windows)]
    {
        use windows::core::HSTRING;
        use windows::Win32::Foundation::ERROR_CANCELLED;
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        };
        use windows::Win32::UI::Shell::{
            FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName, FOS_FORCEFILESYSTEM,
            FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
        };
        let title_owned = title.to_string();
        std::thread::spawn(move || -> Option<PathBuf> {
            struct ComGuard(bool);
            impl Drop for ComGuard {
                fn drop(&mut self) {
                    if self.0 {
                        unsafe { CoUninitialize() };
                    }
                }
            }
            let _guard =
                ComGuard(unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }.is_ok());
            let dialog: IFileOpenDialog =
                unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.ok()?;
            unsafe {
                let opts = dialog.GetOptions().ok()? | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST;
                dialog.SetOptions(opts).ok()?;
                let _ = dialog.SetTitle(&HSTRING::from(title_owned.as_str()));
                if let Some(ref dir) = init {
                    if let Ok(item) =
                        SHCreateItemFromParsingName::<_, _, IShellItem>(&HSTRING::from(dir.as_os_str()), None)
                    {
                        let _ = dialog.SetFolder(&item);
                    }
                }
                if let Err(err) = dialog.Show(None) {
                    if err.code() != ERROR_CANCELLED.to_hresult() {
                        tracing::warn!("native folder dialog failed: {err}");
                    }
                    return None;
                }
                let pwstr = dialog.GetResult().ok()?.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
                let path = pwstr.to_string().ok().filter(|s| !s.is_empty()).map(PathBuf::from);
                CoTaskMemFree(Some(pwstr.0 as *const _));
                path
            }
        })
        .join()
        .ok()
        .flatten()
    }
    #[cfg(target_os = "macos")]
    {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut script = format!("POSIX path of (choose folder with prompt \"{}\"", esc(title));
        if let Some(ref dir) = init {
            script.push_str(&format!(
                " default location (POSIX file \"{}\")",
                esc(&dir.to_string_lossy())
            ));
        }
        script.push(')');
        let out = Command::new("/usr/bin/osascript").args(["-e", &script]).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let mut zenity = Command::new("zenity");
        zenity.args(["--file-selection", "--directory", &format!("--title={title}")]);
        if let Some(ref dir) = init {
            zenity.arg(format!("--filename={}/", dir.to_string_lossy().trim_end_matches('/')));
        }
        if let Ok(out) = zenity.output() {
            return out
                .status
                .success()
                .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
        }
        let start = init
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| ".".into());
        let out = Command::new("kdialog")
            .args(["--getexistingdirectory", "--", &start])
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }
}

pub fn open_browser_fallback(url: &str) {
    if !is_safe_external_http_url(url) {
        tracing::warn!("blocked unsafe external URL in open_browser_fallback");
        return;
    }
    #[cfg(windows)]
    {
        let _ = hidden_command_path(&windows_system_executable("rundll32.exe"))
            .args(["url.dll,FileProtocolHandler", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

pub fn is_hide_go_runtime_process_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['/', '\\']);
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    matches!(
        stem,
        "hide-go-desktop" | "hide_go_desktop" | "hide-go-daemon" | "hide_go_daemon"
    ) || stem.starts_with("hide-go-desktop-")
        || stem.starts_with("hide-go-daemon-")
}

pub fn terminate_other_hide_go_processes() -> usize {
    let self_pid = std::process::id();
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
        };

        fn verify_handle(handle: HANDLE) -> bool {
            let (mut buf, mut len) = ([0u16; 1024], 1024u32);
            if unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } == 0 || len == 0 {
                return false;
            }
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            let name = Path::new(&full)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(full);
            is_hide_go_runtime_process_name(&name)
        }

        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut targets: Vec<(u32, HANDLE)> = Vec::new();
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        unsafe {
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let pid = entry.th32ProcessID;
                    if pid != 0 && pid != self_pid {
                        let len = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        if is_hide_go_runtime_process_name(&String::from_utf16_lossy(&entry.szExeFile[..len])) {
                            let h = OpenProcess(
                                PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                0,
                                pid,
                            );
                            if !h.is_null() {
                                if verify_handle(h) {
                                    targets.push((pid, h));
                                } else {
                                    CloseHandle(h);
                                }
                            }
                        }
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
        }

        let pids: Vec<u32> = targets.iter().map(|(p, _)| *p).collect();
        if !pids.is_empty() {
            struct CloseTargets<'a> {
                pids: &'a [u32],
                signaled: bool,
            }
            unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
                let state = &mut *(lparam as *mut CloseTargets<'_>);
                let mut pid = 0u32;
                GetWindowThreadProcessId(hwnd, &mut pid);
                if pid != 0 && state.pids.contains(&pid) {
                    let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    state.signaled = true;
                }
                1
            }
            let mut close_state = CloseTargets {
                pids: &pids,
                signaled: false,
            };
            unsafe {
                EnumWindows(Some(enum_proc), (&mut close_state as *mut CloseTargets<'_>) as LPARAM);
            }
            if close_state.signaled {
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1200);
                for &(_, h) in &targets {
                    let rem = deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_millis() as u32;
                    unsafe {
                        WaitForSingleObject(h, rem);
                    }
                }
            }
        }
        let mut killed = 0;
        for (_, h) in targets {
            unsafe {
                if WaitForSingleObject(h, 0) == 0 {
                    killed += 1;
                } else if TerminateProcess(h, 0) != 0 {
                    WaitForSingleObject(h, 2000);
                    killed += 1;
                }
                CloseHandle(h);
            }
        }
        killed
    }
    #[cfg(unix)]
    {
        let ps_bin = if Path::new("/bin/ps").is_file() {
            "/bin/ps"
        } else {
            "ps"
        };
        let kill_bin = if Path::new("/bin/kill").is_file() {
            "/bin/kill"
        } else {
            "kill"
        };
        let uid = Command::new(if Path::new("/usr/bin/id").is_file() {
            "/usr/bin/id"
        } else {
            "id"
        })
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        let mut ps_cmd = Command::new(ps_bin);
        if let Some(u) = uid {
            ps_cmd.args(["-u", &u, "-o", "pid=,comm="]);
        } else {
            ps_cmd.args(["-eo", "pid=,comm="]);
        }
        let Ok(out) = ps_cmd.output() else {
            return 0;
        };
        let pids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(parse_ps_entry)
            .filter(|&(pid, comm)| pid != self_pid && is_hide_go_runtime_process_name(comm))
            .map(|(pid, _)| pid.to_string())
            .collect();
        for pid in &pids {
            let _ = Command::new(kill_bin).args(["-TERM", pid]).status();
        }
        if !pids.is_empty() {
            let alive = |p: &str| {
                Command::new(kill_bin)
                    .args(["-0", p])
                    .status()
                    .is_ok_and(|s| s.success())
            };
            for _ in 0..10 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if !pids.iter().any(|p| alive(p)) {
                    break;
                }
            }
            for pid in pids.iter().filter(|p| alive(p)) {
                let _ = Command::new(kill_bin).args(["-KILL", pid]).status();
            }
        }
        pids.len()
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = self_pid;
        0
    }
}

#[cfg(any(unix, test))]
fn parse_ps_entry(line: &str) -> Option<(u32, &str)> {
    let (pid_str, rest) = line.trim().split_once(char::is_whitespace)?;
    let comm = rest.trim();
    (!comm.is_empty())
        .then(|| pid_str.parse::<u32>().ok().map(|p| (p, comm)))
        .flatten()
}

pub fn show_error_dialog(title: &str, message: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, MB_TOPMOST};
        let to_w = |s: &str| {
            std::ffi::OsStr::new(s)
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<u16>>()
        };
        let (mut wt, mut wm) = (to_w(title), to_w(message));
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                wm.as_mut_ptr(),
                wt.as_mut_ptr(),
                MB_OK | MB_ICONERROR | MB_TOPMOST,
            );
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("{title}: {message}");
    }
}

pub fn normalize_locale_tag(raw: &str) -> &'static str {
    let b = raw.trim().as_bytes();
    if b.len() >= 2 && b[..2].eq_ignore_ascii_case(b"zh") && b.get(2).is_none_or(|c| !c.is_ascii_alphanumeric()) {
        "zh-CN"
    } else {
        "en"
    }
}

fn env_locale_candidate() -> Option<String> {
    for key in ["HIDE_GO_LANG", "LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"] {
        let Ok(raw) = std::env::var(key) else { continue };
        let parts: Vec<&str> = if key == "LANGUAGE" {
            raw.split(':').collect()
        } else {
            vec![raw.as_str()]
        };
        for part in parts {
            let cleaned = part.trim();
            let base = cleaned.split(['.', '@']).next().unwrap_or(cleaned).trim();
            if !cleaned.is_empty() && !base.eq_ignore_ascii_case("C") && !base.eq_ignore_ascii_case("POSIX") {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

pub fn detect_system_locale() -> &'static str {
    if let Some(candidate) = env_locale_candidate() {
        return normalize_locale_tag(&candidate);
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetUserDefaultUILanguage() -> u16;
        }
        if (unsafe { GetUserDefaultUILanguage() } & 0x03ff) == 0x04 {
            "zh-CN"
        } else {
            "en"
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(out) = Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output()
            .ok()
            .filter(|o| o.status.success())
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim().trim_matches(['(', ')', ',', '"', '\'']);
                if !t.is_empty() {
                    return normalize_locale_tag(t);
                }
            }
        }
        "en"
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        "en"
    }
}

mod ffi {
    use super::*;

    unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
        if ptr.is_null() && len > 0 {
            return None;
        }
        let slice = if len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(ptr, len)
        };
        std::str::from_utf8(slice).ok()
    }

    unsafe fn write_utf8(dst: *mut u8, cap: usize, text: &str) -> usize {
        if dst.is_null() || cap == 0 {
            return 0;
        }
        let mut end = text.len().min(cap);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        std::ptr::copy_nonoverlapping(text.as_ptr(), dst, end);
        end
    }

    unsafe fn write_c_err(dst: *mut u8, cap: usize, msg: &str) -> i32 {
        if !dst.is_null() && cap > 0 {
            let n = write_utf8(dst, cap.saturating_sub(1), msg);
            *dst.add(n) = 0;
        }
        1
    }

    #[no_mangle]
    pub extern "C" fn hide_chrome_can_open_gui() -> u8 {
        u8::from(std::panic::catch_unwind(can_open_gui).unwrap_or(false))
    }

    /// # Safety
    /// `opts_ptr` must be valid for `opts_len` UTF-8 JSON bytes; `err_ptr` writable for `err_cap` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn hide_chrome_run_frameless_window(
        opts_ptr: *const u8,
        opts_len: usize,
        err_ptr: *mut u8,
        err_cap: usize,
    ) -> i32 {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let json = unsafe { str_from_raw(opts_ptr, opts_len) }.ok_or("invalid window options buffer")?;
            let opts: NativeWindowOptions =
                serde_json::from_str(json).map_err(|e| format!("invalid window options JSON: {e}"))?;
            run_frameless_window(opts)
        })) {
            Ok(Ok(())) => 0,
            Ok(Err(msg)) => write_c_err(err_ptr, err_cap, &msg),
            Err(_) => write_c_err(err_ptr, err_cap, "hide_chrome panicked"),
        }
    }

    /// # Safety
    /// `title_ptr`/`title_len` and `body_ptr`/`body_len` must be valid UTF-8 byte slices.
    #[no_mangle]
    pub unsafe extern "C" fn hide_chrome_show_error_dialog(
        title_ptr: *const u8,
        title_len: usize,
        body_ptr: *const u8,
        body_len: usize,
    ) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            show_error_dialog(
                unsafe { str_from_raw(title_ptr, title_len) }.unwrap_or("Hide-Go"),
                unsafe { str_from_raw(body_ptr, body_len) }.unwrap_or("Unknown error"),
            );
        }));
    }

    /// # Safety
    /// Input slices must be valid UTF-8; `out_ptr` must be writable for `out_cap` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn hide_chrome_pick_folder(
        title_ptr: *const u8,
        title_len: usize,
        init_ptr: *const u8,
        init_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> isize {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let title = unsafe { str_from_raw(title_ptr, title_len) }.unwrap_or("Select folder");
            let init = unsafe { str_from_raw(init_ptr, init_len) }
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            pick_folder(title, init.as_deref())
        }));
        match res {
            Ok(Some(path)) => {
                let text = path.to_string_lossy();
                let written = write_utf8(out_ptr, out_cap, &text);
                if written < text.len() {
                    -1
                } else {
                    written as isize
                }
            }
            _ => -1,
        }
    }

    /// # Safety
    /// `out_ptr` must be writable for `out_cap` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn hide_chrome_detect_system_locale(out_ptr: *mut u8, out_cap: usize) -> usize {
        write_utf8(
            out_ptr,
            out_cap,
            std::panic::catch_unwind(detect_system_locale).unwrap_or("en"),
        )
    }

    #[no_mangle]
    pub extern "C" fn hide_chrome_terminate_other_processes() -> usize {
        std::panic::catch_unwind(terminate_other_hide_go_processes).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_process_matcher_includes_desktop_and_daemon_only() {
        for ok in [
            "hide-go-desktop.exe",
            "Hide-Go-Desktop-Windows-x64.exe",
            "hide-go-daemon.exe",
            "hide-go-daemon",
            r"E:\app\hide-go-desktop.exe",
            "/opt/hide-go/hide-go-desktop",
        ] {
            assert!(is_hide_go_runtime_process_name(ok), "{ok}");
        }
        for bad in ["hide-go-setup.exe", "hide-go-uninstall.exe", "msedge.exe", "chrome.exe"] {
            assert!(!is_hide_go_runtime_process_name(bad), "{bad}");
        }
    }

    #[test]
    fn parse_ps_entry_preserves_paths_with_spaces() {
        assert_eq!(
            parse_ps_entry("  4219 /Users/alice/My Apps/Hide Go/hide-go-desktop "),
            Some((4219, "/Users/alice/My Apps/Hide Go/hide-go-desktop"))
        );
        assert_eq!(parse_ps_entry("1234 hide-go-daemon"), Some((1234, "hide-go-daemon")));
        assert_eq!(parse_ps_entry("notapid hide-go-daemon"), None);
        assert_eq!(parse_ps_entry("1234   "), None);
    }

    #[test]
    fn existing_initial_dir_walks_up_to_nearest_existing_ancestor() {
        let tmp = std::env::temp_dir();
        assert_eq!(
            existing_initial_dir(Some(&tmp.join("hide-go-nonexistent-subdir-xyz/nested"))),
            Some(tmp)
        );
        assert_eq!(existing_initial_dir(Some(Path::new("   "))), None);
        assert_eq!(existing_initial_dir(None), None);
    }

    #[test]
    fn webview_navigation_and_external_url_checks_enforce_strict_origin_and_scheme() {
        let allowed = url_origin("http://127.0.0.1:18787/").unwrap();
        assert!(is_same_origin_url(&allowed, "http://127.0.0.1:18787/"));
        assert!(is_same_origin_url(&allowed, "http://127.0.0.1:18787/#/traffic?id=1"));
        for bad in [
            "http://127.0.0.1:18787.evil.example/",
            "http://127.0.0.1:18788/",
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
        ] {
            assert!(!is_same_origin_url(&allowed, bad), "{bad}");
        }
        assert!(
            is_safe_external_http_url("http://127.0.0.1:18787/")
                && is_safe_external_http_url("https://example.com/docs?x=1")
        );
        for bad in [
            "file:///C:/Windows/system32/calc.exe",
            "javascript:alert(1)",
            "http://127.0.0.1:18787/ a",
            "http://user@127.0.0.1:18787/",
        ] {
            assert!(!is_safe_external_http_url(bad), "{bad}");
        }
        let (n1, n2) = (generate_csp_nonce(), generate_csp_nonce());
        assert!(n1.len() == 32 && n1 != n2 && n1.chars().all(|c| c.is_ascii_hexdigit()));
        let dir = create_private_temp_dir("hide-chrome-test").unwrap();
        assert!(dir.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_locale_tag_maps_chinese_variants_and_falls_back_to_en() {
        for zh in ["zh-CN", "zh_TW.UTF-8", "zh-Hans", "ZH"] {
            assert_eq!(normalize_locale_tag(zh), "zh-CN");
        }
        for en in ["en-US", "ja-JP", "C", ""] {
            assert_eq!(normalize_locale_tag(en), "en");
        }
    }

    #[test]
    fn embedded_app_icon_decodes_to_valid_window_icon() {
        assert!(load_default_window_icon().is_some());
    }
}
