use crate::{
    chrome_bridge::{
        desktop_bin_name, generate_csp_nonce, is_reparse_or_symlink, normalize_locale_tag, ChromeHost,
        NativeWindowOptions,
    },
    installer::{
        configured_language, configured_proxy_port, current_platform, default_install_dir, detect_existing_install,
        discover_package_root, has_install_payload, manifest_path, perform_install, perform_uninstall, same_path,
        schedule_self_cleanup, validate_install_dir, EmbeddedPayloadArchive, InstallManifest, InstallOptions,
        PayloadSource, UninstallOptions,
    },
    ui_host::{
        build_html_response, constant_time_eq, consume_bootstrap_nonce, finish_with_bounded_drain, load_ui_bundle,
        spawn_blocking_json, spawn_fallback_watchdog, temp_webview_data_dir,
    },
    web_assets::{resolve_resources_dir, UiBundle},
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hide_core::{
    config::{HarnessKind, HideConfig, UiLanguage},
    harness_detect::{connect_harness, detect_all_harness_profiles},
    proxy::is_local_browser_request,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tokio::{net::TcpListener, sync::Notify};
use uuid::Uuid;

#[derive(Clone, Default)]
struct LocaleMessages {
    zh_cn: Arc<HashMap<String, String>>,
    en: Arc<HashMap<String, String>>,
}

impl LocaleMessages {
    fn from_embedded(zh_cn_json: &str, en_json: &str) -> Self {
        let parse = |raw: &str| serde_json::from_str(raw.trim_start_matches('\u{feff}')).unwrap_or_default();
        Self {
            zh_cn: Arc::new(parse(zh_cn_json)),
            en: Arc::new(parse(en_json)),
        }
    }

    fn load_from_dir(dir: &Path) -> Self {
        let load = |name: &str| -> HashMap<String, String> {
            let p = dir.join(name);
            if is_reparse_or_symlink(&p) || !p.is_file() {
                return HashMap::new();
            }
            std::fs::read_to_string(&p)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        };
        Self {
            zh_cn: Arc::new(load("zh-CN.json")),
            en: Arc::new(load("en.json")),
        }
    }

    fn get(&self, locale: &str, key: &str) -> String {
        let primary = if locale == "zh-CN" { &self.zh_cn } else { &self.en };
        primary
            .get(key)
            .or_else(|| self.en.get(key))
            .cloned()
            .unwrap_or_else(|| key.to_string())
    }
}

fn load_setup_locales(exe_dir: Option<&Path>) -> LocaleMessages {
    if let Some(loc_dir) = resolve_resources_dir(exe_dir)
        .map(|d| d.join("locales"))
        .filter(|d| d.is_dir() && !is_reparse_or_symlink(d))
    {
        return LocaleMessages::load_from_dir(&loc_dir);
    }
    #[cfg(debug_assertions)]
    {
        let dev_loc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../src/locales");
        if dev_loc.is_dir() {
            return LocaleMessages::load_from_dir(&dev_loc);
        }
    }
    LocaleMessages::default()
}

fn load_setup_ui_bundle(exe_dir: Option<&Path>) -> Result<UiBundle, String> {
    load_ui_bundle(exe_dir, "setup", "setup.html").map_err(|base| {
        format!("缺少安装向导界面资源 resources/setup/（{base}），请保持安装压缩包目录完整解压后运行。\n{base}; extract the full Setup archive before launching.")
    })
}

pub struct EmbeddedSetupAssets {
    pub ui: UiBundle,
    pub zh_cn_json: &'static str,
    pub en_json: &'static str,
    pub payload_archive: Option<EmbeddedPayloadArchive>,
}

fn payloads_for_exe(exe_dir: Option<&Path>, embedded_archive: Option<EmbeddedPayloadArchive>) -> PayloadSource {
    PayloadSource {
        package_root: discover_package_root(exe_dir),
        embedded_archive,
        require_manifest: !cfg!(debug_assertions),
        version: env!("CARGO_PKG_VERSION"),
    }
}

#[derive(Clone)]
struct SetupState {
    mode: &'static str,
    token: Arc<String>,
    bootstrap_nonce: Arc<Mutex<Option<String>>>,
    exe_dir: Option<Arc<PathBuf>>,
    embedded_archive: Option<EmbeddedPayloadArchive>,
    ui: Arc<UiBundle>,
    chrome: Arc<dyn ChromeHost>,
    locales: LocaleMessages,
    shutdown: Arc<Notify>,
    pending_cleanup: Arc<Mutex<Option<PathBuf>>>,
    ui_seen: Arc<AtomicBool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetupInfoResponse {
    mode: &'static str,
    version: &'static str,
    platform: &'static str,
    system_locale: &'static str,
    language: UiLanguage,
    has_install_payload: bool,
    default_install_dir: String,
    already_installed: bool,
    existing_install_dir: Option<String>,
    default_proxy_port: u16,
    config_path: Option<String>,
    harnesses: Vec<hide_core::harness::HarnessProfile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectHarnessesReq {
    kinds: Vec<HarnessKind>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LaunchReq {
    install_dir: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PickDirReq {
    initial_dir: Option<String>,
    #[serde(default)]
    locale: Option<String>,
}

struct CliArgs {
    mode: &'static str,
    silent: bool,
    install_dir: Option<String>,
    create_desktop_shortcut: bool,
    create_start_menu_shortcut: bool,
    add_to_path: bool,
    autostart_daemon: bool,
    auto_connect: bool,
    remove_config: bool,
}

fn parse_args_from<I: Iterator<Item = String>>(mut it: I, exe_is_uninstall: bool) -> CliArgs {
    let mut args = CliArgs {
        mode: if exe_is_uninstall { "uninstall" } else { "install" },
        silent: false,
        install_dir: None,
        create_desktop_shortcut: true,
        create_start_menu_shortcut: true,
        add_to_path: !cfg!(windows),
        autostart_daemon: false,
        auto_connect: false,
        remove_config: false,
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--uninstall" => args.mode = "uninstall",
            "--install" => args.mode = "install",
            "--silent" => args.silent = true,
            "--no-shortcuts" => {
                args.create_desktop_shortcut = false;
                args.create_start_menu_shortcut = false;
            }
            "--no-desktop-shortcut" => args.create_desktop_shortcut = false,
            "--no-start-menu" => args.create_start_menu_shortcut = false,
            "--no-path" => args.add_to_path = false,
            "--autostart" => args.autostart_daemon = true,
            "--auto-connect" => args.auto_connect = true,
            "--remove-config" => args.remove_config = true,
            "--dir" => {
                if let Some(d) = it.next() {
                    args.install_dir = Some(d);
                }
            }
            _ => {}
        }
    }
    args
}

fn render_setup_html(ui: &UiBundle, chrome: &dyn ChromeHost, token: &str, nonce: &str) -> String {
    ui.render_html(chrome.detect_system_locale(), nonce, "__HIDE_GO_SETUP_TOKEN__", token)
}

async fn require_setup_auth(State(state): State<SetupState>, req: axum::extract::Request, next: Next) -> Response {
    let headers = req.headers();
    if !is_local_browser_request(headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "cross_origin_forbidden"})),
        )
            .into_response();
    }
    let supplied = headers
        .get("x-hide-go-setup-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if !supplied.is_some_and(|t| constant_time_eq(t, state.token.as_str())) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_setup_token"})),
        )
            .into_response();
    }
    next.run(req).await
}

async fn serve_setup_index(State(state): State<SetupState>, uri: Uri, headers: HeaderMap) -> Response {
    if !is_local_browser_request(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    state.ui_seen.store(true, Ordering::Relaxed);
    let nonce = generate_csp_nonce();
    let html = if consume_bootstrap_nonce(&state.bootstrap_nonce, &uri) {
        render_setup_html(&state.ui, state.chrome.as_ref(), &state.token, &nonce)
    } else {
        state
            .ui
            .render_html_without_token(state.chrome.detect_system_locale(), &nonce)
    };
    build_html_response(html, &nonce)
}

async fn serve_asset(State(state): State<SetupState>, uri: Uri) -> Response {
    state.ui.serve_asset(uri.path())
}

async fn api_setup_info(State(state): State<SetupState>) -> Response {
    let (exe_dir, embedded_archive, chrome, mode) = (
        state.exe_dir.as_deref().cloned(),
        state.embedded_archive,
        state.chrome.clone(),
        state.mode,
    );
    spawn_blocking_json(move || {
        let existing = detect_existing_install();
        let cfg_path = HideConfig::default_path();
        let port = configured_proxy_port(cfg_path.as_deref());
        SetupInfoResponse {
            mode,
            version: env!("CARGO_PKG_VERSION"),
            platform: current_platform(),
            system_locale: chrome.detect_system_locale(),
            language: configured_language(cfg_path.as_deref()),
            has_install_payload: has_install_payload(&payloads_for_exe(exe_dir.as_deref(), embedded_archive)),
            default_install_dir: default_install_dir().to_string_lossy().into_owned(),
            already_installed: existing.is_some(),
            existing_install_dir: existing.map(|m| m.install_dir),
            default_proxy_port: port,
            config_path: cfg_path.map(|p| p.to_string_lossy().into_owned()),
            harnesses: detect_all_harness_profiles(port, &HashMap::new()),
        }
    })
    .await
}

async fn api_setup_pick_dir(State(state): State<SetupState>, body: Option<Json<PickDirReq>>) -> Response {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let initial = req
        .initial_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let locale = req
        .locale
        .as_deref()
        .map(normalize_locale_tag)
        .unwrap_or_else(|| state.chrome.detect_system_locale());
    let title = state.locales.get(locale, "setup.pickDirTitle");
    let chrome = state.chrome.clone();
    spawn_blocking_json(move || {
        let chosen = chrome.pick_folder(&title, initial.as_deref());
        serde_json::json!({ "path": chosen.map(|p| p.to_string_lossy().into_owned()) })
    })
    .await
}

async fn api_setup_install(State(state): State<SetupState>, Json(opts): Json<InstallOptions>) -> Response {
    let (exe_dir, embedded_archive, chrome) = (
        state.exe_dir.as_deref().cloned(),
        state.embedded_archive,
        state.chrome.clone(),
    );
    spawn_blocking_json(move || perform_install(&opts, &payloads_for_exe(exe_dir.as_deref(), embedded_archive), chrome))
        .await
}

async fn api_setup_connect_harnesses(Json(req): Json<ConnectHarnessesReq>) -> Response {
    spawn_blocking_json(move || {
        let port = configured_proxy_port(HideConfig::default_path().as_deref());
        req.kinds
            .into_iter()
            .map(|k| connect_harness(k, port))
            .collect::<Vec<_>>()
    })
    .await
}

async fn api_setup_uninstall(State(state): State<SetupState>, Json(opts): Json<UninstallOptions>) -> Response {
    let chrome = state.chrome.clone();
    match tokio::task::spawn_blocking(move || perform_uninstall(&opts, chrome)).await {
        Ok(out) => {
            if let Some(dir) = out.pending_cleanup_dir.clone() {
                if let Ok(mut slot) = state.pending_cleanup.lock() {
                    *slot = Some(dir);
                }
            }
            Json(out).into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn validate_launch_target(dir: &Path, locale: &str) -> Result<PathBuf, (StatusCode, String)> {
    let zh = locale == "zh-CN";
    let err = |code: StatusCode, cn: &str, en: &str| (code, if zh { cn } else { en }.to_string());
    validate_install_dir(dir).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let mp = manifest_path(dir);
    if is_reparse_or_symlink(&mp) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "安装清单路径是符号链接，拒绝启动",
            "Install manifest path is a symlink; launch refused",
        ));
    }
    let raw = std::fs::read_to_string(&mp).map_err(|_| {
        err(
            StatusCode::FORBIDDEN,
            "未检测到有效 install-manifest.json，拒绝从未经验证目录启动程序",
            "Valid install-manifest.json not found; launch from unverified directory refused",
        )
    })?;
    let manifest: InstallManifest = serde_json::from_str(&raw).map_err(|_| {
        err(
            StatusCode::FORBIDDEN,
            "install-manifest.json 格式无效，拒绝启动程序",
            "Invalid install-manifest.json format; launch refused",
        )
    })?;
    if !same_path(Path::new(manifest.install_dir.trim()), dir) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "安装目录与安装清单不匹配，拒绝启动",
            "Install directory does not match manifest; launch refused",
        ));
    }
    let exe = dir.join(desktop_bin_name());
    if is_reparse_or_symlink(&exe) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "目标程序是符号链接，拒绝启动",
            "Target executable is a symlink; launch refused",
        ));
    }
    if !exe.is_file() {
        return Err((
            StatusCode::NOT_FOUND,
            if zh {
                format!("未找到已安装的程序: {}", exe.display())
            } else {
                format!("Installed executable not found: {}", exe.display())
            },
        ));
    }
    Ok(exe)
}

async fn api_setup_launch(State(state): State<SetupState>, Json(req): Json<LaunchReq>) -> Response {
    let dir = req
        .install_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_install_dir);
    let locale = state.chrome.detect_system_locale();
    let exe = match validate_launch_target(&dir, locale) {
        Ok(exe) => exe,
        Err((status, msg)) => return (status, Json(serde_json::json!({"message": msg}))).into_response(),
    };
    match Command::new(&exe).current_dir(&dir).spawn() {
        Ok(_) => {
            let shutdown = state.shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                shutdown.notify_one();
            });
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"message": if locale == "zh-CN" { format!("启动失败: {e}") } else { format!("Launch failed: {e}") }})),
        )
            .into_response(),
    }
}

async fn api_setup_quit(State(state): State<SetupState>) -> Response {
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        shutdown.notify_one();
    });
    Json(serde_json::json!({"ok": true})).into_response()
}

fn build_setup_router(state: SetupState) -> Router {
    let api = Router::new()
        .route("/info", get(api_setup_info))
        .route("/pick-dir", post(api_setup_pick_dir))
        .route("/install", post(api_setup_install))
        .route("/connect-harnesses", post(api_setup_connect_harnesses))
        .route("/uninstall", post(api_setup_uninstall))
        .route("/launch", post(api_setup_launch))
        .route("/quit", post(api_setup_quit))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_setup_auth));
    Router::new()
        .route("/", get(serve_setup_index))
        .route("/assets/*path", get(serve_asset))
        .nest("/api/setup", api)
        .with_state(state)
}

pub fn localized_setup_message(locale: &str, zh_cn_json: &str, en_json: &str, key: &str) -> String {
    LocaleMessages::from_embedded(zh_cn_json, en_json).get(locale, key)
}

pub fn run_setup_entry(exe_dir: Option<&Path>, chrome: Arc<dyn ChromeHost>) -> i32 {
    run_setup_impl(exe_dir, chrome, None)
}

pub fn run_setup_standalone(exe_dir: Option<&Path>, chrome: Arc<dyn ChromeHost>, embedded: EmbeddedSetupAssets) -> i32 {
    run_setup_impl(exe_dir, chrome, Some(embedded))
}

fn run_setup_impl(exe_dir: Option<&Path>, chrome: Arc<dyn ChromeHost>, embedded: Option<EmbeddedSetupAssets>) -> i32 {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .try_init();
    let exe_is_uninstall = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase()))
        .is_some_and(|stem| stem.contains("uninstall"));
    let cli = parse_args_from(std::env::args().skip(1), exe_is_uninstall);
    let silent = cli.silent;
    let fallback_locales = match &embedded {
        Some(emb) => LocaleMessages::from_embedded(emb.zh_cn_json, emb.en_json),
        None => load_setup_locales(exe_dir),
    };
    if let Err(err) = run(cli, exe_dir, chrome.clone(), embedded) {
        tracing::error!("Hide-Go Setup failed: {err}");
        if silent {
            eprintln!("Hide-Go Setup failed: {err}");
        } else {
            let title = fallback_locales.get(chrome.detect_system_locale(), "setup.launchErrorTitle");
            chrome.show_error_dialog(
                if title.is_empty() { "Hide-Go Setup" } else { &title },
                &err.to_string(),
            );
        }
        return 1;
    }
    0
}

fn run(
    cli: CliArgs,
    exe_dir: Option<&Path>,
    chrome: Arc<dyn ChromeHost>,
    embedded: Option<EmbeddedSetupAssets>,
) -> Result<(), Box<dyn std::error::Error>> {
    let embedded_archive = embedded.as_ref().and_then(|e| e.payload_archive);
    if cli.silent {
        if cli.mode == "uninstall" {
            let out = perform_uninstall(
                &UninstallOptions {
                    install_dir: cli.install_dir,
                    remove_config: cli.remove_config,
                },
                chrome,
            );
            if let Some(dir) = out.pending_cleanup_dir {
                schedule_self_cleanup(&dir);
            }
            return if out.ok {
                Ok(())
            } else {
                Err(out.error.unwrap_or_else(|| "silent uninstall failed".into()).into())
            };
        }
        let out = perform_install(
            &InstallOptions {
                install_dir: cli.install_dir,
                create_shortcuts: cli.create_desktop_shortcut || cli.create_start_menu_shortcut,
                create_desktop_shortcut: Some(cli.create_desktop_shortcut),
                create_start_menu_shortcut: Some(cli.create_start_menu_shortcut),
                add_to_path: cli.add_to_path,
                autostart_daemon: cli.autostart_daemon,
                language: None,
            },
            &payloads_for_exe(exe_dir, embedded_archive),
            chrome,
        );
        if !out.ok {
            return Err(out.error.unwrap_or_else(|| "silent install failed".into()).into());
        }
        if cli.auto_connect {
            let port = configured_proxy_port(HideConfig::default_path().as_deref());
            for res in hide_core::harness_detect::connect_all_detected(port)
                .into_iter()
                .filter(|r| !r.ok)
            {
                tracing::warn!("auto-connect {:?} failed: {}", res.kind, res.message);
            }
        }
        return Ok(());
    }

    let (ui, locales) = match embedded {
        Some(emb) => (
            Arc::new(emb.ui),
            LocaleMessages::from_embedded(emb.zh_cn_json, emb.en_json),
        ),
        None => (Arc::new(load_setup_ui_bundle(exe_dir)?), load_setup_locales(exe_dir)),
    };
    let shutdown = Arc::new(Notify::new());
    let pending_cleanup = Arc::new(Mutex::new(None));
    let ui_seen = Arc::new(AtomicBool::new(false));
    let bootstrap_nonce = generate_csp_nonce();
    let app = build_setup_router(SetupState {
        mode: cli.mode,
        token: Arc::new(format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())),
        bootstrap_nonce: Arc::new(Mutex::new(Some(bootstrap_nonce.clone()))),
        exe_dir: exe_dir.map(|p| Arc::new(p.to_path_buf())),
        embedded_archive,
        ui,
        chrome: chrome.clone(),
        locales: locales.clone(),
        shutdown: shutdown.clone(),
        pending_cleanup: pending_cleanup.clone(),
        ui_seen: ui_seen.clone(),
    });
    let shutdown_server = shutdown.clone();
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<String, String>>(1);

    let server_thread = std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Runtime::new().map_err(|e| {
            let _ = tx.send(Err(e.to_string()));
        }) else {
            return;
        };
        rt.block_on(async move {
            let listener = match TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await {
                Ok(l) => l,
                Err(e) => {
                    let _ = tx.send(Err(format!("bind failed: {e}")));
                    return;
                }
            };
            let addr = match listener.local_addr() {
                Ok(a) => a,
                Err(e) => {
                    let _ = tx.send(Err(format!("local_addr failed: {e}")));
                    return;
                }
            };
            tracing::info!("Hide-Go Setup listening on http://{addr}/");
            let _ = tx.send(Ok(format!("http://{addr}/?bootstrap={bootstrap_nonce}")));
            let drain = Arc::new(Notify::new());
            let drain_wait = drain.clone();
            let serve_task = tokio::spawn(async move {
                if let Err(e) = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { drain_wait.notified().await })
                    .await
                {
                    tracing::error!("setup server error: {e}");
                }
            });
            finish_with_bounded_drain(serve_task, shutdown_server, drain).await;
        });
    });

    let url = rx
        .recv()
        .map_err(|e| format!("setup startup channel closed: {e}"))?
        .map_err(|e| format!("failed to start setup server: {e}"))?;
    let resolved_locale =
        configured_language(HideConfig::default_path().as_deref()).resolve(chrome.detect_system_locale());
    let title = locales.get(
        resolved_locale,
        if cli.mode == "uninstall" {
            "setup.windowTitle.uninstall"
        } else {
            "setup.windowTitle.install"
        },
    );

    if chrome.can_open_gui() {
        let (webview_dir, temp_webview_dir) = temp_webview_data_dir("hide-go-setup-webview", "Hide-Go-Setup-WebView2");
        let win_res = chrome.run_frameless_window(NativeWindowOptions {
            title,
            url: url.clone(),
            width: 840.0,
            height: 580.0,
            min_width: 780.0,
            min_height: 540.0,
            resizable: false,
            cleanup_on_close: false,
            user_data_dir: Some(webview_dir),
        });
        if win_res.is_ok() {
            shutdown.notify_one();
        } else {
            let safe_url = url.split('?').next().unwrap_or(&url);
            tracing::warn!("Hide-Go Setup opened in system browser at {safe_url}");
            spawn_fallback_watchdog(shutdown, ui_seen);
        }
        let _ = server_thread.join();
        if let Some(tmp_dir) = temp_webview_dir {
            let _ = std::fs::remove_dir_all(tmp_dir);
        }
    } else {
        tracing::info!("Hide-Go Setup headless URL: {url}");
        eprintln!("Hide-Go Setup listening on {url}");
        let _ = server_thread.join();
    }
    if let Some(dir) = pending_cleanup.lock().ok().and_then(|mut g| g.take()) {
        schedule_self_cleanup(&dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chrome_bridge::HeadlessChromeHost;
    use axum::{body::Body, extract::Request, http::header};
    use tower::util::ServiceExt;

    fn test_setup_state() -> SetupState {
        let dist = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist");
        let loc_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../src/locales");
        SetupState {
            mode: "install",
            token: Arc::new("secret".into()),
            bootstrap_nonce: Arc::new(Mutex::new(Some("setup-boot-nonce".into()))),
            exe_dir: None,
            embedded_archive: None,
            ui: Arc::new(UiBundle::load_from_dir(&dist, "setup.html").expect("dist/setup.html must be built")),
            chrome: Arc::new(HeadlessChromeHost),
            locales: LocaleMessages::load_from_dir(&loc_dir),
            shutdown: Arc::new(Notify::new()),
            pending_cleanup: Arc::new(Mutex::new(None)),
            ui_seen: Arc::new(AtomicBool::new(false)),
        }
    }

    fn req(method: &str, uri: &str, hdrs: &[(&str, &str)], body: Body) -> Request {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "127.0.0.1:49999");
        for &(k, v) in hdrs {
            b = b.header(k, v);
        }
        b.body(body).unwrap()
    }

    #[test]
    fn embedded_setup_assets_match_html_links() {
        let state = test_setup_state();
        for attr in ["src=\"", "href=\""] {
            let mut rest = state.ui.html.as_str();
            while let Some(i) = rest.find(attr) {
                rest = &rest[i + attr.len()..];
                let url = &rest[..rest.find('"').unwrap()];
                if url.starts_with("/assets/") {
                    assert!(
                        state.ui.assets.get(url).is_some_and(|(_, b)| !b.is_empty()),
                        "missing setup asset {url}"
                    );
                }
            }
        }
    }

    #[test]
    fn setup_token_escaping_blocks_script_breakout() {
        let state = test_setup_state();
        let html = render_setup_html(
            &state.ui,
            state.chrome.as_ref(),
            "</script><script>alert(1)</script>",
            "testnonce123",
        );
        assert!(!html.contains("</script><script>alert(1)</script>"));
        assert!(html.contains("\\u003c/script\\u003e"));
        assert!(html.contains("<script nonce=\"testnonce123\">window.__HIDE_GO_SETUP_TOKEN__="));
    }

    #[tokio::test]
    async fn setup_api_requires_token_and_local_origin() {
        let app = build_setup_router(test_setup_state());
        assert_eq!(
            app.clone()
                .oneshot(req("GET", "/api/setup/info", &[], Body::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(req(
                    "GET",
                    "/api/setup/info",
                    &[("origin", "https://evil.example"), ("x-hide-go-setup-token", "secret")],
                    Body::empty()
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone()
                .oneshot(req("POST", "/api/setup/pick-dir", &[], Body::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.oneshot(req(
                "GET",
                "/api/setup/info",
                &[("x-hide-go-setup-token", "secret")],
                Body::empty()
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );
    }

    #[test]
    fn cli_shortcut_and_uninstall_flags_parse_correctly() {
        let parse = |args: &[&str], uninst: bool| parse_args_from(args.iter().map(|s| s.to_string()), uninst);
        assert_eq!(parse(&[], true).mode, "uninstall");
        assert_eq!(parse(&["--install"], true).mode, "install");
        assert_eq!(parse(&[], false).mode, "install");
        assert_eq!(parse(&["--uninstall"], false).mode, "uninstall");

        let desk = parse(&["--no-start-menu"], false);
        assert!(desk.create_desktop_shortcut && !desk.create_start_menu_shortcut);
        let menu = parse(&["--no-desktop-shortcut"], false);
        assert!(!menu.create_desktop_shortcut && menu.create_start_menu_shortcut);
        let none = parse(&["--no-shortcuts"], false);
        assert!(!none.create_desktop_shortcut && !none.create_start_menu_shortcut);
    }

    #[tokio::test]
    async fn setup_index_sets_nonce_csp_and_rejects_unvalidated_launch() {
        let app = build_setup_router(test_setup_state());
        let plain = app.clone().oneshot(req("GET", "/", &[], Body::empty())).await.unwrap();
        assert_eq!(plain.status(), StatusCode::OK);
        let plain_bytes = axum::body::to_bytes(plain.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&plain_bytes).contains("__HIDE_GO_SETUP_TOKEN__"));

        let idx = app
            .clone()
            .oneshot(req("GET", "/?bootstrap=setup-boot-nonce", &[], Body::empty()))
            .await
            .unwrap();
        assert_eq!(idx.status(), StatusCode::OK);
        let csp = idx.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("script-src 'self' 'nonce-") && !csp.contains("script-src 'self' 'unsafe-inline'"));
        let idx_bytes = axum::body::to_bytes(idx.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8_lossy(&idx_bytes).contains("__HIDE_GO_SETUP_TOKEN__"));

        let bad = app
            .oneshot(req(
                "POST",
                "/api/setup/launch",
                &[
                    ("content-type", "application/json"),
                    ("x-hide-go-setup-token", "secret"),
                ],
                Body::from(r#"{"installDir":"relative/path"}"#),
            ))
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn locale_resource_files_have_exact_key_parity_and_setup_titles() {
        use std::collections::BTreeSet;
        let locales =
            LocaleMessages::load_from_dir(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../src/locales"));
        let zh_keys: BTreeSet<_> = locales.zh_cn.keys().collect();
        let en_keys: BTreeSet<_> = locales.en.keys().collect();
        assert!(!zh_keys.is_empty());
        assert_eq!(zh_keys, en_keys, "zh-CN.json and en.json keys diverged");
        for key in [
            "setup.windowTitle.install",
            "setup.windowTitle.uninstall",
            "setup.pickDirTitle",
        ] {
            for loc in ["zh-CN", "en"] {
                let val = locales.get(loc, key);
                assert_ne!(val, key, "missing {loc} key {key}");
                assert!(!val.trim().is_empty());
            }
        }
    }

    #[test]
    fn embedded_setup_ui_and_locales_parse_cleanly() {
        let html = "<!doctype html><html><head><link rel=\"stylesheet\" href=\"/assets/app.css\"><script src=\"/assets/app.js\"></script></head><body></body></html>";
        let assets: [(&str, &str, &[u8]); 2] = [
            (
                "/assets/app.js",
                "application/javascript; charset=utf-8",
                b"console.log(1);",
            ),
            ("/assets/app.css", "text/css; charset=utf-8", b"body{}"),
        ];
        assert_eq!(UiBundle::from_embedded(html, &assets).unwrap().assets.len(), 2);
        assert!(UiBundle::from_embedded(html, &assets[..1]).is_err());
        let locales = LocaleMessages::from_embedded(
            r#"{"setup.windowTitle.install":"安装"}"#,
            r#"{"setup.windowTitle.install":"Setup"}"#,
        );
        assert_eq!(locales.get("zh-CN", "setup.windowTitle.install"), "安装");
        assert_eq!(locales.get("en", "setup.windowTitle.install"), "Setup");
    }
}
