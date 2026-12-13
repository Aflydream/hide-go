use crate::{
    chrome_bridge::{generate_csp_nonce, ChromeHost, NativeWindowOptions},
    ui_host::{
        build_html_response, constant_time_eq, consume_bootstrap_nonce, default_webview_data_dir,
        finish_with_bounded_drain, load_ui_bundle, spawn_fallback_watchdog, temp_webview_data_dir,
        wait_for_shutdown_signal,
    },
    web_assets::UiBundle,
};
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hide_core::{
    build_gateway_service, build_router, harness::HarnessProfile, proxy::is_local_browser_request, vault::VaultEntry,
    GatewayMakeService, GatewayState, HarnessKind, HideConfig, TrafficAuditRecord, TrafficCategory,
};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tokio::{net::TcpListener, sync::Notify};

pub struct DesktopBridge {
    pub state: GatewayState,
    ui: Arc<UiBundle>,
    chrome: Arc<dyn ChromeHost>,
}

#[derive(Clone)]
struct UiRouterState {
    gateway: GatewayState,
    ui: Arc<UiBundle>,
    chrome: Arc<dyn ChromeHost>,
    shutdown: Option<Arc<Notify>>,
    ui_seen: Option<Arc<AtomicBool>>,
    bootstrap_nonce: Arc<Mutex<Option<String>>>,
}

fn desktop_error_title(locale: &str) -> &'static str {
    if locale == "zh-CN" {
        "Hide-Go 启动失败"
    } else {
        "Hide-Go Startup Failed"
    }
}

fn desktop_port_in_use_message(locale: &str, port: u16, err: &std::io::Error) -> String {
    if locale == "zh-CN" {
        format!("本地端口 {port} 已被占用。\n\n请先关闭占用该端口的程序后重试，或设置环境变量 HIDE_GO_PORT 指定其他端口。\n({err})")
    } else {
        format!("Local port {port} is already in use.\n\nClose the process using this port and retry, or set HIDE_GO_PORT to another port.\n({err})")
    }
}

fn load_desktop_ui_bundle(exe_dir: Option<&Path>, locale: &str) -> Result<UiBundle, String> {
    load_ui_bundle(exe_dir, "ui", "index.html").map_err(|base| {
        if locale == "zh-CN" {
            format!("缺少前端资源目录 resources/ui/（{base}），请保持安装目录完整或通过 Hide-Go-Setup 重新安装。")
        } else {
            format!("{base}; keep installation files together or reinstall using Hide-Go-Setup.")
        }
    })
}

fn resolve_listen_port(state: &GatewayState) -> u16 {
    std::env::var("HIDE_GO_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| state.get_config().proxy_port)
}

impl DesktopBridge {
    pub fn new(exe_dir: Option<&Path>, chrome: Arc<dyn ChromeHost>) -> Result<Self, String> {
        let ui = Arc::new(load_desktop_ui_bundle(exe_dir, chrome.detect_system_locale())?);
        let state = HideConfig::default_path()
            .map(GatewayState::with_persisted_config)
            .unwrap_or_default();
        Ok(Self { state, ui, chrome })
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        let ui_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist");
        let ui = Arc::new(
            UiBundle::load_from_dir(&ui_dir, "index.html")
                .expect("repo dist/index.html must be built before running desktop tests"),
        );
        Self {
            state: GatewayState::default(),
            ui,
            chrome: Arc::new(crate::chrome_bridge::HeadlessChromeHost),
        }
    }

    pub fn get_config(&self) -> HideConfig {
        self.state.get_config()
    }
    pub fn update_config(&self, next: HideConfig) -> HideConfig {
        self.state.update_config(next)
    }
    pub fn get_logs(&self) -> Vec<TrafficAuditRecord> {
        self.state.get_records()
    }
    pub fn clear_logs(&self) {
        self.state.clear_records();
    }
    pub fn get_harnesses(&self) -> Vec<HarnessProfile> {
        self.state.get_harness_profiles()
    }
    pub fn get_vault(&self) -> Vec<VaultEntry> {
        self.state.get_vault_entries()
    }
    pub fn clear_vault(&self) {
        self.state.clear_vault();
    }

    pub fn simulate_harness(
        &self,
        harness: HarnessKind,
        category: TrafficCategory,
        custom_payload: Option<String>,
    ) -> TrafficAuditRecord {
        self.state.simulate_traffic(harness, category, custom_payload)
    }

    fn ui_router_with_control(
        &self,
        shutdown: Option<Arc<Notify>>,
        ui_seen: Option<Arc<AtomicBool>>,
        bootstrap_nonce: Option<String>,
    ) -> Router {
        let ui_state = UiRouterState {
            gateway: self.state.clone(),
            ui: self.ui.clone(),
            chrome: self.chrome.clone(),
            shutdown,
            ui_seen,
            bootstrap_nonce: Arc::new(Mutex::new(bootstrap_nonce)),
        };
        Router::new()
            .route("/", get(serve_index))
            .route("/index.html", get(serve_index))
            .route("/assets/*file", get(serve_ui_asset))
            .route("/api/quit", post(api_desktop_quit))
            .with_state(ui_state)
    }

    fn ui_router(&self) -> Router {
        self.ui_router_with_control(None, None, None)
    }

    pub fn build_desktop_router(&self) -> Router {
        self.ui_router().merge(build_router(self.state.clone()))
    }

    pub fn build_desktop_gateway_service(&self) -> GatewayMakeService {
        build_gateway_service(self.state.clone(), Some(self.ui_router()))
    }

    fn build_desktop_gateway_service_with_control(
        &self,
        shutdown: Arc<Notify>,
        ui_seen: Arc<AtomicBool>,
        bootstrap_nonce: Option<String>,
    ) -> GatewayMakeService {
        build_gateway_service(
            self.state.clone(),
            Some(self.ui_router_with_control(Some(shutdown), Some(ui_seen), bootstrap_nonce)),
        )
    }

    pub async fn run_desktop_app(&self) -> Result<(), Box<dyn std::error::Error>> {
        let stopped = terminate_existing_if_enabled(self.chrome.as_ref());
        let listener = match bind_loopback_with_retry(
            resolve_listen_port(&self.state),
            stopped > 0,
            self.chrome.detect_system_locale(),
        )
        .await
        {
            Ok(l) => l,
            Err(e) => {
                if stopped > 0 {
                    let _ = hide_core::system_proxy::restore_system_proxy();
                }
                return Err(Box::new(std::io::Error::other(e)));
            }
        };
        let addr = listener.local_addr()?;
        self.state.set_bound_port(addr.port());
        self.state.config.write().proxy_port = addr.port();
        let _sys_proxy_guard = hide_core::system_proxy::SystemProxyRuntimeGuard::start(
            self.state.get_config().system_proxy_chain,
            addr.port(),
        );
        let shutdown = Arc::new(Notify::new());
        let app =
            self.build_desktop_gateway_service_with_control(shutdown.clone(), Arc::new(AtomicBool::new(false)), None);
        tracing::info!("Hide-Go Standalone Desktop App running at http://{addr}");
        if !self.chrome.can_open_gui() && std::env::var_os("HIDE_GO_ADMIN_TOKEN").is_none() {
            tracing::info!("Hide-Go headless desktop console started (set HIDE_GO_ADMIN_TOKEN to pin API auth)");
        }
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { wait_for_shutdown_signal(shutdown).await })
            .await;
        Ok(())
    }

    pub fn run_desktop_app_blocking(self) -> Result<(), Box<dyn std::error::Error>> {
        if !self.chrome.can_open_gui() {
            return tokio::runtime::Runtime::new()?.block_on(self.run_desktop_app());
        }
        let keep_existing = std::env::var_os("HIDE_GO_KEEP_EXISTING").is_some();
        let stopped = terminate_existing_if_enabled(self.chrome.as_ref());
        let port = resolve_listen_port(&self.state);
        let shutdown = Arc::new(Notify::new());
        let ui_seen = Arc::new(AtomicBool::new(false));
        let bootstrap_nonce = generate_csp_nonce();
        let app = self.build_desktop_gateway_service_with_control(
            shutdown.clone(),
            ui_seen.clone(),
            Some(bootstrap_nonce.clone()),
        );
        let (state, shutdown_server, locale) =
            (self.state.clone(), shutdown.clone(), self.chrome.detect_system_locale());
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<String, String>>(1);

        let server_thread = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Runtime::new().map_err(|e| {
                let _ = tx.send(Err(e.to_string()));
            }) else {
                return;
            };
            rt.block_on(async move {
                let listener = match bind_loopback_with_retry(port, stopped > 0, locale).await {
                    Ok(l) => l,
                    Err(msg) => {
                        let _ = tx.send(Err(msg));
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
                state.set_bound_port(addr.port());
                state.config.write().proxy_port = addr.port();
                let _sys_proxy_guard = hide_core::system_proxy::SystemProxyRuntimeGuard::start(
                    state.get_config().system_proxy_chain,
                    addr.port(),
                );
                tracing::info!("Hide-Go Standalone Desktop App running at http://{addr}/");
                let _ = tx.send(Ok(format!("http://{addr}/?bootstrap={bootstrap_nonce}")));
                let drain = Arc::new(Notify::new());
                let drain_wait = drain.clone();
                let serve_task = tokio::spawn(async move {
                    if let Err(e) = axum::serve(listener, app)
                        .with_graceful_shutdown(async move { drain_wait.notified().await })
                        .await
                    {
                        tracing::error!("desktop gateway server error: {e}");
                    }
                });
                finish_with_bounded_drain(serve_task, shutdown_server, drain).await;
            });
        });

        let ui_url = match rx.recv() {
            Ok(Ok(url)) => url,
            Ok(Err(e)) => {
                if stopped > 0 {
                    let _ = hide_core::system_proxy::restore_system_proxy();
                }
                return Err(format!("failed to start desktop server: {e}").into());
            }
            Err(e) => {
                if stopped > 0 {
                    let _ = hide_core::system_proxy::restore_system_proxy();
                }
                return Err(format!("desktop server startup channel closed: {e}").into());
            }
        };

        let (webview_dir, temp_webview_dir) = default_webview_data_dir()
            .map(|d| (d, None))
            .unwrap_or_else(|| temp_webview_data_dir("hide-go-webview", "Hide-Go-WebView2"));
        let window_res = self.chrome.run_frameless_window(NativeWindowOptions {
            title: "Hide-Go".into(),
            url: ui_url.clone(),
            width: 1380.0,
            height: 880.0,
            min_width: 960.0,
            min_height: 640.0,
            resizable: true,
            cleanup_on_close: !keep_existing,
            user_data_dir: Some(webview_dir),
        });
        if window_res.is_err() {
            let safe_url = ui_url.split('?').next().unwrap_or(&ui_url);
            tracing::warn!(
                "Desktop UI opened in system browser at {safe_url}; use POST /api/quit or Ctrl+C to stop gateway"
            );
            spawn_fallback_watchdog(shutdown, ui_seen);
        } else {
            let _ = hide_core::system_proxy::restore_system_proxy();
            shutdown.notify_one();
        }
        let _ = server_thread.join();
        if let Some(tmp_dir) = temp_webview_dir {
            let _ = std::fs::remove_dir_all(tmp_dir);
        }
        if !keep_existing {
            self.chrome.terminate_other_processes();
        }
        Ok(())
    }
}

pub fn run_desktop_entry(exe_dir: Option<&Path>, chrome: Arc<dyn ChromeHost>) -> i32 {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .try_init();
    let err_title = desktop_error_title(chrome.detect_system_locale());
    let bridge = match DesktopBridge::new(exe_dir, chrome.clone()) {
        Ok(b) => b,
        Err(err) => {
            tracing::error!("Hide-Go Desktop failed to initialize: {err}");
            chrome.show_error_dialog(err_title, &err);
            return 1;
        }
    };
    if let Err(err) = bridge.run_desktop_app_blocking() {
        tracing::error!("Hide-Go Desktop failed to start: {err}");
        chrome.show_error_dialog(err_title, &err.to_string());
        return 1;
    }
    0
}

fn terminate_existing_if_enabled(chrome: &dyn ChromeHost) -> usize {
    if std::env::var_os("HIDE_GO_KEEP_EXISTING").is_some() {
        return 0;
    }
    let stopped = chrome.terminate_other_processes();
    if stopped > 0 {
        tracing::info!("terminated {stopped} existing Hide-Go background process(es)");
    }
    stopped
}

async fn bind_loopback_with_retry(port: u16, had_existing: bool, locale: &str) -> Result<TcpListener, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let attempts = if had_existing { 12 } else { 1 };
    for attempt in 0..attempts {
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                if attempt + 1 < attempts {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
                return Err(desktop_port_in_use_message(locale, port, &e));
            }
            Err(e) => return Err(format!("bind failed: {e}")),
        }
    }
    unreachable!()
}

fn render_index_html(ui: &UiBundle, chrome: &dyn ChromeHost, token: &str, nonce: &str) -> String {
    ui.render_html(chrome.detect_system_locale(), nonce, "__HIDE_GO_TOKEN__", token)
}

async fn api_desktop_quit(State(state): State<UiRouterState>, headers: HeaderMap) -> Response {
    if !is_local_browser_request(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let supplied = headers
        .get("x-hide-go-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|a| a.split_once(' '))
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
                .map(|(_, t)| t.trim())
        });
    if !supplied.is_some_and(|t| constant_time_eq(t, state.gateway.admin_token())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Some(shutdown) = state.shutdown {
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            shutdown.notify_one();
        });
    }
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn serve_index(State(state): State<UiRouterState>, uri: Uri, headers: HeaderMap) -> Response {
    if !is_local_browser_request(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(seen) = &state.ui_seen {
        seen.store(true, Ordering::Relaxed);
    }
    let nonce = generate_csp_nonce();
    let html = if consume_bootstrap_nonce(&state.bootstrap_nonce, &uri) {
        render_index_html(&state.ui, state.chrome.as_ref(), state.gateway.admin_token(), &nonce)
    } else {
        state
            .ui
            .render_html_without_token(state.chrome.detect_system_locale(), &nonce)
    };
    build_html_response(html, &nonce)
}

async fn serve_ui_asset(State(state): State<UiRouterState>, uri: Uri) -> Response {
    state.ui.serve_asset(uri.path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chrome_bridge::HeadlessChromeHost;
    use axum::{body::to_bytes, extract::State};

    fn test_ui_state(bridge: &DesktopBridge, nonce: Option<&str>, shutdown: Option<Arc<Notify>>) -> UiRouterState {
        UiRouterState {
            gateway: bridge.state.clone(),
            ui: bridge.ui.clone(),
            chrome: bridge.chrome.clone(),
            shutdown,
            ui_seen: None,
            bootstrap_nonce: Arc::new(Mutex::new(nonce.map(str::to_string))),
        }
    }

    #[tokio::test]
    async fn embedded_assets_match_index_links_and_contents() {
        let bridge = DesktopBridge::for_tests();
        let state = test_ui_state(&bridge, None, None);
        assert!(!bridge.ui.assets.is_empty());
        let linked = |path: &str| bridge.ui.html.contains(path.trim_start_matches('/'));
        let bundled = |path: &str| {
            bridge.ui.assets.iter().any(|(owner, (_, bytes))| {
                linked(owner) && String::from_utf8_lossy(bytes).contains(path.trim_start_matches('/'))
            })
        };
        for (path, (content_type, bytes)) in &bridge.ui.assets {
            assert!(path.starts_with("/assets/"));
            assert!(linked(path) || bundled(path), "{path} is loaded but never referenced");
            assert!(!bytes.is_empty());
            for url in [path.to_string(), format!("{path}?v=test")] {
                let response = serve_ui_asset(State(state.clone()), url.parse().unwrap()).await;
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::CONTENT_TYPE], *content_type);
                assert_eq!(
                    to_bytes(response.into_body(), usize::MAX).await.unwrap().as_ref(),
                    bytes.as_slice()
                );
            }
        }
    }

    #[tokio::test]
    async fn embedded_assets_reject_unlisted_paths() {
        let bridge = DesktopBridge::for_tests();
        let state = test_ui_state(&bridge, None, None);
        let mut paths: Vec<String> = [
            "/assets/not-embedded.js",
            "/assets/not-embedded.css",
            "/assets/index.js.map",
            "/assets/index.html",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        for path in bridge.ui.assets.keys() {
            paths.extend([format!("/unlisted{path}"), format!("{path}.js"), format!("{path}.css")]);
        }
        for path in paths {
            assert_eq!(
                serve_ui_asset(State(state.clone()), path.parse().unwrap())
                    .await
                    .status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
    }

    #[test]
    fn index_token_is_json_and_cannot_close_the_script() {
        let bridge = DesktopBridge::for_tests();
        let token = "</script><script>alert(\"x\")</script>&'\\\n\r\t\0\u{001b}\u{2028}\u{2029}";
        let nonce = "0123456789abcdef0123456789abcdef";
        let html = render_index_html(&bridge.ui, bridge.chrome.as_ref(), token, nonce);
        let (_, script) = html
            .split_once(&format!("<script nonce=\"{nonce}\">window.__HIDE_GO_TOKEN__="))
            .unwrap();
        let (json, _) = script.split_once(";</script>").unwrap();
        assert!(!json.contains(['<', '>', '&', '\u{2028}', '\u{2029}']));
        assert_eq!(serde_json::from_str::<String>(json).unwrap(), token);
        assert!(!html.contains("__HIDE_GO_NONCE__"));
        assert_eq!(
            html.matches("</script>").count(),
            bridge.ui.html.matches("</script>").count() + 1
        );
    }

    #[tokio::test]
    async fn local_index_is_not_cached_and_sets_no_cookie() {
        let bridge = DesktopBridge::for_tests();
        for host in ["127.0.0.1:18787", "localhost:1420", "[::1]:43210"] {
            for origin in [None, Some(format!("http://{host}"))] {
                let state = test_ui_state(&bridge, Some("one-time-boot-nonce"), None);
                let mut headers = HeaderMap::new();
                headers.insert(header::HOST, host.parse().unwrap());
                if let Some(origin) = origin {
                    headers.insert(header::ORIGIN, origin.parse().unwrap());
                    headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
                }
                let plain = serve_index(State(state.clone()), "/".parse().unwrap(), headers.clone()).await;
                assert_eq!(plain.status(), StatusCode::OK, "{host}");
                let plain_body = to_bytes(plain.into_body(), usize::MAX).await.unwrap();
                assert!(!String::from_utf8_lossy(&plain_body).contains("__HIDE_GO_TOKEN__"));

                let response = serve_index(
                    State(state.clone()),
                    "/?bootstrap=one-time-boot-nonce".parse().unwrap(),
                    headers.clone(),
                )
                .await;
                assert_eq!(response.status(), StatusCode::OK, "{host}");
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html; charset=utf-8");
                assert!(!response.headers().contains_key(header::SET_COOKIE));
                let csp = response.headers()[header::CONTENT_SECURITY_POLICY]
                    .to_str()
                    .unwrap()
                    .to_string();
                let script_src = csp
                    .split(';')
                    .find(|d| d.trim_start().starts_with("script-src"))
                    .unwrap();
                assert!(!script_src.contains("'unsafe-inline'"));
                let nonce = script_src.split("'nonce-").nth(1).unwrap().split('\'').next().unwrap();
                assert_eq!(nonce.len(), 32);
                let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                assert_eq!(
                    body.as_ref(),
                    render_index_html(&bridge.ui, state.chrome.as_ref(), state.gateway.admin_token(), nonce).as_bytes()
                );

                let replay = serve_index(
                    State(state.clone()),
                    "/?bootstrap=one-time-boot-nonce".parse().unwrap(),
                    headers,
                )
                .await;
                let replay_body = to_bytes(replay.into_body(), usize::MAX).await.unwrap();
                assert!(!String::from_utf8_lossy(&replay_body).contains("__HIDE_GO_TOKEN__"));
            }
        }
    }

    #[tokio::test]
    async fn index_rejects_rebinding_and_cross_origin_requests() {
        let bridge = DesktopBridge::for_tests();
        let mut state = test_ui_state(&bridge, Some("nonce-unused"), None);
        state.chrome = Arc::new(HeadlessChromeHost);
        let cases = [
            (None, None),
            (Some("attacker.example:18787"), None),
            (Some("127.0.0.1.attacker.example:18787"), None),
            (Some("localhost.attacker.example:18787"), None),
            (Some("0.0.0.0:18787"), None),
            (Some("127.0.0.1:18787"), Some("http://attacker.example:18787")),
            (Some("127.0.0.1:18787"), Some("http://127.0.0.1:1420")),
            (Some("127.0.0.1:18787"), Some("http://localhost:18787")),
            (Some("127.0.0.1:18787"), Some("null")),
        ];
        for (host, origin) in cases {
            for fetch_site in [None, Some("same-site")] {
                let mut headers = HeaderMap::new();
                if let Some(h) = host {
                    headers.insert(header::HOST, h.parse().unwrap());
                }
                if let Some(o) = origin {
                    headers.insert(header::ORIGIN, o.parse().unwrap());
                }
                if let Some(f) = fetch_site {
                    headers.insert("sec-fetch-site", f.parse().unwrap());
                }
                let response = serve_index(
                    State(state.clone()),
                    "/?bootstrap=nonce-unused".parse().unwrap(),
                    headers,
                )
                .await;
                assert_eq!(
                    response.status(),
                    StatusCode::FORBIDDEN,
                    "{host:?} {origin:?} {fetch_site:?}"
                );
                assert!(!response.headers().contains_key(header::SET_COOKIE));
                let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                assert!(!String::from_utf8_lossy(&body).contains("__HIDE_GO_TOKEN__"));
            }
        }
    }

    #[tokio::test]
    async fn desktop_quit_requires_local_origin_and_admin_token() {
        let bridge = DesktopBridge::for_tests();
        let state = test_ui_state(&bridge, None, Some(Arc::new(Notify::new())));
        let mut no_tok = HeaderMap::new();
        no_tok.insert(header::HOST, "127.0.0.1:18787".parse().unwrap());
        assert_eq!(
            api_desktop_quit(State(state.clone()), no_tok).await.status(),
            StatusCode::UNAUTHORIZED
        );

        let mut evil = HeaderMap::new();
        evil.insert(header::HOST, "127.0.0.1:18787".parse().unwrap());
        evil.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        evil.insert("x-hide-go-token", state.gateway.admin_token().parse().unwrap());
        assert_eq!(
            api_desktop_quit(State(state.clone()), evil).await.status(),
            StatusCode::FORBIDDEN
        );

        let mut ok = HeaderMap::new();
        ok.insert(header::HOST, "127.0.0.1:18787".parse().unwrap());
        ok.insert("x-hide-go-token", state.gateway.admin_token().parse().unwrap());
        assert_eq!(api_desktop_quit(State(state), ok).await.status(), StatusCode::OK);
    }
}
