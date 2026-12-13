use crate::{
    chrome_bridge::create_private_temp_dir,
    web_assets::{build_nonce_csp, resolve_resources_dir, UiBundle},
};
use axum::{
    http::{header, HeaderValue, StatusCode, Uri},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::Notify;

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let mut diff = ab.len() ^ bb.len();
    for i in 0..ab.len().min(bb.len()) {
        diff |= (ab[i] ^ bb[i]) as usize;
    }
    diff == 0
}

pub fn query_param<'a>(uri: &'a Uri, name: &str) -> Option<&'a str> {
    uri.query()?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then_some(v)
    })
}

pub fn consume_bootstrap_nonce(slot: &Mutex<Option<String>>, uri: &Uri) -> bool {
    let Some(supplied) = query_param(uri, "bootstrap").map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok(mut guard) = slot.lock() else { return false };
    if guard
        .as_deref()
        .is_some_and(|expected| constant_time_eq(supplied, expected))
    {
        *guard = None;
        true
    } else {
        false
    }
}

pub fn load_ui_bundle(exe_dir: Option<&Path>, sub_dir: &str, html_file: &str) -> Result<UiBundle, String> {
    if let Some(res_dir) = resolve_resources_dir(exe_dir) {
        let dir = res_dir.join(sub_dir);
        if dir.is_dir() {
            return UiBundle::load_from_dir(&dir, html_file);
        }
    }
    #[cfg(debug_assertions)]
    for candidate in [
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist"),
        PathBuf::from("dist"),
    ] {
        if candidate.join(html_file).is_file() {
            return UiBundle::load_from_dir(&candidate, html_file);
        }
    }
    let checked = exe_dir
        .map(|d| d.join("resources").join(sub_dir))
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("resources").join(sub_dir)))
        })
        .map(|p| format!(" ({})", p.display()))
        .unwrap_or_default();
    Err(format!("Missing resources/{sub_dir}/ directory{checked}"))
}

pub fn build_html_response(html: String, nonce: &str) -> Response {
    let csp = build_nonce_csp(nonce);
    let csp_header = HeaderValue::from_str(&csp).unwrap_or_else(|_| {
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
    });
    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CONTENT_SECURITY_POLICY, csp_header);
    resp
}

pub fn default_webview_data_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    #[cfg(windows)]
    {
        env("LOCALAPPDATA")
            .or_else(|| env("USERPROFILE"))
            .map(|p| p.join("Hide-Go").join("WebView2"))
    }
    #[cfg(target_os = "macos")]
    {
        env("HOME").map(|h| h.join("Library/Application Support/hide-go/webview"))
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        env("XDG_DATA_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".local/share")))
            .map(|p| p.join("hide-go").join("webview"))
    }
}

pub fn temp_webview_data_dir(prefix: &str, fallback_name: &str) -> (PathBuf, Option<PathBuf>) {
    match create_private_temp_dir(prefix) {
        Ok(dir) => (dir.clone(), Some(dir)),
        Err(_) => {
            let dir = std::env::temp_dir().join(format!(
                "{fallback_name}-{}-{}",
                std::process::id(),
                crate::chrome_bridge::generate_csp_nonce()
            ));
            let _ = std::fs::create_dir_all(&dir);
            (dir.clone(), Some(dir))
        }
    }
}

pub fn spawn_fallback_watchdog(shutdown: Arc<Notify>, ui_seen: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(45));
        if !ui_seen.load(Ordering::Relaxed) {
            tracing::warn!("no browser UI connected within 45s after WebView fallback; shutting down cleanly");
            shutdown.notify_one();
        }
    });
}

pub async fn wait_for_shutdown_signal(shutdown: Arc<Notify>) {
    #[cfg(unix)]
    if let Ok(mut sigterm) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = shutdown.notified() => {}
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
        return;
    }
    tokio::select! {
        _ = shutdown.notified() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

pub async fn finish_with_bounded_drain(
    mut serve_task: tokio::task::JoinHandle<()>,
    shutdown: Arc<Notify>,
    drain_trigger: Arc<Notify>,
) {
    wait_for_shutdown_signal(shutdown).await;
    drain_trigger.notify_one();
    if tokio::time::timeout(Duration::from_millis(1500), &mut serve_task)
        .await
        .is_err()
    {
        serve_task.abort();
    }
}

pub async fn spawn_blocking_json<T, F>(f: F) -> Response
where
    T: Serialize + Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(val) => Json(val).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
