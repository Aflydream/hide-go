#![allow(dead_code)]

use axum::{body::Bytes, extract::DefaultBodyLimit, Router};
use hide_core::ca::CaManager;
use hide_core::connect::build_gateway_service;
use hide_core::desensitizer::SemanticDesensitizer;
use hide_core::harness_detect::{HostAdapter, UninstallEntry};
use hide_core::sse_restorer::SseRestorer;
use hide_core::vault::PrivacyVault;
use hide_core::{GatewayState, HideConfig};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

pub async fn serve_router(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

pub async fn serve_gateway(state: GatewayState) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = state.get_config();
    cfg.proxy_port = addr.port();
    let _ = state.try_update_config(cfg);
    let svc = build_gateway_service(state, None);
    tokio::spawn(async move {
        let _ = axum::serve(listener, svc).await;
    });
    addr
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

pub fn proxy_client(proxy_addr: SocketAddr, ca: &CaManager) -> reqwest::Client {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{proxy_addr}")).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(ca.ca_cert_pem().as_bytes()).unwrap())
        .build()
        .unwrap()
}

pub async fn counting_upstream() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = Router::new()
        .fallback(move |_body: Bytes| {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({"type": "message", "content": [{"type": "text", "text": "ok"}]}))
            }
        })
        .layer(DefaultBodyLimit::disable());
    (serve_router(app).await, hits)
}

pub fn roundtrip(input: &str) -> (String, String) {
    let cfg = HideConfig::default();
    let vault = PrivacyVault::new();
    let out = SemanticDesensitizer::process(input, &cfg, &vault).transformed_payload;
    (out.clone(), vault.restore_text(&out).0)
}

pub async fn raw_http_probe(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

pub fn run_sse_events(restorer: &mut SseRestorer, events: &[Value]) -> String {
    let mut raw = String::new();
    for ev in events {
        raw.push_str(&format!("data: {ev}\n\n"));
    }
    let mut out = restorer.push_bytes(raw.as_bytes()).unwrap();
    out.push_str(&restorer.finish().unwrap().0);
    out
}

pub struct TempRoot(pub PathBuf);
impl TempRoot {
    pub fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("hide-go-{prefix}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct MockHost {
    pub root: PathBuf,
    pub env: RefCell<HashMap<String, String>>,
    pub uninstall: Vec<UninstallEntry>,
}
impl MockHost {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            env: RefCell::new(HashMap::new()),
            uninstall: Vec::new(),
        }
    }
}
impl HostAdapter for MockHost {
    fn home_dir(&self) -> Option<PathBuf> {
        Some(self.root.clone())
    }
    fn appdata_dir(&self) -> Option<PathBuf> {
        Some(self.root.join("appdata"))
    }
    fn local_appdata_dir(&self) -> Option<PathBuf> {
        Some(self.root.join("localappdata"))
    }
    fn backup_dir(&self) -> Option<PathBuf> {
        Some(self.root.join("hide-go").join("harness-backups"))
    }
    fn path_dirs(&self) -> Vec<PathBuf> {
        vec![self.root.join("bin")]
    }
    fn process_env(&self, name: &str) -> Option<String> {
        self.env.borrow().get(name).cloned()
    }
    fn user_env_get(&self, name: &str) -> Option<String> {
        self.env.borrow().get(name).cloned()
    }
    fn user_env_set(&self, name: &str, value: &str) -> Result<(), String> {
        self.env.borrow_mut().insert(name.to_string(), value.to_string());
        Ok(())
    }
    fn user_env_remove(&self, name: &str) -> Result<(), String> {
        self.env.borrow_mut().remove(name);
        Ok(())
    }
    fn windows_uninstall_entries(&self) -> Vec<UninstallEntry> {
        self.uninstall.clone()
    }
}

pub async fn spawn_mock_upstream_proxy<F>(upstream_ca: Arc<CaManager>, handler: F) -> SocketAddr
where
    F: Fn(String, String, String) -> hyper::Response<Full<Bytes>> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (upstream_ca, handler) = (upstream_ca.clone(), handler.clone());
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let mut parts = req_line.split_whitespace();
                let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                if method.eq_ignore_ascii_case("CONNECT") {
                    let host = target.split(':').next().unwrap_or(target).to_string();
                    let mut stream = reader.into_inner();
                    if stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Ok(scfg) = upstream_ca.server_config_for_host_async(&host).await else {
                        return;
                    };
                    let Ok(tls) = TlsAcceptor::from(scfg).accept(stream).await else {
                        return;
                    };
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let (host, handler) = (host.clone(), handler.clone());
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            Ok::<_, Infallible>(handler(host, path, String::from_utf8_lossy(&body).into_owned()))
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                } else {
                    let host = reqwest::Url::parse(target)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                        .unwrap_or_default();
                    let resp = handler(host, target.to_string(), String::new());
                    let body = resp.into_body().collect().await.unwrap().to_bytes();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let mut stream = reader.into_inner();
                    let _ = stream.write_all(http.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                }
            });
        }
    });
    addr
}

pub fn json_hyper_resp(body: String) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}
