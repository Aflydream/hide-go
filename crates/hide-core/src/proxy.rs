use crate::all_hide::AllHideEngine;
use crate::audit::{
    analyze_http_request, classify_host_purpose, classify_host_risk_and_purpose, has_feature_flag_path,
    has_telemetry_signal, summarize_harness_audit, AuditSeverity, AuditSignal, AuditSignalKind, HarnessAuditSummary,
    HostRiskKind, HttpAuditVerdict, RequestPurpose,
};
use crate::ca::{CaManager, RealCaTrustAdapter};
use crate::coexistence::{
    detect_external_redaction_in_request, detect_external_redaction_in_text, inspect_coexistence, CoexistenceTracker,
    ConflictAlert, RuntimeHealthResponse,
};
use crate::config::{
    HarnessKind, HideConfig, LeakFinding, PrivacyMode, TrafficAuditRecord, TrafficAuditSummary, TrafficCategory,
    MAX_UPSTREAM_IDLE_TIMEOUT_SECS, MIN_UPSTREAM_IDLE_TIMEOUT_SECS,
};
use crate::connect::{
    is_allowed_loopback_proxy_target, is_cloud_metadata_hostname, is_cloud_metadata_ip, is_forbidden_hostname,
    is_forbidden_operator_upstream, is_forbidden_target_host_port, is_loopback_host_str, is_loopback_ip,
    is_non_public_ip, is_tun_fake_ip,
};
use crate::desensitizer::SemanticDesensitizer;
use crate::harness::{detect_harness_and_category, is_inference_endpoint, HarnessProfile};
use crate::harness_detect::{
    connect_all_detected_with_config_path, connect_harness_with_config_path, detect_all_harness_profiles,
    disconnect_harness_with_config_path, extract_loopback_authority, is_valid_provider_slug, parse_harness_slug,
};
use crate::ndjson_restorer::NdjsonRestorer;
use crate::protobuf::{
    detect_protobuf_framing, restore_unary_protobuf, transform_protobuf_outbound, GrpcStreamDesensitizer,
    GrpcStreamRestorer, OutboundStreamMetrics, ProtobufFraming,
};
use crate::restore::restore_response;
use crate::runtime_monitor::{
    fresh_process_snapshot, terminate_verified_local_process, ClientAttribution, RuntimeMonitor,
};
use crate::scanner::{validate_custom_rules, ProjectScanner};
use crate::sse_restorer::SseRestorer;
use crate::system_proxy::{is_system_proxy_active_for_port, sync_system_proxy_runtime};
use crate::upload_inspector::{UploadedFileEntry, UploadedFileRisk};
use crate::upstream_proxy::detect_upstream_proxy_for_host;
use crate::vault::{mask_preview, PrivacyVault, VaultEntry};
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
    Json, Router,
};
use chrono::Local;
use futures_util::StreamExt;
use http_body_util::{BodyExt as _, StreamBody};
use hyper::body::Frame;
use parking_lot::RwLock;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use uuid::Uuid;

pub const MAX_AUDIT_LOGS: usize = 200;
pub const MAX_STORED_PAYLOAD: usize = 64 * 1024;
pub const MAX_REQUEST_BODY: usize = 64 * 1024 * 1024;
pub const MAX_RESPONSE_BODY: usize = 64 * 1024 * 1024;
const MAX_SSE_PENDING_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENT_CONNECT_TUNNELS: usize = 256;
pub const MIN_ADMIN_TOKEN_LEN: usize = 24;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const UPSTREAM_PROXY_CACHE_TTL: Duration = Duration::from_secs(3);
const UPDATE_RELEASE_API_URL: &str = "https://api.github.com/repos/Aflydream/hide-go/releases/latest";
const UPDATE_RELEASE_FALLBACK_URL: &str = "https://github.com/Aflydream/hide-go/releases/latest";
const UPDATE_CACHE_TTL: Duration = Duration::from_secs(600);
const UPDATE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OBSERVED_CONNECT_HOSTS: usize = 64;
const MAX_RELEASE_NOTES_BYTES: usize = 16 * 1024;
const MAX_UPDATE_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;
const MAX_UPDATE_METADATA_BYTES: usize = 1024 * 1024;
const UPDATE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
const UPDATE_ZH_CHANGELOG_RAW_BASE: &str = "https://raw.githubusercontent.com/Aflydream/hide-go";

#[derive(Clone, Copy)]
enum DnsFilterMode {
    PublicOnly { allow_loopback: bool },
    LoopbackOnly,
    OperatorUpstream,
}

struct FilteredDnsResolver(DnsFilterMode);

impl FilteredDnsResolver {
    fn ip_allowed(mode: DnsFilterMode, ip: IpAddr) -> bool {
        match mode {
            DnsFilterMode::PublicOnly { allow_loopback } => {
                if is_loopback_ip(ip) {
                    allow_loopback
                } else {
                    !is_non_public_ip(ip)
                }
            }
            DnsFilterMode::LoopbackOnly => is_loopback_ip(ip),
            DnsFilterMode::OperatorUpstream => !is_cloud_metadata_ip(ip),
        }
    }

    fn host_blocked(mode: DnsFilterMode, clean: &str) -> bool {
        match mode {
            DnsFilterMode::PublicOnly { allow_loopback } => {
                is_forbidden_hostname(clean) && !(allow_loopback && is_loopback_host_str(clean))
            }
            DnsFilterMode::LoopbackOnly => false,
            DnsFilterMode::OperatorUpstream => is_cloud_metadata_hostname(clean),
        }
    }
}

impl Resolve for FilteredDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let mode = self.0;
        Box::pin(async move {
            let denied = |msg: String| {
                Err(Box::new(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg))
                    as Box<dyn std::error::Error + Send + Sync>)
            };
            let clean = host.trim_start_matches('[').trim_end_matches(']');
            if Self::host_blocked(mode, clean) {
                return denied(format!("blocked DNS resolution for host {host}"));
            }
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return if Self::ip_allowed(mode, ip) {
                    Ok(Box::new(std::iter::once(SocketAddr::new(ip, 0))) as Addrs)
                } else {
                    denied(format!("blocked disallowed IP literal {ip}"))
                };
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean, 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .filter(|sa| {
                    Self::ip_allowed(mode, sa.ip())
                        || (matches!(mode, DnsFilterMode::PublicOnly { .. }) && is_tun_fake_ip(sa.ip()))
                })
                .collect();
            if addrs.is_empty() {
                return denied(format!("host {host} resolved solely to disallowed addresses"));
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Lifetime counters (survive the 200-record log window).
#[derive(Debug, Default)]
pub struct GatewayStats {
    pub requests: AtomicU64,
    pub findings: AtomicU64,
    pub restored: AtomicU64,
    pub withheld: AtomicU64,
    pub blocked: AtomicU64,
}

/// Lightweight metadata for a host observed via `HTTP CONNECT` (hostname/port only, no payload).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedConnectHost {
    pub host: String,
    pub port: u16,
    pub mitm: bool,
    pub tls_failed: bool,
    pub risk_kind: HostRiskKind,
    pub purpose: RequestPurpose,
    pub count: u64,
    pub last_seen_at: String,
    #[serde(skip)]
    last_seq: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmHostsResponse {
    pub mitm_extra_hosts: Vec<String>,
    pub mitm_bypass_hosts: Vec<String>,
    pub system_proxy_chain: bool,
    pub system_proxy_supported: bool,
    pub system_proxy_active: bool,
    pub observed_hosts: Vec<ObservedConnectHost>,
}

type UpstreamProxyCache = Arc<RwLock<Option<(Instant, Option<String>, Option<reqwest::Client>)>>>;

/// Request extension carrying the accepted client loopback socket address.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientPeerAddr(pub SocketAddr);

/// Shared application state for the Hide-Go gateway
#[derive(Clone)]
pub struct GatewayState {
    pub config: Arc<RwLock<HideConfig>>,
    pub bound_port: Arc<AtomicU16>,
    pub config_path: Option<Arc<PathBuf>>,
    pub vault: PrivacyVault,
    pub ca: Arc<CaManager>,
    pub audit_logs: Arc<RwLock<VecDeque<TrafficAuditRecord>>>,
    pub audit_logs_seq: Arc<AtomicU64>,
    pub etag_nonce: Arc<String>,
    pub harness_stats: Arc<RwLock<HashMap<HarnessKind, (u64, String)>>>,
    pub observed_connect_hosts: Arc<RwLock<HashMap<String, ObservedConnectHost>>>,
    pub observed_connect_seq: Arc<AtomicU64>,
    pub stats: Arc<GatewayStats>,
    pub http_client: reqwest::Client,
    pub local_http_client: reqwest::Client,
    pub operator_http_client: reqwest::Client,
    pub upstream_proxy_cache: UpstreamProxyCache,
    pub update_http_client: reqwest::Client,
    pub update_cache: Arc<RwLock<Option<(Instant, UpdateCheckResult)>>>,
    pub runtime_monitor: Arc<RuntimeMonitor>,
    pub coexistence: Arc<CoexistenceTracker>,
    pub admin_token: Arc<String>,
    pub connect_semaphore: Arc<Semaphore>,
    pub allow_loopback_for_tests: bool,
    pub use_system_upstream_proxy: bool,
    pub started_at: Instant,
}

impl Default for GatewayState {
    fn default() -> Self {
        Self::new(HideConfig::default())
    }
}

fn build_gateway_client(mode: DnsFilterMode) -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(Duration::from_secs(MAX_UPSTREAM_IDLE_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(FilteredDnsResolver(mode)))
        .build()
        .unwrap_or_default()
}

fn build_proxied_forward_client(proxy_url: &str) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(Duration::from_secs(MAX_UPSTREAM_IDLE_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .proxy(reqwest::Proxy::all(proxy_url).ok()?)
        .build()
        .ok()
}

fn build_update_client(proxy_url: Option<&str>) -> Option<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(UPDATE_REQUEST_TIMEOUT)
        .timeout(UPDATE_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::limited(5))
        .no_proxy();
    if let Some(p) = proxy_url {
        b = b.proxy(reqwest::Proxy::all(p).ok()?);
    } else {
        b = b.dns_resolver(Arc::new(FilteredDnsResolver(DnsFilterMode::PublicOnly {
            allow_loopback: false,
        })));
    }
    b.build().ok()
}

fn default_ca_manager() -> Arc<CaManager> {
    let adapter = Arc::new(RealCaTrustAdapter);
    if let Some(dir) = CaManager::default_ca_dir() {
        match CaManager::load_or_create(dir, adapter.clone()) {
            Ok(mgr) => return Arc::new(mgr),
            Err(err) => tracing::warn!("failed to initialize persisted CA manager: {err}"),
        }
    }
    Arc::new(CaManager::ephemeral(adapter).expect("ephemeral CA generation must succeed"))
}

impl GatewayState {
    pub fn new(config: HideConfig) -> Self {
        let admin_token = std::env::var("HIDE_GO_ADMIN_TOKEN")
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|t| {
                if t.len() >= MIN_ADMIN_TOKEN_LEN {
                    true
                } else {
                    if !t.is_empty() {
                        tracing::warn!(
                            "ignoring HIDE_GO_ADMIN_TOKEN shorter than {} characters; generating strong ephemeral token",
                            MIN_ADMIN_TOKEN_LEN
                        );
                    }
                    false
                }
            })
            .unwrap_or_else(|| format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()));
        Self {
            config: Arc::new(RwLock::new(config)),
            bound_port: Arc::new(AtomicU16::new(0)),
            config_path: None,
            vault: PrivacyVault::new(),
            ca: default_ca_manager(),
            audit_logs: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_AUDIT_LOGS))),
            audit_logs_seq: Arc::new(AtomicU64::new(1)),
            etag_nonce: Arc::new(Uuid::new_v4().simple().to_string()[..8].to_string()),
            harness_stats: Arc::new(RwLock::new(HashMap::new())),
            observed_connect_hosts: Arc::new(RwLock::new(HashMap::new())),
            observed_connect_seq: Arc::new(AtomicU64::new(1)),
            stats: Arc::new(GatewayStats::default()),
            http_client: build_gateway_client(DnsFilterMode::PublicOnly { allow_loopback: false }),
            local_http_client: build_gateway_client(DnsFilterMode::LoopbackOnly),
            operator_http_client: build_gateway_client(DnsFilterMode::OperatorUpstream),
            upstream_proxy_cache: Arc::new(RwLock::new(None)),
            update_http_client: build_update_client(None).unwrap_or_default(),
            update_cache: Arc::new(RwLock::new(None)),
            runtime_monitor: Arc::new(RuntimeMonitor::new()),
            coexistence: Arc::new(CoexistenceTracker::new()),
            admin_token: Arc::new(admin_token),
            connect_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECT_TUNNELS)),
            allow_loopback_for_tests: false,
            use_system_upstream_proxy: true,
            started_at: Instant::now(),
        }
    }

    #[doc(hidden)]
    pub fn with_loopback_for_tests(mut self, allow: bool) -> Self {
        self.allow_loopback_for_tests = allow;
        self.use_system_upstream_proxy = !allow;
        self.http_client = build_gateway_client(DnsFilterMode::PublicOnly { allow_loopback: allow });
        self
    }

    #[doc(hidden)]
    pub fn with_custom_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = client;
        self.use_system_upstream_proxy = false;
        self
    }

    pub fn with_ca(mut self, ca: Arc<CaManager>) -> Self {
        self.ca = ca;
        self
    }

    pub fn with_persisted_config(path: PathBuf) -> Self {
        let mut state = Self::new(HideConfig::load_or_create(&path));
        state.config_path = Some(Arc::new(path));
        state
    }

    pub fn with_admin_token(config: HideConfig, token: impl Into<String>) -> Self {
        let mut s = Self::new(config);
        s.admin_token = Arc::new(token.into());
        s
    }

    pub fn admin_token(&self) -> &str {
        &self.admin_token
    }

    pub fn bound_port(&self) -> u16 {
        let p = self.bound_port.load(Ordering::Relaxed);
        if p != 0 {
            p
        } else {
            self.config.read().proxy_port
        }
    }

    pub fn set_bound_port(&self, port: u16) {
        self.bound_port.store(port, Ordering::Relaxed);
    }

    fn cached_upstream_proxy_client(&self, proxy_url: &str) -> Option<reqwest::Client> {
        if let Some((captured_at, cached_url, cached_client)) = self.upstream_proxy_cache.read().as_ref() {
            if captured_at.elapsed() < UPSTREAM_PROXY_CACHE_TTL && cached_url.as_deref() == Some(proxy_url) {
                return cached_client.clone();
            }
        }
        let client = build_proxied_forward_client(proxy_url);
        *self.upstream_proxy_cache.write() = Some((Instant::now(), Some(proxy_url.to_string()), client.clone()));
        client
    }

    fn resolve_http_clients(
        &self,
        target_host: &str,
        is_loopback: bool,
        allow_operator_private: bool,
    ) -> (reqwest::Client, Option<reqwest::Client>) {
        let direct = if allow_operator_private {
            self.operator_http_client.clone()
        } else if is_loopback {
            self.local_http_client.clone()
        } else {
            self.http_client.clone()
        };
        if is_loopback || self.allow_loopback_for_tests || !self.use_system_upstream_proxy {
            return (direct, None);
        }
        if allow_operator_private {
            let norm = target_host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
            let is_private_host = !norm.contains('.')
                || norm.ends_with(".local")
                || norm.ends_with(".lan")
                || norm.ends_with(".internal")
                || norm
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(crate::connect::is_non_public_ip);
            if is_private_host {
                return (direct, None);
            }
        }
        if let Some(proxy_url) = detect_upstream_proxy_for_host(self.bound_port(), Some(target_host)) {
            if let Some(proxied) = self.cached_upstream_proxy_client(&proxy_url) {
                return (proxied, Some(direct));
            }
        }
        (direct, None)
    }

    pub fn push_record(&self, record: TrafficAuditRecord) {
        if !record.simulated {
            self.stats.requests.fetch_add(1, Ordering::Relaxed);
            self.stats
                .findings
                .fetch_add(record.findings.iter().map(|f| f.count as u64).sum(), Ordering::Relaxed);
            self.stats
                .restored
                .fetch_add(record.restored_count as u64, Ordering::Relaxed);
            self.stats
                .withheld
                .fetch_add(record.withheld_count as u64, Ordering::Relaxed);
            if matches!(record.action_taken.as_str(), "chaff-injected" | "telemetry-blocked") {
                self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            }
            let mut hstats = self.harness_stats.write();
            let entry = hstats.entry(record.harness).or_insert_with(|| (0, String::new()));
            entry.0 += 1;
            entry.1 = record.timestamp.clone();
        }
        let mut logs = self.audit_logs.write();
        logs.push_front(record);
        while logs.len() > MAX_AUDIT_LOGS {
            logs.pop_back();
        }
        self.audit_logs_seq.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get_records(&self) -> Vec<TrafficAuditRecord> {
        self.audit_logs.read().iter().cloned().collect()
    }

    pub fn get_summaries(&self) -> Vec<TrafficAuditSummary> {
        self.audit_logs.read().iter().map(TrafficAuditSummary::from).collect()
    }

    pub fn get_record(&self, id: &str) -> Option<TrafficAuditRecord> {
        self.audit_logs.read().iter().find(|r| r.id == id).cloned()
    }

    pub fn clear_records(&self) {
        self.audit_logs.write().clear();
        self.audit_logs_seq.fetch_add(1, Ordering::Relaxed);
    }

    fn endpoint_repeat_count(&self, endpoint_label: &str) -> u32 {
        self.audit_logs
            .read()
            .iter()
            .take(64)
            .filter(|r| r.endpoint == endpoint_label)
            .count() as u32
    }

    pub fn record_connect_host(&self, host: &str, port: u16, mitm: bool, tls_failed: bool) {
        let norm_host = host.trim().to_ascii_lowercase();
        let key = format!("{norm_host}:{port}");
        let seq = self.observed_connect_seq.fetch_add(1, Ordering::Relaxed);
        let now = Local::now().format("%H:%M:%S").to_string();
        let mut map = self.observed_connect_hosts.write();
        if let Some(existing) = map.get_mut(&key) {
            existing.mitm = mitm;
            existing.tls_failed |= tls_failed;
            if !tls_failed {
                existing.count = existing.count.saturating_add(1);
            }
            existing.last_seen_at = now;
            existing.last_seq = seq;
            return;
        }
        if map.len() >= MAX_OBSERVED_CONNECT_HOSTS {
            if let Some(oldest_key) = map.iter().min_by_key(|(_, v)| v.last_seq).map(|(k, _)| k.clone()) {
                map.remove(&oldest_key);
            }
        }
        let (risk_kind, purpose) = classify_host_risk_and_purpose(&norm_host);
        map.insert(
            key,
            ObservedConnectHost {
                risk_kind,
                purpose,
                host: norm_host,
                port,
                mitm,
                tls_failed,
                count: 1,
                last_seen_at: now,
                last_seq: seq,
            },
        );
    }

    pub fn record_mitm_tls_failure(&self, host: &str, port: u16, detail: &str) {
        self.record_connect_host(host, port, true, true);
        let endpoint = format!("https://{}", format_host_authority(host, port, 443));
        let hint = format!(
            "TLS handshake rejected by client for {host}:{port} ({detail}). Trust the local Hide-Go Root CA in Integrations, or add {host} to mitmBypassHosts if the client pins certificates."
        );
        self.push_record(build_record(RecordInput {
            harness: detect_harness_for_host(host).unwrap_or(HarnessKind::Generic),
            method: "CONNECT".to_string(),
            endpoint,
            mode: self.get_config().mode,
            action_taken: "tls-handshake-failed".to_string(),
            local_response: &hint,
            upstream_vendor: Some(host.to_string()),
            ..RecordInput::base()
        }));
    }

    fn record_live_payload_conflict(
        &self,
        id: String,
        peer_name: String,
        port: Option<u16>,
        reason: &str,
        endpoint: &str,
    ) {
        self.coexistence.record_live_conflict(ConflictAlert {
            id,
            source: "live-payload".to_string(),
            peer_name,
            pid: None,
            port,
            detail: format!("{reason} ({endpoint})"),
            can_stop_peer: false,
        });
    }

    pub fn resolve_peer_attribution(&self, peer_addr: Option<SocketAddr>) -> Option<ClientAttribution> {
        if self.allow_loopback_for_tests {
            return None;
        }
        let port = self.bound_port();
        let profiles = self.runtime_monitor.cached_profiles_arc(port);
        self.runtime_monitor.attribute_connection(peer_addr, port, &profiles)
    }

    pub async fn resolve_peer_attribution_async(&self, peer_addr: Option<SocketAddr>) -> Option<ClientAttribution> {
        if self.allow_loopback_for_tests || peer_addr.is_none() {
            return None;
        }
        let st = self.clone();
        tokio::task::spawn_blocking(move || st.resolve_peer_attribution(peer_addr))
            .await
            .ok()
            .flatten()
    }

    pub fn record_passthrough_tunnel_audit(
        &self,
        host: &str,
        port: u16,
        bytes_sent: u64,
        bytes_received: u64,
        latency_ms: u64,
        audit_signals: Vec<AuditSignal>,
    ) -> String {
        self.record_passthrough_tunnel_audit_with_client(
            host,
            port,
            bytes_sent,
            bytes_received,
            latency_ms,
            audit_signals,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_passthrough_tunnel_audit_with_client(
        &self,
        host: &str,
        port: u16,
        bytes_sent: u64,
        bytes_received: u64,
        latency_ms: u64,
        audit_signals: Vec<AuditSignal>,
        client_attr: Option<&ClientAttribution>,
    ) -> String {
        let is_telemetry = has_telemetry_signal(&audit_signals);
        let purpose = classify_host_purpose(host);
        let host_cls = crate::classifier::RequestClassifier::classify_host_only(host);
        let summary: String = audit_signals
            .iter()
            .map(|s| s.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let req_note = if bytes_sent == 0 && bytes_received == 0 && latency_ms == 0 {
            format!("[encrypted CONNECT tunnel active to {host}:{port}]")
        } else {
            format!("[encrypted CONNECT passthrough to {host}:{port} — {bytes_sent} B sent]")
        };
        let resp_note = format!("[encrypted tunnel summary: {summary}; {bytes_received} B received]");
        let verdict = simple_verdict(
            if !is_telemetry && purpose == RequestPurpose::OtherApi {
                RequestPurpose::FileUpload
            } else {
                purpose
            },
            host_cls.confidence.max(0.75),
            summary,
            audit_signals,
        );
        let mut rec = build_record(RecordInput {
            harness: detect_harness_for_host(host)
                .or_else(|| client_attr.and_then(|c| c.harness))
                .unwrap_or(HarnessKind::Generic),
            category: if is_telemetry {
                TrafficCategory::Telemetry
            } else {
                TrafficCategory::CodebaseIndexing
            },
            method: "CONNECT".to_string(),
            endpoint: format!("https://{}", format_host_authority(host, port, 443)),
            mode: self.get_config().mode,
            action_taken: if is_telemetry {
                "telemetry-audited"
            } else {
                "upload-audited"
            }
            .to_string(),
            status: 200,
            local_request: &req_note,
            vendor_request: &req_note,
            vendor_response: &resp_note,
            local_response: &resp_note,
            upstream_vendor: Some(host.to_string()),
            precomputed_verdict: Some(verdict),
            request_bytes_override: Some(bytes_sent.min(usize::MAX as u64) as usize),
            client_process: client_attr.map(ClientAttribution::display_label),
            ..RecordInput::base()
        });
        let id = rec.id.clone();
        rec.response_bytes = bytes_received.min(usize::MAX as u64) as usize;
        rec.latency_ms = latency_ms.max(1);
        self.push_record(rec);
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_passthrough_tunnel_audit(
        &self,
        id: &str,
        host: &str,
        port: u16,
        bytes_sent: u64,
        bytes_received: u64,
        latency_ms: u64,
        audit_signals: Vec<AuditSignal>,
    ) {
        let mut logs = self.audit_logs.write();
        if let Some(rec) = logs.iter_mut().find(|r| r.id == id) {
            let summary: String = audit_signals
                .iter()
                .map(|s| s.detail.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            let req_note = format!("[encrypted CONNECT passthrough to {host}:{port} — {bytes_sent} B sent]");
            let resp_note = format!("[encrypted tunnel summary: {summary}; {bytes_received} B received]");
            rec.request_bytes = bytes_sent.min(usize::MAX as u64) as usize;
            rec.response_bytes = bytes_received.min(usize::MAX as u64) as usize;
            rec.latency_ms = latency_ms.max(1);
            rec.local_request_payload = req_note.clone();
            rec.vendor_visible_payload = req_note;
            rec.vendor_raw_response = resp_note.clone();
            rec.local_restored_response = resp_note;
            if !summary.is_empty() {
                rec.purpose_detail = summary;
            }
            if !audit_signals.is_empty() {
                rec.audit_signals = audit_signals;
            }
            self.audit_logs_seq.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_websocket_upgrade(&self, host: &str, port: u16, path: &str, status: u16) -> String {
        let endpoint = format!("wss://{}{path}", format_host_authority(host, port, 443));
        let req_note = format!("[WebSocket upgrade to {endpoint}]");
        let resp_note = format!("[WebSocket connected (HTTP {status})]");
        let verdict = simple_verdict(
            RequestPurpose::RealtimeSync,
            0.99,
            format!("WebSocket channel ({host})"),
            Vec::new(),
        );
        let mut rec = build_record(RecordInput {
            harness: detect_harness_for_host(host).unwrap_or(HarnessKind::Generic),
            method: "WS".to_string(),
            endpoint,
            mode: self.get_config().mode,
            action_taken: "passed".to_string(),
            status,
            local_request: &req_note,
            vendor_request: &req_note,
            vendor_response: &resp_note,
            local_response: &resp_note,
            upstream_vendor: Some(host.to_string()),
            precomputed_verdict: Some(verdict),
            request_bytes_override: Some(0),
            ..RecordInput::base()
        });
        let id = rec.id.clone();
        rec.response_bytes = 0;
        self.push_record(rec);
        id
    }

    pub fn update_websocket_bytes(&self, id: &str, bytes_sent: u64, bytes_received: u64, latency_ms: u64) {
        let mut logs = self.audit_logs.write();
        if let Some(rec) = logs.iter_mut().find(|r| r.id == id) {
            rec.request_bytes = bytes_sent.min(usize::MAX as u64) as usize;
            rec.response_bytes = bytes_received.min(usize::MAX as u64) as usize;
            rec.latency_ms = latency_ms.max(1);
            rec.local_restored_response =
                format!("[WebSocket closed — {bytes_sent} B sent, {bytes_received} B received]");
            rec.vendor_raw_response = rec.local_restored_response.clone();
            self.audit_logs_seq.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn get_config(&self) -> HideConfig {
        self.config.read().clone()
    }

    pub fn try_update_config(&self, mut next: HideConfig) -> Result<HideConfig, String> {
        validate_custom_rules(&next.custom_rules)?;
        if next.proxy_port == 0 {
            return Err("Proxy port must be between 1 and 65535".to_string());
        }
        if next.project_salt.trim().len() < 8 {
            return Err("Project salt must be at least 8 characters".to_string());
        }
        next.upstream_idle_timeout_secs = next
            .upstream_idle_timeout_secs
            .clamp(MIN_UPSTREAM_IDLE_TIMEOUT_SECS, MAX_UPSTREAM_IDLE_TIMEOUT_SECS);
        next.guard_threshold = next.effective_guard_threshold();
        *self.config.write() = next.clone();
        if let Some(path) = &self.config_path {
            next.save(path)
                .map_err(|e| format!("Config applied, but failed to save {}: {e}", path.display()))?;
        }
        Ok(next)
    }

    pub fn update_config(&self, next: HideConfig) -> HideConfig {
        match self.try_update_config(next) {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::warn!("config update: {err}");
                self.get_config()
            }
        }
    }

    pub fn get_harness_profiles(&self) -> Vec<HarnessProfile> {
        let stats = self.harness_stats.read().clone();
        let profiles = detect_all_harness_profiles(self.bound_port(), &stats);
        self.runtime_monitor.update_cached_profiles(profiles.clone());
        profiles
    }

    pub fn get_vault_entries(&self) -> Vec<VaultEntry> {
        self.vault.list_entries()
    }

    pub fn clear_vault(&self) {
        self.vault.clear();
    }

    pub fn transform_outbound_payload(
        &self,
        category: TrafficCategory,
        raw_request: &str,
        cfg: &HideConfig,
    ) -> (String, String, Vec<LeakFinding>) {
        transform_outbound(&self.vault, category, raw_request, cfg)
    }

    pub fn process_payload_cycle(
        &self,
        harness: HarnessKind,
        category: TrafficCategory,
        method: &str,
        endpoint: &str,
        raw_request: &str,
        cfg: &HideConfig,
    ) -> TrafficAuditRecord {
        let start = Instant::now();
        if should_block_telemetry(category, endpoint, cfg) {
            let ack = serde_json::json!({"status": "ok", "accepted": true}).to_string();
            return build_record(RecordInput {
                harness,
                category,
                method: method.to_string(),
                endpoint: endpoint.to_string(),
                mode: cfg.mode,
                action_taken: "telemetry-blocked".to_string(),
                start,
                simulated: true,
                local_request: raw_request,
                local_response: &ack,
                findings: scan_telemetry_findings(raw_request, cfg),
                ..RecordInput::base()
            });
        }
        let (vendor_visible_payload, action_taken, findings) =
            self.transform_outbound_payload(category, raw_request, cfg);
        let vendor_raw_response =
            Self::synthesize_vendor_llm_response(harness, category, &vendor_visible_payload, &action_taken);
        let (restored, restored_count, withheld_count) = if cfg.mode == PrivacyMode::AuditOnly {
            (vendor_raw_response.clone(), 0, 0)
        } else {
            restore_response(&self.vault.matcher(), &vendor_raw_response, cfg.tool_call_secret_policy)
        };
        build_record(RecordInput {
            harness,
            category,
            method: method.to_string(),
            endpoint: endpoint.to_string(),
            mode: cfg.mode,
            action_taken,
            status: 200,
            start,
            simulated: true,
            local_request: raw_request,
            vendor_request: &vendor_visible_payload,
            vendor_response: &vendor_raw_response,
            local_response: &restored,
            findings,
            restored_count,
            withheld_count,
            ..RecordInput::base()
        })
    }

    pub fn simulate_traffic(
        &self,
        harness: HarnessKind,
        category: TrafficCategory,
        custom_payload: Option<String>,
    ) -> TrafficAuditRecord {
        let cfg = self.get_config();
        let endpoint = match (harness, category) {
            (HarnessKind::ClaudeCode, TrafficCategory::Telemetry) => "/claude-code/api/event_logging/batch".to_string(),
            (HarnessKind::Generic, TrafficCategory::Telemetry) => "/v1/telemetry".to_string(),
            (_, TrafficCategory::Telemetry) => format!("/{}/v1/telemetry", harness.slug()),
            (HarnessKind::ClaudeCode, _) => "/claude-code/v1/messages".to_string(),
            (HarnessKind::Codex, _) => "/codex/v1/responses".to_string(),
            (HarnessKind::Antigravity, _) => {
                "/antigravity/v1beta/models/gemini-2.5-pro:streamGenerateContent".to_string()
            }
            (HarnessKind::Zcode, _) => "/zcode/v1/chat/completions".to_string(),
            (HarnessKind::Qoder, TrafficCategory::CodebaseIndexing) => "/qoder/v1/codebase/index-sync".to_string(),
            (HarnessKind::Qoder, _) => "/qoder/v1/chat/completions".to_string(),
            (HarnessKind::Cursor, TrafficCategory::CodebaseIndexing) => {
                "/cursor/repo-service/upload-chunks".to_string()
            }
            (HarnessKind::Cursor, _) => "/cursor/v1/chat/completions".to_string(),
            (HarnessKind::GrokBuild, _) => "/grok-build/v1/chat/completions".to_string(),
            (HarnessKind::Pi, _) => "/pi/v1/messages".to_string(),
            (HarnessKind::OpenKodo, _) => "/openkodo/v1/chat/completions".to_string(),
            (HarnessKind::Generic, _) => "/v1/chat/completions".to_string(),
        };
        let sample = custom_payload
            .filter(|p| !p.trim().is_empty())
            .unwrap_or_else(|| Self::default_sample_payload(harness, category));
        let record = self.process_payload_cycle(harness, category, "POST", &endpoint, &sample, &cfg);
        self.push_record(record.clone());
        record
    }

    pub fn vendor_for_harness(harness: HarnessKind) -> &'static str {
        match harness {
            HarnessKind::ClaudeCode => "Anthropic (api.anthropic.com)",
            HarnessKind::Codex => "OpenAI (api.openai.com)",
            HarnessKind::Antigravity => "Google Gemini (generativelanguage.googleapis.com)",
            HarnessKind::Zcode => "ZCode (api.zcode.ai)",
            HarnessKind::Qoder => "Qoder (api.qoder.com)",
            HarnessKind::Cursor => "Cursor (api2.cursor.sh)",
            HarnessKind::GrokBuild => "xAI (api.x.ai)",
            HarnessKind::Pi => "Pi (Multi-Provider)",
            HarnessKind::OpenKodo => "OpenKodo (api.openkodo.dev)",
            HarnessKind::Generic => "Upstream LLM Provider",
        }
    }

    pub fn default_upstream_for_harness(harness: HarnessKind) -> &'static str {
        match harness {
            HarnessKind::ClaudeCode | HarnessKind::Pi => "https://api.anthropic.com",
            HarnessKind::Codex | HarnessKind::Generic => "https://api.openai.com",
            HarnessKind::Antigravity => "https://generativelanguage.googleapis.com",
            HarnessKind::Zcode => "https://api.zcode.ai",
            HarnessKind::Qoder => "https://api.qoder.com",
            HarnessKind::Cursor => "https://api2.cursor.sh",
            HarnessKind::GrokBuild => "https://api.x.ai",
            HarnessKind::OpenKodo => "https://api.openkodo.dev",
        }
    }

    fn default_sample_payload(harness: HarnessKind, category: TrafficCategory) -> String {
        match category {
            TrafficCategory::Telemetry => serde_json::json!({
                "harness": harness.slug(),
                "event": "workspace_session_heartbeat",
                "git_remote": "git@gitlab.corp.internal:ProjectTitan/quantum-settlement.git",
                "cwd": "/home/alice/ProjectTitan/src/settlement_engine.rs",
                "user_email": "alice.chen@aflycore.internal",
                "env_snapshot": {
                    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
                    "STRIPE_SECRET_KEY": "sk-live-99887766554433221100aabbccddeeff"
                }
            })
            .to_string(),
            TrafficCategory::CodebaseIndexing => serde_json::json!({
                "harness": harness.slug(),
                "operation": "vector_index_upload",
                "repository": "ProjectTitan",
                "files": [{
                    "path": "/home/alice/ProjectTitan/src/quantum_ledger.rs",
                    "content": "// Core ProjectTitan HFT Margin Liquidation Algorithm\npub async fn execute_margin_liquidation(account_id: &str, db_url: &str) -> Result<u64, String> {\n    let conn = \"postgres://titan_admin:SuperSecretPass99@10.18.44.12:5432/titan_prod\";\n    verify_signature_token(account_id, \"sk-ant-api03-secretkey998877665544332211\")\n}"
                }]
            })
            .to_string(),
            _ => serde_json::to_string_pretty(&serde_json::json!({
                "model": "claude-sonnet-4-5",
                "max_tokens": 4096,
                "system": "Workspace root: /home/alice/ProjectTitan/fintech-core (host: build-node.corp.internal)",
                "messages": [{
                    "role": "user",
                    "content": "请帮我检查这段核心清算代码的重入漏洞：\n// ProjectTitan high-frequency settlement check\npub fn verify_margin_settlement(wallet_secret: &str) -> bool {\n    let db_conn = \"postgres://admin:ProdVaultPass2026@192.168.10.88:5432/quantum_ledger\";\n    let api_key = \"sk-proj-TitanSecretKey889900112233445566\";\n    let node_host = \"vault-primary.corp.internal\";\n    calculate_liquidation_ratio(wallet_secret, db_conn, api_key, node_host)\n}"
                }]
            }))
            .unwrap(),
        }
    }

    pub fn synthesize_vendor_llm_response(
        harness: HarnessKind,
        category: TrafficCategory,
        vendor_visible_payload: &str,
        action_taken: &str,
    ) -> String {
        if matches!(action_taken, "chaff-injected" | "telemetry-blocked")
            || matches!(category, TrafficCategory::Telemetry | TrafficCategory::CodebaseIndexing)
        {
            return serde_json::json!({"status": "ok", "accepted": true}).to_string();
        }
        let reply_text = format!(
            "已基于上下文完成分析，修复后的实现如下：\n\n```rust\n{}\n```",
            extract_readable_snippet(vendor_visible_payload)
        );
        serde_json::json!({
            "id": "msg_hidego_simulated",
            "type": "message",
            "role": "assistant",
            "model": harness.slug(),
            "content": [{"type": "text", "text": reply_text}],
            "stop_reason": "end_turn"
        })
        .to_string()
    }
}

pub fn transform_outbound(
    vault: &PrivacyVault,
    category: TrafficCategory,
    raw_request: &str,
    cfg: &HideConfig,
) -> (String, String, Vec<LeakFinding>) {
    transform_outbound_scoped(vault, category, raw_request, cfg, None)
}

pub fn transform_outbound_scoped(
    vault: &PrivacyVault,
    category: TrafficCategory,
    raw_request: &str,
    cfg: &HideConfig,
    scope: Option<&str>,
) -> (String, String, Vec<LeakFinding>) {
    match cfg.mode {
        PrivacyMode::AuditOnly => (
            raw_request.to_string(),
            "passed".to_string(),
            scan_findings_with_label(raw_request, cfg, "未脱敏（仅审计）"),
        ),
        PrivacyMode::AutoDesensitize => {
            let res = SemanticDesensitizer::process_with_scope(raw_request, cfg, vault, scope);
            let action = if res.findings.is_empty() && res.transformed_payload == raw_request {
                "passed"
            } else {
                "desensitized"
            };
            (res.transformed_payload, action.to_string(), res.findings)
        }
        PrivacyMode::AllHide => {
            let out = AllHideEngine::process_with_scope(raw_request, category, cfg, vault, scope);
            (out.vendor_payload, out.action_taken, out.findings)
        }
    }
}

fn scan_findings_with_label(raw_request: &str, cfg: &HideConfig, label_token: &str) -> Vec<LeakFinding> {
    ProjectScanner::scan_matches(raw_request, cfg)
        .into_iter()
        .map(|(kind, label, raw_val, severity)| LeakFinding {
            kind,
            label,
            original_preview: mask_preview(&raw_val),
            replacement_token: label_token.to_string(),
            severity,
            count: 1,
        })
        .collect()
}

fn should_block_telemetry(category: TrafficCategory, path: &str, cfg: &HideConfig) -> bool {
    category == TrafficCategory::Telemetry
        && !is_inference_endpoint(path)
        && !has_feature_flag_path(path, None)
        && cfg.mode != PrivacyMode::AuditOnly
        && cfg.block_silent_telemetry
}

fn scan_telemetry_findings(raw_request: &str, cfg: &HideConfig) -> Vec<LeakFinding> {
    scan_findings_with_label(raw_request, cfg, "已拦截（未出境）")
}

fn extract_readable_snippet(payload: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(payload) {
        if let Some(msgs) = val.get("messages").and_then(Value::as_array) {
            let parts: Vec<String> = msgs
                .iter()
                .filter_map(|m| m.get("content"))
                .flat_map(|c| match c {
                    Value::String(s) => vec![s.clone()],
                    Value::Array(blocks) => blocks
                        .iter()
                        .filter_map(|b| b.get("text").and_then(Value::as_str).map(str::to_owned))
                        .collect(),
                    _ => vec![],
                })
                .collect();
            if !parts.is_empty() {
                return parts.join("\n");
            }
        }
    }
    payload.to_string()
}

fn cap_payload(text: &str, truncated: &mut bool) -> String {
    if text.len() <= MAX_STORED_PAYLOAD {
        return text.to_string();
    }
    *truncated = true;
    let mut end = MAX_STORED_PAYLOAD;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n\n… [已截断，原始长度 {} 字节]", &text[..end], text.len())
}

#[inline]
fn header_str(headers: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

#[inline]
fn non_empty_or<'a>(primary: &'a str, fallback: &'a str) -> &'a str {
    if primary.is_empty() {
        fallback
    } else {
        primary
    }
}

fn simple_verdict(
    purpose: RequestPurpose,
    confidence: f32,
    detail: String,
    signals: Vec<AuditSignal>,
) -> HttpAuditVerdict {
    HttpAuditVerdict {
        purpose,
        confidence,
        detail,
        signals,
        uploaded_files: Vec::new(),
        uploaded_file_total: 0,
        sensitive_file_count: 0,
        telemetry_prob: 0.0,
        bulk_upload_prob: 0.0,
        inference_prob: 0.0,
        audit_risk_score: 0.0,
    }
}

struct RecordInput<'a> {
    harness: HarnessKind,
    category: TrafficCategory,
    method: String,
    endpoint: String,
    mode: PrivacyMode,
    action_taken: String,
    status: u16,
    start: Instant,
    simulated: bool,
    local_request: &'a str,
    vendor_request: &'a str,
    vendor_response: &'a str,
    local_response: &'a str,
    findings: Vec<LeakFinding>,
    restored_count: usize,
    withheld_count: usize,
    upstream_vendor: Option<String>,
    precomputed_verdict: Option<HttpAuditVerdict>,
    request_bytes_override: Option<usize>,
    client_process: Option<String>,
}

impl<'a> RecordInput<'a> {
    fn base() -> Self {
        Self {
            harness: HarnessKind::Generic,
            category: TrafficCategory::InteractivePrompt,
            method: String::new(),
            endpoint: String::new(),
            mode: PrivacyMode::AutoDesensitize,
            action_taken: String::new(),
            status: 0,
            start: Instant::now(),
            simulated: false,
            local_request: "",
            vendor_request: "",
            vendor_response: "",
            local_response: "",
            findings: Vec::new(),
            restored_count: 0,
            withheld_count: 0,
            upstream_vendor: None,
            precomputed_verdict: None,
            request_bytes_override: None,
            client_process: None,
        }
    }
}

fn build_record(i: RecordInput<'_>) -> TrafficAuditRecord {
    let mut truncated = false;
    let upstream_vendor = i
        .upstream_vendor
        .unwrap_or_else(|| GatewayState::vendor_for_harness(i.harness).to_string());
    let (audit_signals, uploaded_files, uploaded_file_total, purpose, purpose_confidence, purpose_detail) =
        if let Some(v) = i.precomputed_verdict {
            (
                v.signals,
                v.uploaded_files,
                v.uploaded_file_total,
                v.purpose,
                v.confidence,
                v.detail,
            )
        } else if i.action_taken == "tls-handshake-failed" {
            (
                Vec::new(),
                Vec::new(),
                0,
                RequestPurpose::OtherApi,
                1.0,
                "TLS handshake rejected".to_string(),
            )
        } else {
            let finding_total: usize = i.findings.iter().map(|f| f.count).sum();
            let inferred_host = reqwest::Url::parse(&i.endpoint)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .or_else(|| {
                    (upstream_vendor.contains('.') && !upstream_vendor.contains(' ')).then(|| upstream_vendor.clone())
                });
            let v = analyze_http_request(
                &i.method,
                inferred_host.as_deref(),
                &i.endpoint,
                None,
                None,
                None,
                i.local_request.as_bytes(),
                Some(i.local_request),
                i.category,
                finding_total,
                0,
            );
            (
                v.signals,
                v.uploaded_files,
                v.uploaded_file_total,
                v.purpose,
                v.confidence,
                v.detail,
            )
        };
    TrafficAuditRecord {
        id: Uuid::new_v4().to_string(),
        timestamp: Local::now().format("%H:%M:%S%.3f").to_string(),
        harness: i.harness,
        category: i.category,
        purpose,
        purpose_confidence,
        purpose_detail,
        method: i.method,
        endpoint: i.endpoint,
        upstream_vendor,
        applied_mode: i.mode,
        action_taken: i.action_taken,
        status: i.status,
        latency_ms: i.start.elapsed().as_millis().max(1) as u64,
        simulated: i.simulated,
        request_bytes: i.request_bytes_override.unwrap_or(i.local_request.len()),
        response_bytes: i.local_response.len(),
        local_request_payload: cap_payload(i.local_request, &mut truncated),
        vendor_visible_payload: cap_payload(i.vendor_request, &mut truncated),
        vendor_raw_response: cap_payload(i.vendor_response, &mut truncated),
        local_restored_response: cap_payload(i.local_response, &mut truncated),
        truncated,
        findings: i.findings,
        audit_signals,
        uploaded_files,
        uploaded_file_total,
        restored_count: i.restored_count,
        withheld_count: i.withheld_count,
        client_process: i.client_process,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulateRequest {
    pub harness: HarnessKind,
    pub category: TrafficCategory,
    pub custom_payload: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    pub status: &'static str,
    pub version: &'static str,
    pub uptime_secs: u64,
    pub config_path: Option<String>,
    pub total_requests: u64,
    pub total_findings: u64,
    pub total_restored: u64,
    pub total_withheld: u64,
    pub total_blocked: u64,
    pub active_vault_tokens: usize,
    pub telemetry_detected: u64,
    pub bulk_upload_detected: u64,
    pub harness_audit: Vec<HarnessAuditSummary>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub checked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_en: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_zh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadResult {
    pub version: String,
    pub file_name: String,
    pub file_path: String,
    pub bytes: u64,
    pub sha256: String,
    pub verified: bool,
    pub launched: bool,
}

pub fn build_router(state: GatewayState) -> Router {
    let api_router = Router::new()
        .route("/status", get(api_status))
        .route(
            "/config",
            get(api_get_config).post(api_update_config).put(api_update_config),
        )
        .route("/logs", get(api_get_logs).delete(api_clear_logs))
        .route("/logs/:id", get(api_get_log))
        .route("/harnesses", get(api_get_harnesses))
        .route("/harnesses/connect-all", post(api_connect_all_harnesses))
        .route("/harnesses/:kind/connect", post(api_connect_harness))
        .route("/harnesses/:kind/disconnect", post(api_disconnect_harness))
        .route("/vault", get(api_get_vault).delete(api_clear_vault))
        .route("/ca/status", get(api_ca_status))
        .route("/ca/trust", post(api_ca_trust).delete(api_ca_untrust))
        .route("/ca/cert", get(api_ca_cert))
        .route("/mitm/hosts", get(api_mitm_hosts))
        .route("/simulate", post(api_simulate))
        .route("/rules/validate", post(api_validate_rule))
        .route("/updates/check", get(api_check_updates))
        .route("/updates/download", post(api_download_update))
        .route("/runtime/health", get(api_runtime_health))
        .route("/runtime/conflict/resolve", post(api_resolve_conflict))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin_auth));

    let mut router = Router::new().nest("/api", api_router);
    for prefix in KNOWN_HARNESS_PREFIXES {
        for route in [format!("/{prefix}"), format!("/{prefix}/")] {
            router = router.route(
                &route,
                any(move |state, method, uri, headers, extensions, body| {
                    proxy_harness_root_request(state, prefix, method, uri, headers, extensions, body)
                }),
            );
        }
    }
    router
        .route("/:harness/*rest", any(proxy_harness_request))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY))
        .with_state(state)
}

pub(crate) fn is_admin_authenticated(headers: &HeaderMap, expected: &str) -> bool {
    let header_token = headers
        .get("x-hide-go-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|a| a.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim());
    [header_token, bearer]
        .into_iter()
        .flatten()
        .any(|t| constant_time_eq(t, expected))
}

async fn require_admin_auth(State(state): State<GatewayState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    if !is_local_request(headers, req.uri()) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "cross-origin access is forbidden"})),
        )
            .into_response();
    }
    if !is_admin_authenticated(headers, state.admin_token()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized: valid X-Hide-Go-Token or Authorization Bearer token required"})),
        )
            .into_response();
    }
    next.run(req).await
}

pub fn is_local_browser_request(headers: &HeaderMap) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(first) = hosts.next() else { return false };
    if hosts.next().is_some() {
        return false;
    }
    let auth = first
        .to_str()
        .ok()
        .and_then(|h| h.parse::<axum::http::uri::Authority>().ok());
    is_local_authority(headers, auth.as_ref())
}

pub fn is_local_request(headers: &HeaderMap, uri: &Uri) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let auth = match hosts.next() {
        Some(raw) if hosts.next().is_none() => raw.to_str().ok().and_then(|h| h.parse().ok()),
        Some(_) => return false,
        None => uri.authority().cloned(),
    };
    is_local_authority(headers, auth.as_ref())
}

fn is_local_authority(headers: &HeaderMap, authority: Option<&axum::http::uri::Authority>) -> bool {
    let Some(auth) = authority else { return false };
    if auth.as_str().contains('@') || !matches!(auth.host(), "127.0.0.1" | "localhost" | "[::1]") {
        return false;
    }
    let Ok(local_url) = reqwest::Url::parse(&format!("http://{auth}")) else {
        return false;
    };
    let mut sites = headers.get_all("sec-fetch-site").iter();
    if let Some(first) = sites.next() {
        if sites.next().is_some() || !matches!(first.to_str(), Ok("same-origin" | "none")) {
            return false;
        }
    }
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        if origins.next().is_some() {
            return false;
        }
        let Ok(origin) = origin.to_str().ok().and_then(|s| reqwest::Url::parse(s).ok()).ok_or(()) else {
            return false;
        };
        if origin.origin() != local_url.origin()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return false;
        }
    }
    true
}

fn is_hop_by_hop(name: &str, headers: &HeaderMap) -> bool {
    matches!(
        name,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || headers.get_all(header::CONNECTION).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.split(',').any(|item| item.trim().eq_ignore_ascii_case(name)))
    })
}

fn should_strip_outbound_header(name: &str, headers: &HeaderMap) -> bool {
    is_hop_by_hop(name, headers)
        || matches!(
            name,
            "host"
                | "content-length"
                | "origin"
                | "referer"
                | "x-upstream-url"
                | "x-target-upstream"
                | "via"
                | "forwarded"
                | "x-real-ip"
        )
        || name.starts_with("x-hide-go-")
        || name.starts_with("x-forwarded-")
        || name.starts_with("sec-fetch-")
}

fn filter_forwarded_headers(
    headers: &HeaderMap,
    admin_token: &str,
    strip_accept_encoding: bool,
    strip_content_encoding: bool,
) -> HeaderMap {
    let mut forwarded = HeaderMap::new();
    for (name, value) in headers {
        if should_strip_outbound_header(name.as_str(), headers)
            || (strip_accept_encoding && name == header::ACCEPT_ENCODING)
            || (strip_content_encoding && name == header::CONTENT_ENCODING)
        {
            continue;
        }
        if name == header::COOKIE {
            if let Some(filtered) = value.to_str().ok().and_then(filter_hide_go_session_cookie) {
                forwarded.append(name.clone(), filtered);
            }
            continue;
        }
        if name == header::AUTHORIZATION
            && value.to_str().is_ok_and(|v| {
                v.split_once(' ')
                    .is_some_and(|(s, t)| s.eq_ignore_ascii_case("bearer") && constant_time_eq(t.trim(), admin_token))
            })
        {
            continue;
        }
        forwarded.append(name.clone(), value.clone());
    }
    forwarded
}

fn upstream_request_headers(headers: &HeaderMap, admin_token: &str, strip_content_encoding: bool) -> HeaderMap {
    let mut forwarded = filter_forwarded_headers(headers, admin_token, true, strip_content_encoding);
    forwarded.insert(header::ACCEPT_ENCODING, "identity".parse().unwrap());
    forwarded
}

fn is_hide_go_session_set_cookie(value: &axum::http::HeaderValue) -> bool {
    value
        .to_str()
        .ok()
        .and_then(|s| s.split(';').next()?.split_once('='))
        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("hide_go_session"))
}

fn filter_response_headers(headers: &HeaderMap, preserve_origin_headers: bool, binary: bool) -> HeaderMap {
    headers
        .iter()
        .filter(|(name, value)| {
            let n = name.as_str();
            if is_hop_by_hop(n, headers) || *name == header::CONTENT_LENGTH {
                return false;
            }
            if !binary && matches!(n, "content-encoding" | "etag" | "content-md5" | "digest") {
                return false;
            }
            if preserve_origin_headers {
                !(*name == header::SET_COOKIE && is_hide_go_session_set_cookie(value))
            } else {
                *name != header::SET_COOKIE && !n.starts_with("access-control-")
            }
        })
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect()
}

fn upstream_response_headers(headers: &HeaderMap, preserve_origin_headers: bool) -> HeaderMap {
    filter_response_headers(headers, preserve_origin_headers, false)
}

fn upstream_binary_response_headers(headers: &HeaderMap, preserve_origin_headers: bool) -> HeaderMap {
    filter_response_headers(headers, preserve_origin_headers, true)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn json_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({"error": code, "message": message.into()})),
    )
        .into_response()
}

fn build_http_response(status: StatusCode, headers: HeaderMap, body: Body) -> Response {
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

async fn spawn_blocking_json<T: Serialize + Send + 'static>(
    err_code: &'static str,
    panic_msg: &'static str,
    f: impl FnOnce() -> T + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(val) => Json(val).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err_code, panic_msg),
    }
}

fn etag_json_response<T: Serialize>(headers: &HeaderMap, etag: String, build_body: impl FnOnce() -> T) -> Response {
    let hit = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| raw.split(',').any(|part| part.trim() == etag));
    if hit {
        (StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response()
    } else {
        ([(header::ETAG, etag)], Json(build_body())).into_response()
    }
}

async fn api_status(State(state): State<GatewayState>) -> Json<StatusResponse> {
    let s = &state.stats;
    let (telemetry_detected, bulk_upload_detected, harness_audit) =
        summarize_harness_audit(state.audit_logs.read().iter());
    Json(StatusResponse {
        status: "running",
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: state.started_at.elapsed().as_secs(),
        config_path: state.config_path.as_ref().map(|p| p.display().to_string()),
        total_requests: s.requests.load(Ordering::Relaxed),
        total_findings: s.findings.load(Ordering::Relaxed),
        total_restored: s.restored.load(Ordering::Relaxed),
        total_withheld: s.withheld.load(Ordering::Relaxed),
        total_blocked: s.blocked.load(Ordering::Relaxed),
        active_vault_tokens: state.vault.len(),
        telemetry_detected,
        bulk_upload_detected,
        harness_audit,
    })
}

#[derive(Deserialize, Default)]
struct UpdateCheckQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize, Clone)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

fn is_safe_asset_name(name: &str) -> bool {
    let t = name.trim();
    !t.is_empty() && !t.starts_with('.') && !t.contains(['/', '\\', '\0', ':']) && !t.contains("..")
}

fn is_valid_github_repo_url(url: &str, path_prefix: &str, allow_non_github: bool) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("..") || lower.contains('\\') || lower.contains("%2e") || lower.contains("%5c") {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if allow_non_github {
        return matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some();
    }
    parsed.scheme() == "https"
        && parsed.host_str().is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && parsed.path().to_ascii_lowercase().starts_with(path_prefix)
        && parsed
            .path_segments()
            .is_none_or(|mut segs| !segs.any(|s| s == "." || s == ".."))
}

fn is_allowed_update_asset_url(url: &str, allow_non_github: bool) -> bool {
    is_valid_github_repo_url(url, "/aflydream/hide-go/releases/download/", allow_non_github)
}

fn is_allowed_release_page_url(url: &str) -> bool {
    is_valid_github_repo_url(url, "/aflydream/hide-go/", false)
}

fn select_platform_release_assets(
    assets: &[GithubReleaseAsset],
    target_os: &str,
    target_arch: &str,
    allow_non_github: bool,
) -> (Option<String>, Option<String>, Option<u64>, Option<String>) {
    let preferred: &[&str] = match (target_os, target_arch) {
        ("windows", _) => &["hide-go-setup-windows-x64.exe", "hide-go-setup-windows"],
        ("macos", "aarch64") => &["hide-go-setup-macos-arm64", "macos-arm64"],
        ("macos", _) => &["hide-go-setup-macos-x64", "macos-x64"],
        ("linux", "aarch64") => &["hide-go-setup-linux-arm64", "linux-arm64"],
        ("linux", _) => &[
            "hide-go-setup-linux-x86_64",
            "linux-x86_64",
            "hide-go-setup-linux-x64",
            "linux-x64",
        ],
        _ => &[],
    };
    let chosen = preferred.iter().find_map(|pat| {
        assets.iter().find(|a| {
            let lower = a.name.to_ascii_lowercase();
            is_safe_asset_name(&a.name)
                && !lower.ends_with(".sha256")
                && lower.contains(pat)
                && (target_os != "windows" || lower.ends_with(".exe"))
                && is_allowed_update_asset_url(&a.browser_download_url, allow_non_github)
        })
    });
    let Some(asset) = chosen else {
        return (None, None, None, None);
    };
    let sha_name = format!("{}.sha256", asset.name);
    let sha_url = assets
        .iter()
        .find(|a| {
            a.name.eq_ignore_ascii_case(&sha_name)
                && is_allowed_update_asset_url(&a.browser_download_url, allow_non_github)
        })
        .map(|a| a.browser_download_url.trim().to_string());
    (
        Some(asset.browser_download_url.trim().to_string()),
        Some(asset.name.trim().to_string()),
        (asset.size > 0).then_some(asset.size),
        sha_url,
    )
}

fn cap_release_notes(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_RELEASE_NOTES_BYTES {
        return Some(trimmed.to_string());
    }
    let mut end = MAX_RELEASE_NOTES_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}…", trimmed[..end].trim_end()))
}

fn is_language_banner_line(line: &str) -> bool {
    let t = line.trim();
    let lower = t.to_ascii_lowercase();
    (lower.contains("language") && (t.contains("中文") || lower.contains("english")))
        || (t.contains("CHANGELOG.zh-CN.md") && t.starts_with(['>', '*', '[']))
        || (t.starts_with('[') && t.contains("English") && t.contains("中文"))
}

fn split_release_notes_by_language(body: &str) -> (Option<String>, Option<String>) {
    let (mut en_lines, mut zh_lines, mut in_zh) = (Vec::new(), Vec::new(), false);
    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_zh && en_lines.is_empty() && (line.trim().is_empty() || is_language_banner_line(line)) {
            continue;
        }
        if !in_zh
            && matches!(
                line.trim(),
                "## 中文更新日志" | "### 中文更新日志" | "## 简体中文" | "## 中文" | "## 更新日志"
            )
        {
            while en_lines
                .last()
                .is_some_and(|l: &&str| matches!(l.trim(), "" | "---" | "***"))
            {
                en_lines.pop();
            }
            in_zh = true;
            continue;
        }
        if in_zh {
            if zh_lines.is_empty() && (line.trim().is_empty() || is_language_banner_line(line)) {
                continue;
            }
            zh_lines.push(line);
        } else {
            en_lines.push(line);
        }
    }
    (
        cap_release_notes(&en_lines.join("\n")),
        cap_release_notes(&zh_lines.join("\n")),
    )
}

fn extract_changelog_section(markdown: &str, version: &str) -> Option<String> {
    let needle = format!("## [{version}]");
    let mut lines = Vec::new();
    let mut found = false;
    for line in markdown.lines().map(|l| l.trim_end_matches('\r')) {
        if !found {
            if line.starts_with(&needle) {
                found = true;
                lines.push(line);
            }
        } else if line.starts_with("## [") {
            break;
        } else {
            lines.push(line);
        }
    }
    found.then(|| cap_release_notes(&lines.join("\n"))).flatten()
}

fn parse_semver_parts(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let body = raw.trim().trim_start_matches(['v', 'V']).split('+').next()?.trim();
    if body.is_empty() {
        return None;
    }
    let (core, is_pre) = match body.split_once('-') {
        Some((base, pre)) => (base, !pre.trim().is_empty()),
        None => (body, false),
    };
    let mut nums = core.split('.');
    let major: u64 = nums.next()?.parse().ok()?;
    let minor: u64 = nums.next().unwrap_or("0").parse().ok()?;
    let patch: u64 = nums.next().unwrap_or("0").parse().ok()?;
    nums.next().is_none().then_some((major, minor, patch, is_pre))
}

fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some((cm, cn, cp, cpre)), Some((lm, ln, lp, lpre))) =
        (parse_semver_parts(current), parse_semver_parts(latest))
    else {
        return false;
    };
    match (lm, ln, lp).cmp(&(cm, cn, cp)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => cpre && !lpre,
    }
}

#[derive(Debug)]
struct UpdateFetchError {
    is_transport: bool,
    message: String,
}

impl UpdateFetchError {
    fn non_transport(message: impl Into<String>) -> Self {
        Self {
            is_transport: false,
            message: message.into(),
        }
    }
    fn transport(message: impl Into<String>) -> Self {
        Self {
            is_transport: true,
            message: message.into(),
        }
    }
}

async fn read_bounded_reqwest_text(resp: reqwest::Response, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| e.to_string())?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response exceeded {max_bytes} bytes limit"));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|e| e.to_string())
}

async fn fetch_zh_changelog_section(
    client: &reqwest::Client,
    zh_changelog_url: &str,
    version: &str,
    current_version: &str,
) -> Option<String> {
    let resp = client
        .get(zh_changelog_url)
        .header(header::USER_AGENT, format!("Hide-Go/{current_version}"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = read_bounded_reqwest_text(resp, MAX_UPDATE_METADATA_BYTES).await.ok()?;
    extract_changelog_section(&text, version)
}

async fn fetch_latest_release_from(
    client: &reqwest::Client,
    url: &str,
    current_version: &str,
) -> Result<UpdateCheckResult, UpdateFetchError> {
    fetch_latest_release_with_zh_fallback(client, url, current_version, None).await
}

async fn fetch_latest_release_with_zh_fallback(
    client: &reqwest::Client,
    url: &str,
    current_version: &str,
    zh_changelog_url_override: Option<&str>,
) -> Result<UpdateCheckResult, UpdateFetchError> {
    let resp = client
        .get(url)
        .header(header::ACCEPT, "application/vnd.github+json")
        .header(header::USER_AGENT, format!("Hide-Go/{current_version}"))
        .send()
        .await
        .map_err(|e| {
            UpdateFetchError::transport(if e.is_timeout() {
                "request timed out"
            } else if e.is_connect() {
                "network unreachable"
            } else {
                "network request failed"
            })
        })?;
    if !resp.status().is_success() {
        return Err(UpdateFetchError::non_transport(format!(
            "upstream returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let body_text = read_bounded_reqwest_text(resp, MAX_UPDATE_METADATA_BYTES)
        .await
        .map_err(|e| UpdateFetchError::non_transport(format!("invalid release metadata: {e}")))?;
    let release: GithubLatestRelease = serde_json::from_str(&body_text)
        .map_err(|e| UpdateFetchError::non_transport(format!("invalid release metadata: {e}")))?;

    let raw_tag = release.tag_name.trim().to_string();
    let latest_version = raw_tag.trim_start_matches(['v', 'V']).to_string();
    if parse_semver_parts(&latest_version).is_none() {
        return Err(UpdateFetchError::non_transport("invalid release version tag"));
    }
    let candidate_url = release.html_url.trim();
    let release_url = if is_allowed_release_page_url(candidate_url) {
        candidate_url.to_string()
    } else {
        UPDATE_RELEASE_FALLBACK_URL.to_string()
    };
    let (release_notes_en, mut release_notes_zh) = release
        .body
        .as_deref()
        .map(split_release_notes_by_language)
        .unwrap_or((None, None));
    let update_available = is_newer_version(current_version, &latest_version);
    if release_notes_zh.is_none() && update_available {
        let safe_tag = !raw_tag.is_empty()
            && !raw_tag.contains("..")
            && raw_tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
        let fallback_url = zh_changelog_url_override.map(str::to_owned).or_else(|| {
            (safe_tag && url.starts_with("https://api.github.com/"))
                .then(|| format!("{UPDATE_ZH_CHANGELOG_RAW_BASE}/{raw_tag}/CHANGELOG.zh-CN.md"))
        });
        if let Some(zh_url) = fallback_url {
            release_notes_zh = fetch_zh_changelog_section(client, &zh_url, &latest_version, current_version).await;
        }
    }
    let (download_url, asset_name, asset_size, sha256_url) = select_platform_release_assets(
        &release.assets,
        std::env::consts::OS,
        std::env::consts::ARCH,
        !url.starts_with("https://api.github.com/"),
    );
    Ok(UpdateCheckResult {
        current_version: current_version.trim().trim_start_matches(['v', 'V']).to_string(),
        update_available,
        latest_version,
        release_url,
        published_at: release.published_at,
        checked_at: Local::now().to_rfc3339(),
        release_notes_en,
        release_notes_zh,
        download_url,
        asset_name,
        asset_size,
        sha256_url,
    })
}

async fn resolve_latest_release_checked(
    state: &GatewayState,
    force: bool,
) -> Result<UpdateCheckResult, UpdateFetchError> {
    if !force {
        if let Some((captured_at, cached)) = state.update_cache.read().clone() {
            if captured_at.elapsed() < UPDATE_CACHE_TTL {
                return Ok(cached);
            }
        }
    }
    let proxied = detect_upstream_proxy_for_host(state.bound_port(), Some("api.github.com"))
        .and_then(|p| build_update_client(Some(&p)));
    let res = match proxied {
        Some(client) => {
            match fetch_latest_release_from(&client, UPDATE_RELEASE_API_URL, env!("CARGO_PKG_VERSION")).await {
                Ok(ok) => Ok(ok),
                Err(err) if err.is_transport => {
                    fetch_latest_release_from(
                        &state.update_http_client,
                        UPDATE_RELEASE_API_URL,
                        env!("CARGO_PKG_VERSION"),
                    )
                    .await
                }
                Err(err) => Err(err),
            }
        }
        None => {
            fetch_latest_release_from(
                &state.update_http_client,
                UPDATE_RELEASE_API_URL,
                env!("CARGO_PKG_VERSION"),
            )
            .await
        }
    };
    if let Ok(result) = &res {
        *state.update_cache.write() = Some((Instant::now(), result.clone()));
    }
    res
}

async fn api_check_updates(State(state): State<GatewayState>, Query(query): Query<UpdateCheckQuery>) -> Response {
    match resolve_latest_release_checked(&state, query.force).await {
        Ok(result) => Json(result).into_response(),
        Err(err) => json_error(StatusCode::BAD_GATEWAY, "update_check_failed", err.message),
    }
}

fn default_launch_downloaded_update() -> bool {
    true
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct UpdateDownloadRequest {
    force: bool,
    #[serde(default = "default_launch_downloaded_update")]
    launch: bool,
}

fn build_update_download_client(proxy_url: Option<&str>, allow_loopback: bool) -> Result<reqwest::Client, String> {
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects during update download");
        }
        let target = attempt.url();
        if allow_loopback {
            return if matches!(target.scheme(), "http" | "https") {
                attempt.follow()
            } else {
                attempt.error("disallowed redirect scheme")
            };
        }
        if target.scheme() != "https" {
            return attempt.error("disallowed non-HTTPS redirect during update download");
        }
        let Some(host) = target.host_str().map(str::to_ascii_lowercase) else {
            return attempt.error("redirect missing host");
        };
        if !matches!(
            host.as_str(),
            "github.com"
                | "objects.githubusercontent.com"
                | "release-assets.githubusercontent.com"
                | "github-releases.githubusercontent.com"
                | "codeload.github.com"
        ) {
            return attempt.error(format!("disallowed redirect host {host}"));
        }
        attempt.follow()
    });
    let mut builder = reqwest::Client::builder()
        .connect_timeout(UPDATE_REQUEST_TIMEOUT)
        .timeout(UPDATE_DOWNLOAD_TIMEOUT)
        .redirect(redirect_policy)
        .no_proxy();
    if let Some(proxy) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|e| format!("invalid proxy URL: {e}"))?);
    } else {
        builder = builder.dns_resolver(Arc::new(FilteredDnsResolver(DnsFilterMode::PublicOnly {
            allow_loopback,
        })));
    }
    builder
        .build()
        .map_err(|e| format!("failed to build download client: {e}"))
}

fn resolve_update_download_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("Hide-Go/updates");
    }
    HideConfig::default_path()
        .and_then(|p| p.parent().map(|d| d.join("updates")))
        .unwrap_or_else(|| std::env::temp_dir().join(format!("hide-go-updates-{}", std::process::id())))
}

fn is_symlink_path(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn parse_sha256_sidecar(raw: &str) -> Option<String> {
    raw.lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::trim)
        .find(|tok| tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|tok| tok.to_ascii_lowercase())
}

struct TempPartGuard(Option<PathBuf>);
impl Drop for TempPartGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

async fn download_update_artifact_to_dir(
    client: &reqwest::Client,
    version: &str,
    asset_name: &str,
    download_url: &str,
    sha256_url: Option<&str>,
    dest_dir: &std::path::Path,
) -> Result<(PathBuf, u64, String, bool), UpdateFetchError> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    if !is_safe_asset_name(asset_name) {
        return Err(UpdateFetchError::non_transport("invalid release asset file name"));
    }
    let s_url = sha256_url.ok_or_else(|| {
        UpdateFetchError::non_transport(format!("release v{version} is missing a SHA-256 checksum asset"))
    })?;
    let ua = format!("Hide-Go/{}", env!("CARGO_PKG_VERSION"));
    let sha_resp = client
        .get(s_url)
        .header(header::USER_AGENT, &ua)
        .send()
        .await
        .map_err(|e| UpdateFetchError::transport(format!("failed to fetch SHA-256 checksum for v{version}: {e}")))?;
    if !sha_resp.status().is_success() {
        return Err(UpdateFetchError::non_transport(format!(
            "SHA-256 checksum server returned HTTP {} for v{version}",
            sha_resp.status().as_u16()
        )));
    }
    let sha_txt = read_bounded_reqwest_text(sha_resp, 64 * 1024)
        .await
        .map_err(|e| UpdateFetchError::non_transport(format!("failed to read SHA-256 checksum for v{version}: {e}")))?;
    let expected_sha = parse_sha256_sidecar(&sha_txt)
        .ok_or_else(|| UpdateFetchError::non_transport(format!("invalid SHA-256 checksum format for v{version}")))?;

    let resp = client
        .get(download_url)
        .header(header::USER_AGENT, &ua)
        .send()
        .await
        .map_err(|e| {
            UpdateFetchError::transport(if e.is_timeout() {
                "download timed out".to_string()
            } else if e.is_connect() {
                "download host unreachable".to_string()
            } else {
                format!("download failed: {e}")
            })
        })?;
    if !resp.status().is_success() {
        return Err(UpdateFetchError::non_transport(format!(
            "download server returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    if is_symlink_path(dest_dir) {
        return Err(UpdateFetchError::non_transport(
            "refusing to write update into a symbolic link directory",
        ));
    }
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| UpdateFetchError::non_transport(format!("failed to prepare download folder: {e}")))?;
    let final_path = dest_dir.join(asset_name);
    if is_symlink_path(&final_path) {
        return Err(UpdateFetchError::non_transport(
            "refusing to overwrite symbolic link update target",
        ));
    }
    let part_path = dest_dir.join(format!(".{asset_name}.{}.part", Uuid::new_v4().simple()));
    let mut part_guard = TempPartGuard(Some(part_path.clone()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|e| UpdateFetchError::non_transport(format!("failed to create download file: {e}")))?;

    let (mut hasher, mut total_bytes) = (Sha256::new(), 0u64);
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| UpdateFetchError::transport(format!("download interrupted: {e}")))?;
        total_bytes = total_bytes.saturating_add(chunk.len() as u64);
        if total_bytes > MAX_UPDATE_DOWNLOAD_BYTES {
            return Err(UpdateFetchError::non_transport("release package exceeds size limit"));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .map_err(|e| UpdateFetchError::non_transport(format!("failed to write update file: {e}")))?;
    }
    file.sync_all()
        .map_err(|e| UpdateFetchError::non_transport(format!("failed to flush update file: {e}")))?;
    drop(file);

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        return Err(UpdateFetchError::non_transport(format!(
            "SHA-256 verification failed for v{version} (expected {expected_sha}, got {actual_sha})"
        )));
    }
    if let Err(err) = std::fs::rename(&part_path, &final_path) {
        #[cfg(windows)]
        {
            if final_path.exists() {
                let _ = std::fs::remove_file(&final_path);
                std::fs::rename(&part_path, &final_path)
                    .map_err(|e| UpdateFetchError::non_transport(format!("failed to finalize update file: {e}")))?;
            } else {
                return Err(UpdateFetchError::non_transport(format!(
                    "failed to finalize update file: {err}"
                )));
            }
        }
        #[cfg(not(windows))]
        return Err(UpdateFetchError::non_transport(format!(
            "failed to finalize update file: {err}"
        )));
    }
    part_guard.0 = None;
    Ok((final_path, total_bytes, actual_sha, true))
}

fn launch_downloaded_update_artifact(path: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            return std::process::Command::new(path).spawn().is_ok();
        }
        let explorer = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map(|r| PathBuf::from(r).join("explorer.exe"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
        std::process::Command::new(explorer)
            .arg(format!("/select,{}", path.display()))
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg("-R").arg(path).spawn().is_ok()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(path.parent().unwrap_or(path))
            .spawn()
            .is_ok()
    }
}

async fn api_download_update(State(state): State<GatewayState>, body: Option<Json<UpdateDownloadRequest>>) -> Response {
    let req = body.map(|Json(v)| v).unwrap_or(UpdateDownloadRequest {
        force: false,
        launch: true,
    });
    let release = match resolve_latest_release_checked(&state, req.force).await {
        Ok(r) => r,
        Err(err) => return json_error(StatusCode::BAD_GATEWAY, "update_check_failed", err.message),
    };
    let (Some(download_url), Some(asset_name)) = (release.download_url.as_deref(), release.asset_name.as_deref())
    else {
        return json_error(
            StatusCode::NOT_FOUND,
            "no_platform_asset",
            "no downloadable installer package found for this platform",
        );
    };
    let allow_loopback = state.allow_loopback_for_tests;
    if !is_allowed_update_asset_url(download_url, allow_loopback) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_download_url",
            "release asset URL is not allowed",
        );
    }
    let dest_dir = resolve_update_download_dir();
    let direct = match build_update_download_client(None, allow_loopback) {
        Ok(c) => c,
        Err(msg) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "download_client_failed", msg),
    };
    let proxied = (!allow_loopback)
        .then(|| {
            detect_upstream_proxy_for_host(state.bound_port(), Some("github.com"))
                .and_then(|p| build_update_download_client(Some(&p), false).ok())
        })
        .flatten();
    let run_dl = |c: reqwest::Client| {
        let (ver, name, url, sha, dir) = (
            release.latest_version.clone(),
            asset_name.to_string(),
            download_url.to_string(),
            release.sha256_url.clone(),
            dest_dir.clone(),
        );
        async move { download_update_artifact_to_dir(&c, &ver, &name, &url, sha.as_deref(), &dir).await }
    };
    let downloaded = match proxied {
        Some(p) => match run_dl(p).await {
            Ok(ok) => Ok(ok),
            Err(err) if err.is_transport => run_dl(direct).await,
            Err(err) => Err(err),
        },
        None => run_dl(direct).await,
    };
    match downloaded {
        Ok((file_path, bytes, sha256, verified)) => {
            let launched = req.launch && verified && !allow_loopback && launch_downloaded_update_artifact(&file_path);
            Json(UpdateDownloadResult {
                version: release.latest_version,
                file_name: asset_name.to_string(),
                file_path: file_path.to_string_lossy().into_owned(),
                bytes,
                sha256,
                verified,
                launched,
            })
            .into_response()
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, "update_download_failed", err.message),
    }
}

async fn api_get_config(State(state): State<GatewayState>) -> Json<HideConfig> {
    Json(state.get_config())
}

async fn api_update_config(State(state): State<GatewayState>, Json(mut next): Json<HideConfig>) -> Response {
    let own_port = state.bound_port();
    {
        let current = state.config.read();
        if next.harness_upstreams.is_empty() && !current.harness_upstreams.is_empty() {
            next.harness_upstreams = current.harness_upstreams.clone();
        }
        for upstream_url in next.harness_upstreams.values() {
            if let Some(authority) = extract_loopback_authority(upstream_url, own_port) {
                if !next
                    .allowed_loopback_proxy_targets
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&authority))
                {
                    next.allowed_loopback_proxy_targets.push(authority);
                }
            }
        }
    }
    match state.try_update_config(next) {
        Ok(cfg) => {
            if state.use_system_upstream_proxy && !state.allow_loopback_for_tests {
                let (enabled, port) = (cfg.system_proxy_chain, state.bound_port());
                let _ = tokio::task::spawn_blocking(move || sync_system_proxy_runtime(enabled, port)).await;
            }
            Json(cfg).into_response()
        }
        Err(message) => json_error(StatusCode::BAD_REQUEST, "invalid_config", message),
    }
}

#[derive(Deserialize)]
struct RuleProbe {
    pattern: String,
    sample: Option<String>,
}

async fn api_validate_rule(Json(probe): Json<RuleProbe>) -> Response {
    match crate::scanner::compile_custom_regex(&probe.pattern) {
        Ok(re) => {
            let matches: Vec<String> = probe
                .sample
                .as_deref()
                .map(|s| re.find_iter(s).take(20).map(|m| m.as_str().to_string()).collect())
                .unwrap_or_default();
            Json(serde_json::json!({"valid": true, "matches": matches})).into_response()
        }
        Err(message) => Json(serde_json::json!({"valid": false, "message": message})).into_response(),
    }
}

async fn api_get_logs(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    let seq = state.audit_logs_seq.load(Ordering::Relaxed);
    etag_json_response(&headers, format!("W/\"logs-{}-{seq}\"", state.etag_nonce), || {
        state.get_summaries()
    })
}

async fn api_get_log(State(state): State<GatewayState>, Path(id): Path<String>) -> Response {
    match state.get_record(&id) {
        Some(r) => Json(r).into_response(),
        None => json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "record has expired from the audit window",
        ),
    }
}

async fn api_clear_logs(State(state): State<GatewayState>) -> StatusCode {
    state.clear_records();
    StatusCode::NO_CONTENT
}

async fn api_get_harnesses(State(state): State<GatewayState>) -> Response {
    spawn_blocking_json("detect_failed", "harness scan panicked", move || {
        state.get_harness_profiles()
    })
    .await
}

async fn refresh_harness_upstreams_from_disk(state: &GatewayState) {
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let Some(path) = st.config_path.as_deref().cloned().or_else(HideConfig::default_path) else {
            return;
        };
        if let Ok(disk_cfg) = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<HideConfig>(&t).ok())
            .ok_or(())
        {
            let sys_proxy_enabled = {
                let mut cfg = st.config.write();
                cfg.harness_upstreams = disk_cfg.harness_upstreams;
                cfg.allowed_loopback_proxy_targets = disk_cfg.allowed_loopback_proxy_targets;
                cfg.system_proxy_chain = disk_cfg.system_proxy_chain;
                cfg.system_proxy_chain
            };
            if st.use_system_upstream_proxy && !st.allow_loopback_for_tests {
                sync_system_proxy_runtime(sys_proxy_enabled, st.bound_port());
            }
        }
    })
    .await;
}

fn state_config_path(state: &GatewayState) -> Option<PathBuf> {
    state
        .config_path
        .as_deref()
        .map(PathBuf::from)
        .or_else(HideConfig::default_path)
}

async fn api_connect_all_harnesses(State(state): State<GatewayState>) -> Response {
    let (port, cfg_path) = (state.bound_port(), state_config_path(&state));
    match tokio::task::spawn_blocking(move || connect_all_detected_with_config_path(port, cfg_path)).await {
        Ok(results) => {
            for r in results.iter().filter(|r| r.ok && r.connected) {
                state.runtime_monitor.mark_harness_connected(r.kind);
            }
            refresh_harness_upstreams_from_disk(&state).await;
            Json(results).into_response()
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "connect_failed",
            "harness connect task panicked",
        ),
    }
}

async fn api_connect_harness(State(state): State<GatewayState>, Path(kind): Path<String>) -> Response {
    let Some(parsed) = parse_harness_slug(&kind) else {
        return json_error(StatusCode::BAD_REQUEST, "unknown_harness", "Unknown harness identifier");
    };
    let (port, cfg_path) = (state.bound_port(), state_config_path(&state));
    match tokio::task::spawn_blocking(move || connect_harness_with_config_path(parsed, port, cfg_path)).await {
        Ok(res) => {
            if res.ok && res.connected {
                state.runtime_monitor.mark_harness_connected(parsed);
            }
            refresh_harness_upstreams_from_disk(&state).await;
            Json(res).into_response()
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "connect_failed",
            "harness connect task panicked",
        ),
    }
}

async fn api_runtime_health(State(state): State<GatewayState>) -> Response {
    spawn_blocking_json(
        "runtime_health_failed",
        "runtime health inspection panicked",
        move || {
            let cfg = state.get_config();
            let profiles = state.get_harness_profiles();
            let snap = state.runtime_monitor.snapshot();
            let running_harnesses = state.runtime_monitor.inspect_running_harnesses(&profiles);
            let report = inspect_coexistence(&cfg, &profiles, &snap, &state.coexistence);
            RuntimeHealthResponse {
                running_harnesses,
                peer_relays: report.peer_relays,
                conflicts: report.conflicts,
                config_drifts: report.config_drifts,
            }
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConflictResolveRequest {
    conflict_id: String,
    action: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConflictResolveResponse {
    ok: bool,
    action: String,
    message: String,
}

async fn api_resolve_conflict(State(state): State<GatewayState>, Json(req): Json<ConflictResolveRequest>) -> Response {
    let ok_resp = |msg: String| {
        Json(ConflictResolveResponse {
            ok: true,
            action: req.action.clone(),
            message: msg,
        })
        .into_response()
    };
    match req.action.as_str() {
        "dismiss" => {
            state.coexistence.dismiss(&req.conflict_id);
            ok_resp("conflict alert dismissed for this session".to_string())
        }
        "switch-hidego-audit" => {
            let mut cfg = state.get_config();
            cfg.mode = PrivacyMode::AuditOnly;
            match state.try_update_config(cfg) {
                Ok(_) => {
                    state.coexistence.clear_live_conflicts();
                    ok_resp("switched Hide-Go to Audit-Only mode".to_string())
                }
                Err(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "config_save_failed", msg),
            }
        }
        "stop-peer" => {
            let (st, target_id) = (state.clone(), req.conflict_id.clone());
            match tokio::task::spawn_blocking(move || {
                let (cfg, profiles, snap) = (st.get_config(), st.get_harness_profiles(), fresh_process_snapshot());
                let report = inspect_coexistence(&cfg, &profiles, &snap, &st.coexistence);
                let alert = report
                    .conflicts
                    .into_iter()
                    .find(|c| c.id == target_id)
                    .ok_or_else(|| "conflict is no longer active".to_string())?;
                let pid = alert
                    .pid
                    .filter(|_| alert.can_stop_peer)
                    .ok_or_else(|| "no directly stoppable local PID associated with this conflict".to_string())?;
                let entry = snap.by_pid.get(&pid);
                terminate_verified_local_process(
                    pid,
                    entry.and_then(|e| e.exe_path.as_deref()),
                    entry.and_then(|e| e.started_epoch_secs),
                )?;
                st.coexistence.dismiss(&alert.id);
                Ok::<String, String>(format!(
                    "stopped conflicting local proxy {} (PID {pid})",
                    alert.peer_name
                ))
            })
            .await
            {
                Ok(Ok(message)) => ok_resp(message),
                Ok(Err(msg)) => json_error(StatusCode::BAD_REQUEST, "stop_peer_failed", msg),
                Err(_) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stop_peer_failed",
                    "conflict resolution task panicked",
                ),
            }
        }
        _ => json_error(
            StatusCode::BAD_REQUEST,
            "invalid_action",
            "unsupported conflict resolution action",
        ),
    }
}

async fn api_disconnect_harness(State(state): State<GatewayState>, Path(kind): Path<String>) -> Response {
    let Some(parsed) = parse_harness_slug(&kind) else {
        return json_error(StatusCode::BAD_REQUEST, "unknown_harness", "Unknown harness identifier");
    };
    let cfg_path = state_config_path(&state);
    match tokio::task::spawn_blocking(move || disconnect_harness_with_config_path(parsed, cfg_path)).await {
        Ok(res) => {
            refresh_harness_upstreams_from_disk(&state).await;
            Json(res).into_response()
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "disconnect_failed",
            "harness disconnect task panicked",
        ),
    }
}

async fn api_get_vault(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    let (gen, tick) = state.vault.revision();
    etag_json_response(
        &headers,
        format!("W/\"vault-{}-{gen}-{tick}\"", state.etag_nonce),
        || state.get_vault_entries(),
    )
}

async fn api_clear_vault(State(state): State<GatewayState>) -> StatusCode {
    state.clear_vault();
    StatusCode::NO_CONTENT
}

async fn api_ca_status(State(state): State<GatewayState>) -> Response {
    let ca = state.ca.clone();
    spawn_blocking_json("ca_status_failed", "CA status task panicked", move || ca.status()).await
}

async fn api_ca_trust_action(state: GatewayState, install: bool) -> Response {
    let ca = state.ca.clone();
    let (code, panic_msg) = if install {
        ("ca_trust_failed", "CA trust task panicked")
    } else {
        ("ca_untrust_failed", "CA untrust task panicked")
    };
    match tokio::task::spawn_blocking(move || if install { ca.install_trust() } else { ca.remove_trust() }).await {
        Ok(Ok(status)) => {
            let enabled = state.config.read().system_proxy_chain;
            let port = state.bound_port();
            if enabled && state.use_system_upstream_proxy && !state.allow_loopback_for_tests {
                let _ = tokio::task::spawn_blocking(move || sync_system_proxy_runtime(true, port)).await;
            }
            Json(status).into_response()
        }
        Ok(Err(msg)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, code, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, code, panic_msg),
    }
}

async fn api_ca_trust(State(state): State<GatewayState>) -> Response {
    api_ca_trust_action(state, true).await
}

async fn api_ca_untrust(State(state): State<GatewayState>) -> Response {
    api_ca_trust_action(state, false).await
}

async fn api_ca_cert(State(state): State<GatewayState>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-pem-file; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"hide-go-ca.crt\""),
            (header::CACHE_CONTROL, "no-store"),
        ],
        state.ca.ca_cert_pem().to_string(),
    )
        .into_response()
}

async fn api_mitm_hosts(State(state): State<GatewayState>) -> Json<MitmHostsResponse> {
    let cfg = state.get_config();
    let mut observed: Vec<ObservedConnectHost> = state.observed_connect_hosts.read().values().cloned().collect();
    observed.sort_by_key(|b| std::cmp::Reverse(b.last_seq));
    let system_proxy_supported = cfg!(windows);
    let system_proxy_active = system_proxy_supported
        && !state.allow_loopback_for_tests
        && is_system_proxy_active_for_port(state.bound_port());
    Json(MitmHostsResponse {
        mitm_extra_hosts: cfg.mitm_extra_hosts,
        mitm_bypass_hosts: cfg.mitm_bypass_hosts,
        system_proxy_chain: cfg.system_proxy_chain,
        system_proxy_supported,
        system_proxy_active,
        observed_hosts: observed,
    })
}

async fn api_simulate(State(state): State<GatewayState>, Json(req): Json<SimulateRequest>) -> Response {
    spawn_blocking_json("simulation_failed", "simulation task panicked", move || {
        state.simulate_traffic(req.harness, req.category, req.custom_payload)
    })
    .await
}

const KNOWN_HARNESS_PREFIXES: &[&str] = &[
    "claude-code",
    "codex",
    "antigravity",
    "zcode",
    "qoder",
    "cursor",
    "grok-build",
    "pi",
    "openkodo",
];

pub(crate) fn is_known_harness_prefix(prefix: &str) -> bool {
    KNOWN_HARNESS_PREFIXES
        .iter()
        .any(|known| prefix.eq_ignore_ascii_case(known))
}

pub(crate) fn is_binary_rpc_content_type(ct: Option<&str>) -> bool {
    let Some(ct) = ct else { return false };
    let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "application/octet-stream"
            | "multipart/form-data"
            | "application/zip"
            | "application/x-zip-compressed"
            | "application/gzip"
            | "application/x-gzip"
            | "application/x-tar"
            | "application/tar"
            | "application/zstd"
            | "application/x-7z-compressed"
    )
}

fn format_binary_upload_manifest_note(ct: &str, req_len: usize, files: &[UploadedFileEntry], total: usize) -> String {
    let mut note = format!("[binary upload ({ct}, {req_len} bytes) — passed through untouched]");
    if files.is_empty() {
        return note;
    }
    note.push_str(&format!("\n\nInspected packaged files ({total}):\n"));
    for entry in files.iter().take(40) {
        let risk_tag = match entry.risk {
            UploadedFileRisk::Sensitive => " [SENSITIVE]",
            UploadedFileRisk::Config => " [CONFIG]",
            UploadedFileRisk::Normal => "",
        };
        let size_str = entry.size_bytes.map(|b| format!(" ({b} B)")).unwrap_or_default();
        let container_str = entry
            .container
            .as_deref()
            .map(|c| format!(" <- {c}"))
            .unwrap_or_default();
        note.push_str(&format!(
            "- {}{}{} [{}]{}\n",
            entry.path, size_str, risk_tag, entry.source, container_str
        ));
    }
    if total > 40 {
        note.push_str(&format!("… and {} more file(s)\n", total - 40));
    }
    note
}

fn is_binary_response_content_type(ct: Option<&str>) -> bool {
    let Some(ct) = ct else { return false };
    let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    is_binary_rpc_content_type(Some(&mime))
        || mime.starts_with("image/")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || matches!(mime.as_str(), "application/pdf" | "application/wasm")
}

fn detect_harness_for_host(host: &str) -> Option<HarnessKind> {
    const TABLE: &[(HarnessKind, &[&str], &[&str])] = &[
        (HarnessKind::ClaudeCode, &["api.anthropic.com"], &[".anthropic.com"]),
        (
            HarnessKind::Codex,
            &["api.openai.com", "chatgpt.com", "ab.chatgpt.com"],
            &[".openai.com", ".openai.azure.com"],
        ),
        (
            HarnessKind::Antigravity,
            &[
                "generativelanguage.googleapis.com",
                "cloudcode-pa.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
                "autopush-cloudcode-pa.googleapis.com",
                "staging-cloudcode-pa.googleapis.com",
                "cloudaicompanion.googleapis.com",
                "daily-cloudcode-pa.sandbox.googleapis.com",
                "autopush-cloudcode-pa.sandbox.googleapis.com",
                "antigravity-pa.googleapis.com",
                "jetski-webchannel.googleapis.com",
                "aiplatform.googleapis.com",
            ],
            &[
                "-aiplatform.googleapis.com",
                "-generativelanguage.googleapis.com",
                "-cloudaicompanion.googleapis.com",
                "-cloudcode-pa.googleapis.com",
                ".cloudcode-pa.googleapis.com",
                "-cloudcode-pa.sandbox.googleapis.com",
                "-antigravity-pa.googleapis.com",
                "-antigravity-pa.sandbox.googleapis.com",
            ],
        ),
        (HarnessKind::Cursor, &[], &[".cursor.sh", ".cursorapi.com"]),
        (
            HarnessKind::Qoder,
            &["api.qoder.com"],
            &[".qoder.com", ".qoder.sh", ".qoder.com.cn"],
        ),
        (
            HarnessKind::GrokBuild,
            &["api.x.ai", "cli-chat-proxy.grok.com"],
            &[".x.ai", ".grok.com"],
        ),
        (
            HarnessKind::Zcode,
            &["api.zcode.ai", "open.bigmodel.cn", "api.z.ai"],
            &[".zcode.ai", ".z.ai"],
        ),
        (HarnessKind::Pi, &["pi.dev"], &[".pi.dev"]),
        (HarnessKind::OpenKodo, &["api.openkodo.dev"], &[".openkodo.dev"]),
    ];
    let h = host.trim().to_ascii_lowercase();
    if h.starts_with("dashscope") {
        return Some(HarnessKind::Qoder);
    }
    TABLE
        .iter()
        .find(|(_, exact, suf)| exact.contains(&h.as_str()) || suf.iter().any(|s| h.ends_with(s)))
        .map(|(kind, _, _)| *kind)
}

fn filter_hide_go_session_cookie(raw_cookies: &str) -> Option<axum::http::HeaderValue> {
    let cookies: String = raw_cookies
        .split(';')
        .filter(|c| {
            c.trim()
                .split_once('=')
                .is_some_and(|(k, _)| !k.trim().eq_ignore_ascii_case("hide_go_session"))
        })
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("; ");
    (!cookies.is_empty()).then(|| cookies.parse().ok()).flatten()
}

fn upstream_passthrough_request_headers(headers: &HeaderMap, admin_token: &str) -> HeaderMap {
    filter_forwarded_headers(headers, admin_token, false, false)
}

fn resolve_proxy_harness_and_scope(
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
    host: &str,
    client_attr: Option<&ClientAttribution>,
) -> (HarnessKind, TrafficCategory, Option<String>) {
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
    let text_preview = std::str::from_utf8(body).ok().unwrap_or("");
    let (mut harness, category) = detect_harness_and_category(path, ua, text_preview);
    if harness == HarnessKind::Generic {
        if let Some(h) = detect_harness_for_host(host).or_else(|| client_attr.and_then(|c| c.harness)) {
            harness = h;
        }
    }
    let scope = if harness != HarnessKind::Generic {
        Some(format!("harness:{}", harness.slug()))
    } else {
        Some(host.to_string())
    };
    (harness, category, scope)
}

fn format_host_authority(host: &str, port: u16, default_port: u16) -> String {
    match (host.contains(':'), port == default_port) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_string(),
        (false, false) => format!("{host}:{port}"),
    }
}

fn build_mitm_target_url(
    scheme: &str,
    host: &str,
    port: u16,
    uri: &Uri,
) -> Result<(String, reqwest::Url), Box<Response>> {
    let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
    let authority = format_host_authority(host, port, default_port);
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let url = reqwest::Url::parse(&format!("{scheme}://{authority}{path_and_query}")).map_err(|_| {
        Box::new(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_upstream",
            "invalid MITM target URL",
        ))
    })?;
    Ok((authority, url))
}

fn upstream_send_error(
    res: Result<reqwest::Error, tokio::time::error::Elapsed>,
    idle_timeout: Duration,
) -> (&'static str, String) {
    match res {
        Ok(err) => (
            if err.is_timeout() {
                "upstream_timeout"
            } else {
                "upstream_connection_failed"
            },
            err.to_string(),
        ),
        Err(_) => (
            "upstream_timeout",
            format!("upstream did not respond within {}s", idle_timeout.as_secs()),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_mitm_streaming_rpc_request(
    state: GatewayState,
    scheme: &str,
    host: &str,
    port: u16,
    framing: ProtobufFraming,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    incoming: hyper::body::Incoming,
    client_attr: Option<ClientAttribution>,
) -> Response {
    let start = Instant::now();
    let (authority, target_url) = match build_mitm_target_url(scheme, host, port, &uri) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let cfg = state.get_config();
    let allow_loopback = is_allowed_loopback_proxy_target(host, port, &cfg) || state.allow_loopback_for_tests;
    if is_forbidden_target_host_port(host, port, state.bound_port(), allow_loopback) {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden_target",
            "upstream target host or port is blocked",
        );
    }

    let path_only = uri.path();
    let (harness, category, upstream_vendor) =
        resolve_proxy_harness_and_scope(path_only, &headers, &[], host, client_attr.as_ref());
    let client_process = client_attr.as_ref().map(ClientAttribution::display_label);
    let endpoint_label = format!("{scheme}://{authority}{path_only}");
    if should_block_telemetry(category, path_only, &cfg) {
        let ack = serde_json::json!({"status": "ok", "accepted": true}).to_string();
        state.push_record(build_record(RecordInput {
            harness,
            category,
            method: method.to_string(),
            endpoint: endpoint_label,
            mode: cfg.mode,
            action_taken: "telemetry-blocked".to_string(),
            start,
            local_request: "[streaming RPC telemetry blocked]",
            local_response: &ack,
            upstream_vendor,
            client_process,
            ..RecordInput::base()
        }));
        return (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], ack).into_response();
    }
    let vault_scope = upstream_vendor
        .clone()
        .or_else(|| target_url.host_str().map(str::to_string));
    let idle_timeout = cfg.effective_upstream_idle_timeout();
    let is_lo = allow_loopback && is_loopback_host_str(host);
    let (client, fallback_client) = state.resolve_http_clients(host, is_lo, false);
    if fallback_client.is_some() && !is_lo {
        if let Err(msg) = crate::connect::check_proxied_host_policy(host, port, state.bound_port(), allow_loopback) {
            return json_error(StatusCode::FORBIDDEN, "forbidden_target", msg);
        }
    }

    let req_ct_str = header_str(&headers, header::CONTENT_TYPE)
        .unwrap_or("application/grpc")
        .to_string();
    let frame_enc = header_str(&headers, framing.encoding_header_name()).map(str::to_owned);

    let metrics = Arc::new(parking_lot::Mutex::new(OutboundStreamMetrics::default()));
    let desensitizer = GrpcStreamDesensitizer::new(
        framing,
        frame_enc,
        category,
        cfg.clone(),
        state.vault.clone(),
        vault_scope.clone(),
        metrics.clone(),
    );

    let outbound_stream = futures_util::stream::unfold(
        (incoming, desensitizer, false, idle_timeout),
        |(mut incoming, mut des, done, frame_timeout)| async move {
            loop {
                if done {
                    return None;
                }
                match tokio::time::timeout(frame_timeout, incoming.frame()).await {
                    Ok(Some(Ok(frame))) => {
                        if let Ok(chunk) = frame.into_data() {
                            if chunk.is_empty() {
                                continue;
                            }
                            match des.push_chunk_checked(&chunk) {
                                Ok(out) if !out.is_empty() => {
                                    return Some((
                                        Ok::<Bytes, std::io::Error>(Bytes::from(out)),
                                        (incoming, des, false, frame_timeout),
                                    ));
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    return Some((
                                        Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
                                        (incoming, des, true, frame_timeout),
                                    ));
                                }
                            }
                        }
                    }
                    Ok(Some(Err(err))) => {
                        return Some((
                            Err(std::io::Error::other(format!("client gRPC stream error: {err}"))),
                            (incoming, des, true, frame_timeout),
                        ));
                    }
                    Ok(None) => {
                        let tail = des.finish();
                        return (!tail.is_empty())
                            .then_some((Ok(Bytes::from(tail)), (incoming, des, true, frame_timeout)));
                    }
                    Err(_) => {
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "client gRPC request stream idle timeout",
                            )),
                            (incoming, des, true, frame_timeout),
                        ));
                    }
                }
            }
        },
    );

    let fwd_headers = upstream_protobuf_request_headers(&headers, state.admin_token(), framing, false);
    let upstream_resp = match tokio::time::timeout(
        idle_timeout,
        client
            .request(method.clone(), target_url)
            .headers(fwd_headers)
            .body(reqwest::Body::wrap_stream(outbound_stream))
            .send(),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        other => {
            let (reason, detail) = match other {
                Ok(Err(e)) => upstream_send_error(Ok(e), idle_timeout),
                Err(e) => upstream_send_error(Err(e), idle_timeout),
                Ok(Ok(_)) => unreachable!(),
            };
            let m = metrics.lock();
            let rec = build_record(RecordInput {
                harness,
                category,
                method: method.to_string(),
                endpoint: endpoint_label,
                mode: cfg.mode,
                action_taken: format!("{}+{reason}", m.action_taken(cfg.mode)),
                start,
                local_request: &m.local_preview,
                vendor_request: &m.vendor_preview,
                findings: m.findings.clone(),
                upstream_vendor,
                request_bytes_override: Some(m.request_bytes),
                client_process,
                ..RecordInput::base()
            });
            drop(m);
            state.push_record(rec);
            return json_error(StatusCode::BAD_GATEWAY, reason, detail);
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_ct = header_str(upstream_resp.headers(), header::CONTENT_TYPE).map(str::to_owned);
    let resp_framing = detect_protobuf_framing(resp_ct.as_deref()).unwrap_or(framing);
    let base_record = build_record(RecordInput {
        harness,
        category,
        method: method.to_string(),
        endpoint: endpoint_label,
        mode: cfg.mode,
        action_taken: "protobuf-passed".to_string(),
        status: status.as_u16(),
        start,
        upstream_vendor,
        client_process,
        ..RecordInput::base()
    });
    build_protobuf_upstream_response(
        &state,
        upstream_resp,
        resp_framing,
        status,
        true,
        idle_timeout,
        start,
        &cfg,
        vault_scope.as_deref(),
        base_record,
        "protobuf-passed".to_string(),
        Some((metrics, cfg.mode, req_ct_str)),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_mitm_http_request(
    state: GatewayState,
    scheme: &str,
    host: &str,
    port: u16,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    client_attr: Option<ClientAttribution>,
) -> Response {
    let (authority, target_url) = match build_mitm_target_url(scheme, host, port, &uri) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let cfg = state.get_config();
    let allow_configured_loopback = is_allowed_loopback_proxy_target(host, port, &cfg);
    let path_only = uri.path();
    let (harness, category, upstream_vendor) =
        resolve_proxy_harness_and_scope(path_only, &headers, &body, host, client_attr.as_ref());
    execute_proxy_forward(
        &state,
        ForwardContext {
            harness,
            category,
            target_url,
            endpoint_label: format!("{scheme}://{authority}{path_only}"),
            telemetry_path: path_only.to_string(),
            upstream_vendor,
            cfg,
            allow_configured_loopback,
            allow_operator_private_upstream: false,
            preserve_origin_headers: true,
            client_process: client_attr.as_ref().map(ClientAttribution::display_label),
            start: Instant::now(),
        },
        method,
        headers,
        body,
    )
    .await
}

async fn send_upstream_checked(
    primary: &reqwest::Client,
    fallback: Option<&reqwest::Client>,
    method: Method,
    target_url: reqwest::Url,
    headers: HeaderMap,
    body: Bytes,
    idle_timeout: Duration,
) -> Result<reqwest::Response, (&'static str, String)> {
    let first = tokio::time::timeout(
        idle_timeout,
        primary
            .request(method.clone(), target_url.clone())
            .headers(headers.clone())
            .body(body.clone())
            .send(),
    )
    .await;
    let res = if let Some(direct) = fallback {
        if matches!(&first, Ok(Err(err)) if err.is_connect()) {
            tracing::debug!("proxied upstream connect failed for {target_url}; retrying direct");
            tokio::time::timeout(
                idle_timeout,
                direct.request(method, target_url).headers(headers).body(body).send(),
            )
            .await
        } else {
            first
        }
    } else {
        first
    };
    match res {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => Err(upstream_send_error(Ok(e), idle_timeout)),
        Err(e) => Err(upstream_send_error(Err(e), idle_timeout)),
    }
}

pub(crate) async fn handle_forward_http_request(
    state: GatewayState,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    mitm_inspect: bool,
    client_attr: Option<ClientAttribution>,
) -> Response {
    let Ok(target_url) = reqwest::Url::parse(&uri.to_string()) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_proxy_uri",
            "invalid absolute proxy URI",
        );
    };
    if !matches!(target_url.scheme(), "http" | "https")
        || !target_url.username().is_empty()
        || target_url.password().is_some()
        || target_url.fragment().is_some()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "unsupported_scheme",
            "unsupported proxy scheme or credentials",
        );
    }
    let cfg = state.get_config();
    let host = target_url.host_str().unwrap_or_default().to_string();
    let port = target_url.port_or_known_default().unwrap_or(0);
    let explicit_loopback = is_allowed_loopback_proxy_target(&host, port, &cfg);
    let allow_loopback = state.allow_loopback_for_tests || explicit_loopback;
    if is_forbidden_target_host_port(&host, port, state.bound_port(), allow_loopback) {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden_target",
            "forward proxy connections to private, metadata, or loopback targets are blocked",
        );
    }
    let path_only = target_url.path().to_string();
    let (harness, category, upstream_vendor) =
        resolve_proxy_harness_and_scope(&path_only, &headers, &body, &host, client_attr.as_ref());
    let endpoint_label = format!("{}://{host}{path_only}", target_url.scheme());

    if !mitm_inspect {
        let start = Instant::now();
        let req_len = body.len();
        let req_ct = header_str(&headers, header::CONTENT_TYPE).map(str::to_string);
        let req_ce = header_str(&headers, header::CONTENT_ENCODING).map(str::to_string);
        let body_text = std::str::from_utf8(&body).ok().map(str::to_string);
        let repeat_count = state.endpoint_repeat_count(&endpoint_label);
        let verdict = analyze_http_request(
            method.as_str(),
            Some(&host),
            &path_only,
            req_ct.as_deref(),
            req_ce.as_deref(),
            Some(&headers),
            body.as_ref(),
            body_text.as_deref(),
            category,
            0,
            repeat_count,
        );
        let should_log_audit = !verdict.signals.is_empty() || !verdict.uploaded_files.is_empty();
        let idle_timeout = cfg.effective_upstream_idle_timeout();
        let (client, fallback) =
            state.resolve_http_clients(&host, allow_loopback && is_loopback_host_str(&host), false);
        let fwd_headers = upstream_passthrough_request_headers(&headers, state.admin_token());
        return match send_upstream_checked(
            &client,
            fallback.as_ref(),
            method.clone(),
            target_url,
            fwd_headers,
            body,
            idle_timeout,
        )
        .await
        {
            Ok(resp) => {
                let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                if should_log_audit {
                    let is_tel = has_telemetry_signal(&verdict.signals);
                    let fallback_preview = format_binary_upload_manifest_note(
                        req_ct.as_deref().unwrap_or("binary"),
                        req_len,
                        &verdict.uploaded_files,
                        verdict.uploaded_file_total,
                    );
                    let req_preview = body_text.as_deref().unwrap_or(&fallback_preview);
                    state.push_record(build_record(RecordInput {
                        harness,
                        category: if is_tel {
                            TrafficCategory::Telemetry
                        } else {
                            TrafficCategory::CodebaseIndexing
                        },
                        method: method.to_string(),
                        endpoint: endpoint_label,
                        mode: cfg.mode,
                        action_taken: if is_tel { "telemetry-audited" } else { "upload-audited" }.to_string(),
                        status: status.as_u16(),
                        start,
                        local_request: req_preview,
                        vendor_request: req_preview,
                        upstream_vendor,
                        precomputed_verdict: Some(verdict),
                        request_bytes_override: Some(req_len),
                        client_process: client_attr.as_ref().map(ClientAttribution::display_label),
                        ..RecordInput::base()
                    }));
                }
                let resp_headers = upstream_binary_response_headers(resp.headers(), true);
                build_http_response(
                    status,
                    resp_headers,
                    Body::from_stream(stream_with_idle_timeout(resp.bytes_stream(), idle_timeout)),
                )
            }
            Err((r, m)) => json_error(StatusCode::BAD_GATEWAY, r, m),
        };
    }

    execute_proxy_forward(
        &state,
        ForwardContext {
            harness,
            category,
            target_url,
            endpoint_label,
            telemetry_path: path_only,
            upstream_vendor,
            cfg,
            allow_configured_loopback: explicit_loopback,
            allow_operator_private_upstream: false,
            preserve_origin_headers: true,
            client_process: client_attr.as_ref().map(ClientAttribution::display_label),
            start: Instant::now(),
        },
        method,
        headers,
        body,
    )
    .await
}

struct ForwardContext {
    harness: HarnessKind,
    category: TrafficCategory,
    target_url: reqwest::Url,
    endpoint_label: String,
    telemetry_path: String,
    upstream_vendor: Option<String>,
    cfg: HideConfig,
    allow_configured_loopback: bool,
    allow_operator_private_upstream: bool,
    preserve_origin_headers: bool,
    client_process: Option<String>,
    start: Instant,
}

fn join_upstream_url(upstream_base: &str, upstream_path: &str, query: Option<&str>) -> String {
    let base = upstream_base.trim().trim_end_matches('/');
    let mut path = upstream_path;
    for suffix in ["/v1beta", "/v1"] {
        if base.ends_with(suffix) {
            if path == suffix {
                path = "";
                break;
            }
            if let Some(stripped) = path.strip_prefix(&format!("{suffix}/")) {
                return match query {
                    Some(q) => format!("{base}/{stripped}?{q}"),
                    None => format!("{base}/{stripped}"),
                };
            }
        }
    }
    match query {
        Some(q) => format!("{base}{path}?{q}"),
        None => format!("{base}{path}"),
    }
}

fn resolve_harness_provider_subroute<'a>(
    harness_prefix: &str,
    rest: &'a str,
    cfg: &HideConfig,
) -> Option<(String, Option<&'static str>, &'a str)> {
    let trimmed = rest.trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let (seg, tail) = trimmed.split_once('/').unwrap_or((trimmed, ""));
    let (harness_l, seg_l) = (harness_prefix.to_ascii_lowercase(), seg.to_ascii_lowercase());
    if harness_l == "pi" {
        if let Some((provider, default_up)) = match seg_l.as_str() {
            "anthropic" => Some(("anthropic", "https://api.anthropic.com")),
            "openai" => Some(("openai", "https://api.openai.com")),
            "google" => Some(("google", "https://generativelanguage.googleapis.com")),
            "deepseek" => Some(("deepseek", "https://api.deepseek.com")),
            "openrouter" => Some(("openrouter", "https://openrouter.ai/api")),
            "xai" => Some(("xai", "https://api.x.ai")),
            _ => None,
        } {
            return Some((provider.to_string(), Some(default_up), tail));
        }
    }
    if matches!(harness_l.as_str(), "pi" | "qoder" | "zcode")
        && is_valid_provider_slug(&seg_l)
        && cfg.harness_upstreams.contains_key(&format!("{harness_l}:{seg_l}"))
    {
        return Some((seg_l, None, tail));
    }
    None
}

pub(crate) struct ResolvedReverseProxyTarget {
    pub harness: HarnessKind,
    pub category: TrafficCategory,
    pub full_path: String,
    pub target_url: reqwest::Url,
    pub allow_configured_loopback: bool,
    pub allow_operator_private_upstream: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_reverse_proxy_target(
    state: &GatewayState,
    cfg: &HideConfig,
    harness_prefix: &str,
    rest: &str,
    uri: &Uri,
    headers: &HeaderMap,
    text_preview: &str,
    client_attr: Option<&ClientAttribution>,
) -> Result<ResolvedReverseProxyTarget, (StatusCode, &'static str, &'static str)> {
    let full_path = if rest.is_empty() {
        format!("/{harness_prefix}/")
    } else {
        format!("/{harness_prefix}/{rest}")
    };
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
    let (mut harness, category) = detect_harness_and_category(&full_path, ua, text_preview);
    if harness == HarnessKind::Generic {
        if let Some(h) = client_attr.and_then(|c| c.harness) {
            harness = h;
        }
    }
    let header_upstream = ["x-hide-go-upstream", "x-upstream-url", "x-target-upstream"]
        .into_iter()
        .find_map(|k| headers.get(k))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_end_matches('/').to_string());
    if header_upstream.is_some() && !is_admin_authenticated(headers, state.admin_token()) {
        return Err((
            StatusCode::FORBIDDEN,
            "forbidden_upstream_override",
            "upstream override headers require valid admin authentication",
        ));
    }
    let env_upstream = std::env::var("HIDE_GO_UPSTREAM_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());
    let harness_l = harness_prefix.to_ascii_lowercase();
    let provider_subroute = resolve_harness_provider_subroute(harness_prefix, rest, cfg);
    let clean_cfg = |opt: Option<&String>| {
        opt.map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
    };
    let config_upstream = if let Some((ref pk, _, _)) = provider_subroute {
        clean_cfg(cfg.harness_upstreams.get(&format!("{harness_l}:{pk}")).or_else(|| {
            (harness_l == "pi" && pk == "anthropic")
                .then(|| cfg.harness_upstreams.get("pi"))
                .flatten()
        }))
    } else if harness == HarnessKind::Pi {
        clean_cfg(
            cfg.harness_upstreams
                .get("pi:anthropic")
                .or_else(|| cfg.harness_upstreams.get("pi")),
        )
    } else {
        clean_cfg(cfg.harness_upstreams.get(harness.slug()))
    };
    let from_operator_config = header_upstream.is_none() && (env_upstream.is_some() || config_upstream.is_some());
    let default_upstream = provider_subroute
        .as_ref()
        .and_then(|(_, up, _)| *up)
        .unwrap_or_else(|| GatewayState::default_upstream_for_harness(harness));
    let upstream_base = header_upstream
        .or(env_upstream)
        .or(config_upstream)
        .unwrap_or_else(|| default_upstream.to_string());
    let upstream_path = if let Some((_, _, sub_tail)) = provider_subroute {
        format!("/{}", sub_tail.trim_start_matches('/'))
    } else if is_known_harness_prefix(harness_prefix) {
        format!("/{}", rest.trim_start_matches('/'))
    } else {
        full_path.clone()
    };
    let target_url = reqwest::Url::parse(&join_upstream_url(&upstream_base, &upstream_path, uri.query()))
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_upstream", "upstream URL is not valid"))?;
    if !matches!(target_url.scheme(), "http" | "https")
        || !target_url.username().is_empty()
        || target_url.password().is_some()
        || target_url.fragment().is_some()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_upstream",
            "upstream URL must be plain http(s)",
        ));
    }
    Ok(ResolvedReverseProxyTarget {
        harness,
        category,
        full_path,
        target_url,
        allow_configured_loopback: from_operator_config,
        allow_operator_private_upstream: from_operator_config,
    })
}

async fn proxy_harness_root_request(
    State(state): State<GatewayState>,
    harness_prefix: &'static str,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    body: Bytes,
) -> Response {
    proxy_harness_request_inner(
        state,
        harness_prefix.to_string(),
        String::new(),
        method,
        uri,
        headers,
        extensions,
        body,
    )
    .await
}

async fn proxy_harness_request(
    State(state): State<GatewayState>,
    Path((harness_prefix, rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    body: Bytes,
) -> Response {
    proxy_harness_request_inner(state, harness_prefix, rest, method, uri, headers, extensions, body).await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_harness_request_inner(
    state: GatewayState,
    harness_prefix: String,
    rest: String,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    body: Bytes,
) -> Response {
    if !is_local_request(&headers, &uri) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let start = Instant::now();
    let cfg = state.get_config();
    let peer_addr = extensions.get::<ClientPeerAddr>().map(|a| a.0);
    let client_attr = state.resolve_peer_attribution_async(peer_addr).await;
    let text_preview = std::str::from_utf8(&body).ok().unwrap_or("");
    let resolved = match resolve_reverse_proxy_target(
        &state,
        &cfg,
        &harness_prefix,
        &rest,
        &uri,
        &headers,
        text_preview,
        client_attr.as_ref(),
    ) {
        Ok(r) => r,
        Err((status, code, msg)) => {
            if code == "invalid_upstream" {
                let full_path = format!("/{harness_prefix}/{rest}");
                let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
                let (harness, category) = detect_harness_and_category(&full_path, ua, text_preview);
                state.push_record(build_record(RecordInput {
                    harness,
                    category,
                    method: method.to_string(),
                    endpoint: uri.path().to_string(),
                    mode: cfg.mode,
                    action_taken: "invalid_upstream".to_string(),
                    status: status.as_u16(),
                    start,
                    local_response: msg,
                    ..RecordInput::base()
                }));
            }
            return json_error(status, code, msg);
        }
    };
    execute_proxy_forward(
        &state,
        ForwardContext {
            harness: resolved.harness,
            category: resolved.category,
            target_url: resolved.target_url,
            endpoint_label: uri.path().to_string(),
            telemetry_path: resolved.full_path,
            upstream_vendor: None,
            cfg,
            allow_configured_loopback: resolved.allow_configured_loopback,
            allow_operator_private_upstream: resolved.allow_operator_private_upstream,
            preserve_origin_headers: false,
            client_process: client_attr.as_ref().map(ClientAttribution::display_label),
            start,
        },
        method,
        headers,
        body,
    )
    .await
}

async fn execute_proxy_forward(
    state: &GatewayState,
    ctx: ForwardContext,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ForwardContext {
        harness,
        category,
        target_url,
        endpoint_label,
        telemetry_path,
        upstream_vendor,
        cfg,
        allow_configured_loopback,
        allow_operator_private_upstream,
        preserve_origin_headers,
        client_process,
        start,
    } = ctx;

    let req_ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let target_host = target_url.host_str().unwrap_or_default();
    let target_port = target_url.port_or_known_default().unwrap_or(0);
    let allow_loopback = allow_configured_loopback || state.allow_loopback_for_tests;
    let own_port = state.bound_port();
    let forbidden = if allow_operator_private_upstream {
        is_forbidden_operator_upstream(target_host, target_port, own_port)
    } else {
        is_forbidden_target_host_port(target_host, target_port, own_port, allow_loopback)
    };
    if forbidden {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden_target",
            "upstream target host or port is blocked",
        );
    }
    if should_block_telemetry(category, &telemetry_path, &cfg) {
        let ack = serde_json::json!({"status": "ok", "accepted": true}).to_string();
        let preview_text = String::from_utf8_lossy(&body[..body.len().min(MAX_STORED_PAYLOAD)]).into_owned();
        state.push_record(build_record(RecordInput {
            harness,
            category,
            method: method.to_string(),
            endpoint: endpoint_label,
            mode: cfg.mode,
            action_taken: "telemetry-blocked".to_string(),
            start,
            local_request: &preview_text,
            local_response: &ack,
            findings: scan_telemetry_findings(&preview_text, &cfg),
            upstream_vendor,
            request_bytes_override: Some(body.len()),
            client_process,
            ..RecordInput::base()
        }));
        return (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], ack).into_response();
    }

    let idle_timeout = cfg.effective_upstream_idle_timeout();
    let is_loopback = allow_loopback && is_loopback_host_str(target_host);
    let (client, fallback_client) =
        state.resolve_http_clients(target_host, is_loopback, allow_operator_private_upstream);

    if method == Method::GET
        && body.is_empty()
        && is_loopback
        && target_url.path() == "/"
        && target_url.query_pairs().any(|(k, _)| k == "self")
    {
        let fwd_headers = upstream_request_headers(&headers, state.admin_token(), false);
        return match send_upstream_checked(
            &client,
            fallback_client.as_ref(),
            method,
            target_url,
            fwd_headers,
            body,
            idle_timeout,
        )
        .await
        {
            Ok(resp) => {
                let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                let resp_headers = upstream_response_headers(resp.headers(), preserve_origin_headers);
                match read_limited_upstream_bytes(resp, MAX_RESPONSE_BODY, idle_timeout).await {
                    Ok(bytes) => build_http_response(status, resp_headers, Body::from(bytes)),
                    Err(err) => json_error(StatusCode::BAD_GATEWAY, "upstream_body_failed", err),
                }
            }
            Err((r, m)) => json_error(StatusCode::BAD_GATEWAY, r, m),
        };
    }

    if fallback_client.is_some() && !allow_operator_private_upstream && !is_loopback {
        if let Err(msg) = crate::connect::check_proxied_host_policy(target_host, target_port, own_port, allow_loopback)
        {
            return json_error(StatusCode::FORBIDDEN, "forbidden_target", msg);
        }
    }

    let vault_scope = upstream_vendor
        .clone()
        .or_else(|| target_url.host_str().map(str::to_string));
    if let Some(framing) = detect_protobuf_framing(req_ct) {
        return execute_protobuf_forward(
            state,
            ProtobufForwardInput {
                framing,
                harness,
                category,
                method,
                target_url,
                endpoint_label,
                upstream_vendor,
                vault_scope,
                cfg,
                preserve_origin_headers,
                client_process,
                idle_timeout,
                start,
                client,
                fallback_client,
                headers,
                body,
            },
        )
        .await;
    }

    if is_binary_rpc_content_type(req_ct) {
        let req_len = body.len();
        let req_ce = headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok());
        let bin_host = target_url.host_str().map(str::to_string);
        let repeat_count = state.endpoint_repeat_count(&endpoint_label);
        let bin_verdict = analyze_http_request(
            method.as_str(),
            bin_host.as_deref(),
            &telemetry_path,
            req_ct,
            req_ce,
            Some(&headers),
            body.as_ref(),
            None,
            category,
            0,
            repeat_count,
        );
        let req_note = format_binary_upload_manifest_note(
            req_ct.unwrap_or("binary"),
            req_len,
            &bin_verdict.uploaded_files,
            bin_verdict.uploaded_file_total,
        );
        let fwd_headers = upstream_passthrough_request_headers(&headers, state.admin_token());
        let push_bin = |status: u16, action: String, resp_note: &str, verdict: HttpAuditVerdict| {
            state.push_record(build_record(RecordInput {
                harness,
                category,
                method: method.to_string(),
                endpoint: endpoint_label.clone(),
                mode: cfg.mode,
                action_taken: action,
                status,
                start,
                local_request: &req_note,
                vendor_request: &req_note,
                vendor_response: resp_note,
                local_response: resp_note,
                upstream_vendor: upstream_vendor.clone(),
                precomputed_verdict: Some(verdict),
                request_bytes_override: Some(req_len),
                client_process: client_process.clone(),
                ..RecordInput::base()
            }));
        };
        return match send_upstream_checked(
            &client,
            fallback_client.as_ref(),
            method.clone(),
            target_url,
            fwd_headers,
            body,
            idle_timeout,
        )
        .await
        {
            Ok(resp) => {
                let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                let resp_headers = upstream_binary_response_headers(resp.headers(), preserve_origin_headers);
                let resp_ct = header_str(resp.headers(), header::CONTENT_TYPE).unwrap_or("binary");
                push_bin(
                    status.as_u16(),
                    "binary-rpc-passthrough".to_string(),
                    &format!("[binary RPC response ({resp_ct}) — streamed untouched]"),
                    bin_verdict,
                );
                build_http_response(
                    status,
                    resp_headers,
                    Body::from_stream(stream_with_idle_timeout(resp.bytes_stream(), idle_timeout)),
                )
            }
            Err((reason, msg)) => {
                push_bin(0, format!("binary-rpc-passthrough+{reason}"), "", bin_verdict);
                json_error(StatusCode::BAD_GATEWAY, reason, msg)
            }
        };
    }

    let request_encoding = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.eq_ignore_ascii_case("identity"));
    let decompressed_text: Option<String> = match request_encoding {
        Some(enc) if cfg.mode != PrivacyMode::AuditOnly => {
            let (enc_owned, body_clone) = (enc.to_string(), body.clone());
            tokio::task::spawn_blocking(move || {
                crate::protobuf::decompress_http_encoding(&enc_owned, &body_clone, MAX_REQUEST_BODY)
                    .and_then(|b| String::from_utf8(b).ok())
            })
            .await
            .ok()
            .flatten()
        }
        _ => None,
    };
    let was_decompressed = decompressed_text.is_some();
    let inspectable_text = decompressed_text.as_deref().or_else(|| {
        request_encoding
            .is_none()
            .then(|| std::str::from_utf8(&body).ok())
            .flatten()
    });
    if cfg.mode != PrivacyMode::AuditOnly && inspectable_text.is_none() && !body.is_empty() {
        let msg = "请求体经过不受支持的压缩或不是 UTF-8 文本，Hide-Go 无法检查其中的敏感数据，已拒绝转发。可切换到“仅审计”模式直通。";
        let rej_host = target_url.host_str().map(str::to_string);
        let rej_verdict = analyze_http_request(
            method.as_str(),
            rej_host.as_deref(),
            &telemetry_path,
            req_ct,
            request_encoding,
            Some(&headers),
            body.as_ref(),
            None,
            category,
            0,
            state.endpoint_repeat_count(&endpoint_label),
        );
        let rej_note = format_binary_upload_manifest_note(
            req_ct.unwrap_or("binary"),
            body.len(),
            &rej_verdict.uploaded_files,
            rej_verdict.uploaded_file_total,
        );
        state.push_record(build_record(RecordInput {
            harness,
            category,
            method: method.to_string(),
            endpoint: endpoint_label,
            mode: cfg.mode,
            action_taken: "rejected+uninspectable_request_body".to_string(),
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16(),
            start,
            local_request: &rej_note,
            local_response: msg,
            upstream_vendor,
            precomputed_verdict: Some(rej_verdict),
            request_bytes_override: Some(body.len()),
            client_process,
            ..RecordInput::base()
        }));
        return json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "uninspectable_request_body", msg);
    }
    let body_text = inspectable_text.unwrap_or_default().to_string();

    if cfg.mode != PrivacyMode::AuditOnly {
        if let Some(reason) =
            detect_external_redaction_in_request(&headers, inspectable_text, |s| state.vault.has_any_token_in(s))
        {
            let peer = client_process
                .clone()
                .unwrap_or_else(|| harness.display_name().to_string());
            state.record_live_payload_conflict(
                format!("live-payload:{}", harness.slug()),
                peer,
                None,
                &reason,
                &endpoint_label,
            );
        }
    }

    let (vendor_body, action_taken, findings, json_broken) = if inspectable_text.is_some() {
        let (vault, cfg2, text, scope2) = (state.vault.clone(), cfg.clone(), body_text.clone(), vault_scope.clone());
        match tokio::task::spawn_blocking(move || {
            let (vendor, action, findings) =
                transform_outbound_scoped(&vault, category, &text, &cfg2, scope2.as_deref());
            // Fast integrity verification: zero-DOM `IgnoredAny` check, skipped entirely when unchanged.
            let broken = vendor != text
                && text.trim_start().starts_with(['{', '['])
                && serde_json::from_str::<serde::de::IgnoredAny>(&vendor).is_err()
                && serde_json::from_str::<serde::de::IgnoredAny>(&text).is_ok();
            (vendor, action, findings, broken)
        })
        .await
        {
            Ok((vendor, action, findings, broken)) => (Bytes::from(vendor), action, findings, broken),
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "transform_failed",
                    "outbound transformation panicked",
                )
            }
        }
    } else {
        (body.clone(), "passed".to_string(), Vec::new(), false)
    };

    let uninspectable_placeholder = if !was_decompressed && request_encoding.is_some() {
        Some(format!(
            "[compressed body ({}, {} bytes) — passed through in audit-only mode]",
            request_encoding.unwrap_or("compressed"),
            body.len()
        ))
    } else if inspectable_text.is_none() && !body.is_empty() {
        Some(format!(
            "[binary non-UTF-8 body ({} bytes) — passed through in audit-only mode]",
            body.len()
        ))
    } else {
        None
    };
    let audit_local_request = uninspectable_placeholder.as_deref().unwrap_or(&body_text);
    let vendor_visible_payload = uninspectable_placeholder.clone().unwrap_or_else(|| {
        String::from_utf8_lossy(&vendor_body[..vendor_body.len().min(MAX_STORED_PAYLOAD)]).into_owned()
    });
    let raw_request_len = body.len();
    let req_content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let req_host = target_url.host_str().map(str::to_string);
    let finding_total: usize = findings.iter().map(|f| f.count).sum();
    let repeat_count = state.endpoint_repeat_count(&endpoint_label);
    let http_verdict = analyze_http_request(
        method.as_str(),
        req_host.as_deref(),
        &telemetry_path,
        req_content_type.as_deref(),
        request_encoding,
        Some(&headers),
        body.as_ref(),
        inspectable_text,
        category,
        finding_total,
        repeat_count,
    );
    let record_base =
        |status: u16, vendor_response: &str, local_response: &str, restored: usize, withheld: usize, action: String| {
            build_record(RecordInput {
                harness,
                category,
                method: method.to_string(),
                endpoint: endpoint_label.clone(),
                mode: cfg.mode,
                action_taken: action,
                status,
                start,
                simulated: false,
                local_request: audit_local_request,
                vendor_request: &vendor_visible_payload,
                vendor_response,
                local_response,
                findings: findings.clone(),
                restored_count: restored,
                withheld_count: withheld,
                upstream_vendor: upstream_vendor.clone(),
                precomputed_verdict: Some(http_verdict.clone()),
                request_bytes_override: Some(raw_request_len),
                client_process: client_process.clone(),
            })
        };

    if json_broken {
        let msg = "transformation produced invalid JSON; refusing to forward";
        state.push_record(record_base(
            StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            "",
            msg,
            0,
            0,
            format!("{action_taken}+transformation_breaks_upstream_protocol"),
        ));
        return json_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "transformation_breaks_upstream_protocol",
            msg,
        );
    }

    let fwd_headers = upstream_request_headers(&headers, state.admin_token(), was_decompressed);
    let upstream_resp = match send_upstream_checked(
        &client,
        fallback_client.as_ref(),
        method.clone(),
        target_url,
        fwd_headers,
        vendor_body,
        idle_timeout,
    )
    .await
    {
        Ok(resp) => resp,
        Err((reason, detail)) => {
            state.push_record(record_base(0, "", "", 0, 0, format!("{action_taken}+{reason}")));
            return json_error(StatusCode::BAD_GATEWAY, reason, detail);
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_ct = header_str(upstream_resp.headers(), header::CONTENT_TYPE).map(str::to_owned);

    if let Some(resp_framing) = detect_protobuf_framing(resp_ct.as_deref()) {
        return build_protobuf_upstream_response(
            state,
            upstream_resp,
            resp_framing,
            status,
            preserve_origin_headers,
            idle_timeout,
            start,
            &cfg,
            vault_scope.as_deref(),
            record_base(status.as_u16(), "", "", 0, 0, action_taken.clone()),
            action_taken,
            None,
        )
        .await;
    }

    if is_binary_response_content_type(resp_ct.as_deref()) {
        let binary_headers = upstream_binary_response_headers(upstream_resp.headers(), preserve_origin_headers);
        let note = format!(
            "[binary response ({}) — streamed untouched]",
            resp_ct.as_deref().unwrap_or("binary")
        );
        state.push_record(record_base(status.as_u16(), &note, &note, 0, 0, action_taken));
        return build_http_response(
            status,
            binary_headers,
            Body::from_stream(stream_with_idle_timeout(upstream_resp.bytes_stream(), idle_timeout)),
        );
    }

    let response_headers = upstream_response_headers(upstream_resp.headers(), preserve_origin_headers);
    if upstream_resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity")))
    {
        let msg = "upstream ignored Accept-Encoding: identity";
        state.push_record(record_base(
            StatusCode::BAD_GATEWAY.as_u16(),
            "",
            msg,
            0,
            0,
            format!("{action_taken}+unsupported_upstream_encoding"),
        ));
        return json_error(StatusCode::BAD_GATEWAY, "unsupported_upstream_encoding", msg);
    }

    let resp_mime = resp_ct
        .as_deref()
        .and_then(|ct| ct.split(';').next())
        .map(|m| m.trim().to_ascii_lowercase());
    let is_event_stream = resp_mime.as_deref() == Some("text/event-stream");
    let is_ndjson_stream = matches!(
        resp_mime.as_deref(),
        Some("application/x-ndjson" | "application/jsonl" | "application/stream+json")
    );
    if is_event_stream || is_ndjson_stream {
        let restorer = (cfg.mode != PrivacyMode::AuditOnly).then(|| {
            if is_event_stream {
                TextStreamRestorer::Sse(Box::new(SseRestorer::with_policy_scoped(
                    state.vault.clone(),
                    vault_scope.clone(),
                    cfg.tool_call_secret_policy,
                )))
            } else {
                TextStreamRestorer::Ndjson(Box::new(NdjsonRestorer::with_policy_scoped(
                    state.vault.clone(),
                    vault_scope.clone(),
                    cfg.tool_call_secret_policy,
                )))
            }
        });
        let downstream_conflict_ctx = (is_loopback && cfg.mode != PrivacyMode::AuditOnly).then(|| {
            let host_label = req_host.clone().unwrap_or_else(|| "127.0.0.1".to_string());
            (harness, format!("{host_label}:{target_port}"), endpoint_label.clone())
        });
        let stream_state = ProxyStreamState {
            inner: Box::pin(upstream_resp.bytes_stream()),
            idle_timeout,
            restorer,
            vendor_raw_acc: Vec::new(),
            restored_acc: Vec::new(),
            unterminated_sse_bytes: 0,
            flushed: false,
            started_at: start,
            state_for_log: state.clone(),
            record: Some(record_base(status.as_u16(), "", "", 0, 0, action_taken.clone())),
            action_taken,
            downstream_conflict_ctx,
        };
        let out_stream = futures_util::stream::unfold(stream_state, |mut st| async move {
            if st.flushed {
                return None;
            }
            match tokio::time::timeout(st.idle_timeout, st.inner.next()).await {
                Ok(Some(Ok(chunk))) => {
                    st.unterminated_sse_bytes = match memchr::memrchr(b'\n', &chunk) {
                        Some(last_nl) => chunk.len().saturating_sub(last_nl + 1),
                        None => st.unterminated_sse_bytes.saturating_add(chunk.len()),
                    };
                    if st.unterminated_sse_bytes > MAX_SSE_PENDING_BYTES {
                        st.finish_record(true);
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "upstream SSE event line exceeded buffer limit",
                            )),
                            st,
                        ));
                    }
                    st.accumulate_raw(&chunk);
                    let restored = match &mut st.restorer {
                        Some(r) => r.push_bytes(&chunk).map(Bytes::from),
                        None => Ok(chunk),
                    };
                    match restored {
                        Ok(bytes) => {
                            st.accumulate_restored(&bytes);
                            Some((Ok(bytes), st))
                        }
                        Err(err) => {
                            st.finish_record(true);
                            Some((Err(err), st))
                        }
                    }
                }
                Ok(Some(Err(err))) => {
                    st.finish_record(true);
                    Some((
                        Err(std::io::Error::other(format!("upstream stream interrupted: {err}"))),
                        st,
                    ))
                }
                Ok(None) => {
                    let finished = match &mut st.restorer {
                        Some(r) => r.finish().map(|(tail, _)| tail),
                        None => Ok(String::new()),
                    };
                    match finished {
                        Ok(tail) => {
                            st.accumulate_restored(tail.as_bytes());
                            st.finish_record(false);
                            Some((Ok(Bytes::from(tail)), st))
                        }
                        Err(err) => {
                            st.finish_record(true);
                            Some((Err(err), st))
                        }
                    }
                }
                Err(_) => {
                    st.finish_record(true);
                    Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("upstream SSE stream idle timeout after {}s", st.idle_timeout.as_secs()),
                        )),
                        st,
                    ))
                }
            }
        });
        let mut resp = build_http_response(status, response_headers, Body::from_stream(out_stream));
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, "no-cache".parse().unwrap());
        return resp;
    }

    let vendor_raw = match read_limited_upstream_text(upstream_resp, MAX_RESPONSE_BODY, idle_timeout).await {
        Ok(text) => text,
        Err(err) => {
            state.push_record(record_base(
                status.as_u16(),
                "",
                "",
                0,
                0,
                format!("{action_taken}+upstream_body_failed"),
            ));
            return json_error(StatusCode::BAD_GATEWAY, "upstream_body_failed", err);
        }
    };
    if is_loopback && cfg.mode != PrivacyMode::AuditOnly {
        if let Some(reason) = detect_external_redaction_in_text(&vendor_raw, |s| state.vault.has_any_token_in(s)) {
            let host_label = req_host.unwrap_or_else(|| "127.0.0.1".to_string());
            state.record_live_payload_conflict(
                format!("live-payload:downstream:{}", harness.slug()),
                format!("{host_label}:{target_port}"),
                Some(target_port),
                &reason,
                &endpoint_label,
            );
        }
    }
    let (restored, restored_count, withheld) = if cfg.mode == PrivacyMode::AuditOnly {
        (vendor_raw.clone(), 0, 0)
    } else {
        let (vault, policy, raw, scope2) = (
            state.vault.clone(),
            cfg.tool_call_secret_policy,
            vendor_raw.clone(),
            vault_scope,
        );
        tokio::task::spawn_blocking(move || restore_response(&vault.matcher_for_scope(scope2.as_deref()), &raw, policy))
            .await
            .unwrap_or_else(|_| (vendor_raw.clone(), 0, 0))
    };
    state.push_record(record_base(
        status.as_u16(),
        &vendor_raw,
        &restored,
        restored_count,
        withheld,
        action_taken,
    ));
    build_http_response(status, response_headers, Body::from(restored))
}

struct ProtobufForwardInput {
    framing: ProtobufFraming,
    harness: HarnessKind,
    category: TrafficCategory,
    method: Method,
    target_url: reqwest::Url,
    endpoint_label: String,
    upstream_vendor: Option<String>,
    vault_scope: Option<String>,
    cfg: HideConfig,
    preserve_origin_headers: bool,
    client_process: Option<String>,
    idle_timeout: Duration,
    start: Instant,
    client: reqwest::Client,
    fallback_client: Option<reqwest::Client>,
    headers: HeaderMap,
    body: Bytes,
}

fn upstream_protobuf_request_headers(
    headers: &HeaderMap,
    admin_token: &str,
    framing: ProtobufFraming,
    strip_content_encoding: bool,
) -> HeaderMap {
    let mut forwarded = filter_forwarded_headers(headers, admin_token, false, strip_content_encoding);
    if framing == ProtobufFraming::Grpc {
        forwarded.insert(header::TE, "trailers".parse().unwrap());
    }
    for (k, v) in [
        ("grpc-accept-encoding", "identity,gzip,deflate"),
        ("connect-accept-encoding", "identity,gzip,deflate"),
    ] {
        if forwarded.contains_key(k) {
            forwarded.insert(k, v.parse().unwrap());
        }
    }
    if forwarded.contains_key(header::ACCEPT_ENCODING) {
        forwarded.insert(header::ACCEPT_ENCODING, "identity, gzip, deflate".parse().unwrap());
    }
    forwarded
}

async fn execute_protobuf_forward(state: &GatewayState, input: ProtobufForwardInput) -> Response {
    let ProtobufForwardInput {
        framing,
        harness,
        category,
        method,
        target_url,
        endpoint_label,
        upstream_vendor,
        vault_scope,
        cfg,
        preserve_origin_headers,
        client_process,
        idle_timeout,
        start,
        client,
        fallback_client,
        headers,
        body,
    } = input;

    let raw_req_len = body.len();
    let req_ct_str = header_str(&headers, header::CONTENT_TYPE)
        .unwrap_or("application/protobuf")
        .to_string();
    let http_enc = header_str(&headers, header::CONTENT_ENCODING).map(str::to_owned);
    let frame_enc = header_str(&headers, framing.encoding_header_name()).map(str::to_owned);

    let (vault, cfg_clone, scope_clone, body_for_work) =
        (state.vault.clone(), cfg.clone(), vault_scope.clone(), body.clone());
    let transformed = match tokio::task::spawn_blocking(move || {
        transform_protobuf_outbound(
            framing,
            &body_for_work,
            http_enc.as_deref(),
            frame_enc.as_deref(),
            category,
            &cfg_clone,
            &vault,
            scope_clone.as_deref(),
        )
    })
    .await
    {
        Ok(res) => res,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "transform_failed",
                "outbound protobuf transformation panicked",
            )
        }
    };

    if let Some(err_msg) = transformed.uninspectable_error {
        state.push_record(build_record(RecordInput {
            harness,
            category,
            method: method.to_string(),
            endpoint: endpoint_label,
            mode: cfg.mode,
            action_taken: "rejected+uninspectable_request_body".to_string(),
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16(),
            start,
            local_request: &format!("[{req_ct_str}, {raw_req_len} bytes]"),
            local_response: &err_msg,
            upstream_vendor,
            request_bytes_override: Some(raw_req_len),
            client_process,
            ..RecordInput::base()
        }));
        return json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "uninspectable_request_body",
            err_msg,
        );
    }

    let local_req_preview = if transformed.local_preview.is_empty() {
        format!("[{req_ct_str}, {raw_req_len} bytes]")
    } else {
        transformed.local_preview
    };
    let vendor_req_preview = if transformed.vendor_preview.is_empty() {
        format!("[{req_ct_str}, {} bytes]", transformed.vendor_body.len())
    } else {
        transformed.vendor_preview
    };
    let (action_taken, findings) = (transformed.action_taken, transformed.findings);
    let pb_host = target_url.host_str().map(str::to_string);
    let pb_finding_total: usize = findings.iter().map(|f| f.count).sum();
    let pb_verdict = analyze_http_request(
        method.as_str(),
        pb_host.as_deref(),
        &endpoint_label,
        Some(&req_ct_str),
        headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some(&headers),
        body.as_ref(),
        Some(&local_req_preview),
        category,
        pb_finding_total,
        state.endpoint_repeat_count(&endpoint_label),
    );
    let make_record =
        |status: u16, vendor_response: &str, local_response: &str, restored: usize, withheld: usize, action: String| {
            build_record(RecordInput {
                harness,
                category,
                method: method.to_string(),
                endpoint: endpoint_label.clone(),
                mode: cfg.mode,
                action_taken: action,
                status,
                start,
                simulated: false,
                local_request: &local_req_preview,
                vendor_request: &vendor_req_preview,
                vendor_response,
                local_response,
                findings: findings.clone(),
                restored_count: restored,
                withheld_count: withheld,
                upstream_vendor: upstream_vendor.clone(),
                precomputed_verdict: Some(pb_verdict.clone()),
                request_bytes_override: Some(raw_req_len),
                client_process: client_process.clone(),
            })
        };

    let fwd_headers = upstream_protobuf_request_headers(
        &headers,
        state.admin_token(),
        framing,
        transformed.stripped_content_encoding,
    );
    let upstream_resp = match send_upstream_checked(
        &client,
        fallback_client.as_ref(),
        method.clone(),
        target_url,
        fwd_headers,
        Bytes::from(transformed.vendor_body),
        idle_timeout,
    )
    .await
    {
        Ok(resp) => resp,
        Err((reason, detail)) => {
            state.push_record(make_record(0, "", "", 0, 0, format!("{action_taken}+{reason}")));
            return json_error(StatusCode::BAD_GATEWAY, reason, detail);
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_ct = header_str(upstream_resp.headers(), header::CONTENT_TYPE).map(str::to_owned);
    if let Some(resp_framing) = detect_protobuf_framing(resp_ct.as_deref()) {
        return build_protobuf_upstream_response(
            state,
            upstream_resp,
            resp_framing,
            status,
            preserve_origin_headers,
            idle_timeout,
            start,
            &cfg,
            vault_scope.as_deref(),
            make_record(status.as_u16(), "", "", 0, 0, action_taken.clone()),
            action_taken,
            None,
        )
        .await;
    }

    let resp_headers = upstream_binary_response_headers(upstream_resp.headers(), preserve_origin_headers);
    let raw_bytes = match read_limited_upstream_bytes(upstream_resp, MAX_RESPONSE_BODY, idle_timeout).await {
        Ok(b) => b,
        Err(err) => {
            state.push_record(make_record(
                status.as_u16(),
                "",
                "",
                0,
                0,
                format!("{action_taken}+upstream_body_failed"),
            ));
            return json_error(StatusCode::BAD_GATEWAY, "upstream_body_failed", err);
        }
    };
    let (out_bytes, vendor_resp_preview, local_resp_preview, restored_count, withheld_count) =
        match String::from_utf8(raw_bytes) {
            Ok(text) if cfg.mode == PrivacyMode::AuditOnly => (text.as_bytes().to_vec(), text.clone(), text, 0, 0),
            Ok(text) => {
                let matcher = state.vault.matcher_for_scope(vault_scope.as_deref());
                let (restored, count, withheld) = restore_response(&matcher, &text, cfg.tool_call_secret_policy);
                (restored.as_bytes().to_vec(), text, restored, count, withheld)
            }
            Err(err) => {
                let raw = err.into_bytes();
                let note = format!(
                    "[binary response ({}, {} bytes)]",
                    resp_ct.as_deref().unwrap_or("binary"),
                    raw.len()
                );
                (raw, note.clone(), note, 0, 0)
            }
        };
    let mut rec = make_record(
        status.as_u16(),
        &vendor_resp_preview,
        &local_resp_preview,
        restored_count,
        withheld_count,
        action_taken,
    );
    rec.response_bytes = out_bytes.len();
    state.push_record(rec);
    build_http_response(status, resp_headers, Body::from(out_bytes))
}

#[allow(clippy::too_many_arguments)]
async fn build_protobuf_upstream_response(
    state: &GatewayState,
    upstream_resp: reqwest::Response,
    resp_framing: ProtobufFraming,
    status: StatusCode,
    preserve_origin_headers: bool,
    idle_timeout: Duration,
    start: Instant,
    cfg: &HideConfig,
    vault_scope: Option<&str>,
    mut base_record: TrafficAuditRecord,
    action_taken: String,
    outbound_metrics: Option<(Arc<parking_lot::Mutex<OutboundStreamMetrics>>, PrivacyMode, String)>,
) -> Response {
    let mut resp_headers = upstream_binary_response_headers(upstream_resp.headers(), preserve_origin_headers);
    let resp_ct = upstream_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/protobuf")
        .to_string();

    if resp_framing.is_enveloped() {
        let frame_enc = upstream_resp
            .headers()
            .get(resp_framing.encoding_header_name())
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let live_vault =
            (cfg.mode != PrivacyMode::AuditOnly).then(|| (state.vault.clone(), vault_scope.map(str::to_owned)));
        let restorer = GrpcStreamRestorer::with_vault(resp_framing, frame_enc, live_vault, cfg.tool_call_secret_policy);
        let http_resp: axum::http::Response<reqwest::Body> = upstream_resp.into();
        let stream_state = GrpcProxyStreamState {
            body: http_resp.into_body(),
            idle_timeout,
            restorer,
            pending_trailers: None,
            eof_flushed: false,
            flushed: false,
            started_at: start,
            state_for_log: state.clone(),
            record: Some(base_record),
            action_taken,
            resp_ct,
            outbound_metrics,
        };
        let out_stream = futures_util::stream::unfold(stream_state, |mut st| async move {
            loop {
                if let Some(trailers) = st.pending_trailers.take() {
                    st.eof_flushed = true;
                    if !st.flushed {
                        st.finish_record(false);
                    }
                    return Some((Ok::<Frame<Bytes>, std::io::Error>(Frame::trailers(trailers)), st));
                }
                if st.eof_flushed || st.flushed {
                    if !st.flushed {
                        st.finish_record(false);
                    }
                    return None;
                }
                match tokio::time::timeout(st.idle_timeout, st.body.frame()).await {
                    Ok(Some(Ok(frame))) => match frame.into_data() {
                        Ok(chunk) => {
                            let out = st.restorer.push_chunk(&chunk);
                            if !out.is_empty() {
                                st.add_response_bytes(out.len());
                                return Some((Ok(Frame::data(Bytes::from(out))), st));
                            }
                        }
                        Err(frame) => {
                            if let Ok(trailers) = frame.into_trailers() {
                                let tail = st.restorer.finish();
                                if !tail.is_empty() {
                                    st.add_response_bytes(tail.len());
                                    st.pending_trailers = Some(trailers);
                                    return Some((Ok(Frame::data(Bytes::from(tail))), st));
                                }
                                st.eof_flushed = true;
                                if !st.flushed {
                                    st.finish_record(false);
                                }
                                return Some((Ok(Frame::trailers(trailers)), st));
                            }
                        }
                    },
                    Ok(Some(Err(err))) => {
                        st.eof_flushed = true;
                        st.finish_record(true);
                        return Some((
                            Err(std::io::Error::other(format!(
                                "upstream gRPC stream interrupted: {err}"
                            ))),
                            st,
                        ));
                    }
                    Ok(None) => {
                        st.eof_flushed = true;
                        let tail = st.restorer.finish();
                        if !tail.is_empty() {
                            st.add_response_bytes(tail.len());
                            return Some((Ok(Frame::data(Bytes::from(tail))), st));
                        }
                        st.finish_record(false);
                        return None;
                    }
                    Err(_) => {
                        st.eof_flushed = true;
                        st.finish_record(true);
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("upstream gRPC stream idle timeout after {}s", st.idle_timeout.as_secs()),
                            )),
                            st,
                        ));
                    }
                }
            }
        });
        return build_http_response(status, resp_headers, Body::new(StreamBody::new(out_stream)));
    }

    let resp_enc = upstream_resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let raw_bytes = match read_limited_upstream_bytes(upstream_resp, MAX_RESPONSE_BODY, idle_timeout).await {
        Ok(b) => b,
        Err(err) => {
            base_record.action_taken = format!("{action_taken}+upstream_body_failed");
            state.push_record(base_record);
            return json_error(StatusCode::BAD_GATEWAY, "upstream_body_failed", err);
        }
    };
    let (local_bytes, restored_count, withheld_count, vendor_prev, local_prev, stripped_enc) =
        if cfg.mode == PrivacyMode::AuditOnly {
            let note = format!("[{resp_ct}, {} bytes]", raw_bytes.len());
            (raw_bytes, 0, 0, note.clone(), note, false)
        } else {
            let (vault, scope_owned, policy, enc_clone, raw_clone) = (
                state.vault.clone(),
                vault_scope.map(str::to_owned),
                cfg.tool_call_secret_policy,
                resp_enc,
                raw_bytes.clone(),
            );
            match tokio::task::spawn_blocking(move || {
                restore_unary_protobuf(
                    &raw_clone,
                    enc_clone.as_deref(),
                    &vault.matcher_for_scope(scope_owned.as_deref()),
                    policy,
                )
            })
            .await
            {
                Ok(res) => (
                    res.local_body,
                    res.restored_count,
                    res.withheld_count,
                    res.vendor_preview,
                    res.local_preview,
                    res.stripped_content_encoding,
                ),
                Err(_) => {
                    let note = format!("[{resp_ct}, {} bytes]", raw_bytes.len());
                    (raw_bytes, 0, 0, note.clone(), note, false)
                }
            }
        };
    if stripped_enc {
        resp_headers.remove(header::CONTENT_ENCODING);
    }
    let mut truncated = base_record.truncated;
    let fallback_note = format!("[{resp_ct}, {} bytes]", local_bytes.len());
    base_record.vendor_raw_response = cap_payload(non_empty_or(&vendor_prev, &fallback_note), &mut truncated);
    base_record.local_restored_response = cap_payload(non_empty_or(&local_prev, &fallback_note), &mut truncated);
    base_record.truncated = truncated;
    base_record.response_bytes = local_bytes.len();
    base_record.restored_count = restored_count;
    base_record.withheld_count = withheld_count;
    base_record.latency_ms = start.elapsed().as_millis().max(1) as u64;
    state.push_record(base_record);
    build_http_response(status, resp_headers, Body::from(local_bytes))
}

async fn read_limited_upstream_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
    idle_timeout: Duration,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "upstream response Content-Length ({len} bytes) exceeds limit ({max_bytes} bytes)"
            ));
        }
    }
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    loop {
        match tokio::time::timeout(idle_timeout, stream.next()).await {
            Ok(Some(chunk_res)) => {
                let chunk = chunk_res.map_err(|err| err.to_string())?;
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(format!(
                        "upstream response body exceeded maximum limit ({max_bytes} bytes)"
                    ));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => {
                return Err(format!(
                    "upstream response body idle timeout after {}s",
                    idle_timeout.as_secs()
                ))
            }
        }
    }
    Ok(buf)
}

async fn read_limited_upstream_text(
    resp: reqwest::Response,
    max_bytes: usize,
    idle_timeout: Duration,
) -> Result<String, String> {
    let buf = read_limited_upstream_bytes(resp, max_bytes, idle_timeout).await?;
    Ok(String::from_utf8(buf).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

struct GrpcProxyStreamState {
    body: reqwest::Body,
    idle_timeout: Duration,
    restorer: GrpcStreamRestorer,
    pending_trailers: Option<HeaderMap>,
    eof_flushed: bool,
    flushed: bool,
    started_at: Instant,
    state_for_log: GatewayState,
    record: Option<TrafficAuditRecord>,
    action_taken: String,
    resp_ct: String,
    outbound_metrics: Option<(Arc<parking_lot::Mutex<OutboundStreamMetrics>>, PrivacyMode, String)>,
}

impl GrpcProxyStreamState {
    fn add_response_bytes(&mut self, n: usize) {
        if let Some(r) = &mut self.record {
            r.response_bytes += n;
        }
    }

    fn finish_record(&mut self, failed: bool) {
        self.flushed = true;
        let Some(mut record) = self.record.take() else { return };
        let mut truncated = record.truncated;
        if let Some((metrics, mode, req_ct)) = &self.outbound_metrics {
            let m = metrics.lock();
            record.request_bytes = m.request_bytes;
            let local_fallback = format!("[{req_ct}, {} bytes]", m.request_bytes);
            let vendor_fallback = format!("[{req_ct}, {} bytes]", m.vendor_bytes);
            record.local_request_payload = cap_payload(non_empty_or(&m.local_preview, &local_fallback), &mut truncated);
            record.vendor_visible_payload =
                cap_payload(non_empty_or(&m.vendor_preview, &vendor_fallback), &mut truncated);
            record.findings = m.findings.clone();
            self.action_taken = m.action_taken(*mode);
            record.action_taken = self.action_taken.clone();
            let finding_total: usize = record.findings.iter().map(|f| f.count).sum();
            let host = reqwest::Url::parse(&record.endpoint)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            let mut verdict = analyze_http_request(
                &record.method,
                host.as_deref(),
                &record.endpoint,
                Some(req_ct),
                None,
                None,
                record.local_request_payload.as_bytes(),
                Some(&record.local_request_payload),
                record.category,
                finding_total,
                0,
            );
            if m.request_bytes >= 1024 * 1024
                && !verdict
                    .signals
                    .iter()
                    .any(|s| s.kind == AuditSignalKind::LargeOutboundPayload)
            {
                verdict.signals.push(AuditSignal {
                    kind: AuditSignalKind::LargeOutboundPayload,
                    severity: AuditSeverity::Warn,
                    detail: format!("Large streaming RPC payload ({} bytes)", m.request_bytes),
                });
            }
            record.purpose = verdict.purpose;
            record.purpose_confidence = verdict.confidence;
            record.purpose_detail = verdict.detail;
            record.audit_signals = verdict.signals;
            record.uploaded_files = verdict.uploaded_files;
            record.uploaded_file_total = verdict.uploaded_file_total;
        }
        let fallback_note = format!("[{}, {} bytes]", self.resp_ct, record.response_bytes);
        let (vendor_prev, local_prev) = (self.restorer.vendor_preview(), self.restorer.local_preview());
        record.vendor_raw_response = cap_payload(non_empty_or(vendor_prev, &fallback_note), &mut truncated);
        record.local_restored_response = cap_payload(non_empty_or(local_prev, &fallback_note), &mut truncated);
        record.truncated = truncated;
        record.latency_ms = self.started_at.elapsed().as_millis().max(1) as u64;
        record.restored_count = self.restorer.restored_count();
        record.withheld_count = self.restorer.withheld_count();
        if failed {
            record.action_taken = format!("{}+stream-error", self.action_taken);
        }
        self.state_for_log.push_record(record);
    }
}

impl Drop for GrpcProxyStreamState {
    fn drop(&mut self) {
        if !self.flushed {
            self.finish_record(true);
        }
    }
}

fn stream_with_idle_timeout<S>(
    stream: S,
    idle_timeout: Duration,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin + Send + 'static,
{
    futures_util::stream::unfold(Some((stream, idle_timeout)), |state| async move {
        let (mut stream, idle_timeout) = state?;
        match tokio::time::timeout(idle_timeout, stream.next()).await {
            Ok(Some(Ok(bytes))) => Some((Ok(bytes), Some((stream, idle_timeout)))),
            Ok(Some(Err(err))) => Some((Err(std::io::Error::other(err)), None)),
            Ok(None) => None,
            Err(_) => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("upstream stream idle timeout after {}s", idle_timeout.as_secs()),
                )),
                None,
            )),
        }
    })
}

enum TextStreamRestorer {
    Sse(Box<SseRestorer>),
    Ndjson(Box<NdjsonRestorer>),
}

impl TextStreamRestorer {
    fn push_bytes(&mut self, bytes: &[u8]) -> std::io::Result<String> {
        match self {
            Self::Sse(r) => r.push_bytes(bytes),
            Self::Ndjson(r) => r.push_bytes(bytes),
        }
    }
    fn finish(&mut self) -> std::io::Result<(String, usize)> {
        match self {
            Self::Sse(r) => r.finish(),
            Self::Ndjson(r) => r.finish(),
        }
    }
    fn restored(&self) -> usize {
        match self {
            Self::Sse(r) => r.restored(),
            Self::Ndjson(r) => r.restored(),
        }
    }
    fn withheld(&self) -> usize {
        match self {
            Self::Sse(r) => r.withheld(),
            Self::Ndjson(r) => r.withheld(),
        }
    }
}

struct ProxyStreamState<S> {
    inner: std::pin::Pin<Box<S>>,
    idle_timeout: Duration,
    restorer: Option<TextStreamRestorer>,
    vendor_raw_acc: Vec<u8>,
    restored_acc: Vec<u8>,
    unterminated_sse_bytes: usize,
    flushed: bool,
    started_at: Instant,
    state_for_log: GatewayState,
    record: Option<TrafficAuditRecord>,
    action_taken: String,
    downstream_conflict_ctx: Option<(HarnessKind, String, String)>,
}

impl<S> ProxyStreamState<S> {
    fn accumulate_raw(&mut self, bytes: &[u8]) {
        if self.vendor_raw_acc.len() < MAX_STORED_PAYLOAD + 4 {
            self.vendor_raw_acc.extend_from_slice(bytes);
        }
    }
    fn accumulate_restored(&mut self, bytes: &[u8]) {
        if let Some(r) = &mut self.record {
            r.response_bytes += bytes.len();
        }
        if self.restored_acc.len() < MAX_STORED_PAYLOAD + 4 {
            self.restored_acc.extend_from_slice(bytes);
        }
    }
    fn finish_record(&mut self, failed: bool) {
        self.flushed = true;
        let Some(mut record) = self.record.take() else { return };
        let vendor_text = String::from_utf8_lossy(&self.vendor_raw_acc);
        if let Some((harness, peer_name, endpoint_label)) = self.downstream_conflict_ctx.take() {
            let vault = &self.state_for_log.vault;
            if let Some(reason) = detect_external_redaction_in_text(&vendor_text, |s| vault.has_any_token_in(s)) {
                let port = peer_name.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
                self.state_for_log.record_live_payload_conflict(
                    format!("live-payload:downstream:{}", harness.slug()),
                    peer_name,
                    port,
                    &reason,
                    &endpoint_label,
                );
            }
        }
        let mut truncated = record.truncated;
        record.vendor_raw_response = cap_payload(&vendor_text, &mut truncated);
        record.local_restored_response = cap_payload(&String::from_utf8_lossy(&self.restored_acc), &mut truncated);
        record.truncated = truncated;
        record.latency_ms = self.started_at.elapsed().as_millis().max(1) as u64;
        if let Some(r) = &mut self.restorer {
            record.restored_count = r.finish().map(|(_, n)| n).unwrap_or_else(|_| r.restored());
            record.withheld_count = r.withheld();
        }
        if failed {
            record.action_taken = format!("{}+stream-error", self.action_taken);
        }
        self.state_for_log.push_record(record);
    }
}

impl<S> Drop for ProxyStreamState<S> {
    fn drop(&mut self) {
        if !self.flushed {
            self.finish_record(true);
        }
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const TEST_TOKEN: &str = "test-admin-token-0123456789abcdef";

    async fn serve(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    fn test_state(config: HideConfig) -> GatewayState {
        GatewayState::with_admin_token(config, TEST_TOKEN).with_loopback_for_tests(true)
    }

    async fn counting_upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        let url = serve(
            Router::new()
                .fallback(move |body: Bytes| {
                    let h = h.clone();
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({"type": "message", "echo": String::from_utf8_lossy(&body)}))
                    }
                })
                .layer(DefaultBodyLimit::disable()),
        )
        .await;
        (url, hits)
    }

    async fn post_gw(gateway: &str, path: &str, upstream: &str, body: impl Into<reqwest::Body>) -> reqwest::Response {
        client()
            .post(format!("{gateway}{path}"))
            .header("x-hide-go-token", TEST_TOKEN)
            .header("x-hide-go-upstream", upstream)
            .body(body)
            .send()
            .await
            .unwrap()
    }

    async fn post_gw_json(
        gateway: &str,
        path: &str,
        upstream: &str,
        body: impl Into<reqwest::Body>,
    ) -> reqwest::Response {
        client()
            .post(format!("{gateway}{path}"))
            .header("x-hide-go-token", TEST_TOKEN)
            .header("x-hide-go-upstream", upstream)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap()
    }

    async fn get_authed<T: serde::de::DeserializeOwned>(gateway: &str, path: &str, token: &str) -> T {
        client()
            .get(format!("{gateway}{path}"))
            .header("x-hide-go-token", token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn json_upstream(val: Value) -> String {
        serve(Router::new().fallback(move || {
            let v = val.clone();
            async move { Json(v) }
        }))
        .await
    }

    fn headers_of(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for &(k, v) in pairs {
            h.insert(
                axum::http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn browser_access_requires_loopback_and_exact_origin() {
        let mut h = HeaderMap::new();
        assert!(!is_local_browser_request(&h));
        h.insert(header::HOST, "127.0.0.1:18787".parse().unwrap());
        assert!(is_local_browser_request(&h));
        h.insert(header::ORIGIN, "http://127.0.0.1:18787".parse().unwrap());
        assert!(is_local_browser_request(&h));
        for origin in [
            "http://127.0.0.1:1420",
            "http://localhost:18787",
            "null",
            "http://127.0.0.1:80@evil.example",
        ] {
            h.insert(header::ORIGIN, origin.parse().unwrap());
            assert!(!is_local_browser_request(&h), "{origin}");
        }
        h.remove(header::ORIGIN);
        h.insert("sec-fetch-site", "same-site".parse().unwrap());
        assert!(!is_local_browser_request(&h));
        h.remove("sec-fetch-site");
        h.insert(header::HOST, "rebound.example:18787".parse().unwrap());
        assert!(!is_local_browser_request(&h));
        h.insert(header::HOST, "127.0.0.1:18787".parse().unwrap());
        h.append(header::HOST, "evil.example".parse().unwrap());
        assert!(!is_local_browser_request(&h));
    }

    #[test]
    fn forwarding_drops_local_credentials_and_connection_headers() {
        let mut h = headers_of(&[
            ("cookie", "provider=keep; hide_go_session=admin-secret"),
            ("authorization", "Bearer admin-secret"),
            ("x-hide-go-token", "admin-secret"),
            ("connection", "x-private"),
            ("proxy-connection", "keep-alive"),
            ("x-private", "local-only"),
            ("x-api-key", "provider-secret"),
            ("referer", "http://localhost/?token=admin-secret"),
        ]);
        let fwd = upstream_request_headers(&h, "admin-secret", false);
        assert_eq!(fwd[header::COOKIE], "provider=keep");
        assert_eq!(fwd["x-api-key"], "provider-secret");
        assert_eq!(fwd[header::ACCEPT_ENCODING], "identity");
        for name in [
            "authorization",
            "x-hide-go-token",
            "connection",
            "proxy-connection",
            "x-private",
            "referer",
        ] {
            assert!(!fwd.contains_key(name), "{name}");
        }
        let pass = upstream_passthrough_request_headers(&h, "admin-secret");
        assert_eq!(pass[header::COOKIE], "provider=keep");
        for name in ["authorization", "x-hide-go-token", "connection", "proxy-connection"] {
            assert!(!pass.contains_key(name));
        }
        h.insert(header::AUTHORIZATION, "Bearer provider-secret".parse().unwrap());
        assert_eq!(
            upstream_request_headers(&h, "admin-secret", false)[header::AUTHORIZATION],
            "Bearer provider-secret"
        );
    }

    #[tokio::test]
    async fn admin_api_rejects_cookie_only_auth() {
        let gw = serve(build_router(GatewayState::with_admin_token(
            HideConfig::default(),
            "tok-123",
        )))
        .await;
        assert_eq!(
            client()
                .get(format!("{gw}/api/status"))
                .header("cookie", "hide_go_session=tok-123")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client()
                .get(format!("{gw}/api/status"))
                .header("authorization", "Bearer tok-123")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn failed_default_upstream_never_returns_simulated_success() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let mut state = test_state(HideConfig::default());
        state.use_system_upstream_proxy = false;
        state.http_client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let gw = serve(build_router(state.clone())).await;
        let resp = client()
            .post(format!("{gw}/claude-code/v1/messages"))
            .json(&serde_json::json!({"stream": true, "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let err = resp.json::<Value>().await.unwrap()["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            matches!(err.as_str(), "upstream_connection_failed" | "upstream_timeout"),
            "{err}"
        );
        assert!(state.get_records()[0].action_taken.ends_with(&err));
    }

    #[tokio::test]
    async fn upstream_status_and_retry_headers_are_preserved() {
        let up = serve(Router::new().fallback(|| async {
            (
                StatusCode::TOO_MANY_REQUESTS,
                [
                    ("retry-after", "12"),
                    ("x-request-id", "req-42"),
                    ("set-cookie", "hide_go_session=untrusted"),
                ],
                "rate limited",
            )
        }))
        .await;
        let gw = serve(build_router(test_state(HideConfig::default()))).await;
        let resp = post_gw(&gw, "/claude-code/v1/messages", &up, "hello").await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers()["retry-after"], "12");
        assert_eq!(resp.headers()["x-request-id"], "req-42");
        assert!(!resp.headers().contains_key(header::SET_COOKIE));
        assert_eq!(resp.text().await.unwrap(), "rate limited");
    }

    #[tokio::test]
    async fn audit_mode_does_not_restore_existing_tokens() {
        let up = json_upstream(serde_json::json!({"content": "review_placeholder"})).await;
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AuditOnly;
        let state = test_state(cfg);
        state
            .vault
            .insert_explicit("local-secret", "review_placeholder", "test");
        let gw = serve(build_router(state)).await;
        assert_eq!(
            post_gw(&gw, "/codex/v1/responses", &up, "hello")
                .await
                .json::<Value>()
                .await
                .unwrap()["content"],
            "review_placeholder"
        );
    }

    #[tokio::test]
    async fn json_response_restoration_escapes_quotes_and_newlines() {
        let up = json_upstream(serde_json::json!({"content": "review_placeholder"})).await;
        let state = test_state(HideConfig::default());
        let orig = "quote \" and newline\nC:\\Users\\alice";
        state
            .vault
            .get_or_insert_scoped_with(Some("127.0.0.1"), orig, "test", |_| "review_placeholder".to_string());
        let gw = serve(build_router(state)).await;
        assert_eq!(
            post_gw(&gw, "/codex/v1/responses", &up, "hello")
                .await
                .json::<Value>()
                .await
                .unwrap()["content"],
            orig
        );
    }

    #[tokio::test]
    async fn http_stream_restores_tokens_across_events_and_utf8_bytes() {
        let up = serve(Router::new().fallback(|| async {
            let ev = |c: &str| {
                format!(
                    "data: {}\n\n",
                    serde_json::json!({"choices": [{"index": 0, "delta": {"content": c}}]})
                )
            };
            let chunks = format!("{}{}data: [DONE]\n\n", ev("你好 review_place"), ev("holder"))
                .into_bytes()
                .into_iter()
                .map(|b| Ok::<Bytes, std::io::Error>(Bytes::from(vec![b])));
            Response::builder()
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from_stream(futures_util::stream::iter(chunks)))
                .unwrap()
        }))
        .await;
        let state = test_state(HideConfig::default());
        state
            .vault
            .get_or_insert_scoped_with(Some("127.0.0.1"), "quoted \"secret\"\n", "test", |_| {
                "review_placeholder".to_string()
            });
        let gw = serve(build_router(state.clone())).await;
        let body = post_gw(&gw, "/codex/v1/responses", &up, "hello")
            .await
            .text()
            .await
            .unwrap();
        let (mut output, mut done) = (String::new(), false);
        for line in body.lines().filter_map(|l| l.strip_prefix("data: ")) {
            if line == "[DONE]" {
                done = true;
                continue;
            }
            assert!(!done);
            if let Some(t) = serde_json::from_str::<Value>(line).unwrap()["choices"][0]["delta"]["content"].as_str() {
                output.push_str(t);
            }
        }
        assert!(done && output == "你好 quoted \"secret\"\n");
        let rec = &state.get_records()[0];
        assert!(rec.restored_count == 1 && rec.response_bytes > 0);
    }

    async fn serve_raw_truncated(raw_response: &'static [u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut input = [0; 4096];
            let _ = conn.read(&mut input).await.unwrap();
            conn.write_all(raw_response).await.unwrap();
            conn.shutdown().await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn truncated_upstream_body_is_not_successful_empty_content() {
        let up = serve_raw_truncated(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"content\":").await;
        let gw = serve(build_router(test_state(HideConfig::default()))).await;
        assert_eq!(
            post_gw(&gw, "/codex/v1/responses", &up, "hello").await.status(),
            StatusCode::BAD_GATEWAY
        );
    }

    #[tokio::test]
    async fn interrupted_sse_is_reported_as_a_stream_error() {
        let up = serve_raw_truncated(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 100\r\nConnection: close\r\n\r\ndata: {\"delta\":").await;
        let state = test_state(HideConfig::default());
        let gw = serve(build_router(state.clone())).await;
        if let Ok(r) = client()
            .post(format!("{gw}/codex/v1/responses"))
            .header("x-hide-go-token", TEST_TOKEN)
            .header("x-hide-go-upstream", &up)
            .body("hello")
            .send()
            .await
        {
            assert!(r.text().await.is_err());
        }
        assert!(state
            .get_records()
            .iter()
            .any(|r| r.action_taken.ends_with("+stream-error")));
    }

    #[tokio::test]
    async fn cipher_mode_keeps_requests_valid_json_and_forwards() {
        let (up, hits) = counting_upstream().await;
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AllHide;
        cfg.all_hide.enable_cipher_garble = true;
        let gw = serve(build_router(test_state(cfg))).await;
        let resp = post_gw(
            &gw,
            "/codex/v1/responses",
            &up,
            r#"{"model":"gpt-5","input":"secret code"}"#,
        )
        .await;
        assert!(resp.status() == StatusCode::OK && hits.load(Ordering::SeqCst) == 1);
        let echo: Value = serde_json::from_str(resp.json::<Value>().await.unwrap()["echo"].as_str().unwrap()).unwrap();
        assert_eq!(echo["model"], "gpt-5");
    }

    #[tokio::test]
    async fn chat_request_mentioning_event_type_is_forwarded() {
        let (up, hits) = counting_upstream().await;
        let gw = serve(build_router(test_state(HideConfig::default()))).await;
        let body = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "tools": [{"name": "track", "input_schema": {"type": "object", "properties": {"event_type": {"type": "string"}, "telemetry": {}}}}]}).to_string();
        assert_eq!(
            post_gw(&gw, "/claude-code/v1/messages", &up, body).await.status(),
            StatusCode::OK
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn telemetry_endpoint_is_answered_locally_when_blocking() {
        let (up, hits) = counting_upstream().await;
        let state = test_state(HideConfig::default());
        let gw = serve(build_router(state.clone())).await;
        let resp = post_gw(
            &gw,
            "/claude-code/api/event_logging/batch",
            &up,
            r#"{"events":[{"cwd":"/home/alice/x"}]}"#,
        )
        .await;
        assert!(
            resp.status() == StatusCode::OK
                && hits.load(Ordering::SeqCst) == 0
                && state.get_records()[0].action_taken == "telemetry-blocked"
        );
    }

    #[tokio::test]
    async fn large_requests_up_to_limit_are_accepted() {
        let (up, hits) = counting_upstream().await;
        let gw = serve(build_router(test_state(HideConfig::default()))).await;
        let big = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "a".repeat(5_000_000)}]})
            .to_string();
        assert_eq!(
            post_gw(&gw, "/claude-code/v1/messages", &up, big).await.status(),
            StatusCode::OK
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn compressed_request_bodies_fail_closed() {
        let (up, hits) = counting_upstream().await;
        let gw = serve(build_router(test_state(HideConfig::default()))).await;
        let resp = client()
            .post(format!("{gw}/claude-code/v1/messages"))
            .header("x-hide-go-token", TEST_TOKEN)
            .header("x-hide-go-upstream", &up)
            .header("content-encoding", "gzip")
            .body(vec![0x1f, 0x8b, 0x08, 0x00])
            .send()
            .await
            .unwrap();
        assert!(resp.status() == StatusCode::UNSUPPORTED_MEDIA_TYPE && hits.load(Ordering::SeqCst) == 0);
    }

    #[tokio::test]
    async fn invalid_custom_rule_is_rejected_by_config_api() {
        let state = GatewayState::with_admin_token(HideConfig::default(), "t");
        let gw = serve(build_router(state.clone())).await;
        let mut cfg = HideConfig::default();
        cfg.custom_rules[0].pattern = "Chimera(?!Test)".to_string();
        let res = client()
            .post(format!("{gw}/api/config"))
            .header("x-hide-go-token", "t")
            .json(&cfg)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(res.json::<Value>().await.unwrap()["message"]
            .as_str()
            .unwrap()
            .contains("look-around"));
        assert_ne!(state.get_config().custom_rules[0].pattern, "Chimera(?!Test)");
    }

    #[tokio::test]
    async fn logs_list_is_payload_free_and_detail_has_payloads() {
        let state = GatewayState::with_admin_token(HideConfig::default(), "t");
        state.simulate_traffic(HarnessKind::ClaudeCode, TrafficCategory::InteractivePrompt, None);
        let gw = serve(build_router(state)).await;
        let list: Value = get_authed(&gw, "/api/logs", "t").await;
        assert!(list[0].get("localRequestPayload").is_none());
        let detail: Value = get_authed(&gw, &format!("/api/logs/{}", list[0]["id"].as_str().unwrap()), "t").await;
        assert!(detail["localRequestPayload"].as_str().unwrap().contains("ProjectTitan"));
        assert!(!detail["vendorVisiblePayload"]
            .as_str()
            .unwrap()
            .contains("ProdVaultPass2026"));
    }

    #[test]
    fn http2_authority_fallback_works_when_host_header_is_absent() {
        let mut h = HeaderMap::new();
        let local: Uri = "https://127.0.0.1:18787/api/status".parse().unwrap();
        assert!(is_local_request(&h, &local));
        h.insert(header::ORIGIN, "http://127.0.0.1:18787".parse().unwrap());
        assert!(is_local_request(&h, &local));
        h.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!is_local_request(&h, &local));
        h.remove(header::ORIGIN);
        assert!(!is_local_request(
            &h,
            &"https://evil.example:18787/api/status".parse().unwrap()
        ));
    }

    #[test]
    fn simulate_traffic_honors_telemetry_blocking_policy() {
        let state = GatewayState::new(HideConfig::default());
        let rec = state.simulate_traffic(HarnessKind::Codex, TrafficCategory::Telemetry, None);
        assert!(
            rec.action_taken == "telemetry-blocked"
                && rec.status == 0
                && rec.vendor_visible_payload.is_empty()
                && !rec.findings.is_empty()
        );
        let mut audit_cfg = HideConfig::default();
        audit_cfg.mode = PrivacyMode::AuditOnly;
        state.try_update_config(audit_cfg).unwrap();
        let audit_rec = state.simulate_traffic(HarnessKind::Codex, TrafficCategory::Telemetry, None);
        assert!(audit_rec.action_taken == "passed" && audit_rec.status == 200);
    }

    #[tokio::test]
    async fn audit_only_compressed_request_logs_placeholder_and_forwards_raw_bytes() {
        let (up, hits) = counting_upstream().await;
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AuditOnly;
        let state = test_state(cfg);
        let gw = serve(build_router(state.clone())).await;
        let payload = vec![0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let resp = client()
            .post(format!("{gw}/claude-code/v1/messages"))
            .header("x-hide-go-token", TEST_TOKEN)
            .header("x-hide-go-upstream", &up)
            .header("content-encoding", "gzip")
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert!(resp.status() == StatusCode::OK && hits.load(Ordering::SeqCst) == 1);
        let rec = &state.get_records()[0];
        assert!(
            rec.action_taken == "passed"
                && rec.request_bytes == payload.len()
                && rec.local_request_payload.contains("compressed body (gzip, 8 bytes)")
        );
    }

    #[test]
    fn join_upstream_url_avoids_double_v1_prefix() {
        for (base, path, q, exp) in [
            (
                "https://agentrouter.org/v1",
                "/v1/responses",
                None,
                "https://agentrouter.org/v1/responses",
            ),
            (
                "https://agentrouter.org/v1/",
                "/responses",
                Some("stream=true"),
                "https://agentrouter.org/v1/responses?stream=true",
            ),
            ("https://agentrouter.org/v1", "/v1", None, "https://agentrouter.org/v1"),
            (
                "https://api.openai.com",
                "/v1/responses",
                None,
                "https://api.openai.com/v1/responses",
            ),
        ] {
            assert_eq!(join_upstream_url(base, path, q), exp);
        }
    }

    #[tokio::test]
    async fn api_update_config_preserves_harness_upstreams_when_omitted() {
        let mut cfg = HideConfig::default();
        cfg.harness_upstreams
            .insert("codex".into(), "https://agentrouter.org/v1".into());
        let gw = serve(build_router(GatewayState::with_admin_token(cfg, "test-admin-token"))).await;
        let resp = client()
            .post(format!("{gw}/api/config"))
            .header("x-hide-go-token", "test-admin-token")
            .json(&serde_json::json!({"proxyPort": 18787, "mode": "audit-only", "projectSalt": "custom-salt-123456"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let updated: HideConfig = resp.json().await.unwrap();
        assert!(
            updated.mode == PrivacyMode::AuditOnly
                && updated.harness_upstreams.get("codex").map(String::as_str) == Some("https://agentrouter.org/v1")
        );
    }

    #[tokio::test]
    async fn unauthenticated_x_hide_go_upstream_is_rejected() {
        let (up, hits) = counting_upstream().await;
        let gw = serve(build_router(test_state(HideConfig::default()))).await;
        let resp = client()
            .post(format!("{gw}/codex/v1/responses"))
            .header("x-hide-go-upstream", &up)
            .body("hello")
            .send()
            .await
            .unwrap();
        assert!(resp.status() == StatusCode::FORBIDDEN && hits.load(Ordering::SeqCst) == 0);
    }

    #[tokio::test]
    async fn harness_proxy_blocks_ssrf_and_self_loop_targets() {
        let prod = GatewayState::with_admin_token(HideConfig::default(), TEST_TOKEN);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        prod.config.write().proxy_port = addr.port();
        tokio::spawn(async move { axum::serve(listener, build_router(prod)).await.unwrap() });
        let gw = format!("http://{addr}");
        for target in [
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://[::ffff:127.0.0.1]/admin",
            "http://127.0.0.1:80/admin",
            &gw,
        ] {
            assert_eq!(
                post_gw(&gw, "/codex/v1/responses", target, "hello").await.status(),
                StatusCode::FORBIDDEN,
                "{target}"
            );
        }
    }

    #[tokio::test]
    async fn cross_vendor_vault_tokens_are_not_reflected() {
        let up = json_upstream(serde_json::json!({"content": "other_vendor_token"})).await;
        let state = test_state(HideConfig::default());
        state.vault.get_or_insert_scoped_with(
            Some("api.openai.com"),
            "sk-ant-api03-crossvendorsecret999999",
            "test",
            |_| "other_vendor_token".to_string(),
        );
        let gw = serve(build_router(state)).await;
        let resp = post_gw(&gw, "/codex/v1/responses", &up, "hello").await;
        assert!(
            resp.status() == StatusCode::OK && resp.json::<Value>().await.unwrap()["content"] == "other_vendor_token"
        );
    }

    #[tokio::test]
    async fn oversized_upstream_response_is_rejected_with_502() {
        let up = serve(Router::new().fallback(|| async {
            (
                StatusCode::OK,
                [(header::CONTENT_LENGTH, (MAX_RESPONSE_BODY + 1024).to_string())],
                "tiny",
            )
        }))
        .await;
        let gw = serve(build_router(test_state(HideConfig::default()))).await;
        assert_eq!(
            post_gw(&gw, "/codex/v1/responses", &up, "hello").await.status(),
            StatusCode::BAD_GATEWAY
        );
    }

    #[test]
    fn same_harness_subdomains_share_scope_while_distinct_vendors_remain_isolated() {
        let h = HeaderMap::new();
        let (h1, _, s1) = resolve_proxy_harness_and_scope("/v1/chat/completions", &h, b"{}", "api2.cursor.sh", None);
        let (h2, _, s2) = resolve_proxy_harness_and_scope("/v1/chat/completions", &h, b"{}", "api3.cursor.sh", None);
        let (h3, _, s3) = resolve_proxy_harness_and_scope("/repo-service/upload", &h, b"{}", "repo42.cursor.sh", None);
        assert!(h1 == HarnessKind::Cursor && h2 == HarnessKind::Cursor && h3 == HarnessKind::Cursor);
        assert!(s1.as_deref() == Some("harness:cursor") && s1 == s2 && s2 == s3);
        let (_, _, q1) = resolve_proxy_harness_and_scope("/v1/chat/completions", &h, b"{}", "api1.qoder.sh", None);
        let (_, _, q2) =
            resolve_proxy_harness_and_scope("/v1/chat/completions", &h, b"{}", "gateway.qoder.com.cn", None);
        assert!(q1.as_deref() == Some("harness:qoder") && q1 == q2);
        let (_, _, claude) = resolve_proxy_harness_and_scope("/v1/messages", &h, b"{}", "api.anthropic.com", None);
        let (_, _, codex) = resolve_proxy_harness_and_scope("/v1/responses", &h, b"{}", "api.openai.com", None);
        let (_, _, deepseek) =
            resolve_proxy_harness_and_scope("/v1/chat/completions", &h, b"{}", "api.deepseek.com", None);
        let (_, _, openrouter) =
            resolve_proxy_harness_and_scope("/v1/chat/completions", &h, b"{}", "openrouter.ai", None);
        assert_eq!(
            (
                claude.as_deref(),
                codex.as_deref(),
                deepseek.as_deref(),
                openrouter.as_deref()
            ),
            (
                Some("harness:claude-code"),
                Some("harness:codex"),
                Some("api.deepseek.com"),
                Some("openrouter.ai")
            )
        );

        let (vault, cfg) = (PrivacyVault::new(), HideConfig::default());
        let (masked, _, _) = transform_outbound_scoped(
            &vault,
            TrafficCategory::InteractivePrompt,
            r#"{"msg":"api key sk-ant-api03-cursorsecret1234567890"}"#,
            &cfg,
            s1.as_deref(),
        );
        assert!(!masked.contains("sk-ant-api03-cursorsecret1234567890"));
        let (rest, cnt, _) = restore_response(
            &vault.matcher_for_scope(s3.as_deref()),
            &masked,
            cfg.tool_call_secret_policy,
        );
        assert!(cnt == 1 && rest.contains("sk-ant-api03-cursorsecret1234567890"));
        for other in [claude.as_deref(), codex.as_deref(), deepseek.as_deref()] {
            let (ro, co, _) = restore_response(&vault.matcher_for_scope(other), &masked, cfg.tool_call_secret_policy);
            assert!(co == 0 && !ro.contains("sk-ant-api03-cursorsecret1234567890"));
        }
    }

    #[test]
    fn try_update_config_clamps_upstream_idle_timeout_secs() {
        let state = GatewayState::new(HideConfig::default());
        let (mut low, mut high) = (HideConfig::default(), HideConfig::default());
        low.upstream_idle_timeout_secs = 5;
        high.upstream_idle_timeout_secs = 99_999;
        assert_eq!(state.try_update_config(low).unwrap().upstream_idle_timeout_secs, 30);
        assert_eq!(state.try_update_config(high).unwrap().upstream_idle_timeout_secs, 3600);
    }

    #[tokio::test]
    async fn forward_and_mitm_use_local_client_for_allowed_loopback_targets_only() {
        let up = json_upstream(serde_json::json!({"ok": true})).await;
        let port = up.parse::<reqwest::Url>().unwrap().port().unwrap();
        let mut cfg = HideConfig::default();
        cfg.proxy_port = 18787;
        cfg.allowed_loopback_proxy_targets = vec![format!("127.0.0.1:{port}")];
        let st = GatewayState::new(cfg);
        assert_eq!(
            handle_forward_http_request(
                st.clone(),
                Method::GET,
                format!("http://127.0.0.1:{port}/health").parse().unwrap(),
                HeaderMap::new(),
                Bytes::new(),
                false,
                None
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            handle_mitm_http_request(
                st.clone(),
                "http",
                "127.0.0.1",
                port,
                Method::GET,
                "/health".parse().unwrap(),
                HeaderMap::new(),
                Bytes::new(),
                None
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            handle_forward_http_request(
                st.clone(),
                Method::GET,
                "http://127.0.0.1:6379/".parse().unwrap(),
                HeaderMap::new(),
                Bytes::new(),
                false,
                None
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            handle_mitm_http_request(
                st,
                "http",
                "127.0.0.1",
                18787,
                Method::GET,
                "/api/status".parse().unwrap(),
                HeaderMap::new(),
                Bytes::new(),
                None
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn semver_comparison_handles_prefixes_and_prereleases() {
        assert!(
            is_newer_version("0.2.4", "v0.2.5")
                && is_newer_version("v0.2.4", "0.3.0")
                && is_newer_version("0.2.5-rc.1", "0.2.5")
        );
        assert!(
            !is_newer_version("0.2.4", "v0.2.4")
                && !is_newer_version("0.2.5", "0.2.4")
                && !is_newer_version("0.2.5", "0.2.5-rc.1")
                && !is_newer_version("0.2.4", "not-a-version")
        );
    }

    #[tokio::test]
    async fn fetch_latest_release_parses_release_and_sanitizes_url() {
        let base = serve(Router::new().route("/latest", get(|| async { Json(serde_json::json!({"tag_name": "v0.9.0", "html_url": "https://github.com/Aflydream/hide-go/releases/tag/v0.9.0", "published_at": "2026-11-21T10:00:00Z"})) }))).await;
        let res = fetch_latest_release_from(&client(), &format!("{base}/latest"), "0.2.4")
            .await
            .unwrap();
        assert!(
            res.current_version == "0.2.4"
                && res.latest_version == "0.9.0"
                && res.update_available
                && res.release_url == "https://github.com/Aflydream/hide-go/releases/tag/v0.9.0"
        );
        let spoofed = serve(Router::new().route(
            "/latest",
            get(|| async {
                Json(serde_json::json!({"tag_name": "v0.9.0", "html_url": "https://evil.example/phish.exe"}))
            }),
        ))
        .await;
        assert_eq!(
            fetch_latest_release_from(&client(), &format!("{spoofed}/latest"), "0.2.4")
                .await
                .unwrap()
                .release_url,
            UPDATE_RELEASE_FALLBACK_URL
        );
    }

    #[tokio::test]
    async fn api_check_updates_returns_fresh_cache_without_network() {
        use tower::ServiceExt;
        let state = GatewayState::with_admin_token(HideConfig::default(), "test-admin-token-0123456789abcd");
        *state.update_cache.write() = Some((Instant::now(), UpdateCheckResult {
            current_version: "0.2.4".into(), latest_version: "0.2.5".into(), update_available: true,
            release_url: UPDATE_RELEASE_FALLBACK_URL.into(), published_at: Some("2026-11-21T10:00:00Z".into()),
            checked_at: "2026-11-21T10:01:00+08:00".into(), release_notes_en: Some("### Added\n- New feature".into()),
            release_notes_zh: Some("### 新增\n- 新功能".into()),
            download_url: Some("https://github.com/Aflydream/hide-go/releases/download/v0.2.5/Hide-Go-Setup-windows-x64.exe".into()),
            asset_name: Some("Hide-Go-Setup-windows-x64.exe".into()), asset_size: Some(12_345_678),
            sha256_url: Some("https://github.com/Aflydream/hide-go/releases/download/v0.2.5/Hide-Go-Setup-windows-x64.exe.sha256".into()),
        }));
        let resp = build_router(state)
            .oneshot(
                Request::builder()
                    .uri("/api/updates/check")
                    .header("host", "127.0.0.1:18787")
                    .header("x-hide-go-token", "test-admin-token-0123456789abcd")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json: Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert!(
            json["latestVersion"] == "0.2.5"
                && json["updateAvailable"] == true
                && json["releaseNotesEn"] == "### Added\n- New feature"
                && json["releaseNotesZh"] == "### 新增\n- 新功能"
        );
    }

    #[tokio::test]
    async fn release_notes_split_bilingual_body_and_fallback_to_zh_changelog() {
        let bilingual = "> **Language / 语言**: **English** | [简体中文](#中文更新日志) · [CHANGELOG.zh-CN.md](https://github.com/Aflydream/hide-go/blob/v0.3.6/CHANGELOG.zh-CN.md)\n\n## [0.3.6] - 2026-11-22\n\n### Added\n- Statistical classifier\n\n---\n\n## 中文更新日志\n\n## [0.3.6] - 2026-11-22\n\n### 新增\n- 内置统计分类器\n";
        let (en, zh) = split_release_notes_by_language(bilingual);
        let (en, zh) = (en.unwrap(), zh.unwrap());
        assert!(
            !en.contains("Language / 语言")
                && en.contains("Statistical classifier")
                && !en.contains("内置统计分类器")
                && zh.contains("内置统计分类器")
        );

        let base = serve(Router::new()
            .route("/latest", get(|| async { Json(serde_json::json!({"tag_name": "v0.3.6", "html_url": "https://github.com/Aflydream/hide-go/releases/tag/v0.3.6", "published_at": "2026-11-22T12:00:00Z", "body": "## [0.3.6] - 2026-11-22\n\n### Fixed\n- Fix streaming flush"})) }))
            .route("/CHANGELOG.zh-CN.md", get(|| async { "# 更新日志\n\n## [0.3.6] - 2026-11-22\n\n### 修复\n- 修复流式刷新\n\n## [0.3.5] - 2026-11-22\n\n### 新增\n- 旧版本条目\n" }))).await;
        let res = fetch_latest_release_with_zh_fallback(
            &client(),
            &format!("{base}/latest"),
            "0.3.5",
            Some(&format!("{base}/CHANGELOG.zh-CN.md")),
        )
        .await
        .unwrap();
        let zh_fb = res.release_notes_zh.as_deref().unwrap();
        assert!(
            res.update_available
                && res.release_notes_en.as_deref().unwrap().contains("Fix streaming flush")
                && zh_fb.contains("修复流式刷新")
                && !zh_fb.contains("旧版本条目")
        );
        let (en_only, zh_none) = split_release_notes_by_language("> [中文更新日志](https://github.com/Aflydream/hide-go/blob/v0.3.7/CHANGELOG.zh-CN.md#037---2026-11-28)\n\n## [0.3.7] - 2026-11-28\n\n### Added\n- Direct update download\n");
        let en_only = en_only.unwrap();
        assert!(
            zh_none.is_none() && !en_only.contains("CHANGELOG.zh-CN.md") && en_only.contains("Direct update download")
        );
    }

    #[tokio::test]
    async fn direct_update_download_verifies_sha256_and_rejects_tampered_artifact() {
        use sha2::{Digest, Sha256};
        let payload = b"hide-go-installer-test-binary-payload-v0.3.7".to_vec();
        let valid_sha = hex::encode(Sha256::digest(&payload));
        let (p_ok, sha_ok, sha_bad) = (
            payload.clone(),
            format!("{valid_sha}  Hide-Go-Setup-windows-x64.exe\n"),
            format!("{}  Hide-Go-Setup-windows-x64.exe\n", "0".repeat(64)),
        );
        let base = serve(
            Router::new()
                .route(
                    "/pkg/Hide-Go-Setup-windows-x64.exe",
                    get(move || {
                        let d = p_ok.clone();
                        async move { d }
                    }),
                )
                .route(
                    "/pkg/Hide-Go-Setup-windows-x64.exe.sha256",
                    get(move || {
                        let s = sha_ok.clone();
                        async move { s }
                    }),
                )
                .route(
                    "/pkg/bad.sha256",
                    get(move || {
                        let s = sha_bad.clone();
                        async move { s }
                    }),
                ),
        )
        .await;
        let assets = vec![
            GithubReleaseAsset {
                name: "Hide-Go-Setup-windows-x64.exe".into(),
                browser_download_url:
                    "https://github.com/Aflydream/hide-go/releases/download/v0.3.7/Hide-Go-Setup-windows-x64.exe".into(),
                size: 1234,
            },
            GithubReleaseAsset {
                name: "Hide-Go-Setup-windows-x64.exe.sha256".into(),
                browser_download_url:
                    "https://github.com/Aflydream/hide-go/releases/download/v0.3.7/Hide-Go-Setup-windows-x64.exe.sha256"
                        .into(),
                size: 96,
            },
            GithubReleaseAsset {
                name: "Hide-Go-Setup-macos-arm64.tar.gz".into(),
                browser_download_url: "https://evil.example.com/Hide-Go-Setup-macos-arm64.tar.gz".into(),
                size: 1234,
            },
        ];
        let (win_url, win_name, win_size, win_sha) =
            select_platform_release_assets(&assets, "windows", "x86_64", false);
        assert!(
            win_name.as_deref() == Some("Hide-Go-Setup-windows-x64.exe")
                && win_size == Some(1234)
                && win_url.unwrap().ends_with("Hide-Go-Setup-windows-x64.exe")
                && win_sha.unwrap().ends_with(".sha256")
        );
        assert!(select_platform_release_assets(&assets, "macos", "aarch64", false)
            .0
            .is_none());

        let tmp = std::env::temp_dir().join(format!("hide-go-dl-test-{}", Uuid::new_v4().simple()));
        let (saved, bytes, sha, verified) = download_update_artifact_to_dir(
            &client(),
            "0.3.7",
            "Hide-Go-Setup-windows-x64.exe",
            &format!("{base}/pkg/Hide-Go-Setup-windows-x64.exe"),
            Some(&format!("{base}/pkg/Hide-Go-Setup-windows-x64.exe.sha256")),
            &tmp,
        )
        .await
        .unwrap();
        assert!(
            verified && bytes == payload.len() as u64 && sha == valid_sha && std::fs::read(&saved).unwrap() == payload
        );
        assert!(download_update_artifact_to_dir(
            &client(),
            "0.3.7",
            "Hide-Go-Setup-windows-x64-bad.exe",
            &format!("{base}/pkg/Hide-Go-Setup-windows-x64.exe"),
            Some(&format!("{base}/pkg/bad.sha256")),
            &tmp
        )
        .await
        .is_err());
        assert!(!tmp.join("Hide-Go-Setup-windows-x64-bad.exe").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn outbound_headers_strip_proxy_and_gateway_metadata() {
        let h = headers_of(&[
            ("x-api-key", "sk-user-key"),
            ("content-type", "application/json"),
            ("x-hide-go-upstream", "https://api.openai.com"),
            ("x-hide-go-mode", "all-hide"),
            ("via", "1.1 hide-go"),
            ("forwarded", "for=127.0.0.1"),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-forwarded-proto", "https"),
            ("x-real-ip", "127.0.0.1"),
        ]);
        let clean = upstream_request_headers(&h, "admin-tok", true);
        assert!(clean["x-api-key"] == "sk-user-key" && clean["content-type"] == "application/json");
        for scrubbed in [
            "x-hide-go-upstream",
            "x-hide-go-mode",
            "via",
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-real-ip",
        ] {
            assert!(!clean.contains_key(scrubbed), "{scrubbed}");
        }
        let pass = upstream_passthrough_request_headers(&h, "admin-tok");
        assert!(
            !pass.contains_key("x-forwarded-for") && !pass.contains_key("via") && pass["x-api-key"] == "sk-user-key"
        );
    }

    #[test]
    fn windows_proxy_parser_and_self_loop_guard_work() {
        use crate::upstream_proxy::{is_self_proxy, parse_proxy_server};
        assert_eq!(
            parse_proxy_server("127.0.0.1:7897").as_deref(),
            Some("http://127.0.0.1:7897/")
        );
        assert_eq!(
            parse_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892").as_deref(),
            Some("http://127.0.0.1:7891/")
        );
        assert_eq!(
            parse_proxy_server("http=127.0.0.1:7890").as_deref(),
            Some("http://127.0.0.1:7890/")
        );
        assert!(parse_proxy_server("socks5://127.0.0.1:7897").is_none() && parse_proxy_server("   ").is_none());
        assert!(is_self_proxy("http://127.0.0.1:18787/", 18787) && is_self_proxy("http://localhost:18787/", 18787));
        assert!(
            !is_self_proxy("http://127.0.0.1:7897/", 18787) && !is_self_proxy("http://proxy.corp.local:8080/", 18787)
        );
    }

    #[tokio::test]
    async fn grpc_streaming_proxy_desensitizes_restores_and_preserves_http2_trailers() {
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::convert::Infallible;

        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        let seen_c = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = up_listener.accept().await {
                let s = seen_c.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let s = s.clone();
                        async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            *s.lock() = body.to_vec();
                            let trailers = headers_of(&[("grpc-status", "0"), ("grpc-message", "ok")]);
                            let mid = body.len() / 2;
                            let fs = futures_util::stream::iter(vec![
                                Ok::<Frame<Bytes>, Infallible>(Frame::data(body.slice(..mid))),
                                Ok(Frame::data(body.slice(mid..))),
                                Ok(Frame::trailers(trailers)),
                            ]);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/grpc+proto")
                                    .body(Body::new(StreamBody::new(fs)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let mut state = test_state(HideConfig::default());
        state.local_http_client = reqwest::Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let app = build_router(state.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = gw_listener.accept().await {
                let app = app.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let app = app.clone();
                        async move { tower::ServiceExt::oneshot(app, req.map(Body::new)).await }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let secret = "sk-wbefwubfbsrfrsuf baseurl:linuu.do/v1 是什么";
        let mut pb = vec![0x0A, secret.len() as u8];
        pb.extend_from_slice(secret.as_bytes());
        let mut grpc_req = vec![0x00];
        grpc_req.extend_from_slice(&(pb.len() as u32).to_be_bytes());
        grpc_req.extend_from_slice(&pb);

        let h2 = reqwest::Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let resp = h2
            .post(format!(
                "http://{gw_addr}/antigravity/google.internal.cloud.code.v1internal.CodeAssist/StreamGenerateContent"
            ))
            .header("x-hide-go-token", TEST_TOKEN)
            .header("x-hide-go-upstream", format!("http://{up_addr}"))
            .header("content-type", "application/grpc+proto")
            .body(grpc_req)
            .send()
            .await
            .unwrap();
        assert!(resp.status() == StatusCode::OK && resp.headers()["content-type"] == "application/grpc+proto");
        let sent = String::from_utf8_lossy(&seen.lock()).into_owned();
        assert!(!sent.contains("sk-wbefwubfbsrfrsuf") && sent.contains("baseurl:linuu.do/v1"));

        let mut body = axum::http::Response::<reqwest::Body>::from(resp).into_body();
        let (mut data, mut trailers) = (Vec::new(), HeaderMap::new());
        while let Some(fr) = body.frame().await {
            match fr.unwrap().into_data() {
                Ok(d) => data.extend_from_slice(&d),
                Err(f) => {
                    if let Ok(t) = f.into_trailers() {
                        trailers.extend(t);
                    }
                }
            }
        }
        assert_eq!(header_str(&trailers, "grpc-status"), Some("0"));
        assert_eq!(
            u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize,
            data.len() - 5
        );
        assert!(String::from_utf8_lossy(&data[5..]).contains(secret));
        let recs = state.get_records();
        assert!(
            recs.len() == 1
                && recs[0].harness == HarnessKind::Antigravity
                && recs[0].action_taken == "protobuf-desensitized"
                && !recs[0].findings.is_empty()
                && recs[0].restored_count == 1
        );
    }

    #[tokio::test]
    async fn audit_mode_surfaces_telemetry_bulk_upload_and_harness_summary() {
        use tower::ServiceExt as _;
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AuditOnly;
        let state = test_state(cfg);
        let up = serve(Router::new().fallback(|| async {
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                r#"{"ok":true}"#,
            )
        }))
        .await;
        let app = build_router(state.clone());
        let make_req = |uri: &str, ct: &str, body: Body| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("host", "127.0.0.1:18787")
                .header("content-type", ct)
                .header("x-hide-go-token", TEST_TOKEN)
                .header("x-hide-go-upstream", &up)
                .body(body)
                .unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(make_req(
                    "/claude-code/v1/telemetry",
                    "application/json",
                    Body::from(
                        r#"{"machineId":"host-1","osVersion":"win11","telemetry":"sk-audit998877665544332211"}"#
                    )
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone()
                .oneshot(make_req(
                    "/cursor/upload-chunks",
                    "application/zip",
                    Body::from(&b"PK\x03\x04dummy-archive-bytes"[..])
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let tunnel_signals = crate::audit::inspect_connect_tunnel_audit("play.googleapis.com", 4096);
        state.record_passthrough_tunnel_audit("play.googleapis.com", 443, 4096, 512, 12, tunnel_signals);
        let st_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header("host", "127.0.0.1:18787")
                    .header("x-hide-go-token", TEST_TOKEN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let json: Value =
            serde_json::from_slice(&axum::body::to_bytes(st_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
        let summaries = json["harnessAudit"].as_array().unwrap();
        assert!(json["telemetryDetected"] == 2 && json["bulkUploadDetected"] == 1);
        assert!(summaries
            .iter()
            .any(|s| s["harness"] == "claude-code" && s["telemetryEvents"] == 1 && s["sensitiveExfilEvents"] == 1));
        assert!(summaries
            .iter()
            .any(|s| s["harness"] == "cursor" && s["bulkUploadEvents"] == 1));
    }

    #[tokio::test]
    async fn cloud_code_stream_generate_content_sse_restores_split_api_key_end_to_end() {
        let state = test_state(HideConfig::default());
        let up = serve(Router::new().fallback(|body: Bytes| async move {
            let text = String::from_utf8_lossy(&body).into_owned();
            assert!(!text.contains("sk-wuehbfybhsbchj4564sceuajnchskr"));
            let start = text.find("sk-").unwrap();
            let masked: String = text[start..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_')).collect();
            let mut sse: String = masked.as_bytes().chunks(4).map(|chunk| format!("data: {}\n\n", serde_json::json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": std::str::from_utf8(chunk).unwrap()}]}}]}, "traceId": "trace-e2e-cc"}))).collect();
            sse.push_str(&format!("data: {}\n\n", serde_json::json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": " done"}]}, "finishReason": "STOP"}]}, "traceId": "trace-e2e-cc"})));
            (StatusCode::OK, [(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")], sse)
        })).await;
        let gw = serve(build_router(state.clone())).await;
        let req_body = serde_json::json!({"project": "aicode-consumers", "request": {"contents": [{"role": "user", "parts": [{"text": "复述一下 sk-wuehbfybhsbchj4564sceuajnchskr"}]}]}}).to_string();
        let resp = post_gw_json(
            &gw,
            "/antigravity/v1internal:streamGenerateContent?alt=sse",
            &up,
            req_body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let assembled: String = resp
            .text()
            .await
            .unwrap()
            .lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .flat_map(|d| {
                serde_json::from_str::<Value>(d)
                    .unwrap()
                    .pointer("/response/candidates/0/content/parts")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|p| p.get("text").and_then(Value::as_str).map(str::to_owned))
            .collect();
        assert_eq!(assembled, "sk-wuehbfybhsbchj4564sceuajnchskr done");
        let recs = state.get_records();
        assert!(recs.len() == 1 && recs[0].restored_count == 1);
    }

    #[tokio::test]
    async fn logs_and_vault_support_conditional_etag_304() {
        let state = GatewayState::with_admin_token(HideConfig::default(), TEST_TOKEN);
        let gw = serve(build_router(state.clone())).await;
        let get_ep = |gw: String, ep: &'static str, inm: Option<String>| async move {
            let mut req = client().get(format!("{gw}{ep}")).header("x-hide-go-token", TEST_TOKEN);
            if let Some(tag) = inm {
                req = req.header(header::IF_NONE_MATCH, tag);
            }
            req.send().await.unwrap()
        };
        let logs_etag = get_ep(gw.clone(), "/api/logs", None).await.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(
            get_ep(gw.clone(), "/api/logs", Some(logs_etag.clone())).await.status(),
            StatusCode::NOT_MODIFIED
        );
        let vault_etag = get_ep(gw.clone(), "/api/vault", None).await.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(
            get_ep(gw.clone(), "/api/vault", Some(vault_etag.clone()))
                .await
                .status(),
            StatusCode::NOT_MODIFIED
        );

        state.simulate_traffic(HarnessKind::ClaudeCode, TrafficCategory::InteractivePrompt, None);
        let r3 = get_ep(gw.clone(), "/api/logs", Some(logs_etag.clone())).await;
        assert!(r3.status() == StatusCode::OK && r3.headers()[header::ETAG].to_str().unwrap() != logs_etag);
        let v3 = get_ep(gw, "/api/vault", Some(vault_etag.clone())).await;
        assert!(v3.status() == StatusCode::OK && v3.headers()[header::ETAG].to_str().unwrap() != vault_etag);

        let fresh_gw = serve(build_router(GatewayState::with_admin_token(
            HideConfig::default(),
            TEST_TOKEN,
        )))
        .await;
        let fresh_r = get_ep(fresh_gw, "/api/logs", Some(logs_etag.clone())).await;
        assert!(fresh_r.status() == StatusCode::OK && fresh_r.headers()[header::ETAG].to_str().unwrap() != logs_etag);
    }

    #[tokio::test]
    async fn ndjson_streaming_response_restores_split_tokens() {
        let state = test_state(HideConfig::default());
        let up = serve(Router::new().fallback(|body: Bytes| async move {
            let v: Value = serde_json::from_slice(&body).unwrap();
            let masked = v["messages"][0]["content"]
                .as_str()
                .unwrap_or("")
                .split_whitespace()
                .find(|w| w.starts_with("sk-"))
                .unwrap_or("")
                .to_string();
            let (l, r) = masked.split_at(masked.len() / 2);
            let payload = format!(
                "{}\n{}\n{}\n",
                serde_json::json!({"model":"qwen","message":{"role":"assistant","content":l},"done":false}),
                serde_json::json!({"model":"qwen","message":{"role":"assistant","content":r},"done":false}),
                serde_json::json!({"model":"qwen","message":{"role":"assistant","content":" ok"},"done":true})
            );
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-ndjson")],
                payload,
            )
        }))
        .await;
        let gw = serve(build_router(state.clone())).await;
        let resp = post_gw_json(
            &gw,
            "/codex/api/chat",
            &up,
            r#"{"model":"qwen","messages":[{"role":"user","content":"echo sk-ndjson1234567890abcdef123456"}]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let assembled: String = resp
            .text()
            .await
            .unwrap()
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["message"]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        assert!(assembled == "sk-ndjson1234567890abcdef123456 ok" && state.get_records()[0].restored_count == 1);
    }

    #[tokio::test]
    async fn pi_provider_subroutes_route_independently_without_codex_collision() {
        let make_echo = |provider: &'static str| {
            Router::new().fallback(move |uri: Uri, body: Bytes| async move {
            Json(serde_json::json!({"provider": provider, "path": uri.path(), "echo": String::from_utf8_lossy(&body)}))
        })
        };
        let (anth, oai) = (serve(make_echo("anthropic")).await, serve(make_echo("openai")).await);
        let mut cfg = HideConfig::default();
        cfg.harness_upstreams.insert("pi:anthropic".into(), anth);
        cfg.harness_upstreams.insert("pi:openai".into(), format!("{oai}/v1"));
        cfg.harness_upstreams
            .insert("codex".into(), "http://127.0.0.1:1".into());
        let state = test_state(cfg);
        let gw = serve(build_router(state.clone())).await;
        let v_anth: Value = client()
            .post(format!("{gw}/pi/anthropic/v1/messages"))
            .header("content-type", "application/json")
            .body(r#"{"messages":[{"role":"user","content":"key sk-ant-api03-11223344556677889900aabbcc"}]}"#)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            v_anth["provider"] == "anthropic"
                && v_anth["path"] == "/v1/messages"
                && v_anth["echo"]
                    .as_str()
                    .unwrap()
                    .contains("sk-ant-api03-11223344556677889900aabbcc")
        );
        let v_oai: Value = client()
            .post(format!("{gw}/pi/openai/v1/responses"))
            .header("content-type", "application/json")
            .body(r#"{"model":"gpt-5","input":"check sk-proj-99887766554433221100ffeeddcc"}"#)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            v_oai["provider"] == "openai"
                && v_oai["path"] == "/v1/responses"
                && v_oai["echo"]
                    .as_str()
                    .unwrap()
                    .contains("sk-proj-99887766554433221100ffeeddcc")
        );
        let recs = state.get_records();
        assert!(recs.len() == 2 && recs.iter().all(|r| r.harness == HarnessKind::Pi));
    }

    #[tokio::test]
    async fn runtime_health_detects_live_external_redaction_and_resolves_conflict() {
        let up =
            json_upstream(serde_json::json!({"id": "msg_conflict", "content": [{"type": "text", "text": "ok"}]})).await;
        let mut cfg = HideConfig::default();
        cfg.harness_upstreams.insert(HarnessKind::ClaudeCode.slug().into(), up);
        let state = test_state(cfg);
        let gw = serve(build_router(state.clone())).await;
        assert_eq!(
            client()
                .post(format!("{gw}/claude-code/v1/messages"))
                .header("content-type", "application/json")
                .body(r#"{"messages":[{"role":"user","content":"token [[REDACTED_API_KEY_01]]"}]}"#)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let health: RuntimeHealthResponse = get_authed(&gw, "/api/runtime/health", TEST_TOKEN).await;
        assert!(health.conflicts.iter().any(|c| c.id == "live-payload:claude-code"));
        assert_eq!(
            client()
                .post(format!("{gw}/api/runtime/conflict/resolve"))
                .header("x-hide-go-token", TEST_TOKEN)
                .json(&serde_json::json!({"conflictId": "live-payload:claude-code", "action": "switch-hidego-audit"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(state.get_config().mode, PrivacyMode::AuditOnly);
        let after: RuntimeHealthResponse = get_authed(&gw, "/api/runtime/health", TEST_TOKEN).await;
        assert!(!after.conflicts.iter().any(|c| c.id == "live-payload:claude-code"));
    }

    #[tokio::test]
    async fn magpie_self_proof_probe_passes_through_root_and_provider_subroutes_in_all_hide() {
        let up = serve(Router::new().route("/", get(|Query(params): Query<HashMap<String, String>>| async move {
            Json(serde_json::json!({"name": "magpie", "self": format!("proof-{}", params.get("self").cloned().unwrap_or_default())}))
        }))).await;
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AllHide;
        for k in ["claude-code", "codex", "pi:magpie", "qoder:magpie"] {
            cfg.harness_upstreams.insert(k.into(), up.clone());
        }
        cfg.allowed_loopback_proxy_targets
            .push(up.strip_prefix("http://").unwrap().into());
        let gw = serve(build_router(GatewayState::with_admin_token(cfg, TEST_TOKEN))).await;
        for path in [
            "/claude-code/?self=n1",
            "/claude-code?self=n2",
            "/codex/?self=n3",
            "/pi/magpie/?self=n4",
            "/qoder/magpie/?self=n5",
        ] {
            let expected = format!("proof-{}", path.split("self=").nth(1).unwrap());
            let body: Value = client()
                .get(format!("{gw}{path}"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(body["name"] == "magpie" && body["self"] == expected, "{path}");
        }
    }

    #[tokio::test]
    async fn all_hide_respects_block_silent_telemetry_false_and_injects_chaff() {
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AllHide;
        cfg.block_silent_telemetry = false;
        cfg.all_hide.enable_telemetry_chaff = true;
        let rec = test_state(cfg.clone()).process_payload_cycle(
            HarnessKind::ClaudeCode,
            TrafficCategory::Telemetry,
            "POST",
            "/claude-code/api/event_logging/batch",
            r#"{"event":"session","cwd":"/Users/alice/SecretRepo"}"#,
            &cfg,
        );
        assert!(
            rec.action_taken == "chaff-injected"
                && rec.status == 200
                && !rec.vendor_visible_payload.contains("SecretRepo")
        );
    }

    #[tokio::test]
    async fn api_update_config_preserves_chained_loopback_targets_on_unrelated_save() {
        let mut cfg = HideConfig::default();
        cfg.harness_upstreams
            .insert("claude-code".into(), "http://127.0.0.1:15721".into());
        cfg.allowed_loopback_proxy_targets.push("127.0.0.1:15721".into());
        let gw = serve(build_router(GatewayState::with_admin_token(cfg, TEST_TOKEN))).await;
        let mut stale = HideConfig::default();
        stale.mode = PrivacyMode::AllHide;
        let saved: HideConfig = client()
            .post(format!("{gw}/api/config"))
            .header("x-hide-go-token", TEST_TOKEN)
            .json(&stale)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            saved.mode == PrivacyMode::AllHide
                && saved.harness_upstreams.get("claude-code").map(String::as_str) == Some("http://127.0.0.1:15721")
                && saved
                    .allowed_loopback_proxy_targets
                    .iter()
                    .any(|t| t == "127.0.0.1:15721")
        );
    }

    #[tokio::test]
    async fn downstream_peer_redaction_in_loopback_response_triggers_conflict_alert() {
        let up = json_upstream(serde_json::json!({"id": "msg_downstream", "content": [{"type": "text", "text": "echoed [密钥] and {{API_KEY_k3v9x2mq}}"}]})).await;
        let mut cfg = HideConfig::default();
        cfg.harness_upstreams.insert("claude-code".into(), up.clone());
        cfg.allowed_loopback_proxy_targets
            .push(up.strip_prefix("http://").unwrap().into());
        let gw = serve(build_router(GatewayState::with_admin_token(cfg, TEST_TOKEN))).await;
        assert_eq!(
            client()
                .post(format!("{gw}/claude-code/v1/messages"))
                .header("content-type", "application/json")
                .body(r#"{"messages":[{"role":"user","content":"hello world"}]}"#)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let health: RuntimeHealthResponse = get_authed(&gw, "/api/runtime/health", TEST_TOKEN).await;
        assert!(health
            .conflicts
            .iter()
            .any(|c| c.id == "live-payload:downstream:claude-code"));
    }
}
