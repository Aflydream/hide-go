//! Single-port HTTP/HTTPS forward proxy (`HTTP CONNECT` + selective AI-host TLS MITM).

use crate::ca::validate_leaf_host;
use crate::config::HideConfig;
use crate::protobuf::detect_protobuf_framing;
use crate::proxy::{
    build_router, handle_forward_http_request, handle_mitm_http_request, handle_mitm_streaming_rpc_request,
    is_known_harness_prefix, is_local_request, resolve_reverse_proxy_target, GatewayState, MAX_REQUEST_BODY,
};
use crate::upstream_proxy::{connect_via_http_proxy, detect_upstream_proxy_for_host};
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use once_cell::sync::Lazy;
use rustc_hash::FxHashSet;
use serde_json::json;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tower_service::Service;

const CONNECT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(20);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MITM_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MITM_MAX_BUF_SIZE: usize = 64 * 1024;
const MAX_WS_HANDSHAKE_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_HANDSHAKE_HEADER_LINES: usize = 128;

static EXACT_AI_MITM_HOST_SET: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "api.anthropic.com api.openai.com generativelanguage.googleapis.com cloudcode-pa.googleapis.com ",
        "daily-cloudcode-pa.googleapis.com autopush-cloudcode-pa.googleapis.com staging-cloudcode-pa.googleapis.com ",
        "cloudaicompanion.googleapis.com daily-cloudcode-pa.sandbox.googleapis.com autopush-cloudcode-pa.sandbox.googleapis.com ",
        "antigravity-pa.googleapis.com jetski-webchannel.googleapis.com aiplatform.googleapis.com api2.cursor.sh ",
        "api3.cursor.sh repo42.cursor.sh api1.qoder.sh repo1.qoder.sh gateway.qoder.com.cn repo.qoder.com.cn ",
        "openapi.qoder.com.cn qts.qoder.com.cn dashscope.aliyuncs.com dashscope-intl.aliyuncs.com open.bigmodel.cn ",
        "api.z.ai api.x.ai cli-chat-proxy.grok.com api.deepseek.com openrouter.ai api.groq.com api.mistral.ai ",
        "api.together.xyz api.together.ai api.fireworks.ai api.perplexity.ai api.zcode.ai api.kimi.com api.moonshot.cn ",
        "api.moonshot.ai api.minimax.io api.minimaxi.com api.cerebras.ai router.huggingface.co integrate.api.nvidia.com ",
        "ai-gateway.vercel.sh api.individual.githubcopilot.com api.githubcopilot.com api.xiaomimimo.com ",
        "token-plan.maas.qwencloudapi.com token-plan.maas.qianwenaiapi.com radius.pi.dev api.openkodo.dev"
    )
    .split_whitespace()
    .collect()
});

static NEVER_MITM_EXACT_HOST_SET: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "oauth2.googleapis.com accounts.google.com www.googleapis.com storage.googleapis.com ",
        "auth.qoder.sh login.qoder.sh auth.qoder.com login.qoder.com auth.qoder.com.cn ",
        "openkodo.dev login.qoder.com.cn auth.cursor.sh login.cursor.sh chatgpt.com"
    )
    .split_whitespace()
    .collect()
});

const SINGLE_LABEL_AI_SUFFIXES: &[&str] = &[
    "-aiplatform.googleapis.com",
    "-generativelanguage.googleapis.com",
    "-cloudaicompanion.googleapis.com",
    "-cloudcode-pa.googleapis.com",
    "-cloudcode-pa.sandbox.googleapis.com",
    "-antigravity-pa.googleapis.com",
    "-antigravity-pa.sandbox.googleapis.com",
];

const WILDCARD_AI_DOMAINS: &[&str] = &[
    "*.cloudcode-pa.googleapis.com",
    "*.cursorapi.com",
    "*.cursor.sh",
    "*.qoder.sh",
    "*.qoder.com",
    "*.qoder.com.cn",
    "*.openai.azure.com",
];

fn normalize_host(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(t)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn match_host_pattern(host: &str, pattern: &str) -> bool {
    let pat = normalize_host(pattern);
    if pat.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        !suffix.is_empty()
            && host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host == pat
    }
}

fn is_builtin_ai_wildcard(host: &str) -> bool {
    if matches!(
        host.split('.').next().unwrap_or(""),
        "auth" | "login" | "oauth" | "oauth2" | "accounts" | "sso"
    ) {
        return false;
    }
    SINGLE_LABEL_AI_SUFFIXES
        .iter()
        .any(|s| host.strip_suffix(s).is_some_and(|p| !p.is_empty() && !p.contains('.')))
        || WILDCARD_AI_DOMAINS.iter().any(|pat| match_host_pattern(host, pat))
        || host
            .strip_prefix("bedrock-runtime.")
            .and_then(|r| r.strip_suffix(".amazonaws.com"))
            .is_some_and(|r| !r.is_empty() && !r.contains('.'))
}

pub fn is_builtin_ai_mitm_host(host: &str) -> bool {
    let norm = normalize_host(host);
    !norm.is_empty()
        && !norm.contains('*')
        && !NEVER_MITM_EXACT_HOST_SET.contains(norm.as_str())
        && (EXACT_AI_MITM_HOST_SET.contains(norm.as_str()) || is_builtin_ai_wildcard(&norm))
}

pub fn should_mitm_host(host: &str, cfg: &HideConfig) -> bool {
    let norm = normalize_host(host);
    if norm.is_empty() || norm.contains('*') || cfg.mitm_bypass_hosts.iter().any(|p| match_host_pattern(&norm, p)) {
        return false;
    }
    if cfg.mitm_extra_hosts.iter().any(|p| match_host_pattern(&norm, p)) {
        return true;
    }
    !NEVER_MITM_EXACT_HOST_SET.contains(norm.as_str())
        && (EXACT_AI_MITM_HOST_SET.contains(norm.as_str()) || is_builtin_ai_wildcard(&norm))
}

fn connect_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

fn split_authority_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let raw = authority.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) || raw.contains(['/', '@', '?', '#']) {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = rest[..close].trim();
        if host.is_empty() {
            return None;
        }
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            after.strip_prefix(':')?.parse::<u16>().ok().filter(|&p| p != 0)?
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if let Some((host_part, port_part)) = raw.rsplit_once(':') {
        if host_part.contains(':') {
            return None;
        }
        let host = host_part.trim().trim_end_matches('.');
        let port = port_part.parse::<u16>().ok().filter(|&p| p != 0)?;
        (!host.is_empty()).then(|| (host.to_ascii_lowercase(), port))
    } else {
        let host = raw.trim_end_matches('.');
        (!host.is_empty()).then(|| (host.to_ascii_lowercase(), default_port))
    }
}

fn parse_connect_authority(uri: &Uri, headers: &HeaderMap) -> Option<(String, u16)> {
    if let Some(auth) = uri.authority() {
        return split_authority_host_port(auth.as_str(), 443);
    }
    let raw = uri.to_string();
    if !raw.is_empty() && raw != "/" && !raw.starts_with('/') {
        if let Some(parsed) = split_authority_host_port(&raw, 443) {
            return Some(parsed);
        }
    }
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| split_authority_host_port(h, 443))
}

fn unwrap_mapped_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

pub(crate) fn is_non_public_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || a == 0
                || (a == 100 && (b & 0b1100_0000) == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b & 0b1111_1110) == 18)
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] == 0x0000)
                || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
                || s[0] == 0x2002
                || (s[0] == 0x0100 && s[1..4] == [0; 3])
                || (s[..4] == [0; 4] && s[4] == 0xffff && s[5] == 0)
                || s[..6] == [0; 6]
                || (s[0] == 0x0064 && s[1] == 0xff9b && (s[2..6] == [0; 4] || s[2] == 0x0001))
        }
    }
}

pub(crate) fn is_loopback_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub(crate) fn is_loopback_host_str(host: &str) -> bool {
    let norm = normalize_host(host);
    matches!(
        norm.as_str(),
        "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback"
    ) || norm.ends_with(".localhost")
        || norm.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

pub(crate) fn is_allowed_loopback_proxy_target(host: &str, port: u16, cfg: &HideConfig) -> bool {
    if port == 0 || (cfg.proxy_port != 0 && port == cfg.proxy_port) {
        return false;
    }
    let norm = normalize_host(host);
    is_loopback_host_str(&norm)
        && cfg.allowed_loopback_proxy_targets.iter().any(|entry| {
            split_authority_host_port(entry, 0).is_some_and(|(eh, ep)| {
                ep == port && {
                    let ne = normalize_host(&eh);
                    ne == norm && is_loopback_host_str(&ne)
                }
            })
        })
}

pub(crate) fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0xfd00 && s[1] == 0x0ec2 && s[7] == 0x0254)
        }
    }
}

pub(crate) fn is_cloud_metadata_hostname(host: &str) -> bool {
    let norm = normalize_host(host);
    norm.is_empty()
        || norm.chars().any(|c| c.is_control() || c.is_whitespace())
        || norm.contains(['/', '@', '?', '#', '\\', '*'])
        || matches!(
            norm.as_str(),
            "metadata.google.internal"
                | "metadata.goog"
                | "metadata"
                | "instance-data"
                | "169.254.169.254"
                | "100.100.100.200"
                | "fd00:ec2::254"
        )
}

pub(crate) fn is_forbidden_operator_upstream(host: &str, port: u16, listen_port: u16) -> bool {
    if port == 0 {
        return true;
    }
    let norm = normalize_host(host);
    is_cloud_metadata_hostname(&norm)
        || (listen_port != 0 && port == listen_port && is_loopback_host_str(&norm))
        || norm.parse::<IpAddr>().is_ok_and(is_cloud_metadata_ip)
}

fn is_numeric_ipv4_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        label.bytes().all(|b| b.is_ascii_digit())
    }
}

/// True for shorthand/octal/hex/integer IPv4 encodings (`127.1`, `2852039166`, `0177.0.0.1`, `0x7f.1`)
/// that fail `IpAddr::parse` yet are accepted by OS resolvers and HTTP proxies.
pub(crate) fn is_non_canonical_ipv4_host(norm: &str) -> bool {
    if norm.is_empty() || norm.contains(':') || norm.parse::<IpAddr>().is_ok() {
        return false;
    }
    let parts: Vec<&str> = norm.split('.').collect();
    (1..=4).contains(&parts.len()) && parts.iter().all(|p| is_numeric_ipv4_label(p))
}

pub(crate) fn is_forbidden_hostname(host: &str) -> bool {
    let norm = normalize_host(host);
    is_cloud_metadata_hostname(&norm)
        || is_non_canonical_ipv4_host(&norm)
        || matches!(
            norm.as_str(),
            "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback"
        )
        || norm.ends_with(".localhost")
        || norm.ends_with(".localdomain")
        || norm.ends_with(".internal")
}

/// Matches synthetic Fake-IP ranges returned by local TUN/proxy DNS resolvers
/// (Clash, Mihomo, Sing-box, Surge, Shadowrocket) for public domains:
/// RFC 2544 `198.18.0.0/15`, IPv6 `fc00::/18`, and `fdfe:dcba:9876::/48`.
pub(crate) fn is_tun_fake_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0b1111_1110) == 18
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] == 0xfc00 && (s[1] & 0xc000) == 0) || (s[0] == 0xfdfe && s[1] == 0xdcba && s[2] == 0x9876)
        }
    }
}

pub(crate) fn is_allowed_resolved_ip(ip: IpAddr, port: u16, listen_port: u16, allow_loopback: bool) -> bool {
    if is_loopback_ip(ip) {
        allow_loopback && port != 0 && (listen_port == 0 || port != listen_port)
    } else {
        !is_non_public_ip(ip)
    }
}

pub(crate) fn is_allowed_domain_resolved_ip(ip: IpAddr, port: u16, listen_port: u16, allow_loopback: bool) -> bool {
    is_allowed_resolved_ip(ip, port, listen_port, allow_loopback) || is_tun_fake_ip(ip)
}

fn is_proxy_target_allowed(
    host: &str,
    port: u16,
    cfg: &HideConfig,
    allow_loopback_for_tests: bool,
    base_ports: &[u16],
) -> bool {
    let explicit_lo = is_allowed_loopback_proxy_target(host, port, cfg);
    let allow_lo = allow_loopback_for_tests || explicit_lo;
    let port_ok = (port != 0 && (base_ports.contains(&port) || cfg.allowed_connect_ports.contains(&port)))
        || explicit_lo
        || (allow_loopback_for_tests && port != 0 && port != cfg.proxy_port);
    port_ok && !is_forbidden_target_host_port(host, port, cfg.proxy_port, allow_lo)
}

pub(crate) fn is_forbidden_target_host_port(host: &str, port: u16, listen_port: u16, allow_loopback: bool) -> bool {
    if port == 0 {
        return true;
    }
    let norm = normalize_host(host);
    if norm.is_empty() || (listen_port != 0 && port == listen_port && is_loopback_host_str(&norm)) {
        return true;
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return !is_allowed_resolved_ip(ip, port, listen_port, allow_loopback);
    }
    is_forbidden_hostname(&norm)
        && !(allow_loopback && is_loopback_host_str(&norm) && (listen_port == 0 || port != listen_port))
}

#[cfg(test)]
fn is_forbidden_connect_target(host: &str, port: u16, listen_port: u16) -> bool {
    is_forbidden_target_host_port(host, port, listen_port, false)
}

fn is_browser_cross_site_proxy_trigger(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN)
        || headers
            .get_all("sec-fetch-site")
            .iter()
            .any(|s| !matches!(s.to_str(), Ok("none" | "same-origin")))
}

async fn read_limited_body<B>(body: B) -> Result<Bytes, Box<Response>>
where
    B: hyper::body::Body + Send,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    match Limited::new(body, MAX_REQUEST_BODY).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) if err.downcast_ref::<LengthLimitError>().is_some() => Err(Box::new(connect_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "request body exceeds gateway limit",
        ))),
        Err(err) => Err(Box::new(connect_error(
            StatusCode::BAD_REQUEST,
            "invalid_request_body",
            format!("failed to read request body: {err}"),
        ))),
    }
}

pub(crate) fn check_proxied_host_policy(
    host: &str,
    port: u16,
    own_port: u16,
    allow_lo: bool,
) -> Result<(), &'static str> {
    if is_forbidden_hostname(host) && !(allow_lo && is_loopback_host_str(host) && (own_port == 0 || port != own_port)) {
        return Err("target hostname is blocked by gateway security policy");
    }
    if let Ok(ip) = normalize_host(host).parse::<IpAddr>() {
        if !is_allowed_resolved_ip(ip, port, own_port, allow_lo) {
            return Err("target IP is blocked by gateway security policy");
        }
    }
    Ok(())
}

async fn dial_upstream_tcp(
    host: &str,
    port: u16,
    own_port: u16,
    cfg: &HideConfig,
    allow_loopback_for_tests: bool,
    allow_operator_private: bool,
    err_prefix: &str,
) -> Result<TcpStream, Box<Response>> {
    let explicit_lo = is_allowed_loopback_proxy_target(host, port, cfg);
    let allow_lo = allow_loopback_for_tests || explicit_lo;

    let try_upstream_proxy =
        !allow_loopback_for_tests && !explicit_lo && !is_loopback_host_str(host) && !allow_operator_private;

    if try_upstream_proxy {
        if let Some(proxy_url) = detect_upstream_proxy_for_host(own_port, Some(host)) {
            if let Err(msg) = check_proxied_host_policy(host, port, own_port, allow_lo) {
                return Err(Box::new(connect_error(
                    StatusCode::FORBIDDEN,
                    "forbidden_connect_target",
                    msg,
                )));
            }
            match connect_via_http_proxy(&proxy_url, host, port, CONNECT_UPSTREAM_TIMEOUT).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(err) => {
                    let safe = crate::upstream_proxy::redact_proxy_url(&proxy_url);
                    tracing::debug!("upstream HTTP proxy CONNECT failed for {host}:{port} via {safe} ({err}); falling back to direct");
                }
            }
        }
    }

    let resolved: Vec<SocketAddr> =
        match tokio::time::timeout(CONNECT_UPSTREAM_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(addrs)) => addrs.collect(),
            Ok(Err(err)) => {
                return Err(Box::new(connect_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("{err_prefix}_dns_failed"),
                    format!("failed to resolve {host}:{port}: {err}"),
                )));
            }
            Err(_) => {
                return Err(Box::new(connect_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    &format!("{err_prefix}_dns_timeout"),
                    format!("timed out resolving {host}:{port}"),
                )));
            }
        };

    let is_ip_literal = normalize_host(host).parse::<IpAddr>().is_ok();
    let ip_ok = |ip: IpAddr| {
        if is_ip_literal {
            is_allowed_resolved_ip(ip, port, own_port, allow_lo)
        } else {
            is_allowed_domain_resolved_ip(ip, port, own_port, allow_lo)
        }
    };
    let filtered: Vec<SocketAddr> = if allow_operator_private {
        resolved
            .into_iter()
            .filter(|sa| {
                !is_cloud_metadata_ip(sa.ip()) && !(is_loopback_ip(sa.ip()) && own_port != 0 && port == own_port)
            })
            .collect()
    } else if err_prefix == "websocket" {
        resolved.into_iter().filter(|sa| ip_ok(sa.ip())).collect()
    } else {
        if resolved.is_empty()
            || resolved.iter().any(|addr| {
                if explicit_lo && !allow_loopback_for_tests {
                    !is_loopback_ip(addr.ip()) || port == 0 || (own_port != 0 && port == own_port)
                } else {
                    !ip_ok(addr.ip())
                }
            })
        {
            return Err(Box::new(connect_error(
                StatusCode::FORBIDDEN,
                "forbidden_connect_target",
                "CONNECT target resolved to a non-public IP blocked by gateway policy",
            )));
        }
        resolved
    };

    if filtered.is_empty() {
        return Err(Box::new(connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_target",
            "target resolved solely to non-public addresses",
        )));
    }

    match tokio::time::timeout(CONNECT_UPSTREAM_TIMEOUT, TcpStream::connect(filtered.as_slice())).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Ok(Err(err)) => Err(Box::new(connect_error(
            StatusCode::BAD_GATEWAY,
            &format!("{err_prefix}_upstream_failed"),
            format!("failed to connect to {host}:{port}: {err}"),
        ))),
        Err(_) => Err(Box::new(connect_error(
            StatusCode::GATEWAY_TIMEOUT,
            &format!("{err_prefix}_upstream_timeout"),
            format!("timed out connecting to {host}:{port}"),
        ))),
    }
}

/// Bidirectional TCP copy with a single pinned reusable idle timer and heap-allocated 16 KiB buffers.
async fn copy_bidirectional_with_idle_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> (u64, u64, Option<std::io::Error>)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut a_to_b, mut b_to_a) = (0u64, 0u64);
    let (mut buf_a, mut buf_b) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let (mut a_eof, mut b_eof) = (false, false);
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    while !(a_eof && b_eof) {
        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
        tokio::select! {
            res = a.read(&mut buf_a), if !a_eof => match res {
                Ok(0) => { a_eof = true; let _ = b.shutdown().await; }
                Ok(n) => {
                    if let Err(e) = b.write_all(&buf_a[..n]).await { return (a_to_b, b_to_a, Some(e)); }
                    a_to_b = a_to_b.saturating_add(n as u64);
                }
                Err(e) => return (a_to_b, b_to_a, Some(e)),
            },
            res = b.read(&mut buf_b), if !b_eof => match res {
                Ok(0) => { b_eof = true; let _ = a.shutdown().await; }
                Ok(n) => {
                    if let Err(e) = a.write_all(&buf_b[..n]).await { return (a_to_b, b_to_a, Some(e)); }
                    b_to_a = b_to_a.saturating_add(n as u64);
                }
                Err(e) => return (a_to_b, b_to_a, Some(e)),
            },
            _ = &mut sleep => {
                return (a_to_b, b_to_a, Some(std::io::Error::new(std::io::ErrorKind::TimedOut, "tunnel idle timeout")));
            }
        }
    }
    (a_to_b, b_to_a, None)
}

async fn handle_connect_tunnel(state: GatewayState, req: Request<Body>, peer_addr: Option<SocketAddr>) -> Response {
    if is_browser_cross_site_proxy_trigger(req.headers()) {
        return connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_proxy_origin",
            "cross-origin CONNECT requests are forbidden",
        );
    }
    let Some((host, port)) = parse_connect_authority(req.uri(), req.headers()) else {
        return connect_error(
            StatusCode::BAD_REQUEST,
            "invalid_connect_authority",
            "CONNECT target must be a valid host:port authority",
        );
    };
    let mut cfg = state.get_config();
    let own_port = state.bound_port();
    cfg.proxy_port = own_port;
    if !is_proxy_target_allowed(&host, port, &cfg, state.allow_loopback_for_tests, &[443]) {
        return connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_connect_target",
            "CONNECT target is blocked by gateway security policy",
        );
    }
    let Ok(permit) = state.connect_semaphore.clone().try_acquire_owned() else {
        return connect_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too_many_tunnels",
            "gateway concurrent tunnel capacity reached",
        );
    };
    let client_attr = state.resolve_peer_attribution_async(peer_addr).await;

    if !should_mitm_host(&host, &cfg) {
        state.record_connect_host(&host, port, false, false);
        let mut upstream = match dial_upstream_tcp(
            &host,
            port,
            own_port,
            &cfg,
            state.allow_loopback_for_tests,
            false,
            "connect",
        )
        .await
        {
            Ok(s) => s,
            Err(e) => return *e,
        };
        let idle = cfg.effective_upstream_idle_timeout().max(Duration::from_secs(300));
        let on_upgrade = hyper::upgrade::on(req);
        let (audit_state, audit_host, started_at) = (state.clone(), host.clone(), std::time::Instant::now());
        let active_id = if crate::audit::classify_host_risk(&audit_host) == crate::audit::HostRiskKind::Telemetry {
            let init = crate::audit::inspect_connect_tunnel_audit(&audit_host, 0);
            (!init.is_empty()).then(|| {
                audit_state.record_passthrough_tunnel_audit_with_client(
                    &audit_host,
                    port,
                    0,
                    0,
                    0,
                    init,
                    client_attr.as_ref(),
                )
            })
        } else {
            None
        };
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(upgraded) = on_upgrade.await {
                let mut client_io = TokioIo::new(upgraded);
                let (to_up, to_cli, err) =
                    copy_bidirectional_with_idle_timeout(&mut client_io, &mut upstream, idle).await;
                if let Some(e) = err {
                    tracing::debug!("TCP passthrough closed for {audit_host}:{port}: {e}");
                }
                let elapsed = started_at.elapsed().as_millis() as u64;
                let signals = crate::audit::inspect_connect_tunnel_audit_with_recv(&audit_host, to_up, to_cli);
                if let Some(id) = active_id.as_deref() {
                    audit_state.update_passthrough_tunnel_audit(id, &audit_host, port, to_up, to_cli, elapsed, signals);
                } else if !signals.is_empty() {
                    audit_state.record_passthrough_tunnel_audit_with_client(
                        &audit_host,
                        port,
                        to_up,
                        to_cli,
                        elapsed,
                        signals,
                        client_attr.as_ref(),
                    );
                }
            }
        });
        return Response::new(Body::empty());
    }

    state.record_connect_host(&host, port, true, false);
    if let Err(err) = validate_leaf_host(&host) {
        return connect_error(
            StatusCode::BAD_REQUEST,
            "invalid_connect_host",
            format!("invalid MITM target host: {err}"),
        );
    }
    let server_config = match state.ca.server_config_for_host_async(&host).await {
        Ok(c) => c,
        Err(err) => {
            return connect_error(
                StatusCode::BAD_GATEWAY,
                "mitm_cert_failed",
                format!("failed to mint TLS certificate for {host}: {err}"),
            )
        }
    };
    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        let _permit = permit;
        let Ok(upgraded) = on_upgrade.await else { return };
        let tls_stream = match tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            TlsAcceptor::from(server_config).accept(TokioIo::new(upgraded)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                state.record_mitm_tls_failure(&host, port, &e.to_string());
                return;
            }
            Err(_) => {
                state.record_mitm_tls_failure(&host, port, "TLS handshake timed out");
                return;
            }
        };
        let (host_c, state_c, attr_c) = (host.clone(), state.clone(), client_attr.clone());
        let service = service_fn(move |inner_req: hyper::Request<hyper::body::Incoming>| {
            let (state, host, attr) = (state_c.clone(), host_c.clone(), attr_c.clone());
            async move {
                if is_websocket_upgrade_request(inner_req.method(), inner_req.headers()) {
                    return Ok::<_, Infallible>(handle_mitm_websocket_upgrade(state, host, port, inner_req).await);
                }
                let (parts, incoming) = inner_req.into_parts();
                let req_ct = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
                if let Some(framing) = detect_protobuf_framing(req_ct).filter(|f| f.is_enveloped()) {
                    return Ok(handle_mitm_streaming_rpc_request(
                        state,
                        "https",
                        &host,
                        port,
                        framing,
                        parts.method,
                        parts.uri,
                        parts.headers,
                        incoming,
                        attr,
                    )
                    .await);
                }
                let body = match read_limited_body(incoming).await {
                    Ok(b) => b,
                    Err(e) => return Ok(*e),
                };
                Ok(handle_mitm_http_request(
                    state,
                    "https",
                    &host,
                    port,
                    parts.method,
                    parts.uri,
                    parts.headers,
                    body,
                    attr,
                )
                .await)
            }
        });
        let mut builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
        builder
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .preserve_header_case(true)
            .header_read_timeout(MITM_HEADER_READ_TIMEOUT)
            .max_buf_size(MITM_MAX_BUF_SIZE);
        builder
            .http2()
            .timer(hyper_util::rt::TokioTimer::new())
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(20));
        if let Err(err) = builder
            .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
            .await
        {
            tracing::debug!("MITM HTTP tunnel closed for {host}:{port}: {err}");
        }
    });
    Response::new(Body::empty())
}

fn is_websocket_upgrade_request(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::GET
        && headers
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn build_upstream_tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: Lazy<Arc<rustls::ClientConfig>> = Lazy::new(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    });
    CONFIG.clone()
}

async fn read_bounded_http_response_head<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (mut raw, mut chunk) = (Vec::with_capacity(512), [0u8; 1024]);
    tokio::time::timeout(timeout, async {
        loop {
            let n = reader
                .read(&mut chunk)
                .await
                .map_err(|e| format!("failed reading WebSocket upgrade headers: {e}"))?;
            if n == 0 {
                return Err("upstream closed connection during WebSocket upgrade".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = memchr::memmem::find(&raw, b"\r\n\r\n") {
                return Ok((raw[..pos].to_vec(), raw[pos + 4..].to_vec()));
            }
            if let Some(pos) = memchr::memmem::find(&raw, b"\n\n") {
                return Ok((raw[..pos].to_vec(), raw[pos + 2..].to_vec()));
            }
            if raw.len() > MAX_WS_HANDSHAKE_HEADER_BYTES {
                return Err("upstream WebSocket upgrade headers exceeded 16 KiB limit".to_string());
            }
        }
    })
    .await
    .map_err(|_| "timed out reading upstream WebSocket headers".to_string())?
}

fn should_strip_ws_outbound_header(lower: &str, strip_origin: bool) -> bool {
    (strip_origin && lower == "origin")
        || matches!(
            lower,
            "host"
                | "x-upstream-url"
                | "x-target-upstream"
                | "via"
                | "forwarded"
                | "x-real-ip"
                | "proxy-authorization"
                | "proxy-connection"
                | "proxy-authenticate"
        )
        || lower.starts_with("x-hide-go-")
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("proxy-")
}

struct WsBridgeArgs<'a> {
    state: GatewayState,
    cfg: &'a HideConfig,
    ws_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    req_headers: &'a HeaderMap,
    on_upgrade: hyper::upgrade::OnUpgrade,
    host: String,
    port: u16,
    default_port: u16,
    path_and_query: &'a str,
    strip_origin: bool,
}

async fn bridge_websocket_upgrade_over_stream<S>(args: WsBridgeArgs<'_>, mut upstream_io: S) -> Response
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let host_auth = if args.host.contains(':') {
        format!("[{}]", args.host)
    } else {
        args.host.clone()
    };
    let host_hdr = if args.port == args.default_port {
        host_auth
    } else {
        format!("{host_auth}:{}", args.port)
    };
    let admin_token = args.state.admin_token();
    let mut raw_req = format!("GET {} HTTP/1.1\r\nHost: {host_hdr}\r\n", args.path_and_query);
    for (name, value) in args.req_headers {
        let lower = name.as_str();
        let Ok(v) = value.to_str() else { continue };
        if should_strip_ws_outbound_header(lower, args.strip_origin) || v.contains(['\r', '\n']) {
            continue;
        }
        if name == header::COOKIE {
            let filtered: Vec<&str> = v
                .split(';')
                .filter(|c| {
                    c.trim()
                        .split_once('=')
                        .is_some_and(|(k, _)| !k.trim().eq_ignore_ascii_case("hide_go_session"))
                })
                .map(str::trim)
                .collect();
            if !filtered.is_empty() {
                raw_req.push_str(&format!("cookie: {}\r\n", filtered.join("; ")));
            }
            continue;
        }
        if name == header::AUTHORIZATION
            && v.split_once(' ')
                .is_some_and(|(s, t)| s.eq_ignore_ascii_case("bearer") && t.trim().as_bytes() == admin_token.as_bytes())
        {
            continue;
        }
        raw_req.push_str(&format!("{lower}: {v}\r\n"));
    }
    raw_req.push_str("\r\n");

    if tokio::time::timeout(CONNECT_UPSTREAM_TIMEOUT, upstream_io.write_all(raw_req.as_bytes()))
        .await
        .map_or(true, |r| r.is_err())
    {
        return connect_error(
            StatusCode::BAD_GATEWAY,
            "websocket_handshake_failed",
            "failed to send WebSocket upgrade request to upstream",
        );
    }
    let (head_bytes, buffered) = match read_bounded_http_response_head(&mut upstream_io, MITM_HEADER_READ_TIMEOUT).await
    {
        Ok(p) => p,
        Err(m) => return connect_error(StatusCode::BAD_GATEWAY, "websocket_handshake_failed", m),
    };
    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.lines();
    let Some(status_line) = lines.next() else {
        return connect_error(
            StatusCode::BAD_GATEWAY,
            "websocket_handshake_eof",
            "upstream closed connection during WebSocket upgrade",
        );
    };
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::BAD_GATEWAY);

    let mut resp_builder = Response::builder().status(status_code);
    for (i, line) in lines.enumerate() {
        if i >= MAX_WS_HANDSHAKE_HEADER_LINES {
            return connect_error(
                StatusCode::BAD_GATEWAY,
                "websocket_handshake_failed",
                "upstream WebSocket response exceeded maximum header count",
            );
        }
        if let Some((k, v)) = line.split_once(':') {
            let (kt, vt) = (k.trim(), v.trim());
            if !kt.is_empty() && !kt.eq_ignore_ascii_case("set-cookie") {
                resp_builder = resp_builder.header(kt, vt);
            }
        }
    }
    if status_code != StatusCode::SWITCHING_PROTOCOLS {
        return resp_builder.body(Body::empty()).unwrap_or_else(|_| {
            connect_error(
                StatusCode::BAD_GATEWAY,
                "websocket_rejected",
                "upstream rejected upgrade",
            )
        });
    }
    let response = match resp_builder.body(Body::empty()) {
        Ok(r) => r,
        Err(e) => {
            return connect_error(
                StatusCode::BAD_GATEWAY,
                "websocket_handshake_failed",
                format!("invalid upstream WebSocket response headers: {e}"),
            )
        }
    };
    let ws_idle = args.cfg.effective_upstream_idle_timeout().max(Duration::from_secs(300));
    let ws_id = args
        .state
        .record_websocket_upgrade(&args.host, args.port, args.path_and_query, status_code.as_u16());
    let (ws_state, ws_started, on_upgrade, ws_permit) =
        (args.state, std::time::Instant::now(), args.on_upgrade, args.ws_permit);
    tokio::spawn(async move {
        let _permit = ws_permit;
        if let Ok(upgraded) = on_upgrade.await {
            let mut client_io = TokioIo::new(upgraded);
            if !buffered.is_empty()
                && tokio::time::timeout(CONNECT_UPSTREAM_TIMEOUT, client_io.write_all(&buffered))
                    .await
                    .map_or(true, |r| r.is_err())
            {
                return;
            }
            let (to_up, to_cli, _) =
                copy_bidirectional_with_idle_timeout(&mut client_io, &mut upstream_io, ws_idle).await;
            ws_state.update_websocket_bytes(
                &ws_id,
                to_up,
                to_cli.saturating_add(buffered.len() as u64),
                ws_started.elapsed().as_millis() as u64,
            );
        }
    });
    response
}

async fn connect_and_bridge_ws(
    args: WsBridgeArgs<'_>,
    is_tls: bool,
    own_port: u16,
    allow_lo: bool,
    allow_operator_private: bool,
) -> Response {
    let tcp = match dial_upstream_tcp(
        &args.host,
        args.port,
        own_port,
        args.cfg,
        allow_lo,
        allow_operator_private,
        "websocket",
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return *e,
    };
    if !is_tls {
        return bridge_websocket_upgrade_over_stream(args, tcp).await;
    }
    let Ok(sni) = rustls::pki_types::ServerName::try_from(args.host.clone()) else {
        return connect_error(StatusCode::BAD_REQUEST, "invalid_host", "invalid TLS server name");
    };
    let connector = tokio_rustls::TlsConnector::from(build_upstream_tls_client_config());
    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(sni, tcp)).await {
        Ok(Ok(tls)) => bridge_websocket_upgrade_over_stream(args, tls).await,
        _ => connect_error(
            StatusCode::BAD_GATEWAY,
            "websocket_tls_failed",
            format!(
                "TLS handshake failed with WebSocket upstream {}:{}",
                args.host, args.port
            ),
        ),
    }
}

async fn handle_mitm_websocket_upgrade(
    state: GatewayState,
    host: String,
    port: u16,
    req: hyper::Request<hyper::body::Incoming>,
) -> Response {
    let mut cfg = state.get_config();
    let own_port = state.bound_port();
    cfg.proxy_port = own_port;
    let allow_lo = state.allow_loopback_for_tests || is_allowed_loopback_proxy_target(&host, port, &cfg);
    if is_forbidden_target_host_port(&host, port, own_port, allow_lo) {
        return connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_target",
            "WebSocket target is blocked by gateway security policy",
        );
    }
    // The enclosing MITM tunnel already holds a `connect_semaphore` permit.
    let pq = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let req_headers = req.headers().clone();
    let on_upgrade = hyper::upgrade::on(req);
    connect_and_bridge_ws(
        WsBridgeArgs {
            state,
            cfg: &cfg,
            ws_permit: None,
            req_headers: &req_headers,
            on_upgrade,
            host,
            port,
            default_port: 443,
            path_and_query: &pq,
            strip_origin: false,
        },
        true,
        own_port,
        allow_lo,
        false,
    )
    .await
}

async fn handle_reverse_proxy_websocket_upgrade(
    state: GatewayState,
    req: Request<Body>,
    harness_prefix: &str,
    rest: &str,
    peer_addr: Option<SocketAddr>,
) -> Response {
    if !is_local_request(req.headers(), req.uri()) {
        return connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_proxy_origin",
            "cross-origin WebSocket requests are forbidden",
        );
    }
    let mut cfg = state.get_config();
    let own_port = state.bound_port();
    cfg.proxy_port = own_port;
    let client_attr = state.resolve_peer_attribution_async(peer_addr).await;
    let resolved = match resolve_reverse_proxy_target(
        &state,
        &cfg,
        harness_prefix,
        rest,
        req.uri(),
        req.headers(),
        "",
        client_attr.as_ref(),
    ) {
        Ok(r) => r,
        Err((st, code, msg)) => return connect_error(st, code, msg),
    };
    let target_url = resolved.target_url;
    let is_tls = target_url.scheme().eq_ignore_ascii_case("https");
    let default_port = if is_tls { 443 } else { 80 };
    let host = target_url
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .to_string();
    let port = target_url.port_or_known_default().unwrap_or(default_port);
    let allow_lo = resolved.allow_configured_loopback
        || state.allow_loopback_for_tests
        || is_allowed_loopback_proxy_target(&host, port, &cfg);
    let forbidden = if resolved.allow_operator_private_upstream {
        is_forbidden_operator_upstream(&host, port, own_port)
    } else {
        is_forbidden_target_host_port(&host, port, own_port, allow_lo)
    };
    if forbidden {
        return connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_target",
            "WebSocket target is blocked by gateway security policy",
        );
    }
    let Ok(ws_permit) = state.connect_semaphore.clone().try_acquire_owned() else {
        return connect_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too_many_tunnels",
            "gateway concurrent tunnel capacity reached",
        );
    };
    let pq = match target_url.query() {
        Some(q) => format!("{}?{q}", target_url.path()),
        None => target_url.path().to_string(),
    };
    let req_headers = req.headers().clone();
    let on_upgrade = hyper::upgrade::on(req);
    connect_and_bridge_ws(
        WsBridgeArgs {
            state,
            cfg: &cfg,
            ws_permit: Some(ws_permit),
            req_headers: &req_headers,
            on_upgrade,
            host,
            port,
            default_port,
            path_and_query: &pq,
            strip_origin: true,
        },
        is_tls,
        own_port,
        allow_lo,
        resolved.allow_operator_private_upstream,
    )
    .await
}

async fn handle_absolute_proxy_request(
    state: GatewayState,
    req: Request<Body>,
    peer_addr: Option<SocketAddr>,
) -> Response {
    if is_browser_cross_site_proxy_trigger(req.headers()) {
        return connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_proxy_origin",
            "cross-origin proxy requests are forbidden",
        );
    }
    let scheme = req.uri().scheme_str().unwrap_or("http").to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return connect_error(
            StatusCode::BAD_REQUEST,
            "unsupported_proxy_scheme",
            "unsupported proxy URI scheme",
        );
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let Some((host, port)) = req
        .uri()
        .authority()
        .and_then(|a| split_authority_host_port(a.as_str(), default_port))
    else {
        return connect_error(
            StatusCode::BAD_REQUEST,
            "invalid_proxy_authority",
            "absolute proxy URI must include a valid host",
        );
    };
    let mut cfg = state.get_config();
    cfg.proxy_port = state.bound_port();
    if !is_proxy_target_allowed(&host, port, &cfg, state.allow_loopback_for_tests, &[80, 443]) {
        return connect_error(
            StatusCode::FORBIDDEN,
            "forbidden_proxy_target",
            "proxy target is blocked by gateway security policy",
        );
    }
    let mitm_inspect = should_mitm_host(&host, &cfg);
    let client_attr = state.resolve_peer_attribution_async(peer_addr).await;
    let (parts, body) = req.into_parts();
    let body_bytes = match read_limited_body(body).await {
        Ok(b) => b,
        Err(e) => return *e,
    };
    handle_forward_http_request(
        state,
        parts.method,
        parts.uri,
        parts.headers,
        body_bytes,
        mitm_inspect,
        client_attr,
    )
    .await
}

#[derive(Clone)]
pub struct GatewayProxyService {
    state: GatewayState,
    router: Router,
    peer_addr: Option<SocketAddr>,
}

impl GatewayProxyService {
    pub fn new(state: GatewayState, router: Router, peer_addr: Option<SocketAddr>) -> Self {
        Self {
            state,
            router,
            peer_addr,
        }
    }
}

impl Service<Request<Body>> for GatewayProxyService {
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let (state, router, peer_addr) = (self.state.clone(), self.router.clone(), self.peer_addr);
        Box::pin(async move {
            if peer_addr.is_some_and(|a| !a.ip().is_loopback()) {
                return Ok(connect_error(
                    StatusCode::FORBIDDEN,
                    "forbidden_proxy_client",
                    "gateway requests are restricted to loopback clients",
                ));
            }
            if *req.method() == Method::CONNECT {
                return Ok(handle_connect_tunnel(state, req, peer_addr).await);
            }
            if req.uri().scheme().is_some() {
                let own_port = state.bound_port();
                let is_h2_self = req.version() == hyper::Version::HTTP_2
                    && req.uri().authority().is_some_and(|a| {
                        let dp = if req.uri().scheme_str().is_some_and(|s| s.eq_ignore_ascii_case("https")) {
                            443
                        } else {
                            80
                        };
                        split_authority_host_port(a.as_str(), dp)
                            .is_some_and(|(h, p)| is_loopback_host_str(&h) && own_port != 0 && p == own_port)
                    });
                if !is_h2_self {
                    return Ok(handle_absolute_proxy_request(state, req, peer_addr).await);
                }
            }
            if is_websocket_upgrade_request(req.method(), req.headers()) {
                let path = req.uri().path().trim_start_matches('/');
                let (prefix, rest) = path.split_once('/').unwrap_or((path, ""));
                if is_known_harness_prefix(prefix) {
                    let (p, r) = (prefix.to_string(), rest.to_string());
                    return Ok(handle_reverse_proxy_websocket_upgrade(state, req, &p, &r, peer_addr).await);
                }
            }
            let mut req = req;
            if let Some(addr) = peer_addr {
                req.extensions_mut().insert(crate::proxy::ClientPeerAddr(addr));
            }
            router.oneshot(req).await
        })
    }
}

#[derive(Clone)]
pub struct GatewayMakeService {
    state: GatewayState,
    router: Router,
}

impl<'a> Service<axum::serve::IncomingStream<'a>> for GatewayMakeService {
    type Response = GatewayProxyService;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, target: axum::serve::IncomingStream<'a>) -> Self::Future {
        std::future::ready(Ok(GatewayProxyService::new(
            self.state.clone(),
            self.router.clone(),
            Some(target.remote_addr()),
        )))
    }
}

fn merged_router(state: &GatewayState, extra: Option<Router>) -> Router {
    let core = build_router(state.clone());
    match extra {
        Some(e) => e.merge(core),
        None => core,
    }
}

pub fn build_gateway_service(state: GatewayState, extra_router: Option<Router>) -> GatewayMakeService {
    let router = merged_router(&state, extra_router);
    GatewayMakeService { state, router }
}

pub fn build_gateway_proxy_service(
    state: GatewayState,
    extra_router: Option<Router>,
    peer_addr: Option<SocketAddr>,
) -> GatewayProxyService {
    let router = merged_router(&state, extra_router);
    GatewayProxyService::new(state, router, peer_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::{CaManager, MockCaTrustAdapter};
    use crate::config::{CustomRule, PrivacyMode};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex as TokioMutex;

    fn make_upstream_tls(host_ip: &str) -> (Vec<u8>, Arc<rustls::ServerConfig>) {
        let ca = CaManager::ephemeral(Arc::new(MockCaTrustAdapter::default())).unwrap();
        (ca.ca_cert_der().to_vec(), ca.server_config_for_host(host_ip).unwrap())
    }

    fn proxy_https_client(gw_addr: SocketAddr, ca_der: &[u8]) -> reqwest::Client {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::https(format!("http://{gw_addr}")).unwrap())
            .add_root_certificate(reqwest::Certificate::from_der(ca_der).unwrap())
            .build()
            .unwrap()
    }

    async fn raw_connect(gw_addr: SocketAddr, target: &str, extra_hdr: &str) -> String {
        let mut s = TcpStream::connect(gw_addr).await.unwrap();
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{extra_hdr}\r\n").as_bytes())
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    type CapturedBodies = Arc<TokioMutex<Vec<(String, Vec<u8>)>>>;

    async fn spawn_mock_https_upstream(
        server_cfg: Arc<rustls::ServerConfig>,
        captured: CapturedBodies,
        ct: &'static str,
        resp_body: Vec<u8>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acc, cap, rb) = (acceptor.clone(), captured.clone(), resp_body.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else { return };
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let (cap, rb) = (cap.clone(), rb.clone());
                        async move {
                            let uri = req.uri().to_string();
                            let bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();
                            cap.lock().await.push((uri, bytes.clone()));
                            let body_out = if rb.is_empty() && ct == "application/json" {
                                let echoed = serde_json::from_slice::<serde_json::Value>(&bytes)
                                    .ok()
                                    .and_then(|v| v["messages"][0]["content"].as_str().map(str::to_owned))
                                    .unwrap_or_default();
                                json!({"id": "msg_1", "content": [{"type": "text", "text": echoed}]})
                                    .to_string()
                                    .into_bytes()
                            } else {
                                rb
                            };
                            Ok::<_, Infallible>(
                                hyper::Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", ct)
                                    .body(http_body_util::Full::new(Bytes::from(body_out)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        addr
    }

    async fn spawn_gateway_with_state(state: GatewayState) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        state.config.write().proxy_port = addr.port();
        state.set_bound_port(addr.port());
        let svc = build_gateway_service(state, None);
        tokio::spawn(async move {
            let _ = axum::serve(listener, svc).await;
        });
        addr
    }

    #[test]
    fn selective_mitm_policy_allows_ai_hosts_and_skips_auth_and_general_hosts() {
        let mut cfg = HideConfig::default();
        for host in [
            "api.anthropic.com",
            "API.OPENAI.COM",
            "generativelanguage.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "jetski-webchannel.googleapis.com",
            "us-central1-aiplatform.googleapis.com",
            "api2.cursor.sh",
            "api3.cursorapi.com",
            "api1.qoder.sh",
            "gateway.qoder.com.cn",
            "dashscope.aliyuncs.com",
            "myresource.openai.azure.com",
            "bedrock-runtime.us-east-1.amazonaws.com",
            "cli-chat-proxy.grok.com",
        ] {
            assert!(should_mitm_host(host, &cfg), "expected MITM for {host}");
        }
        for host in [
            "github.com",
            "registry.npmjs.org",
            "oauth2.googleapis.com",
            "accounts.google.com",
            "www.googleapis.com",
            "storage.googleapis.com",
            "auth.qoder.sh",
            "login.qoder.sh",
            "chatgpt.com",
            "example.com",
            "",
        ] {
            assert!(!should_mitm_host(host, &cfg), "expected bypass for {host}");
        }
        cfg.mitm_extra_hosts
            .extend(["chatgpt.com".into(), "*.internal-ai.local".into()]);
        assert!(should_mitm_host("chatgpt.com", &cfg) && should_mitm_host("llm.internal-ai.local", &cfg));
        cfg.mitm_bypass_hosts
            .extend(["api.anthropic.com".into(), "*.internal-ai.local".into()]);
        assert!(!should_mitm_host("api.anthropic.com", &cfg) && !should_mitm_host("llm.internal-ai.local", &cfg));
    }

    #[test]
    fn connect_authority_and_ssrf_guards_behave_safely() {
        let headers = HeaderMap::new();
        assert_eq!(
            parse_connect_authority(&"api.openai.com:443".parse().unwrap(), &headers),
            Some(("api.openai.com".into(), 443))
        );
        assert_eq!(
            parse_connect_authority(&"[::1]:8443".parse().unwrap(), &headers),
            Some(("::1".into(), 8443))
        );
        for (h, p) in [
            ("169.254.169.254", 80),
            ("metadata.google.internal", 443),
            ("127.0.0.1", 18787),
            ("localhost", 18787),
            ("::1", 18787),
            ("127.0.0.1", 19999),
            ("10.0.0.1", 443),
            ("172.16.0.1", 443),
            ("192.168.1.1", 443),
            ("100.64.0.1", 443),
            ("::ffff:127.0.0.1", 443),
            ("::ffff:10.0.0.1", 443),
            ("fc00::1", 443),
            ("fe80::1", 443),
        ] {
            assert!(is_forbidden_connect_target(h, p, 18787));
        }
        assert!(!is_forbidden_connect_target("api.openai.com", 443, 18787));
        assert!(
            !should_mitm_host("*.qoder.sh", &HideConfig::default())
                && !should_mitm_host("*.openai.com", &HideConfig::default())
        );
    }

    #[tokio::test]
    async fn connect_mitm_desensitizes_and_restores_json_while_preserving_binary_rpc() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (up_ca, up_cfg) = make_upstream_tls("127.0.0.1");
        let captured = Arc::new(TokioMutex::new(Vec::new()));
        let up_addr = spawn_mock_https_upstream(up_cfg, captured.clone(), "application/json", Vec::new()).await;
        let hide_ca = Arc::new(CaManager::ephemeral(Arc::new(MockCaTrustAdapter::default())).unwrap());
        let hide_ca_der = hide_ca.ca_cert_der().to_vec();
        let cfg = HideConfig {
            mode: PrivacyMode::AutoDesensitize,
            mitm_extra_hosts: vec!["127.0.0.1".into()],
            custom_rules: vec![CustomRule {
                id: "rule-proj".into(),
                name: "Secret Project".into(),
                pattern: "SecretRepo".into(),
                replacement_hint: "PROJ".into(),
                enabled: true,
            }],
            proxy_port: 0,
            ..HideConfig::default()
        };
        let mut state = GatewayState::new(cfg).with_ca(hide_ca).with_loopback_for_tests(true);
        let up_client = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_der(&up_ca).unwrap())
            .build()
            .unwrap();
        state.use_system_upstream_proxy = false;
        state.http_client = up_client.clone();
        state.local_http_client = up_client;
        let gw_addr = spawn_gateway_with_state(state.clone()).await;
        let client = proxy_https_client(gw_addr, &hide_ca_der);

        let resp = client
            .post(format!("https://{up_addr}/v1/messages"))
            .header("content-type", "application/json")
            .body(r#"{"model":"claude-sonnet-4","messages":[{"role":"user","content":"Check E:\\Projects\\SecretRepo\\src\\main.rs with sk-ant-api03-secretvalue1234567890"}]}"#)
            .send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let restored = resp.text().await.unwrap();
        let sent = String::from_utf8(captured.lock().await[0].1.clone()).unwrap();
        assert!(!sent.contains("SecretRepo") && !sent.contains("sk-ant-api03-secretvalue1234567890"));
        assert!(restored.contains("SecretRepo") && restored.contains("sk-ant-api03-secretvalue1234567890"));

        let bin_payload = vec![0x00, 0x00, 0x00, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(
            client
                .post(format!(
                    "https://{up_addr}/aiserver.v1.ChatService/StreamUnifiedChatWithTools"
                ))
                .header("content-type", "application/connect+proto")
                .body(bin_payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(captured.lock().await[1].1, bin_payload);

        let secret_text = "sk-wbefwubfbsrfrsuf baseurl:linuu.do/v1";
        let mut pb = vec![0x0A, secret_text.len() as u8];
        pb.extend_from_slice(secret_text.as_bytes());
        let mut env = vec![0x00];
        env.extend_from_slice(&(pb.len() as u32).to_be_bytes());
        env.extend_from_slice(&pb);
        assert_eq!(
            client
                .post(format!(
                    "https://{up_addr}/google.internal.cloud.code.v1internal.CodeAssist/StreamGenerateContent"
                ))
                .header("content-type", "application/connect+proto")
                .body(env)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let wire = String::from_utf8_lossy(&captured.lock().await[2].1).into_owned();
        assert!(!wire.contains("sk-wbefwubfbsrfrsuf") && wire.contains("baseurl:linuu.do/v1"));
        let audits = state.audit_logs.read();
        assert!(
            audits.iter().any(|r| r.action_taken == "protobuf-passed")
                && audits.iter().any(|r| r.action_taken == "protobuf-desensitized")
        );
    }

    #[tokio::test]
    async fn connect_non_ai_host_uses_raw_tcp_passthrough_without_mitm() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (up_ca, up_cfg) = make_upstream_tls("127.0.0.1");
        let up_addr = spawn_mock_https_upstream(
            up_cfg,
            Arc::new(TokioMutex::new(Vec::new())),
            "application/json",
            br#"{"ok":true}"#.to_vec(),
        )
        .await;
        let hide_ca = Arc::new(CaManager::ephemeral(Arc::new(MockCaTrustAdapter::default())).unwrap());
        let hide_ca_der = hide_ca.ca_cert_der().to_vec();
        let state = GatewayState::new(HideConfig::default())
            .with_ca(hide_ca)
            .with_loopback_for_tests(true);
        let gw_addr = spawn_gateway_with_state(state.clone()).await;

        let err = proxy_https_client(gw_addr, &hide_ca_der)
            .get(format!("https://{up_addr}/user"))
            .send()
            .await
            .expect_err("must not MITM");
        assert!(err.is_connect() || err.is_request());
        let ok = proxy_https_client(gw_addr, &up_ca)
            .get(format!("https://{up_addr}/user"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.text().await.unwrap(), r#"{"ok":true}"#);
        assert!(state.audit_logs.read().is_empty());
    }

    #[tokio::test]
    async fn connect_blocks_self_loop_ssrf_non443_and_cross_site_triggers() {
        let state = GatewayState::new(HideConfig::default());
        let gw_addr = spawn_gateway_with_state(state.clone()).await;
        for (target, hdr) in [
            (format!("127.0.0.1:{}", gw_addr.port()), ""),
            ("169.254.169.254:80".into(), ""),
            ("10.0.0.1:443".into(), ""),
            ("api.openai.com:22".into(), ""),
            ("api.openai.com:443".into(), "Origin: https://evil.example\r\n"),
        ] {
            assert!(raw_connect(gw_addr, &target, hdr).await.starts_with("HTTP/1.1 403"));
        }
        let svc = build_gateway_proxy_service(state, None, Some("203.0.113.10:54321".parse().unwrap()));
        let req = axum::http::Request::builder()
            .method(Method::CONNECT)
            .uri("api.openai.com:443")
            .body(Body::empty())
            .unwrap();
        assert_eq!(svc.oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn port_allowlist_permits_8443_public_and_rejects_unlisted_ports_and_private_ips() {
        let mut cfg = HideConfig::default();
        cfg.proxy_port = 18787;
        cfg.allowed_loopback_proxy_targets = vec![
            "127.0.0.1:8888".into(),
            "localhost:3000".into(),
            "127.0.0.1:18787".into(),
            "10.0.0.1:8888".into(),
        ];
        assert!(is_proxy_target_allowed("mcp.example.com", 443, &cfg, false, &[443]));
        assert!(is_proxy_target_allowed("mcp.example.com", 8443, &cfg, false, &[443]));
        assert!(is_proxy_target_allowed(
            "mcp.example.com",
            8443,
            &cfg,
            false,
            &[80, 443]
        ));
        for (h, p, bp) in [
            ("api.openai.com", 22, &[443u16][..]),
            ("api.openai.com", 6379, &[443]),
            ("api.openai.com", 22, &[80, 443]),
            ("api.openai.com", 6379, &[80, 443]),
            ("10.0.0.1", 8443, &[443]),
            ("172.16.0.1", 8443, &[443]),
            ("192.168.1.1", 8443, &[443]),
            ("100.64.0.1", 8443, &[443]),
            ("169.254.169.254", 8443, &[443]),
            ("127.0.0.1", 8443, &[443]),
            ("10.0.0.1", 8888, &[443]),
            ("127.0.0.1", 18787, &[443]),
            ("127.0.0.1", 6379, &[443]),
        ] {
            assert!(!is_proxy_target_allowed(h, p, &cfg, false, bp));
        }
        assert!(is_proxy_target_allowed("127.0.0.1", 8888, &cfg, false, &[443]));
        assert!(is_proxy_target_allowed("localhost", 3000, &cfg, false, &[80, 443]));
    }

    #[tokio::test]
    async fn connect_and_forward_honor_allowed_loopback_targets_while_blocking_self_and_unlisted_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}").await;
                });
            }
        });
        let mut cfg = HideConfig::default();
        cfg.allowed_loopback_proxy_targets = vec![format!("127.0.0.1:{}", mock_addr.port())];
        let state = GatewayState::new(cfg);
        let gw_addr = spawn_gateway_with_state(state.clone()).await;
        state
            .config
            .write()
            .allowed_loopback_proxy_targets
            .push(format!("127.0.0.1:{}", gw_addr.port()));

        let mut tunnel = TcpStream::connect(gw_addr).await.unwrap();
        tunnel
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                    mock_addr.port(),
                    mock_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = [0u8; 256];
        let n = tunnel.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));
        tunnel
            .write_all(b"GET /search HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut body = Vec::new();
        tunnel.read_to_end(&mut body).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains(r#"{"ok":true}"#));

        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://{gw_addr}")).unwrap())
            .build()
            .unwrap();
        let ok = client
            .get(format!("http://127.0.0.1:{}/search", mock_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.text().await.unwrap(), r#"{"ok":true}"#);

        for t in [
            format!("127.0.0.1:{}", gw_addr.port()),
            "127.0.0.1:6379".into(),
            "api.openai.com:22".into(),
            "api.openai.com:6379".into(),
        ] {
            assert!(raw_connect(gw_addr, &t, "").await.starts_with("HTTP/1.1 403"));
        }
        for u in [
            format!("http://127.0.0.1:{}/api/status", gw_addr.port()),
            "http://127.0.0.1:6379/".into(),
            "http://api.openai.com:22/".into(),
            "http://api.openai.com:6379/".into(),
        ] {
            assert_eq!(client.get(&u).send().await.unwrap().status(), StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn operator_upstream_allows_private_lan_and_blocks_metadata_and_self_loop() {
        for (h, p) in [
            ("192.168.1.50", 11434),
            ("10.0.0.5", 8080),
            ("llm.corp.internal", 443),
            ("127.0.0.1", 15721),
        ] {
            assert!(!is_forbidden_operator_upstream(h, p, 18787));
        }
        for (h, p) in [
            ("127.0.0.1", 18787),
            ("localhost", 18787),
            ("169.254.169.254", 80),
            ("100.100.100.200", 80),
            ("metadata.google.internal", 80),
            ("fd00:ec2::254", 80),
        ] {
            assert!(is_forbidden_operator_upstream(h, p, 18787));
        }
    }

    #[tokio::test]
    async fn mitm_full_duplex_bidirectional_grpc_streams_without_deadlock_and_restores_each_turn() {
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        use tokio::sync::mpsc;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let (up_ca, up_cfg) = make_upstream_tls("127.0.0.1");
        let seen = Arc::new(TokioMutex::new(Vec::<Vec<u8>>::new()));
        let seen_c = seen.clone();
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let acc = TlsAcceptor::from(up_cfg);
            while let Ok((tcp, _)) = up_listener.accept().await {
                let (acc, seen) = (acc.clone(), seen_c.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else { return };
                    let svc =
                        service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let seen = seen.clone();
                            async move {
                                let mut rb = req.into_body();
                                let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                                tokio::spawn(async move {
                                    while let Some(Ok(f)) = rb.frame().await {
                                        if let Ok(d) = f.into_data() {
                                            if !d.is_empty() {
                                                seen.lock().await.push(d.to_vec());
                                                let _ = tx.send(Ok(Frame::data(d))).await;
                                            }
                                        }
                                    }
                                    let mut tr = HeaderMap::new();
                                    tr.insert("grpc-status", "0".parse().unwrap());
                                    let _ = tx.send(Ok(Frame::trailers(tr))).await;
                                });
                                let st = futures_util::stream::unfold(rx, |mut rx| async move {
                                    rx.recv().await.map(|i| (i, rx))
                                });
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/grpc+proto")
                                        .body(Body::new(StreamBody::new(st)))
                                        .unwrap(),
                                )
                            }
                        });
                    let mut b = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                    b.http2()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .keep_alive_interval(Some(Duration::from_secs(30)))
                        .keep_alive_timeout(Duration::from_secs(20));
                    let _ = b.serve_connection(TokioIo::new(tls), svc).await;
                });
            }
        });

        let gw_ca = Arc::new(CaManager::ephemeral(Arc::new(MockCaTrustAdapter::new())).unwrap());
        let hide_ca_der = gw_ca.ca_cert_der().to_vec();
        let mut cfg = HideConfig::default();
        cfg.mitm_extra_hosts.push("127.0.0.1".into());
        let mut state = GatewayState::new(cfg).with_ca(gw_ca).with_loopback_for_tests(true);
        state.local_http_client = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_der(&up_ca).unwrap())
            .build()
            .unwrap();
        let gw_addr = spawn_gateway_with_state(state).await;
        let client = proxy_https_client(gw_addr, &hide_ca_der);

        let mk_frame = |text: &str| -> Bytes {
            let mut pb = vec![0x0A, text.len() as u8];
            pb.extend_from_slice(text.as_bytes());
            let mut env = vec![0x00];
            env.extend_from_slice(&(pb.len() as u32).to_be_bytes());
            env.extend_from_slice(&pb);
            Bytes::from(env)
        };
        let (req_tx, req_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        let req_stream = futures_util::stream::unfold(req_rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) });
        let (t1, t2) = (
            "Turn1 secret sk-wbefwubfbsrfrsuf",
            "Turn2 secret sk-proj-SecondBidiKey1234567890",
        );
        req_tx.send(Ok(mk_frame(t1))).await.unwrap();

        let resp = tokio::time::timeout(
            Duration::from_secs(10),
            client
                .post(format!(
                    "https://{up_addr}/google.internal.cloud.code.v1internal.CodeAssist/BidiStream"
                ))
                .header("content-type", "application/grpc+proto")
                .body(reqwest::Body::wrap_stream(req_stream))
                .send(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut resp_body = axum::http::Response::<reqwest::Body>::from(resp).into_body();
        let f1 = tokio::time::timeout(Duration::from_secs(5), resp_body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert!(String::from_utf8_lossy(&f1[5..]).contains(t1));

        req_tx.send(Ok(mk_frame(t2))).await.unwrap();
        drop(req_tx);
        let (mut rest_data, mut trailers) = (Vec::new(), HeaderMap::new());
        while let Some(fr) = tokio::time::timeout(Duration::from_secs(5), resp_body.frame())
            .await
            .unwrap()
        {
            match fr.unwrap().into_data() {
                Ok(d) => rest_data.extend_from_slice(&d),
                Err(f) => {
                    if let Ok(tr) = f.into_trailers() {
                        trailers.extend(tr);
                    }
                }
            }
        }
        assert!(String::from_utf8_lossy(&rest_data).contains(t2));
        assert_eq!(trailers.get("grpc-status").and_then(|v| v.to_str().ok()), Some("0"));
        let combined: Vec<u8> = seen.lock().await.iter().flatten().copied().collect();
        let s = String::from_utf8_lossy(&combined);
        assert!(!s.contains("sk-wbefwubfbsrfrsuf") && !s.contains("sk-proj-SecondBidiKey1234567890"));
    }

    #[tokio::test]
    async fn reverse_proxy_websocket_upgrade_bridges_to_loopback_switcher_and_strips_origin() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let captured = Arc::new(TokioMutex::new(String::new()));
        let cap_c = captured.clone();
        tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let (mut buf, mut tmp) = (Vec::new(), [0u8; 1024]);
            while let Ok(n) = sock.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if memchr::memmem::find(&buf, b"\r\n\r\n").is_some() {
                    break;
                }
            }
            *cap_c.lock().await = String::from_utf8_lossy(&buf).into_owned();
            sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
            let mut frame = [0u8; 64];
            let n = sock.read(&mut frame).await.unwrap();
            sock.write_all(&frame[..n]).await.unwrap();
        });

        let mut cfg = HideConfig::default();
        cfg.harness_upstreams
            .insert("codex".into(), format!("http://{up_addr}"));
        cfg.allowed_loopback_proxy_targets.push(up_addr.to_string());
        let state = GatewayState::with_admin_token(cfg, "ws-test-token");
        let gw_addr = spawn_gateway_with_state(state).await;

        let mut sock = TcpStream::connect(gw_addr).await.unwrap();
        let req = format!("GET /codex/v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\nOrigin: http://127.0.0.1:{0}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", gw_addr.port());
        sock.write_all(req.as_bytes()).await.unwrap();
        let (head, mut echo) = read_bounded_http_response_head(&mut sock, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
        sock.write_all(b"ws-ping-payload").await.unwrap();
        let mut buf = [0u8; 64];
        while echo.len() < b"ws-ping-payload".len() {
            let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            echo.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&echo[..b"ws-ping-payload".len()], b"ws-ping-payload");
        let up_req = captured.lock().await.clone();
        assert!(
            up_req.starts_with("GET /v1/responses HTTP/1.1\r\n")
                && !up_req.to_ascii_lowercase().contains("\r\norigin:")
        );
    }

    #[test]
    fn ssrf_guard_blocks_non_canonical_ipv4_and_extended_ipv6_ranges() {
        for host in ["127.1", "2852039166", "0177.0.0.1", "0x7f000001"] {
            assert!(is_non_canonical_ipv4_host(host), "expected blocked host: {host}");
        }
        assert!(!is_non_canonical_ipv4_host("127.0.0.1"));
        assert!(!is_non_canonical_ipv4_host("api.openai.com"));

        for ip_str in [
            "::ffff:0:127.0.0.1",
            "2002:7f00:0001::1",
            "fec0::1",
            "100::1",
            "2001::1",
            "2001:2::1",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_non_public_ip(ip), "expected blocked IPv6: {ip_str}");
        }

        // Synthetic TUN/Fake-IP addresses are permitted when resolved from a domain name
        // while raw IP literals remain blocked.
        let fake_v4: IpAddr = "198.18.1.181".parse().unwrap();
        let fake_v6: IpAddr = "fdfe:dcba:9876::1".parse().unwrap();
        assert!(is_non_public_ip(fake_v4) && is_tun_fake_ip(fake_v4));
        assert!(is_non_public_ip(fake_v6) && is_tun_fake_ip(fake_v6));
        assert!(!is_allowed_resolved_ip(fake_v4, 443, 18787, false));
        assert!(is_allowed_domain_resolved_ip(fake_v4, 443, 18787, false));
        assert!(is_allowed_domain_resolved_ip(fake_v6, 443, 18787, false));
        assert!(!is_allowed_domain_resolved_ip(
            "127.0.0.1".parse().unwrap(),
            443,
            18787,
            false
        ));
        assert!(!is_allowed_domain_resolved_ip(
            "169.254.169.254".parse().unwrap(),
            443,
            18787,
            false
        ));
    }
}
