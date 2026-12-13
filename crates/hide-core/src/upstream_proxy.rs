//! Outbound upstream proxy discovery and HTTP `CONNECT` tunnel chaining.
//!
//! Respects explicit environment proxies (`HIDE_GO_UPSTREAM_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//! `HTTP_PROXY`) and Windows WinInet system proxy settings while skipping Hide-Go's own listening
//! port and bypassing loopback and private LAN targets.

use crate::connect::{is_loopback_host_str, is_non_public_ip};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_PROXY_RESPONSE_HEADERS: usize = 16 * 1024;

/// Parse a raw proxy setting (`127.0.0.1:7897`, `http://...`, or WinInet `http=...;https=...`)
/// into an HTTP proxy URL usable by `reqwest` and `CONNECT`.
pub fn parse_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains('=') && !trimmed.contains("://") {
        let (mut https_ep, mut http_ep) = (None, None);
        for part in trimmed.split(';') {
            let Some((scheme, addr)) = part.split_once('=') else {
                continue;
            };
            let a = addr.trim();
            if a.is_empty() {
                continue;
            }
            if scheme.trim().eq_ignore_ascii_case("https") && https_ep.is_none() {
                https_ep = Some(a);
            } else if scheme.trim().eq_ignore_ascii_case("http") && http_ep.is_none() {
                http_ep = Some(a);
            }
        }
        https_ep.or(http_ep)?.to_string()
    } else {
        trimmed.to_string()
    };

    if candidate.to_ascii_lowercase().starts_with("socks") {
        return None;
    }
    let normalized = if candidate.contains("://") {
        candidate
    } else {
        format!("http://{candidate}")
    };
    let parsed = reqwest::Url::parse(&normalized).ok()?;
    (parsed.scheme() == "http" && parsed.host_str().is_some()).then(|| parsed.to_string())
}

/// Returns `true` when `url` points back at Hide-Go's own loopback listening port.
pub fn is_self_proxy(url: &str, own_proxy_port: u16) -> bool {
    if own_proxy_port == 0 {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else { return false };
    is_loopback_host_str(host.trim_matches(['[', ']'])) && parsed.port_or_known_default() == Some(own_proxy_port)
}

fn ip_in_cidr(target: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (target, net) {
        (IpAddr::V4(t), IpAddr::V4(n)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
            };
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(n)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
            };
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

/// Returns `true` for hosts that should bypass external upstream proxies.
pub fn should_bypass_proxy_for_host(target_host: &str, bypass_list: Option<&str>) -> bool {
    let clean = target_host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || is_loopback_host_str(&clean) || clean.parse::<IpAddr>().is_ok_and(is_non_public_ip) {
        return true;
    }
    let Some(list) = bypass_list else { return false };
    for raw_entry in list.split([',', ';']) {
        let entry = raw_entry.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" || (entry == "<local>" && !clean.contains('.')) {
            return true;
        }
        if entry == "<local>" {
            continue;
        }
        if let Some((net_str, prefix_str)) = entry.split_once('/') {
            if let (Ok(tip), Ok(nip), Ok(plen)) = (
                clean.parse::<IpAddr>(),
                net_str.trim().trim_matches(['[', ']']).parse::<IpAddr>(),
                prefix_str.trim().parse::<u8>(),
            ) {
                if ip_in_cidr(tip, nip, plen) {
                    return true;
                }
            }
            continue;
        }
        let rule_host = if let Some(inner) = entry.strip_prefix('[').and_then(|s| s.split(']').next()) {
            inner
        } else if entry.matches(':').count() > 1 {
            entry.as_str()
        } else {
            entry.split(':').next().unwrap_or(&entry)
        }
        .trim_end_matches('.');
        if rule_host.is_empty() {
            continue;
        }
        if let Some(prefix) = rule_host.strip_suffix('*') {
            if !prefix.is_empty() && clean.starts_with(prefix) {
                return true;
            }
        } else {
            let suffix = rule_host
                .strip_prefix("*.")
                .or_else(|| rule_host.strip_prefix('.'))
                .unwrap_or(rule_host);
            if clean == suffix || clean.ends_with(&format!(".{suffix}")) {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
fn read_windows_system_proxy() -> Option<(String, Option<String>)> {
    use crate::win_reg::{RegKey, KEY_READ};
    let key = RegKey::open_hkcu(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", KEY_READ).ok()?;
    if key.read_dword("ProxyEnable").unwrap_or(0) == 0 {
        return None;
    }
    let proxy_url = parse_proxy_server(&key.read_sz("ProxyServer")?)?;
    Some((proxy_url, key.read_sz("ProxyOverride")))
}

/// Detect the active upstream HTTP(S) proxy for `target_host`, consulting env vars then Windows WinInet.
pub fn detect_upstream_proxy_for_host(own_proxy_port: u16, target_host: Option<&str>) -> Option<String> {
    if target_host.is_some_and(|h| should_bypass_proxy_for_host(h, None)) {
        return None;
    }
    let env_non_empty = |k: &str| std::env::var(k).ok().filter(|s| !s.trim().is_empty());
    let env_no_proxy = env_non_empty("NO_PROXY").or_else(|| env_non_empty("no_proxy"));

    for key in [
        "HIDE_GO_UPSTREAM_PROXY",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        if let Some(url) = env_non_empty(key).and_then(|raw| parse_proxy_server(&raw)) {
            if is_self_proxy(&url, own_proxy_port) {
                continue;
            }
            if key != "HIDE_GO_UPSTREAM_PROXY"
                && target_host.is_some_and(|h| should_bypass_proxy_for_host(h, env_no_proxy.as_deref()))
            {
                return None;
            }
            return Some(url);
        }
    }

    #[cfg(windows)]
    if let Some((url, bypass)) = read_windows_system_proxy() {
        let (candidate, cand_bypass) = if !is_self_proxy(&url, own_proxy_port) {
            (url, bypass)
        } else {
            crate::system_proxy::read_chained_upstream_proxy(own_proxy_port)?
        };
        if target_host.is_some_and(|h| {
            should_bypass_proxy_for_host(h, cand_bypass.as_deref())
                || should_bypass_proxy_for_host(h, env_no_proxy.as_deref())
        }) {
            return None;
        }
        return Some(candidate);
    }
    None
}

fn percent_decode_userinfo(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16)) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Redact any embedded credentials from a proxy URL before logging.
pub fn redact_proxy_url(raw: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(raw) else {
        return "<invalid-proxy-url>".to_string();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("redacted");
        let _ = parsed.set_password(Some("redacted"));
    }
    parsed.to_string()
}

/// Open a raw TCP tunnel to `target_host:target_port` via an upstream HTTP `CONNECT` proxy.
pub async fn connect_via_http_proxy(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    if target_host.is_empty() || target_host.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("invalid target host for HTTP CONNECT".to_string());
    }
    let parsed = reqwest::Url::parse(proxy_url).map_err(|e| format!("invalid upstream proxy URL: {e}"))?;
    if parsed.scheme() != "http" {
        return Err(format!(
            "unsupported upstream CONNECT proxy scheme: {}",
            parsed.scheme()
        ));
    }
    let proxy_host = parsed
        .host_str()
        .ok_or_else(|| "upstream proxy URL missing host".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let proxy_port = parsed.port_or_known_default().unwrap_or(80);

    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((proxy_host.as_str(), proxy_port)))
        .await
        .map_err(|_| format!("timed out connecting to upstream proxy {proxy_host}:{proxy_port}"))?
        .map_err(|e| format!("failed to connect to upstream proxy {proxy_host}:{proxy_port}: {e}"))?;

    let bare_host = target_host.trim().trim_matches(['[', ']']);
    let authority = if bare_host.contains(':') {
        format!("[{bare_host}]:{target_port}")
    } else {
        format!("{bare_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n");
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let creds = format!(
            "{}:{}",
            percent_decode_userinfo(parsed.username()),
            parsed.password().map(percent_decode_userinfo).unwrap_or_default()
        );
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            BASE64.encode(creds.as_bytes())
        ));
    }
    req.push_str("\r\n");

    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "timed out writing CONNECT request to upstream proxy".to_string())?
        .map_err(|e| format!("failed writing CONNECT request to upstream proxy: {e}"))?;

    let mut header_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    tokio::time::timeout(timeout, async {
        loop {
            let n = stream
                .read(&mut byte)
                .await
                .map_err(|e| format!("failed reading upstream proxy CONNECT response: {e}"))?;
            if n == 0 {
                return Err("upstream proxy closed connection during CONNECT".to_string());
            }
            header_buf.push(byte[0]);
            if header_buf.ends_with(b"\r\n\r\n") {
                return Ok(());
            }
            if header_buf.len() >= MAX_PROXY_RESPONSE_HEADERS {
                return Err("upstream proxy CONNECT response headers exceeded limit".to_string());
            }
        }
    })
    .await
    .map_err(|_| "timed out reading upstream proxy CONNECT response".to_string())??;

    let header_str = String::from_utf8_lossy(&header_buf);
    let status_line = header_str.lines().next().unwrap_or_default();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(format!("upstream proxy rejected CONNECT to {authority}: {status_line}"));
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn proxy_parser_self_loop_and_bypass_behave_safely() {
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
        assert!(parse_proxy_server("socks5://127.0.0.1:7897").is_none());
        assert!(parse_proxy_server("   ").is_none());

        assert!(is_self_proxy("http://127.0.0.1:18787/", 18787));
        assert!(is_self_proxy("http://localhost:18787/", 18787));
        assert!(!is_self_proxy("http://127.0.0.1:7897/", 18787));
        assert!(!is_self_proxy("http://proxy.corp.local:8080/", 18787));

        assert!(should_bypass_proxy_for_host("127.0.0.1", None));
        assert!(should_bypass_proxy_for_host("localhost", None));
        assert!(should_bypass_proxy_for_host("192.168.1.10", None));
        assert!(!should_bypass_proxy_for_host("api.openai.com", None));
        assert!(should_bypass_proxy_for_host(
            "api.openai.com",
            Some("localhost,*.openai.com")
        ));
        assert!(should_bypass_proxy_for_host("intranet", Some("<local>")));
        assert!(!should_bypass_proxy_for_host("api.anthropic.com", Some("<local>")));
    }

    #[tokio::test]
    async fn connect_via_http_proxy_tunnels_payload_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (mut req, mut b) = (Vec::new(), [0u8; 1]);
            while !req.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&req).starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut echo = [0u8; 4];
            sock.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"PING");
            sock.write_all(b"PONG").await.unwrap();
        });
        let mut tunnel = connect_via_http_proxy(&format!("http://{addr}"), "example.com", 443, Duration::from_secs(5))
            .await
            .unwrap();
        tunnel.write_all(b"PING").await.unwrap();
        let mut resp = [0u8; 4];
        tunnel.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"PONG");
        server.await.unwrap();
    }
}
