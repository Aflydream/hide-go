//! Structural coexistence & redaction-conflict detection for local proxy companions.
//!
//! Distinguishes compatible local API relays (e.g. local model switchers or
//! chained loopback gateways) from conflicting local privacy/redaction proxies that
//! actively mutate outbound payloads simultaneously with Hide-Go. Detection relies on
//! structural config inspection and live payload/header redaction signatures.

use crate::config::{HarnessKind, HideConfig, PrivacyMode};
use crate::harness::HarnessProfile;
use crate::runtime_monitor::{list_local_loopback_listeners, ProcessEntry, ProcessSnapshot};
use axum::http::HeaderMap;
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Local loopback relay or API switcher coexisting with Hide-Go.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerRelayInfo {
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// `"chained"` (cleanly chained as Hide-Go upstream) or `"overwrote-harness"` (config drift).
    pub status: String,
    #[serde(default)]
    pub affected_harnesses: Vec<HarnessKind>,
}

/// Active redaction conflict detected between Hide-Go and another local masking proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConflictAlert {
    pub id: String,
    pub source: String, // "peer-config" | "live-payload"
    pub peer_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub detail: String,
    pub can_stop_peer: bool,
}

/// Managed harness whose live config was overwritten or cleared externally (e.g. direct provider switch).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HarnessConfigDrift {
    pub kind: HarnessKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_target: Option<String>,
    /// `"direct-upstream"` | `"official-default"` | `"loopback-peer"`
    pub drift_kind: String,
}

/// Combined runtime health, coexistence, and restart-reminder snapshot for the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeHealthResponse {
    pub running_harnesses: Vec<crate::runtime_monitor::RunningHarnessNotice>,
    pub peer_relays: Vec<PeerRelayInfo>,
    pub conflicts: Vec<ConflictAlert>,
    #[serde(default)]
    pub config_drifts: Vec<HarnessConfigDrift>,
}

/// Aggregated coexistence inspection output.
pub struct CoexistenceReport {
    pub peer_relays: Vec<PeerRelayInfo>,
    pub conflicts: Vec<ConflictAlert>,
    pub config_drifts: Vec<HarnessConfigDrift>,
}

/// Runtime tracker for live payload-level external redaction detections and dismissed alerts.
#[derive(Default)]
pub struct CoexistenceTracker {
    live_conflicts: RwLock<HashMap<String, ConflictAlert>>,
    dismissed_ids: RwLock<HashSet<String>>,
}

impl CoexistenceTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_live_conflict(&self, alert: ConflictAlert) {
        if self.dismissed_ids.read().contains(&alert.id) {
            return;
        }
        let mut map = self.live_conflicts.write();
        if map.len() >= 16 && !map.contains_key(&alert.id) {
            return;
        }
        map.insert(alert.id.clone(), alert);
    }

    pub fn dismiss(&self, id: &str) {
        self.dismissed_ids.write().insert(id.to_string());
        self.live_conflicts.write().remove(id);
    }

    pub fn clear_live_conflicts(&self) {
        self.live_conflicts.write().clear();
    }

    pub fn active_live_conflicts(&self) -> Vec<ConflictAlert> {
        let dismissed = self.dismissed_ids.read();
        self.live_conflicts
            .read()
            .values()
            .filter(|c| !dismissed.contains(&c.id))
            .cloned()
            .collect()
    }

    pub fn is_dismissed(&self, id: &str) -> bool {
        self.dismissed_ids.read().contains(id)
    }
}

/// Single-pass structural detector for third-party redaction placeholders in live payloads.
/// Covers generic redaction proxies, Magpie (`{{API_KEY_<base32>}}`), and CC Switch
/// (`[SECRET]` / `[密钥]` / `[EMAIL]` / `[邮箱]` / etc.).
static EXTERNAL_REDACTION_PATTERNS: Lazy<RegexSet> = Lazy::new(|| {
    RegexSet::new([
        r"\[\[(?:REDACTED|MASKED|SECRET|PII|TOKEN|API_KEY|EMAIL|PHONE|IP)[A-Z0-9_:-]{1,32}\]\]",
        r"<(?:REDACTED|MASKED|SECRET|PII)_[A-Z0-9_-]{2,32}>",
        r"\{\{(?:REDACTED|MASKED|SECRET|PII)_[A-Za-z0-9_-]{2,32}\}\}",
        r"\{\{(?:API_KEY|PRIVATE_KEY|PASSWORD|TOKEN|EMAIL|PHONE|ID_CARD|BANK_CARD|CREDIT_CARD|IBAN|PASSPORT|SSN|IP|WORD|TERM|ADDRESS|NAME|COOKIE|AUTH|BEARER|CREDENTIAL)_[a-z0-9]{4,24}\}\}",
        r"\[(?:REDACTED|PII|MASKED)_(?:API_KEY|SECRET|TOKEN|EMAIL|PHONE|IP|PATH|CARD|SSN|ID)[A-Z0-9_#-]{0,16}\]",
        r"\[(?:SECRET|EMAIL|PHONE|ID_CARD|BANK_CARD|密钥|邮箱|电话|身份证|银行卡|金鑰|電子郵件|電話|身分證|シークレット|メール|電話番号|身分証|銀行カード|GİZLİ_ANAHTAR|E-POSTA|TELEFON|KİMLİK_NO|BANKA_KARTI)\]",
        r"__(?:REDACTED|MASKED|PII)_[A-Z0-9_]{3,28}__",
    ])
    .expect("valid external redaction patterns")
});

static EXTERNAL_REDACTION_HEADER_PATTERNS: Lazy<RegexSet> = Lazy::new(|| {
    RegexSet::new([
        r"(?i)^x-(?:redacted|sanitized|masked|pii|dlp|privacy-proxy)",
        r"(?i)^x-[a-z0-9-]+-(?:redacted|redaction|desensitized|masked)$",
    ])
    .expect("valid external redaction header patterns")
});

static REDACTION_CONFIG_TRUE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?im)(?:["']?(?:redaction|redact|redactPersonal|desensitize|desensitization|mask_secrets|masking|pii_masking|privacy_masking|auto_redact|scrub_secrets|dlp_enabled)["']?\s*[:=]\s*(?:true|on|"enabled"|"active"|"strict"|"redact"|"mask"))"#,
    )
    .expect("valid redaction config regex")
});

/// Inspect text payload (request or response from a chained peer relay) for external redaction placeholders.
pub fn detect_external_redaction_in_text(body: &str, is_own_token: impl Fn(&str) -> bool) -> Option<String> {
    let mut end = body.len().min(32 * 1024);
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &body[..end];
    if EXTERNAL_REDACTION_PATTERNS.is_match(slice) && !is_own_token(slice) {
        return Some("payload contains external redaction placeholders".to_string());
    }
    None
}

/// Inspect an incoming request's headers and text body for signs that another local privacy
/// proxy has ALREADY redacted/masked the payload before it reached Hide-Go.
pub fn detect_external_redaction_in_request(
    headers: &HeaderMap,
    body_text: Option<&str>,
    is_own_token: impl Fn(&str) -> bool,
) -> Option<String> {
    for name in headers.keys() {
        let lower = name.as_str();
        if !lower.starts_with("x-hide-go-") && EXTERNAL_REDACTION_HEADER_PATTERNS.is_match(lower) {
            return Some(format!("header `{lower}` indicates active upstream/peer redaction"));
        }
    }
    if let Some(body) = body_text {
        return detect_external_redaction_in_text(body, is_own_token);
    }
    None
}

/// Structurally inspect a peer proxy's config file (JSON/TOML/YAML) to determine whether
/// active local redaction/masking is turned on.
pub fn config_text_enables_redaction(raw: &str) -> bool {
    if raw.len() > 256 * 1024 {
        return false;
    }
    if let Ok(val) = serde_json::from_str::<Value>(raw) {
        return json_enables_redaction(&val, 0);
    }
    let stripped: String = raw
        .lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || trimmed.starts_with("//") {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    REDACTION_CONFIG_TRUE_RE.is_match(&stripped)
}

fn json_enables_redaction(val: &Value, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let Some(map) = val.as_object() else {
        return false;
    };
    for (k, v) in map {
        let kl = k.to_ascii_lowercase();
        let is_redact_key = kl.contains("redact")
            || kl.contains("desensitiz")
            || kl.contains("masking")
            || kl.contains("pii_mask")
            || kl.contains("scrub")
            || kl == "masksecrets"
            || kl == "mask_secrets";
        if is_redact_key {
            match v {
                Value::Bool(true) => return true,
                Value::String(s)
                    if matches!(
                        s.to_ascii_lowercase().as_str(),
                        "true" | "on" | "enabled" | "active" | "strict" | "mask" | "redact"
                    ) =>
                {
                    return true;
                }
                Value::Object(inner) => {
                    if inner.get("enabled").and_then(Value::as_bool) == Some(true)
                        || inner.get("active").and_then(Value::as_bool) == Some(true)
                    {
                        return true;
                    }
                    if json_enables_redaction(v, depth + 1) {
                        return true;
                    }
                }
                Value::Array(items)
                    if (kl == "redactwords" || kl == "redact_words")
                        && items
                            .iter()
                            .any(|item| item.as_str().is_some_and(|s| !s.trim().is_empty())) =>
                {
                    return true;
                }
                _ => {}
            }
        } else if matches!(kl.as_str(), "privacy" | "proxy" | "security" | "guard" | "filter")
            && v.is_object()
            && json_enables_redaction(v, depth + 1)
        {
            return true;
        }
    }
    false
}

fn read_sqlite_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (i, &b) in buf.iter().take(9).enumerate() {
        if i == 8 {
            val = (val << 8) | (b as u64);
            return Some((val, 9));
        }
        val = (val << 7) | ((b & 0x7f) as u64);
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

fn sqlite_serial_type_len(st: u64) -> Option<usize> {
    match st {
        0 | 8 | 9 => Some(0),
        1 => Some(1),
        2 => Some(2),
        3 => Some(3),
        4 => Some(4),
        5 => Some(6),
        6 | 7 => Some(8),
        10 | 11 => None,
        n if n >= 12 => Some(((n - 12) / 2) as usize),
        _ => None,
    }
}

/// Extract the value of a `(key TEXT, value TEXT)` row from a SQLite leaf table page (type 0x0d).
fn find_kv_in_sqlite_leaf_page(page: &[u8], is_page_one: bool, target_key: &str) -> Option<String> {
    let hdr = if is_page_one { 100 } else { 0 };
    if page.len() < hdr + 8 || page[hdr] != 0x0d {
        return None;
    }
    let cell_count = u16::from_be_bytes([page[hdr + 3], page[hdr + 4]]) as usize;
    let ptrs_start = hdr + 8;
    if ptrs_start + cell_count * 2 > page.len() {
        return None;
    }
    for i in 0..cell_count {
        let off = u16::from_be_bytes([page[ptrs_start + i * 2], page[ptrs_start + i * 2 + 1]]) as usize;
        if off >= page.len() {
            continue;
        }
        let mut cursor = off;
        let Some((payload_len, n1)) = read_sqlite_varint(&page[cursor..]) else {
            continue;
        };
        cursor += n1;
        let Some((_, n2)) = read_sqlite_varint(&page[cursor..]) else {
            continue;
        };
        cursor += n2;
        let payload_len = payload_len as usize;
        if payload_len == 0 || cursor + payload_len > page.len() {
            continue;
        }
        let rec = &page[cursor..cursor + payload_len];
        let Some((rec_hdr_len, nh)) = read_sqlite_varint(rec) else {
            continue;
        };
        let rec_hdr_len = rec_hdr_len as usize;
        if rec_hdr_len < nh || rec_hdr_len > rec.len() {
            continue;
        }
        let mut hdr_cur = nh;
        let mut col_types = Vec::with_capacity(4);
        while hdr_cur < rec_hdr_len && col_types.len() < 8 {
            let Some((st, nb)) = read_sqlite_varint(&rec[hdr_cur..rec_hdr_len]) else {
                break;
            };
            hdr_cur += nb;
            col_types.push(st);
        }
        if col_types.len() < 2 {
            continue;
        }
        let (st0, st1) = (col_types[0], col_types[1]);
        if st0 < 13 || st0 % 2 == 0 || st1 < 13 || st1 % 2 == 0 {
            continue;
        }
        let (Some(len0), Some(len1)) = (sqlite_serial_type_len(st0), sqlite_serial_type_len(st1)) else {
            continue;
        };
        let body = &rec[rec_hdr_len..];
        if len0 + len1 > body.len() {
            continue;
        }
        if let Ok(k) = std::str::from_utf8(&body[..len0]) {
            if k == target_key {
                if let Ok(v) = std::str::from_utf8(&body[len0..len0 + len1]) {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Read the latest committed `privacy_filter_config` setting from CC Switch's SQLite database
/// (`~/.cc-switch/cc-switch.db`) including uncheckpointed committed frames in `cc-switch.db-wal`.
pub fn inspect_cc_switch_db_privacy_enabled(db_path: &Path) -> Option<bool> {
    use std::io::{Read, Seek, SeekFrom};

    let mut db_file = std::fs::File::open(db_path).ok()?;
    let db_len = db_file.metadata().ok()?.len();
    if !(100..=256 * 1024 * 1024).contains(&db_len) {
        return None;
    }
    let mut header = [0u8; 100];
    db_file.read_exact(&mut header).ok()?;
    if &header[..16] != b"SQLite format 3\0" {
        return None;
    }
    let raw_ps = u16::from_be_bytes([header[16], header[17]]);
    let page_size: usize = if raw_ps == 1 { 65536 } else { raw_ps as usize };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    let total_pages = (db_len / page_size as u64) as u32;
    if total_pages == 0 {
        return None;
    }

    // Build committed WAL overlay: page_number (1-based) -> byte offset of page payload in `-wal`.
    let mut wal_path_os = db_path.as_os_str().to_os_string();
    wal_path_os.push("-wal");
    let wal_path = PathBuf::from(wal_path_os);
    let mut wal_file = std::fs::File::open(&wal_path).ok();
    let mut wal_committed_offsets: HashMap<u32, u64> = HashMap::new();
    let mut wal_db_pages = total_pages;
    if let Some(wf) = wal_file.as_mut() {
        if let Ok(wmeta) = wf.metadata() {
            let wlen = wmeta.len();
            if (32..=64 * 1024 * 1024).contains(&wlen) {
                let mut whdr = [0u8; 32];
                if wf.read_exact(&mut whdr).is_ok() {
                    let magic = u32::from_be_bytes([whdr[0], whdr[1], whdr[2], whdr[3]]);
                    let wal_ps = u32::from_be_bytes([whdr[8], whdr[9], whdr[10], whdr[11]]) as usize;
                    if (magic == 0x377f_0682 || magic == 0x377f_0683) && wal_ps == page_size {
                        let salt = &whdr[16..24];
                        let frame_stride = 24u64 + page_size as u64;
                        let mut pos = 32u64;
                        let mut pending: Vec<(u32, u64)> = Vec::new();
                        let mut fhdr = [0u8; 24];
                        while pos + frame_stride <= wlen {
                            if wf.seek(SeekFrom::Start(pos)).is_err() || wf.read_exact(&mut fhdr).is_err() {
                                break;
                            }
                            if &fhdr[8..16] != salt {
                                break;
                            }
                            let pgno = u32::from_be_bytes([fhdr[0], fhdr[1], fhdr[2], fhdr[3]]);
                            let db_size_after = u32::from_be_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]);
                            if pgno > 0 {
                                pending.push((pgno, pos + 24));
                            }
                            if db_size_after > 0 {
                                for (p, off) in pending.drain(..) {
                                    wal_committed_offsets.insert(p, off);
                                }
                                wal_db_pages = db_size_after;
                            }
                            pos += frame_stride;
                        }
                    }
                }
            }
        }
    }

    let mut page_buf = vec![0u8; page_size];
    // Scan WAL-updated pages first (most recent edits), then main DB pages.
    let mut visited_wal_pages: HashSet<u32> = HashSet::new();
    if let Some(wf) = wal_file.as_mut() {
        for (&pgno, &off) in &wal_committed_offsets {
            if pgno == 0 || pgno > wal_db_pages {
                continue;
            }
            visited_wal_pages.insert(pgno);
            if wf.seek(SeekFrom::Start(off)).is_ok() && wf.read_exact(&mut page_buf).is_ok() {
                if let Some(json_str) = find_kv_in_sqlite_leaf_page(&page_buf, pgno == 1, "privacy_filter_config") {
                    if let Ok(val) = serde_json::from_str::<Value>(&json_str) {
                        return Some(val.get("enabled").and_then(Value::as_bool) == Some(true));
                    }
                }
            }
        }
    }

    let scan_pages = total_pages.min(wal_db_pages).min(4096);
    for pgno in 1..=scan_pages {
        if visited_wal_pages.contains(&pgno) {
            continue;
        }
        let off = (pgno as u64 - 1) * page_size as u64;
        if db_file.seek(SeekFrom::Start(off)).is_err() || db_file.read_exact(&mut page_buf).is_err() {
            break;
        }
        if let Some(json_str) = find_kv_in_sqlite_leaf_page(&page_buf, pgno == 1, "privacy_filter_config") {
            if let Ok(val) = serde_json::from_str::<Value>(&json_str) {
                return Some(val.get("enabled").and_then(Value::as_bool) == Some(true));
            }
        }
    }
    None
}

fn is_cc_switch_process(stem: &str) -> bool {
    matches!(stem, "cc-switch" | "cc_switch" | "ccswitch")
}

fn is_magpie_process(stem: &str) -> bool {
    matches!(stem, "magpie" | "magpie-gui" | "magpied")
}

fn peer_display_name(proc_entry: &ProcessEntry) -> String {
    let stem = proc_entry
        .name
        .trim()
        .to_ascii_lowercase()
        .strip_suffix(".exe")
        .unwrap_or(&proc_entry.name.trim().to_ascii_lowercase())
        .to_string();
    if is_cc_switch_process(&stem) {
        "CC Switch".to_string()
    } else if is_magpie_process(&stem) {
        "Magpie".to_string()
    } else {
        proc_entry.name.clone()
    }
}

fn candidate_peer_config_files(proc_entry: &ProcessEntry, home_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let stem = proc_entry
        .name
        .trim()
        .to_ascii_lowercase()
        .strip_suffix(".exe")
        .unwrap_or(&proc_entry.name.trim().to_ascii_lowercase())
        .to_string();
    if stem.is_empty()
        || matches!(
            stem.as_str(),
            "svchost" | "system" | "explorer" | "chrome" | "msedge" | "firefox" | "code" | "cursor" | "antigravity"
        )
        || stem.starts_with("hide-go")
    {
        return files;
    }

    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(exe) = proc_entry.exe_path.as_deref() {
        if let Some(parent) = Path::new(exe).parent() {
            dirs.push(parent.to_path_buf());
            // Magpie portable mode keeps settings.json inside `<exe_dir>/data`.
            dirs.push(parent.join("data"));
        }
    }
    let normalized_stem = if is_magpie_process(&stem) {
        "magpie"
    } else if is_cc_switch_process(&stem) {
        "cc-switch"
    } else {
        stem.as_str()
    };
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg).join(normalized_stem));
    }
    if let Some(home) = home_dir {
        dirs.push(home.join(format!(".{normalized_stem}")));
        dirs.push(home.join(".config").join(normalized_stem));
        #[cfg(windows)]
        if let Some(appdata) = std::env::var_os("APPDATA") {
            dirs.push(PathBuf::from(appdata).join(normalized_stem));
        }
    }

    const CONFIG_NAMES: &[&str] = &[
        "config.json",
        "settings.json",
        "config.toml",
        "config.yaml",
        "config.yml",
    ];
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for name in CONFIG_NAMES {
            let p = dir.join(name);
            if p.is_file() && !files.contains(&p) {
                files.push(p);
            }
        }
    }
    files
}

fn cc_switch_db_candidates(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(home) = home_dir {
        let p = home.join(".cc-switch").join("cc-switch.db");
        if p.is_file() {
            out.push(p);
        }
    }
    out
}

fn extract_loopback_port(raw_url: &str) -> Option<u16> {
    let parsed = reqwest::Url::parse(raw_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.trim_matches(['[', ']']);
    if matches!(host, "127.0.0.1" | "localhost" | "::1") {
        parsed.port().filter(|&p| p > 0)
    } else {
        None
    }
}

/// Inspect local loopback proxy coexistence, direct-mode config drift, and conflicting redaction proxies.
pub fn inspect_coexistence(
    cfg: &HideConfig,
    profiles: &[HarnessProfile],
    snap: &ProcessSnapshot,
    tracker: &CoexistenceTracker,
) -> CoexistenceReport {
    let home_dir = if cfg!(windows) {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    } else {
        std::env::var_os("HOME").map(PathBuf::from)
    };
    let backup_dir = crate::harness_detect::default_backup_dir();
    inspect_coexistence_with_dirs(cfg, profiles, snap, tracker, home_dir.as_deref(), backup_dir.as_deref())
}

pub(crate) fn inspect_coexistence_with_dirs(
    cfg: &HideConfig,
    profiles: &[HarnessProfile],
    snap: &ProcessSnapshot,
    tracker: &CoexistenceTracker,
    home_dir: Option<&Path>,
    backup_dir: Option<&Path>,
) -> CoexistenceReport {
    let own_pid = std::process::id();
    let own_port = cfg.proxy_port;

    // Map listening local ports -> owning process entry.
    let mut port_owners: HashMap<u16, &ProcessEntry> = HashMap::new();
    for listener in list_local_loopback_listeners() {
        if listener.port == own_port || listener.pid == own_pid {
            continue;
        }
        if let Some(proc_entry) = snap.by_pid.get(&listener.pid) {
            if !proc_entry.name.to_ascii_lowercase().starts_with("hide-go") {
                port_owners.insert(listener.port, proc_entry);
            }
        }
    }

    // 1. Collect all loopback upstream ports chained behind Hide-Go.
    let mut relays_by_port: HashMap<u16, PeerRelayInfo> = HashMap::new();
    for (slug, upstream) in &cfg.harness_upstreams {
        if let Some(port) = extract_loopback_port(upstream) {
            if port == own_port {
                continue;
            }
            let owner = port_owners.get(&port).copied();
            let entry = relays_by_port.entry(port).or_insert_with(|| PeerRelayInfo {
                port,
                process_name: owner.map(peer_display_name),
                pid: owner.map(|o| o.pid),
                status: "chained".to_string(),
                affected_harnesses: Vec::new(),
            });
            let base_slug = slug.split(':').next().unwrap_or(slug);
            if let Some(kind) = crate::harness_detect::parse_harness_slug(base_slug) {
                if !entry.affected_harnesses.contains(&kind) {
                    entry.affected_harnesses.push(kind);
                }
            }
        }
    }

    // 2. Detect harness config drift (both loopback relays and direct-mode provider switches).
    let mut live_targets: HashMap<HarnessKind, String> = HashMap::new();
    if let Some(home) = home_dir {
        let mut checks: Vec<(HarnessKind, String)> = Vec::new();
        if let Ok(raw) = std::fs::read_to_string(home.join(".claude").join("settings.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(u) = v
                    .pointer("/env/ANTHROPIC_BASE_URL")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    checks.push((HarnessKind::ClaudeCode, u.to_string()));
                }
            }
        }
        if let Ok(raw) = std::fs::read_to_string(home.join(".codex").join("config.toml")) {
            if let Some(u) = crate::harness_detect::read_codex_active_base_url(&raw)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                checks.push((HarnessKind::Codex, u));
            }
        }
        for agy_path in [
            home.join(".gemini").join("config").join("config.json"),
            home.join(".antigravity").join("settings.json"),
        ] {
            if let Ok(raw) = std::fs::read_to_string(&agy_path) {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if v.pointer("/gateway/enabled").and_then(Value::as_bool) == Some(true) {
                        if let Some(u) = v
                            .pointer("/gateway/url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            checks.push((HarnessKind::Antigravity, u.to_string()));
                        }
                    }
                }
            }
        }
        let grok_dir = std::env::var_os("GROK_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".grok"));
        if let Ok(raw) = std::fs::read_to_string(grok_dir.join("config.toml")) {
            if let Some(u) = crate::harness_detect::read_grok_active_base_url(&raw)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                checks.push((HarnessKind::GrokBuild, u));
            }
        }
        let pi_dir = std::env::var_os("PI_CODING_AGENT_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".pi").join("agent"));
        if let Ok(raw) = std::fs::read_to_string(pi_dir.join("models.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(providers) = v.get("providers").and_then(Value::as_object) {
                    for (pid, prov) in providers {
                        if let Some(u) = prov
                            .get("baseUrl")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if !crate::harness_detect::is_local_inference_provider(pid, u) {
                                checks.push((HarnessKind::Pi, u.to_string()));
                            }
                        }
                    }
                }
            }
        }
        for (env_var, dir_name) in [("QODER_CONFIG_DIR", ".qoder"), ("QODERCN_CONFIG_DIR", ".qoder-cn")] {
            let qdir = std::env::var_os(env_var)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(dir_name));
            if let Ok(raw) = std::fs::read_to_string(qdir.join("settings.json")) {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if let Some(providers) = v.get("providers").and_then(Value::as_object) {
                        for (pid, prov) in providers {
                            if let Some(u) = prov
                                .get("baseUrl")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                if !crate::harness_detect::is_local_inference_provider(pid, u) {
                                    checks.push((HarnessKind::Qoder, u.to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }
        let zcode_v2 = home.join(".zcode").join("v2");
        if let Ok(raw) = std::fs::read_to_string(zcode_v2.join("provider_config.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(rules) = v
                    .pointer("/config/providerConfigRules/providerRules")
                    .and_then(Value::as_array)
                {
                    for rule in rules {
                        let pid = rule.get("providerId").and_then(Value::as_str).unwrap_or("");
                        if rule.get("enabled").and_then(Value::as_bool) != Some(false) {
                            if let Some(u) = rule
                                .pointer("/config/api/baseUrl")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                if !crate::harness_detect::is_local_inference_provider(pid, u) {
                                    checks.push((HarnessKind::Zcode, u.to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Ok(raw) = std::fs::read_to_string(zcode_v2.join("config.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(providers) = v.get("provider").and_then(Value::as_object) {
                    for (pid, prov) in providers {
                        if let Some(u) = prov
                            .pointer("/options/baseURL")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if !crate::harness_detect::is_local_inference_provider(pid, u) {
                                checks.push((HarnessKind::Zcode, u.to_string()));
                            }
                        }
                    }
                }
            }
        }
        let opencode_base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        if let Ok(raw) = std::fs::read_to_string(opencode_base.join("opencode").join("opencode.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(u) = v
                    .pointer("/provider/openkodo/options/baseURL")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !crate::harness_detect::is_local_inference_provider("openkodo", u) {
                        checks.push((HarnessKind::OpenKodo, u.to_string()));
                    }
                }
            }
        }
        for (kind, url) in checks {
            if extract_loopback_port(&url) == Some(own_port) {
                continue;
            }
            live_targets.entry(kind).or_insert_with(|| url.clone());
            let Some(port) = extract_loopback_port(&url) else {
                continue;
            };
            let is_configured = profiles.iter().any(|p| p.kind == kind && p.configured);
            if !is_configured {
                let owner = port_owners.get(&port).copied();
                let entry = relays_by_port.entry(port).or_insert_with(|| PeerRelayInfo {
                    port,
                    process_name: owner.map(peer_display_name),
                    pid: owner.map(|o| o.pid),
                    status: "overwrote-harness".to_string(),
                    affected_harnesses: Vec::new(),
                });
                entry.status = "overwrote-harness".to_string();
                if !entry.affected_harnesses.contains(&kind) {
                    entry.affected_harnesses.push(kind);
                }
            }
        }
    }

    // 2b. Detect managed harnesses whose live config drifted away from Hide-Go (including
    //     direct-mode provider switches to public HTTPS endpoints or back to official defaults).
    let mut config_drifts: Vec<HarnessConfigDrift> = Vec::new();
    for profile in profiles {
        if profile.configured || !crate::harness_detect::has_managed_backup_in(backup_dir, profile.kind) {
            continue;
        }
        let (drift_kind, current_target) = match live_targets.get(&profile.kind) {
            Some(url) if extract_loopback_port(url).is_some_and(|p| p != own_port) => {
                ("loopback-peer".to_string(), Some(url.clone()))
            }
            Some(url) => ("direct-upstream".to_string(), Some(url.clone())),
            None => ("official-default".to_string(), None),
        };
        config_drifts.push(HarnessConfigDrift {
            kind: profile.kind,
            current_target,
            drift_kind,
        });
    }

    // 3. Structural conflict check: if Hide-Go is actively redacting, inspect listening peer proxies
    //    (including CC Switch's SQLite DB + WAL and Magpie's settings.json) for active redaction config.
    let mut conflicts = tracker.active_live_conflicts();
    if cfg.mode != PrivacyMode::AuditOnly {
        let mut seen_pids = HashSet::new();
        for (&port, &proc_entry) in &port_owners {
            if !seen_pids.insert(proc_entry.pid) {
                continue;
            }
            let stem = proc_entry
                .name
                .trim()
                .to_ascii_lowercase()
                .strip_suffix(".exe")
                .unwrap_or(&proc_entry.name.trim().to_ascii_lowercase())
                .to_string();
            let display_name = peer_display_name(proc_entry);
            let mut active_redact_file: Option<PathBuf> = None;

            if is_cc_switch_process(&stem) {
                for db_path in cc_switch_db_candidates(home_dir) {
                    if inspect_cc_switch_db_privacy_enabled(&db_path) == Some(true) {
                        active_redact_file = Some(db_path);
                        break;
                    }
                }
            }

            if active_redact_file.is_none() {
                let cfg_files = candidate_peer_config_files(proc_entry, home_dir);
                for path in cfg_files {
                    let Ok(meta) = std::fs::metadata(&path) else {
                        continue;
                    };
                    if !meta.is_file() || meta.len() > 256 * 1024 {
                        continue;
                    }
                    if let Ok(raw) = std::fs::read_to_string(&path) {
                        if config_text_enables_redaction(&raw) {
                            active_redact_file = Some(path);
                            break;
                        }
                    }
                }
            }
            if let Some(cfg_file) = active_redact_file {
                let id = format!("peer-config:{}:{port}", proc_entry.pid);
                if !tracker.is_dismissed(&id) && !conflicts.iter().any(|c| c.id == id) {
                    conflicts.push(ConflictAlert {
                        id,
                        source: "peer-config".to_string(),
                        peer_name: display_name.clone(),
                        pid: Some(proc_entry.pid),
                        port: Some(port),
                        detail: format!(
                            "{display_name} (127.0.0.1:{port}) has active local redaction enabled in {}",
                            cfg_file.display()
                        ),
                        can_stop_peer: true,
                    });
                }
            }
        }
    }

    let mut relays: Vec<PeerRelayInfo> = relays_by_port.into_values().collect();
    relays.sort_by_key(|r| r.port);
    CoexistenceReport {
        peer_relays: relays,
        conflicts,
        config_drifts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_external_redaction_placeholders_and_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-privacy-proxy", "active".parse().unwrap());
        assert!(detect_external_redaction_in_request(&headers, None, |_| false).is_some());

        let clean_headers = HeaderMap::new();
        let body = r#"{"messages":[{"role":"user","content":"key is [[REDACTED_API_KEY_01]]"}]}"#;
        assert!(detect_external_redaction_in_request(&clean_headers, Some(body), |_| false).is_some());

        let normal_body = r#"{"messages":[{"role":"user","content":"fn main() { println!(\"hello\"); }"}]}"#;
        assert!(detect_external_redaction_in_request(&clean_headers, Some(normal_body), |_| false).is_none());
    }

    #[test]
    fn structurally_detects_active_redaction_in_peer_proxy_configs() {
        let active_json = r#"{"proxy":{"port":8787,"redaction":{"enabled":true}}}"#;
        assert!(config_text_enables_redaction(active_json));

        let active_toml = "port = 8787\ndesensitize = true\n";
        assert!(config_text_enables_redaction(active_toml));

        let relay_only_json =
            r#"{"proxy":{"port":15721,"upstream":"https://api.anthropic.com","redaction":{"enabled":false}}}"#;
        assert!(!config_text_enables_redaction(relay_only_json));

        // Magpie settings.json: redact / redactPersonal / non-empty redactWords
        assert!(config_text_enables_redaction(r#"{"port":3425,"redact":true}"#));
        assert!(config_text_enables_redaction(r#"{"port":3425,"redactPersonal":true}"#));
        assert!(config_text_enables_redaction(
            r#"{"port":3425,"redactWords":["ProjectSecret"]}"#
        ));
        assert!(!config_text_enables_redaction(
            r#"{"port":3425,"redact":false,"redactPersonal":false,"redactWords":[]}"#
        ));
    }

    #[test]
    fn detects_magpie_and_cc_switch_placeholders() {
        let h = HeaderMap::new();
        assert!(detect_external_redaction_in_request(
            &h,
            Some(r#"{"messages":[{"role":"user","content":"token={{API_KEY_k3v9x2mq}}"}]}"#),
            |_| false,
        )
        .is_some());
        assert!(detect_external_redaction_in_request(
            &h,
            Some(r#"{"messages":[{"role":"user","content":"密码是 [密钥] 和 [邮箱]"}]}"#),
            |_| false,
        )
        .is_some());
        assert!(detect_external_redaction_in_request(
            &h,
            Some(r#"{"messages":[{"role":"user","content":"key is [SECRET]"}]}"#),
            |_| false,
        )
        .is_some());
    }

    #[test]
    fn reads_cc_switch_sqlite_and_wal_privacy_filter_config() {
        fn build_leaf_page(page_size: usize, is_page_one: bool, key: &str, value: &str) -> Vec<u8> {
            let mut page = vec![0u8; page_size];
            if is_page_one {
                page[..16].copy_from_slice(b"SQLite format 3\0");
                page[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
            }
            let hdr = if is_page_one { 100 } else { 0 };
            page[hdr] = 0x0d; // leaf table page
            page[hdr + 3..hdr + 5].copy_from_slice(&1u16.to_be_bytes());

            let st0 = 13u64 + (key.len() as u64) * 2;
            let st1 = 13u64 + (value.len() as u64) * 2;
            let mut rec_hdr = Vec::new();
            let encode_varint = |mut v: u64, out: &mut Vec<u8>| {
                let mut tmp = [0u8; 9];
                let mut n = 0usize;
                tmp[n] = (v & 0x7f) as u8;
                n += 1;
                v >>= 7;
                while v > 0 {
                    tmp[n] = ((v & 0x7f) as u8) | 0x80;
                    n += 1;
                    v >>= 7;
                }
                for b in tmp[..n].iter().rev() {
                    out.push(*b);
                }
            };
            let mut types = Vec::new();
            encode_varint(st0, &mut types);
            encode_varint(st1, &mut types);
            encode_varint((types.len() + 1) as u64, &mut rec_hdr);
            rec_hdr.extend_from_slice(&types);

            let mut record = rec_hdr;
            record.extend_from_slice(key.as_bytes());
            record.extend_from_slice(value.as_bytes());

            let mut cell = Vec::new();
            encode_varint(record.len() as u64, &mut cell);
            encode_varint(1, &mut cell); // rowid = 1
            cell.extend_from_slice(&record);

            let cell_off = page_size - cell.len();
            page[hdr + 8..hdr + 10].copy_from_slice(&(cell_off as u16).to_be_bytes());
            page[cell_off..].copy_from_slice(&cell);
            page
        }

        let dir = std::env::temp_dir().join(format!("hg-ccswitch-db-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("cc-switch.db");
        let wal_path = dir.join("cc-switch.db-wal");

        // Main DB has privacy filter disabled.
        let p1 = build_leaf_page(4096, true, "privacy_filter_config", r#"{"enabled":false}"#);
        std::fs::write(&db_path, &p1).unwrap();
        assert_eq!(inspect_cc_switch_db_privacy_enabled(&db_path), Some(false));

        // Committed WAL frame overrides page 1 with privacy filter enabled.
        let p1_wal = build_leaf_page(
            4096,
            true,
            "privacy_filter_config",
            r#"{"enabled":true,"toolResults":false}"#,
        );
        let mut wal = vec![0u8; 32 + 24 + 4096];
        wal[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes());
        wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
        wal[16..24].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        // Frame 1 header
        wal[32..36].copy_from_slice(&1u32.to_be_bytes()); // pgno = 1
        wal[36..40].copy_from_slice(&1u32.to_be_bytes()); // db_size_after_commit = 1
        wal[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // matching salt
        wal[56..56 + 4096].copy_from_slice(&p1_wal);
        std::fs::write(&wal_path, &wal).unwrap();

        assert_eq!(inspect_cc_switch_db_privacy_enabled(&db_path), Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_direct_mode_and_official_drift_while_ignoring_local_ollama() {
        let dir = std::env::temp_dir().join(format!("hg-drift-test-{}", uuid::Uuid::new_v4().simple()));
        let home = dir.join("home");
        let backup_dir = dir.join("harness-backups");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::create_dir_all(home.join(".pi").join("agent")).unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();

        // Mark Claude Code and Codex as previously connected via Hide-Go.
        std::fs::write(backup_dir.join("claude-code.json"), "{}").unwrap();
        std::fs::write(backup_dir.join("codex.json"), "{}").unwrap();

        // Claude Code was overwritten directly to a public provider URL (CC Switch Direct mode).
        std::fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"env":{"ANTHROPIC_BASE_URL":"https://provider-b.example"}}"#,
        )
        .unwrap();
        // Codex was reverted to official default (no base_url).
        std::fs::write(home.join(".codex").join("config.toml"), "model = \"gpt-5.4\"\n").unwrap();
        // Pi has only local Ollama on 11434 (not connected to Hide-Go) — must NOT trigger drift.
        std::fs::write(
            home.join(".pi").join("agent").join("models.json"),
            r#"{"providers":{"ollama":{"baseUrl":"http://localhost:11434/v1"}}}"#,
        )
        .unwrap();

        let cfg = HideConfig::default();
        let profiles = crate::harness::get_all_harness_profiles(cfg.proxy_port);
        let snap = ProcessSnapshot::default();
        let tracker = CoexistenceTracker::new();
        let report = inspect_coexistence_with_dirs(&cfg, &profiles, &snap, &tracker, Some(&home), Some(&backup_dir));

        let claude_drift = report
            .config_drifts
            .iter()
            .find(|d| d.kind == HarnessKind::ClaudeCode)
            .expect("expected direct-mode drift for Claude Code");
        assert_eq!(claude_drift.drift_kind, "direct-upstream");
        assert_eq!(
            claude_drift.current_target.as_deref(),
            Some("https://provider-b.example")
        );

        let codex_drift = report
            .config_drifts
            .iter()
            .find(|d| d.kind == HarnessKind::Codex)
            .expect("expected official-default drift for Codex");
        assert_eq!(codex_drift.drift_kind, "official-default");
        assert_eq!(codex_drift.current_target, None);

        assert!(
            !report.peer_relays.iter().any(|r| r.port == 11434),
            "local Ollama must not be misreported as an overwriting relay: {:?}",
            report.peer_relays
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
