//! Structural coexistence & redaction-conflict detection for local proxy companions.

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerRelayInfo {
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub status: String,
    #[serde(default)]
    pub affected_harnesses: Vec<HarnessKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConflictAlert {
    pub id: String,
    pub source: String,
    pub peer_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub detail: String,
    pub can_stop_peer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HarnessConfigDrift {
    pub kind: HarnessKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_target: Option<String>,
    pub drift_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeHealthResponse {
    pub running_harnesses: Vec<crate::runtime_monitor::RunningHarnessNotice>,
    pub peer_relays: Vec<PeerRelayInfo>,
    pub conflicts: Vec<ConflictAlert>,
    #[serde(default)]
    pub config_drifts: Vec<HarnessConfigDrift>,
}

pub struct CoexistenceReport {
    pub peer_relays: Vec<PeerRelayInfo>,
    pub conflicts: Vec<ConflictAlert>,
    pub config_drifts: Vec<HarnessConfigDrift>,
}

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
        if map.len() < 16 || map.contains_key(&alert.id) {
            map.insert(alert.id.clone(), alert);
        }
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
    Regex::new(r#"(?im)(?:["']?(?:redaction|redact|redactPersonal|desensitize|desensitization|mask_secrets|masking|pii_masking|privacy_masking|auto_redact|scrub_secrets|dlp_enabled)["']?\s*[:=]\s*(?:true|on|"enabled"|"active"|"strict"|"redact"|"mask"))"#)
        .expect("valid redaction config regex")
});

pub fn detect_external_redaction_in_text(body: &str, is_own_token: impl Fn(&str) -> bool) -> Option<String> {
    let mut end = body.len().min(32 * 1024);
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &body[..end];
    (EXTERNAL_REDACTION_PATTERNS.is_match(slice) && !is_own_token(slice))
        .then(|| "payload contains external redaction placeholders".to_string())
}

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
    body_text.and_then(|body| detect_external_redaction_in_text(body, is_own_token))
}

pub fn config_text_enables_redaction(raw: &str) -> bool {
    if raw.len() > 256 * 1024 {
        return false;
    }
    if let Ok(val) = serde_json::from_str::<Value>(raw) {
        return json_enables_redaction(&val, 0);
    }
    let stripped: String = raw
        .lines()
        .map(|l| {
            if l.trim_start().starts_with('#') || l.trim_start().starts_with("//") {
                ""
            } else {
                l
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
    let Some(map) = val.as_object() else { return false };
    for (k, v) in map {
        let kl = k.to_ascii_lowercase();
        let is_redact = kl.contains("redact")
            || kl.contains("desensitiz")
            || kl.contains("masking")
            || kl.contains("pii_mask")
            || kl.contains("scrub")
            || matches!(kl.as_str(), "masksecrets" | "mask_secrets");
        if is_redact {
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
                Value::Object(inner)
                    if inner.get("enabled").and_then(Value::as_bool) == Some(true)
                        || inner.get("active").and_then(Value::as_bool) == Some(true)
                        || json_enables_redaction(v, depth + 1) =>
                {
                    return true;
                }
                Value::Array(items)
                    if matches!(kl.as_str(), "redactwords" | "redact_words")
                        && items.iter().any(|i| i.as_str().is_some_and(|s| !s.trim().is_empty())) =>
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
            return Some(((val << 8) | b as u64, 9));
        }
        val = (val << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

fn find_kv_in_sqlite_leaf_page(page: &[u8], is_page_one: bool, target_key: &str) -> Option<String> {
    let hdr = if is_page_one { 100 } else { 0 };
    if page.len() < hdr + 8 || page[hdr] != 0x0d {
        return None;
    }
    let cell_count = u16::from_be_bytes([page[hdr + 3], page[hdr + 4]]) as usize;
    let ptrs = hdr + 8;
    if ptrs + cell_count * 2 > page.len() {
        return None;
    }
    for i in 0..cell_count {
        let off = u16::from_be_bytes([page[ptrs + i * 2], page[ptrs + i * 2 + 1]]) as usize;
        if off >= page.len() {
            continue;
        }
        let Some((plen, n1)) = read_sqlite_varint(&page[off..]) else {
            continue;
        };
        let Some((_, n2)) = read_sqlite_varint(&page[off + n1..]) else {
            continue;
        };
        let Some(end) = usize::try_from(plen)
            .ok()
            .filter(|&p| p > 0)
            .and_then(|p| (off + n1 + n2).checked_add(p))
            .filter(|&e| e <= page.len())
        else {
            continue;
        };
        let rec = &page[off + n1 + n2..end];
        let Some((rh_len, nh)) = read_sqlite_varint(rec) else {
            continue;
        };
        let rh_len = rh_len as usize;
        if rh_len < nh || rh_len > rec.len() {
            continue;
        }
        let (mut cur, mut types) = (nh, Vec::with_capacity(4));
        while cur < rh_len && types.len() < 8 {
            let Some((st, nb)) = read_sqlite_varint(&rec[cur..rh_len]) else {
                break;
            };
            cur += nb;
            types.push(st);
        }
        if types.len() < 2 || types[0] < 13 || types[0] % 2 == 0 || types[1] < 13 || types[1] % 2 == 0 {
            continue;
        }
        let (l0, l1) = (((types[0] - 12) / 2) as usize, ((types[1] - 12) / 2) as usize);
        let body = &rec[rh_len..];
        if l0 + l1 <= body.len() && std::str::from_utf8(&body[..l0]).ok() == Some(target_key) {
            if let Ok(v) = std::str::from_utf8(&body[l0..l0 + l1]) {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn inspect_cc_switch_db_privacy_enabled(db_path: &Path) -> Option<bool> {
    use std::io::{Read, Seek, SeekFrom};

    let mut db = std::fs::File::open(db_path).ok()?;
    let db_len = db.metadata().ok()?.len();
    if !(100..=256 * 1024 * 1024).contains(&db_len) {
        return None;
    }
    let mut header = [0u8; 100];
    db.read_exact(&mut header).ok()?;
    if &header[..16] != b"SQLite format 3\0" {
        return None;
    }
    let raw_ps = u16::from_be_bytes([header[16], header[17]]);
    let page_size = if raw_ps == 1 { 65536 } else { raw_ps as usize };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    let total_pages = (db_len / page_size as u64) as u32;
    if total_pages == 0 {
        return None;
    }

    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let mut wal_file = std::fs::File::open(PathBuf::from(wal_os)).ok();
    let mut wal_offsets: HashMap<u32, u64> = HashMap::new();
    let mut wal_db_pages = total_pages;
    if let Some(wf) = wal_file.as_mut() {
        let wlen = wf.metadata().map(|m| m.len()).unwrap_or(0);
        let mut whdr = [0u8; 32];
        if (32..=64 * 1024 * 1024).contains(&wlen) && wf.read_exact(&mut whdr).is_ok() {
            let magic = u32::from_be_bytes([whdr[0], whdr[1], whdr[2], whdr[3]]);
            let wal_ps = u32::from_be_bytes([whdr[8], whdr[9], whdr[10], whdr[11]]) as usize;
            if matches!(magic, 0x377f_0682 | 0x377f_0683) && wal_ps == page_size {
                let (salt, stride) = (&whdr[16..24], 24u64 + page_size as u64);
                let (mut pos, mut pending, mut fhdr) = (32u64, Vec::new(), [0u8; 24]);
                while pos + stride <= wlen && wf.seek(SeekFrom::Start(pos)).is_ok() && wf.read_exact(&mut fhdr).is_ok()
                {
                    if &fhdr[8..16] != salt {
                        break;
                    }
                    let pgno = u32::from_be_bytes([fhdr[0], fhdr[1], fhdr[2], fhdr[3]]);
                    let db_sz = u32::from_be_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]);
                    if pgno > 0 {
                        pending.push((pgno, pos + 24));
                    }
                    if db_sz > 0 {
                        wal_offsets.extend(pending.drain(..));
                        wal_db_pages = db_sz;
                    }
                    pos += stride;
                }
            }
        }
    }

    let check_page = |buf: &[u8], pgno: u32| -> Option<bool> {
        let json_str = find_kv_in_sqlite_leaf_page(buf, pgno == 1, "privacy_filter_config")?;
        let val = serde_json::from_str::<Value>(&json_str).ok()?;
        Some(val.get("enabled").and_then(Value::as_bool) == Some(true))
    };

    let (mut page_buf, mut visited) = (vec![0u8; page_size], HashSet::new());
    if let Some(wf) = wal_file.as_mut() {
        for (&pgno, &off) in &wal_offsets {
            if pgno == 0 || pgno > wal_db_pages {
                continue;
            }
            visited.insert(pgno);
            if wf.seek(SeekFrom::Start(off)).is_ok() && wf.read_exact(&mut page_buf).is_ok() {
                if let Some(res) = check_page(&page_buf, pgno) {
                    return Some(res);
                }
            }
        }
    }
    for pgno in 1..=total_pages.min(wal_db_pages).min(4096) {
        if visited.contains(&pgno) {
            continue;
        }
        let off = (pgno as u64 - 1) * page_size as u64;
        if db.seek(SeekFrom::Start(off)).is_err() || db.read_exact(&mut page_buf).is_err() {
            break;
        }
        if let Some(res) = check_page(&page_buf, pgno) {
            return Some(res);
        }
    }
    None
}

fn proc_stem(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn is_cc_switch_process(stem: &str) -> bool {
    matches!(stem, "cc-switch" | "cc_switch" | "ccswitch")
}

fn is_magpie_process(stem: &str) -> bool {
    matches!(stem, "magpie" | "magpie-gui" | "magpied")
}

fn peer_display_name(proc_entry: &ProcessEntry) -> String {
    let stem = proc_stem(&proc_entry.name);
    if is_cc_switch_process(&stem) {
        "CC Switch".to_string()
    } else if is_magpie_process(&stem) {
        "Magpie".to_string()
    } else {
        proc_entry.name.clone()
    }
}

fn candidate_peer_config_files(proc_entry: &ProcessEntry, home_dir: Option<&Path>) -> Vec<PathBuf> {
    let stem = proc_stem(&proc_entry.name);
    if stem.is_empty()
        || matches!(
            stem.as_str(),
            "svchost" | "system" | "explorer" | "chrome" | "msedge" | "firefox" | "code" | "cursor" | "antigravity"
        )
        || stem.starts_with("hide-go")
    {
        return Vec::new();
    }
    let mut dirs = Vec::new();
    if let Some(parent) = proc_entry.exe_path.as_deref().and_then(|e| Path::new(e).parent()) {
        dirs.push(parent.to_path_buf());
        dirs.push(parent.join("data"));
    }
    let norm = if is_magpie_process(&stem) {
        "magpie"
    } else if is_cc_switch_process(&stem) {
        "cc-switch"
    } else {
        stem.as_str()
    };
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg).join(norm));
    }
    if let Some(home) = home_dir {
        dirs.push(home.join(format!(".{norm}")));
        dirs.push(home.join(".config").join(norm));
        #[cfg(windows)]
        if let Some(appdata) = std::env::var_os("APPDATA") {
            dirs.push(PathBuf::from(appdata).join(norm));
        }
    }
    let mut files = Vec::new();
    for dir in dirs.into_iter().filter(|d| d.is_dir()) {
        for name in [
            "config.json",
            "settings.json",
            "config.toml",
            "config.yaml",
            "config.yml",
        ] {
            let p = dir.join(name);
            if p.is_file() && !files.contains(&p) {
                files.push(p);
            }
        }
    }
    files
}

fn extract_loopback_port(raw_url: &str) -> Option<u16> {
    let parsed = reqwest::Url::parse(raw_url.trim()).ok()?;
    let host = parsed.host_str()?.trim_matches(['[', ']']);
    (matches!(parsed.scheme(), "http" | "https") && matches!(host, "127.0.0.1" | "localhost" | "::1"))
        .then(|| parsed.port().filter(|&p| p > 0))
        .flatten()
}

fn env_dir_or(var: &str, fallback: PathBuf) -> PathBuf {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or(fallback)
}

fn read_json_file(path: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn collect_live_harness_urls(home: &Path) -> Vec<(HarnessKind, String)> {
    let mut checks = Vec::new();
    let push_non_empty = |out: &mut Vec<(HarnessKind, String)>, kind: HarnessKind, u: Option<&str>| {
        if let Some(s) = u.map(str::trim).filter(|s| !s.is_empty()) {
            out.push((kind, s.to_string()));
        }
    };
    if let Some(v) = read_json_file(&home.join(".claude").join("settings.json")) {
        push_non_empty(
            &mut checks,
            HarnessKind::ClaudeCode,
            v.pointer("/env/ANTHROPIC_BASE_URL").and_then(Value::as_str),
        );
    }
    if let Ok(raw) = std::fs::read_to_string(home.join(".codex").join("config.toml")) {
        push_non_empty(
            &mut checks,
            HarnessKind::Codex,
            crate::harness_detect::read_codex_active_base_url(&raw).as_deref(),
        );
    }
    for p in [
        home.join(".gemini/config/config.json"),
        home.join(".antigravity/settings.json"),
    ] {
        if let Some(v) = read_json_file(&p) {
            if v.pointer("/gateway/enabled").and_then(Value::as_bool) == Some(true) {
                push_non_empty(
                    &mut checks,
                    HarnessKind::Antigravity,
                    v.pointer("/gateway/url").and_then(Value::as_str),
                );
            }
        }
    }
    if let Ok(raw) = std::fs::read_to_string(env_dir_or("GROK_HOME", home.join(".grok")).join("config.toml")) {
        push_non_empty(
            &mut checks,
            HarnessKind::GrokBuild,
            crate::harness_detect::read_grok_active_base_url(&raw).as_deref(),
        );
    }
    let collect_providers =
        |out: &mut Vec<(HarnessKind, String)>, kind: HarnessKind, path: PathBuf, map_key: &str, url_ptr: &str| {
            if let Some(map) = read_json_file(&path).and_then(|v| v.get(map_key).and_then(Value::as_object).cloned()) {
                for (pid, prov) in map {
                    if let Some(u) = prov
                        .pointer(url_ptr)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if !crate::harness_detect::is_local_inference_provider(&pid, u) {
                            out.push((kind, u.to_string()));
                        }
                    }
                }
            }
        };
    collect_providers(
        &mut checks,
        HarnessKind::Pi,
        env_dir_or("PI_CODING_AGENT_DIR", home.join(".pi/agent")).join("models.json"),
        "providers",
        "/baseUrl",
    );
    for (ev, dir) in [("QODER_CONFIG_DIR", ".qoder"), ("QODERCN_CONFIG_DIR", ".qoder-cn")] {
        collect_providers(
            &mut checks,
            HarnessKind::Qoder,
            env_dir_or(ev, home.join(dir)).join("settings.json"),
            "providers",
            "/baseUrl",
        );
    }
    let zcode_v2 = home.join(".zcode/v2");
    if let Some(rules) = read_json_file(&zcode_v2.join("provider_config.json")).and_then(|v| {
        v.pointer("/config/providerConfigRules/providerRules")
            .and_then(Value::as_array)
            .cloned()
    }) {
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
    collect_providers(
        &mut checks,
        HarnessKind::Zcode,
        zcode_v2.join("config.json"),
        "provider",
        "/options/baseURL",
    );
    let oc_path = env_dir_or("XDG_CONFIG_HOME", home.join(".config")).join("opencode/opencode.json");
    if let Some(u) = read_json_file(&oc_path)
        .as_ref()
        .and_then(|v| v.pointer("/provider/openkodo/options/baseURL").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !crate::harness_detect::is_local_inference_provider("openkodo", u) {
            checks.push((HarnessKind::OpenKodo, u.to_string()));
        }
    }
    checks
}

pub fn inspect_coexistence(
    cfg: &HideConfig,
    profiles: &[HarnessProfile],
    snap: &ProcessSnapshot,
    tracker: &CoexistenceTracker,
) -> CoexistenceReport {
    let home = if cfg!(windows) {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    } else {
        std::env::var_os("HOME").map(PathBuf::from)
    };
    let backup = crate::harness_detect::default_backup_dir();
    inspect_coexistence_with_dirs(cfg, profiles, snap, tracker, home.as_deref(), backup.as_deref())
}

pub(crate) fn inspect_coexistence_with_dirs(
    cfg: &HideConfig,
    profiles: &[HarnessProfile],
    snap: &ProcessSnapshot,
    tracker: &CoexistenceTracker,
    home_dir: Option<&Path>,
    backup_dir: Option<&Path>,
) -> CoexistenceReport {
    let (own_pid, own_port) = (std::process::id(), cfg.proxy_port);
    let mut port_owners: HashMap<u16, &ProcessEntry> = HashMap::new();
    for l in list_local_loopback_listeners() {
        if l.port != own_port && l.pid != own_pid {
            if let Some(p) = snap
                .by_pid
                .get(&l.pid)
                .filter(|p| !p.name.to_ascii_lowercase().starts_with("hide-go"))
            {
                port_owners.insert(l.port, p);
            }
        }
    }

    let mut relays_by_port: HashMap<u16, PeerRelayInfo> = HashMap::new();
    let upsert_relay = |map: &mut HashMap<u16, PeerRelayInfo>,
                        port: u16,
                        status: &str,
                        force_status: bool,
                        kind: Option<HarnessKind>| {
        let owner = port_owners.get(&port).copied();
        let entry = map.entry(port).or_insert_with(|| PeerRelayInfo {
            port,
            process_name: owner.map(peer_display_name),
            pid: owner.map(|o| o.pid),
            status: status.to_string(),
            affected_harnesses: Vec::new(),
        });
        if force_status {
            entry.status = status.to_string();
        }
        if let Some(k) = kind {
            if !entry.affected_harnesses.contains(&k) {
                entry.affected_harnesses.push(k);
            }
        }
    };

    for (slug, upstream) in &cfg.harness_upstreams {
        if let Some(port) = extract_loopback_port(upstream).filter(|&p| p != own_port) {
            let kind = crate::harness_detect::parse_harness_slug(slug.split(':').next().unwrap_or(slug));
            upsert_relay(&mut relays_by_port, port, "chained", false, kind);
        }
    }

    let mut live_targets: HashMap<HarnessKind, String> = HashMap::new();
    if let Some(home) = home_dir {
        for (kind, url) in collect_live_harness_urls(home) {
            if extract_loopback_port(&url) == Some(own_port) {
                continue;
            }
            live_targets.entry(kind).or_insert_with(|| url.clone());
            if let Some(port) = extract_loopback_port(&url) {
                if !profiles.iter().any(|p| p.kind == kind && p.configured) {
                    upsert_relay(&mut relays_by_port, port, "overwrote-harness", true, Some(kind));
                }
            }
        }
    }

    let config_drifts: Vec<HarnessConfigDrift> = profiles
        .iter()
        .filter(|p| !p.configured && crate::harness_detect::has_managed_backup_in(backup_dir, p.kind))
        .map(|p| {
            let (drift_kind, current_target) = match live_targets.get(&p.kind) {
                Some(url) if extract_loopback_port(url).is_some_and(|port| port != own_port) => {
                    ("loopback-peer", Some(url.clone()))
                }
                Some(url) => ("direct-upstream", Some(url.clone())),
                None => ("official-default", None),
            };
            HarnessConfigDrift {
                kind: p.kind,
                current_target,
                drift_kind: drift_kind.to_string(),
            }
        })
        .collect();

    let mut conflicts = tracker.active_live_conflicts();
    if cfg.mode != PrivacyMode::AuditOnly {
        let mut seen_pids = HashSet::new();
        for (&port, &proc_entry) in &port_owners {
            if !seen_pids.insert(proc_entry.pid) {
                continue;
            }
            let stem = proc_stem(&proc_entry.name);
            let display_name = peer_display_name(proc_entry);
            let mut active_file = if is_cc_switch_process(&stem) {
                home_dir
                    .map(|h| h.join(".cc-switch/cc-switch.db"))
                    .filter(|p| p.is_file() && inspect_cc_switch_db_privacy_enabled(p) == Some(true))
            } else {
                None
            };
            if active_file.is_none() {
                active_file = candidate_peer_config_files(proc_entry, home_dir).into_iter().find(|p| {
                    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() <= 256 * 1024)
                        && std::fs::read_to_string(p).is_ok_and(|raw| config_text_enables_redaction(&raw))
                });
            }
            if let Some(cfg_file) = active_file {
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

    let mut peer_relays: Vec<PeerRelayInfo> = relays_by_port.into_values().collect();
    peer_relays.sort_by_key(|r| r.port);
    CoexistenceReport {
        peer_relays,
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
        let clean = HeaderMap::new();
        assert!(detect_external_redaction_in_request(
            &clean,
            Some(r#"{"messages":[{"role":"user","content":"key is [[REDACTED_API_KEY_01]]"}]}"#),
            |_| false
        )
        .is_some());
        assert!(detect_external_redaction_in_request(
            &clean,
            Some(r#"{"messages":[{"role":"user","content":"fn main() { println!(\"hello\"); }"}]}"#),
            |_| false
        )
        .is_none());
    }

    #[test]
    fn structurally_detects_active_redaction_in_peer_proxy_configs() {
        assert!(config_text_enables_redaction(
            r#"{"proxy":{"port":8787,"redaction":{"enabled":true}}}"#
        ));
        assert!(config_text_enables_redaction("port = 8787\ndesensitize = true\n"));
        assert!(!config_text_enables_redaction(
            r#"{"proxy":{"port":15721,"upstream":"https://api.anthropic.com","redaction":{"enabled":false}}}"#
        ));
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
        for body in [
            r#"{"messages":[{"role":"user","content":"token={{API_KEY_k3v9x2mq}}"}]}"#,
            r#"{"messages":[{"role":"user","content":"密码是 [密钥] 和 [邮箱]"}]}"#,
            r#"{"messages":[{"role":"user","content":"key is [SECRET]"}]}"#,
        ] {
            assert!(detect_external_redaction_in_request(&h, Some(body), |_| false).is_some());
        }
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
            page[hdr] = 0x0d;
            page[hdr + 3..hdr + 5].copy_from_slice(&1u16.to_be_bytes());
            let encode_varint = |mut v: u64, out: &mut Vec<u8>| {
                let (mut tmp, mut n) = ([0u8; 9], 1);
                tmp[0] = (v & 0x7f) as u8;
                v >>= 7;
                while v > 0 {
                    tmp[n] = ((v & 0x7f) as u8) | 0x80;
                    n += 1;
                    v >>= 7;
                }
                out.extend(tmp[..n].iter().rev().copied());
            };
            let (mut types, mut rec, mut cell) = (Vec::new(), Vec::new(), Vec::new());
            encode_varint(13 + key.len() as u64 * 2, &mut types);
            encode_varint(13 + value.len() as u64 * 2, &mut types);
            encode_varint((types.len() + 1) as u64, &mut rec);
            rec.extend_from_slice(&types);
            rec.extend_from_slice(key.as_bytes());
            rec.extend_from_slice(value.as_bytes());
            encode_varint(rec.len() as u64, &mut cell);
            encode_varint(1, &mut cell);
            cell.extend_from_slice(&rec);
            let off = page_size - cell.len();
            page[hdr + 8..hdr + 10].copy_from_slice(&(off as u16).to_be_bytes());
            page[off..].copy_from_slice(&cell);
            page
        }
        let dir = std::env::temp_dir().join(format!("hg-ccswitch-db-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let (db_path, wal_path) = (dir.join("cc-switch.db"), dir.join("cc-switch.db-wal"));
        std::fs::write(
            &db_path,
            build_leaf_page(4096, true, "privacy_filter_config", r#"{"enabled":false}"#),
        )
        .unwrap();
        assert_eq!(inspect_cc_switch_db_privacy_enabled(&db_path), Some(false));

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
        wal[32..36].copy_from_slice(&1u32.to_be_bytes());
        wal[36..40].copy_from_slice(&1u32.to_be_bytes());
        wal[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        wal[56..56 + 4096].copy_from_slice(&p1_wal);
        std::fs::write(&wal_path, &wal).unwrap();
        assert_eq!(inspect_cc_switch_db_privacy_enabled(&db_path), Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_direct_mode_and_official_drift_while_ignoring_local_ollama() {
        let dir = std::env::temp_dir().join(format!("hg-drift-test-{}", uuid::Uuid::new_v4().simple()));
        let (home, backup_dir) = (dir.join("home"), dir.join("harness-backups"));
        for d in [
            home.join(".claude"),
            home.join(".codex"),
            home.join(".pi/agent"),
            backup_dir.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(backup_dir.join("claude-code.json"), "{}").unwrap();
        std::fs::write(backup_dir.join("codex.json"), "{}").unwrap();
        std::fs::write(
            home.join(".claude/settings.json"),
            r#"{"env":{"ANTHROPIC_BASE_URL":"https://provider-b.example"}}"#,
        )
        .unwrap();
        std::fs::write(home.join(".codex/config.toml"), "model = \"gpt-5.4\"\n").unwrap();
        std::fs::write(
            home.join(".pi/agent/models.json"),
            r#"{"providers":{"ollama":{"baseUrl":"http://localhost:11434/v1"}}}"#,
        )
        .unwrap();

        let cfg = HideConfig::default();
        let profiles = crate::harness::get_all_harness_profiles(cfg.proxy_port);
        let report = inspect_coexistence_with_dirs(
            &cfg,
            &profiles,
            &ProcessSnapshot::default(),
            &CoexistenceTracker::new(),
            Some(&home),
            Some(&backup_dir),
        );

        let cd = report
            .config_drifts
            .iter()
            .find(|d| d.kind == HarnessKind::ClaudeCode)
            .unwrap();
        assert_eq!(
            (cd.drift_kind.as_str(), cd.current_target.as_deref()),
            ("direct-upstream", Some("https://provider-b.example"))
        );
        let cx = report
            .config_drifts
            .iter()
            .find(|d| d.kind == HarnessKind::Codex)
            .unwrap();
        assert_eq!(
            (cx.drift_kind.as_str(), cx.current_target.as_deref()),
            ("official-default", None)
        );
        assert!(!report.peer_relays.iter().any(|r| r.port == 11434));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
