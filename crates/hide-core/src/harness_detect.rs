use crate::ca::{CaManager, CaTrustAdapter, RealCaTrustAdapter};
use crate::config::{HarnessKind, HideConfig};
use crate::harness::{get_all_harness_profiles, AutoConnectMode, HarnessProfile};
#[cfg(windows)]
use once_cell::sync::Lazy;
use parking_lot::Mutex;
#[cfg(windows)]
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
#[cfg(any(windows, test))]
use std::collections::BTreeMap;
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(windows)]
use std::time::{Duration, Instant};

static HARNESS_MUTEX: Mutex<()> = Mutex::new(());
static TEMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);
#[cfg(windows)]
type UninstallEntriesCache = Lazy<RwLock<Option<(Instant, Vec<UninstallEntry>)>>>;
#[cfg(windows)]
static UNINSTALL_ENTRIES_CACHE: UninstallEntriesCache = Lazy::new(|| RwLock::new(None));
#[cfg(windows)]
const UNINSTALL_CACHE_TTL: Duration = Duration::from_secs(10);

const SHARED_PROXY_VARS: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "NODE_USE_ENV_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
    "REQUESTS_CA_BUNDLE",
];
const PI_MANAGED_PROVIDERS: &[(&str, &str)] = &[
    ("anthropic", "/pi/anthropic"),
    ("openai", "/pi/openai/v1"),
    ("google", "/pi/google/v1beta"),
    ("deepseek", "/pi/deepseek"),
    ("openrouter", "/pi/openrouter/v1"),
    ("xai", "/pi/xai/v1"),
];
const CODEX_RESERVED_BUILTINS: &[&str] = &["openai", "ollama", "lmstudio"];
const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";
const VSCODE_HTTP_NO_PROXY: &[&str] = &["localhost", "127.0.0.1", "::1", ".local"];

pub(crate) fn is_valid_provider_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

pub(crate) fn is_local_inference_provider(provider_key: &str, base_url: &str) -> bool {
    let key_l = provider_key.trim().to_ascii_lowercase();
    matches!(
        key_l.as_str(),
        "ollama" | "lmstudio" | "lm-studio" | "llamacpp" | "llama-cpp" | "llama.cpp" | "vllm" | "local"
    ) || extract_local_port_from_url(base_url).is_some_and(|p| matches!(p, 11434 | 1234))
}

fn normalize_provider_upstream(raw_url: &str, route_base: &str, proxy_url: &str) -> (String, String) {
    let trimmed = raw_url.trim().trim_end_matches('/');
    for suffix in ["/v1beta", "/v1"] {
        if let Some(stripped) = trimmed.strip_suffix(suffix) {
            return (
                stripped.trim_end_matches('/').to_string(),
                format!("{proxy_url}{route_base}{suffix}"),
            );
        }
    }
    (trimmed.to_string(), format!("{proxy_url}{route_base}"))
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!("安全拦截: 拒绝写入符号链接路径 {}", path.display())),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("检查目标路径 {} 失败: {e}", path.display())),
    }
}

fn write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), String> {
    ensure_not_symlink(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("路径 {} 缺少父目录", path.display()))?;
    std::fs::create_dir_all(parent).map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    let seq = TEMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.hidego.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        let existing_mode = std::fs::metadata(path).ok().map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode()
        });
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(existing_mode.unwrap_or(0o600));
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("创建临时文件 {} 失败: {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("写入临时文件 {} 失败: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("同步临时文件 {} 失败: {e}", tmp_path.display()))?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &tmp_path,
                std::fs::Permissions::from_mode(existing_mode.unwrap_or(0o600)),
            );
        }
        std::fs::rename(&tmp_path, path).map_err(|e| format!("原子替换 {} 失败: {e}", path.display()))
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn is_valid_snapshot_rel(rel: &str) -> bool {
    !rel.is_empty() && Path::new(rel).components().all(|c| matches!(c, Component::Normal(_)))
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_env_assignment(name: &str, value: Option<&str>) -> Result<(), String> {
    if !is_valid_env_name(name) {
        return Err(format!("非法环境变量名: {name}"));
    }
    if value.is_some_and(|v| v.contains(['\0', '\r', '\n'])) {
        return Err(format!("环境变量 {name} 包含非法控制字符"));
    }
    Ok(())
}

/// Summary returned after connecting or disconnecting an AI harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessActionResult {
    pub kind: HarnessKind,
    pub ok: bool,
    pub connected: bool,
    pub message: String,
    pub changed_target: Option<String>,
    pub backup_path: Option<String>,
}

/// Windows Uninstall registry metadata entry for installed app discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallEntry {
    pub display_name: String,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct FileBackupEntry {
    path: String,
    had_file: bool,
    had_env_object: bool,
    raw_snapshot_rel: Option<String>,
    #[serde(default)]
    prev_keys: HashMap<String, Option<Value>>,
    #[serde(default)]
    had_terminal_env_object: bool,
    #[serde(default)]
    prev_terminal_env_keys: HashMap<String, Option<Value>>,
}

impl FileBackupEntry {
    fn prev_str(&self, key: &str) -> Option<&str> {
        self.prev_keys.get(key).and_then(|v| v.as_ref()).and_then(Value::as_str)
    }
    fn prev_bool(&self, key: &str) -> Option<bool> {
        self.prev_keys
            .get(key)
            .and_then(|v| v.as_ref())
            .and_then(Value::as_bool)
    }
    fn prev_array_strs(&self, key: &str) -> Vec<String> {
        self.prev_keys
            .get(key)
            .and_then(|v| v.as_ref())
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default()
    }
    fn snapshot_path(&self, backup_dir: Option<&Path>) -> Option<PathBuf> {
        let bdir = backup_dir?;
        let rel = self.raw_snapshot_rel.as_deref().filter(|r| is_valid_snapshot_rel(r))?;
        Some(bdir.join(rel))
    }
    fn remove_snapshot(&self, backup_dir: Option<&Path>) {
        if let Some(p) = self.snapshot_path(backup_dir) {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct HarnessBackup {
    #[serde(default)]
    had_file: bool,
    #[serde(default)]
    had_env_object: bool,
    #[serde(default)]
    prev_value: Option<String>,
    #[serde(default)]
    env_var: Option<String>,
    #[serde(default)]
    files: Vec<FileBackupEntry>,
    #[serde(default)]
    prev_env_vars: HashMap<String, Option<String>>,
    #[serde(default)]
    shared_env_vars: Vec<String>,
    #[serde(default)]
    wrote_config_upstream: bool,
    #[serde(default)]
    prev_config_upstream: Option<String>,
    #[serde(default)]
    prev_provider_upstreams: HashMap<String, Option<String>>,
    #[serde(default)]
    added_loopback_target: Option<String>,
    #[serde(default)]
    added_loopback_targets: Vec<String>,
    #[serde(default)]
    enabled_system_proxy_chain: bool,
    #[serde(default)]
    active_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SharedEnvLeaseEntry {
    prev_value: Option<String>,
    owners: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SharedEnvLeases {
    vars: HashMap<String, SharedEnvLeaseEntry>,
}

struct HarnessSpec {
    kind: HarnessKind,
    binaries: &'static [&'static str],
    home_paths: &'static [&'static str],
    appdata_paths: &'static [&'static str],
    local_appdata_paths: &'static [&'static str],
    mac_apps: &'static [&'static str],
    registry_keywords: &'static [&'static str],
    requires_ca_trust: bool,
}

const SPECS: &[HarnessSpec] = &[
    HarnessSpec {
        kind: HarnessKind::ClaudeCode,
        binaries: &["claude"],
        home_paths: &[
            ".claude/settings.json",
            ".claude.json",
            ".claude/local/claude",
            ".claude/local/claude.exe",
            ".local/bin/claude",
            ".local/bin/claude.exe",
        ],
        appdata_paths: &["npm/claude.cmd"],
        local_appdata_paths: &["Programs/claude", "AnthropicClaude"],
        mac_apps: &["/Applications/Claude.app"],
        registry_keywords: &["claude"],
        requires_ca_trust: false,
    },
    HarnessSpec {
        kind: HarnessKind::Codex,
        binaries: &["codex"],
        home_paths: &[
            ".codex/config.toml",
            ".codex",
            ".local/bin/codex",
            ".local/bin/codex.exe",
        ],
        appdata_paths: &["npm/codex.cmd"],
        local_appdata_paths: &["Programs/OpenAI/Codex/bin/codex.exe", "Programs/OpenAI/Codex"],
        mac_apps: &["/Applications/Codex.app"],
        registry_keywords: &["openai codex", "codex"],
        requires_ca_trust: false,
    },
    HarnessSpec {
        kind: HarnessKind::Antigravity,
        binaries: &["antigravity", "agy"],
        home_paths: &[".gemini/antigravity", ".antigravity"],
        appdata_paths: &["Antigravity IDE/User/settings.json", "Antigravity/User/settings.json"],
        local_appdata_paths: &["Programs/Antigravity", "Programs/antigravity", "agy/bin/agy.exe"],
        mac_apps: &["/Applications/Antigravity.app", "/Applications/Antigravity IDE.app"],
        registry_keywords: &["antigravity"],
        requires_ca_trust: true,
    },
    HarnessSpec {
        kind: HarnessKind::Zcode,
        binaries: &["zcode"],
        home_paths: &[".zcode/v2/setting.json", ".zcode", ".config/zcode"],
        appdata_paths: &["ZCode"],
        local_appdata_paths: &["Programs/ZCode", "@zcodedesktop-updater"],
        mac_apps: &["/Applications/ZCode.app"],
        registry_keywords: &["zcode"],
        requires_ca_trust: true,
    },
    HarnessSpec {
        kind: HarnessKind::Qoder,
        binaries: &["qoder"],
        home_paths: &[
            ".qoder",
            ".qoder-cn",
            ".config/Qoder/User/settings.json",
            ".config/QoderCN/User/settings.json",
            "Library/Application Support/Qoder/User/settings.json",
            "Library/Application Support/QoderCN/User/settings.json",
        ],
        appdata_paths: &["Qoder/User/settings.json", "QoderCN/User/settings.json"],
        local_appdata_paths: &["Programs/Qoder", "Programs/QoderCN"],
        mac_apps: &["/Applications/Qoder.app", "/Applications/Qoder CN.app"],
        registry_keywords: &["qoder"],
        requires_ca_trust: true,
    },
    HarnessSpec {
        kind: HarnessKind::Cursor,
        binaries: &["cursor"],
        home_paths: &[
            ".cursor",
            ".config/Grok Build/User/settings.json",
            ".config/Cursor/User/settings.json",
            "Library/Application Support/Grok Build/User/settings.json",
            "Library/Application Support/Cursor/User/settings.json",
        ],
        appdata_paths: &["Grok Build/User/settings.json", "Cursor/User/settings.json"],
        local_appdata_paths: &[
            "Programs/Grok Build/Grok Build.exe",
            "Programs/Grok Build",
            "Programs/cursor/Cursor.exe",
            "Programs/Cursor",
        ],
        mac_apps: &["/Applications/Grok Build.app", "/Applications/Cursor.app"],
        registry_keywords: &["cursor", "grok build"],
        requires_ca_trust: true,
    },
    HarnessSpec {
        kind: HarnessKind::GrokBuild,
        binaries: &["grok", "grok-build"],
        home_paths: &[
            ".grok/config.toml",
            ".grok",
            ".grok/bin/grok.exe",
            ".grok/bin/grok",
            ".grokbot",
            ".grok-build",
            ".config/grok-build",
        ],
        appdata_paths: &["Grok Bot"],
        local_appdata_paths: &["Programs/Grok Bot"],
        mac_apps: &["/Applications/Grok Bot.app"],
        registry_keywords: &["grok bot", "grok-build"],
        requires_ca_trust: true,
    },
    HarnessSpec {
        kind: HarnessKind::Pi,
        binaries: &["pi"],
        home_paths: &[
            ".pi/agent/models.json",
            ".pi/agent/settings.json",
            ".pi/agent",
            ".pi",
            ".local/bin/pi",
            ".local/bin/pi.exe",
        ],
        appdata_paths: &["npm/pi.cmd", "npm/pi"],
        local_appdata_paths: &["Programs/pi"],
        mac_apps: &[],
        registry_keywords: &["pi coding agent"],
        requires_ca_trust: true,
    },
    HarnessSpec {
        kind: HarnessKind::OpenKodo,
        binaries: &["openkodo", "openkodod"],
        home_paths: &[
            ".config/OpenKodo",
            ".config/OpenKodo/openkodo-profile-index.json",
            ".config/OpenKodo/openkodo-data.json",
            "Library/Application Support/OpenKodo",
            "Library/Application Support/OpenKodo/openkodo-profile-index.json",
            "Library/Application Support/OpenKodo/openkodo-data.json",
            ".local/bin/openkodo",
            ".local/bin/openkodo.exe",
        ],
        appdata_paths: &[
            "OpenKodo",
            "OpenKodo/openkodo-profile-index.json",
            "OpenKodo/openkodo-data.json",
            "npm/openkodo.cmd",
            "npm/openkodo",
        ],
        local_appdata_paths: &[
            "Programs/OpenKodo/OpenKodo.exe",
            "Programs/OpenKodo",
            "Programs/openkodo/OpenKodo.exe",
            "Programs/openkodo",
        ],
        mac_apps: &["/Applications/OpenKodo.app"],
        registry_keywords: &["openkodo"],
        requires_ca_trust: true,
    },
];

fn spec_for(kind: HarnessKind) -> Option<&'static HarnessSpec> {
    SPECS.iter().find(|s| s.kind == kind)
}

pub fn harness_slug(kind: HarnessKind) -> &'static str {
    match kind {
        HarnessKind::ClaudeCode => "claude-code",
        HarnessKind::Codex => "codex",
        HarnessKind::Antigravity => "antigravity",
        HarnessKind::Zcode => "zcode",
        HarnessKind::Qoder => "qoder",
        HarnessKind::Cursor => "cursor",
        HarnessKind::GrokBuild => "grok-build",
        HarnessKind::Pi => "pi",
        HarnessKind::OpenKodo => "openkodo",
        HarnessKind::Generic => "generic",
    }
}

pub fn parse_harness_slug(slug: &str) -> Option<HarnessKind> {
    match slug.trim().to_ascii_lowercase().as_str() {
        "claude-code" | "claude_code" | "claudecode" => Some(HarnessKind::ClaudeCode),
        "codex" => Some(HarnessKind::Codex),
        "antigravity" => Some(HarnessKind::Antigravity),
        "zcode" => Some(HarnessKind::Zcode),
        "qoder" => Some(HarnessKind::Qoder),
        "cursor" => Some(HarnessKind::Cursor),
        "grok-build" | "grok_build" | "grokbuild" | "grok-build-cli" | "grok_build_cli" | "grokbuildcli" => {
            Some(HarnessKind::GrokBuild)
        }
        "pi" | "pi-coding-agent" | "pi-agent" => Some(HarnessKind::Pi),
        "openkodo" | "open-kodo" | "open_kodo" => Some(HarnessKind::OpenKodo),
        _ => None,
    }
}

/// Abstract environment & host-paths adapter so detection and connection are
/// fully testable without touching the real user profile or Windows registry.
pub trait HostAdapter {
    fn home_dir(&self) -> Option<PathBuf>;
    fn appdata_dir(&self) -> Option<PathBuf>;
    fn local_appdata_dir(&self) -> Option<PathBuf>;
    fn backup_dir(&self) -> Option<PathBuf>;
    fn path_dirs(&self) -> Vec<PathBuf>;
    fn process_env(&self, name: &str) -> Option<String>;
    fn user_env_get(&self, name: &str) -> Option<String>;
    fn user_env_set(&self, name: &str, value: &str) -> Result<(), String>;
    fn user_env_remove(&self, name: &str) -> Result<(), String>;
    fn windows_uninstall_entries(&self) -> Vec<UninstallEntry> {
        Vec::new()
    }
}

/// Production host adapter backed by the real filesystem, PATH, and user environment.
pub struct RealHostAdapter;

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

impl HostAdapter for RealHostAdapter {
    fn home_dir(&self) -> Option<PathBuf> {
        if cfg!(windows) {
            env_path("USERPROFILE").or_else(|| env_path("HOME"))
        } else {
            env_path("HOME")
        }
    }
    fn appdata_dir(&self) -> Option<PathBuf> {
        if cfg!(windows) {
            env_path("APPDATA")
        } else if cfg!(target_os = "macos") {
            self.home_dir().map(|h| h.join("Library/Application Support"))
        } else {
            env_path("XDG_CONFIG_HOME").or_else(|| self.home_dir().map(|h| h.join(".config")))
        }
    }
    fn local_appdata_dir(&self) -> Option<PathBuf> {
        if cfg!(windows) {
            env_path("LOCALAPPDATA")
        } else if cfg!(target_os = "macos") {
            self.home_dir().map(|h| h.join("Library/Application Support"))
        } else {
            env_path("XDG_DATA_HOME").or_else(|| self.home_dir().map(|h| h.join(".local/share")))
        }
    }
    fn backup_dir(&self) -> Option<PathBuf> {
        HideConfig::default_path()
            .and_then(|p| p.parent().map(|d| d.join("harness-backups")))
            .or_else(|| self.appdata_dir().map(|d| d.join("hide-go").join("harness-backups")))
    }
    fn path_dirs(&self) -> Vec<PathBuf> {
        std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default()
    }
    fn process_env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.trim().is_empty())
    }
    fn user_env_get(&self, name: &str) -> Option<String> {
        let home = self.home_dir()?;
        #[cfg(windows)]
        {
            read_windows_managed_env_var(&home, name)
        }
        #[cfg(not(windows))]
        {
            read_shell_rc_var(&home, name)
        }
    }
    fn user_env_set(&self, name: &str, value: &str) -> Result<(), String> {
        let home = self
            .home_dir()
            .ok_or_else(|| "cannot resolve home directory".to_string())?;
        #[cfg(windows)]
        {
            write_windows_managed_env_var(&home, name, Some(value))
        }
        #[cfg(not(windows))]
        {
            write_shell_rc_var(&home, name, Some(value))
        }
    }
    fn user_env_remove(&self, name: &str) -> Result<(), String> {
        let home = self
            .home_dir()
            .ok_or_else(|| "cannot resolve home directory".to_string())?;
        #[cfg(windows)]
        {
            write_windows_managed_env_var(&home, name, None)
        }
        #[cfg(not(windows))]
        {
            write_shell_rc_var(&home, name, None)
        }
    }
    fn windows_uninstall_entries(&self) -> Vec<UninstallEntry> {
        #[cfg(windows)]
        {
            query_windows_uninstall_entries()
        }
        #[cfg(not(windows))]
        {
            Vec::new()
        }
    }
}

/// Build a child `Command` that suppresses transient console windows on Windows GUI apps.
pub fn hidden_command(program: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

#[cfg(any(windows, test))]
const WIN_MANAGED_ENV_START: &str = "# >>> hide-go-env >>>";
#[cfg(any(windows, test))]
const WIN_MANAGED_ENV_END: &str = "# <<< hide-go-env <<<";

#[cfg(any(windows, test))]
fn escape_powershell_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(any(windows, test))]
fn escape_cmd_value(value: &str) -> String {
    value.replace('"', "").replace('%', "%%")
}

#[cfg(any(windows, test))]
fn managed_env_ps1_path(home: &Path) -> PathBuf {
    home.join(".hide-go").join("env.ps1")
}

#[cfg(any(windows, test))]
fn managed_env_cmd_path(home: &Path) -> PathBuf {
    home.join(".hide-go").join("env.cmd")
}

fn strip_marker_block(existing: &str, start: &str, end: &str) -> String {
    let mut kept = Vec::new();
    let mut pending = Vec::new();
    let mut skipping = false;
    for line in existing.lines() {
        let t = line.trim();
        if !skipping && t == start {
            skipping = true;
            pending.clear();
            pending.push(line);
            continue;
        }
        if skipping {
            if t == end {
                skipping = false;
                pending.clear();
            } else {
                pending.push(line);
            }
            continue;
        }
        kept.push(line);
    }
    if skipping {
        kept.extend(pending);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[cfg(windows)]
fn windows_documents_dir() -> Option<PathBuf> {
    use core::ffi::c_void;
    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);
    // FOLDERID_Documents {FDD39AD0-238F-46AF-ADB4-6C85480369C7}
    const FOLDERID_DOCUMENTS: Guid = Guid(
        0xFDD3_9AD0,
        0x238F,
        0x46AF,
        [0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7],
    );
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(rfid: *const Guid, flags: u32, token: *mut c_void, path: *mut *mut u16) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }
    let mut ptr: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_DOCUMENTS, 0, std::ptr::null_mut(), &mut ptr) };
    if hr != 0 || ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) });
    unsafe { CoTaskMemFree(ptr as *mut c_void) };
    (!s.trim().is_empty()).then(|| PathBuf::from(s))
}

#[cfg(any(windows, test))]
fn candidate_powershell_profiles(home: &Path) -> Vec<PathBuf> {
    let mut doc_roots = Vec::new();
    #[cfg(windows)]
    if let Some(known) = windows_documents_dir() {
        if known.starts_with(home) || std::env::var_os("USERPROFILE").is_some_and(|up| home == Path::new(&up)) {
            doc_roots.push(known);
        }
    }
    let default_docs = home.join("Documents");
    if !doc_roots.iter().any(|d| d == &default_docs) {
        doc_roots.push(default_docs.clone());
    }
    let mut out = Vec::new();
    for docs in &doc_roots {
        for sub in ["PowerShell", "WindowsPowerShell"] {
            let dir = docs.join(sub);
            let prof = dir.join("Microsoft.PowerShell_profile.ps1");
            if (dir.exists() || prof.exists()) && !out.contains(&prof) {
                out.push(prof);
            }
        }
    }
    if out.is_empty() {
        let primary_docs = doc_roots.first().unwrap_or(&default_docs);
        out.push(
            primary_docs
                .join("WindowsPowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        );
    }
    out
}

#[cfg(any(windows, test))]
fn parse_managed_ps1_vars(content: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for line in content.lines() {
        let Some((name, rhs)) = line.trim().strip_prefix("$env:").and_then(|r| r.split_once('=')) else {
            continue;
        };
        let name = name.trim();
        if !is_valid_env_name(name) {
            continue;
        }
        if let Some(inner) = rhs.trim().strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            vars.insert(name.to_string(), inner.replace("''", "'"));
        }
    }
    vars
}

#[cfg(any(windows, test))]
fn read_windows_managed_env_var(home: &Path, name: &str) -> Option<String> {
    is_valid_env_name(name)
        .then(|| std::fs::read_to_string(managed_env_ps1_path(home)).ok())
        .flatten()
        .and_then(|c| parse_managed_ps1_vars(&c).remove(name))
}

#[cfg(any(windows, test))]
fn sync_powershell_profile_source_block(home: &Path, enable: bool) -> Result<(), String> {
    let ps1_path = managed_env_ps1_path(home);
    let escaped_path = escape_powershell_single_quoted(&ps1_path.to_string_lossy());
    let snippet = format!(
        "{WIN_MANAGED_ENV_START}\nif (Test-Path '{escaped_path}') {{ . '{escaped_path}' }}\n{WIN_MANAGED_ENV_END}\n"
    );
    for profile in candidate_powershell_profiles(home) {
        let existing = match std::fs::read_to_string(&profile) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !enable {
                    continue;
                }
                String::new()
            }
            Err(e) => return Err(format!("读取 PowerShell Profile {} 失败: {e}", profile.display())),
        };
        let mut next = strip_marker_block(&existing, WIN_MANAGED_ENV_START, WIN_MANAGED_ENV_END);
        if enable {
            next.push_str(&snippet);
        }
        if !enable && next.trim().is_empty() && profile.exists() {
            let _ = std::fs::remove_file(&profile);
        } else if enable || profile.exists() {
            write_atomic_secure(&profile, next.as_bytes())?;
        }
    }
    Ok(())
}

fn extract_local_port_from_url(raw: &str) -> Option<u16> {
    let url = reqwest::Url::parse(raw.trim()).ok()?;
    (url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost")))
        .then(|| url.port().filter(|&p| p > 0))
        .flatten()
}

#[cfg(any(windows, test))]
fn extract_local_proxy_port(vars: &BTreeMap<String, String>) -> Option<u16> {
    const KEYS: &[&str] = &[
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ZCODE_HTTP_PROXY",
        "OPENAI_BASE_URL",
        "ANTHROPIC_BASE_URL",
        "GROK_XAI_API_BASE_URL",
        "GROK_CLI_CHAT_PROXY_BASE_URL",
        "GROK_CLI_BASE_URL",
    ];
    KEYS.iter()
        .find_map(|k| vars.get(*k).and_then(|v| extract_local_port_from_url(v)))
}

#[cfg(any(windows, test))]
fn write_windows_managed_env_var(home: &Path, name: &str, value: Option<&str>) -> Result<(), String> {
    validate_env_assignment(name, value)?;
    let (ps1_path, cmd_path) = (managed_env_ps1_path(home), managed_env_cmd_path(home));
    let mut vars = parse_managed_ps1_vars(&std::fs::read_to_string(&ps1_path).unwrap_or_default());
    match value {
        Some(v) => {
            vars.insert(name.to_string(), v.to_string());
        }
        None => {
            vars.remove(name);
        }
    }
    if vars.is_empty() {
        for p in [&ps1_path, &cmd_path] {
            if p.exists() {
                std::fs::remove_file(p).map_err(|e| format!("移除 {} 失败: {e}", p.display()))?;
            }
        }
        return sync_powershell_profile_source_block(home, false);
    }
    let mut ps1 = String::from("# Hide-Go managed environment variables\n");
    let mut cmd = String::from("@echo off\r\nREM Hide-Go managed environment variables\r\n");
    let indent = if let Some(port) = extract_local_proxy_port(&vars) {
        ps1.push_str(&format!(
            "$__hgAlive = $false\n\
             try {{\n  \
               $__hgTcp = [System.Net.Sockets.TcpClient]::new()\n  \
               $__hgAr = $__hgTcp.BeginConnect('127.0.0.1', {port}, $null, $null)\n  \
               if ($__hgAr.AsyncWaitHandle.WaitOne(50, $false)) {{ $__hgTcp.EndConnect($__hgAr); $__hgAlive = $true }}\n  \
               $__hgTcp.Close()\n\
             }} catch {{}}\n\
             if ($__hgAlive) {{\n"
        ));
        "  "
    } else {
        ""
    };
    for (k, v) in &vars {
        ps1.push_str(&format!(
            "{indent}$env:{k} = '{}'\n",
            escape_powershell_single_quoted(v)
        ));
        cmd.push_str(&format!("set \"{k}={}\"\r\n", escape_cmd_value(v)));
    }
    if !indent.is_empty() {
        ps1.push_str("}\n");
    }
    write_atomic_secure(&ps1_path, ps1.as_bytes())?;
    write_atomic_secure(&cmd_path, cmd.as_bytes())?;
    sync_powershell_profile_source_block(home, true)
}

#[cfg(windows)]
fn query_windows_uninstall_entries() -> Vec<UninstallEntry> {
    use crate::win_reg::{RegKey, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    if let Some((captured_at, entries)) = UNINSTALL_ENTRIES_CACHE.read().as_ref() {
        if captured_at.elapsed() < UNINSTALL_CACHE_TTL {
            return entries.clone();
        }
    }
    let mut entries = Vec::new();
    for (root, subkey) in [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ] {
        let Ok(parent) = RegKey::open_root(root, subkey, KEY_READ) else {
            continue;
        };
        parent.for_each_subkey(|child| {
            let read_nonempty = |k| child.read_sz(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if let Some(display_name) = read_nonempty("DisplayName") {
                entries.push(UninstallEntry {
                    display_name,
                    install_location: read_nonempty("InstallLocation"),
                    display_icon: read_nonempty("DisplayIcon"),
                });
            }
        });
    }
    *UNINSTALL_ENTRIES_CACHE.write() = Some((Instant::now(), entries.clone()));
    entries
}

#[cfg(any(not(windows), test))]
fn is_symlink_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

#[cfg(any(not(windows), test))]
fn candidate_shell_rcs(home: &Path, for_write: bool) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = [".zshrc", ".bashrc", ".bash_profile", ".profile"]
        .iter()
        .map(|f| home.join(f))
        .filter(|p| p.exists() && !is_symlink_file(p))
        .collect();
    if files.is_empty() && for_write {
        let default_rc = home.join(if cfg!(target_os = "macos") {
            ".zshrc"
        } else {
            ".profile"
        });
        if !is_symlink_file(&default_rc) {
            files.push(default_rc);
        }
    }
    files
}

#[cfg(any(not(windows), test))]
fn parse_shell_exported_value(raw: &str) -> String {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.replace("'\\''", "'");
    }
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.replace("\\\"", "\"");
    }
    t.to_string()
}

#[cfg(any(not(windows), test))]
fn read_shell_rc_var(home: &Path, name: &str) -> Option<String> {
    if !is_valid_env_name(name) {
        return None;
    }
    let (start, end, prefix) = (
        format!("# >>> hide-go {name} >>>"),
        format!("# <<< hide-go {name} <<<"),
        format!("export {name}="),
    );
    for path in candidate_shell_rcs(home, false) {
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut inside = false;
        for line in content.lines().map(str::trim) {
            if line == start {
                inside = true;
            } else if line == end {
                inside = false;
            } else if inside {
                if let Some(rest) = line.strip_prefix(&prefix) {
                    return Some(parse_shell_exported_value(rest));
                }
            }
        }
    }
    None
}

#[cfg(any(not(windows), test))]
fn write_shell_rc_var(home: &Path, name: &str, value: Option<&str>) -> Result<(), String> {
    validate_env_assignment(name, value)?;
    let (start, end) = (format!("# >>> hide-go {name} >>>"), format!("# <<< hide-go {name} <<<"));
    let targets = candidate_shell_rcs(home, value.is_some());
    if value.is_some() && targets.is_empty() {
        return Err("所有候选 Shell 配置文件均为符号链接，已跳过写入以保护外部 dotfiles 管理".to_string());
    }
    for path in targets {
        if value.is_none() && !path.exists() {
            continue;
        }
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        let mut next = strip_marker_block(&existing, &start, &end);
        if let Some(v) = value {
            let escaped = v.replace('\'', "'\\''");
            if let Some(port) = extract_local_port_from_url(v) {
                next.push_str(&format!(
                    "{start}\nif ! command -v nc >/dev/null 2>&1 || nc -z -w 1 127.0.0.1 {port} >/dev/null 2>&1; then\n  export {name}='{escaped}'\nfi\n{end}\n"
                ));
            } else {
                next.push_str(&format!("{start}\nexport {name}='{escaped}'\n{end}\n"));
            }
        }
        if next == existing && path.exists() {
            continue;
        }
        write_atomic_secure(&path, next.as_bytes())?;
    }
    Ok(())
}

fn find_binary_in_dirs(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    dirs.iter()
        .flat_map(|dir| exts.iter().map(move |ext| dir.join(format!("{name}{ext}"))))
        .find(|p| p.is_file())
}

fn clean_display_icon_path(raw: &str) -> Option<PathBuf> {
    let mut s = raw.trim().trim_matches('"').trim();
    if let Some((path_part, suffix)) = s.rsplit_once(',') {
        let suf = suffix.trim();
        if !suf.is_empty() && suf.chars().all(|c| c.is_ascii_digit() || c == '-') {
            s = path_part.trim().trim_matches('"');
        }
    }
    (!s.is_empty()).then(|| PathBuf::from(s))
}

fn discover_paths(spec: &HarnessSpec, host: &dyn HostAdapter, uninstall_entries: &[UninstallEntry]) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut push_if_exists = |p: PathBuf| {
        if p.exists() {
            found.insert(p.to_string_lossy().into_owned());
        }
    };
    let path_dirs = host.path_dirs();
    for bin in spec.binaries {
        if let Some(p) = find_binary_in_dirs(bin, &path_dirs) {
            push_if_exists(p);
        }
    }
    for (base, rels) in [
        (host.home_dir(), spec.home_paths),
        (host.appdata_dir(), spec.appdata_paths),
        (host.local_appdata_dir(), spec.local_appdata_paths),
    ] {
        if let Some(dir) = base {
            for rel in rels {
                push_if_exists(dir.join(rel));
            }
        }
    }
    for entry in uninstall_entries {
        let lower_name = entry.display_name.to_ascii_lowercase();
        if spec.registry_keywords.iter().any(|kw| lower_name.contains(kw)) {
            if let Some(icon) = entry.display_icon.as_deref().and_then(clean_display_icon_path) {
                push_if_exists(icon);
            }
            if let Some(loc) = entry
                .install_location
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                push_if_exists(PathBuf::from(loc));
            }
        }
    }
    #[cfg(target_os = "macos")]
    for app in spec.mac_apps {
        push_if_exists(PathBuf::from(app));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = spec.mac_apps;
    if spec.kind == HarnessKind::OpenKodo {
        if let Some(p) = openkodo_opencode_config_path(host).filter(|p| openkodo_opencode_has_provider(p)) {
            found.insert(p.to_string_lossy().into_owned());
        }
    }
    found.into_iter().collect()
}

fn points_to_local_gateway(value: &str, route_prefix: &str, proxy_port: u16) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    let route_lower = route_prefix.to_ascii_lowercase();
    let rest = [
        format!("http://127.0.0.1:{proxy_port}"),
        format!("http://localhost:{proxy_port}"),
    ]
    .into_iter()
    .find_map(|prefix| lower.strip_prefix(&prefix));
    rest.is_some_and(|r| {
        r.starts_with(&route_lower)
            && r[route_lower.len()..]
                .chars()
                .next()
                .is_none_or(|c| matches!(c, '/' | '?' | '#'))
    })
}

fn points_to_hidego_gateway(url: &str, route_prefix: &str, proxy_port: u16) -> bool {
    points_to_local_gateway(url, route_prefix, proxy_port) || points_to_local_gateway(url, "", proxy_port)
}

/// Strip `//` line comments, `/* ... */` block comments, and trailing commas outside JSON strings.
fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let (mut i, mut in_str, mut esc) = (0, false, false);
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
        } else if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            no_comments.push(b);
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(no_comments.len());
    let (mut j, mut in_str, mut esc) = (0, false, false);
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            out.push(b);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
            out.push(b);
        } else if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if !(k < no_comments.len() && matches!(no_comments[k], b'}' | b']')) {
                out.push(b);
            }
        } else {
            out.push(b);
        }
        j += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_jsonc_value(raw: &str) -> Result<Value, String> {
    let cleaned = strip_jsonc_comments_and_trailing_commas(raw.strip_prefix('\u{FEFF}').unwrap_or(raw));
    if cleaned.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_str::<Value>(&cleaned).map_err(|e| format!("JSON/JSONC 解析失败: {e}"))
}

fn read_jsonc_file(path: &Path) -> Result<(String, Value), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
    let val =
        parse_jsonc_value(&raw).map_err(|e| format!("无法解析现有的 {} ({e})，为安全起见未修改", path.display()))?;
    Ok((raw, val))
}

fn write_json_file(path: &Path, val: &Value) -> Result<(), String> {
    let pretty = serde_json::to_string_pretty(val).map_err(|e| format!("序列化 {} 失败: {e}", path.display()))?;
    write_atomic_secure(path, format!("{pretty}\n").as_bytes())
        .map_err(|e| format!("写入 {} 失败: {e}", path.display()))
}

fn edit_json_file_best_effort(path: &Path, mut edit: impl FnMut(&mut Value) -> bool) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(mut root) = parse_jsonc_value(&raw) else {
        return;
    };
    if edit(&mut root) {
        let _ = write_json_file(path, &root);
    }
}

fn contains_jsonc_syntax(raw: &str) -> bool {
    raw.contains("//") || raw.contains("/*")
}

fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for part in existing
        .into_iter()
        .flat_map(|p| p.split(','))
        .chain(DEFAULT_NO_PROXY.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if seen.insert(part.to_ascii_lowercase()) {
            items.push(part.to_string());
        }
    }
    items.join(",")
}

fn merge_vscode_no_proxy(existing: Option<&Value>) -> Value {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    match existing {
        Some(Value::Array(arr)) => {
            for val in arr {
                if let Some(s) = val.as_str() {
                    let t = s.trim();
                    if !t.is_empty() && seen.insert(t.to_ascii_lowercase()) {
                        items.push(Value::String(t.to_string()));
                    }
                } else {
                    items.push(val.clone());
                }
            }
        }
        Some(Value::String(s)) => {
            for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                if seen.insert(part.to_ascii_lowercase()) {
                    items.push(Value::String(part.to_string()));
                }
            }
        }
        _ => {}
    }
    for &req in VSCODE_HTTP_NO_PROXY {
        if seen.insert(req.to_ascii_lowercase()) {
            items.push(Value::String(req.to_string()));
        }
    }
    Value::Array(items)
}

// --- Surgical comment-preserving TOML helpers ---

fn strip_toml_comment(line: &str) -> &str {
    let (mut in_double, mut in_single, mut escaped) = (false, false, false);
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

enum TomlHeader {
    Table(Vec<String>),
    ArrayOfTables,
}

fn parse_toml_header(code: &str) -> Option<TomlHeader> {
    let t = code.trim();
    if t.starts_with("[[") && t.ends_with("]]") && t.len() >= 4 {
        return Some(TomlHeader::ArrayOfTables);
    }
    if t.starts_with("[[") || !t.starts_with('[') || !t.ends_with(']') {
        return None;
    }
    let mut rest = t[1..t.len() - 1].trim();
    if rest.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    while !rest.is_empty() {
        rest = rest.trim_start();
        let part = if let Some(q) = ['"', '\''].into_iter().find(|&q| rest.starts_with(q)) {
            let after = &rest[1..];
            let end = after.find(q)?;
            rest = &after[end + 1..];
            after[..end].to_string()
        } else {
            let end = rest.find('.').unwrap_or(rest.len());
            let val = rest[..end].trim().to_string();
            rest = &rest[end..];
            val
        };
        parts.push(part);
        rest = rest.trim_start();
        if let Some(after_dot) = rest.strip_prefix('.') {
            rest = after_dot;
        } else {
            break;
        }
    }
    Some(TomlHeader::Table(parts))
}

fn section_matches(section: Option<&[String]>, target: &[&str]) -> bool {
    section.is_some_and(|s| s.len() == target.len() && s.iter().zip(target).all(|(a, b)| a == b))
}

fn parse_toml_string_literal(raw_val: &str) -> Option<String> {
    let s = raw_val.trim();
    if let Some(rest) = s.strip_prefix('"') {
        let (mut out, mut escaped) = (String::new(), false);
        for ch in rest.chars() {
            if escaped {
                out.push(match ch {
                    '\\' => '\\',
                    '"' => '"',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    other => other,
                });
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
        None
    } else if let Some(rest) = s.strip_prefix('\'') {
        Some(rest[..rest.find('\'')?].to_string())
    } else {
        None
    }
}

enum TomlStep<'a> {
    Skip,
    Header,
    KeyValue {
        code_slice: &'a str,
        eq_pos: usize,
        key: &'a str,
        val: &'a str,
    },
    Other,
}

struct TomlCursor {
    section: Option<Vec<String>>,
    multiline_delim: Option<&'static str>,
}

impl TomlCursor {
    fn new() -> Self {
        Self {
            section: Some(Vec::new()),
            multiline_delim: None,
        }
    }
    fn step<'a>(&mut self, line: &'a str) -> TomlStep<'a> {
        if let Some(delim) = self.multiline_delim {
            if line.contains(delim) {
                self.multiline_delim = None;
            }
            return TomlStep::Skip;
        }
        let code_slice = strip_toml_comment(line);
        let trimmed = code_slice.trim();
        if trimmed.is_empty() {
            return TomlStep::Skip;
        }
        if let Some(header) = parse_toml_header(trimmed) {
            self.section = match header {
                TomlHeader::Table(parts) => Some(parts),
                TomlHeader::ArrayOfTables => None,
            };
            return TomlStep::Header;
        }
        if let Some(eq_pos) = code_slice.find('=') {
            let val = code_slice[eq_pos + 1..].trim();
            if let Some(delim) = ["\"\"\"", "'''"].into_iter().find(|d| val.starts_with(d)) {
                if !val[delim.len()..].contains(delim) {
                    self.multiline_delim = Some(delim);
                }
                return TomlStep::Skip;
            }
            let key = code_slice[..eq_pos].trim().trim_matches('"').trim_matches('\'');
            return TomlStep::KeyValue {
                code_slice,
                eq_pos,
                key,
                val,
            };
        }
        TomlStep::Other
    }
}

fn read_toml_string_key(raw: &str, target_section: &[&str], target_key: &str) -> Option<String> {
    let mut cur = TomlCursor::new();
    for line in raw.strip_prefix('\u{FEFF}').unwrap_or(raw).lines() {
        if let TomlStep::KeyValue { key, val, .. } = cur.step(line) {
            if section_matches(cur.section.as_deref(), target_section) && key == target_key {
                return parse_toml_string_literal(val);
            }
        }
    }
    None
}

fn format_toml_basic_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\0' => {}
            other => escaped.push(other),
        }
    }
    format!("\"{escaped}\"")
}

fn format_toml_header(section: &[&str]) -> String {
    let joined: Vec<String> = section
        .iter()
        .map(|seg| {
            if !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) {
                (*seg).to_string()
            } else {
                format_toml_basic_string(seg)
            }
        })
        .collect();
    format!("[{}]", joined.join("."))
}

fn finalize_toml(lines: Vec<String>, eol: &str, ensure_trailing: bool, has_bom: bool) -> String {
    let mut joined = lines.join(eol);
    if ensure_trailing && !joined.ends_with(eol) {
        joined.push_str(eol);
    }
    if has_bom {
        format!("\u{FEFF}{joined}")
    } else {
        joined
    }
}

fn set_toml_string_key(raw: &str, target_section: &[&str], target_key: &str, value: &str) -> String {
    let has_bom = raw.starts_with('\u{FEFF}');
    let body = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let eol = if body.contains("\r\n") { "\r\n" } else { "\n" };
    let formatted_val = format_toml_basic_string(value);
    let mut lines: Vec<String> = body.lines().map(str::to_string).collect();
    let mut cur = TomlCursor::new();
    let (mut seen_target, mut last_target, mut first_section) = (target_section.is_empty(), None, None);

    for (idx, line) in lines.iter_mut().enumerate() {
        match cur.step(line) {
            TomlStep::Header => {
                first_section.get_or_insert(idx);
                if section_matches(cur.section.as_deref(), target_section) {
                    seen_target = true;
                    last_target = Some(idx);
                }
            }
            TomlStep::KeyValue {
                code_slice,
                eq_pos,
                key,
                ..
            } if section_matches(cur.section.as_deref(), target_section) => {
                last_target = Some(idx);
                if key == target_key {
                    let comment = &line[code_slice.len()..];
                    let left = code_slice[..=eq_pos].trim_end();
                    let sep = if comment.is_empty() { "" } else { " " };
                    *line = format!("{left} {formatted_val}{sep}{comment}");
                    return finalize_toml(lines, eol, body.ends_with('\n'), has_bom);
                }
            }
            TomlStep::Other if section_matches(cur.section.as_deref(), target_section) => {
                last_target = Some(idx);
            }
            _ => {}
        }
    }

    let new_line = format!("{target_key} = {formatted_val}");
    if target_section.is_empty() {
        let insert_idx = last_target.map(|i| i + 1).or(first_section).unwrap_or(lines.len());
        lines.insert(insert_idx, new_line);
    } else if seen_target {
        lines.insert(last_target.map_or(lines.len(), |i| i + 1), new_line);
    } else {
        if !lines.is_empty() && !lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push(format_toml_header(target_section));
        lines.push(new_line);
    }
    finalize_toml(lines, eol, true, has_bom)
}

fn remove_toml_key(raw: &str, target_section: &[&str], target_key: &str) -> String {
    let has_bom = raw.starts_with('\u{FEFF}');
    let body = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let eol = if body.contains("\r\n") { "\r\n" } else { "\n" };
    let mut cur = TomlCursor::new();
    let kept: Vec<String> = body
        .lines()
        .filter(|line| {
            !matches!(cur.step(line), TomlStep::KeyValue { key, .. }
                if section_matches(cur.section.as_deref(), target_section) && key == target_key)
        })
        .map(str::to_string)
        .collect();
    let trailing = (body.ends_with('\n') && !kept.is_empty()) || kept.is_empty();
    finalize_toml(kept, eol, trailing, has_bom)
}

fn list_toml_section_base_urls(raw: &str, section_prefix: &str) -> Vec<(String, String)> {
    let mut cur = TomlCursor::new();
    let mut found = Vec::new();
    for line in raw.strip_prefix('\u{FEFF}').unwrap_or(raw).lines() {
        if let TomlStep::KeyValue {
            key: "base_url", val, ..
        } = cur.step(line)
        {
            if let Some(sec) = cur.section.as_deref() {
                if sec.len() == 2 && sec[0] == section_prefix {
                    if let Some(parsed) = parse_toml_string_literal(val) {
                        found.push((sec[1].clone(), parsed));
                    }
                }
            }
        }
    }
    found
}

fn resolve_codex_target_provider(raw: &str) -> Option<String> {
    if let Some(explicit) = read_toml_string_key(raw, &[], "model_provider")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return (!CODEX_RESERVED_BUILTINS.iter().any(|b| explicit.eq_ignore_ascii_case(b))).then_some(explicit);
    }
    let providers: Vec<(String, String)> = list_toml_section_base_urls(raw, "model_providers")
        .into_iter()
        .filter(|(n, _)| !CODEX_RESERVED_BUILTINS.iter().any(|b| n.eq_ignore_ascii_case(b)))
        .collect();
    if let Some((name, _)) = providers.iter().find(|(n, _)| n == "custom") {
        return Some(name.clone());
    }
    if read_toml_string_key(raw, &[], "openai_base_url")
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty())
    {
        return None;
    }
    providers.into_iter().next().map(|(n, _)| n)
}

pub(crate) fn read_codex_active_base_url(raw: &str) -> Option<String> {
    match resolve_codex_target_provider(raw) {
        Some(provider) => read_toml_string_key(raw, &["model_providers", &provider], "base_url"),
        None => read_toml_string_key(raw, &[], "openai_base_url"),
    }
}

pub(crate) fn read_grok_active_base_url(raw: &str) -> Option<String> {
    let models = list_toml_section_base_urls(raw, "model");
    if models.is_empty() {
        return None;
    }
    if let Some(default_name) = read_toml_string_key(raw, &["models"], "default")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        if let Some((_, url)) = models.iter().find(|(name, _)| name == &default_name) {
            if !url.trim().is_empty() {
                return Some(url.clone());
            }
        }
    }
    models
        .iter()
        .find(|(_, u)| extract_local_port_from_url(u).is_some())
        .or_else(|| models.first())
        .map(|(_, u)| u.clone())
        .filter(|u| !u.trim().is_empty())
}

fn normalize_codex_upstream(raw_url: &str) -> (String, &'static str) {
    let trimmed = raw_url.trim().trim_end_matches('/');
    for suffix in ["/backend-api/codex", "/v1"] {
        if let Some(stripped) = trimmed.strip_suffix(suffix) {
            return (stripped.trim_end_matches('/').to_string(), suffix);
        }
    }
    (trimmed.to_string(), "")
}

// --- Candidate file helpers per harness ---

fn host_env_nonempty(host: &dyn HostAdapter, var: &str) -> Option<String> {
    host.process_env(var)
        .or_else(|| host.user_env_get(var))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn expand_home_dir(host: &dyn HostAdapter, raw_dir: &str) -> PathBuf {
    if let Some(rest) = raw_dir.strip_prefix("~/").or_else(|| raw_dir.strip_prefix("~\\")) {
        if let Some(home) = host.home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw_dir)
}

fn appdata_vscode_candidates(host: &dyn HostAdapter, dirs: &[&str]) -> Vec<PathBuf> {
    host.appdata_dir()
        .map(|ad| {
            dirs.iter()
                .map(|d| ad.join(d).join("User").join("settings.json"))
                .collect()
        })
        .unwrap_or_default()
}

fn antigravity_settings_candidates(host: &dyn HostAdapter) -> Vec<PathBuf> {
    appdata_vscode_candidates(host, &["Antigravity IDE", "Antigravity"])
}

fn qoder_settings_candidates(host: &dyn HostAdapter) -> Vec<PathBuf> {
    appdata_vscode_candidates(host, &["Qoder", "QoderCN"])
}

fn cursor_settings_path(host: &dyn HostAdapter) -> Option<PathBuf> {
    let candidates = appdata_vscode_candidates(host, &["Grok Build", "Cursor"]);
    candidates
        .iter()
        .find(|p| p.is_file() || p.parent().is_some_and(|dir| dir.is_dir()))
        .cloned()
        .or_else(|| candidates.into_iter().last())
}

fn antigravity_gateway_candidates(host: &dyn HostAdapter) -> Vec<PathBuf> {
    host.home_dir()
        .map(|h| {
            vec![
                h.join(".gemini/config/config.json"),
                h.join(".antigravity/settings.json"),
            ]
        })
        .unwrap_or_default()
}

fn grok_config_toml_path(host: &dyn HostAdapter) -> Option<PathBuf> {
    if let Some(dir) = host_env_nonempty(host, "GROK_HOME") {
        return Some(expand_home_dir(host, &dir).join("config.toml"));
    }
    host.home_dir().map(|h| h.join(".grok/config.toml"))
}

fn qoder_cli_settings_candidates(host: &dyn HostAdapter) -> Vec<PathBuf> {
    [("QODER_CONFIG_DIR", ".qoder"), ("QODERCN_CONFIG_DIR", ".qoder-cn")]
        .into_iter()
        .filter_map(|(var, rel)| {
            host_env_nonempty(host, var)
                .map(|d| expand_home_dir(host, &d))
                .or_else(|| host.home_dir().map(|h| h.join(rel)))
                .map(|d| d.join("settings.json"))
        })
        .collect()
}

fn zcode_v2_config_paths(host: &dyn HostAdapter) -> Option<(PathBuf, PathBuf)> {
    let v2 = host.home_dir()?.join(".zcode/v2");
    Some((v2.join("config.json"), v2.join("provider_config.json")))
}

fn openkodo_opencode_config_path(host: &dyn HostAdapter) -> Option<PathBuf> {
    let base = host_env_nonempty(host, "XDG_CONFIG_HOME")
        .map(|d| expand_home_dir(host, &d))
        .or_else(|| host.home_dir().map(|h| h.join(".config")))?;
    Some(base.join("opencode/opencode.json"))
}

fn openkodo_opencode_has_provider(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| parse_jsonc_value(&raw).ok())
        .is_some_and(|v| v.pointer("/provider/openkodo").and_then(Value::as_object).is_some())
}

fn pi_models_path(host: &dyn HostAdapter) -> Option<PathBuf> {
    if let Some(dir) = host_env_nonempty(host, "PI_CODING_AGENT_DIR") {
        return Some(expand_home_dir(host, &dir).join("models.json"));
    }
    host.home_dir().map(|h| h.join(".pi/agent/models.json"))
}

fn check_vscode_proxy_file(path: &Path, proxy_port: u16, check_qoder_advanced: bool) -> bool {
    let Ok((_, val)) = read_jsonc_file(path) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj
        .get("http.proxy")
        .and_then(Value::as_str)
        .is_some_and(|u| points_to_local_gateway(u, "", proxy_port))
    {
        return true;
    }
    check_qoder_advanced
        && obj
            .get("app.configAdvancedProxyMode")
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("manual"))
        && obj
            .get("app.configAdvancedProxyURL")
            .and_then(Value::as_str)
            .is_some_and(|u| points_to_local_gateway(u, "", proxy_port))
}

fn check_env_either(host: &dyn HostAdapter, var: &str, route_prefix: &str, proxy_port: u16) -> Option<String> {
    if host
        .user_env_get(var)
        .is_some_and(|v| points_to_local_gateway(&v, route_prefix, proxy_port))
    {
        return Some(format!("用户环境变量 {var}"));
    }
    if host
        .process_env(var)
        .is_some_and(|v| points_to_local_gateway(&v, route_prefix, proxy_port))
    {
        return Some(format!("当前进程环境变量 {var}"));
    }
    None
}

fn check_configured(
    spec: &HarnessSpec,
    profile: &HarnessProfile,
    proxy_port: u16,
    host: &dyn HostAdapter,
) -> (bool, Option<String>) {
    let check_backup_https = |kind| {
        backup_file_path(host, kind)
            .is_some_and(|p| p.exists())
            .then(|| check_env_either(host, "HTTPS_PROXY", "", proxy_port))
            .flatten()
    };
    match spec.kind {
        HarnessKind::ClaudeCode => {
            if let Some(p) = host.home_dir().map(|h| h.join(".claude/settings.json")) {
                if let Ok((_, val)) = read_jsonc_file(&p) {
                    if val
                        .pointer("/env/ANTHROPIC_BASE_URL")
                        .and_then(Value::as_str)
                        .is_some_and(|u| points_to_local_gateway(u, &profile.local_proxy_route, proxy_port))
                    {
                        return (true, Some(p.to_string_lossy().into_owned()));
                    }
                }
            }
            if let Some(via) = check_env_either(host, "ANTHROPIC_BASE_URL", "/claude-code", proxy_port) {
                return (true, Some(via));
            }
        }
        HarnessKind::Codex => {
            if let Some(p) = host.home_dir().map(|h| h.join(".codex/config.toml")) {
                if let Ok(raw) = std::fs::read_to_string(&p) {
                    if let Some(provider) = resolve_codex_target_provider(&raw) {
                        return if read_toml_string_key(&raw, &["model_providers", &provider], "base_url")
                            .as_deref()
                            .is_some_and(|u| points_to_local_gateway(u, "/codex", proxy_port))
                        {
                            (true, Some(p.to_string_lossy().into_owned()))
                        } else {
                            (false, None)
                        };
                    }
                    if read_toml_string_key(&raw, &[], "openai_base_url")
                        .as_deref()
                        .is_some_and(|u| points_to_local_gateway(u, "/codex", proxy_port))
                    {
                        return (true, Some(p.to_string_lossy().into_owned()));
                    }
                }
            }
            if let Some(via) = check_env_either(host, "OPENAI_BASE_URL", "/codex", proxy_port) {
                return (true, Some(via));
            }
        }
        HarnessKind::Antigravity => {
            for gw_path in antigravity_gateway_candidates(host) {
                if let Ok((_, val)) = read_jsonc_file(&gw_path) {
                    if val.pointer("/gateway/enabled").and_then(Value::as_bool) == Some(true) {
                        if let Some(url) = val
                            .pointer("/gateway/url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                        {
                            return if points_to_local_gateway(url, "/antigravity", proxy_port) {
                                (true, Some(gw_path.to_string_lossy().into_owned()))
                            } else {
                                (false, None)
                            };
                        }
                    }
                }
            }
            let sys_proxy_ok = !cfg!(windows)
                || host
                    .backup_dir()
                    .and_then(|d| d.parent().map(|p| p.join("config.json")))
                    .filter(|p| p.is_file())
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .and_then(|raw| serde_json::from_str::<HideConfig>(&raw).ok())
                    .is_none_or(|c| c.system_proxy_chain);
            if sys_proxy_ok {
                for path in antigravity_settings_candidates(host) {
                    if check_vscode_proxy_file(&path, proxy_port, false) {
                        return (true, Some(path.to_string_lossy().into_owned()));
                    }
                }
                if let Some(via) = check_backup_https(HarnessKind::Antigravity) {
                    return (true, Some(via));
                }
            }
        }
        HarnessKind::Zcode => {
            if let Some((cfg_path, rules_path)) = zcode_v2_config_paths(host) {
                let mut found_external_loopback = false;
                let mut inspect = |pid: &str, url: &str, path: &Path| -> Option<(bool, Option<String>)> {
                    if points_to_local_gateway(url, "/zcode", proxy_port) {
                        return Some((true, Some(path.to_string_lossy().into_owned())));
                    }
                    if !is_local_inference_provider(pid, url) && extract_local_port_from_url(url).is_some() {
                        found_external_loopback = true;
                    }
                    None
                };
                if let Ok((_, val)) = read_jsonc_file(&rules_path) {
                    if let Some(rules) = val
                        .pointer("/config/providerConfigRules/providerRules")
                        .and_then(Value::as_array)
                    {
                        for rule in rules {
                            let pid = rule.get("providerId").and_then(Value::as_str).unwrap_or("");
                            if let Some(url) = rule.pointer("/config/api/baseUrl").and_then(Value::as_str) {
                                if let Some(res) = inspect(pid, url, &rules_path) {
                                    return res;
                                }
                            }
                        }
                    }
                }
                if let Ok((_, val)) = read_jsonc_file(&cfg_path) {
                    if let Some(provs) = val.get("provider").and_then(Value::as_object) {
                        for (pid, pval) in provs {
                            if let Some(url) = pval.pointer("/options/baseURL").and_then(Value::as_str) {
                                if let Some(res) = inspect(pid, url, &cfg_path) {
                                    return res;
                                }
                            }
                        }
                    }
                }
                if found_external_loopback {
                    return (false, None);
                }
            }
            if let Some(via) = check_env_either(host, "ZCODE_HTTP_PROXY", "", proxy_port) {
                return (true, Some(via));
            }
        }
        HarnessKind::Qoder => {
            let mut found_external_loopback = false;
            for cli_path in qoder_cli_settings_candidates(host) {
                if let Ok((_, val)) = read_jsonc_file(&cli_path) {
                    if let Some(provs) = val.get("providers").and_then(Value::as_object) {
                        for (pid, pval) in provs {
                            if let Some(url) = pval.get("baseUrl").and_then(Value::as_str) {
                                if points_to_local_gateway(url, "/qoder", proxy_port) {
                                    return (true, Some(cli_path.to_string_lossy().into_owned()));
                                }
                                if !is_local_inference_provider(pid, url) && extract_local_port_from_url(url).is_some()
                                {
                                    found_external_loopback = true;
                                }
                            }
                        }
                    }
                }
            }
            if found_external_loopback {
                return (false, None);
            }
            for path in qoder_settings_candidates(host) {
                if check_vscode_proxy_file(&path, proxy_port, true) {
                    return (true, Some(path.to_string_lossy().into_owned()));
                }
            }
        }
        HarnessKind::Cursor => {
            if let Some(path) = cursor_settings_path(host) {
                if check_vscode_proxy_file(&path, proxy_port, false) {
                    return (true, Some(path.to_string_lossy().into_owned()));
                }
            }
        }
        HarnessKind::GrokBuild => {
            if let Some(p) = grok_config_toml_path(host) {
                if let Ok(raw) = std::fs::read_to_string(&p) {
                    if let Some(active_url) = read_grok_active_base_url(&raw) {
                        return if points_to_local_gateway(&active_url, "/grok-build", proxy_port) {
                            (true, Some(p.to_string_lossy().into_owned()))
                        } else {
                            (false, None)
                        };
                    }
                }
            }
            for (var, route) in [
                ("GROK_XAI_API_BASE_URL", "/grok-build/v1"),
                ("GROK_CLI_CHAT_PROXY_BASE_URL", "/grok-build"),
                ("GROK_CLI_BASE_URL", "/grok-build"),
            ] {
                if let Some(via) = check_env_either(host, var, route, proxy_port) {
                    return (true, Some(via));
                }
            }
        }
        HarnessKind::Pi => {
            if let Some(p) = pi_models_path(host) {
                if let Ok((_, val)) = read_jsonc_file(&p) {
                    let routed = val.get("providers").and_then(Value::as_object).is_some_and(|provs| {
                        provs.values().any(|entry| {
                            entry.get("baseUrl").and_then(Value::as_str).is_some_and(|u| {
                                points_to_local_gateway(u, "/pi", proxy_port)
                                    || points_to_local_gateway(u, "/codex", proxy_port)
                            })
                        })
                    });
                    if routed {
                        return (true, Some(p.to_string_lossy().into_owned()));
                    }
                }
            }
            if let Some(via) = check_backup_https(HarnessKind::Pi) {
                return (true, Some(via));
            }
        }
        HarnessKind::OpenKodo => {
            let mut found_external_loopback = false;
            if let Some(p) = openkodo_opencode_config_path(host) {
                if let Ok((_, val)) = read_jsonc_file(&p) {
                    if let Some(url) = val
                        .pointer("/provider/openkodo/options/baseURL")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                    {
                        if points_to_local_gateway(url, "/openkodo", proxy_port) {
                            return (true, Some(p.to_string_lossy().into_owned()));
                        }
                        if !is_local_inference_provider("openkodo", url) && extract_local_port_from_url(url).is_some() {
                            found_external_loopback = true;
                        }
                    }
                }
            }
            if found_external_loopback {
                return (false, None);
            }
            if let Some(via) = check_backup_https(HarnessKind::OpenKodo) {
                return (true, Some(via));
            }
        }
        HarnessKind::Generic => {}
    }
    (false, None)
}

/// Detect all supported harnesses against the real local machine and live gateway telemetry.
pub fn detect_all_harness_profiles(
    proxy_port: u16,
    live_stats: &HashMap<HarnessKind, (u64, String)>,
) -> Vec<HarnessProfile> {
    detect_all_harness_profiles_with(&RealHostAdapter, proxy_port, live_stats)
}

pub fn detect_all_harness_profiles_with(
    host: &dyn HostAdapter,
    proxy_port: u16,
    live_stats: &HashMap<HarnessKind, (u64, String)>,
) -> Vec<HarnessProfile> {
    let uninstall_entries = host.windows_uninstall_entries();
    let mut profiles = get_all_harness_profiles(proxy_port);
    for profile in &mut profiles {
        if let Some(spec) = spec_for(profile.kind) {
            profile.install_paths = discover_paths(spec, host, &uninstall_entries);
            profile.installed = !profile.install_paths.is_empty();
            let (configured, via) = check_configured(spec, profile, proxy_port, host);
            profile.configured = configured;
            profile.configured_via = via;
        }
        if let Some((count, last_seen)) = live_stats.get(&profile.kind) {
            profile.traffic_count = *count;
            profile.last_seen_at = Some(last_seen.clone());
            profile.detected_active = *count > 0;
        }
    }
    profiles
}

fn backup_file_path(host: &dyn HostAdapter, kind: HarnessKind) -> Option<PathBuf> {
    host.backup_dir()
        .map(|d| d.join(format!("{}.json", harness_slug(kind))))
}

pub(crate) fn has_managed_backup_in(backup_dir: Option<&Path>, kind: HarnessKind) -> bool {
    backup_dir.is_some_and(|d| d.join(format!("{}.json", harness_slug(kind))).is_file())
}

pub(crate) fn default_backup_dir() -> Option<PathBuf> {
    RealHostAdapter.backup_dir()
}

fn shared_leases_path(backup_dir: &Path) -> PathBuf {
    backup_dir.join("shared-env.json")
}

enum BackupLoadState {
    Missing,
    Loaded(Box<HarnessBackup>),
    Corrupt,
}

fn load_backup(path: &Path) -> Option<HarnessBackup> {
    match load_backup_state(path) {
        BackupLoadState::Loaded(b) => Some(*b),
        _ => None,
    }
}

fn load_backup_state(path: &Path) -> BackupLoadState {
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s)
            .map(|b| BackupLoadState::Loaded(Box::new(b)))
            .unwrap_or(BackupLoadState::Corrupt),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BackupLoadState::Missing,
        Err(_) => BackupLoadState::Corrupt,
    }
}

fn save_backup(path: &Path, backup: &HarnessBackup) -> Result<(), String> {
    let body = serde_json::to_string_pretty(backup).map_err(|e| e.to_string())?;
    write_atomic_secure(path, body.as_bytes()).map_err(|e| format!("failed to write backup: {e}"))
}

fn load_shared_leases(backup_dir: &Path) -> SharedEnvLeases {
    std::fs::read_to_string(shared_leases_path(backup_dir))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_shared_leases(backup_dir: &Path, leases: &SharedEnvLeases) -> Result<(), String> {
    let path = shared_leases_path(backup_dir);
    if leases.vars.is_empty() {
        let _ = std::fs::remove_file(&path);
        return Ok(());
    }
    let body = serde_json::to_string_pretty(leases).map_err(|e| e.to_string())?;
    write_atomic_secure(&path, body.as_bytes()).map_err(|e| format!("failed to write shared env leases: {e}"))
}

fn write_raw_snapshot(backup_dir: &Path, rel: &str, bytes: &[u8]) -> Result<(), String> {
    if !is_valid_snapshot_rel(rel) {
        return Err(format!("非法备份快照路径: {rel}"));
    }
    write_atomic_secure(&backup_dir.join(rel), bytes).map_err(|e| format!("failed to write snapshot: {e}"))
}

fn maybe_save_snapshot(
    backup_dir: Option<&Path>,
    save: bool,
    slug: &str,
    index: usize,
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    if !save {
        return Ok(None);
    }
    let (Some(bdir), Some(bytes)) = (backup_dir, raw.map(str::as_bytes)) else {
        return Ok(None);
    };
    let rel = format!("snapshots/{slug}__{index}.raw");
    write_raw_snapshot(bdir, &rel, bytes)?;
    Ok(Some(rel))
}

fn restore_env_var_opt(host: &dyn HostAdapter, name: &str, prev: Option<&str>) -> Result<(), String> {
    match prev {
        Some(v) => host.user_env_set(name, v),
        None => host.user_env_remove(name),
    }
}

fn acquire_shared_env_vars(
    host: &dyn HostAdapter,
    backup: &mut HarnessBackup,
    slug: &str,
    vars: &[(&str, &str)],
) -> Result<(), String> {
    let rollback = |applied: Vec<(String, bool, Option<String>)>, added: Vec<String>, b: &mut HarnessBackup| {
        for (name, should_restore, prev) in applied.into_iter().rev() {
            if should_restore {
                let _ = restore_env_var_opt(host, &name, prev.as_deref());
            }
        }
        for name in added {
            b.shared_env_vars.retain(|v| v != &name);
        }
    };

    let Some(bdir) = host.backup_dir() else {
        let (mut applied, mut added) = (Vec::new(), Vec::new());
        for &(name, val) in vars {
            let prev = host.user_env_get(name);
            let eff = if name == "NO_PROXY" {
                merge_no_proxy(prev.as_deref())
            } else {
                val.to_string()
            };
            if let Err(err) = host.user_env_set(name, &eff) {
                rollback(applied, added, backup);
                return Err(err);
            }
            applied.push((name.to_string(), true, prev));
            if !backup.shared_env_vars.iter().any(|v| v == name) {
                backup.shared_env_vars.push(name.to_string());
                added.push(name.to_string());
            }
        }
        return Ok(());
    };

    let mut leases = load_shared_leases(&bdir);
    let (mut applied, mut added) = (Vec::new(), Vec::new());
    for &(name, val) in vars {
        let has_existing_lease = leases.vars.get(name).is_some_and(|e| !e.owners.is_empty());
        let prev_before = if has_existing_lease {
            leases.vars.get(name).and_then(|e| e.prev_value.clone())
        } else {
            host.user_env_get(name)
        };
        let entry = leases
            .vars
            .entry(name.to_string())
            .or_insert_with(|| SharedEnvLeaseEntry {
                prev_value: prev_before.clone(),
                owners: BTreeSet::new(),
            });
        if !has_existing_lease {
            entry.prev_value = prev_before.clone();
        }
        let eff = if name == "NO_PROXY" {
            merge_no_proxy(entry.prev_value.as_deref())
        } else {
            val.to_string()
        };
        if let Err(err) = host.user_env_set(name, &eff) {
            rollback(applied, added, backup);
            return Err(err);
        }
        entry.owners.insert(slug.to_string());
        applied.push((name.to_string(), !has_existing_lease, prev_before));
        if !backup.shared_env_vars.iter().any(|v| v == name) {
            backup.shared_env_vars.push(name.to_string());
            added.push(name.to_string());
        }
    }
    if let Err(err) = save_shared_leases(&bdir, &leases) {
        rollback(applied, added, backup);
        return Err(err);
    }
    Ok(())
}

fn release_shared_env_vars(host: &dyn HostAdapter, slug: &str, vars: &[String]) -> Result<(), String> {
    let Some(bdir) = host.backup_dir() else {
        return Ok(());
    };
    let mut leases = load_shared_leases(&bdir);
    let mut first_err: Option<String> = None;
    for name in vars {
        let Some(entry) = leases.vars.get_mut(name) else {
            continue;
        };
        entry.owners.remove(slug);
        if entry.owners.is_empty() {
            let prev = entry.prev_value.clone();
            match restore_env_var_opt(host, name, prev.as_deref()) {
                Ok(()) => {
                    leases.vars.remove(name);
                }
                Err(err) => {
                    entry.owners.insert(slug.to_string());
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
    }
    let save_res = save_shared_leases(&bdir, &leases);
    if let Some(err) = first_err {
        return Err(err);
    }
    save_res
}

#[derive(Default)]
struct PreparedCaInfo {
    cert_path: Option<String>,
    bundle_path: Option<String>,
    warning: Option<String>,
}

fn ensure_ca_ready_for_harness(
    ca_dir: Option<PathBuf>,
    trust_adapter: Arc<dyn CaTrustAdapter>,
    install_os_trust: bool,
) -> Result<PreparedCaInfo, String> {
    let mgr = match ca_dir {
        Some(dir) => CaManager::load_or_create(dir, trust_adapter)?,
        None => CaManager::ephemeral(trust_adapter)?,
    };
    let cert_path = mgr.ca_cert_path().map(|p| p.to_string_lossy().into_owned());
    let bundle_path = mgr
        .ca_bundle_path()
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| cert_path.clone());
    let mut warning = None;
    let st = mgr.status();
    if install_os_trust {
        if st.os_trust_supported && !st.installed_in_os_store {
            if let Err(err) = mgr.install_trust() {
                if cfg!(windows) || cfg!(target_os = "macos") {
                    return Err(err);
                }
                warning = Some(err);
            }
        }
    } else if !st.installed_in_os_store {
        warning = Some(if st.os_trust_supported {
            "本地根证书尚未受系统信任，请在界面点击「安装并信任根证书」，否则 HTTPS 对话与搜索将校验失败".to_string()
        } else {
            "本地根证书尚未受系统信任，请点击「导出证书」并手动导入系统受信任根证书存储，否则 HTTPS 对话与搜索将校验失败"
                .to_string()
        });
    }
    Ok(PreparedCaInfo {
        cert_path,
        bundle_path,
        warning,
    })
}

pub(crate) fn extract_loopback_authority(raw_url: &str, own_proxy_port: u16) -> Option<String> {
    let parsed = reqwest::Url::parse(raw_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.trim_matches(['[', ']']);
    if !crate::connect::is_loopback_host_str(host) {
        return None;
    }
    let port = parsed.port_or_known_default()?;
    if port == 0 || (own_proxy_port != 0 && port == own_proxy_port) {
        return None;
    }
    Some(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

fn push_unique_ci(list: &mut Vec<String>, item: String) -> bool {
    if list.iter().any(|existing| existing.eq_ignore_ascii_case(&item)) {
        false
    } else {
        list.push(item);
        true
    }
}

fn prune_unused_loopback_targets(cfg: &mut HideConfig, backup: &mut HarnessBackup, own_proxy_port: u16) {
    let active: BTreeSet<String> = cfg
        .harness_upstreams
        .values()
        .filter_map(|u| extract_loopback_authority(u, own_proxy_port))
        .map(|a| a.to_ascii_lowercase())
        .collect();
    if let Some(target) = backup.added_loopback_target.clone() {
        if !active.contains(&target.to_ascii_lowercase()) {
            cfg.allowed_loopback_proxy_targets
                .retain(|e| !e.eq_ignore_ascii_case(&target));
            backup.added_loopback_target = None;
        }
    }
    backup.added_loopback_targets.retain(|target| {
        if active.contains(&target.to_ascii_lowercase()) {
            true
        } else {
            cfg.allowed_loopback_proxy_targets
                .retain(|e| !e.eq_ignore_ascii_case(target));
            false
        }
    });
}

fn sync_single_config_upstream(
    backup: &mut HarnessBackup,
    config_path: Option<&Path>,
    slug: &str,
    route_prefix: &str,
    proxy_port: u16,
    new_upstream: Option<String>,
) -> Result<(), String> {
    let Some(path) = config_path else {
        return Ok(());
    };
    let clean = new_upstream.filter(|u| !u.trim().is_empty() && !points_to_hidego_gateway(u, route_prefix, proxy_port));
    let mut cfg = HideConfig::load_or_create(path);
    match clean {
        Some(upstream) => {
            if let Some(target) = extract_loopback_authority(&upstream, proxy_port) {
                push_unique_ci(&mut cfg.allowed_loopback_proxy_targets, target.clone());
                push_unique_ci(&mut backup.added_loopback_targets, target);
            }
            let prev = cfg.harness_upstreams.insert(slug.to_string(), upstream);
            if !backup.wrote_config_upstream {
                backup.wrote_config_upstream = true;
                backup.prev_config_upstream = prev;
            }
        }
        None => {
            cfg.harness_upstreams.remove(slug);
        }
    }
    prune_unused_loopback_targets(&mut cfg, backup, proxy_port);
    cfg.save(path).map_err(|e| format!("保存 HideConfig 失败: {e}"))
}

fn upsert_backup_file_entry(files: &mut Vec<FileBackupEntry>, entry: FileBackupEntry) {
    if let Some(existing) = files.iter_mut().find(|f| Path::new(&f.path) == Path::new(&entry.path)) {
        if existing.raw_snapshot_rel.is_none() {
            existing.raw_snapshot_rel = entry.raw_snapshot_rel;
        }
        for (k, v) in entry.prev_keys {
            match (existing.prev_keys.get_mut(&k), v) {
                (Some(Some(Value::Array(cur_arr))), Some(Value::Array(new_arr))) => {
                    for item in new_arr {
                        if !cur_arr.contains(&item) {
                            cur_arr.push(item);
                        }
                    }
                }
                (None, val) => {
                    existing.prev_keys.insert(k, val);
                }
                _ => {}
            }
        }
        for (k, v) in entry.prev_terminal_env_keys {
            existing.prev_terminal_env_keys.entry(k).or_insert(v);
        }
    } else {
        files.push(entry);
    }
}

fn is_truthy_env_value(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().is_some_and(|v| v != 0),
        Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

fn restore_config_upstream(config_path: Option<&Path>, slug: &str, backup: &HarnessBackup) -> Result<(), String> {
    if !backup.wrote_config_upstream
        && backup.prev_provider_upstreams.is_empty()
        && backup.added_loopback_target.is_none()
        && backup.added_loopback_targets.is_empty()
        && !backup.enabled_system_proxy_chain
    {
        return Ok(());
    }
    let Some(path) = config_path.filter(|p| p.exists()) else {
        return Ok(());
    };
    let mut cfg = HideConfig::load_or_create(path);
    if backup.wrote_config_upstream {
        match &backup.prev_config_upstream {
            Some(prev) => {
                cfg.harness_upstreams.insert(slug.to_string(), prev.clone());
            }
            None => {
                cfg.harness_upstreams.remove(slug);
            }
        }
    }
    for (up_key, prev) in &backup.prev_provider_upstreams {
        match prev {
            Some(p) => {
                cfg.harness_upstreams.insert(up_key.clone(), p.clone());
            }
            None => {
                cfg.harness_upstreams.remove(up_key);
            }
        }
    }
    let mut backup_copy = backup.clone();
    let proxy_port = cfg.proxy_port;
    prune_unused_loopback_targets(&mut cfg, &mut backup_copy, proxy_port);
    if backup.enabled_system_proxy_chain {
        cfg.system_proxy_chain = false;
    }
    cfg.save(path).map_err(|e| format!("恢复 HideConfig 失败: {e}"))
}

fn enable_config_system_proxy_chain(config_path: Option<&Path>) -> Result<bool, String> {
    let Some(path) = config_path else {
        return Ok(false);
    };
    let mut cfg = HideConfig::load_or_create(path);
    if cfg.system_proxy_chain {
        return Ok(false);
    }
    cfg.system_proxy_chain = true;
    cfg.save(path).map_err(|e| format!("保存 HideConfig 失败: {e}"))?;
    Ok(true)
}

const fn vscode_terminal_env_key() -> &'static str {
    if cfg!(windows) {
        "terminal.integrated.env.windows"
    } else if cfg!(target_os = "macos") {
        "terminal.integrated.env.osx"
    } else {
        "terminal.integrated.env.linux"
    }
}

fn remove_file_if_empty_on_absent(path: &Path, had_file: bool, is_empty: bool) -> Result<(), String> {
    if !had_file && is_empty && path.exists() {
        ensure_not_symlink(path)?;
        std::fs::remove_file(path).map_err(|e| format!("移除 {} 失败: {e}", path.display()))?;
    }
    Ok(())
}

fn try_restore_jsonc_snapshot(
    path: &Path,
    entry: &FileBackupEntry,
    backup_dir: Option<&Path>,
    matches_unmodified: impl FnOnce(&Map<String, Value>) -> bool,
) -> Result<bool, String> {
    let Some(snap_path) = entry.snapshot_path(backup_dir) else {
        return Ok(false);
    };
    let Ok(snap_bytes) = std::fs::read(&snap_path) else {
        return Ok(false);
    };
    let snap_str = String::from_utf8_lossy(&snap_bytes);
    if !contains_jsonc_syntax(&snap_str) {
        return Ok(false);
    }
    if let Ok(Value::Object(snap_map)) = parse_jsonc_value(&snap_str) {
        if matches_unmodified(&snap_map) {
            write_atomic_secure(path, &snap_bytes).map_err(|e| format!("恢复 {} 失败: {e}", path.display()))?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn apply_vscode_settings_file(
    path: &Path,
    slug: &str,
    index: usize,
    backup_dir: Option<&Path>,
    save_snapshot: bool,
    updates: &[(&str, Value)],
    terminal_env_updates: &[(&str, String)],
) -> Result<FileBackupEntry, String> {
    let had_file = path.exists();
    let (raw_original, mut root) = if had_file {
        let (raw, val) = read_jsonc_file(path)?;
        (Some(raw), val)
    } else {
        (None, Value::Object(Map::new()))
    };
    let root_map = root
        .as_object_mut()
        .ok_or_else(|| format!("{} 根节点不是 JSON 对象", path.display()))?;

    let mut prev_keys = HashMap::new();
    for (k, v) in updates {
        prev_keys.insert((*k).to_string(), root_map.get(*k).cloned());
        root_map.insert((*k).to_string(), v.clone());
    }
    prev_keys.insert("http.noProxy".to_string(), root_map.get("http.noProxy").cloned());
    let merged = merge_vscode_no_proxy(root_map.get("http.noProxy"));
    root_map.insert("http.noProxy".to_string(), merged);

    let mut had_terminal_env_object = false;
    let mut prev_terminal_env_keys = HashMap::new();
    if !terminal_env_updates.is_empty() {
        let term_key = vscode_terminal_env_key();
        had_terminal_env_object = root_map.get(term_key).is_some_and(Value::is_object);
        let env_entry = root_map
            .entry(term_key.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(env_map) = env_entry.as_object_mut() {
            for (k, v) in terminal_env_updates {
                prev_terminal_env_keys.insert((*k).to_string(), env_map.get(*k).cloned());
                env_map.insert((*k).to_string(), Value::String(v.clone()));
            }
        }
    }
    let raw_snapshot_rel = maybe_save_snapshot(backup_dir, save_snapshot, slug, index, raw_original.as_deref())?;
    write_json_file(path, &root)?;
    Ok(FileBackupEntry {
        path: path.to_string_lossy().into_owned(),
        had_file,
        had_env_object: false,
        raw_snapshot_rel,
        prev_keys,
        had_terminal_env_object,
        prev_terminal_env_keys,
    })
}

fn restore_opt_key(map: &mut Map<String, Value>, key: &str, prev: Option<&Value>) {
    match prev {
        Some(v) => {
            map.insert(key.to_string(), v.clone());
        }
        None => {
            map.remove(key);
        }
    }
}

fn restore_map_keys(map: &mut Map<String, Value>, prev_keys: &HashMap<String, Option<Value>>) {
    for (k, prev) in prev_keys {
        restore_opt_key(map, k, prev.as_ref());
    }
}

fn save_json_backup(
    ctx: &ConnectCtx<'_>,
    path: &Path,
    index: usize,
    raw: &str,
    root: &Value,
    prev_keys: HashMap<String, Option<Value>>,
) -> Result<FileBackupEntry, String> {
    let raw_snapshot_rel = maybe_save_snapshot(ctx.backup_dir, true, ctx.slug, index, Some(raw))?;
    write_json_file(path, root)?;
    Ok(FileBackupEntry {
        path: path.to_string_lossy().into_owned(),
        had_file: true,
        raw_snapshot_rel,
        prev_keys,
        ..Default::default()
    })
}

fn restore_json_entry(
    entry: &FileBackupEntry,
    _backup_dir: Option<&Path>,
    mut edit: impl FnMut(&mut Value) -> Result<(), String>,
) -> Result<(), String> {
    let path = Path::new(&entry.path);
    if !path.exists() {
        return Ok(());
    }
    let (_, mut root) = read_jsonc_file(path)?;
    edit(&mut root)?;
    if !entry.had_file && root.as_object().is_some_and(Map::is_empty) {
        return remove_file_if_empty_on_absent(path, false, true);
    }
    write_json_file(path, &root)?;
    Ok(())
}

fn filtered_map(m: &Map<String, Value>, skip: impl Fn(&str) -> bool) -> HashMap<&String, &Value> {
    m.iter().filter(|(k, _)| !skip(k.as_str())).collect()
}

fn filtered_nested_map<'a>(
    m: &'a Map<String, Value>,
    key: &str,
    skip: impl Fn(&str) -> bool,
) -> HashMap<&'a String, &'a Value> {
    m.get(key)
        .and_then(Value::as_object)
        .map(|sub| filtered_map(sub, skip))
        .unwrap_or_default()
}

fn restore_vscode_settings_file(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    let path = Path::new(&entry.path);
    if !path.exists() {
        return Ok(());
    }
    let (_, mut current_val) = read_jsonc_file(path)?;
    let cur_map = current_val
        .as_object_mut()
        .ok_or_else(|| format!("{} 根节点不是 JSON 对象", path.display()))?;
    let term_key = vscode_terminal_env_key();

    if entry.had_file
        && try_restore_jsonc_snapshot(path, entry, backup_dir, |snap_map| {
            let mut managed: BTreeSet<&str> = entry.prev_keys.keys().map(String::as_str).collect();
            if !entry.prev_terminal_env_keys.is_empty() {
                managed.insert(term_key);
            }
            filtered_map(cur_map, |k| managed.contains(k)) == filtered_map(snap_map, |k| managed.contains(k))
                && (entry.prev_terminal_env_keys.is_empty()
                    || filtered_nested_map(cur_map, term_key, |k| entry.prev_terminal_env_keys.contains_key(k))
                        == filtered_nested_map(snap_map, term_key, |k| entry.prev_terminal_env_keys.contains_key(k)))
        })?
    {
        return Ok(());
    }

    restore_map_keys(cur_map, &entry.prev_keys);
    if !entry.prev_terminal_env_keys.is_empty() {
        if let Some(term_map) = cur_map.get_mut(term_key).and_then(Value::as_object_mut) {
            restore_map_keys(term_map, &entry.prev_terminal_env_keys);
            if term_map.is_empty() && !entry.had_terminal_env_object {
                cur_map.remove(term_key);
            }
        }
    }
    if !entry.had_file && cur_map.is_empty() {
        return remove_file_if_empty_on_absent(path, false, true);
    }
    write_json_file(path, &current_val)?;
    Ok(())
}

fn set_harness_env_var(
    host: &dyn HostAdapter,
    backup: &mut HarnessBackup,
    name: &str,
    value: &str,
) -> Result<(), String> {
    if !backup.prev_env_vars.contains_key(name) {
        backup.prev_env_vars.insert(name.to_string(), host.user_env_get(name));
    }
    host.user_env_set(name, value)
}

fn restore_harness_env_vars(host: &dyn HostAdapter, backup: &HarnessBackup) -> Result<(), String> {
    for (name, prev) in &backup.prev_env_vars {
        restore_env_var_opt(host, name, prev.as_deref())?;
    }
    if backup.files.is_empty() {
        if let Some(legacy_var) = &backup.env_var {
            if !backup.prev_env_vars.contains_key(legacy_var) {
                restore_env_var_opt(host, legacy_var, backup.prev_value.as_deref())?;
            }
        }
    }
    Ok(())
}

fn fail_action(kind: HarnessKind, connected: bool, message: impl Into<String>) -> HarnessActionResult {
    HarnessActionResult {
        kind,
        ok: false,
        connected,
        message: message.into(),
        changed_target: None,
        backup_path: None,
    }
}

struct ConnectCtx<'a> {
    host: &'a dyn HostAdapter,
    config_path: Option<&'a Path>,
    backup_dir: Option<&'a Path>,
    slug: &'static str,
    route_prefix: String,
    proxy_url: String,
    proxy_port: u16,
    prev_port: Option<u16>,
    is_fresh_connect: bool,
    ca_cert_path: Option<String>,
    ca_bundle_path: Option<String>,
    terminal_env_updates: Vec<(&'static str, String)>,
}

impl<'a> ConnectCtx<'a> {
    fn is_own_gateway_url(&self, url: &str, route_prefix: &str) -> bool {
        if points_to_hidego_gateway(url, route_prefix, self.proxy_port) {
            return true;
        }
        if let Some(p) = self.prev_port {
            return points_to_hidego_gateway(url, route_prefix, p);
        }
        if !self.is_fresh_connect && !route_prefix.is_empty() {
            let lower = url.trim().to_ascii_lowercase();
            let rest = lower
                .strip_prefix("http://127.0.0.1:")
                .or_else(|| lower.strip_prefix("http://localhost:"));
            if let Some(after_host) = rest {
                let digits = after_host.bytes().take_while(u8::is_ascii_digit).count();
                if digits > 0 {
                    let path = &after_host[digits..];
                    let prefix_lower = route_prefix.to_ascii_lowercase();
                    if let Some(tail) = path.strip_prefix(&prefix_lower) {
                        return tail.is_empty() || tail.starts_with(['/', '?', '#']);
                    }
                }
            }
        }
        false
    }

    fn retarget_own_port(&self, url: &str) -> Option<String> {
        let lower = url.trim().to_ascii_lowercase();
        let after_scheme = lower
            .strip_prefix("http://127.0.0.1:")
            .map(|_| "http://127.0.0.1:".len())
            .or_else(|| {
                lower
                    .strip_prefix("http://localhost:")
                    .map(|_| "http://localhost:".len())
            })?;
        let trimmed = url.trim();
        let rest = &trimmed[after_scheme..];
        let port_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        if port_end == 0 {
            return None;
        }
        let suffix = &rest[port_end..];
        Some(format!("{}{suffix}", self.proxy_url))
    }

    fn sync_upstream(&self, backup: &mut HarnessBackup, upstream: Option<String>) -> Result<(), String> {
        let filtered = upstream.filter(|u| !self.is_own_gateway_url(u, &self.route_prefix));
        sync_single_config_upstream(
            backup,
            self.config_path,
            self.slug,
            &self.route_prefix,
            self.proxy_port,
            filtered,
        )
    }

    fn apply_shared_leases(&self, backup: &mut HarnessBackup) -> Result<(), String> {
        let mut pairs: Vec<(&str, &str)> = vec![
            ("HTTPS_PROXY", &self.proxy_url),
            ("HTTP_PROXY", &self.proxy_url),
            ("NO_PROXY", DEFAULT_NO_PROXY),
            ("NODE_USE_ENV_PROXY", "1"),
        ];
        if let Some(cert) = self.ca_cert_path.as_deref() {
            pairs.push(("NODE_EXTRA_CA_CERTS", cert));
        }
        if let Some(bundle) = self.ca_bundle_path.as_deref() {
            pairs.push(("SSL_CERT_FILE", bundle));
            pairs.push(("GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", bundle));
            pairs.push(("REQUESTS_CA_BUNDLE", bundle));
        }
        acquire_shared_env_vars(self.host, backup, self.slug, &pairs)
    }

    fn apply_vscode_targets(
        &self,
        backup: &mut HarnessBackup,
        candidates: Vec<PathBuf>,
        updates: &[(&str, Value)],
        targets_summary: &mut Vec<String>,
    ) -> Result<(), String> {
        let mut targets: Vec<PathBuf> = candidates
            .iter()
            .filter(|p| p.exists() || p.parent().and_then(Path::parent).is_some_and(Path::exists))
            .cloned()
            .collect();
        if targets.is_empty() {
            if let Some(first) = candidates.into_iter().next() {
                targets.push(first);
            }
        }
        for path in &targets {
            let is_tracked = backup.files.iter().any(|f| Path::new(&f.path) == path.as_path());
            let should_snapshot = self.is_fresh_connect || !is_tracked;
            let entry = apply_vscode_settings_file(
                path,
                self.slug,
                backup.files.len(),
                self.backup_dir,
                should_snapshot,
                updates,
                &self.terminal_env_updates,
            )?;
            if should_snapshot {
                backup.files.push(entry);
            }
            targets_summary.push(path.to_string_lossy().into_owned());
        }
        Ok(())
    }

    fn record_provider_upstreams(
        &self,
        backup: &mut HarnessBackup,
        scope_prefix: &str,
        route_prefix: &str,
        upstreams: Vec<(String, String)>,
    ) -> Result<(), String> {
        let Some(path) = self.config_path else {
            return Ok(());
        };
        let mut cfg = HideConfig::load_or_create(path);
        let mut modified = false;
        for (pid, up) in upstreams {
            if up.is_empty() || self.is_own_gateway_url(&up, route_prefix) {
                continue;
            }
            let up_key = format!("{scope_prefix}:{pid}");
            if let Some(lb) = extract_loopback_authority(&up, self.proxy_port) {
                push_unique_ci(&mut cfg.allowed_loopback_proxy_targets, lb.clone());
                push_unique_ci(&mut backup.added_loopback_targets, lb);
            }
            let prev = cfg.harness_upstreams.insert(up_key.clone(), up);
            backup.prev_provider_upstreams.entry(up_key).or_insert(prev);
            modified = true;
        }
        if modified {
            cfg.save(path).map_err(|e| format!("保存 HideConfig 失败: {e}"))?;
        }
        Ok(())
    }
}

/// Automatically configure a supported harness to route via `http://127.0.0.1:<port>`,
/// preserving original settings in Hide-Go's backup folder.
pub fn connect_harness(kind: HarnessKind, proxy_port: u16) -> HarnessActionResult {
    connect_harness_with_config_path(kind, proxy_port, HideConfig::default_path())
}

pub fn connect_harness_with_config_path(
    kind: HarnessKind,
    proxy_port: u16,
    config_path: Option<PathBuf>,
) -> HarnessActionResult {
    connect_harness_with_deps(
        &RealHostAdapter,
        Arc::new(RealCaTrustAdapter),
        CaManager::default_ca_dir(),
        config_path,
        kind,
        proxy_port,
    )
}

pub fn connect_harness_with(host: &dyn HostAdapter, kind: HarnessKind, proxy_port: u16) -> HarnessActionResult {
    let ca_dir = host.backup_dir().and_then(|d| d.parent().map(|p| p.join("ca")));
    let config_path = host
        .backup_dir()
        .and_then(|d| d.parent().map(|p| p.join("config.json")));
    connect_harness_with_deps(
        host,
        Arc::new(RealCaTrustAdapter),
        ca_dir,
        config_path,
        kind,
        proxy_port,
    )
}

pub fn connect_harness_with_deps(
    host: &dyn HostAdapter,
    trust_adapter: Arc<dyn CaTrustAdapter>,
    ca_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    kind: HarnessKind,
    proxy_port: u16,
) -> HarnessActionResult {
    let _guard = HARNESS_MUTEX.lock();
    let Some(spec) = spec_for(kind) else {
        return fail_action(kind, false, "不支持自动接入该工具类型");
    };
    let slug = harness_slug(kind);
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let backup_dir = host.backup_dir();
    let backup_path = backup_file_path(host, kind);
    let existing_backup = backup_path.as_deref().and_then(load_backup);
    let is_fresh_connect = existing_backup.is_none();
    let mut backup = existing_backup.unwrap_or_default();

    let install_os_trust = config_path
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str::<HideConfig>(&raw).ok())
        .is_some_and(|c| c.auto_trust_ca);

    let ca_info = if spec.requires_ca_trust {
        match ensure_ca_ready_for_harness(ca_dir, trust_adapter, install_os_trust) {
            Ok(info) => info,
            Err(err) => return fail_action(kind, false, err),
        }
    } else {
        PreparedCaInfo::default()
    };

    let terminal_env_updates =
        build_vscode_terminal_env(&proxy_url, ca_info.cert_path.as_deref(), ca_info.bundle_path.as_deref());
    let ctx = ConnectCtx {
        host,
        config_path: config_path.as_deref(),
        backup_dir: backup_dir.as_deref(),
        slug,
        route_prefix: format!("/{slug}"),
        proxy_url,
        proxy_port,
        prev_port: backup.active_port,
        is_fresh_connect,
        ca_cert_path: ca_info.cert_path,
        ca_bundle_path: ca_info.bundle_path,
        terminal_env_updates,
    };

    let mut targets_summary = Vec::new();
    let mut extra_warnings = Vec::new();
    let res = connect_kind(&ctx, kind, &mut backup, &mut targets_summary, &mut extra_warnings).and_then(|()| {
        backup.active_port = Some(proxy_port);
        if let Some(bp) = &backup_path {
            save_backup(bp, &backup)?;
        }
        Ok(())
    });

    if let Err(err) = res {
        if is_fresh_connect {
            rollback_failed_connect(host, config_path.as_deref(), kind, &backup);
        }
        return fail_action(kind, !is_fresh_connect, err);
    }

    let mut message = format!("已接入 {}（{}）", kind.display_name(), targets_summary.join(" + "));
    for warn in ca_info.warning.into_iter().chain(extra_warnings) {
        message.push_str(&format!("；提示: {warn}"));
    }
    HarnessActionResult {
        kind,
        ok: true,
        connected: true,
        message,
        changed_target: targets_summary.into_iter().next(),
        backup_path: backup_path.map(|p| p.to_string_lossy().into_owned()),
    }
}

fn connect_kind(
    ctx: &ConnectCtx<'_>,
    kind: HarnessKind,
    backup: &mut HarnessBackup,
    targets: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    match kind {
        HarnessKind::ClaudeCode => connect_claude_code(ctx, backup, targets, warnings),
        HarnessKind::Codex => connect_codex(ctx, backup, targets),
        HarnessKind::Antigravity => connect_antigravity(ctx, backup, targets),
        HarnessKind::Zcode => connect_zcode(ctx, backup, targets),
        HarnessKind::Qoder => connect_qoder(ctx, backup, targets),
        HarnessKind::Cursor => connect_cursor(ctx, backup, targets),
        HarnessKind::GrokBuild => connect_grok_build(ctx, backup, targets),
        HarnessKind::Pi => connect_pi(ctx, backup, targets),
        HarnessKind::OpenKodo => connect_openkodo(ctx, backup, targets),
        HarnessKind::Generic => Err("不支持自动接入通用类型".to_string()),
    }
}

fn connect_claude_code(
    ctx: &ConnectCtx<'_>,
    backup: &mut HarnessBackup,
    targets: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let settings_path = ctx
        .host
        .home_dir()
        .ok_or_else(|| "无法定位用户主目录".to_string())?
        .join(".claude/settings.json");
    let had_file = settings_path.exists();
    let (raw_original, mut root) = if had_file {
        let (raw, val) = read_jsonc_file(&settings_path)?;
        (Some(raw), val)
    } else {
        (None, Value::Object(Map::new()))
    };
    let root_map = root
        .as_object_mut()
        .ok_or_else(|| "Claude settings.json 根节点不是 JSON 对象".to_string())?;

    let env_ref = root_map.get("env").and_then(Value::as_object);
    let had_env_object = env_ref.is_some();
    let prev_anthropic = env_ref
        .and_then(|m| m.get("ANTHROPIC_BASE_URL"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let prev_no_proxy = env_ref.and_then(|m| m.get("NO_PROXY")).cloned();
    if is_truthy_env_value(env_ref.and_then(|m| m.get("CLAUDE_CODE_USE_BEDROCK")))
        || is_truthy_env_value(env_ref.and_then(|m| m.get("CLAUDE_CODE_USE_VERTEX")))
    {
        warnings.push(
            "检测到当前配置启用了 AWS Bedrock / Google Vertex 模式，该模式不经过 ANTHROPIC_BASE_URL 且含请求体签名"
                .to_string(),
        );
    }

    let managed_env_anthropic = ctx.host.user_env_get("ANTHROPIC_BASE_URL");
    let live_already_hidego = prev_anthropic
        .as_deref()
        .is_some_and(|u| ctx.is_own_gateway_url(u, &ctx.route_prefix));
    let non_hidego = |opt: Option<&str>| {
        opt.filter(|u| !u.trim().is_empty() && !ctx.is_own_gateway_url(u, &ctx.route_prefix))
            .map(str::to_string)
    };
    let effective_prev = non_hidego(prev_anthropic.as_deref()).or_else(|| non_hidego(managed_env_anthropic.as_deref()));

    let has_proxy_env = [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
    ]
    .iter()
    .any(|k| {
        env_ref.is_some_and(|m| m.contains_key(*k))
            || ctx.host.user_env_get(k).is_some()
            || ctx.host.process_env(k).is_some()
    });

    if ctx.is_fresh_connect {
        backup.had_file = had_file;
        backup.had_env_object = had_env_object;
        backup.prev_value = prev_anthropic.clone();
        backup.env_var = None;
        let mut prev_keys = HashMap::from([(
            "ANTHROPIC_BASE_URL".to_string(),
            prev_anthropic.clone().map(Value::String),
        )]);
        if has_proxy_env {
            prev_keys.insert("NO_PROXY".to_string(), prev_no_proxy.clone());
        }
        let raw_snapshot_rel = maybe_save_snapshot(ctx.backup_dir, true, ctx.slug, 0, raw_original.as_deref())?;
        backup.files.push(FileBackupEntry {
            path: settings_path.to_string_lossy().into_owned(),
            had_file,
            had_env_object,
            raw_snapshot_rel,
            prev_keys,
            ..Default::default()
        });
        if effective_prev.is_some() {
            ctx.sync_upstream(backup, effective_prev)?;
        }
    } else {
        if !live_already_hidego {
            backup.prev_value = prev_anthropic.clone();
            if let Some(entry) = backup.files.first_mut() {
                entry.prev_keys.insert(
                    "ANTHROPIC_BASE_URL".to_string(),
                    prev_anthropic.clone().map(Value::String),
                );
                if let (Some(bdir), Some(raw)) = (ctx.backup_dir, &raw_original) {
                    let rel = entry
                        .raw_snapshot_rel
                        .clone()
                        .unwrap_or_else(|| format!("snapshots/{}__0.raw", ctx.slug));
                    write_raw_snapshot(bdir, &rel, raw.as_bytes())?;
                    entry.raw_snapshot_rel = Some(rel);
                }
            }
            ctx.sync_upstream(backup, effective_prev)?;
        }
        if has_proxy_env {
            if let Some(entry) = backup.files.first_mut() {
                entry.prev_keys.entry("NO_PROXY".to_string()).or_insert(prev_no_proxy);
            }
        }
    }

    if managed_env_anthropic.is_some() {
        ctx.host.user_env_remove("ANTHROPIC_BASE_URL")?;
    }
    let env_map = root_map
        .entry("env".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "Claude settings.json 中的 env 字段不是对象".to_string())?;
    env_map.insert(
        "ANTHROPIC_BASE_URL".to_string(),
        Value::String(format!("{}/claude-code", ctx.proxy_url)),
    );
    if has_proxy_env {
        let existing_np = env_map.get("NO_PROXY").and_then(Value::as_str).map(str::to_string);
        env_map.insert(
            "NO_PROXY".to_string(),
            Value::String(merge_no_proxy(existing_np.as_deref())),
        );
    }
    write_json_file(&settings_path, &root)?;
    targets.push(settings_path.to_string_lossy().into_owned());
    Ok(())
}

fn connect_codex(ctx: &ConnectCtx<'_>, backup: &mut HarnessBackup, targets: &mut Vec<String>) -> Result<(), String> {
    let toml_path = ctx
        .host
        .home_dir()
        .ok_or_else(|| "无法定位用户主目录".to_string())?
        .join(".codex/config.toml");
    let had_toml = toml_path.exists();
    let raw_toml = if had_toml {
        std::fs::read_to_string(&toml_path).map_err(|e| format!("读取 {} 失败: {e}", toml_path.display()))?
    } else {
        String::new()
    };
    let provider = resolve_codex_target_provider(&raw_toml);
    let orig_toml_url = match provider.as_deref() {
        Some(p) => read_toml_string_key(&raw_toml, &["model_providers", p], "base_url"),
        None => read_toml_string_key(&raw_toml, &[], "openai_base_url"),
    }
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());

    let live_already_hidego = orig_toml_url
        .as_deref()
        .is_some_and(|u| ctx.is_own_gateway_url(u, &ctx.route_prefix));
    let orig_env_url = ctx.host.user_env_get("OPENAI_BASE_URL");
    let effective_orig = orig_toml_url
        .as_deref()
        .filter(|u| !u.trim().is_empty() && !ctx.is_own_gateway_url(u, &ctx.route_prefix))
        .or_else(|| {
            orig_env_url
                .as_deref()
                .filter(|u| !u.trim().is_empty() && !ctx.is_own_gateway_url(u, &ctx.route_prefix))
        });

    let (codex_local_url, upstream_to_save) = match effective_orig {
        Some(orig) => {
            let (base, suffix) = normalize_codex_upstream(orig);
            (format!("{}/codex{suffix}", ctx.proxy_url), Some(base))
        }
        None if live_already_hidego => {
            let preserved = orig_toml_url
                .as_deref()
                .and_then(|u| ctx.retarget_own_port(u))
                .or_else(|| {
                    backup
                        .files
                        .first()
                        .and_then(|f| f.prev_str("toml_prev_url"))
                        .map(|orig| {
                            let (_, suffix) = normalize_codex_upstream(orig);
                            format!("{}/codex{suffix}", ctx.proxy_url)
                        })
                })
                .unwrap_or_else(|| format!("{}/codex/v1", ctx.proxy_url));
            (preserved, None)
        }
        None => (format!("{}/codex/v1", ctx.proxy_url), None),
    };

    if ctx.is_fresh_connect || !live_already_hidego {
        let snap_rel = maybe_save_snapshot(ctx.backup_dir, had_toml, ctx.slug, 0, Some(&raw_toml))?;
        let mut prev_keys = HashMap::from([
            (
                "toml_key".to_string(),
                Some(Value::String(
                    if provider.is_some() {
                        "base_url"
                    } else {
                        "openai_base_url"
                    }
                    .to_string(),
                )),
            ),
            ("toml_prev_url".to_string(), orig_toml_url.clone().map(Value::String)),
            (
                "toml_written_url".to_string(),
                Some(Value::String(codex_local_url.clone())),
            ),
        ]);
        if let Some(p) = provider.as_deref() {
            prev_keys.insert("toml_provider".to_string(), Some(Value::String(p.to_string())));
        }
        let had_original = if ctx.is_fresh_connect {
            had_toml
        } else {
            backup.files.first().map_or(had_toml, |f| f.had_file)
        };
        if let Some(existing) = backup
            .files
            .iter_mut()
            .find(|f| Path::new(&f.path) == toml_path.as_path())
        {
            existing.had_file = had_original;
            existing.raw_snapshot_rel = snap_rel;
            existing.prev_keys = prev_keys;
        } else {
            backup.files.push(FileBackupEntry {
                path: toml_path.to_string_lossy().into_owned(),
                had_file: had_original,
                raw_snapshot_rel: snap_rel,
                prev_keys,
                ..Default::default()
            });
        }
        if !ctx.is_fresh_connect || upstream_to_save.is_some() {
            ctx.sync_upstream(backup, upstream_to_save)?;
        }
    } else if let Some(entry) = backup.files.first_mut() {
        entry.prev_keys.insert(
            "toml_written_url".to_string(),
            Some(Value::String(codex_local_url.clone())),
        );
    }

    let updated_toml = match provider.as_deref() {
        Some(p) => {
            let mut next = set_toml_string_key(&raw_toml, &["model_providers", p], "base_url", &codex_local_url);
            if read_toml_string_key(&next, &[], "openai_base_url")
                .as_deref()
                .is_some_and(|u| ctx.is_own_gateway_url(u, &ctx.route_prefix))
            {
                next = remove_toml_key(&next, &[], "openai_base_url");
            }
            next
        }
        None => set_toml_string_key(&raw_toml, &[], "openai_base_url", &codex_local_url),
    };
    write_atomic_secure(&toml_path, updated_toml.as_bytes())
        .map_err(|e| format!("写入 {} 失败: {e}", toml_path.display()))?;
    targets.push(toml_path.to_string_lossy().into_owned());
    set_harness_env_var(ctx.host, backup, "OPENAI_BASE_URL", &codex_local_url)?;
    if ctx.host.user_env_get("CODEX_CA_CERTIFICATE").is_some() {
        let _ = ctx.host.user_env_remove("CODEX_CA_CERTIFICATE");
    }
    targets.push("Managed Env (OPENAI_BASE_URL)".to_string());
    Ok(())
}

fn connect_antigravity(
    ctx: &ConnectCtx<'_>,
    backup: &mut HarnessBackup,
    targets: &mut Vec<String>,
) -> Result<(), String> {
    let updates = [
        ("http.proxy", Value::String(ctx.proxy_url.clone())),
        ("http.proxySupport", Value::String("override".to_string())),
    ];
    ctx.apply_vscode_targets(backup, antigravity_settings_candidates(ctx.host), &updates, targets)?;

    let (mut any_gateway_enabled, mut synced_upstream) = (false, false);
    for gw_path in antigravity_gateway_candidates(ctx.host) {
        if !gw_path.is_file() {
            continue;
        }
        if let Ok((_, val)) = read_jsonc_file(&gw_path) {
            if val.pointer("/gateway/enabled").and_then(Value::as_bool) == Some(true)
                && val
                    .pointer("/gateway/url")
                    .and_then(Value::as_str)
                    .is_some_and(|u| !u.trim().is_empty())
            {
                any_gateway_enabled = true;
            }
        }
        if let Some((entry, upstream_base)) = apply_antigravity_gateway_file(ctx, &gw_path, backup.files.len())? {
            upsert_backup_file_entry(&mut backup.files, entry);
            if let Some(up) = upstream_base.filter(|_| !synced_upstream) {
                ctx.sync_upstream(backup, Some(up))?;
                synced_upstream = true;
            }
            targets.push(gw_path.to_string_lossy().into_owned());
        }
    }
    if !any_gateway_enabled && !ctx.is_fresh_connect {
        backup
            .files
            .retain(|f| f.prev_str("file_kind") != Some("antigravity_gateway"));
        ctx.sync_upstream(backup, None)?;
    }

    ctx.apply_shared_leases(backup)?;
    let enabled_now = enable_config_system_proxy_chain(ctx.config_path)?;
    if ctx.is_fresh_connect || enabled_now {
        backup.enabled_system_proxy_chain |= enabled_now;
    }
    targets.push("System Proxy + User Env (HTTPS_PROXY, CA)".to_string());
    Ok(())
}

fn connect_zcode(ctx: &ConnectCtx<'_>, backup: &mut HarnessBackup, targets: &mut Vec<String>) -> Result<(), String> {
    if let Some((cfg_path, rules_path)) = zcode_v2_config_paths(ctx.host) {
        if rules_path.is_file() {
            if let Some((entry, upstreams)) = apply_zcode_provider_config_file(ctx, &rules_path, backup.files.len())? {
                upsert_backup_file_entry(&mut backup.files, entry);
                ctx.record_provider_upstreams(backup, "zcode", &ctx.route_prefix, upstreams)?;
                targets.push(rules_path.to_string_lossy().into_owned());
            }
        }
        if cfg_path.is_file() {
            if let Some((entry, upstreams)) =
                apply_provider_map_file(ctx, &cfg_path, backup.files.len(), ZCODE_MAP_SPEC)?
            {
                upsert_backup_file_entry(&mut backup.files, entry);
                ctx.record_provider_upstreams(backup, "zcode", &ctx.route_prefix, upstreams)?;
                targets.push(cfg_path.to_string_lossy().into_owned());
            }
        }
    }
    set_harness_env_var(ctx.host, backup, "ZCODE_HTTP_PROXY", &ctx.proxy_url)?;
    let zcode_no_proxy = merge_no_proxy(ctx.host.user_env_get("ZCODE_NO_PROXY").as_deref());
    set_harness_env_var(ctx.host, backup, "ZCODE_NO_PROXY", &zcode_no_proxy)?;
    if let Some(bundle) = ctx.ca_bundle_path.as_deref() {
        set_harness_env_var(ctx.host, backup, "ZCODE_AGENT_CA_CERT", bundle)?;
    }
    ctx.apply_shared_leases(backup)?;
    targets.push("Managed Env (ZCODE_HTTP_PROXY, ZCODE_AGENT_CA_CERT, HTTPS_PROXY)".to_string());
    Ok(())
}

fn connect_qoder(ctx: &ConnectCtx<'_>, backup: &mut HarnessBackup, targets: &mut Vec<String>) -> Result<(), String> {
    let updates = [
        ("app.configAdvancedProxyMode", Value::String("manual".to_string())),
        ("app.configAdvancedProxyURL", Value::String(ctx.proxy_url.clone())),
        ("http.proxy", Value::String(ctx.proxy_url.clone())),
        ("http.proxySupport", Value::String("override".to_string())),
    ];
    ctx.apply_vscode_targets(backup, qoder_settings_candidates(ctx.host), &updates, targets)?;
    for cli_path in qoder_cli_settings_candidates(ctx.host) {
        if cli_path.is_file() {
            if let Some((entry, upstreams)) =
                apply_provider_map_file(ctx, &cli_path, backup.files.len(), QODER_MAP_SPEC)?
            {
                upsert_backup_file_entry(&mut backup.files, entry);
                ctx.record_provider_upstreams(backup, "qoder", &ctx.route_prefix, upstreams)?;
                targets.push(cli_path.to_string_lossy().into_owned());
            }
        }
    }
    ctx.apply_shared_leases(backup)?;
    targets.push("Managed Env (HTTPS_PROXY, NODE_EXTRA_CA_CERTS)".to_string());
    Ok(())
}

fn connect_cursor(ctx: &ConnectCtx<'_>, backup: &mut HarnessBackup, targets: &mut Vec<String>) -> Result<(), String> {
    let settings_path =
        cursor_settings_path(ctx.host).ok_or_else(|| "无法定位 Grok Build / Cursor 配置目录".to_string())?;
    let updates = [
        ("http.proxy", Value::String(ctx.proxy_url.clone())),
        ("http.proxySupport", Value::String("override".to_string())),
        ("cursor.general.disableHttp2", Value::Bool(true)),
    ];
    ctx.apply_vscode_targets(backup, vec![settings_path], &updates, targets)?;
    if let Some(orig_local_agent) = ctx
        .host
        .user_env_get("CURSOR_LOCAL_AGENT_BASE_URL")
        .or_else(|| ctx.host.process_env("CURSOR_LOCAL_AGENT_BASE_URL"))
        .filter(|u| !u.trim().is_empty())
    {
        if ctx.is_own_gateway_url(&orig_local_agent, &ctx.route_prefix) {
            if let Some(retargeted) = ctx.retarget_own_port(&orig_local_agent) {
                set_harness_env_var(ctx.host, backup, "CURSOR_LOCAL_AGENT_BASE_URL", &retargeted)?;
            }
        } else {
            let (upstream_base, local_url) = normalize_provider_upstream(&orig_local_agent, "/cursor", &ctx.proxy_url);
            ctx.sync_upstream(backup, Some(upstream_base))?;
            set_harness_env_var(ctx.host, backup, "CURSOR_LOCAL_AGENT_BASE_URL", &local_url)?;
        }
    }
    ctx.apply_shared_leases(backup)?;
    targets.push("Managed Env (HTTPS_PROXY, NODE_EXTRA_CA_CERTS)".to_string());
    Ok(())
}

fn connect_grok_build(
    ctx: &ConnectCtx<'_>,
    backup: &mut HarnessBackup,
    targets: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(toml_path) = grok_config_toml_path(ctx.host) {
        let live_url = toml_path
            .is_file()
            .then(|| std::fs::read_to_string(&toml_path).ok())
            .flatten()
            .and_then(|raw| read_grok_active_base_url(&raw));
        if toml_path.is_file() {
            if let Some((entry, upstream_base)) = apply_grok_config_toml_file(ctx, &toml_path, backup.files.len())? {
                upsert_backup_file_entry(&mut backup.files, entry);
                if upstream_base.is_some() {
                    ctx.sync_upstream(backup, upstream_base)?;
                }
                targets.push(toml_path.to_string_lossy().into_owned());
            }
        }
        if live_url.is_none() && !ctx.is_fresh_connect {
            backup.files.retain(|f| f.prev_str("file_kind") != Some("grok_toml"));
            ctx.sync_upstream(backup, None)?;
        }
    }
    let xai_base = format!("{}/grok-build/v1", ctx.proxy_url);
    let cli_base = format!("{}/grok-build", ctx.proxy_url);
    set_harness_env_var(ctx.host, backup, "GROK_XAI_API_BASE_URL", &xai_base)?;
    set_harness_env_var(ctx.host, backup, "GROK_CLI_CHAT_PROXY_BASE_URL", &cli_base)?;
    set_harness_env_var(ctx.host, backup, "GROK_CLI_BASE_URL", &cli_base)?;
    ctx.apply_shared_leases(backup)?;
    targets.push("Managed Env (GROK_XAI_API_BASE_URL, GROK_CLI_*, HTTPS_PROXY)".to_string());
    Ok(())
}

fn connect_pi(ctx: &ConnectCtx<'_>, backup: &mut HarnessBackup, targets: &mut Vec<String>) -> Result<(), String> {
    let models_path = pi_models_path(ctx.host).ok_or_else(|| "无法定位 Pi 配置目录".to_string())?;
    let had_file = models_path.exists();
    let (raw_original, mut root) = if had_file {
        let (raw, val) = read_jsonc_file(&models_path)?;
        (Some(raw), val)
    } else {
        (None, Value::Object(Map::new()))
    };
    let root_map = root
        .as_object_mut()
        .ok_or_else(|| "Pi models.json 根节点不是 JSON 对象".to_string())?;

    let had_providers = root_map.get("providers").is_some_and(Value::is_object);
    let mut prev_keys = HashMap::from([("had_providers".to_string(), Some(Value::Bool(had_providers)))]);
    let mut prev_urls = Vec::with_capacity(PI_MANAGED_PROVIDERS.len());
    let mut custom_routes = Vec::new();
    let is_pi_hidego = |u: &str| ctx.is_own_gateway_url(u, "/pi") || ctx.is_own_gateway_url(u, "/codex");

    for &(pk, _) in PI_MANAGED_PROVIDERS {
        let p_obj = root_map
            .get("providers")
            .and_then(Value::as_object)
            .and_then(|p| p.get(pk))
            .and_then(Value::as_object);
        let prev_url = p_obj
            .and_then(|o| o.get("baseUrl"))
            .and_then(Value::as_str)
            .map(str::to_string);
        prev_keys.insert(format!("had_{pk}"), Some(Value::Bool(p_obj.is_some())));
        prev_keys.insert(format!("{pk}_baseUrl"), prev_url.clone().map(Value::String));
        prev_urls.push((pk.to_string(), prev_url));
    }
    if let Some(provs) = root_map.get("providers").and_then(Value::as_object) {
        let mut custom_names = Vec::new();
        for (pk, entry) in provs {
            if PI_MANAGED_PROVIDERS.iter().any(|(b, _)| b.eq_ignore_ascii_case(pk)) || !is_valid_provider_slug(pk) {
                continue;
            }
            let Some(prev_url) = entry
                .get("baseUrl")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|u| !u.is_empty())
            else {
                continue;
            };
            if is_local_inference_provider(pk, prev_url) || is_pi_hidego(prev_url) {
                continue;
            }
            let slug_key = pk.to_ascii_lowercase();
            let (upstream_base, local_url) =
                normalize_provider_upstream(prev_url, &format!("/pi/{slug_key}"), &ctx.proxy_url);
            prev_keys.insert(format!("had_{pk}"), Some(Value::Bool(true)));
            prev_keys.insert(format!("{pk}_baseUrl"), Some(Value::String(prev_url.to_string())));
            custom_names.push(Value::String(pk.clone()));
            custom_routes.push((pk.clone(), upstream_base, local_url));
        }
        if !custom_names.is_empty() {
            prev_keys.insert("pi_custom_providers".to_string(), Some(Value::Array(custom_names)));
        }
    }

    let mut pi_upstreams: Vec<(String, String)> = prev_urls
        .iter()
        .filter_map(|(pk, u)| {
            u.as_deref()
                .filter(|s| !s.trim().is_empty() && !is_pi_hidego(s))
                .map(|s| (pk.clone(), s.to_string()))
        })
        .chain(
            custom_routes
                .iter()
                .map(|(pk, up, _)| (pk.to_ascii_lowercase(), up.clone())),
        )
        .collect();

    if ctx.is_fresh_connect {
        let raw_snapshot_rel = maybe_save_snapshot(ctx.backup_dir, true, ctx.slug, 0, raw_original.as_deref())?;
        backup.files.push(FileBackupEntry {
            path: models_path.to_string_lossy().into_owned(),
            had_file,
            had_env_object: had_providers,
            raw_snapshot_rel,
            prev_keys,
            ..Default::default()
        });
    } else if let Some(entry) = backup.files.first_mut() {
        for (pk, u) in &prev_urls {
            if let Some(prev) = u.as_deref().filter(|s| !s.trim().is_empty() && !is_pi_hidego(s)) {
                entry
                    .prev_keys
                    .insert(format!("{pk}_baseUrl"), Some(Value::String(prev.to_string())));
            }
        }
        if !custom_routes.is_empty() {
            let mut existing = entry.prev_array_strs("pi_custom_providers");
            for (pk, _, _) in &custom_routes {
                if let Some(orig) = prev_keys.get(&format!("{pk}_baseUrl")).cloned() {
                    entry.prev_keys.insert(format!("had_{pk}"), Some(Value::Bool(true)));
                    entry.prev_keys.insert(format!("{pk}_baseUrl"), orig);
                }
                if !existing.iter().any(|v| v == pk) {
                    existing.push(pk.clone());
                }
            }
            entry.prev_keys.insert(
                "pi_custom_providers".to_string(),
                Some(Value::Array(existing.into_iter().map(Value::String).collect())),
            );
        }
    }

    if !pi_upstreams.is_empty() {
        ctx.record_provider_upstreams(backup, "pi", "/pi", std::mem::take(&mut pi_upstreams))?;
    }

    let providers_map = root_map
        .entry("providers".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "Pi models.json 中的 providers 字段不是对象".to_string())?;
    for &(pk, route_suffix) in PI_MANAGED_PROVIDERS {
        let p_map = providers_map
            .entry(pk.to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| format!("Pi models.json 中的 providers.{pk} 不是对象"))?;
        p_map.insert(
            "baseUrl".to_string(),
            Value::String(format!("{}{route_suffix}", ctx.proxy_url)),
        );
    }
    for (pk, _, local_url) in &custom_routes {
        if let Some(p_map) = providers_map.get_mut(pk).and_then(Value::as_object_mut) {
            p_map.insert("baseUrl".to_string(), Value::String(local_url.clone()));
        }
    }
    if !ctx.is_fresh_connect {
        for (pk, entry) in providers_map.iter_mut() {
            if PI_MANAGED_PROVIDERS.iter().any(|(b, _)| b.eq_ignore_ascii_case(pk)) {
                continue;
            }
            if let Some(p_map) = entry.as_object_mut() {
                if let Some(cur_u) = p_map.get("baseUrl").and_then(Value::as_str).map(str::to_string) {
                    if is_pi_hidego(&cur_u) && !points_to_hidego_gateway(&cur_u, "/pi", ctx.proxy_port) {
                        if let Some(retargeted) = ctx.retarget_own_port(&cur_u) {
                            p_map.insert("baseUrl".to_string(), Value::String(retargeted));
                        }
                    }
                }
            }
        }
    }
    write_json_file(&models_path, &root)?;
    targets.push(models_path.to_string_lossy().into_owned());
    ctx.apply_shared_leases(backup)?;
    targets.push("Managed Env (HTTPS_PROXY, NODE_USE_ENV_PROXY, NODE_EXTRA_CA_CERTS)".to_string());
    Ok(())
}

fn connect_openkodo(ctx: &ConnectCtx<'_>, backup: &mut HarnessBackup, targets: &mut Vec<String>) -> Result<(), String> {
    if let Some(opencode_path) = openkodo_opencode_config_path(ctx.host).filter(|p| p.is_file()) {
        if let Some((entry, upstream_base)) = apply_openkodo_opencode_file(ctx, &opencode_path, backup.files.len())? {
            upsert_backup_file_entry(&mut backup.files, entry);
            if !ctx.is_fresh_connect || upstream_base.is_some() {
                ctx.sync_upstream(backup, upstream_base)?;
            }
            targets.push(opencode_path.to_string_lossy().into_owned());
        }
    }
    ctx.apply_shared_leases(backup)?;
    targets.push("Managed Env (HTTPS_PROXY, NODE_USE_ENV_PROXY, NODE_EXTRA_CA_CERTS)".to_string());
    Ok(())
}

fn build_vscode_terminal_env(
    proxy_url: &str,
    ca_cert_path: Option<&str>,
    ca_bundle_path: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut out = vec![
        ("HTTPS_PROXY", proxy_url.to_string()),
        ("HTTP_PROXY", proxy_url.to_string()),
        ("NO_PROXY", DEFAULT_NO_PROXY.to_string()),
        ("NODE_USE_ENV_PROXY", "1".to_string()),
    ];
    if let Some(cert) = ca_cert_path {
        out.push(("NODE_EXTRA_CA_CERTS", cert.to_string()));
    }
    if let Some(bundle) = ca_bundle_path {
        for key in [
            "SSL_CERT_FILE",
            "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
            "REQUESTS_CA_BUNDLE",
        ] {
            out.push((key, bundle.to_string()));
        }
    }
    out
}

#[derive(Clone, Copy)]
struct ProviderMapSpec {
    file_kind: &'static str,
    root_key: &'static str,
    nested_key: Option<&'static str>,
    url_key: &'static str,
    route_base: &'static str,
}

const QODER_MAP_SPEC: ProviderMapSpec = ProviderMapSpec {
    file_kind: "qoder_cli_providers",
    root_key: "providers",
    nested_key: None,
    url_key: "baseUrl",
    route_base: "/qoder",
};
const ZCODE_MAP_SPEC: ProviderMapSpec = ProviderMapSpec {
    file_kind: "zcode_config",
    root_key: "provider",
    nested_key: Some("options"),
    url_key: "baseURL",
    route_base: "/zcode",
};

type ProviderFileChange = (FileBackupEntry, Vec<(String, String)>);

fn apply_provider_map_file(
    ctx: &ConnectCtx<'_>,
    path: &Path,
    index: usize,
    spec: ProviderMapSpec,
) -> Result<Option<ProviderFileChange>, String> {
    let (raw, mut root) = read_jsonc_file(path)?;
    let Some(provs) = root.get_mut(spec.root_key).and_then(Value::as_object_mut) else {
        return Ok(None);
    };
    let (mut prev_keys, mut changed_names, mut upstreams) = (HashMap::new(), Vec::new(), Vec::new());
    let mut retargeted = false;
    for (pid, pval) in provs.iter_mut() {
        if !is_valid_provider_slug(pid) {
            continue;
        }
        let target_map = match spec.nested_key {
            Some(nk) => pval.get_mut(nk).and_then(Value::as_object_mut),
            None => pval.as_object_mut(),
        };
        let Some(tmap) = target_map else {
            continue;
        };
        let Some(orig_url) = tmap
            .get(spec.url_key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
        else {
            continue;
        };
        if is_local_inference_provider(pid, &orig_url) {
            continue;
        }
        if ctx.is_own_gateway_url(&orig_url, spec.route_base) {
            if !points_to_hidego_gateway(&orig_url, spec.route_base, ctx.proxy_port) {
                if let Some(new_url) = ctx.retarget_own_port(&orig_url) {
                    tmap.insert(spec.url_key.to_string(), Value::String(new_url));
                    retargeted = true;
                }
            }
            continue;
        }
        let pid_slug = pid.to_ascii_lowercase();
        let (upstream_base, local_url) =
            normalize_provider_upstream(&orig_url, &format!("{}/{pid_slug}", spec.route_base), &ctx.proxy_url);
        prev_keys.insert(format!("prev_{pid}"), Some(Value::String(orig_url)));
        tmap.insert(spec.url_key.to_string(), Value::String(local_url));
        changed_names.push(Value::String(pid.clone()));
        upstreams.push((pid_slug, upstream_base));
    }
    if changed_names.is_empty() {
        if retargeted {
            write_json_file(path, &root)?;
        }
        return Ok(None);
    }
    prev_keys.insert("file_kind".to_string(), Some(Value::String(spec.file_kind.to_string())));
    prev_keys.insert("provider_keys".to_string(), Some(Value::Array(changed_names)));
    Ok(Some((
        save_json_backup(ctx, path, index, &raw, &root, prev_keys)?,
        upstreams,
    )))
}

fn restore_provider_map_file(
    entry: &FileBackupEntry,
    backup_dir: Option<&Path>,
    spec: ProviderMapSpec,
) -> Result<(), String> {
    restore_json_entry(entry, backup_dir, |root| {
        if let Some(provs) = root.get_mut(spec.root_key).and_then(Value::as_object_mut) {
            for k in entry.prev_array_strs("provider_keys") {
                if let Some(prev_url) = entry.prev_keys.get(&format!("prev_{k}")).and_then(|v| v.as_ref()) {
                    let target = match spec.nested_key {
                        Some(nk) => provs.get_mut(&k).and_then(|p| p.get_mut(nk)),
                        None => provs.get_mut(&k),
                    };
                    if let Some(tmap) = target.and_then(Value::as_object_mut) {
                        tmap.insert(spec.url_key.to_string(), prev_url.clone());
                    }
                }
            }
        }
        Ok(())
    })
}

fn apply_antigravity_gateway_file(
    ctx: &ConnectCtx<'_>,
    path: &Path,
    index: usize,
) -> Result<Option<(FileBackupEntry, Option<String>)>, String> {
    let (raw, mut root) = read_jsonc_file(path)?;
    let Some(root_map) = root.as_object_mut() else {
        return Ok(None);
    };
    let Some(gw_obj) = root_map.get("gateway").and_then(Value::as_object) else {
        return Ok(None);
    };
    if gw_obj.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    let Some(orig_url) = gw_obj
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
    else {
        return Ok(None);
    };
    if ctx.is_own_gateway_url(&orig_url, "/antigravity") {
        if !points_to_hidego_gateway(&orig_url, "/antigravity", ctx.proxy_port) {
            if let Some(retargeted) = ctx.retarget_own_port(&orig_url) {
                if let Some(gw_map) = root_map.get_mut("gateway").and_then(Value::as_object_mut) {
                    gw_map.insert("url".to_string(), Value::String(retargeted));
                }
                write_json_file(path, &root)?;
            }
        }
        return Ok(None);
    }
    let (upstream_base, local_url) = normalize_provider_upstream(&orig_url, "/antigravity", &ctx.proxy_url);
    let prev_list_source = root_map
        .get("models")
        .and_then(Value::as_object)
        .and_then(|m| m.get("listSource"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let prev_keys = HashMap::from([
        (
            "file_kind".to_string(),
            Some(Value::String("antigravity_gateway".to_string())),
        ),
        ("prev_gateway_url".to_string(), Some(Value::String(orig_url.clone()))),
        (
            "prev_list_source".to_string(),
            prev_list_source.clone().map(Value::String),
        ),
    ]);
    if let Some(gw_map) = root_map.get_mut("gateway").and_then(Value::as_object_mut) {
        gw_map.insert("url".to_string(), Value::String(local_url.clone()));
    }
    if let Some(orig_src) = prev_list_source.as_deref() {
        if let Some(rest) = orig_src.strip_prefix(orig_url.trim_end_matches('/')) {
            if rest.is_empty() || rest.starts_with(['/', '?']) {
                if let Some(models_map) = root_map.get_mut("models").and_then(Value::as_object_mut) {
                    models_map.insert(
                        "listSource".to_string(),
                        Value::String(format!("{}{rest}", local_url.trim_end_matches('/'))),
                    );
                }
            }
        }
    }
    Ok(Some((
        save_json_backup(ctx, path, index, &raw, &root, prev_keys)?,
        Some(upstream_base),
    )))
}

fn restore_antigravity_gateway_file(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    restore_json_entry(entry, backup_dir, |root| {
        let root_map = root
            .as_object_mut()
            .ok_or_else(|| format!("{} 根节点不是 JSON 对象", entry.path))?;
        if let Some(prev_url) = entry.prev_str("prev_gateway_url") {
            if let Some(gw_map) = root_map.get_mut("gateway").and_then(Value::as_object_mut) {
                gw_map.insert("url".to_string(), Value::String(prev_url.to_string()));
            }
        }
        if let Some(prev_src_opt) = entry.prev_keys.get("prev_list_source") {
            if let Some(models_map) = root_map.get_mut("models").and_then(Value::as_object_mut) {
                restore_opt_key(models_map, "listSource", prev_src_opt.as_ref());
            }
        }
        Ok(())
    })
}

fn apply_zcode_provider_config_file(
    ctx: &ConnectCtx<'_>,
    path: &Path,
    index: usize,
) -> Result<Option<ProviderFileChange>, String> {
    let (raw, mut root) = read_jsonc_file(path)?;
    let Some(rules) = root
        .pointer_mut("/config/providerConfigRules/providerRules")
        .and_then(Value::as_array_mut)
    else {
        return Ok(None);
    };
    let (mut prev_keys, mut changed_ids, mut upstreams) = (HashMap::new(), Vec::new(), Vec::new());
    let mut retargeted = false;
    for rule in rules.iter_mut() {
        let Some(pid) = rule
            .get("providerId")
            .and_then(Value::as_str)
            .filter(|s| is_valid_provider_slug(s))
            .map(str::to_string)
        else {
            continue;
        };
        let Some(api_map) = rule.pointer_mut("/config/api").and_then(Value::as_object_mut) else {
            continue;
        };
        let Some(orig_url) = api_map
            .get("baseUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
        else {
            continue;
        };
        if is_local_inference_provider(&pid, &orig_url) {
            continue;
        }
        if ctx.is_own_gateway_url(&orig_url, "/zcode") {
            if !points_to_hidego_gateway(&orig_url, "/zcode", ctx.proxy_port) {
                if let Some(new_url) = ctx.retarget_own_port(&orig_url) {
                    api_map.insert("baseUrl".to_string(), Value::String(new_url));
                    retargeted = true;
                }
            }
            continue;
        }
        let pid_slug = pid.to_ascii_lowercase();
        let (upstream_base, local_url) =
            normalize_provider_upstream(&orig_url, &format!("/zcode/{pid_slug}"), &ctx.proxy_url);
        prev_keys.insert(format!("prev_{pid}"), Some(Value::String(orig_url)));
        api_map.insert("baseUrl".to_string(), Value::String(local_url));
        changed_ids.push(Value::String(pid));
        upstreams.push((pid_slug, upstream_base));
    }
    if changed_ids.is_empty() {
        if retargeted {
            write_json_file(path, &root)?;
        }
        return Ok(None);
    }
    prev_keys.insert(
        "file_kind".to_string(),
        Some(Value::String("zcode_provider_config".to_string())),
    );
    prev_keys.insert("provider_ids".to_string(), Some(Value::Array(changed_ids)));
    Ok(Some((
        save_json_backup(ctx, path, index, &raw, &root, prev_keys)?,
        upstreams,
    )))
}

fn restore_zcode_provider_config_file(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    restore_json_entry(entry, backup_dir, |root| {
        if let Some(rules) = root
            .pointer_mut("/config/providerConfigRules/providerRules")
            .and_then(Value::as_array_mut)
        {
            for rule in rules.iter_mut() {
                if let Some(pid) = rule.get("providerId").and_then(Value::as_str).map(str::to_string) {
                    if let Some(prev_url) = entry.prev_keys.get(&format!("prev_{pid}")).and_then(|v| v.as_ref()) {
                        if let Some(api_map) = rule.pointer_mut("/config/api").and_then(Value::as_object_mut) {
                            api_map.insert("baseUrl".to_string(), prev_url.clone());
                        }
                    }
                }
            }
        }
        Ok(())
    })
}

fn apply_grok_config_toml_file(
    ctx: &ConnectCtx<'_>,
    path: &Path,
    index: usize,
) -> Result<Option<(FileBackupEntry, Option<String>)>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
    let Some(active_url) = read_grok_active_base_url(&raw) else {
        return Ok(None);
    };
    if ctx.is_own_gateway_url(&active_url, "/grok-build") {
        if !points_to_hidego_gateway(&active_url, "/grok-build", ctx.proxy_port) {
            if let Some(retargeted) = ctx.retarget_own_port(&active_url) {
                let mut updated = raw.clone();
                for (name, url) in list_toml_section_base_urls(&raw, "model") {
                    if ctx.is_own_gateway_url(&url, "/grok-build") {
                        updated = set_toml_string_key(&updated, &["model", &name], "base_url", &retargeted);
                    }
                }
                write_atomic_secure(path, updated.as_bytes())
                    .map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
            }
        }
        return Ok(None);
    }
    let (upstream_base, local_url) = normalize_provider_upstream(&active_url, "/grok-build", &ctx.proxy_url);
    let target_norm = active_url.trim().trim_end_matches('/');
    let mut updated = raw.clone();
    let (mut prev_keys, mut modified_models) = (HashMap::new(), Vec::new());
    for (name, url) in list_toml_section_base_urls(&raw, "model") {
        if url.trim().trim_end_matches('/').eq_ignore_ascii_case(target_norm) {
            updated = set_toml_string_key(&updated, &["model", &name], "base_url", &local_url);
            prev_keys.insert(format!("grok_prev_{name}"), Some(Value::String(url)));
            modified_models.push(Value::String(name));
        }
    }
    if modified_models.is_empty() {
        return Ok(None);
    }
    prev_keys.insert("file_kind".to_string(), Some(Value::String("grok_toml".to_string())));
    prev_keys.insert("grok_models".to_string(), Some(Value::Array(modified_models)));
    prev_keys.insert("grok_written_url".to_string(), Some(Value::String(local_url)));
    let raw_snapshot_rel = maybe_save_snapshot(ctx.backup_dir, true, ctx.slug, index, Some(&raw))?;
    write_atomic_secure(path, updated.as_bytes()).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(Some((
        FileBackupEntry {
            path: path.to_string_lossy().into_owned(),
            had_file: true,
            raw_snapshot_rel,
            prev_keys,
            ..Default::default()
        },
        Some(upstream_base),
    )))
}

fn restore_grok_toml_file(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    let path = Path::new(&entry.path);
    if !path.exists() {
        return Ok(());
    }
    let current_raw = std::fs::read_to_string(path).unwrap_or_default();
    let models = entry.prev_array_strs("grok_models");
    let snap_path_opt = entry.snapshot_path(backup_dir);
    if let (Some(snap_path), Some(w)) = (
        snap_path_opt.as_ref().filter(|p| p.exists()),
        entry.prev_str("grok_written_url"),
    ) {
        if let Ok(snap_bytes) = std::fs::read(snap_path) {
            let mut expected = String::from_utf8_lossy(&snap_bytes).into_owned();
            for m in &models {
                expected = set_toml_string_key(&expected, &["model", m], "base_url", w);
            }
            if expected == current_raw || current_raw.is_empty() {
                write_atomic_secure(path, &snap_bytes).map_err(|e| format!("恢复 {} 失败: {e}", path.display()))?;
                let _ = std::fs::remove_file(snap_path);
                return Ok(());
            }
        }
    }
    let mut restored = current_raw;
    for m in &models {
        if let Some(prev_url) = entry.prev_str(&format!("grok_prev_{m}")) {
            restored = set_toml_string_key(&restored, &["model", m], "base_url", prev_url);
        }
    }
    write_atomic_secure(path, restored.as_bytes()).map_err(|e| format!("恢复 {} 失败: {e}", path.display()))?;
    Ok(())
}

fn apply_openkodo_opencode_file(
    ctx: &ConnectCtx<'_>,
    path: &Path,
    index: usize,
) -> Result<Option<(FileBackupEntry, Option<String>)>, String> {
    let (raw, mut root) = read_jsonc_file(path)?;
    let Some(provider_obj) = root.pointer_mut("/provider/openkodo").and_then(Value::as_object_mut) else {
        return Ok(None);
    };
    let had_options = provider_obj.get("options").is_some_and(Value::is_object);
    let Some(opts_map) = provider_obj
        .entry("options".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
    else {
        return Ok(None);
    };
    let orig_url = opts_map
        .get("baseURL")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string);
    let (upstream_base, local_url, prev_val) = match orig_url {
        Some(orig) => {
            if is_local_inference_provider("openkodo", &orig) {
                return Ok(None);
            }
            if ctx.is_own_gateway_url(&orig, "/openkodo") {
                if !points_to_hidego_gateway(&orig, "/openkodo", ctx.proxy_port) {
                    if let Some(retargeted) = ctx.retarget_own_port(&orig) {
                        opts_map.insert("baseURL".to_string(), Value::String(retargeted));
                        write_json_file(path, &root)?;
                    }
                }
                return Ok(None);
            }
            let (up, local) = normalize_provider_upstream(&orig, "/openkodo", &ctx.proxy_url);
            (Some(up), local, Some(Value::String(orig)))
        }
        None => (None, format!("{}/openkodo/v1", ctx.proxy_url), None),
    };
    opts_map.insert("baseURL".to_string(), Value::String(local_url));
    let prev_keys = HashMap::from([
        (
            "file_kind".to_string(),
            Some(Value::String("openkodo_opencode".to_string())),
        ),
        ("had_options".to_string(), Some(Value::Bool(had_options))),
        ("prev_base_url".to_string(), prev_val),
    ]);
    Ok(Some((
        save_json_backup(ctx, path, index, &raw, &root, prev_keys)?,
        upstream_base,
    )))
}

fn restore_openkodo_opencode_file(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    restore_json_entry(entry, backup_dir, |root| {
        if let Some(provider_obj) = root.pointer_mut("/provider/openkodo").and_then(Value::as_object_mut) {
            let had_options = entry.prev_bool("had_options").unwrap_or(true);
            if let Some(prev_opt) = entry.prev_keys.get("prev_base_url") {
                if let Some(opts) = provider_obj.get_mut("options").and_then(Value::as_object_mut) {
                    restore_opt_key(opts, "baseURL", prev_opt.as_ref());
                    if prev_opt.is_none() && !had_options && opts.is_empty() {
                        provider_obj.remove("options");
                    }
                }
            }
        }
        Ok(())
    })
}

fn restore_file_entry_by_kind(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    match entry.prev_str("file_kind") {
        Some("antigravity_gateway") => restore_antigravity_gateway_file(entry, backup_dir),
        Some("qoder_cli_providers") => restore_provider_map_file(entry, backup_dir, QODER_MAP_SPEC),
        Some("zcode_config") => restore_provider_map_file(entry, backup_dir, ZCODE_MAP_SPEC),
        Some("zcode_provider_config") => restore_zcode_provider_config_file(entry, backup_dir),
        Some("grok_toml") => restore_grok_toml_file(entry, backup_dir),
        Some("openkodo_opencode") => restore_openkodo_opencode_file(entry, backup_dir),
        _ => restore_vscode_settings_file(entry, backup_dir),
    }
}

fn rollback_failed_connect(
    host: &dyn HostAdapter,
    config_path: Option<&Path>,
    kind: HarnessKind,
    backup: &HarnessBackup,
) {
    let slug = harness_slug(kind);
    let backup_dir = host.backup_dir();
    match kind {
        HarnessKind::Codex => {
            if let Some(entry) = backup.files.first() {
                let _ = restore_codex_file_from_entry(entry, backup_dir.as_deref());
            }
        }
        HarnessKind::Pi => {
            if let Some(entry) = backup.files.first() {
                let _ = restore_pi_models_file(entry, backup_dir.as_deref());
            }
        }
        HarnessKind::ClaudeCode => {
            if let Some(entry) = backup.files.first() {
                let path = Path::new(&entry.path);
                if !entry.had_file {
                    let _ = std::fs::remove_file(path);
                } else if let Some(snap) = entry.snapshot_path(backup_dir.as_deref()) {
                    if let Ok(bytes) = std::fs::read(snap) {
                        let _ = write_atomic_secure(path, &bytes);
                    }
                }
            }
        }
        HarnessKind::Generic => {}
        _ => {
            for entry in &backup.files {
                let _ = restore_file_entry_by_kind(entry, backup_dir.as_deref());
            }
        }
    }
    let _ = restore_harness_env_vars(host, backup);
    if !backup.shared_env_vars.is_empty() {
        let _ = release_shared_env_vars(host, slug, &backup.shared_env_vars);
    }
    let _ = restore_config_upstream(config_path, slug, backup);
}

/// Disconnect a harness and restore its backed-up original settings/environment variable.
pub fn disconnect_harness(kind: HarnessKind) -> HarnessActionResult {
    disconnect_harness_with_config_path(kind, HideConfig::default_path())
}

pub fn disconnect_harness_with_config_path(kind: HarnessKind, config_path: Option<PathBuf>) -> HarnessActionResult {
    disconnect_harness_with_deps(&RealHostAdapter, config_path, kind)
}

pub fn disconnect_harness_with(host: &dyn HostAdapter, kind: HarnessKind) -> HarnessActionResult {
    let config_path = host
        .backup_dir()
        .and_then(|d| d.parent().map(|p| p.join("config.json")));
    disconnect_harness_with_deps(host, config_path, kind)
}

pub fn disconnect_harness_with_deps(
    host: &dyn HostAdapter,
    config_path: Option<PathBuf>,
    kind: HarnessKind,
) -> HarnessActionResult {
    let _guard = HARNESS_MUTEX.lock();
    if spec_for(kind).is_none() {
        return fail_action(kind, false, "未知工具类型");
    }
    let slug = harness_slug(kind);
    let backup_dir = host.backup_dir();
    let backup_path = backup_file_path(host, kind);
    let backup_str = backup_path.as_ref().map(|p| p.to_string_lossy().into_owned());

    let backup = match backup_path.as_deref().map(load_backup_state) {
        Some(BackupLoadState::Corrupt) => {
            scrub_hidego_artifacts_on_corrupt_backup(host, config_path.as_deref(), kind);
            if let Some(bp) = &backup_path {
                let _ = std::fs::remove_file(bp);
            }
            return HarnessActionResult {
                kind,
                ok: true,
                connected: false,
                message: format!(
                    "检测到 {} 备份文件损坏，已防御性清理 Hide-Go 代理注入并重置连接状态",
                    kind.display_name()
                ),
                changed_target: None,
                backup_path: None,
            };
        }
        Some(BackupLoadState::Missing) | None => {
            scrub_hidego_artifacts_on_corrupt_backup(host, config_path.as_deref(), kind);
            return HarnessActionResult {
                kind,
                ok: true,
                connected: false,
                message: format!("已清理 {} 的本地代理配置", kind.display_name()),
                changed_target: None,
                backup_path: None,
            };
        }
        Some(BackupLoadState::Loaded(b)) => *b,
    };

    let res = (|| -> Result<(), String> {
        match kind {
            HarnessKind::ClaudeCode => restore_claude_code_settings(host, &backup, backup_dir.as_deref())?,
            HarnessKind::Codex => {
                if let Some(entry) = backup.files.first() {
                    restore_codex_file_from_entry(entry, backup_dir.as_deref())?;
                }
            }
            HarnessKind::Pi => {
                if let Some(entry) = backup.files.first() {
                    restore_pi_models_file(entry, backup_dir.as_deref())?;
                }
            }
            HarnessKind::Generic => return Err("未知工具类型".to_string()),
            _ => {
                for entry in &backup.files {
                    restore_file_entry_by_kind(entry, backup_dir.as_deref())?;
                }
            }
        }
        restore_harness_env_vars(host, &backup)?;
        let shared = if backup.shared_env_vars.is_empty() {
            SHARED_PROXY_VARS.iter().map(|s| (*s).to_string()).collect()
        } else {
            backup.shared_env_vars.clone()
        };
        release_shared_env_vars(host, slug, &shared)?;
        restore_config_upstream(config_path.as_deref(), slug, &backup)
    })();

    if let Err(message) = res {
        return HarnessActionResult {
            kind,
            ok: false,
            connected: true,
            message,
            changed_target: None,
            backup_path: backup_str,
        };
    }
    for entry in &backup.files {
        entry.remove_snapshot(backup_dir.as_deref());
    }
    if let Some(bp) = &backup_path {
        let _ = std::fs::remove_file(bp);
    }
    HarnessActionResult {
        kind,
        ok: true,
        connected: false,
        message: format!("已断开并恢复 {} 原始配置", kind.display_name()),
        changed_target: backup.files.first().map(|f| f.path.clone()),
        backup_path: None,
    }
}

fn restore_claude_code_settings(
    host: &dyn HostAdapter,
    backup: &HarnessBackup,
    backup_dir: Option<&Path>,
) -> Result<(), String> {
    let settings_path = host
        .home_dir()
        .ok_or_else(|| "无法定位用户主目录".to_string())?
        .join(".claude/settings.json");
    let file_entry = backup.files.first();
    let had_file = file_entry.is_none_or(|f| f.had_file);

    if settings_path.exists() {
        let (_, mut root) = read_jsonc_file(&settings_path)?;
        let root_map = root
            .as_object_mut()
            .ok_or_else(|| "Claude settings.json 根节点不是 JSON 对象".to_string())?;
        let restored_snap = if had_file {
            if let Some(entry) = file_entry {
                try_restore_jsonc_snapshot(&settings_path, entry, backup_dir, |snap_map| {
                    let managed: BTreeSet<&str> = entry.prev_keys.keys().map(String::as_str).collect();
                    filtered_map(root_map, |k| k == "env") == filtered_map(snap_map, |k| k == "env")
                        && filtered_nested_map(root_map, "env", |k| managed.contains(k))
                            == filtered_nested_map(snap_map, "env", |k| managed.contains(k))
                })?
            } else {
                false
            }
        } else {
            false
        };
        if !restored_snap {
            if let Some(env_val) = root_map.get_mut("env") {
                let env_map = env_val
                    .as_object_mut()
                    .ok_or_else(|| "Claude settings.json 中的 env 字段不是对象".to_string())?;
                let prev_anthropic = file_entry
                    .and_then(|f| f.prev_str("ANTHROPIC_BASE_URL"))
                    .map(str::to_string)
                    .or_else(|| backup.prev_value.clone());
                match prev_anthropic {
                    Some(prev) => {
                        env_map.insert("ANTHROPIC_BASE_URL".to_string(), Value::String(prev));
                    }
                    None => {
                        env_map.remove("ANTHROPIC_BASE_URL");
                    }
                }
                if let Some(prev_np) = file_entry.and_then(|f| f.prev_keys.get("NO_PROXY")) {
                    match prev_np {
                        Some(v) => {
                            env_map.insert("NO_PROXY".to_string(), v.clone());
                        }
                        None => {
                            env_map.remove("NO_PROXY");
                        }
                    }
                }
                if env_map.is_empty() && !backup.had_env_object {
                    root_map.remove("env");
                }
            }
            if !had_file && root_map.is_empty() {
                return remove_file_if_empty_on_absent(&settings_path, false, true);
            }
            write_json_file(&settings_path, &root)?;
        }
    }
    Ok(())
}

fn restore_codex_file_from_entry(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    let toml_path = Path::new(&entry.path);
    if !toml_path.exists() {
        return Ok(());
    }
    let provider = entry.prev_str("toml_provider");
    let key = entry.prev_str("toml_key").unwrap_or(if provider.is_some() {
        "base_url"
    } else {
        "openai_base_url"
    });
    let section: Vec<&str> = provider.map(|p| vec!["model_providers", p]).unwrap_or_default();
    let current_raw = std::fs::read_to_string(toml_path).unwrap_or_default();

    if entry.had_file {
        if let Some(snap_path) = entry.snapshot_path(backup_dir).filter(|p| p.exists()) {
            let snap_bytes = std::fs::read(&snap_path).map_err(|e| format!("读取备份快照失败: {e}"))?;
            let snap_str = String::from_utf8_lossy(&snap_bytes);
            let untouched = entry
                .prev_str("toml_written_url")
                .is_some_and(|w| set_toml_string_key(&snap_str, &section, key, w) == current_raw);
            if untouched || current_raw.is_empty() {
                write_atomic_secure(toml_path, &snap_bytes)
                    .map_err(|e| format!("恢复 {} 失败: {e}", toml_path.display()))?;
                return Ok(());
            }
        }
    }
    let restored = match entry.prev_str("toml_prev_url") {
        Some(prev) => set_toml_string_key(&current_raw, &section, key, prev),
        None => remove_toml_key(&current_raw, &section, key),
    };
    if !entry.had_file && restored.trim().is_empty() {
        return remove_file_if_empty_on_absent(toml_path, false, true);
    }
    write_atomic_secure(toml_path, restored.as_bytes())
        .map_err(|e| format!("外科恢复 {} 失败: {e}", toml_path.display()))?;
    Ok(())
}

fn restore_pi_models_file(entry: &FileBackupEntry, backup_dir: Option<&Path>) -> Result<(), String> {
    let path = Path::new(&entry.path);
    if !path.exists() {
        return Ok(());
    }
    let (_, mut root) = read_jsonc_file(path)?;
    let root_map = root
        .as_object_mut()
        .ok_or_else(|| format!("{} 根节点不是 JSON 对象", path.display()))?;

    let mut all_managed: Vec<String> = PI_MANAGED_PROVIDERS.iter().map(|(k, _)| (*k).to_string()).collect();
    for name in entry.prev_array_strs("pi_custom_providers") {
        if !all_managed.iter().any(|e| e == &name) {
            all_managed.push(name);
        }
    }

    if entry.had_file
        && try_restore_jsonc_snapshot(path, entry, backup_dir, |snap_map| {
            let normalize = |obj: &Map<String, Value>| -> Map<String, Value> {
                let mut stripped = obj.clone();
                if let Some(provs) = stripped.get_mut("providers").and_then(Value::as_object_mut) {
                    for pk in &all_managed {
                        if let Some(pm) = provs.get_mut(pk).and_then(Value::as_object_mut) {
                            pm.remove("baseUrl");
                            if pm.is_empty() {
                                provs.remove(pk);
                            }
                        }
                    }
                    if provs.is_empty() {
                        stripped.remove("providers");
                    }
                }
                stripped
            };
            normalize(root_map) == normalize(snap_map)
        })?
    {
        return Ok(());
    }

    let had_providers = entry.prev_bool("had_providers").unwrap_or(entry.had_env_object);
    if let Some(providers_map) = root_map.get_mut("providers").and_then(Value::as_object_mut) {
        for pk in &all_managed {
            let existed_before = entry.prev_bool(&format!("had_{pk}")).unwrap_or(false);
            if let Some(p_map) = providers_map.get_mut(pk).and_then(Value::as_object_mut) {
                match entry.prev_keys.get(&format!("{pk}_baseUrl")).and_then(|v| v.as_ref()) {
                    Some(prev) => {
                        p_map.insert("baseUrl".to_string(), prev.clone());
                    }
                    None => {
                        p_map.remove("baseUrl");
                    }
                }
                if p_map.is_empty() && !existed_before {
                    providers_map.remove(pk);
                }
            }
        }
        if providers_map.is_empty() && !had_providers {
            root_map.remove("providers");
        }
    }
    if !entry.had_file && root_map.is_empty() {
        return remove_file_if_empty_on_absent(path, false, true);
    }
    write_json_file(path, &root)?;
    Ok(())
}

fn looks_like_hidego_local_url(val: &str, route_prefix: Option<&str>) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    (lower.starts_with("http://127.0.0.1:") || lower.starts_with("http://localhost:"))
        && route_prefix.is_none_or(|r| lower.contains(&r.to_ascii_lowercase()))
}

fn scrub_vscode_settings_hidego_only(path: &Path) {
    edit_json_file_best_effort(path, |val| {
        let Some(map) = val.as_object_mut() else {
            return false;
        };
        let mut changed = false;
        if map
            .get("http.proxy")
            .and_then(Value::as_str)
            .is_some_and(|u| looks_like_hidego_local_url(u, None))
        {
            for k in ["http.proxy", "http.proxySupport", "cursor.general.disableHttp2"] {
                map.remove(k);
            }
            if let Some(Value::Array(arr)) = map.get_mut("http.noProxy") {
                arr.retain(|v| {
                    !v.as_str()
                        .is_some_and(|s| VSCODE_HTTP_NO_PROXY.iter().any(|d| s.trim().eq_ignore_ascii_case(d)))
                });
                if arr.is_empty() {
                    map.remove("http.noProxy");
                }
            }
            changed = true;
        }
        if map
            .get("app.configAdvancedProxyURL")
            .and_then(Value::as_str)
            .is_some_and(|u| looks_like_hidego_local_url(u, None))
        {
            map.remove("app.configAdvancedProxyURL");
            map.remove("app.configAdvancedProxyMode");
            changed = true;
        }
        let term_key = vscode_terminal_env_key();
        if let Some(Value::Object(term_map)) = map.get_mut(term_key) {
            if term_map
                .get("HTTPS_PROXY")
                .and_then(Value::as_str)
                .is_some_and(|u| looks_like_hidego_local_url(u, None))
            {
                for k in SHARED_PROXY_VARS {
                    term_map.remove(*k);
                }
                changed = true;
            }
            if term_map.is_empty() {
                map.remove(term_key);
            }
        }
        changed
    });
}

fn remove_if_hidego(map: &mut Map<String, Value>, key: &str, route: Option<&str>) -> bool {
    if map
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|u| looks_like_hidego_local_url(u, route))
    {
        map.remove(key);
        true
    } else {
        false
    }
}

fn remove_env_if_hidego(host: &dyn HostAdapter, var: &str, route: Option<&str>) {
    if host
        .user_env_get(var)
        .as_deref()
        .is_some_and(|u| looks_like_hidego_local_url(u, route))
    {
        let _ = host.user_env_remove(var);
    }
}

fn scrub_provider_map_file(path: &Path, spec: ProviderMapSpec) {
    edit_json_file_best_effort(path, |root| {
        let mut changed = false;
        if let Some(provs) = root.get_mut(spec.root_key).and_then(Value::as_object_mut) {
            for pval in provs.values_mut() {
                let target = match spec.nested_key {
                    Some(nk) => pval.get_mut(nk).and_then(Value::as_object_mut),
                    None => pval.as_object_mut(),
                };
                if let Some(map) = target {
                    changed |= remove_if_hidego(map, spec.url_key, Some(spec.route_base));
                }
            }
        }
        changed
    });
}

fn scrub_hidego_artifacts_on_corrupt_backup(host: &dyn HostAdapter, config_path: Option<&Path>, kind: HarnessKind) {
    let slug = harness_slug(kind);
    match kind {
        HarnessKind::ClaudeCode => {
            if let Some(p) = host.home_dir().map(|h| h.join(".claude/settings.json")) {
                edit_json_file_best_effort(&p, |root| {
                    root.get_mut("env")
                        .and_then(Value::as_object_mut)
                        .is_some_and(|m| remove_if_hidego(m, "ANTHROPIC_BASE_URL", Some("/claude-code")))
                });
            }
        }
        HarnessKind::Codex => {
            if let Some(p) = host.home_dir().map(|h| h.join(".codex/config.toml")) {
                if let Ok(mut current) = std::fs::read_to_string(&p) {
                    let mut changed = false;
                    if let Some(prov) = resolve_codex_target_provider(&current) {
                        if read_toml_string_key(&current, &["model_providers", &prov], "base_url")
                            .as_deref()
                            .is_some_and(|u| looks_like_hidego_local_url(u, Some("/codex")))
                        {
                            current = remove_toml_key(&current, &["model_providers", &prov], "base_url");
                            changed = true;
                        }
                    }
                    if read_toml_string_key(&current, &[], "openai_base_url")
                        .as_deref()
                        .is_some_and(|u| looks_like_hidego_local_url(u, Some("/codex")))
                    {
                        current = remove_toml_key(&current, &[], "openai_base_url");
                        changed = true;
                    }
                    if changed {
                        let _ = write_atomic_secure(&p, current.as_bytes());
                    }
                }
            }
            remove_env_if_hidego(host, "OPENAI_BASE_URL", Some("/codex"));
            if host.user_env_get("CODEX_CA_CERTIFICATE").is_some() {
                let _ = host.user_env_remove("CODEX_CA_CERTIFICATE");
            }
        }
        HarnessKind::Antigravity => {
            antigravity_settings_candidates(host)
                .iter()
                .for_each(|p| scrub_vscode_settings_hidego_only(p));
            for gw_path in antigravity_gateway_candidates(host) {
                edit_json_file_best_effort(&gw_path, |root| {
                    let mut changed = false;
                    for (parent, key) in [("gateway", "url"), ("models", "listSource")] {
                        if let Some(m) = root.get_mut(parent).and_then(Value::as_object_mut) {
                            changed |= remove_if_hidego(m, key, Some("/antigravity"));
                        }
                    }
                    changed
                });
            }
        }
        HarnessKind::Qoder => {
            qoder_settings_candidates(host)
                .iter()
                .for_each(|p| scrub_vscode_settings_hidego_only(p));
            qoder_cli_settings_candidates(host)
                .iter()
                .for_each(|p| scrub_provider_map_file(p, QODER_MAP_SPEC));
        }
        HarnessKind::Cursor => {
            if let Some(p) = cursor_settings_path(host) {
                scrub_vscode_settings_hidego_only(&p);
            }
            remove_env_if_hidego(host, "CURSOR_LOCAL_AGENT_BASE_URL", Some("/cursor"));
        }
        HarnessKind::Zcode => {
            if host
                .user_env_get("ZCODE_HTTP_PROXY")
                .as_deref()
                .is_some_and(|u| looks_like_hidego_local_url(u, None))
            {
                for var in ["ZCODE_HTTP_PROXY", "ZCODE_NO_PROXY", "ZCODE_AGENT_CA_CERT"] {
                    let _ = host.user_env_remove(var);
                }
            }
            if let Some((cfg_path, rules_path)) = zcode_v2_config_paths(host) {
                scrub_provider_map_file(&cfg_path, ZCODE_MAP_SPEC);
                edit_json_file_best_effort(&rules_path, |root| {
                    let mut changed = false;
                    if let Some(rules) = root
                        .pointer_mut("/config/providerConfigRules/providerRules")
                        .and_then(Value::as_array_mut)
                    {
                        for api in rules
                            .iter_mut()
                            .filter_map(|r| r.pointer_mut("/config/api"))
                            .filter_map(Value::as_object_mut)
                        {
                            changed |= remove_if_hidego(api, "baseUrl", Some("/zcode"));
                        }
                    }
                    changed
                });
            }
        }
        HarnessKind::GrokBuild => {
            if let Some(p) = grok_config_toml_path(host) {
                if let Ok(mut current) = std::fs::read_to_string(&p) {
                    let mut changed = false;
                    for (name, url) in list_toml_section_base_urls(&current, "model") {
                        if looks_like_hidego_local_url(&url, Some("/grok-build")) {
                            current = remove_toml_key(&current, &["model", &name], "base_url");
                            changed = true;
                        }
                    }
                    if changed {
                        let _ = write_atomic_secure(&p, current.as_bytes());
                    }
                }
            }
            for var in [
                "GROK_XAI_API_BASE_URL",
                "GROK_CLI_CHAT_PROXY_BASE_URL",
                "GROK_CLI_BASE_URL",
            ] {
                remove_env_if_hidego(host, var, Some("/grok-build"));
            }
        }
        HarnessKind::Pi => {
            if let Some(p) = pi_models_path(host) {
                edit_json_file_best_effort(&p, |root| {
                    let mut changed = false;
                    if let Some(provs) = root.get_mut("providers").and_then(Value::as_object_mut) {
                        let keys: Vec<String> = provs.keys().cloned().collect();
                        for pk in keys {
                            if let Some(pm) = provs.get_mut(&pk).and_then(Value::as_object_mut) {
                                changed |= remove_if_hidego(pm, "baseUrl", Some("/pi"))
                                    || remove_if_hidego(pm, "baseUrl", Some("/codex"));
                                if pm.is_empty() {
                                    provs.remove(&pk);
                                }
                            }
                        }
                        if provs.is_empty() {
                            if let Some(rm) = root.as_object_mut() {
                                rm.remove("providers");
                            }
                        }
                    }
                    changed
                });
            }
        }
        HarnessKind::OpenKodo => {
            if let Some(p) = openkodo_opencode_config_path(host) {
                edit_json_file_best_effort(&p, |root| {
                    let Some(opts) = root
                        .pointer_mut("/provider/openkodo/options")
                        .and_then(Value::as_object_mut)
                    else {
                        return false;
                    };
                    if opts
                        .get("baseURL")
                        .and_then(Value::as_str)
                        .is_some_and(|u| looks_like_hidego_local_url(u, Some("/openkodo")))
                    {
                        opts.insert(
                            "baseURL".to_string(),
                            Value::String("https://api.openkodo.dev/v1".to_string()),
                        );
                        return true;
                    }
                    false
                });
            }
        }
        HarnessKind::Generic => {}
    }

    let shared: Vec<String> = SHARED_PROXY_VARS.iter().map(|s| (*s).to_string()).collect();
    let _ = release_shared_env_vars(host, slug, &shared);
    if let Some(path) = config_path.filter(|p| p.exists()) {
        let mut cfg = HideConfig::load_or_create(path);
        let prefix = format!("{slug}:");
        let scoped: Vec<String> = cfg
            .harness_upstreams
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        let mut changed = cfg.harness_upstreams.remove(slug).is_some();
        for k in scoped {
            changed |= cfg.harness_upstreams.remove(&k).is_some();
        }
        if kind == HarnessKind::Antigravity && cfg.system_proxy_chain {
            cfg.system_proxy_chain = false;
            changed = true;
        }
        if changed {
            let _ = cfg.save(path);
        }
    }
}

/// Automatically connect every installed harness that supports automatic configuration.
pub fn connect_all_detected(proxy_port: u16) -> Vec<HarnessActionResult> {
    connect_all_detected_with_config_path(proxy_port, HideConfig::default_path())
}

pub fn connect_all_detected_with_config_path(
    proxy_port: u16,
    config_path: Option<PathBuf>,
) -> Vec<HarnessActionResult> {
    connect_all_detected_with_deps(
        &RealHostAdapter,
        Arc::new(RealCaTrustAdapter),
        CaManager::default_ca_dir(),
        config_path,
        proxy_port,
    )
}

pub fn connect_all_detected_with(host: &dyn HostAdapter, proxy_port: u16) -> Vec<HarnessActionResult> {
    let ca_dir = host.backup_dir().and_then(|d| d.parent().map(|p| p.join("ca")));
    let config_path = host
        .backup_dir()
        .and_then(|d| d.parent().map(|p| p.join("config.json")));
    connect_all_detected_with_deps(host, Arc::new(RealCaTrustAdapter), ca_dir, config_path, proxy_port)
}

pub fn connect_all_detected_with_deps(
    host: &dyn HostAdapter,
    trust_adapter: Arc<dyn CaTrustAdapter>,
    ca_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    proxy_port: u16,
) -> Vec<HarnessActionResult> {
    detect_all_harness_profiles_with(host, proxy_port, &HashMap::new())
        .into_iter()
        .filter(|p| p.installed && p.auto_connect_mode != AutoConnectMode::Manual)
        .map(|p| {
            connect_harness_with_deps(
                host,
                trust_adapter.clone(),
                ca_dir.clone(),
                config_path.clone(),
                p.kind,
                proxy_port,
            )
        })
        .collect()
}

/// Restore every harness currently backed up by Hide-Go (used during uninstall).
pub fn disconnect_all_managed() -> Vec<HarnessActionResult> {
    let _ = crate::system_proxy::restore_system_proxy();
    disconnect_all_managed_with_deps(&RealHostAdapter, HideConfig::default_path())
}

pub fn disconnect_all_managed_with(host: &dyn HostAdapter) -> Vec<HarnessActionResult> {
    let config_path = host
        .backup_dir()
        .and_then(|d| d.parent().map(|p| p.join("config.json")));
    disconnect_all_managed_with_deps(host, config_path)
}

pub fn disconnect_all_managed_with_deps(
    host: &dyn HostAdapter,
    config_path: Option<PathBuf>,
) -> Vec<HarnessActionResult> {
    let Some(dir) = host.backup_dir() else {
        return Vec::new();
    };
    SPECS
        .iter()
        .filter(|s| dir.join(format!("{}.json", harness_slug(s.kind))).exists())
        .map(|s| disconnect_harness_with_deps(host, config_path.clone(), s.kind))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::MockCaTrustAdapter;
    use std::cell::RefCell;

    struct TestEnv {
        root: PathBuf,
        host: MockHost,
        ca: Arc<MockCaTrustAdapter>,
    }

    impl TestEnv {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("hide-go-test-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(&root).unwrap();
            let host = MockHost::new(&root);
            Self {
                root,
                host,
                ca: Arc::new(MockCaTrustAdapter::new()),
            }
        }
        fn path(&self, rel: &str) -> PathBuf {
            self.root.join(rel)
        }
        fn cfg_path(&self) -> PathBuf {
            self.root.join("hide-go/config.json")
        }
        fn cfg(&self) -> HideConfig {
            HideConfig::load_or_create(&self.cfg_path())
        }
        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.path(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&p, content).unwrap();
            p
        }
        fn read(&self, rel: &str) -> String {
            std::fs::read_to_string(self.path(rel)).unwrap()
        }
        fn read_json(&self, rel: &str) -> Value {
            parse_jsonc_value(&self.read(rel)).unwrap()
        }
        fn set_env(&self, k: &str, v: &str) {
            self.host.env.borrow_mut().insert(k.to_string(), v.to_string());
        }
        fn env(&self, k: &str) -> Option<String> {
            self.host.env.borrow().get(k).cloned()
        }
        fn connect(&self, kind: HarnessKind, port: u16) -> HarnessActionResult {
            connect_harness_with_deps(
                &self.host,
                self.ca.clone(),
                Some(self.root.join("hide-go/ca")),
                Some(self.cfg_path()),
                kind,
                port,
            )
        }
        fn disconnect(&self, kind: HarnessKind) -> HarnessActionResult {
            disconnect_harness_with_deps(&self.host, Some(self.cfg_path()), kind)
        }
        fn connect_ok(&self, kind: HarnessKind) {
            let r = self.connect(kind, 18787);
            assert!(r.ok && r.connected, "{kind:?}: {}", r.message);
        }
        fn disconnect_ok(&self, kind: HarnessKind) {
            let r = self.disconnect(kind);
            assert!(r.ok && !r.connected, "{kind:?}: {}", r.message);
        }
        fn upstream(&self, key: &str) -> Option<String> {
            self.cfg().harness_upstreams.get(key).cloned()
        }
        fn has_loopback(&self, target: &str) -> bool {
            self.cfg().allowed_loopback_proxy_targets.iter().any(|t| t == target)
        }
        fn json_ptr(&self, rel: &str, ptr: &str) -> Option<Value> {
            self.read_json(rel).pointer(ptr).cloned()
        }
        fn profile(&self, kind: HarnessKind, port: u16) -> HarnessProfile {
            detect_all_harness_profiles_with(&self.host, port, &HashMap::new())
                .into_iter()
                .find(|p| p.kind == kind)
                .unwrap()
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    struct MockHost {
        root: PathBuf,
        bin_dir: PathBuf,
        env: RefCell<HashMap<String, String>>,
        uninstall_entries: RefCell<Vec<UninstallEntry>>,
    }

    impl MockHost {
        fn new(dir: &Path) -> Self {
            let bin_dir = dir.join("bin");
            std::fs::create_dir_all(&bin_dir).unwrap();
            Self {
                root: dir.to_path_buf(),
                bin_dir,
                env: RefCell::new(HashMap::new()),
                uninstall_entries: RefCell::new(Vec::new()),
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
            Some(self.root.join("hide-go/harness-backups"))
        }
        fn path_dirs(&self) -> Vec<PathBuf> {
            vec![self.bin_dir.clone()]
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
            self.uninstall_entries.borrow().clone()
        }
    }

    #[test]
    fn detection_reports_uninstalled_and_inactive_without_fake_positives() {
        let env = TestEnv::new();
        let profiles = detect_all_harness_profiles_with(&env.host, 18787, &HashMap::new());
        assert!(profiles
            .iter()
            .all(|p| !p.installed && !p.configured && !p.detected_active));
    }

    #[test]
    fn windows_uninstall_registry_discovers_nonstandard_install_dirs() {
        let env = TestEnv::new();
        let exe = env.write("custom_apps/zcode/ZCode.exe", "stub");
        env.host.uninstall_entries.borrow_mut().push(UninstallEntry {
            display_name: "ZCode 3.17.1".to_string(),
            install_location: Some(exe.parent().unwrap().to_string_lossy().into_owned()),
            display_icon: Some(format!("\"{}\",0", exe.display())),
        });
        let zcode = env.profile(HarnessKind::Zcode, 18787);
        assert!(zcode.installed && zcode.install_paths.iter().any(|p| p.contains("ZCode.exe")));
    }

    #[test]
    fn claude_code_connect_adds_no_proxy_when_proxy_exists_and_restores_cleanly() {
        let env = TestEnv::new();
        env.write(
            ".claude/settings.json",
            r#"{"theme":"dark","env":{"ANTHROPIC_BASE_URL":"https://custom.example","HTTPS_PROXY":"http://127.0.0.1:18765","OTHER":"1"}}"#,
        );
        env.connect_ok(HarnessKind::ClaudeCode);
        let after = env.read_json(".claude/settings.json");
        assert_eq!(after["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:18787/claude-code");
        assert!(after["env"]["NO_PROXY"].as_str().unwrap().contains("127.0.0.1"));
        assert_eq!(env.upstream("claude-code").as_deref(), Some("https://custom.example"));
        assert!(env.profile(HarnessKind::ClaudeCode, 18787).configured);

        env.disconnect_ok(HarnessKind::ClaudeCode);
        let restored = env.read_json(".claude/settings.json");
        assert_eq!(restored["theme"], "dark");
        assert_eq!(restored["env"]["OTHER"], "1");
        assert_eq!(restored["env"]["ANTHROPIC_BASE_URL"], "https://custom.example");
        assert!(restored["env"].get("NO_PROXY").is_none());
        assert!(env.upstream("claude-code").is_none());
    }

    #[test]
    fn codex_connect_edits_active_toml_provider_preserves_comments_and_restores() {
        let env = TestEnv::new();
        let orig = "# user codex config\nmodel_provider = \"custom\"\nmodel = \"gpt-5.3-codex\"\n\n[model_providers.custom]\nname = \"custom\"\nbase_url = \"https://agentrouter.org/v1\" # keep comment\nwire_api = \"responses\"\n";
        env.write(".codex/config.toml", orig);
        env.connect_ok(HarnessKind::Codex);
        let edited = env.read(".codex/config.toml");
        assert!(edited.contains("# user codex config"));
        assert!(edited.contains("base_url = \"http://127.0.0.1:18787/codex/v1\" # keep comment"));
        assert!(edited.contains("wire_api = \"responses\""));
        assert_eq!(
            env.env("OPENAI_BASE_URL").as_deref(),
            Some("http://127.0.0.1:18787/codex/v1")
        );
        assert!(env.env("CODEX_CA_CERTIFICATE").is_none() && env.env("HTTPS_PROXY").is_none());
        assert_eq!(env.upstream("codex").as_deref(), Some("https://agentrouter.org"));
        let codex = env.profile(HarnessKind::Codex, 18787);
        assert!(codex.configured && !codex.requires_ca_trust);

        env.disconnect_ok(HarnessKind::Codex);
        assert_eq!(env.read(".codex/config.toml"), orig);
        assert!(
            env.env("OPENAI_BASE_URL").is_none()
                && env.env("CODEX_CA_CERTIFICATE").is_none()
                && env.env("HTTPS_PROXY").is_none()
        );
        assert!(env.upstream("codex").is_none());
    }

    #[test]
    fn codex_without_top_model_provider_updates_custom_provider_and_loopback_target() {
        let env = TestEnv::new();
        env.write(
            ".codex/config.toml",
            "model = \"gpt-5.4\"\nopenai_base_url = \"http://127.0.0.1:18787/codex/v1\"\n\n[model_providers.custom]\nname = \"custom\"\nbase_url = \"http://127.0.0.1:15721/v1\"\nwire_api = \"responses\"\n",
        );
        assert!(!env.profile(HarnessKind::Codex, 18787).configured);
        env.connect_ok(HarnessKind::Codex);
        let edited = env.read(".codex/config.toml");
        assert!(edited.contains("base_url = \"http://127.0.0.1:18787/codex/v1\""));
        assert!(!edited.contains("openai_base_url = \"http://127.0.0.1:18787/codex/v1\""));
        assert_eq!(env.upstream("codex").as_deref(), Some("http://127.0.0.1:15721"));
        assert!(env.has_loopback("127.0.0.1:15721"));
        assert!(env.profile(HarnessKind::Codex, 18787).configured);

        env.disconnect_ok(HarnessKind::Codex);
        assert!(env
            .read(".codex/config.toml")
            .contains("base_url = \"http://127.0.0.1:15721/v1\""));
        assert!(env.upstream("codex").is_none() && env.cfg().allowed_loopback_proxy_targets.is_empty());
    }

    #[test]
    fn claude_code_connect_and_disconnect_never_pollutes_managed_env_with_upstream_url() {
        let env = TestEnv::new();
        env.write(
            ".claude/settings.json",
            r#"{"env":{"ANTHROPIC_BASE_URL":"https://anyrouter.top","HTTPS_PROXY":"http://127.0.0.1:18765"}}"#,
        );
        env.set_env("ANTHROPIC_BASE_URL", "https://anyrouter.top");
        env.connect_ok(HarnessKind::ClaudeCode);
        assert!(env.env("ANTHROPIC_BASE_URL").is_none());
        assert_eq!(
            env.json_ptr(".claude/settings.json", "/env/ANTHROPIC_BASE_URL"),
            Some(Value::String("http://127.0.0.1:18787/claude-code".into()))
        );
        assert_eq!(env.upstream("claude-code").as_deref(), Some("https://anyrouter.top"));

        env.disconnect_ok(HarnessKind::ClaudeCode);
        assert_eq!(
            env.json_ptr(".claude/settings.json", "/env/ANTHROPIC_BASE_URL"),
            Some(Value::String("https://anyrouter.top".into()))
        );
        assert!(env.env("ANTHROPIC_BASE_URL").is_none());
    }

    #[test]
    fn cursor_and_qoder_jsonc_and_shared_env_refcounting_roundtrip() {
        let env = TestEnv::new();
        env.set_env("NO_PROXY", "corp.internal,10.0.0.0/8");
        let orig_cursor = "{\n  // User comment preserved losslessly\n  \"editor.fontSize\": 15,\n}\n";
        env.write("appdata/Cursor/User/settings.json", orig_cursor);
        env.write(
            "appdata/QoderCN/User/settings.json",
            r#"{"app.configAdvancedProxyMode":"system"}"#,
        );

        assert!(env.connect(HarnessKind::Cursor, 18787).ok);
        assert!(env.connect(HarnessKind::Qoder, 18787).ok);
        let cur_val = env.read_json("appdata/Cursor/User/settings.json");
        assert_eq!(cur_val["http.proxy"], "http://127.0.0.1:18787");
        assert_eq!(cur_val["http.proxySupport"], "override");
        assert_eq!(cur_val["cursor.general.disableHttp2"], true);
        assert!(cur_val.get("http.proxyStrictSSL").is_none());
        let qoder_val = env.read_json("appdata/QoderCN/User/settings.json");
        assert_eq!(qoder_val["app.configAdvancedProxyMode"], "manual");
        assert_eq!(qoder_val["app.configAdvancedProxyURL"], "http://127.0.0.1:18787");
        assert_eq!(qoder_val["http.proxy"], "http://127.0.0.1:18787");
        assert_eq!(
            env.env("NO_PROXY").as_deref(),
            Some("corp.internal,10.0.0.0/8,localhost,127.0.0.1,::1")
        );
        assert!(
            env.profile(HarnessKind::Cursor, 18787).configured && env.profile(HarnessKind::Qoder, 18787).configured
        );

        assert!(env.disconnect(HarnessKind::Cursor).ok);
        assert_eq!(env.read("appdata/Cursor/User/settings.json"), orig_cursor);
        assert_eq!(env.env("HTTPS_PROXY").as_deref(), Some("http://127.0.0.1:18787"));

        assert!(env.disconnect(HarnessKind::Qoder).ok);
        let qoder_rest = env.read_json("appdata/QoderCN/User/settings.json");
        assert_eq!(qoder_rest["app.configAdvancedProxyMode"], "system");
        assert!(qoder_rest.get("app.configAdvancedProxyURL").is_none());
        assert!(env.env("HTTPS_PROXY").is_none());
        assert_eq!(env.env("NO_PROXY").as_deref(), Some("corp.internal,10.0.0.0/8"));
    }

    #[test]
    fn antigravity_zcode_and_grok_connect_and_disconnect_roundtrip() {
        let env = TestEnv::new();
        env.write("appdata/Antigravity IDE/User/settings.json", "{}");
        std::fs::create_dir_all(env.path(".zcode")).unwrap();
        std::fs::create_dir_all(env.path(".grok")).unwrap();

        let ag_res = env.connect(HarnessKind::Antigravity, 18787);
        assert!(ag_res.ok && ag_res.connected, "{}", ag_res.message);
        assert!(env.cfg().system_proxy_chain);
        assert!(env.connect(HarnessKind::Zcode, 18787).ok);
        assert!(env.connect(HarnessKind::GrokBuild, 18787).ok);
        assert_eq!(env.env("ZCODE_HTTP_PROXY").as_deref(), Some("http://127.0.0.1:18787"));
        assert!(env.env("ZCODE_AGENT_CA_CERT").is_some());
        assert_eq!(
            env.env("GROK_XAI_API_BASE_URL").as_deref(),
            Some("http://127.0.0.1:18787/grok-build/v1")
        );

        let ag = env.profile(HarnessKind::Antigravity, 18787);
        assert!(ag.configured && ag.auto_connect_mode == AutoConnectMode::ConfigFile && ag.requires_ca_trust);
        assert!(
            env.profile(HarnessKind::Zcode, 18787).configured && env.profile(HarnessKind::GrokBuild, 18787).configured
        );

        disconnect_all_managed_with_deps(&env.host, Some(env.cfg_path()));
        assert!(!env.cfg().system_proxy_chain);
        assert!(
            env.env("ZCODE_HTTP_PROXY").is_none()
                && env.env("GROK_XAI_API_BASE_URL").is_none()
                && env.env("HTTPS_PROXY").is_none()
        );
        assert_eq!(env.read("appdata/Antigravity IDE/User/settings.json").trim(), "{}");
    }

    #[test]
    fn connect_all_connects_installed_tools_including_cursor() {
        let env = TestEnv::new();
        std::fs::create_dir_all(env.path(".codex")).unwrap();
        std::fs::create_dir_all(env.path(".cursor")).unwrap();
        env.set_env("OPENAI_BASE_URL", "https://relay.example/v1");

        let results = connect_all_detected_with_deps(
            &env.host,
            env.ca.clone(),
            Some(env.path("hide-go/ca")),
            Some(env.cfg_path()),
            19999,
        );
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|r| r.ok));
        assert_eq!(
            env.env("OPENAI_BASE_URL").as_deref(),
            Some("http://127.0.0.1:19999/codex/v1")
        );

        disconnect_all_managed_with_deps(&env.host, Some(env.cfg_path()));
        assert_eq!(env.env("OPENAI_BASE_URL").as_deref(), Some("https://relay.example/v1"));
        assert!(!env.path("appdata/Cursor/User/settings.json").exists());
    }

    #[test]
    fn shell_rc_managed_block_roundtrips_cleanly() {
        let env = TestEnv::new();
        env.write(".profile", "export PATH=\"$HOME/.local/bin:$PATH\"\n");
        write_shell_rc_var(&env.root, "OPENAI_BASE_URL", Some("http://127.0.0.1:18787/codex/v1")).unwrap();
        assert_eq!(
            read_shell_rc_var(&env.root, "OPENAI_BASE_URL").as_deref(),
            Some("http://127.0.0.1:18787/codex/v1")
        );
        write_shell_rc_var(&env.root, "OPENAI_BASE_URL", None).unwrap();
        assert_eq!(read_shell_rc_var(&env.root, "OPENAI_BASE_URL"), None);
        assert_eq!(env.read(".profile"), "export PATH=\"$HOME/.local/bin:$PATH\"\n");
    }

    #[test]
    fn configured_check_requires_matching_port_and_ignores_toml_comments() {
        let env = TestEnv::new();
        env.write(
            ".codex/config.toml",
            "# base_url = \"http://127.0.0.1:18787/codex/v1\"\nmodel = \"gpt-5\"\n",
        );
        env.set_env("GROK_XAI_API_BASE_URL", "http://127.0.0.1:18787/grok-build/v1");
        assert!(!env.profile(HarnessKind::Codex, 18787).configured);
        assert!(env.profile(HarnessKind::GrokBuild, 18787).configured);
        assert!(!env.profile(HarnessKind::GrokBuild, 19999).configured);
    }

    #[test]
    fn shell_rc_reader_stops_at_end_marker() {
        let env = TestEnv::new();
        env.write(
            ".profile",
            "# >>> hide-go OPENAI_BASE_URL >>>\n# empty block\n# <<< hide-go OPENAI_BASE_URL <<<\nexport OPENAI_BASE_URL=\"https://manual.example/v1\"\n",
        );
        assert_eq!(read_shell_rc_var(&env.root, "OPENAI_BASE_URL"), None);
    }

    #[test]
    fn claude_disconnect_propagates_corrupt_settings_and_keeps_backup() {
        let env = TestEnv::new();
        env.write(".claude/settings.json", "{}");
        let conn = env.connect(HarnessKind::ClaudeCode, 18787);
        assert!(conn.ok);
        let bp = PathBuf::from(conn.backup_path.unwrap());
        assert!(bp.exists());
        env.write(".claude/settings.json", "{corrupt json");
        let disc = env.disconnect(HarnessKind::ClaudeCode);
        assert!(!disc.ok && disc.connected && bp.exists());
    }

    #[test]
    fn windows_managed_env_scripts_avoid_registry_and_roundtrip_cleanly() {
        let env = TestEnv::new();
        let docs_ps = env.path("Documents/PowerShell");
        std::fs::create_dir_all(&docs_ps).unwrap();
        write_windows_managed_env_var(&env.root, "HTTPS_PROXY", Some("http://127.0.0.1:18787")).unwrap();
        write_windows_managed_env_var(&env.root, "TEST_QUOTE", Some("a'b")).unwrap();
        assert_eq!(
            read_windows_managed_env_var(&env.root, "HTTPS_PROXY").as_deref(),
            Some("http://127.0.0.1:18787")
        );
        assert_eq!(
            read_windows_managed_env_var(&env.root, "TEST_QUOTE").as_deref(),
            Some("a'b")
        );
        let ps1 = std::fs::read_to_string(managed_env_ps1_path(&env.root)).unwrap();
        assert!(
            ps1.contains("$env:HTTPS_PROXY = 'http://127.0.0.1:18787'") && ps1.contains("$env:TEST_QUOTE = 'a''b'")
        );
        assert!(managed_env_cmd_path(&env.root).exists());
        assert!(
            std::fs::read_to_string(docs_ps.join("Microsoft.PowerShell_profile.ps1"))
                .unwrap()
                .contains(WIN_MANAGED_ENV_START)
        );
        assert!(write_windows_managed_env_var(&env.root, "BAD-NAME", Some("x")).is_err());
        assert!(write_windows_managed_env_var(&env.root, "HTTPS_PROXY", Some("a\nb")).is_err());

        write_windows_managed_env_var(&env.root, "HTTPS_PROXY", None).unwrap();
        write_windows_managed_env_var(&env.root, "TEST_QUOTE", None).unwrap();
        assert!(!managed_env_ps1_path(&env.root).exists());
        assert!(!managed_env_cmd_path(&env.root).exists());
        assert!(!docs_ps.join("Microsoft.PowerShell_profile.ps1").exists());
    }

    #[test]
    fn shell_rc_single_quotes_prevent_command_injection() {
        let env = TestEnv::new();
        env.write(".profile", "");
        let payload = "http://127.0.0.1:18787/$(whoami)'test";
        write_shell_rc_var(&env.root, "HTTPS_PROXY", Some(payload)).unwrap();
        assert!(env
            .read(".profile")
            .contains("export HTTPS_PROXY='http://127.0.0.1:18787/$(whoami)'\\''test'"));
        assert_eq!(read_shell_rc_var(&env.root, "HTTPS_PROXY").as_deref(), Some(payload));
        assert!(write_shell_rc_var(&env.root, "HTTPS_PROXY", Some("bad\nline")).is_err());
    }

    #[test]
    fn claude_and_codex_chain_with_cc_switch_loopback_upstream() {
        let env = TestEnv::new();
        env.write(
            ".claude/settings.json",
            r#"{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:15721"}}"#,
        );
        env.write(
            ".codex/config.toml",
            "model_provider = \"ccswitch\"\n[model_providers.ccswitch]\nbase_url = \"http://127.0.0.1:15721/v1\"\n",
        );
        env.connect_ok(HarnessKind::ClaudeCode);
        env.connect_ok(HarnessKind::Codex);
        assert_eq!(env.upstream("claude-code").as_deref(), Some("http://127.0.0.1:15721"));
        assert_eq!(env.upstream("codex").as_deref(), Some("http://127.0.0.1:15721"));

        env.disconnect_ok(HarnessKind::ClaudeCode);
        env.disconnect_ok(HarnessKind::Codex);
        assert_eq!(
            env.json_ptr(".claude/settings.json", "/env/ANTHROPIC_BASE_URL"),
            Some(Value::String("http://127.0.0.1:15721".into()))
        );
        assert!(env
            .read(".codex/config.toml")
            .contains("base_url = \"http://127.0.0.1:15721/v1\""));
    }

    #[test]
    fn codex_disconnect_surgically_preserves_user_edits_made_while_connected() {
        let env = TestEnv::new();
        env.write(".codex/config.toml", "model_provider = \"custom\"\nmodel = \"gpt-5.3\"\n[model_providers.custom]\nbase_url = \"https://api.example/v1\"\n");
        assert!(env.connect(HarnessKind::Codex, 18787).ok);
        let during = env.read(".codex/config.toml").replace("gpt-5.3", "gpt-5.4");
        env.write(".codex/config.toml", &during);
        assert!(env.disconnect(HarnessKind::Codex).ok);
        let after = env.read(".codex/config.toml");
        assert!(after.contains("model = \"gpt-5.4\"") && after.contains("base_url = \"https://api.example/v1\""));
    }

    #[test]
    fn corrupt_backup_json_defensively_scrubs_hidego_without_bricking() {
        let env = TestEnv::new();
        env.write(".claude/settings.json", "{}");
        let conn = env.connect(HarnessKind::ClaudeCode, 18787);
        assert!(conn.ok);
        let bp = PathBuf::from(conn.backup_path.unwrap());
        std::fs::write(&bp, "{corrupted backup").unwrap();
        let disc = env.disconnect(HarnessKind::ClaudeCode);
        assert!(disc.ok && !disc.connected && !bp.exists());
        assert!(env.read_json(".claude/settings.json")["env"]
            .get("ANTHROPIC_BASE_URL")
            .is_none());
    }

    #[test]
    fn vscode_http_no_proxy_merges_and_restores_without_registry_writes() {
        let env = TestEnv::new();
        let orig_cursor = "{\n  // keep user bypass rules\n  \"http.noProxy\": [\"corp.internal\", \"localhost\"],\n  \"editor.tabSize\": 2,\n}\n";
        env.write("appdata/Cursor/User/settings.json", orig_cursor);
        env.write("appdata/Qoder/User/settings.json", r#"{"http.noProxy":["10.0.0.1"]}"#);
        env.write("appdata/QoderCN/User/settings.json", "{}");
        env.write(
            "appdata/Antigravity IDE/User/settings.json",
            r#"{"http.noProxy":["dev.internal","127.0.0.1"]}"#,
        );

        for kind in [HarnessKind::Cursor, HarnessKind::Qoder, HarnessKind::Antigravity] {
            let res = env.connect(kind, 18787);
            assert!(
                res.ok && res.connected && res.message.contains("安装并信任根证书"),
                "{}",
                res.message
            );
        }
        let ca_mgr = CaManager::load_or_create(env.path("hide-go/ca"), env.ca.clone()).unwrap();
        assert!(!ca_mgr.status().installed_in_os_store);
        assert!(env.connect(HarnessKind::Cursor, 18787).ok);

        assert_eq!(
            env.read_json("appdata/Cursor/User/settings.json")["http.noProxy"],
            serde_json::json!(["corp.internal", "localhost", "127.0.0.1", "::1", ".local"])
        );
        assert_eq!(
            env.read_json("appdata/Qoder/User/settings.json")["http.noProxy"],
            serde_json::json!(["10.0.0.1", "localhost", "127.0.0.1", "::1", ".local"])
        );
        assert_eq!(
            env.read_json("appdata/QoderCN/User/settings.json")["http.noProxy"],
            serde_json::json!(["localhost", "127.0.0.1", "::1", ".local"])
        );
        assert_eq!(
            env.read_json("appdata/Antigravity IDE/User/settings.json")["http.noProxy"],
            serde_json::json!(["dev.internal", "127.0.0.1", "localhost", "::1", ".local"])
        );

        ca_mgr.install_trust().unwrap();
        assert!(!env
            .connect(HarnessKind::Cursor, 18787)
            .message
            .contains("安装并信任根证书"));

        assert!(env.disconnect(HarnessKind::Cursor).ok);
        assert_eq!(env.read("appdata/Cursor/User/settings.json"), orig_cursor);
        assert!(env.disconnect(HarnessKind::Qoder).ok);
        assert_eq!(
            env.read_json("appdata/Qoder/User/settings.json")["http.noProxy"],
            serde_json::json!(["10.0.0.1"])
        );
        assert!(env
            .read_json("appdata/QoderCN/User/settings.json")
            .get("http.noProxy")
            .is_none());
        assert!(env.disconnect(HarnessKind::Antigravity).ok);
        assert_eq!(
            env.read_json("appdata/Antigravity IDE/User/settings.json")["http.noProxy"],
            serde_json::json!(["dev.internal", "127.0.0.1"])
        );
        assert!(!managed_env_ps1_path(&env.root).exists() && !managed_env_cmd_path(&env.root).exists());
    }

    #[test]
    fn managed_env_scripts_include_port_liveness_guard_when_proxy_port_present() {
        let env = TestEnv::new();
        std::fs::create_dir_all(env.path("Documents/PowerShell")).unwrap();
        env.write(".profile", "");
        write_windows_managed_env_var(&env.root, "HTTPS_PROXY", Some("http://127.0.0.1:18787")).unwrap();
        let ps1 = std::fs::read_to_string(managed_env_ps1_path(&env.root)).unwrap();
        assert!(
            ps1.contains("$__hgAlive")
                && ps1.contains("BeginConnect('127.0.0.1', 18787")
                && ps1.contains("$env:HTTPS_PROXY = 'http://127.0.0.1:18787'")
        );
        write_shell_rc_var(&env.root, "HTTPS_PROXY", Some("http://127.0.0.1:18787")).unwrap();
        assert!(env.read(".profile").contains("nc -z -w 1 127.0.0.1 18787"));
        assert_eq!(
            read_shell_rc_var(&env.root, "HTTPS_PROXY").as_deref(),
            Some("http://127.0.0.1:18787")
        );
    }

    #[test]
    fn pi_connect_and_disconnect_roundtrip_preserves_custom_models_and_upstream() {
        let env = TestEnv::new();
        env.write(
            ".pi/agent/models.json",
            r#"{"providers":{"anthropic":{"baseUrl":"https://relay.example.com"},"ollama":{"baseUrl":"http://localhost:11434/v1","api":"openai-completions"}}}"#,
        );
        let pi_before = env.profile(HarnessKind::Pi, 18787);
        assert!(pi_before.installed && !pi_before.configured);
        env.connect_ok(HarnessKind::Pi);
        assert!(env.profile(HarnessKind::Pi, 18787).configured);

        let updated = env.read_json(".pi/agent/models.json");
        for (pk, suffix) in PI_MANAGED_PROVIDERS {
            assert_eq!(
                updated["providers"][*pk]["baseUrl"],
                format!("http://127.0.0.1:18787{suffix}")
            );
        }
        assert_eq!(updated["providers"]["ollama"]["baseUrl"], "http://localhost:11434/v1");
        assert_eq!(env.env("HTTPS_PROXY").as_deref(), Some("http://127.0.0.1:18787"));
        assert_eq!(env.env("NODE_USE_ENV_PROXY").as_deref(), Some("1"));
        assert_eq!(
            env.upstream("pi:anthropic").as_deref(),
            Some("https://relay.example.com")
        );

        env.disconnect_ok(HarnessKind::Pi);
        let restored = env.read_json(".pi/agent/models.json");
        assert_eq!(
            restored["providers"]["anthropic"]["baseUrl"],
            "https://relay.example.com"
        );
        for pk in ["openai", "google", "deepseek", "openrouter", "xai"] {
            assert!(restored["providers"].get(pk).is_none());
        }
        assert_eq!(restored["providers"]["ollama"]["baseUrl"], "http://localhost:11434/v1");
        assert!(env.env("HTTPS_PROXY").is_none() && env.env("NODE_USE_ENV_PROXY").is_none());
        assert!(env.upstream("pi:anthropic").is_none());
    }

    #[test]
    fn codex_reserved_openai_provider_and_magpie_chatgpt_mode_chain_without_invalid_table() {
        let env1 = TestEnv::new();
        env1.write(
            ".codex/config.toml",
            "model_provider = \"openai\"\nopenai_base_url = \"http://127.0.0.1:15721/v1\"\n",
        );
        env1.connect_ok(HarnessKind::Codex);
        let ed1 = env1.read(".codex/config.toml");
        assert!(
            !ed1.contains("[model_providers.openai]")
                && ed1.contains("openai_base_url = \"http://127.0.0.1:18787/codex/v1\"")
        );
        assert_eq!(env1.upstream("codex").as_deref(), Some("http://127.0.0.1:15721"));
        env1.disconnect_ok(HarnessKind::Codex);
        assert!(env1
            .read(".codex/config.toml")
            .contains("openai_base_url = \"http://127.0.0.1:15721/v1\""));

        let env2 = TestEnv::new();
        let orig2 = "openai_base_url = \"http://127.0.0.1:3425/v1\"\n\n[model_providers.magpie]\nbase_url = \"http://127.0.0.1:3425/v1\"\n";
        env2.write(".codex/config.toml", orig2);
        env2.connect_ok(HarnessKind::Codex);
        let ed2 = env2.read(".codex/config.toml");
        assert!(ed2.contains("openai_base_url = \"http://127.0.0.1:18787/codex/v1\""));
        assert_eq!(
            read_codex_active_base_url(&ed2).as_deref(),
            Some("http://127.0.0.1:18787/codex/v1")
        );
        assert!(env2.profile(HarnessKind::Codex, 18787).configured);
        env2.disconnect_ok(HarnessKind::Codex);
        assert_eq!(env2.read(".codex/config.toml"), orig2);
    }

    #[test]
    fn pi_dynamically_chains_magpie_provider_and_preserves_ollama() {
        let env = TestEnv::new();
        env.write(
            ".pi/agent/models.json",
            r#"{"providers":{"magpie":{"baseUrl":"http://127.0.0.1:3425/v1","api":"openai-completions","apiKey":"magpie"},"ollama":{"baseUrl":"http://127.0.0.1:11434/v1","api":"openai-completions"}}}"#,
        );
        env.connect_ok(HarnessKind::Pi);
        let updated = env.read_json(".pi/agent/models.json");
        assert_eq!(
            updated["providers"]["magpie"]["baseUrl"],
            "http://127.0.0.1:18787/pi/magpie/v1"
        );
        assert_eq!(updated["providers"]["ollama"]["baseUrl"], "http://127.0.0.1:11434/v1");
        assert_eq!(env.upstream("pi:magpie").as_deref(), Some("http://127.0.0.1:3425"));
        assert!(env.has_loopback("127.0.0.1:3425"));

        env.disconnect_ok(HarnessKind::Pi);
        let restored = env.read_json(".pi/agent/models.json");
        assert_eq!(restored["providers"]["magpie"]["baseUrl"], "http://127.0.0.1:3425/v1");
        assert_eq!(restored["providers"]["ollama"]["baseUrl"], "http://127.0.0.1:11434/v1");
        assert!(env.upstream("pi:magpie").is_none() && env.cfg().allowed_loopback_proxy_targets.is_empty());
    }

    #[test]
    fn antigravity_enterprise_gateway_chains_magpie_and_restores_cleanly() {
        let env = TestEnv::new();
        env.write(
            ".gemini/config/config.json",
            r#"{"gateway":{"enabled":true,"url":"http://127.0.0.1:3425","apiKey":"magpie","wireProtocol":"openai"},"models":{"listSource":"http://127.0.0.1:3425/v1/models?format=antigravity"}}"#,
        );
        assert!(!env.profile(HarnessKind::Antigravity, 18787).configured);
        env.connect_ok(HarnessKind::Antigravity);
        let updated = env.read_json(".gemini/config/config.json");
        assert_eq!(updated["gateway"]["url"], "http://127.0.0.1:18787/antigravity");
        assert_eq!(
            updated["models"]["listSource"],
            "http://127.0.0.1:18787/antigravity/v1/models?format=antigravity"
        );
        assert_eq!(env.upstream("antigravity").as_deref(), Some("http://127.0.0.1:3425"));
        assert!(env.has_loopback("127.0.0.1:3425"));
        assert!(env.profile(HarnessKind::Antigravity, 18787).configured);

        env.disconnect_ok(HarnessKind::Antigravity);
        let restored = env.read_json(".gemini/config/config.json");
        assert_eq!(restored["gateway"]["url"], "http://127.0.0.1:3425");
        assert_eq!(
            restored["models"]["listSource"],
            "http://127.0.0.1:3425/v1/models?format=antigravity"
        );
    }

    #[test]
    fn grok_toml_qoder_cli_zcode_v2_and_cursor_local_agent_chain_and_restore() {
        let env = TestEnv::new();
        let orig_grok = "[models]\ndefault = \"magpie/anthropic/claude-opus-4.6\"\n\n[model.\"magpie/anthropic/claude-opus-4.6\"]\nbase_url = \"http://127.0.0.1:3425/v1\"\napi_key = \"magpie\"\n";
        env.write(".grok/config.toml", orig_grok);
        env.write(
            ".qoder/settings.json",
            r#"{"providers":{"magpie":{"baseUrl":"http://127.0.0.1:3425/v1","apiKey":"magpie"}}}"#,
        );
        env.write(
            ".zcode/v2/config.json",
            r#"{"provider":{"magpie":{"options":{"baseURL":"http://127.0.0.1:3425","apiKey":"magpie"}}}}"#,
        );
        env.write(".zcode/v2/provider_config.json", r#"{"schemaVersion":1,"config":{"providerConfigRules":{"providerRules":[{"providerId":"magpie","config":{"api":{"baseUrl":"http://127.0.0.1:3425"}}}]}}}"#);
        env.set_env("CURSOR_LOCAL_AGENT_BASE_URL", "http://127.0.0.1:3425/v1");

        for kind in [
            HarnessKind::GrokBuild,
            HarnessKind::Qoder,
            HarnessKind::Zcode,
            HarnessKind::Cursor,
        ] {
            env.connect_ok(kind);
        }
        assert!(env
            .read(".grok/config.toml")
            .contains("base_url = \"http://127.0.0.1:18787/grok-build/v1\""));
        assert_eq!(
            env.json_ptr(".qoder/settings.json", "/providers/magpie/baseUrl"),
            Some(Value::String("http://127.0.0.1:18787/qoder/magpie/v1".into()))
        );
        assert_eq!(
            env.json_ptr(".zcode/v2/config.json", "/provider/magpie/options/baseURL"),
            Some(Value::String("http://127.0.0.1:18787/zcode/magpie".into()))
        );
        assert_eq!(
            env.json_ptr(
                ".zcode/v2/provider_config.json",
                "/config/providerConfigRules/providerRules/0/config/api/baseUrl"
            ),
            Some(Value::String("http://127.0.0.1:18787/zcode/magpie".into()))
        );
        assert_eq!(
            env.env("CURSOR_LOCAL_AGENT_BASE_URL").as_deref(),
            Some("http://127.0.0.1:18787/cursor/v1")
        );

        for key in ["grok-build", "qoder:magpie", "zcode:magpie", "cursor"] {
            assert_eq!(env.upstream(key).as_deref(), Some("http://127.0.0.1:3425"));
        }

        disconnect_all_managed_with_deps(&env.host, Some(env.cfg_path()));
        assert_eq!(env.read(".grok/config.toml"), orig_grok);
        assert_eq!(
            env.json_ptr(".qoder/settings.json", "/providers/magpie/baseUrl"),
            Some(Value::String("http://127.0.0.1:3425/v1".into()))
        );
        assert_eq!(
            env.json_ptr(".zcode/v2/config.json", "/provider/magpie/options/baseURL"),
            Some(Value::String("http://127.0.0.1:3425".into()))
        );
        assert_eq!(
            env.json_ptr(
                ".zcode/v2/provider_config.json",
                "/config/providerConfigRules/providerRules/0/config/api/baseUrl"
            ),
            Some(Value::String("http://127.0.0.1:3425".into()))
        );
        assert_eq!(
            env.env("CURSOR_LOCAL_AGENT_BASE_URL").as_deref(),
            Some("http://127.0.0.1:3425/v1")
        );
    }

    #[test]
    fn auto_trust_ca_config_flag_controls_os_trust_on_connect() {
        let env = TestEnv::new();
        let mut cfg = HideConfig::default();
        cfg.auto_trust_ca = true;
        cfg.save(&env.cfg_path()).unwrap();
        env.connect_ok(HarnessKind::Cursor);
        let ca_mgr = CaManager::load_or_create(env.path("hide-go/ca"), env.ca.clone()).unwrap();
        assert!(ca_mgr.status().installed_in_os_store);
    }

    #[test]
    fn direct_mode_provider_switch_reconnect_updates_upstream_and_clears_on_official() {
        let env = TestEnv::new();

        // 1. Claude Code: A -> B -> Official -> Bedrock warning
        for (url, key) in [
            ("https://provider-a.example", "key-a"),
            ("https://provider-b.example", "key-b"),
        ] {
            env.write(
                ".claude/settings.json",
                &format!(r#"{{"env":{{"ANTHROPIC_BASE_URL":"{url}","ANTHROPIC_AUTH_TOKEN":"{key}"}}}}"#),
            );
            env.connect_ok(HarnessKind::ClaudeCode);
            assert_eq!(env.upstream("claude-code").as_deref(), Some(url));
        }
        env.disconnect_ok(HarnessKind::ClaudeCode);
        assert_eq!(
            env.json_ptr(".claude/settings.json", "/env/ANTHROPIC_BASE_URL"),
            Some(Value::String("https://provider-b.example".into()))
        );
        env.connect_ok(HarnessKind::ClaudeCode);
        env.write(".claude/settings.json", r#"{"env":{"ANTHROPIC_BASE_URL":""}}"#);
        env.connect_ok(HarnessKind::ClaudeCode);
        assert!(env.upstream("claude-code").is_none());
        env.write(
            ".claude/settings.json",
            r#"{"env":{"CLAUDE_CODE_USE_BEDROCK":"1","AWS_REGION":"us-east-1"}}"#,
        );
        assert!(env.connect(HarnessKind::ClaudeCode, 18787).message.contains("Bedrock"));

        // 2. Codex: A -> B -> Official -> Magpie /backend-api/codex -> Public C (prune loopback)
        for url in ["https://codex-a.example", "https://codex-b.example"] {
            env.write(
                ".codex/config.toml",
                &format!("model_provider = \"custom\"\n[model_providers.custom]\nbase_url = \"{url}/v1\"\n"),
            );
            env.connect_ok(HarnessKind::Codex);
            assert_eq!(env.upstream("codex").as_deref(), Some(url));
        }
        env.write(".codex/config.toml", "model = \"gpt-5.4\"\n");
        env.connect_ok(HarnessKind::Codex);
        assert!(env.upstream("codex").is_none());
        env.write(".codex/config.toml", "openai_base_url = \"http://127.0.0.1:3425/backend-api/codex\"\n\n[model_providers.magpie]\nbase_url = \"http://127.0.0.1:3425/v1\"\n");
        env.connect_ok(HarnessKind::Codex);
        assert!(env
            .read(".codex/config.toml")
            .contains("openai_base_url = \"http://127.0.0.1:18787/codex/backend-api/codex\""));
        assert_eq!(env.upstream("codex").as_deref(), Some("http://127.0.0.1:3425"));
        assert!(env.has_loopback("127.0.0.1:3425"));

        env.write(
            ".codex/config.toml",
            "model_provider = \"custom\"\n[model_providers.custom]\nbase_url = \"https://codex-c.example/v1\"\n",
        );
        env.connect_ok(HarnessKind::Codex);
        assert_eq!(env.upstream("codex").as_deref(), Some("https://codex-c.example"));
        assert!(!env.has_loopback("127.0.0.1:3425"));

        // 3. Antigravity & Grok Build: A -> B -> Official
        for (url, key) in [("https://agy-a.example", "k1"), ("https://agy-b.example", "k2")] {
            env.write(
                ".gemini/config/config.json",
                &format!(r#"{{"gateway":{{"enabled":true,"url":"{url}","apiKey":"{key}"}}}}"#),
            );
            env.connect_ok(HarnessKind::Antigravity);
            assert_eq!(env.upstream("antigravity").as_deref(), Some(url));
        }
        env.write(".gemini/config/config.json", "{}");
        env.connect_ok(HarnessKind::Antigravity);
        assert!(env.upstream("antigravity").is_none());

        for (p, url) in [("p1", "https://grok-a.example"), ("p2", "https://grok-b.example")] {
            env.write(
                ".grok/config.toml",
                &format!("[models]\ndefault = \"{p}\"\n[model.{p}]\nbase_url = \"{url}/v1\"\n"),
            );
            env.connect_ok(HarnessKind::GrokBuild);
            assert_eq!(env.upstream("grok-build").as_deref(), Some(url));
        }
        env.write(".grok/config.toml", "");
        env.connect_ok(HarnessKind::GrokBuild);
        assert!(env.upstream("grok-build").is_none());
    }

    #[test]
    fn openkodo_detection_connect_and_lossless_disconnect() {
        let env = TestEnv::new();
        let path = ".config/opencode/opencode.json";
        env.write(
            path,
            r#"{"provider":{"anthropic":{"options":{"baseURL":"https://api.anthropic.com"}}}}"#,
        );
        assert!(!env.profile(HarnessKind::OpenKodo, 18787).installed);

        let synthetic_key = ["ok_live_", "abcdefghijklmnop1234567890"].concat();
        env.write(
            path,
            &format!(r#"{{"provider":{{"anthropic":{{"options":{{"baseURL":"https://api.anthropic.com"}}}},"openkodo":{{"npm":"@ai-sdk/openai-compatible","name":"OpenKodo","options":{{"baseURL":"https://custom.openkodo.example/v1","apiKey":"{synthetic_key}"}}}}}}}}"#),
        );
        let before = env.profile(HarnessKind::OpenKodo, 18787);
        assert!(before.installed && !before.configured);
        env.connect_ok(HarnessKind::OpenKodo);
        assert_eq!(
            env.json_ptr(path, "/provider/openkodo/options/baseURL"),
            Some(Value::String("http://127.0.0.1:18787/openkodo/v1".into()))
        );
        assert_eq!(
            env.json_ptr(path, "/provider/anthropic/options/baseURL"),
            Some(Value::String("https://api.anthropic.com".into()))
        );
        assert_eq!(env.env("HTTPS_PROXY").as_deref(), Some("http://127.0.0.1:18787"));
        assert_eq!(
            env.upstream("openkodo").as_deref(),
            Some("https://custom.openkodo.example")
        );
        assert!(env.profile(HarnessKind::OpenKodo, 18787).configured);

        env.disconnect_ok(HarnessKind::OpenKodo);
        assert_eq!(
            env.json_ptr(path, "/provider/openkodo/options/baseURL"),
            Some(Value::String("https://custom.openkodo.example/v1".into()))
        );
        assert_eq!(
            env.json_ptr(path, "/provider/anthropic/options/baseURL"),
            Some(Value::String("https://api.anthropic.com".into()))
        );
        assert!(env.env("HTTPS_PROXY").is_none());
        assert!(env.upstream("openkodo").is_none());
    }

    #[test]
    fn reconnect_preserves_shared_env_port_retarget_and_user_added_keys() {
        let env = TestEnv::new();
        // Existing corporate proxy before connecting a single harness
        env.host.user_env_set("HTTPS_PROXY", "http://corp.proxy:8080").unwrap();
        env.write(
            ".config/opencode/opencode.json",
            r#"{"provider":{"openkodo":{"options":{"baseURL":"https://api.openkodo.dev/v1"}}}}"#,
        );
        env.connect_ok(HarnessKind::OpenKodo);
        assert_eq!(env.env("HTTPS_PROXY").as_deref(), Some("http://127.0.0.1:18787"));

        // Reconnect on a new port must preserve original HTTPS_PROXY backup and retarget baseURL
        assert!(env.connect(HarnessKind::OpenKodo, 19999).ok);
        assert_eq!(
            env.json_ptr(".config/opencode/opencode.json", "/provider/openkodo/options/baseURL"),
            Some(Value::String("http://127.0.0.1:19999/openkodo/v1".into()))
        );
        assert_eq!(env.upstream("openkodo").as_deref(), Some("https://api.openkodo.dev"));

        // Disconnect restores original corporate HTTPS_PROXY
        env.disconnect_ok(HarnessKind::OpenKodo);
        assert_eq!(env.env("HTTPS_PROXY").as_deref(), Some("http://corp.proxy:8080"));
        assert_eq!(
            env.json_ptr(".config/opencode/opencode.json", "/provider/openkodo/options/baseURL"),
            Some(Value::String("https://api.openkodo.dev/v1".into()))
        );

        // Unterminated marker block preserves trailing shell profile lines
        let profile = "export A=1\n# >>> Hide-Go >>>\nexport HTTPS_PROXY=http://127.0.0.1:18787\nexport B=2\n";
        let stripped = strip_marker_block(profile, "# >>> Hide-Go >>>", "# <<< Hide-Go <<<");
        assert!(stripped.contains("export B=2"), "{stripped}");

        // File created by connect (!had_file) preserves user-added keys on disconnect
        env.connect_ok(HarnessKind::ClaudeCode);
        let mut settings = env.read_json(".claude/settings.json");
        settings
            .as_object_mut()
            .unwrap()
            .insert("userPreference".to_string(), Value::Bool(true));
        env.write(".claude/settings.json", &serde_json::to_string(&settings).unwrap());
        env.disconnect_ok(HarnessKind::ClaudeCode);
        assert_eq!(
            env.read_json(".claude/settings.json")["userPreference"],
            Value::Bool(true)
        );
    }
}
