use crate::chrome_bridge::{daemon_bin_name, desktop_bin_name, is_reparse_or_symlink, uninstall_bin_name, ChromeHost};
#[cfg(windows)]
use crate::chrome_bridge::{hidden_command_path, windows_system_executable};
use crate::ui_host::default_webview_data_dir;
use flate2::read::GzDecoder;
use hide_core::{
    ca::{CaManager, RealCaTrustAdapter},
    config::{HideConfig, UiLanguage},
    harness::HarnessProfile,
    harness_detect::{detect_all_harness_profiles, disconnect_all_managed, HarnessActionResult},
};
use hide_launcher::shared_lib_file_name;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tar::{Archive, EntryType};

const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
const MAX_TOTAL_EXTRACTED_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupStepStatus {
    pub id: String,
    pub label: String,
    pub state: &'static str,
    pub detail: Option<String>,
}

fn step(id: &str, label: &str, state: &'static str, detail: impl Into<String>) -> SetupStepStatus {
    SetupStepStatus {
        id: id.into(),
        label: label.into(),
        state,
        detail: Some(detail.into()),
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShortcutOptions {
    pub desktop: bool,
    pub start_menu: bool,
}

impl ShortcutOptions {
    pub fn any(self) -> bool {
        self.desktop || self.start_menu
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallOptions {
    pub install_dir: Option<String>,
    #[serde(default)]
    pub create_shortcuts: bool,
    #[serde(default)]
    pub create_desktop_shortcut: Option<bool>,
    #[serde(default)]
    pub create_start_menu_shortcut: Option<bool>,
    pub add_to_path: bool,
    pub autostart_daemon: bool,
    #[serde(default)]
    pub language: Option<UiLanguage>,
}

impl InstallOptions {
    pub fn shortcut_options(&self) -> ShortcutOptions {
        ShortcutOptions {
            desktop: self.create_desktop_shortcut.unwrap_or(self.create_shortcuts),
            start_menu: self.create_start_menu_shortcut.unwrap_or(self.create_shortcuts),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallOptions {
    pub install_dir: Option<String>,
    pub remove_config: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallManifest {
    pub version: String,
    pub install_dir: String,
    pub shortcuts: Vec<String>,
    pub path_added: bool,
    pub autostart_enabled: bool,
    #[serde(default)]
    pub installed_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallOutcome {
    pub ok: bool,
    pub install_dir: String,
    pub desktop_binary: String,
    pub daemon_binary: String,
    pub uninstaller_binary: String,
    pub shortcuts_created: Vec<String>,
    pub path_updated: bool,
    pub autostart_enabled: bool,
    pub harnesses: Vec<HarnessProfile>,
    pub steps: Vec<SetupStepStatus>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallOutcome {
    pub ok: bool,
    pub removed_paths: Vec<String>,
    pub disconnected_harnesses: Vec<HarnessActionResult>,
    pub steps: Vec<SetupStepStatus>,
    pub error: Option<String>,
    #[serde(skip)]
    pub pending_cleanup_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadManifest {
    pub version: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy)]
pub struct EmbeddedPayloadArchive {
    pub bytes: &'static [u8],
    pub sha256: &'static str,
}

#[derive(Debug, Clone)]
pub struct PayloadSource {
    pub package_root: Option<PathBuf>,
    pub embedded_archive: Option<EmbeddedPayloadArchive>,
    pub require_manifest: bool,
    pub version: &'static str,
}

pub fn current_platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

pub fn home_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        env("USERPROFILE").or_else(|| env("HOME"))
    } else {
        env("HOME")
    }
}

pub fn default_install_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(home_dir)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("Hide-Go")
    }
    #[cfg(target_os = "macos")]
    {
        home_dir()
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("Applications/Hide-Go")
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home_dir().map(|h| h.join(".local/share")))
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("hide-go")
    }
}

pub fn manifest_path(install_dir: &Path) -> PathBuf {
    install_dir.join("install-manifest.json")
}
pub fn payload_manifest_path(package_root: &Path) -> PathBuf {
    package_root.join("data/payload-manifest.json")
}

fn normalize_path_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control())
}

pub fn validate_install_dir(dir: &Path) -> Result<(), String> {
    let raw = dir.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("安装目录不能为空".into());
    }
    if has_control_chars(trimmed) {
        return Err("安装目录包含非法控制字符".into());
    }
    if !dir.is_absolute() {
        return Err("安装目录必须是绝对路径".into());
    }
    if trimmed.starts_with(r"\\?\") || trimmed.starts_with(r"\\.\") {
        return Err("不支持设备或特殊前缀路径".into());
    }

    let norm = normalize_path_lexical(dir);
    if norm.parent().is_none() {
        return Err("不能将 Hide-Go 直接安装到磁盘根目录".into());
    }

    let mut blocked: Vec<PathBuf> = Vec::new();
    if let Some(home) = home_dir() {
        blocked.extend([
            home.join("Desktop"),
            home.join("Documents"),
            home.join("Downloads"),
            home,
        ]);
    }
    for key in [
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "SYSTEMROOT",
        "WINDIR",
        "TMP",
        "TEMP",
    ] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            blocked.push(PathBuf::from(val));
        }
    }
    blocked.push(std::env::temp_dir());
    blocked.extend(
        [
            "/Applications",
            "/Users",
            "/home",
            "/tmp",
            "/var",
            "/etc",
            "/usr",
            "/usr/local",
            "/bin",
            "/sbin",
            "/System",
            "/Library",
        ]
        .into_iter()
        .map(PathBuf::from),
    );

    let mut candidates = vec![norm.clone()];
    let (mut suffix, mut cur) = (Vec::new(), norm.as_path());
    while !cur.exists() {
        let Some(name) = cur.file_name() else { break };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else { break };
        cur = parent;
    }
    if cur.exists() {
        if let Ok(resolved) = std::fs::canonicalize(cur) {
            let mut resolved = strip_windows_verbatim_prefix(&resolved);
            for part in suffix.into_iter().rev() {
                resolved.push(part);
            }
            let resolved_norm = normalize_path_lexical(&resolved);
            if !same_path(&resolved_norm, &norm) {
                candidates.push(resolved_norm);
            }
        }
    }

    for candidate in &candidates {
        for b in &blocked {
            if same_path(candidate, &normalize_path_lexical(b)) {
                return Err(format!(
                    "拒绝使用系统或用户关键目录作为安装目录: {}",
                    candidate.display()
                ));
            }
        }
        #[cfg(windows)]
        for key in ["SYSTEMROOT", "WINDIR"] {
            if let Some(win_dir) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                let win_s = normalize_path_lexical(&PathBuf::from(win_dir))
                    .to_string_lossy()
                    .to_ascii_lowercase();
                let cand_s = candidate.to_string_lossy().to_ascii_lowercase();
                if cand_s == win_s || cand_s.starts_with(&format!("{win_s}\\")) {
                    return Err("不能将 Hide-Go 安装到 Windows 系统目录下".into());
                }
            }
        }
    }
    for ancestor in norm.ancestors() {
        #[cfg(target_os = "macos")]
        if matches!(ancestor.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        if ancestor.exists() && is_reparse_or_symlink(ancestor) {
            return Err(format!(
                "安装目录或其祖先路径包含符号链接或目录联接点: {}",
                ancestor.display()
            ));
        }
    }
    Ok(())
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn format_io_permission_hint(err: &std::io::Error) -> &'static str {
    if err.kind() != std::io::ErrorKind::PermissionDenied {
        return "";
    }
    if cfg!(windows) {
        " (permission denied: choose a user-writable folder such as %LOCALAPPDATA%\\Hide-Go / 目标目录无写入权限，请选择 %LOCALAPPDATA%\\Hide-Go 等用户可写目录)"
    } else {
        " (permission denied: choose a user-writable directory / 目标目录缺少写入权限，请选择用户可写目录)"
    }
}

fn ensure_safe_parent_dirs(root: &Path, parts: &[&str]) -> Result<(), String> {
    let mut cur = root.to_path_buf();
    for comp in parts {
        cur.push(comp);
        if is_reparse_or_symlink(&cur) {
            return Err(format!("目录 {} 是符号链接，拒绝写入", cur.display()));
        }
        if !cur.exists() {
            std::fs::create_dir(&cur)
                .map_err(|e| format!("创建目录 {} 失败{}: {e}", cur.display(), format_io_permission_hint(&e)))?;
        } else if !cur.is_dir() {
            return Err(format!("路径 {} 不是目录", cur.display()));
        }
    }
    Ok(())
}

fn resolve_safe_descendant(root: &Path, parts: &[&str]) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for comp in parts {
        cur.push(comp);
        if is_reparse_or_symlink(&cur) {
            return Err(format!("路径 {} 包含符号链接，拒绝访问", cur.display()));
        }
    }
    Ok(cur)
}

fn validate_relative_asset_path(rel: &str) -> Result<Vec<&str>, String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains(['\\', ':'])
        || has_control_chars(rel)
    {
        return Err(format!("安装包相对路径格式非法: {rel}"));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.iter().any(|p| matches!(*p, "" | "." | "..")) {
        return Err(format!("安装包相对路径包含越界片段: {rel}"));
    }
    Ok(parts)
}

fn atomic_write_bytes(dest: &Path, bytes: &[u8], executable: bool) -> Result<(), String> {
    if is_reparse_or_symlink(dest) {
        return Err(format!("目标路径 {} 是符号链接，拒绝写入", dest.display()));
    }
    let parent = dest
        .parent()
        .ok_or_else(|| format!("目标路径 {} 缺少父目录", dest.display()))?;
    let file_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "payload".into());
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| {
            format!(
                "创建临时文件 {} 失败{}: {e}",
                tmp.display(),
                format_io_permission_hint(&e)
            )
        })?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "写入 {} 失败{}: {e}",
            dest.display(),
            format_io_permission_hint(&e)
        ));
    }
    drop(file);
    if executable {
        if let Err(e) = set_executable(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    let mut last_err = None;
    for attempt in 0..10u32 {
        match std::fs::rename(&tmp, dest) {
            Ok(()) => {
                last_err = None;
                break;
            }
            Err(e) => {
                let retryable =
                    e.kind() == std::io::ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(5 | 32 | 33));
                last_err = Some(e);
                if !retryable || attempt == 9 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50 + u64::from(attempt) * 25));
            }
        }
    }
    if let Some(e) = last_err {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "替换目标文件 {} 失败{}: {e}",
            dest.display(),
            format_io_permission_hint(&e)
        ));
    }
    Ok(())
}

fn atomic_copy_file(src: &Path, dest: &Path, executable: bool) -> Result<(), String> {
    if is_reparse_or_symlink(src) {
        return Err(format!("源文件 {} 是符号链接，拒绝复制", src.display()));
    }
    let bytes = std::fs::read(src).map_err(|e| format!("读取 {} 失败: {e}", src.display()))?;
    atomic_write_bytes(dest, &bytes, executable)
}

#[cfg(any(target_os = "macos", not(windows), test))]
fn shell_single_quote(s: &str) -> Result<String, String> {
    if has_control_chars(s) {
        return Err("路径包含非法换行或控制字符".into());
    }
    Ok(format!("'{}'", s.replace('\'', "'\"'\"'")))
}

#[cfg(any(target_os = "macos", test))]
fn xml_escape(s: &str) -> Result<String, String> {
    if has_control_chars(s) {
        return Err("配置值包含非法控制字符".into());
    }
    Ok(s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;"))
}

#[cfg(any(all(not(windows), not(target_os = "macos")), test))]
fn desktop_entry_escape(s: &str) -> Result<String, String> {
    if has_control_chars(s) {
        return Err("桌面快捷方式路径包含非法控制字符".into());
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '$' => out.push_str(r"\$"),
            '`' => out.push_str(r"\`"),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn build_linux_desktop_entry(desktop_bin: &Path, icon_path: &Path) -> Result<String, String> {
    let exec_escaped = desktop_entry_escape(&desktop_bin.to_string_lossy())?;
    let icon_str = icon_path.to_string_lossy();
    if has_control_chars(&icon_str) {
        return Err("图标路径包含非法控制字符".into());
    }
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName=Hide-Go\nComment=AI Harness Privacy Firewall\nExec=\"{exec_escaped}\"\nIcon={icon_str}\nTerminal=false\nCategories=Development;Security;\n"
    ))
}

#[cfg(windows)]
const WINDOWS_UNINSTALL_REG_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Hide-Go";

#[cfg(windows)]
fn windows_registered_install_dir() -> Option<PathBuf> {
    use hide_core::win_reg::{RegKey, KEY_READ};
    let key = RegKey::open_hkcu(WINDOWS_UNINSTALL_REG_KEY, KEY_READ).ok()?;
    let raw = key.read_sz("InstallLocation")?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn read_manifest_if_valid(dir: &Path, require_match: bool) -> Option<InstallManifest> {
    let mp = manifest_path(dir);
    if is_reparse_or_symlink(&mp) {
        return None;
    }
    let m: InstallManifest = std::fs::read_to_string(&mp)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())?;
    if require_match && (m.install_dir.trim().is_empty() || !same_path(Path::new(&m.install_dir), dir)) {
        return None;
    }
    Some(m)
}

pub fn detect_existing_install() -> Option<InstallManifest> {
    let mut candidates = vec![default_install_dir()];
    #[cfg(windows)]
    if let Some(reg_dir) = windows_registered_install_dir() {
        if !candidates.iter().any(|c| same_path(c, &reg_dir)) {
            candidates.push(reg_dir);
        }
    }
    if let Some(parent) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        if manifest_path(&parent).is_file() && !candidates.iter().any(|c| same_path(c, &parent)) {
            candidates.push(parent);
        }
    }
    candidates
        .into_iter()
        .find_map(|dir| read_manifest_if_valid(&dir, false))
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        strip_windows_verbatim_prefix(&p)
    };
    let (na, nb) = (norm(a), norm(b));
    #[cfg(windows)]
    {
        na.to_string_lossy().eq_ignore_ascii_case(&nb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        na == nb
    }
}

pub trait SystemOps {
    fn stop_running_processes(&self);
    fn create_shortcuts(
        &self,
        install_dir: &Path,
        desktop_bin: &Path,
        uninstall_bin: &Path,
        shortcuts: ShortcutOptions,
    ) -> Result<Vec<String>, String>;
    fn register_uninstaller(
        &self,
        install_dir: &Path,
        uninstall_bin: &Path,
        icon_path: &Path,
        version: &str,
    ) -> Result<(), String>;
    fn add_to_path(&self, dir: &Path) -> Result<bool, String>;
    fn remove_from_path(&self, dir: &Path) -> Result<(), String>;
    fn set_autostart(&self, daemon_bin: &Path, enabled: bool) -> Result<(), String>;
    fn unregister_uninstaller(&self) -> Result<(), String>;
    fn remove_shortcuts(&self, manifest: &InstallManifest) -> Vec<String>;
    fn disconnect_harnesses(&self) -> Vec<HarnessActionResult>;
    fn remove_ca_trust(&self, ca_dir: &Path) -> Result<String, String>;
}

pub struct RealSystemOps {
    chrome: Arc<dyn ChromeHost>,
}
impl RealSystemOps {
    pub fn new(chrome: Arc<dyn ChromeHost>) -> Self {
        Self { chrome }
    }
}

fn installed_icon_path(install_dir: &Path, name: &str) -> PathBuf {
    let modular = install_dir.join("resources/icons").join(name);
    if modular.is_file() {
        modular
    } else {
        install_dir.join(name)
    }
}

#[cfg(target_os = "macos")]
fn macos_launch_agent_plist() -> Option<PathBuf> {
    home_dir().map(|h| h.join("Library/LaunchAgents/com.aflydream.hidego.plist"))
}

#[cfg(target_os = "macos")]
fn macos_unload_launch_agent(plist_path: &Path) {
    if !plist_path.exists() {
        return;
    }
    let uid = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    let booted_out = uid.as_deref().is_some_and(|u| {
        std::process::Command::new("/bin/launchctl")
            .args(["bootout", &format!("gui/{u}"), &plist_path.to_string_lossy()])
            .status()
            .is_ok_and(|s| s.success())
    });
    if !booted_out {
        let _ = std::process::Command::new("/bin/launchctl")
            .args(["unload", "-w", &plist_path.to_string_lossy()])
            .status();
    }
}

impl SystemOps for RealSystemOps {
    fn stop_running_processes(&self) {
        #[cfg(target_os = "macos")]
        if let Some(plist) = macos_launch_agent_plist() {
            macos_unload_launch_agent(&plist);
        }
        self.chrome.terminate_other_processes();
        let _ = hide_core::system_proxy::restore_system_proxy();
    }

    fn create_shortcuts(
        &self,
        install_dir: &Path,
        desktop_bin: &Path,
        uninstall_bin: &Path,
        shortcuts: ShortcutOptions,
    ) -> Result<Vec<String>, String> {
        if !shortcuts.any() {
            return Ok(Vec::new());
        }
        #[cfg(windows)]
        {
            let mut created = Vec::new();
            let icon = installed_icon_path(install_dir, "icon.ico");
            let zh = self.chrome.detect_system_locale() == "zh-CN";
            let (app_desc, uninst_name, uninst_desc) = if zh {
                ("Hide-Go 本地隐私网关", "卸载 Hide-Go.lnk", "卸载 Hide-Go")
            } else {
                (
                    "Hide-Go Local Privacy Gateway",
                    "Uninstall Hide-Go.lnk",
                    "Uninstall Hide-Go",
                )
            };
            if shortcuts.desktop {
                if let Some(d) = windows_desktop_dir().or_else(|| home_dir().map(|h| h.join("Desktop"))) {
                    let lnk = d.join("Hide-Go.lnk");
                    create_windows_shortcut(&lnk, desktop_bin, "", install_dir, &icon, app_desc, false)?;
                    created.push(lnk.to_string_lossy().into_owned());
                }
            }
            if shortcuts.start_menu {
                if let Some(programs) = windows_programs_dir() {
                    let menu = programs.join("Hide-Go");
                    let app_lnk = menu.join("Hide-Go.lnk");
                    create_windows_shortcut(&app_lnk, desktop_bin, "", install_dir, &icon, app_desc, false)?;
                    created.push(app_lnk.to_string_lossy().into_owned());
                    let uninst_lnk = menu.join(uninst_name);
                    create_windows_shortcut(
                        &uninst_lnk,
                        uninstall_bin,
                        "--uninstall",
                        install_dir,
                        &icon,
                        uninst_desc,
                        false,
                    )?;
                    created.push(uninst_lnk.to_string_lossy().into_owned());
                }
            }
            Ok(created)
        }
        #[cfg(target_os = "macos")]
        {
            let _ = (uninstall_bin, install_dir);
            let mut created = Vec::new();
            if let Some(home) = home_dir() {
                let app_dir = home.join("Applications/Hide-Go.app/Contents");
                let macos_dir = app_dir.join("MacOS");
                std::fs::create_dir_all(&macos_dir).map_err(|e| e.to_string())?;
                let script = format!(
                    "#!/bin/sh\nexec {} \"$@\"\n",
                    shell_single_quote(&desktop_bin.to_string_lossy())?
                );
                atomic_write_bytes(&macos_dir.join("Hide-Go"), script.as_bytes(), true)?;
                let safe_ver = xml_escape(env!("CARGO_PKG_VERSION"))?;
                let plist = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>CFBundleName</key><string>Hide-Go</string>\n<key>CFBundleIdentifier</key><string>com.aflydream.hidego</string>\n<key>CFBundleExecutable</key><string>Hide-Go</string>\n<key>CFBundleVersion</key><string>{safe_ver}</string>\n</dict></plist>\n"
                );
                atomic_write_bytes(&app_dir.join("Info.plist"), plist.as_bytes(), false)?;
                created.push(home.join("Applications/Hide-Go.app").to_string_lossy().into_owned());
            }
            Ok(created)
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            let _ = uninstall_bin;
            let mut created = Vec::new();
            if let Some(home) = home_dir() {
                let icon_target = home.join(".local/share/icons/hicolor/128x128/apps/hide-go.png");
                if let Some(p) = icon_target.parent() {
                    std::fs::create_dir_all(p).map_err(|e| format!("failed to create icon dir: {e}"))?;
                }
                atomic_copy_file(&installed_icon_path(install_dir, "icon.png"), &icon_target, false)
                    .map_err(|e| format!("failed to copy desktop icon: {e}"))?;
                created.push(icon_target.to_string_lossy().into_owned());
                let entry_body = build_linux_desktop_entry(desktop_bin, &icon_target)?;
                if shortcuts.start_menu {
                    let app_entry = home.join(".local/share/applications/hide-go.desktop");
                    if let Some(p) = app_entry.parent() {
                        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                    }
                    atomic_write_bytes(&app_entry, entry_body.as_bytes(), false)?;
                    created.push(app_entry.to_string_lossy().into_owned());
                }
                if shortcuts.desktop && home.join("Desktop").is_dir() {
                    let desktop_entry = home.join("Desktop/Hide-Go.desktop");
                    atomic_write_bytes(&desktop_entry, entry_body.as_bytes(), true)?;
                    created.push(desktop_entry.to_string_lossy().into_owned());
                }
            }
            Ok(created)
        }
    }

    fn register_uninstaller(
        &self,
        install_dir: &Path,
        uninstall_bin: &Path,
        icon_path: &Path,
        version: &str,
    ) -> Result<(), String> {
        #[cfg(windows)]
        {
            windows_register_uninstaller(install_dir, uninstall_bin, icon_path, version)
        }
        #[cfg(not(windows))]
        {
            let _ = (install_dir, uninstall_bin, icon_path, version);
            Ok(())
        }
    }

    fn add_to_path(&self, dir: &Path) -> Result<bool, String> {
        #[cfg(windows)]
        {
            let _ = dir;
            Ok(false)
        }
        #[cfg(not(windows))]
        {
            unix_update_user_path(dir, true)?;
            Ok(true)
        }
    }

    fn remove_from_path(&self, dir: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            let _ = dir;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            unix_update_user_path(dir, false)
        }
    }

    fn set_autostart(&self, daemon_bin: &Path, enabled: bool) -> Result<(), String> {
        #[cfg(windows)]
        {
            let Some(lnk) = windows_startup_dir().map(|s| s.join("Hide-Go Daemon.lnk")) else {
                return Ok(());
            };
            if enabled {
                if is_reparse_or_symlink(daemon_bin) {
                    return Err("守护进程可执行文件是符号链接，拒绝创建自启快捷方式".into());
                }
                let wd = daemon_bin.parent().unwrap_or_else(|| Path::new("."));
                let icon = installed_icon_path(wd, "icon.ico");
                let desc = if self.chrome.detect_system_locale() == "zh-CN" {
                    "Hide-Go 本地隐私网关守护进程"
                } else {
                    "Hide-Go Local Privacy Gateway Daemon"
                };
                create_windows_shortcut(&lnk, daemon_bin, "--background", wd, &icon, desc, true)?;
            } else if lnk.exists() && !is_reparse_or_symlink(&lnk) {
                std::fs::remove_file(&lnk).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            let Some(plist_path) = macos_launch_agent_plist() else {
                return Ok(());
            };
            if enabled {
                if let Some(p) = plist_path.parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                let escaped = xml_escape(&daemon_bin.to_string_lossy())?;
                let plist = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>com.aflydream.hidego</string>\n<key>ProgramArguments</key><array><string>{escaped}</string></array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n</dict></plist>\n"
                );
                atomic_write_bytes(&plist_path, plist.as_bytes(), false)?;
            } else if plist_path.exists() && !is_reparse_or_symlink(&plist_path) {
                macos_unload_launch_agent(&plist_path);
                std::fs::remove_file(&plist_path).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            let Some(home) = home_dir() else {
                return Ok(());
            };
            let file = home.join(".config/autostart/hide-go-daemon.desktop");
            if enabled {
                if let Some(p) = file.parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                let body = format!(
                    "[Desktop Entry]\nType=Application\nName=Hide-Go Daemon\nExec=\"{}\"\nX-GNOME-Autostart-enabled=true\n",
                    desktop_entry_escape(&daemon_bin.to_string_lossy())?
                );
                atomic_write_bytes(&file, body.as_bytes(), false)?;
            } else if file.exists() && !is_reparse_or_symlink(&file) {
                std::fs::remove_file(&file).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }

    fn unregister_uninstaller(&self) -> Result<(), String> {
        #[cfg(windows)]
        {
            hide_core::win_reg::delete_hkcu_tree(WINDOWS_UNINSTALL_REG_KEY)
                .map_err(|e| format!("清理系统卸载注册表项失败: {e}"))
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }

    fn remove_shortcuts(&self, manifest: &InstallManifest) -> Vec<String> {
        let mut removed = Vec::new();
        for item in &manifest.shortcuts {
            let p = PathBuf::from(item);
            if is_reparse_or_symlink(&p) || !is_allowed_shortcut_path(&p) {
                continue;
            }
            #[cfg(target_os = "macos")]
            if p.is_dir() && p.file_name().is_some_and(|n| n == "Hide-Go.app") {
                if std::fs::remove_dir_all(&p).is_ok() {
                    removed.push(item.clone());
                }
                continue;
            }
            if p.is_file() && std::fs::remove_file(&p).is_ok() {
                removed.push(item.clone());
                if let Some(parent) = p.parent() {
                    if !is_reparse_or_symlink(parent)
                        && parent.file_name().is_some_and(|n| n == "Hide-Go")
                        && std::fs::read_dir(parent).is_ok_and(|mut d| d.next().is_none())
                    {
                        let _ = std::fs::remove_dir(parent);
                    }
                }
            }
        }
        removed
    }

    fn disconnect_harnesses(&self) -> Vec<HarnessActionResult> {
        disconnect_all_managed()
    }

    fn remove_ca_trust(&self, ca_dir: &Path) -> Result<String, String> {
        if ca_dir.join("hide-go-ca.crt").is_file() && ca_dir.join("hide-go-ca.key").is_file() {
            let mgr = CaManager::load_or_create(ca_dir.to_path_buf(), Arc::new(RealCaTrustAdapter))?;
            if mgr.status().installed_in_os_store {
                return Ok(mgr.remove_trust()?.os_trust_detail);
            }
        }
        Ok("无需移除系统根证书".to_string())
    }
}

fn is_allowed_shortcut_path(p: &Path) -> bool {
    if !p.is_absolute() || has_control_chars(&p.to_string_lossy()) {
        return false;
    }
    let norm = normalize_path_lexical(p);
    #[cfg(windows)]
    {
        if !norm
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
        {
            return false;
        }
        let matches_desktop = windows_desktop_dir()
            .or_else(|| home_dir().map(|h| h.join("Desktop")))
            .is_some_and(|d| same_path(&norm, &normalize_path_lexical(&d.join("Hide-Go.lnk"))));
        let matches_startup = windows_startup_dir()
            .is_some_and(|s| same_path(&norm, &normalize_path_lexical(&s.join("Hide-Go Daemon.lnk"))));
        let matches_programs = windows_programs_dir().is_some_and(|pr| {
            norm.parent()
                .is_some_and(|par| same_path(par, &normalize_path_lexical(&pr.join("Hide-Go"))))
        });
        matches_desktop || matches_startup || matches_programs
    }
    #[cfg(target_os = "macos")]
    {
        home_dir().is_some_and(|h| same_path(&norm, &normalize_path_lexical(&h.join("Applications/Hide-Go.app"))))
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        home_dir().is_some_and(|h| {
            [
                ".local/share/applications/hide-go.desktop",
                "Desktop/Hide-Go.desktop",
                ".local/share/icons/hicolor/128x128/apps/hide-go.png",
                ".config/autostart/hide-go-daemon.desktop",
            ]
            .iter()
            .any(|rel| same_path(&norm, &normalize_path_lexical(&h.join(rel))))
        })
    }
}

#[cfg(windows)]
fn dir_total_size_bytes(dir: &Path, depth: usize) -> u64 {
    if depth > 8 || is_reparse_or_symlink(dir) {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    entries.flatten().fold(0u64, |total, entry| {
        let p = entry.path();
        if is_reparse_or_symlink(&p) {
            return total;
        }
        match entry.metadata() {
            Ok(m) if m.is_file() => total.saturating_add(m.len()),
            Ok(m) if m.is_dir() => total.saturating_add(dir_total_size_bytes(&p, depth + 1)),
            _ => total,
        }
    })
}

#[cfg(windows)]
fn windows_register_uninstaller(
    install_dir: &Path,
    uninstall_bin: &Path,
    icon_path: &Path,
    version: &str,
) -> Result<(), String> {
    use hide_core::win_reg::{RegKey, KEY_WRITE};
    let key = RegKey::create_hkcu(WINDOWS_UNINSTALL_REG_KEY, KEY_WRITE)
        .map_err(|e| format!("注册系统卸载项失败: win32 error {e}"))?;
    let display_icon = if icon_path.is_file() {
        format!("{},0", icon_path.display())
    } else {
        format!("{},0", install_dir.join(desktop_bin_name()).display())
    };
    let install_loc = install_dir.to_string_lossy().into_owned();
    let uninstall_cmd = format!("\"{}\" --uninstall", uninstall_bin.display());
    let quiet_cmd = format!("\"{}\" --uninstall --silent", uninstall_bin.display());
    let estimated_kb = (dir_total_size_bytes(install_dir, 0) / 1024).clamp(1, u32::MAX as u64) as u32;
    for (name, val) in [
        ("DisplayName", "Hide-Go"),
        ("DisplayVersion", version),
        ("Publisher", "Hide-Go"),
        ("InstallLocation", install_loc.as_str()),
        ("DisplayIcon", display_icon.as_str()),
        ("UninstallString", uninstall_cmd.as_str()),
        ("QuietUninstallString", quiet_cmd.as_str()),
    ] {
        key.write_sz(name, Some(val))
            .map_err(|e| format!("写入卸载注册表值 {name} 失败: {e}"))?;
    }
    for (name, val) in [("NoModify", 1), ("NoRepair", 1), ("EstimatedSize", estimated_kb)] {
        key.write_dword(name, val)
            .map_err(|e| format!("写入卸载注册表值 {name} 失败: {e}"))?;
    }
    Ok(())
}

#[cfg(windows)]
fn create_windows_shortcut(
    lnk_path: &Path,
    target: &Path,
    args: &str,
    working_dir: &Path,
    icon_path: &Path,
    description: &str,
    minimized: bool,
) -> Result<(), String> {
    use windows::core::{Interface, HSTRING};
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

    if is_reparse_or_symlink(lnk_path) {
        return Err(format!("快捷方式路径 {} 是符号链接，拒绝覆盖", lnk_path.display()));
    }
    if let Some(parent) = lnk_path.parent() {
        if parent.exists() && is_reparse_or_symlink(parent) {
            return Err(format!("快捷方式目录 {} 是符号链接，拒绝写入", parent.display()));
        }
        std::fs::create_dir_all(parent).map_err(|e| format!("failed to create shortcut folder: {e}"))?;
    }
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    if hr.is_err() && hr != RPC_E_CHANGED_MODE {
        return Err(format!("COM 初始化失败: {}", windows::core::Error::from(hr)));
    }
    let _com_guard = ComGuard(hr.is_ok());
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("创建 ShellLink 对象失败: {e}"))?;
        link.SetPath(&HSTRING::from(target.as_os_str()))
            .map_err(|e| format!("设置快捷方式目标失败: {e}"))?;
        if !args.is_empty() {
            link.SetArguments(&HSTRING::from(args))
                .map_err(|e| format!("设置快捷方式参数失败: {e}"))?;
        }
        link.SetWorkingDirectory(&HSTRING::from(working_dir.as_os_str()))
            .map_err(|e| format!("设置快捷方式工作目录失败: {e}"))?;
        let icon_src = if icon_path.is_file() { icon_path } else { target };
        link.SetIconLocation(&HSTRING::from(icon_src.as_os_str()), 0)
            .map_err(|e| format!("设置快捷方式图标失败: {e}"))?;
        link.SetDescription(&HSTRING::from(description))
            .map_err(|e| format!("设置快捷方式描述失败: {e}"))?;
        if minimized {
            link.SetShowCmd(windows::Win32::UI::WindowsAndMessaging::SHOW_WINDOW_CMD(7))
                .map_err(|e| format!("设置快捷方式窗口模式失败: {e}"))?;
        }
        let persist: IPersistFile = link.cast().map_err(|e| format!("查询 IPersistFile 接口失败: {e}"))?;
        persist
            .Save(&HSTRING::from(lnk_path.as_os_str()), true)
            .map_err(|e| format!("保存快捷方式 {} 失败: {e}", lnk_path.display()))?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_known_folder(folder_id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KNOWN_FOLDER_FLAG};
    unsafe {
        let pwstr = SHGetKnownFolderPath(folder_id, KNOWN_FOLDER_FLAG(0), None).ok()?;
        let path = pwstr.to_string().ok().filter(|s| !s.is_empty()).map(PathBuf::from);
        CoTaskMemFree(Some(pwstr.0 as *const _));
        path
    }
}

#[cfg(windows)]
fn windows_desktop_dir() -> Option<PathBuf> {
    windows_known_folder(&windows::Win32::UI::Shell::FOLDERID_Desktop)
}

#[cfg(windows)]
fn windows_programs_dir() -> Option<PathBuf> {
    windows_known_folder(&windows::Win32::UI::Shell::FOLDERID_Programs).or_else(|| {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs"))
    })
}

#[cfg(windows)]
fn windows_startup_dir() -> Option<PathBuf> {
    windows_known_folder(&windows::Win32::UI::Shell::FOLDERID_Startup)
        .or_else(|| windows_programs_dir().map(|p| p.join("Startup")))
}

#[cfg(not(windows))]
fn unix_update_user_path(dir: &Path, add: bool) -> Result<(), String> {
    let Some(home) = home_dir() else {
        return Ok(());
    };
    let quoted_dir = add.then(|| shell_single_quote(&dir.to_string_lossy())).transpose()?;
    let (start, end) = ("# >>> hide-go PATH >>>", "# <<< hide-go PATH <<<");
    let existing_files: Vec<PathBuf> = [".zshrc", ".bashrc", ".profile"]
        .iter()
        .map(|f| home.join(f))
        .filter(|p| p.exists() && !is_reparse_or_symlink(p))
        .collect();
    let targets = if existing_files.is_empty() {
        if add {
            vec![home.join(".profile")]
        } else {
            Vec::new()
        }
    } else {
        existing_files
    };
    for path in targets {
        if is_reparse_or_symlink(&path) {
            continue;
        }
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        let (mut kept, mut pending, mut skipping) = (Vec::new(), Vec::new(), false);
        for line in existing.lines() {
            if !skipping && line.trim() == start {
                skipping = true;
                pending.push(line);
                continue;
            }
            if skipping {
                if line.trim() == end {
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
        let mut next = kept.join("\n");
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        if let Some(quoted) = &quoted_dir {
            next.push_str(&format!("{start}\nexport PATH={quoted}:\"$PATH\"\n{end}\n"));
        }
        if next == existing {
            continue;
        }
        atomic_write_bytes(&path, next.as_bytes(), false)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    !is_reparse_or_symlink(path) && path.is_file()
}

fn has_required_package_files(root: &Path) -> bool {
    root.is_dir()
        && !is_reparse_or_symlink(root)
        && is_regular_non_symlink_file(&root.join(shared_lib_file_name("hide_engine")))
        && is_regular_non_symlink_file(&root.join(shared_lib_file_name("hide_chrome")))
        && is_regular_non_symlink_file(&root.join("data/app.tar.gz"))
}

pub fn discover_package_root(exe_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = exe_dir {
        candidates.push(dir.to_path_buf());
        #[cfg(target_os = "macos")]
        candidates.push(dir.join("../Resources"));
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        candidates.push(dir);
    }
    candidates.into_iter().find(|dir| has_required_package_files(dir))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn load_payload_manifest(package_root: &Path, required: bool) -> Result<Option<PayloadManifest>, String> {
    let mf = payload_manifest_path(package_root);
    if is_reparse_or_symlink(&mf) {
        return Err(format!("安装清单 {} 是符号链接，拒绝读取", mf.display()));
    }
    if !mf.is_file() {
        return if required {
            Err(format!("安装包缺少校验清单 {}，请重新完整解压", mf.display()))
        } else {
            Ok(None)
        };
    }
    let raw = std::fs::read_to_string(&mf).map_err(|e| format!("读取安装包校验清单 {} 失败: {e}", mf.display()))?;
    serde_json::from_str::<PayloadManifest>(raw.trim_start_matches('\u{feff}'))
        .map(Some)
        .map_err(|e| format!("解析安装包校验清单 {} 失败: {e}", mf.display()))
}

pub fn has_install_payload(source: &PayloadSource) -> bool {
    if let Some(emb) = source.embedded_archive {
        return !emb.bytes.is_empty() && !emb.sha256.trim().is_empty();
    }
    let Some(root) = source.package_root.as_deref().filter(|r| has_required_package_files(r)) else {
        return false;
    };
    match load_payload_manifest(root, source.require_manifest) {
        Ok(Some(m)) => [
            shared_lib_file_name("hide_engine"),
            shared_lib_file_name("hide_chrome"),
            "data/app.tar.gz".into(),
        ]
        .iter()
        .all(|k| m.files.contains_key(k)),
        Ok(None) => true,
        Err(_) => false,
    }
}

fn is_allowed_package_copy_rel(rel: &str, engine_lib: &str, chrome_lib: &str) -> bool {
    rel == engine_lib
        || rel == chrome_lib
        || rel.starts_with("resources/setup/")
        || rel.starts_with("resources/locales/")
        || rel.starts_with("resources/icons/")
}

fn is_allowed_archive_entry_rel(
    rel: &str,
    desktop_bin: &str,
    daemon_bin: &str,
    engine_lib: &str,
    chrome_lib: &str,
) -> bool {
    rel == desktop_bin
        || rel == daemon_bin
        || rel == engine_lib
        || rel == chrome_lib
        || matches!(
            rel,
            "resources" | "resources/ui" | "resources/locales" | "resources/icons"
        )
        || rel.starts_with("resources/ui/")
        || rel.starts_with("resources/locales/")
        || rel.starts_with("resources/icons/")
}

fn collect_dev_copy_files(root: &Path, sub: &str, out: &mut Vec<String>) -> Result<(), String> {
    let dir = root.join(sub);
    if !dir.is_dir() || is_reparse_or_symlink(&dir) {
        return Ok(());
    }
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("读取目录 {} 失败: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("遍历目录项失败: {e}"))?.path();
        if is_reparse_or_symlink(&path) {
            return Err(format!("拒绝读取符号链接文件: {}", path.display()));
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let rel = format!("{sub}/{name}");
        if path.is_dir() {
            collect_dev_copy_files(root, &rel, out)?;
        } else if path.is_file() {
            out.push(rel);
        }
    }
    Ok(())
}

struct StagedFile {
    rel: String,
    bytes: Vec<u8>,
    executable: bool,
}

fn extract_app_tar_gz(archive_bytes: &[u8], require_runtime_libs: bool) -> Result<Vec<StagedFile>, String> {
    if archive_bytes.len() > MAX_ARCHIVE_BYTES {
        return Err("安装包数据归档超出安全体积上限".into());
    }
    let (desktop_bin, daemon_bin) = (desktop_bin_name(), daemon_bin_name());
    let (engine_lib, chrome_lib) = (shared_lib_file_name("hide_engine"), shared_lib_file_name("hide_chrome"));
    let mut archive = Archive::new(GzDecoder::new(archive_bytes));
    let entries = archive.entries().map_err(|e| format!("解析安装包数据归档失败: {e}"))?;

    let (mut staged, mut total_bytes) = (Vec::new(), 0usize);
    let (mut saw_desktop, mut saw_daemon, mut saw_ui, mut saw_engine, mut saw_chrome) =
        (false, false, false, false, false);

    for entry in entries {
        let mut entry = entry.map_err(|e| format!("读取安装包归档条目失败: {e}"))?;
        let etype = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| format!("归档路径无效: {e}"))?
            .to_string_lossy()
            .replace('\\', "/");
        if etype == EntryType::Directory {
            let trimmed = raw_path.strip_prefix("./").unwrap_or(&raw_path).trim_end_matches('/');
            if trimmed.is_empty() || trimmed == "." {
                continue;
            }
            validate_relative_asset_path(trimmed)?;
            if !is_allowed_archive_entry_rel(trimmed, desktop_bin, daemon_bin, &engine_lib, &chrome_lib) {
                return Err(format!("安装包归档包含未授权目录: {trimmed}"));
            }
            continue;
        }
        if etype != EntryType::Regular {
            return Err("安装包归档包含不支持的符号链接或特殊条目".into());
        }
        let rel = raw_path.strip_prefix("./").unwrap_or(&raw_path);
        validate_relative_asset_path(rel)?;
        if !is_allowed_archive_entry_rel(rel, desktop_bin, daemon_bin, &engine_lib, &chrome_lib) {
            return Err(format!("安装包归档包含未授权文件路径: {rel}"));
        }
        let declared = entry.header().size().unwrap_or(0) as usize;
        if declared > MAX_TOTAL_EXTRACTED_BYTES {
            return Err(format!("归档文件 {rel} 超出安全体积上限"));
        }

        let mut buf = Vec::with_capacity(declared.min(16 * 1024 * 1024));
        (&mut entry)
            .take((MAX_TOTAL_EXTRACTED_BYTES - total_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("解压归档文件 {rel} 失败: {e}"))?;
        total_bytes = total_bytes
            .checked_add(buf.len())
            .filter(|&sum| sum <= MAX_TOTAL_EXTRACTED_BYTES)
            .ok_or_else(|| "解压总体积超出安全上限".to_string())?;

        saw_desktop |= rel == desktop_bin;
        saw_daemon |= rel == daemon_bin;
        saw_engine |= rel == engine_lib;
        saw_chrome |= rel == chrome_lib;
        saw_ui |= rel == "resources/ui/index.html";
        let executable = rel == desktop_bin || rel == daemon_bin || rel == engine_lib || rel == chrome_lib;
        staged.push(StagedFile {
            rel: rel.to_string(),
            bytes: buf,
            executable,
        });
    }
    if !saw_desktop || !saw_daemon || !saw_ui || (require_runtime_libs && (!saw_engine || !saw_chrome)) {
        return Err("安装包归档缺少必需的主程序、运行库或 UI 资源".into());
    }
    Ok(staged)
}

fn prepare_embedded_install_files(emb: EmbeddedPayloadArchive) -> Result<Vec<StagedFile>, String> {
    if emb.bytes.is_empty() || emb.sha256.trim().is_empty() {
        return Err("安装程序内置数据无效".into());
    }
    if !sha256_hex(emb.bytes).eq_ignore_ascii_case(emb.sha256.trim()) {
        return Err("安装程序内置归档 SHA-256 校验失败（安装包可能损坏或被篡改）".into());
    }
    extract_app_tar_gz(emb.bytes, true)
}

fn prepare_install_files(package_root: &Path, require_manifest: bool) -> Result<Vec<StagedFile>, String> {
    let manifest = load_payload_manifest(package_root, require_manifest)?;
    let (engine_lib, chrome_lib, archive_rel) = (
        shared_lib_file_name("hide_engine"),
        shared_lib_file_name("hide_chrome"),
        "data/app.tar.gz",
    );
    let (mut staged, mut archive_bytes_opt) = (Vec::new(), None);

    if let Some(m) = manifest.as_ref() {
        for req in [engine_lib.as_str(), chrome_lib.as_str(), archive_rel] {
            if !m.files.contains_key(req) {
                return Err(format!("校验清单缺少必需条目 {req}"));
            }
        }
        for (rel, expected_sha) in &m.files {
            let parts = validate_relative_asset_path(rel)?;
            if rel != archive_rel && !is_allowed_package_copy_rel(rel, &engine_lib, &chrome_lib) {
                return Err(format!("校验清单包含未授权安装路径: {rel}"));
            }
            let src = resolve_safe_descendant(package_root, &parts)?;
            if !src.is_file() {
                return Err(format!("安装包缺少必需文件: {}", src.display()));
            }
            let bytes = std::fs::read(&src).map_err(|e| format!("读取安装文件 {rel} 失败: {e}"))?;
            if !sha256_hex(&bytes).eq_ignore_ascii_case(expected_sha.trim()) {
                return Err(format!("文件 {rel} SHA-256 校验失败（文件可能损坏或被篡改）"));
            }
            if rel == archive_rel {
                archive_bytes_opt = Some(bytes);
            } else {
                staged.push(StagedFile {
                    rel: rel.clone(),
                    bytes,
                    executable: rel == &engine_lib || rel == &chrome_lib,
                });
            }
        }
    } else {
        for rel in [&engine_lib, &chrome_lib] {
            let parts = validate_relative_asset_path(rel)?;
            let src = resolve_safe_descendant(package_root, &parts)?;
            if !src.is_file() {
                return Err(format!("安装包缺少必需组件: {}", src.display()));
            }
            let bytes = std::fs::read(&src).map_err(|e| format!("读取安装文件 {rel} 失败: {e}"))?;
            staged.push(StagedFile {
                rel: rel.clone(),
                bytes,
                executable: true,
            });
        }
        for sub in ["resources/setup", "resources/locales", "resources/icons"] {
            let mut rels = Vec::new();
            collect_dev_copy_files(package_root, sub, &mut rels)?;
            for rel in rels {
                let parts = validate_relative_asset_path(&rel)?;
                let src = resolve_safe_descendant(package_root, &parts)?;
                let bytes = std::fs::read(&src).map_err(|e| format!("读取资源文件 {rel} 失败: {e}"))?;
                staged.push(StagedFile {
                    rel,
                    bytes,
                    executable: false,
                });
            }
        }
        let archive_path = resolve_safe_descendant(package_root, &["data", "app.tar.gz"])?;
        archive_bytes_opt =
            Some(std::fs::read(&archive_path).map_err(|e| format!("读取 {} 失败: {e}", archive_path.display()))?);
    }

    let archive_bytes = archive_bytes_opt.ok_or_else(|| "缺少安装数据归档".to_string())?;
    staged.extend(extract_app_tar_gz(&archive_bytes, false)?);
    Ok(staged)
}

fn load_existing_config(config_path: Option<&Path>) -> Option<HideConfig> {
    config_path
        .filter(|p| p.is_file())
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
}

pub fn configured_proxy_port(config_path: Option<&Path>) -> u16 {
    load_existing_config(config_path)
        .map(|c| c.proxy_port)
        .unwrap_or_else(|| HideConfig::default().proxy_port)
}

pub fn configured_language(config_path: Option<&Path>) -> UiLanguage {
    load_existing_config(config_path)
        .map(|c| c.language)
        .unwrap_or_default()
}

pub fn perform_install(opts: &InstallOptions, payloads: &PayloadSource, chrome: Arc<dyn ChromeHost>) -> InstallOutcome {
    perform_install_with(
        opts,
        payloads,
        &RealSystemOps::new(chrome),
        HideConfig::default_path().as_deref(),
    )
}

pub fn perform_install_with(
    opts: &InstallOptions,
    payloads: &PayloadSource,
    sys: &dyn SystemOps,
    config_path: Option<&Path>,
) -> InstallOutcome {
    let install_dir = opts
        .install_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_install_dir);
    let mut steps = Vec::new();
    let (desktop_dest, daemon_dest, uninstall_dest) = (
        install_dir.join(desktop_bin_name()),
        install_dir.join(daemon_bin_name()),
        install_dir.join(uninstall_bin_name()),
    );
    let fail = |mut steps: Vec<SetupStepStatus>, id: &str, label: &str, detail: String, err: String| {
        steps.push(step(id, label, "error", detail));
        InstallOutcome {
            ok: false,
            install_dir: install_dir.to_string_lossy().into_owned(),
            desktop_binary: desktop_dest.to_string_lossy().into_owned(),
            daemon_binary: daemon_dest.to_string_lossy().into_owned(),
            uninstaller_binary: uninstall_dest.to_string_lossy().into_owned(),
            shortcuts_created: Vec::new(),
            path_updated: false,
            autostart_enabled: false,
            harnesses: Vec::new(),
            steps,
            error: Some(err),
        }
    };

    if let Err(e) = validate_install_dir(&install_dir) {
        return fail(steps, "dir", "校验安装目录", e.clone(), e);
    }
    let existing_manifest = read_manifest_if_valid(&install_dir, false);
    sys.stop_running_processes();
    if let Err(e) = std::fs::create_dir_all(&install_dir) {
        let hint = format_io_permission_hint(&e);
        return fail(
            steps,
            "dir",
            "创建安装目录",
            e.to_string(),
            format!("无法创建安装目录 {}{hint}: {e}", install_dir.display()),
        );
    }
    if is_reparse_or_symlink(&install_dir) {
        let msg = "安装目录不能是符号链接或目录联接点".to_string();
        return fail(steps, "dir", "创建安装目录", msg.clone(), msg);
    }
    steps.push(step("dir", "准备安装目录", "done", install_dir.to_string_lossy()));

    let mut installed_files_set = BTreeSet::new();
    let bin_res = (|| -> Result<(), String> {
        let staged = if let Some(emb) = payloads.embedded_archive {
            prepare_embedded_install_files(emb)?
        } else {
            let root = payloads
                .package_root
                .as_deref()
                .filter(|d| !is_reparse_or_symlink(d) && d.is_dir())
                .ok_or_else(|| "未检测到可用的安装数据，请重新下载完整的 Hide-Go 安装程序".to_string())?;
            prepare_install_files(root, payloads.require_manifest)?
        };
        for file in &staged {
            let parts = validate_relative_asset_path(&file.rel)?;
            if parts.len() > 1 {
                ensure_safe_parent_dirs(&install_dir, &parts[..parts.len() - 1])?;
            }
            let dest = resolve_safe_descendant(&install_dir, &parts)?;
            atomic_write_bytes(&dest, &file.bytes, file.executable)?;
            installed_files_set.insert(file.rel.clone());
        }
        let self_exe = std::env::current_exe().map_err(|e| format!("定位当前安装器路径失败: {e}"))?;
        if !same_path(&self_exe, &uninstall_dest) {
            atomic_copy_file(&self_exe, &uninstall_dest, true)
                .map_err(|e| format!("写入卸载程序 {} 失败: {e}", uninstall_dest.display()))?;
        }
        installed_files_set.insert(uninstall_bin_name().to_string());
        if let Some(prev_manifest) = existing_manifest.as_ref() {
            let mut removed_rels = Vec::new();
            for old_rel in &prev_manifest.installed_files {
                if installed_files_set.contains(old_rel) {
                    continue;
                }
                if let Ok(parts) = validate_relative_asset_path(old_rel) {
                    if let Ok(old_path) = resolve_safe_descendant(&install_dir, &parts) {
                        if old_path.is_file() && !is_reparse_or_symlink(&old_path) {
                            let _ = std::fs::remove_file(&old_path);
                            removed_rels.push(old_rel.clone());
                        }
                    }
                }
            }
            if !removed_rels.is_empty() {
                prune_empty_resource_subdirs(&install_dir, &removed_rels);
            }
        }
        Ok(())
    })();
    if let Err(e) = bin_res {
        return fail(steps, "bin", "写入程序文件", e.clone(), e);
    }
    steps.push(step("bin", "写入程序文件", "done", "主程序、运行库与资源文件"));

    if let Some(cfg_path) = config_path {
        let mut cfg = HideConfig::load_or_create(cfg_path);
        let needs_save = !cfg_path.exists()
            || opts.language.is_some_and(|lang| {
                let changed = cfg.language != lang;
                cfg.language = lang;
                changed
            });
        if needs_save {
            if let Err(e) = cfg.save(cfg_path) {
                return fail(
                    steps,
                    "cfg",
                    "初始化配置文件",
                    e.to_string(),
                    format!("无法创建配置文件 {}: {e}", cfg_path.display()),
                );
            }
        }
    }

    let shortcut_opts = opts.shortcut_options();
    let shortcuts_created = if shortcut_opts.any() {
        match sys.create_shortcuts(&install_dir, &desktop_dest, &uninstall_dest, shortcut_opts) {
            Ok(list) => list,
            Err(e) => return fail(steps, "shortcuts", "创建快捷方式", e.clone(), e),
        }
    } else {
        Vec::new()
    };
    let icon_ico = installed_icon_path(&install_dir, "icon.ico");
    if let Err(e) = sys.register_uninstaller(&install_dir, &uninstall_dest, &icon_ico, payloads.version) {
        return fail(steps, "uninst", "注册系统卸载入口", e.clone(), e);
    }
    let path_updated = if opts.add_to_path {
        match sys.add_to_path(&install_dir) {
            Ok(u) => u,
            Err(e) => return fail(steps, "path", "写入用户 PATH", e.clone(), e),
        }
    } else {
        false
    };
    if let Err(e) = sys.set_autostart(&daemon_dest, opts.autostart_daemon) {
        return fail(steps, "autostart", "配置开机自启", e.clone(), e);
    }

    let mut manifest_shortcuts = existing_manifest
        .as_ref()
        .map(|m| m.shortcuts.clone())
        .unwrap_or_default();
    for created in &shortcuts_created {
        if !manifest_shortcuts
            .iter()
            .any(|e| same_path(Path::new(e), Path::new(created)))
        {
            manifest_shortcuts.push(created.clone());
        }
    }
    let manifest = InstallManifest {
        version: payloads.version.to_string(),
        install_dir: install_dir.to_string_lossy().into_owned(),
        shortcuts: manifest_shortcuts,
        path_added: path_updated || existing_manifest.as_ref().is_some_and(|m| m.path_added),
        autostart_enabled: opts.autostart_daemon,
        installed_files: installed_files_set.into_iter().collect(),
    };
    let manifest_res = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("序列化安装清单失败: {e}"))
        .and_then(|json| {
            atomic_write_bytes(&manifest_path(&install_dir), json.as_bytes(), false)
                .map_err(|e| format!("写入安装清单失败: {e}"))
        });
    if let Err(e) = manifest_res {
        return fail(steps, "sys", "写入安装清单", e.clone(), e);
    }

    let sys_detail = if shortcuts_created.is_empty() && !path_updated {
        "已完成".to_string()
    } else {
        format!(
            "已创建 {} 个快捷方式{}",
            shortcuts_created.len(),
            if path_updated { " · 已加入 PATH" } else { "" }
        )
    };
    steps.push(step("sys", "配置快捷方式与系统入口", "done", sys_detail));

    let harnesses = detect_all_harness_profiles(configured_proxy_port(config_path), &HashMap::new());
    let installed_count = harnesses.iter().filter(|h| h.installed).count();
    steps.push(step(
        "scan",
        "检测本机 AI 工具",
        "done",
        format!("发现 {installed_count} 个"),
    ));

    InstallOutcome {
        ok: true,
        install_dir: install_dir.to_string_lossy().into_owned(),
        desktop_binary: desktop_dest.to_string_lossy().into_owned(),
        daemon_binary: daemon_dest.to_string_lossy().into_owned(),
        uninstaller_binary: uninstall_dest.to_string_lossy().into_owned(),
        shortcuts_created,
        path_updated,
        autostart_enabled: opts.autostart_daemon,
        harnesses,
        steps,
        error: None,
    }
}

pub fn perform_uninstall(opts: &UninstallOptions, chrome: Arc<dyn ChromeHost>) -> UninstallOutcome {
    perform_uninstall_with(opts, &RealSystemOps::new(chrome), HideConfig::default_path().as_deref())
}

fn prune_empty_resource_subdirs(install_dir: &Path, candidate_rels: &[String]) {
    let mut dirs = BTreeSet::new();
    for rel in candidate_rels {
        let mut p = PathBuf::from(rel);
        while p.pop() {
            if !p.as_os_str().is_empty() {
                dirs.insert(p.clone());
            }
        }
    }
    let mut sorted: Vec<PathBuf> = dirs.into_iter().collect();
    sorted.sort_by_key(|b| std::cmp::Reverse(b.components().count()));
    for rel_dir in sorted {
        let full = install_dir.join(rel_dir);
        if full.is_dir()
            && !is_reparse_or_symlink(&full)
            && std::fs::read_dir(&full).is_ok_and(|mut d| d.next().is_none())
        {
            let _ = std::fs::remove_dir(&full);
        }
    }
}

pub fn perform_uninstall_with(
    opts: &UninstallOptions,
    sys: &dyn SystemOps,
    config_path: Option<&Path>,
) -> UninstallOutcome {
    let (mut steps, mut removed_paths, mut errors) = (Vec::new(), Vec::new(), Vec::new());

    sys.stop_running_processes();
    steps.push(step("stop", "停止 Hide-Go 进程", "done", "完成"));

    let disconnected_harnesses = sys.disconnect_harnesses();
    let failed_harnesses: Vec<&str> = disconnected_harnesses
        .iter()
        .filter(|r| !r.ok)
        .map(|r| r.message.as_str())
        .collect();
    if failed_harnesses.is_empty() {
        steps.push(step(
            "harnesses",
            "还原 AI 工具配置",
            "done",
            format!("已还原 {} 项配置", disconnected_harnesses.len()),
        ));
    } else {
        let msg = failed_harnesses.join("; ");
        errors.push(format!("还原 AI 工具配置失败: {msg}"));
        steps.push(step("harnesses", "还原 AI 工具配置", "error", msg));
    }

    if let Some(ca_dir) = config_path.and_then(|p| p.parent()).map(|d| d.join("ca")) {
        let detail = match sys.remove_ca_trust(&ca_dir) {
            Ok(d) => d,
            Err(err) => format!("提示: {err}"),
        };
        steps.push(step("ca", "移除本地根证书信任", "done", detail));
    }

    let existing = detect_existing_install();
    let install_dir = opts
        .install_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| existing.as_ref().map(|m| PathBuf::from(&m.install_dir)))
        .unwrap_or_else(default_install_dir);

    let dir_validation_err = validate_install_dir(&install_dir).err();
    let mp = manifest_path(&install_dir);
    let valid_manifest = if dir_validation_err.is_none() {
        read_manifest_if_valid(&install_dir, true)
    } else {
        None
    };
    let manifest_for_ops = valid_manifest.clone().or(existing).unwrap_or(InstallManifest {
        version: env!("CARGO_PKG_VERSION").to_string(),
        install_dir: install_dir.to_string_lossy().into_owned(),
        shortcuts: Vec::new(),
        path_added: true,
        autostart_enabled: true,
        installed_files: Vec::new(),
    });

    removed_paths.extend(sys.remove_shortcuts(&manifest_for_ops));
    let mut sys_errors = Vec::new();
    if let Err(e) = sys.remove_from_path(&install_dir) {
        sys_errors.push(format!("清理 PATH 失败: {e}"));
    }
    if let Err(e) = sys.set_autostart(&install_dir.join(daemon_bin_name()), false) {
        sys_errors.push(format!("移除开机自启失败: {e}"));
    }
    if let Err(e) = sys.unregister_uninstaller() {
        sys_errors.push(format!("移除系统卸载项失败: {e}"));
    }
    if sys_errors.is_empty() {
        steps.push(step("sys", "移除快捷方式与启动项", "done", "完成"));
    } else {
        let msg = sys_errors.join("; ");
        errors.push(msg.clone());
        steps.push(step("sys", "移除快捷方式与启动项", "error", msg));
    }

    let mut file_errors = Vec::new();
    let running_from_install_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|parent| same_path(parent, &install_dir)))
        .unwrap_or(false);
    let mut pending_cleanup_dir = None;

    if let Some(err) = dir_validation_err {
        file_errors.push(err);
    } else if valid_manifest.is_none() {
        file_errors.push("未找到有效 install-manifest.json，拒绝删除未知目录文件".into());
    } else {
        let (desktop_bin, daemon_bin, uninst_bin) =
            (desktop_bin_name(), daemon_bin_name(), uninstall_bin_name().to_string());
        let (engine_lib, chrome_lib) = (shared_lib_file_name("hide_engine"), shared_lib_file_name("hide_chrome"));
        let is_allowed = |rel: &str| {
            is_allowed_archive_entry_rel(rel, desktop_bin, daemon_bin, &engine_lib, &chrome_lib)
                || is_allowed_package_copy_rel(rel, &engine_lib, &chrome_lib)
                || rel == uninst_bin
                || matches!(rel, "icon.ico" | "icon.png")
        };
        let mut known_files: BTreeSet<String> = manifest_for_ops
            .installed_files
            .iter()
            .filter(|r| is_allowed(r))
            .cloned()
            .collect();
        known_files.extend(
            [
                desktop_bin,
                daemon_bin,
                "icon.ico",
                "icon.png",
                &engine_lib,
                &chrome_lib,
                &uninst_bin,
            ]
            .into_iter()
            .map(str::to_string),
        );

        let mut pruned_rels = Vec::new();
        for rel in &known_files {
            if running_from_install_dir && rel == &uninst_bin {
                continue;
            }
            let Ok(parts) = validate_relative_asset_path(rel) else {
                file_errors.push(format!("安装清单包含非法相对路径: {rel}"));
                continue;
            };
            match resolve_safe_descendant(&install_dir, &parts) {
                Ok(target) if target.exists() => match std::fs::remove_file(&target) {
                    Ok(()) => {
                        removed_paths.push(target.to_string_lossy().into_owned());
                        pruned_rels.push(rel.clone());
                    }
                    Err(_) if running_from_install_dir && (rel == &engine_lib || rel == &chrome_lib) => {}
                    Err(e) => file_errors.push(format!("删除 {} 失败: {e}", target.display())),
                },
                Ok(_) => pruned_rels.push(rel.clone()),
                Err(msg) => file_errors.push(msg),
            }
        }
        prune_empty_resource_subdirs(&install_dir, &pruned_rels);

        if running_from_install_dir {
            pending_cleanup_dir = Some(install_dir.clone());
        } else {
            if !is_reparse_or_symlink(&mp) && mp.exists() {
                match std::fs::remove_file(&mp) {
                    Ok(()) => removed_paths.push(mp.to_string_lossy().into_owned()),
                    Err(e) => file_errors.push(format!("删除 {} 失败: {e}", mp.display())),
                }
            }
            if install_dir.exists()
                && !is_reparse_or_symlink(&install_dir)
                && std::fs::read_dir(&install_dir).is_ok_and(|mut d| d.next().is_none())
            {
                if let Err(e) = std::fs::remove_dir(&install_dir) {
                    file_errors.push(format!("清理空安装目录 {} 失败: {e}", install_dir.display()));
                }
            }
        }
    }

    if file_errors.is_empty() {
        let detail = if install_dir.exists() && !running_from_install_dir {
            format!("{}（已保留目录内其他文件）", install_dir.display())
        } else {
            install_dir.to_string_lossy().into_owned()
        };
        steps.push(step("files", "清理程序文件", "done", detail));
    } else {
        let msg = file_errors.join("; ");
        errors.push(msg.clone());
        steps.push(step("files", "清理程序文件", "error", msg));
    }

    if opts.remove_config {
        if let Some(cfg_path) = config_path {
            let custom_env = std::env::var_os("HIDE_GO_CONFIG").is_some_and(|v| !v.is_empty());
            let dir_target = (!custom_env).then(|| cfg_path.parent()).flatten().filter(|d| {
                validate_install_dir(d).is_ok()
                    && d.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("hide-go"))
            });
            let (target, is_dir) = match dir_target {
                Some(d) => (d, true),
                None => (cfg_path, false),
            };
            let kind = if is_dir { "目录" } else { "文件" };
            if is_reparse_or_symlink(target) {
                let msg = format!("拒绝删除符号链接配置{kind}: {}", target.display());
                errors.push(msg.clone());
                steps.push(step("config", "删除个人配置与规则", "error", msg));
            } else if (is_dir && target.exists()) || (!is_dir && target.is_file()) {
                let res = if is_dir {
                    std::fs::remove_dir_all(target)
                } else {
                    std::fs::remove_file(target)
                };
                match res {
                    Ok(()) => {
                        removed_paths.push(target.to_string_lossy().into_owned());
                        steps.push(step("config", "删除个人配置与规则", "done", "已清理"));
                    }
                    Err(e) => {
                        let msg = format!("删除配置{kind} {} 失败: {e}", target.display());
                        errors.push(msg.clone());
                        steps.push(step("config", "删除个人配置与规则", "error", msg));
                    }
                }
            } else {
                steps.push(step("config", "删除个人配置与规则", "done", "目录不存在"));
            }
        }
        if config_path.is_some() && HideConfig::default_path().as_deref() == config_path {
            if let Some(wv_dir) = default_webview_data_dir() {
                if let Err(e) = clean_webview_data_dir(&wv_dir) {
                    errors.push(e);
                } else if !wv_dir.exists() {
                    removed_paths.push(wv_dir.to_string_lossy().into_owned());
                }
            }
        }
    }

    UninstallOutcome {
        ok: errors.is_empty(),
        removed_paths,
        disconnected_harnesses,
        steps,
        error: (!errors.is_empty()).then(|| errors.join("；")),
        pending_cleanup_dir,
    }
}

fn clean_webview_data_dir(wv_dir: &Path) -> Result<(), String> {
    if !wv_dir.exists() {
        return Ok(());
    }
    if is_reparse_or_symlink(wv_dir) {
        return Err(format!("拒绝删除符号链接 WebView 目录: {}", wv_dir.display()));
    }
    std::fs::remove_dir_all(wv_dir).map_err(|e| format!("清理 WebView 数据目录 {} 失败: {e}", wv_dir.display()))?;
    if let Some(parent) = wv_dir.parent() {
        if !is_reparse_or_symlink(parent) && std::fs::read_dir(parent).is_ok_and(|mut d| d.next().is_none()) {
            let _ = std::fs::remove_dir(parent);
        }
    }
    Ok(())
}

pub fn schedule_self_cleanup(install_dir: &Path) {
    if validate_install_dir(install_dir).is_err()
        || is_reparse_or_symlink(install_dir)
        || read_manifest_if_valid(install_dir, true).is_none()
    {
        return;
    }
    let mp = manifest_path(install_dir);
    let uninst = install_dir.join(uninstall_bin_name());
    let engine_lib = install_dir.join(shared_lib_file_name("hide_engine"));
    let chrome_lib = install_dir.join(shared_lib_file_name("hide_chrome"));

    #[cfg(windows)]
    {
        let Ok(tmp_dir) = crate::chrome_bridge::create_private_temp_dir("hide-go-cleanup") else {
            return;
        };
        let script_path = tmp_dir.join("cleanup.ps1");
        let ps_body = "\
param([Parameter(Mandatory=$true)][string]$UninstallExe,[Parameter(Mandatory=$true)][string]$EngineDll,[Parameter(Mandatory=$true)][string]$ChromeDll,[Parameter(Mandatory=$true)][string]$ManifestPath,[Parameter(Mandatory=$true)][string]$InstallDir)\r\n\
$targets = @($ManifestPath, $EngineDll, $ChromeDll, $UninstallExe)\r\n\
for ($i = 0; $i -lt 30; $i++) {\r\n\
    Start-Sleep -Milliseconds 300; $remaining = $false\r\n\
    foreach ($t in $targets) {\r\n\
        if (Test-Path -LiteralPath $t) {\r\n\
            $item = Get-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue\r\n\
            if ($item -and $null -eq $item.LinkType) { Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue }\r\n\
            if (Test-Path -LiteralPath $t) { $remaining = $true }\r\n\
        }\r\n\
    }\r\n\
    if (Test-Path -LiteralPath $InstallDir) {\r\n\
        $d = Get-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue\r\n\
        if ($d -and $null -eq $d.LinkType -and @(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {\r\n\
            try { [System.IO.Directory]::Delete($InstallDir, $false) } catch {}\r\n\
        }\r\n\
    }\r\n\
    if (-not $remaining) { break }\r\n\
}\r\n\
$self = $MyInvocation.MyCommand.Path\r\n\
if ($self -and (Test-Path -LiteralPath $self)) {\r\n\
    $parent = Split-Path -Parent $self\r\n\
    Remove-Item -LiteralPath $self -Force -ErrorAction SilentlyContinue\r\n\
    if ($parent -and (Test-Path -LiteralPath $parent) -and @(Get-ChildItem -LiteralPath $parent -Force -ErrorAction SilentlyContinue).Count -eq 0) {\r\n\
        try { [System.IO.Directory]::Delete($parent, $false) } catch {}\r\n\
    }\r\n\
}\r\n";
        if std::fs::write(&script_path, ps_body).is_err() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return;
        }
        let ps = windows_system_executable(r"WindowsPowerShell\v1.0\powershell.exe");
        let _ = hidden_command_path(&ps)
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
            .args([&script_path, &uninst, &engine_lib, &chrome_lib, &mp])
            .arg(install_dir)
            .spawn();
    }
    #[cfg(not(windows))]
    {
        for p in [&mp, &engine_lib, &chrome_lib, &uninst] {
            if p.exists() && !is_reparse_or_symlink(p) {
                let _ = std::fs::remove_file(p);
            }
        }
        if install_dir.exists() && std::fs::read_dir(install_dir).is_ok_and(|mut d| d.next().is_none()) {
            let _ = std::fs::remove_dir(install_dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::cell::RefCell;
    use tar::{Builder, Header};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("hide-engine-test-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn opts_for(dir: &Path) -> InstallOptions {
        InstallOptions {
            install_dir: Some(dir.to_string_lossy().into_owned()),
            create_shortcuts: false,
            create_desktop_shortcut: None,
            create_start_menu_shortcut: None,
            add_to_path: false,
            autostart_daemon: false,
            language: None,
        }
    }

    #[derive(Default)]
    struct MockOps {
        shortcuts_created: RefCell<Vec<String>>,
        shortcut_calls: RefCell<Vec<ShortcutOptions>>,
        path_added: RefCell<bool>,
        autostart: RefCell<bool>,
        registered: RefCell<bool>,
        disconnected_called: RefCell<bool>,
    }

    impl SystemOps for MockOps {
        fn stop_running_processes(&self) {}
        fn create_shortcuts(
            &self,
            install_dir: &Path,
            _: &Path,
            _: &Path,
            shortcuts: ShortcutOptions,
        ) -> Result<Vec<String>, String> {
            self.shortcut_calls.borrow_mut().push(shortcuts);
            let mut list = Vec::new();
            for (flag, name) in [
                (shortcuts.desktop, "MockDesktop.lnk"),
                (shortcuts.start_menu, "MockStartMenu.lnk"),
            ] {
                if flag {
                    let p = install_dir.join(name);
                    std::fs::write(&p, b"lnk").unwrap();
                    list.push(p.to_string_lossy().into_owned());
                }
            }
            self.shortcuts_created.borrow_mut().extend(list.iter().cloned());
            Ok(list)
        }
        fn register_uninstaller(&self, _: &Path, _: &Path, _: &Path, _: &str) -> Result<(), String> {
            *self.registered.borrow_mut() = true;
            Ok(())
        }
        fn add_to_path(&self, _: &Path) -> Result<bool, String> {
            *self.path_added.borrow_mut() = true;
            Ok(true)
        }
        fn remove_from_path(&self, _: &Path) -> Result<(), String> {
            *self.path_added.borrow_mut() = false;
            Ok(())
        }
        fn set_autostart(&self, _: &Path, enabled: bool) -> Result<(), String> {
            *self.autostart.borrow_mut() = enabled;
            Ok(())
        }
        fn unregister_uninstaller(&self) -> Result<(), String> {
            *self.registered.borrow_mut() = false;
            Ok(())
        }
        fn remove_shortcuts(&self, manifest: &InstallManifest) -> Vec<String> {
            manifest
                .shortcuts
                .iter()
                .filter(|s| std::fs::remove_file(s).is_ok())
                .cloned()
                .collect()
        }
        fn disconnect_harnesses(&self) -> Vec<HarnessActionResult> {
            *self.disconnected_called.borrow_mut() = true;
            Vec::new()
        }
        fn remove_ca_trust(&self, _: &Path) -> Result<String, String> {
            Ok("mock ca removed".into())
        }
    }

    fn build_raw_ustar_gz(raw_name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..raw_name.len()].copy_from_slice(raw_name.as_bytes());
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].fill(b' ');
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut tar_buf = Vec::from(h);
        tar_buf.extend_from_slice(bytes);
        let rem = bytes.len() % 512;
        if rem != 0 {
            tar_buf.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
        tar_buf.extend(std::iter::repeat_n(0u8, 1024));
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    }

    fn build_tar_gz(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = Builder::new(&mut tar_buf);
            for &(path, bytes, mode) in entries {
                let mut header = Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(mode);
                header.set_entry_type(EntryType::Regular);
                header.set_cksum();
                builder.append_data(&mut header, path, bytes).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    }

    fn create_test_package_root(root: &Path, version: &str, with_manifest: bool) -> PayloadSource {
        let pkg = root.join("pkg");
        let tar_gz = build_tar_gz(&[
            (desktop_bin_name(), b"DESKTOP_BIN", 0o755),
            (daemon_bin_name(), b"DAEMON_BIN", 0o755),
            ("resources/ui/index.html", b"<html><head></head></html>", 0o644),
            ("resources/ui/assets/index.js", b"console.log('ui');", 0o644),
            ("resources/ui/assets/index.css", b"body{}", 0o644),
        ]);
        let files: Vec<(String, Vec<u8>)> = vec![
            (shared_lib_file_name("hide_engine"), b"ENGINE_DLL".to_vec()),
            (shared_lib_file_name("hide_chrome"), b"CHROME_DLL".to_vec()),
            (
                "resources/setup/setup.html".into(),
                b"<html><head></head></html>".to_vec(),
            ),
            (
                "resources/setup/assets/setup.js".into(),
                b"console.log('setup');".to_vec(),
            ),
            ("resources/locales/zh-CN.json".into(), b"{}".to_vec()),
            ("resources/locales/en.json".into(), b"{}".to_vec()),
            ("resources/icons/icon.ico".into(), b"ICO".to_vec()),
            ("resources/icons/icon.png".into(), b"PNG".to_vec()),
            ("data/app.tar.gz".into(), tar_gz),
        ];
        let mut manifest_map = BTreeMap::new();
        for (rel, bytes) in files {
            let full = pkg.join(&rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, &bytes).unwrap();
            manifest_map.insert(rel, sha256_hex(&bytes));
        }
        if with_manifest {
            let manifest = PayloadManifest {
                version: version.to_string(),
                files: manifest_map,
            };
            std::fs::write(
                payload_manifest_path(&pkg),
                serde_json::to_vec_pretty(&manifest).unwrap(),
            )
            .unwrap();
        }
        PayloadSource {
            package_root: Some(pkg),
            embedded_archive: None,
            require_manifest: with_manifest,
            version: "0.2.2",
        }
    }

    #[test]
    fn install_preserves_existing_config_and_uninstall_cleans_up() {
        let tmp = TempDir::new();
        let (install_dir, cfg_dir) = (tmp.path().join("app"), tmp.path().join("cfg"));
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.json");
        HideConfig {
            project_salt: "user-custom-salt-123".into(),
            ..HideConfig::default()
        }
        .save(&cfg_path)
        .unwrap();

        let payloads = create_test_package_root(tmp.path(), "0.2.2", true);
        let ops = MockOps::default();
        let mut opts = opts_for(&install_dir);
        opts.create_shortcuts = true;
        opts.add_to_path = true;
        opts.autostart_daemon = true;
        opts.language = Some(UiLanguage::En);
        let outcome = perform_install_with(&opts, &payloads, &ops, Some(&cfg_path));
        assert!(outcome.ok, "install failed: {:?}", outcome.error);
        for rel in [
            desktop_bin_name(),
            daemon_bin_name(),
            &shared_lib_file_name("hide_engine"),
            &shared_lib_file_name("hide_chrome"),
            "resources/ui/index.html",
            "resources/icons/icon.ico",
        ] {
            assert!(install_dir.join(rel).is_file(), "missing {rel}");
        }
        assert!(
            manifest_path(&install_dir).is_file()
                && *ops.registered.borrow()
                && *ops.path_added.borrow()
                && *ops.autostart.borrow()
        );
        let loaded = HideConfig::load_or_create(&cfg_path);
        assert_eq!(loaded.project_salt, "user-custom-salt-123");
        assert_eq!(loaded.language, UiLanguage::En);
        assert_eq!(configured_language(Some(&cfg_path)), UiLanguage::En);

        let uninst = perform_uninstall_with(
            &UninstallOptions {
                install_dir: opts.install_dir,
                remove_config: false,
            },
            &ops,
            Some(&cfg_path),
        );
        assert!(
            uninst.ok
                && *ops.disconnected_called.borrow()
                && !*ops.registered.borrow()
                && !*ops.path_added.borrow()
                && !*ops.autostart.borrow()
        );
        assert!(!install_dir.exists() && cfg_path.is_file());
    }

    #[test]
    fn reinstall_without_shortcuts_preserves_prior_manifest_shortcuts() {
        let tmp = TempDir::new();
        let (install_dir, cfg_path) = (tmp.path().join("app"), tmp.path().join("cfg/config.json"));
        let payloads = create_test_package_root(tmp.path(), "0.2.2", true);
        let ops = MockOps::default();
        let mut first_opts = opts_for(&install_dir);
        first_opts.create_shortcuts = true;
        first_opts.add_to_path = true;
        let first = perform_install_with(&first_opts, &payloads, &ops, Some(&cfg_path));
        assert!(first.ok && first.shortcuts_created.len() == 2);
        assert!(perform_install_with(&opts_for(&install_dir), &payloads, &ops, Some(&cfg_path)).ok);
        let saved: InstallManifest =
            serde_json::from_str(&std::fs::read_to_string(manifest_path(&install_dir)).unwrap()).unwrap();
        assert_eq!(saved.shortcuts, first.shortcuts_created);
        assert!(saved.path_added);
    }

    #[test]
    fn shortcut_options_support_independent_desktop_and_start_menu_toggles() {
        let tmp = TempDir::new();
        let (install_dir, cfg_path) = (tmp.path().join("app"), tmp.path().join("cfg/config.json"));
        let payloads = create_test_package_root(tmp.path(), "0.2.2", true);
        let ops = MockOps::default();

        let mut fallback = opts_for(&install_dir);
        fallback.install_dir = None;
        fallback.create_shortcuts = true;
        assert_eq!(
            fallback.shortcut_options(),
            ShortcutOptions {
                desktop: true,
                start_menu: true
            }
        );

        let mut d_opts = opts_for(&install_dir);
        d_opts.create_desktop_shortcut = Some(true);
        d_opts.create_start_menu_shortcut = Some(false);
        let desktop_only = perform_install_with(&d_opts, &payloads, &ops, Some(&cfg_path));
        assert!(
            desktop_only.ok
                && desktop_only.shortcuts_created.len() == 1
                && desktop_only.shortcuts_created[0].ends_with("MockDesktop.lnk")
        );

        let mut m_opts = opts_for(&install_dir);
        m_opts.create_desktop_shortcut = Some(false);
        m_opts.create_start_menu_shortcut = Some(true);
        let menu_only = perform_install_with(&m_opts, &payloads, &ops, Some(&cfg_path));
        assert!(
            menu_only.ok
                && menu_only.shortcuts_created.len() == 1
                && menu_only.shortcuts_created[0].ends_with("MockStartMenu.lnk")
        );

        let saved: InstallManifest =
            serde_json::from_str(&std::fs::read_to_string(manifest_path(&install_dir)).unwrap()).unwrap();
        assert_eq!(saved.shortcuts.len(), 2);
        assert_eq!(
            *ops.shortcut_calls.borrow(),
            vec![
                ShortcutOptions {
                    desktop: true,
                    start_menu: false
                },
                ShortcutOptions {
                    desktop: false,
                    start_menu: true
                },
            ]
        );
    }

    #[test]
    fn payload_manifest_verifies_sha256_and_rejects_tampered_files_and_bad_tar() {
        let tmp = TempDir::new();
        let (install_dir, cfg_path) = (tmp.path().join("app"), tmp.path().join("cfg/config.json"));
        let payloads = create_test_package_root(tmp.path(), "0.2.2", true);
        assert!(has_install_payload(&payloads));
        std::fs::write(
            payloads
                .package_root
                .as_ref()
                .unwrap()
                .join(shared_lib_file_name("hide_engine")),
            b"TAMPERED_ENGINE",
        )
        .unwrap();
        let outcome = perform_install_with(&opts_for(&install_dir), &payloads, &MockOps::default(), Some(&cfg_path));
        assert!(!outcome.ok && outcome.error.as_deref().unwrap_or("").contains("SHA-256"));
        assert!(
            !install_dir.join(desktop_bin_name()).exists()
                && !install_dir.join(shared_lib_file_name("hide_engine")).exists()
        );
        assert!(extract_app_tar_gz(&build_raw_ustar_gz("../evil.exe", b"BAD"), false).is_err());
        assert!(extract_app_tar_gz(&build_tar_gz(&[("resources/other/evil.txt", b"BAD", 0o644)]), false).is_err());
    }

    #[test]
    fn missing_payload_or_manifest_is_rejected_when_required() {
        let tmp = TempDir::new();
        let (install_dir, cfg_path, ops) = (
            tmp.path().join("app"),
            tmp.path().join("cfg/config.json"),
            MockOps::default(),
        );
        let missing = PayloadSource {
            package_root: None,
            embedded_archive: None,
            require_manifest: true,
            version: "0.2.2",
        };
        assert!(!has_install_payload(&missing));
        assert!(!perform_install_with(&opts_for(&install_dir), &missing, &ops, Some(&cfg_path)).ok);

        let mut no_manifest = create_test_package_root(&tmp.path().join("no-manifest"), "0.2.2", false);
        no_manifest.require_manifest = true;
        assert!(!has_install_payload(&no_manifest));
        assert!(!perform_install_with(&opts_for(&install_dir), &no_manifest, &ops, Some(&cfg_path)).ok);
    }

    #[test]
    fn embedded_archive_extracts_full_modular_runtime_and_enforces_checksum_and_libs() {
        let tmp = TempDir::new();
        let (install_dir, cfg_path, ops) = (
            tmp.path().join("app"),
            tmp.path().join("cfg/config.json"),
            MockOps::default(),
        );
        let (engine_lib, chrome_lib, desktop_bin, daemon_bin) = (
            shared_lib_file_name("hide_engine"),
            shared_lib_file_name("hide_chrome"),
            desktop_bin_name(),
            daemon_bin_name(),
        );
        let tar_gz = build_tar_gz(&[
            (desktop_bin, b"DESKTOP_BIN", 0o755),
            (daemon_bin, b"DAEMON_BIN", 0o755),
            (&engine_lib, b"ENGINE_DLL", 0o755),
            (&chrome_lib, b"CHROME_DLL", 0o755),
            ("resources/ui/index.html", b"<html><head></head></html>", 0o644),
            ("resources/ui/assets/index.js", b"console.log('ui');", 0o644),
            ("resources/locales/zh-CN.json", b"{}", 0o644),
            ("resources/locales/en.json", b"{}", 0o644),
            ("resources/icons/icon.ico", b"ICO", 0o644),
        ]);
        let digest: &'static str = Box::leak(sha256_hex(&tar_gz).into_boxed_str());
        let leaked: &'static [u8] = Box::leak(tar_gz.into_boxed_slice());
        let src = PayloadSource {
            package_root: None,
            embedded_archive: Some(EmbeddedPayloadArchive {
                bytes: leaked,
                sha256: digest,
            }),
            require_manifest: true,
            version: "0.2.5",
        };
        assert!(has_install_payload(&src));
        let mut opts = opts_for(&install_dir);
        opts.language = Some(UiLanguage::En);
        let ok_res = perform_install_with(&opts, &src, &ops, Some(&cfg_path));
        assert!(ok_res.ok, "embedded install failed: {:?}", ok_res.error);
        for rel in [
            desktop_bin,
            daemon_bin,
            &engine_lib,
            &chrome_lib,
            "resources/ui/index.html",
            "resources/locales/zh-CN.json",
            "resources/icons/icon.ico",
        ] {
            assert!(install_dir.join(rel).is_file(), "missing {rel}");
        }

        let bad_sha = PayloadSource {
            embedded_archive: Some(EmbeddedPayloadArchive {
                bytes: leaked,
                sha256: "0000000000000000000000000000000000000000000000000000000000000000",
            }),
            ..src.clone()
        };
        let bad_sha_res = perform_install_with(
            &opts_for(&tmp.path().join("app-bad-sha")),
            &bad_sha,
            &ops,
            Some(&cfg_path),
        );
        assert!(!bad_sha_res.ok && bad_sha_res.error.as_deref().unwrap_or("").contains("SHA-256"));

        let missing_tar = build_tar_gz(&[
            (desktop_bin, b"DESKTOP_BIN", 0o755),
            (daemon_bin, b"DAEMON_BIN", 0o755),
            ("resources/ui/index.html", b"<html><head></head></html>", 0o644),
        ]);
        let missing_src = PayloadSource {
            embedded_archive: Some(EmbeddedPayloadArchive {
                sha256: Box::leak(sha256_hex(&missing_tar).into_boxed_str()),
                bytes: Box::leak(missing_tar.into_boxed_slice()),
            }),
            ..src
        };
        assert!(
            !perform_install_with(
                &opts_for(&tmp.path().join("app-missing-lib")),
                &missing_src,
                &ops,
                Some(&cfg_path)
            )
            .ok
        );
    }

    #[test]
    fn uninstall_surfaces_system_errors_instead_of_swallowing() {
        struct FailingOps;
        impl SystemOps for FailingOps {
            fn stop_running_processes(&self) {}
            fn create_shortcuts(
                &self,
                _: &Path,
                _: &Path,
                _: &Path,
                _: ShortcutOptions,
            ) -> Result<Vec<String>, String> {
                Ok(Vec::new())
            }
            fn register_uninstaller(&self, _: &Path, _: &Path, _: &Path, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn add_to_path(&self, _: &Path) -> Result<bool, String> {
                Ok(false)
            }
            fn remove_from_path(&self, _: &Path) -> Result<(), String> {
                Err("path denied".into())
            }
            fn set_autostart(&self, _: &Path, _: bool) -> Result<(), String> {
                Err("autostart denied".into())
            }
            fn unregister_uninstaller(&self) -> Result<(), String> {
                Ok(())
            }
            fn remove_shortcuts(&self, _: &InstallManifest) -> Vec<String> {
                Vec::new()
            }
            fn disconnect_harnesses(&self) -> Vec<HarnessActionResult> {
                Vec::new()
            }
            fn remove_ca_trust(&self, _: &Path) -> Result<String, String> {
                Ok("mock ca removed".into())
            }
        }
        let tmp = TempDir::new();
        let install_dir = tmp.path().join("app");
        std::fs::create_dir_all(&install_dir).unwrap();
        let res = perform_uninstall_with(
            &UninstallOptions {
                install_dir: Some(install_dir.to_string_lossy().into_owned()),
                remove_config: false,
            },
            &FailingOps,
            None,
        );
        assert!(!res.ok);
        let err = res.error.unwrap();
        assert!(err.contains("path denied") && err.contains("autostart denied"));
        assert_eq!(res.steps.iter().find(|s| s.id == "sys").unwrap().state, "error");
    }

    #[cfg(windows)]
    #[test]
    fn same_path_is_case_insensitive_on_windows() {
        let tmp = TempDir::new();
        let s = tmp.path().to_string_lossy();
        assert!(same_path(Path::new(&s.to_uppercase()), Path::new(&s.to_lowercase())));
    }

    #[test]
    fn validate_install_dir_rejects_unsafe_roots_and_accepts_app_subdir() {
        let tmp = TempDir::new();
        assert!(validate_install_dir(&tmp.path().join("Hide-Go")).is_ok());
        assert!(validate_install_dir(Path::new("relative/path")).is_err());
        assert!(validate_install_dir(Path::new("   ")).is_err());
        assert!(validate_install_dir(&std::env::temp_dir()).is_err());
        #[cfg(windows)]
        {
            assert!(validate_install_dir(Path::new(r"C:\")).is_err());
            assert!(validate_install_dir(Path::new(r"C:\Windows\System32\HideGo")).is_err());
        }
        #[cfg(not(windows))]
        {
            assert!(validate_install_dir(Path::new("/")).is_err());
            assert!(validate_install_dir(Path::new("/Applications")).is_err());
        }
        if let Some(home) = home_dir() {
            assert!(validate_install_dir(&home).is_err());
            assert!(validate_install_dir(&home.join("Desktop")).is_err());
            assert!(validate_install_dir(&home.join("Documents")).is_err());
        }
    }

    #[test]
    fn uninstall_requires_manifest_and_preserves_unrelated_files() {
        let tmp = TempDir::new();
        let (install_dir, cfg_path) = (tmp.path().join("app"), tmp.path().join("cfg/config.json"));
        std::fs::create_dir_all(&install_dir).unwrap();
        let unrelated = install_dir.join("user-notes.txt");
        std::fs::write(&unrelated, b"do not delete me").unwrap();
        let ops = MockOps::default();
        let uninst_opts = UninstallOptions {
            install_dir: Some(install_dir.to_string_lossy().into_owned()),
            remove_config: false,
        };
        assert!(!perform_uninstall_with(&uninst_opts, &ops, Some(&cfg_path)).ok && unrelated.is_file());

        let payloads = create_test_package_root(tmp.path(), "0.2.2", true);
        assert!(
            perform_install_with(&opts_for(&install_dir), &payloads, &ops, Some(&cfg_path)).ok && unrelated.is_file()
        );
        assert!(perform_uninstall_with(&uninst_opts, &ops, Some(&cfg_path)).ok);
        for gone in [
            desktop_bin_name(),
            daemon_bin_name(),
            &shared_lib_file_name("hide_engine"),
            "resources",
            "install-manifest.json",
        ] {
            assert!(!install_dir.join(gone).exists(), "{gone} should be removed");
        }
        assert!(
            unrelated.is_file(),
            "unrelated files in install_dir must never be removed"
        );
    }

    #[test]
    fn escaping_and_webview_cleanup_helpers_work_safely() {
        assert_eq!(
            shell_single_quote("/tmp/a'b/hide-go").unwrap(),
            "'/tmp/a'\"'\"'b/hide-go'"
        );
        assert!(shell_single_quote("/tmp/bad\nid").is_err());
        assert_eq!(xml_escape("a&b<c>\"'").unwrap(), "a&amp;b&lt;c&gt;&quot;&apos;");
        assert_eq!(
            desktop_entry_escape("/opt/$HOME/\"app\"%f").unwrap(),
            r#"/opt/\$HOME/\"app\"%%f"#
        );

        let tmp = TempDir::new();
        let wv = tmp.path().join("Hide-Go/WebView2");
        std::fs::create_dir_all(&wv).unwrap();
        std::fs::write(wv.join("Cookies"), b"abc").unwrap();
        clean_webview_data_dir(&wv).unwrap();
        assert!(!wv.exists() && !tmp.path().join("Hide-Go").exists());
    }
}
