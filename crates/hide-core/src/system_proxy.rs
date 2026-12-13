//! Reversible Windows WinInet system proxy chaining.
//!
//! Snapshots the user's existing `Internet Settings` proxy configuration to
//! `system-proxy-backup.json` before switching `ProxyServer` to `127.0.0.1:<port>`, notifies
//! active applications via `InternetSetOptionW`, chains outbound traffic through the original
//! upstream proxy, and restores the exact previous settings on disconnect, exit, or uninstall.

use crate::config::HideConfig;
use crate::upstream_proxy::{is_self_proxy, parse_proxy_server};
use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type ChainedProxyCacheEntry = (Instant, Option<(String, Option<String>)>);

static SYS_PROXY_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static CHAINED_CACHE: Lazy<RwLock<Option<ChainedProxyCacheEntry>>> = Lazy::new(|| RwLock::new(None));
const CHAINED_CACHE_TTL: Duration = Duration::from_secs(2);

const DEFAULT_SYSTEM_PROXY_OVERRIDES: &[&str] = &["localhost", "127.*", "[::1]", "<local>"];
const DEFAULT_ENV_NO_PROXY: &str = "localhost,127.0.0.1,::1";
const MANAGED_USER_ENV_KEYS: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WinInetSnapshot {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyBackup {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub chained_upstream_proxy: Option<String>,
    pub active_port: u16,
    #[serde(default)]
    pub user_env_backup: BTreeMap<String, Option<String>>,
    #[serde(default)]
    pub applied_user_env: BTreeMap<String, String>,
    #[serde(default)]
    pub user_env_expand_keys: Vec<String>,
}

pub trait SystemProxyAdapter {
    fn supported(&self) -> bool;
    fn read_current(&self) -> Result<WinInetSnapshot, String>;
    fn write_snapshot(&self, snap: &WinInetSnapshot) -> Result<(), String>;
    fn read_user_env(&self, _keys: &[&str]) -> Result<BTreeMap<String, Option<String>>, String> {
        Ok(BTreeMap::new())
    }
    fn read_user_env_expand_keys(&self, _keys: &[&str]) -> Vec<String> {
        Vec::new()
    }
    fn write_user_env(&self, _updates: &BTreeMap<String, Option<String>>) -> Result<(), String> {
        Ok(())
    }
    fn write_user_env_with_options(
        &self,
        updates: &BTreeMap<String, Option<String>>,
        _expand_keys: &[String],
        _broadcast: bool,
    ) -> Result<(), String> {
        self.write_user_env(updates)
    }
}

pub struct RealSystemProxyAdapter;

#[cfg(windows)]
mod wininet_ffi {
    use super::WinInetSnapshot;
    use crate::win_reg::{broadcast_env_change, RegKey, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ};
    use core::ffi::c_void;
    use std::collections::BTreeMap;

    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_SETTINGS_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const ENVIRONMENT_SUBKEY: &str = "Environment";

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(hinternet: *mut c_void, dwoption: u32, lpbuffer: *mut c_void, dwbufferlength: u32)
            -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }

    static CTRL_HANDLER_INSTALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    unsafe extern "system" fn console_ctrl_restore_handler(_ctrl_type: u32) -> i32 {
        let _ = super::restore_system_proxy_emergency();
        0
    }

    pub fn ensure_console_ctrl_restore_handler() {
        if !CTRL_HANDLER_INSTALLED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(console_ctrl_restore_handler), 1);
            }
        }
    }

    pub fn read_wininet_snapshot() -> Result<WinInetSnapshot, String> {
        let key = RegKey::open_hkcu(INTERNET_SETTINGS_SUBKEY, KEY_READ)
            .map_err(|st| format!("RegOpenKeyExW(read) failed with Win32 error {st}"))?;
        Ok(WinInetSnapshot {
            proxy_enable: key.read_dword("ProxyEnable").unwrap_or(0),
            proxy_server: key.read_sz("ProxyServer").filter(|s| !s.trim().is_empty()),
            proxy_override: key.read_sz("ProxyOverride").filter(|s| !s.trim().is_empty()),
        })
    }

    pub fn write_wininet_snapshot(snap: &WinInetSnapshot) -> Result<(), String> {
        let key = RegKey::open_hkcu(INTERNET_SETTINGS_SUBKEY, KEY_SET_VALUE)
            .map_err(|st| format!("RegOpenKeyExW(write) failed with Win32 error {st}"))?;
        key.write_dword("ProxyEnable", snap.proxy_enable)?;
        key.write_sz("ProxyServer", snap.proxy_server.as_deref())?;
        key.write_sz("ProxyOverride", snap.proxy_override.as_deref())?;
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }
        Ok(())
    }

    pub fn read_user_env_values(keys: &[&str]) -> Result<BTreeMap<String, Option<String>>, String> {
        let hkey = RegKey::open_hkcu(ENVIRONMENT_SUBKEY, KEY_READ)
            .map_err(|st| format!("RegOpenKeyExW(Environment read) failed with Win32 error {st}"))?;
        Ok(keys.iter().map(|&k| (k.to_string(), hkey.read_sz(k))).collect())
    }

    pub fn read_user_env_expand_keys(keys: &[&str]) -> Vec<String> {
        let Ok(hkey) = RegKey::open_hkcu(ENVIRONMENT_SUBKEY, KEY_READ) else {
            return Vec::new();
        };
        keys.iter()
            .filter(|&&k| hkey.read_sz_typed(k).is_some_and(|(_, ty)| ty == REG_EXPAND_SZ))
            .map(|&k| k.to_string())
            .collect()
    }

    pub fn write_user_env_values(
        updates: &BTreeMap<String, Option<String>>,
        expand_keys: &[String],
        broadcast: bool,
    ) -> Result<(), String> {
        if updates.is_empty() {
            return Ok(());
        }
        let hkey = RegKey::open_hkcu(ENVIRONMENT_SUBKEY, KEY_SET_VALUE)
            .map_err(|st| format!("RegOpenKeyExW(Environment write) failed with Win32 error {st}"))?;
        for (key, val) in updates {
            let reg_type = if expand_keys.iter().any(|k| k.eq_ignore_ascii_case(key)) {
                REG_EXPAND_SZ
            } else {
                REG_SZ
            };
            hkey.write_sz_typed(key, val.as_deref(), reg_type)?;
        }
        if broadcast {
            broadcast_env_change();
        }
        Ok(())
    }
}

impl SystemProxyAdapter for RealSystemProxyAdapter {
    fn supported(&self) -> bool {
        cfg!(windows)
    }
    fn read_current(&self) -> Result<WinInetSnapshot, String> {
        #[cfg(windows)]
        {
            wininet_ffi::read_wininet_snapshot()
        }
        #[cfg(not(windows))]
        {
            Ok(WinInetSnapshot::default())
        }
    }
    fn write_snapshot(&self, snap: &WinInetSnapshot) -> Result<(), String> {
        #[cfg(windows)]
        {
            wininet_ffi::write_wininet_snapshot(snap)
        }
        #[cfg(not(windows))]
        {
            let _ = snap;
            Ok(())
        }
    }
    fn read_user_env(&self, keys: &[&str]) -> Result<BTreeMap<String, Option<String>>, String> {
        #[cfg(windows)]
        {
            wininet_ffi::read_user_env_values(keys)
        }
        #[cfg(not(windows))]
        {
            let _ = keys;
            Ok(BTreeMap::new())
        }
    }
    fn read_user_env_expand_keys(&self, keys: &[&str]) -> Vec<String> {
        #[cfg(windows)]
        {
            wininet_ffi::read_user_env_expand_keys(keys)
        }
        #[cfg(not(windows))]
        {
            let _ = keys;
            Vec::new()
        }
    }
    fn write_user_env(&self, updates: &BTreeMap<String, Option<String>>) -> Result<(), String> {
        self.write_user_env_with_options(updates, &[], true)
    }
    fn write_user_env_with_options(
        &self,
        updates: &BTreeMap<String, Option<String>>,
        expand_keys: &[String],
        broadcast: bool,
    ) -> Result<(), String> {
        #[cfg(windows)]
        {
            wininet_ffi::write_user_env_values(updates, expand_keys, broadcast)
        }
        #[cfg(not(windows))]
        {
            let _ = (updates, expand_keys, broadcast);
            Ok(())
        }
    }
}

pub fn default_backup_path() -> Option<PathBuf> {
    HideConfig::default_path().and_then(|p| p.parent().map(|d| d.join("system-proxy-backup.json")))
}

fn invalidate_chained_cache() {
    *CHAINED_CACHE.write() = None;
}

fn merge_list(existing: Option<&str>, defaults: &[&str], sep: &str) -> String {
    let mut entries: Vec<String> = existing
        .unwrap_or_default()
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for &req in defaults {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(req)) {
            entries.push(req.to_string());
        }
    }
    entries.join(sep)
}

fn snapshot_points_to_port(snap: &WinInetSnapshot, port: u16) -> bool {
    snap.proxy_enable != 0
        && port != 0
        && snap
            .proxy_server
            .as_deref()
            .and_then(parse_proxy_server)
            .is_some_and(|u| is_self_proxy(&u, port))
}

fn load_backup(path: &Path) -> Option<SystemProxyBackup> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn save_backup(path: &Path, backup: &SystemProxyBackup) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(backup).map_err(|e| format!("failed to serialize proxy backup: {e}"))?;
    crate::ca::atomic_write_private_file(path, &bytes)
}

pub fn activate_system_proxy(proxy_port: u16) -> Result<Option<String>, String> {
    let Some(path) = default_backup_path() else {
        return Ok(None);
    };
    activate_system_proxy_with(&RealSystemProxyAdapter, &path, proxy_port)
}

fn value_looks_like_hidego_env(key: &str, value: &str, active_port: u16) -> bool {
    let trimmed = value.trim();
    match key {
        "HTTPS_PROXY" | "HTTP_PROXY" => parse_proxy_server(trimmed).is_some_and(|u| is_self_proxy(&u, active_port)),
        "NO_PROXY" => trimmed.eq_ignore_ascii_case(DEFAULT_ENV_NO_PROXY),
        "SSL_CERT_FILE" | "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH" | "NODE_EXTRA_CA_CERTS" | "REQUESTS_CA_BUNDLE" => {
            let lower = trimmed.to_ascii_lowercase();
            lower.contains("hide-go-ca.crt") || lower.contains("hide-go-ca-bundle.pem")
        }
        _ => false,
    }
}

fn build_managed_user_env_updates(proxy_port: u16, prior_no_proxy: Option<&str>) -> BTreeMap<String, Option<String>> {
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let mut updates = BTreeMap::from([
        ("HTTPS_PROXY".to_string(), Some(proxy_url.clone())),
        ("HTTP_PROXY".to_string(), Some(proxy_url)),
        (
            "NO_PROXY".to_string(),
            Some(merge_list(prior_no_proxy, &["localhost", "127.0.0.1", "::1"], ",")),
        ),
    ]);
    if let Some(ca_dir) = crate::ca::CaManager::default_ca_dir() {
        let (cert, bundle) = (ca_dir.join("hide-go-ca.crt"), ca_dir.join("hide-go-ca-bundle.pem"));
        if cert.is_file() {
            updates.insert(
                "NODE_EXTRA_CA_CERTS".to_string(),
                Some(cert.to_string_lossy().into_owned()),
            );
        }
        if bundle.is_file() {
            let bstr = bundle.to_string_lossy().into_owned();
            for k in [
                "SSL_CERT_FILE",
                "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
                "REQUESTS_CA_BUNDLE",
            ] {
                updates.insert(k.to_string(), Some(bstr.clone()));
            }
        }
    }
    updates
}

pub fn activate_system_proxy_with(
    adapter: &dyn SystemProxyAdapter,
    backup_path: &Path,
    proxy_port: u16,
) -> Result<Option<String>, String> {
    if !adapter.supported() || proxy_port == 0 {
        return Ok(None);
    }
    let _guard = SYS_PROXY_LOCK.lock();
    let cur = adapter.read_current()?;
    let cur_env = adapter.read_user_env(MANAGED_USER_ENV_KEYS)?;
    let existing = load_backup(backup_path);
    let already_hidego = snapshot_points_to_port(&cur, proxy_port)
        || existing
            .as_ref()
            .is_some_and(|b| snapshot_points_to_port(&cur, b.active_port));

    let mut user_env_backup = existing.as_ref().map(|b| b.user_env_backup.clone()).unwrap_or_default();
    let mut user_env_expand_keys = existing
        .as_ref()
        .map(|b| b.user_env_expand_keys.clone())
        .unwrap_or_default();
    for ek in adapter.read_user_env_expand_keys(MANAGED_USER_ENV_KEYS) {
        if !user_env_expand_keys.iter().any(|k| k.eq_ignore_ascii_case(&ek)) {
            user_env_expand_keys.push(ek);
        }
    }
    let prev_port = existing.as_ref().map_or(proxy_port, |b| b.active_port);
    let prev_applied = existing
        .as_ref()
        .map(|b| b.applied_user_env.clone())
        .unwrap_or_default();
    for &key in MANAGED_USER_ENV_KEYS {
        user_env_backup
            .entry(key.to_string())
            .or_insert_with(|| match cur_env.get(key).cloned().flatten() {
                Some(ref v) if already_hidego && prev_applied.get(key).is_some_and(|a| a == v) => None,
                Some(ref v)
                    if key != "NO_PROXY"
                        && (value_looks_like_hidego_env(key, v, proxy_port)
                            || value_looks_like_hidego_env(key, v, prev_port)) =>
                {
                    None
                }
                Some(ref v)
                    if key == "NO_PROXY" && already_hidego && v.trim().eq_ignore_ascii_case(DEFAULT_ENV_NO_PROXY) =>
                {
                    None
                }
                other => other,
            });
    }

    let env_updates =
        build_managed_user_env_updates(proxy_port, user_env_backup.get("NO_PROXY").and_then(|v| v.as_deref()));
    let applied_user_env: BTreeMap<String, String> = env_updates
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|s| (k.clone(), s.clone())))
        .collect();

    let env_chained_upstream = ["HTTPS_PROXY", "HTTP_PROXY"].into_iter().find_map(|k| {
        user_env_backup
            .get(k)
            .and_then(|v| v.as_deref())
            .and_then(parse_proxy_server)
            .filter(|u| !is_self_proxy(u, proxy_port))
    });

    let backup = match (already_hidego, existing) {
        (true, Some(mut prev)) => {
            prev.active_port = proxy_port;
            if prev.chained_upstream_proxy.is_none() {
                prev.chained_upstream_proxy = env_chained_upstream;
            }
            prev.user_env_backup = user_env_backup;
            prev.applied_user_env = applied_user_env;
            prev.user_env_expand_keys = user_env_expand_keys;
            prev
        }
        (true, None) => SystemProxyBackup {
            proxy_enable: 0,
            proxy_server: None,
            proxy_override: cur.proxy_override.clone(),
            chained_upstream_proxy: env_chained_upstream,
            active_port: proxy_port,
            user_env_backup,
            applied_user_env,
            user_env_expand_keys,
        },
        (false, _) => SystemProxyBackup {
            proxy_enable: cur.proxy_enable,
            proxy_server: cur.proxy_server.clone(),
            proxy_override: cur.proxy_override.clone(),
            chained_upstream_proxy: (cur.proxy_enable != 0)
                .then(|| {
                    cur.proxy_server
                        .as_deref()
                        .and_then(parse_proxy_server)
                        .filter(|u| !is_self_proxy(u, proxy_port))
                })
                .flatten()
                .or(env_chained_upstream),
            active_port: proxy_port,
            user_env_backup,
            applied_user_env,
            user_env_expand_keys,
        },
    };
    save_backup(backup_path, &backup)?;

    adapter.write_snapshot(&WinInetSnapshot {
        proxy_enable: 1,
        proxy_server: Some(format!("127.0.0.1:{proxy_port}")),
        proxy_override: Some(merge_list(
            backup.proxy_override.as_deref(),
            DEFAULT_SYSTEM_PROXY_OVERRIDES,
            ";",
        )),
    })?;
    if let Err(err) = adapter.write_user_env_with_options(&env_updates, &backup.user_env_expand_keys, true) {
        tracing::warn!("failed to write managed user proxy environment variables: {err}");
    }
    invalidate_chained_cache();
    Ok(backup.chained_upstream_proxy)
}

pub fn restore_system_proxy() -> Result<bool, String> {
    let Some(path) = default_backup_path() else {
        return Ok(false);
    };
    restore_system_proxy_with(&RealSystemProxyAdapter, &path)
}

#[cfg(windows)]
fn restore_system_proxy_emergency() -> Result<bool, String> {
    let Some(path) = default_backup_path() else {
        return Ok(false);
    };
    let Some(_guard) = SYS_PROXY_LOCK.try_lock() else {
        return Ok(false);
    };
    restore_system_proxy_locked(&RealSystemProxyAdapter, &path, false)
}

pub fn restore_system_proxy_with(adapter: &dyn SystemProxyAdapter, backup_path: &Path) -> Result<bool, String> {
    let _guard = SYS_PROXY_LOCK.lock();
    restore_system_proxy_locked(adapter, backup_path, true)
}

fn restore_system_proxy_locked(
    adapter: &dyn SystemProxyAdapter,
    backup_path: &Path,
    broadcast: bool,
) -> Result<bool, String> {
    let Some(backup) = load_backup(backup_path) else {
        return Ok(false);
    };
    let mut env_restore_failed = false;
    if adapter.supported() {
        let cur = adapter.read_current()?;
        if snapshot_points_to_port(&cur, backup.active_port) {
            adapter.write_snapshot(&WinInetSnapshot {
                proxy_enable: backup.proxy_enable,
                proxy_server: backup.proxy_server,
                proxy_override: backup.proxy_override,
            })?;
        }
        if !backup.user_env_backup.is_empty() {
            match adapter.read_user_env(MANAGED_USER_ENV_KEYS) {
                Ok(cur_env) => {
                    let mut restores = BTreeMap::new();
                    for (key, orig_val) in &backup.user_env_backup {
                        if let Some(cur_val) = cur_env.get(key).and_then(|v| v.as_deref()) {
                            let owned = backup.applied_user_env.get(key).is_some_and(|a| cur_val == a)
                                || value_looks_like_hidego_env(key, cur_val, backup.active_port);
                            if owned {
                                restores.insert(key.clone(), orig_val.clone());
                            }
                        }
                    }
                    if !restores.is_empty() {
                        if let Err(err) =
                            adapter.write_user_env_with_options(&restores, &backup.user_env_expand_keys, broadcast)
                        {
                            tracing::warn!("failed to restore managed user environment variables: {err}");
                            env_restore_failed = true;
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!("failed to read managed user environment variables during restore: {err}");
                    env_restore_failed = true;
                }
            }
        }
    }
    if !env_restore_failed {
        let _ = std::fs::remove_file(backup_path);
    }
    invalidate_chained_cache();
    Ok(!env_restore_failed)
}

pub fn sync_system_proxy_runtime(enabled: bool, proxy_port: u16) {
    if enabled && proxy_port > 0 {
        if let Err(err) = activate_system_proxy(proxy_port) {
            tracing::warn!("failed to activate system proxy chaining on port {proxy_port}: {err}");
        }
    } else if let Err(err) = restore_system_proxy() {
        tracing::warn!("failed to restore system proxy settings: {err}");
    }
}

pub fn read_chained_upstream_proxy(own_proxy_port: u16) -> Option<(String, Option<String>)> {
    if let Some((at, cached)) = CHAINED_CACHE.read().as_ref() {
        if at.elapsed() < CHAINED_CACHE_TTL {
            return cached.clone();
        }
    }
    let resolved = default_backup_path().as_deref().and_then(load_backup).and_then(|b| {
        let url = b.chained_upstream_proxy?;
        (!is_self_proxy(&url, own_proxy_port)).then_some((url, b.proxy_override))
    });
    *CHAINED_CACHE.write() = Some((Instant::now(), resolved.clone()));
    resolved
}

pub fn is_system_proxy_active_for_port(proxy_port: u16) -> bool {
    let adapter = RealSystemProxyAdapter;
    adapter.supported()
        && proxy_port != 0
        && adapter
            .read_current()
            .is_ok_and(|s| snapshot_points_to_port(&s, proxy_port))
}

pub struct SystemProxyRuntimeGuard {
    active: bool,
}

impl SystemProxyRuntimeGuard {
    pub fn start(enabled: bool, proxy_port: u16) -> Self {
        #[cfg(windows)]
        wininet_ffi::ensure_console_ctrl_restore_handler();
        if enabled && proxy_port > 0 {
            if let Err(err) = activate_system_proxy(proxy_port) {
                tracing::warn!("system proxy activation failed on startup: {err}");
            }
        } else if let Err(err) = restore_system_proxy() {
            tracing::warn!("stale system proxy recovery failed on startup: {err}");
        }
        Self { active: true }
    }
}

impl Drop for SystemProxyRuntimeGuard {
    fn drop(&mut self) {
        if self.active {
            if let Err(err) = restore_system_proxy() {
                tracing::warn!("system proxy restore failed on shutdown: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct MockSystemProxy {
        snap: RefCell<WinInetSnapshot>,
        env: RefCell<BTreeMap<String, String>>,
    }
    impl MockSystemProxy {
        fn new(snap: WinInetSnapshot) -> Self {
            Self {
                snap: RefCell::new(snap),
                env: RefCell::new(BTreeMap::new()),
            }
        }
    }
    impl SystemProxyAdapter for MockSystemProxy {
        fn supported(&self) -> bool {
            true
        }
        fn read_current(&self) -> Result<WinInetSnapshot, String> {
            Ok(self.snap.borrow().clone())
        }
        fn write_snapshot(&self, snap: &WinInetSnapshot) -> Result<(), String> {
            *self.snap.borrow_mut() = snap.clone();
            Ok(())
        }
        fn read_user_env(&self, keys: &[&str]) -> Result<BTreeMap<String, Option<String>>, String> {
            let map = self.env.borrow();
            Ok(keys.iter().map(|&k| (k.to_string(), map.get(k).cloned())).collect())
        }
        fn write_user_env(&self, updates: &BTreeMap<String, Option<String>>) -> Result<(), String> {
            let mut map = self.env.borrow_mut();
            for (k, v) in updates {
                match v {
                    Some(val) => {
                        map.insert(k.clone(), val.clone());
                    }
                    None => {
                        map.remove(k);
                    }
                }
            }
            Ok(())
        }
    }

    #[test]
    fn activate_chains_existing_proxy_survives_crash_restart_and_restores_exact_settings() {
        let tmp = std::env::temp_dir().join(format!("hidego-sysproxy-{}.json", uuid::Uuid::new_v4().simple()));
        let orig = WinInetSnapshot {
            proxy_enable: 1,
            proxy_server: Some("127.0.0.1:7897".to_string()),
            proxy_override: Some("localhost;192.168.*;<local>".to_string()),
        };
        let mock = MockSystemProxy::new(orig.clone());
        mock.env
            .borrow_mut()
            .insert("NO_PROXY".to_string(), "corp.internal".to_string());

        let chained = activate_system_proxy_with(&mock, &tmp, 18787).unwrap();
        assert_eq!(chained.as_deref(), Some("http://127.0.0.1:7897/"));
        let active = mock.read_current().unwrap();
        assert_eq!(active.proxy_enable, 1);
        assert_eq!(active.proxy_server.as_deref(), Some("127.0.0.1:18787"));
        assert!(active.proxy_override.as_deref().unwrap().contains("127.*"));
        assert_eq!(
            mock.env.borrow().get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:18787")
        );
        assert!(mock.env.borrow().get("NO_PROXY").unwrap().contains("corp.internal"));
        assert!(mock.env.borrow().get("NO_PROXY").unwrap().contains("127.0.0.1"));

        let chained2 = activate_system_proxy_with(&mock, &tmp, 18788).unwrap();
        assert_eq!(chained2.as_deref(), Some("http://127.0.0.1:7897/"));
        assert_eq!(
            mock.read_current().unwrap().proxy_server.as_deref(),
            Some("127.0.0.1:18788")
        );
        assert_eq!(
            mock.env.borrow().get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:18788")
        );

        assert!(restore_system_proxy_with(&mock, &tmp).unwrap());
        assert_eq!(mock.read_current().unwrap(), orig);
        assert!(!mock.env.borrow().contains_key("HTTPS_PROXY"));
        assert!(!mock.env.borrow().contains_key("HTTP_PROXY"));
        assert_eq!(
            mock.env.borrow().get("NO_PROXY").map(String::as_str),
            Some("corp.internal")
        );
        assert!(!tmp.exists());
    }

    #[test]
    fn restore_does_not_clobber_manual_user_proxy_change() {
        let tmp = std::env::temp_dir().join(format!("hidego-sysproxy-{}.json", uuid::Uuid::new_v4().simple()));
        let mock = MockSystemProxy::new(WinInetSnapshot::default());
        activate_system_proxy_with(&mock, &tmp, 18787).unwrap();
        let user_new = WinInetSnapshot {
            proxy_enable: 1,
            proxy_server: Some("127.0.0.1:9999".to_string()),
            proxy_override: Some("<local>".to_string()),
        };
        mock.write_snapshot(&user_new).unwrap();
        assert!(restore_system_proxy_with(&mock, &tmp).unwrap());
        assert_eq!(mock.read_current().unwrap(), user_new);
        assert!(!tmp.exists());
    }
}
