//! Local Root CA lifecycle, on-demand ECDSA P-256 leaf certificate minting,
//! and OS trust-store management for selective AI-host TLS interception.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const CA_CERT_FILENAME: &str = "hide-go-ca.crt";
const CA_KEY_FILENAME: &str = "hide-go-ca.key";
const CA_BUNDLE_FILENAME: &str = "hide-go-ca-bundle.pem";
const CA_COMMON_NAME: &str = "Hide-Go Local Privacy CA";
const CA_ORG_NAME: &str = "Hide-Go Privacy Gateway";
const LEAF_CACHE_MAX_ENTRIES: usize = 512;
const LEAF_TTL_DAYS: i64 = 90;
const LEAF_CACHE_REFRESH_SECS: u64 = 60 * 60 * 24 * 60;
const MAX_CONCURRENT_LEAF_MINTS: usize = 4;
const TRUST_CMD_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(windows)]
const SYSTEM_ROOTS_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_COMMAND_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

static TRUST_CMD_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub(crate) fn zeroize_string(s: &mut String) {
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

#[cfg(windows)]
fn hidden_system_command(rel_path: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut cmd = Command::new(root.join("System32").join(rel_path));
    cmd.creation_flags(0x0800_0000);
    cmd
}

#[cfg(windows)]
fn current_windows_user_sid() -> Result<String, String> {
    static SID_CACHE: Lazy<Mutex<Option<String>>> = Lazy::new(|| Mutex::new(None));
    if let Some(cached) = SID_CACHE.lock().clone() {
        return Ok(cached);
    }
    let mut cmd = hidden_system_command("whoami.exe");
    cmd.args(["/user", "/fo", "csv", "/nh"]);
    let out = run_command_with_timeout(cmd, Duration::from_secs(5))?;
    if !out.status.success() {
        return Err(format!(
            "whoami /user failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((_, rhs)) = line.trim().rsplit_once(',') {
            let sid = rhs.trim().trim_matches('"').trim();
            if sid.starts_with("S-1-")
                && sid.len() <= 128
                && sid.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
            {
                *SID_CACHE.lock() = Some(sid.to_string());
                return Ok(sid.to_string());
            }
        }
    }
    Err("could not parse current Windows user SID from whoami output".to_string())
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = pipe {
            let _ = p.take(MAX_COMMAND_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    })
}

fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<std::process::Output, String> {
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn command: {e}"))?;
    let (out_h, err_h) = (
        spawn_pipe_reader(child.stdout.take()),
        spawn_pipe_reader(child.stderr.take()),
    );
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(std::process::Output {
                    status,
                    stdout: out_h.join().unwrap_or_default(),
                    stderr: err_h.join().unwrap_or_default(),
                });
            }
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(25)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("command timed out after {}s", timeout.as_secs()));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting for command: {e}"));
            }
        }
    }
}

fn harden_private_permissions(path: &Path, is_dir: bool) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("failed to set {mode:o} permissions on {}: {e}", path.display()))?;
    }
    #[cfg(windows)]
    {
        let sid = current_windows_user_sid()?;
        let (sys_grant, user_grant) = if is_dir {
            ("*S-1-5-18:(OI)(CI)F", format!("*{sid}:(OI)(CI)F"))
        } else {
            ("*S-1-5-18:F", format!("*{sid}:F"))
        };
        let path_str = path.to_string_lossy().into_owned();
        let mut cmd = hidden_system_command("icacls.exe");
        cmd.args([
            path_str.as_str(),
            "/inheritance:r",
            "/grant:r",
            sys_grant,
            user_grant.as_str(),
        ]);
        let out = run_command_with_timeout(cmd, Duration::from_secs(10))?;
        if !out.status.success() {
            return Err(format!(
                "icacls failed on {}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (path, is_dir);
    Ok(())
}

pub(crate) fn harden_private_dir_permissions(path: &Path) -> Result<(), String> {
    harden_private_permissions(path, true)
}

pub(crate) fn harden_private_file_permissions(path: &Path) -> Result<(), String> {
    harden_private_permissions(path, false)
}

fn atomic_write_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    if private {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("failed to create dir {}: {e}", dir.display()))?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir).map_err(|e| format!("failed to create dir {}: {e}", dir.display()))?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file.tmp");
    let tmp_path = dir.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let res: Result<(), String> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create {}: {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync {}: {e}", tmp_path.display()))?;
        drop(f);
        if private {
            harden_private_file_permissions(&tmp_path)?;
        }
        std::fs::rename(&tmp_path, path).map_err(|e| format!("failed to replace {}: {e}", path.display()))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res
}

pub(crate) fn atomic_write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_file(path, bytes, true)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaStatus {
    pub ready: bool,
    pub ca_cert_path: String,
    pub ca_bundle_path: String,
    pub fingerprint_sha1: String,
    pub fingerprint_sha256: String,
    pub subject: String,
    pub not_after: String,
    pub installed_in_os_store: bool,
    pub os_trust_supported: bool,
    pub os_trust_detail: String,
}

pub trait CaTrustAdapter: Send + Sync {
    fn platform_supported(&self) -> bool;
    fn is_trusted(&self, sha1_thumbprint: &str, cert_path: &Path) -> Result<bool, String>;
    fn install_trust(&self, sha1_thumbprint: &str, cert_path: &Path) -> Result<String, String>;
    fn remove_trust(&self, sha1_thumbprint: &str, cert_path: &Path) -> Result<String, String>;
    fn system_roots_pem(&self) -> Option<String>;
}

pub struct RealCaTrustAdapter;

#[cfg(windows)]
fn run_certutil(args: &[&str], err_prefix: &str) -> Result<std::process::Output, String> {
    let mut cmd = hidden_system_command("certutil.exe");
    cmd.args(args);
    let out = run_command_with_timeout(cmd, TRUST_CMD_TIMEOUT).map_err(|e| format!("failed to run certutil: {e}"))?;
    if !err_prefix.is_empty() && !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = if !err.is_empty() {
            err
        } else {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        return Err(format!("{err_prefix}: {detail}"));
    }
    Ok(out)
}

impl CaTrustAdapter for RealCaTrustAdapter {
    fn platform_supported(&self) -> bool {
        cfg!(any(windows, target_os = "macos", target_os = "linux"))
    }

    fn is_trusted(&self, sha1: &str, _cert_path: &Path) -> Result<bool, String> {
        let _guard = TRUST_CMD_LOCK.lock();
        #[cfg(windows)]
        {
            Ok(run_certutil(&["-user", "-verifystore", "Root", sha1], "")?
                .status
                .success())
        }
        #[cfg(target_os = "macos")]
        {
            let kc = macos_login_keychain()?;
            let mut cmd = Command::new("security");
            cmd.args([
                "find-certificate",
                "-c",
                CA_COMMON_NAME,
                "-Z",
                kc.to_string_lossy().as_ref(),
            ]);
            let out =
                run_command_with_timeout(cmd, TRUST_CMD_TIMEOUT).map_err(|e| format!("failed to run security: {e}"))?;
            Ok(out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .to_ascii_uppercase()
                    .contains(&sha1.to_ascii_uppercase()))
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            if std::fs::read_to_string("/usr/local/share/ca-certificates/hide-go-ca.crt")
                .ok()
                .and_then(|pem| decode_pem(&pem, "CERTIFICATE").ok())
                .is_some_and(|der| sha1_hex(&der).eq_ignore_ascii_case(sha1))
            {
                return Ok(true);
            }
            if let Some(nss) = linux_nss_db_dir() {
                let mut cmd = Command::new("certutil");
                cmd.args([
                    "-L",
                    "-d",
                    &format!("sql:{}", nss.display()),
                    "-n",
                    CA_COMMON_NAME,
                    "-a",
                ]);
                if let Ok(out) = run_command_with_timeout(cmd, TRUST_CMD_TIMEOUT) {
                    if out.status.success()
                        && decode_pem(&String::from_utf8_lossy(&out.stdout), "CERTIFICATE")
                            .is_ok_and(|der| sha1_hex(&der).eq_ignore_ascii_case(sha1))
                    {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
    }

    fn install_trust(&self, _sha1: &str, cert_path: &Path) -> Result<String, String> {
        let _guard = TRUST_CMD_LOCK.lock();
        #[cfg(windows)]
        {
            let cert_str = cert_path.to_string_lossy().into_owned();
            run_certutil(
                &["-user", "-addstore", "Root", &cert_str],
                "failed to import root CA into Windows CurrentUser store",
            )?;
            Ok("Installed in Windows CurrentUser Trusted Root Certification Authorities".to_string())
        }
        #[cfg(target_os = "macos")]
        {
            let kc = macos_login_keychain()?;
            let mut cmd = Command::new("security");
            cmd.args([
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                kc.to_string_lossy().as_ref(),
                cert_path.to_string_lossy().as_ref(),
            ]);
            let out =
                run_command_with_timeout(cmd, TRUST_CMD_TIMEOUT).map_err(|e| format!("failed to run security: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "failed to import root CA into macOS login keychain: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok("Installed in macOS login keychain as trusted root".to_string())
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            if let Some(nss) = linux_nss_db_dir() {
                let mut cmd = Command::new("certutil");
                cmd.args([
                    "-A",
                    "-d",
                    &format!("sql:{}", nss.display()),
                    "-n",
                    CA_COMMON_NAME,
                    "-t",
                    "C,,",
                    "-i",
                    cert_path.to_string_lossy().as_ref(),
                ]);
                if run_command_with_timeout(cmd, TRUST_CMD_TIMEOUT).is_ok_and(|o| o.status.success()) {
                    return Ok("Installed in user NSS database (~/.pki/nssdb)".to_string());
                }
            }
            Err(format!("System root CA installation on Linux requires administrator privileges. Run: sudo cp '{}' /usr/local/share/ca-certificates/hide-go-ca.crt && sudo update-ca-certificates", cert_path.display()))
        }
    }

    fn remove_trust(&self, sha1: &str, _cert_path: &Path) -> Result<String, String> {
        let _guard = TRUST_CMD_LOCK.lock();
        #[cfg(windows)]
        {
            run_certutil(
                &["-user", "-delstore", "Root", sha1],
                "failed to remove root CA from Windows store",
            )?;
            Ok("Removed from Windows CurrentUser Root store".to_string())
        }
        #[cfg(target_os = "macos")]
        {
            let kc = macos_login_keychain()?;
            let mut cmd = Command::new("security");
            cmd.args(["delete-certificate", "-Z", sha1, kc.to_string_lossy().as_ref()]);
            let out =
                run_command_with_timeout(cmd, TRUST_CMD_TIMEOUT).map_err(|e| format!("failed to run security: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "failed to remove root CA from macOS login keychain: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok("Removed from macOS login keychain".to_string())
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            let _ = sha1;
            if let Some(nss) = linux_nss_db_dir() {
                let mut cmd = Command::new("certutil");
                cmd.args(["-D", "-d", &format!("sql:{}", nss.display()), "-n", CA_COMMON_NAME]);
                if run_command_with_timeout(cmd, TRUST_CMD_TIMEOUT).is_ok_and(|o| o.status.success()) {
                    return Ok("Removed from user NSS database".to_string());
                }
            }
            Ok("No user NSS certificate entry found".to_string())
        }
    }

    fn system_roots_pem(&self) -> Option<String> {
        let _guard = TRUST_CMD_LOCK.lock();
        #[cfg(windows)]
        {
            if let Some(pem) = windows_native_system_roots_pem() {
                return Some(pem);
            }
            const SCRIPT: &str = "$seen=@{};$now=[DateTime]::UtcNow;$sb=New-Object System.Text.StringBuilder;foreach($loc in @('LocalMachine','CurrentUser')){$s=New-Object System.Security.Cryptography.X509Certificates.X509Store('Root',$loc);try{$s.Open('ReadOnly');foreach($c in $s.Certificates){if($c.Subject -like '*Hide-Go Local Privacy CA*' -or $c.NotAfter.ToUniversalTime() -lt $now -or $c.NotBefore.ToUniversalTime() -gt $now -or $seen.ContainsKey($c.Thumbprint)){continue};$seen[$c.Thumbprint]=$true;[void]$sb.AppendLine('-----BEGIN CERTIFICATE-----');[void]$sb.AppendLine([Convert]::ToBase64String($c.RawData,'InsertLineBreaks'));[void]$sb.AppendLine('-----END CERTIFICATE-----')}}finally{$s.Close()}};[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;[Console]::Write($sb.ToString())";
            let mut cmd = hidden_system_command(r"WindowsPowerShell\v1.0\powershell.exe");
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]);
            let out = run_command_with_timeout(cmd, SYSTEM_ROOTS_TIMEOUT).ok()?;
            let pem = out
                .status
                .success()
                .then(|| String::from_utf8_lossy(&out.stdout).into_owned())?;
            pem.contains("BEGIN CERTIFICATE").then_some(pem)
        }
        #[cfg(target_os = "macos")]
        {
            std::fs::read_to_string("/etc/ssl/cert.pem").ok()
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/ssl/cert.pem",
            ]
            .into_iter()
            .find_map(|p| {
                std::fs::read_to_string(p)
                    .ok()
                    .filter(|t| t.contains("BEGIN CERTIFICATE"))
            })
        }
    }
}

#[cfg(windows)]
fn windows_native_system_roots_pem() -> Option<String> {
    use core::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct CertContext {
        cert_encoding_type: u32,
        cert_encoded: *const u8,
        cert_encoded_len: u32,
        cert_info: *const c_void,
        cert_store: *mut c_void,
    }

    const CERT_STORE_PROV_SYSTEM_W: *const c_void = 10usize as *const c_void;
    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
    const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 1 << 16;
    const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 2 << 16;

    #[link(name = "crypt32")]
    extern "system" {
        fn CertOpenStore(
            lpsz_store_provider: *const c_void,
            encoding_type: u32,
            h_crypt_prov: usize,
            flags: u32,
            pv_para: *const c_void,
        ) -> *mut c_void;
        fn CertEnumCertificatesInStore(
            h_cert_store: *mut c_void,
            p_prev_cert_context: *const CertContext,
        ) -> *const CertContext;
        fn CertCloseStore(h_cert_store: *mut c_void, flags: u32) -> i32;
    }

    let store_name: Vec<u16> = std::ffi::OsStr::new("ROOT").encode_wide().chain([0]).collect();
    let now = Utc::now();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = String::new();
    for loc in [CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_SYSTEM_STORE_CURRENT_USER] {
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                loc | CERT_STORE_READONLY_FLAG,
                store_name.as_ptr() as *const c_void,
            )
        };
        if store.is_null() {
            continue;
        }
        let mut prev: *const CertContext = std::ptr::null();
        loop {
            let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
            if ctx.is_null() {
                break;
            }
            prev = ctx;
            let (ptr, len) = unsafe { ((*ctx).cert_encoded, (*ctx).cert_encoded_len as usize) };
            if ptr.is_null() || len == 0 || len > 65_536 {
                continue;
            }
            let der = unsafe { std::slice::from_raw_parts(ptr, len) };
            if der
                .windows(CA_COMMON_NAME.len())
                .any(|w| w == CA_COMMON_NAME.as_bytes())
            {
                continue;
            }
            if let Ok(tbs) = parse_x509_tbs(der) {
                if tbs.not_after <= now {
                    continue;
                }
            }
            if seen.insert(sha1_hex(der)) {
                out.push_str(&encode_pem("CERTIFICATE", der));
            }
        }
        unsafe {
            CertCloseStore(store, 0);
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(target_os = "macos")]
fn macos_login_keychain() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or("cannot resolve HOME")?;
    Ok(home.join("Library/Keychains/login.keychain-db"))
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn linux_nss_db_dir() -> Option<PathBuf> {
    let db = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)?
        .join(".pki/nssdb");
    db.is_dir().then_some(db)
}

#[derive(Default)]
pub struct MockCaTrustAdapter {
    trusted: Mutex<HashSet<String>>,
    extra_roots_pem: Mutex<Option<String>>,
}

impl MockCaTrustAdapter {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_system_roots(pem: impl Into<String>) -> Self {
        Self {
            trusted: Mutex::new(HashSet::new()),
            extra_roots_pem: Mutex::new(Some(pem.into())),
        }
    }
}

impl CaTrustAdapter for MockCaTrustAdapter {
    fn platform_supported(&self) -> bool {
        true
    }
    fn is_trusted(&self, sha1: &str, _: &Path) -> Result<bool, String> {
        Ok(self.trusted.lock().contains(sha1))
    }
    fn install_trust(&self, sha1: &str, _: &Path) -> Result<String, String> {
        self.trusted.lock().insert(sha1.to_string());
        Ok("mock trust installed".to_string())
    }
    fn remove_trust(&self, sha1: &str, _: &Path) -> Result<String, String> {
        self.trusted.lock().remove(sha1);
        Ok("mock trust removed".to_string())
    }
    fn system_roots_pem(&self) -> Option<String> {
        self.extra_roots_pem.lock().clone()
    }
}

struct CachedLeaf {
    server_config: Arc<ServerConfig>,
    created_at: Instant,
}

pub struct CaManager {
    ca_dir: Option<PathBuf>,
    ca_cert_der: Vec<u8>,
    ca_cert_pem: String,
    ca_subject_der: Vec<u8>,
    ca_ski: [u8; 20],
    ca_key: EcdsaKeyPair,
    not_after: DateTime<Utc>,
    fingerprint_sha1: String,
    fingerprint_sha256: String,
    trust_adapter: Arc<dyn CaTrustAdapter>,
    leaf_cache: RwLock<HashMap<String, CachedLeaf>>,
    mint_semaphore: Arc<Semaphore>,
    rng: SystemRandom,
    tls_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl CaManager {
    pub fn default_ca_dir() -> Option<PathBuf> {
        crate::config::HideConfig::default_path().and_then(|p| p.parent().map(|d| d.join("ca")))
    }

    pub fn load_or_create(ca_dir: PathBuf, trust_adapter: Arc<dyn CaTrustAdapter>) -> Result<Self, String> {
        static CA_INIT_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
        let _init_guard = CA_INIT_LOCK.lock();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&ca_dir)
                .map_err(|e| format!("failed to create CA directory {}: {e}", ca_dir.display()))?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&ca_dir)
            .map_err(|e| format!("failed to create CA directory {}: {e}", ca_dir.display()))?;
        harden_private_dir_permissions(&ca_dir)?;
        let (cert_path, key_path) = (ca_dir.join(CA_CERT_FILENAME), ca_dir.join(CA_KEY_FILENAME));
        let rng = SystemRandom::new();
        if cert_path.exists() || key_path.exists() {
            if !cert_path.is_file() || !key_path.is_file() {
                return Err(format!(
                    "incomplete CA files in {}; refusing to overwrite existing CA state",
                    ca_dir.display()
                ));
            }
            return Self::try_load_existing(&ca_dir, &cert_path, &key_path, &rng, trust_adapter);
        }
        Self::generate_and_persist(Some(ca_dir), &rng, trust_adapter)
    }

    pub fn ephemeral(trust_adapter: Arc<dyn CaTrustAdapter>) -> Result<Self, String> {
        Self::generate_and_persist(None, &SystemRandom::new(), trust_adapter)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_init(
        ca_dir: Option<PathBuf>,
        ca_cert_der: Vec<u8>,
        ca_cert_pem: String,
        ca_subject_der: Vec<u8>,
        ca_ski: [u8; 20],
        ca_key: EcdsaKeyPair,
        not_after: DateTime<Utc>,
        trust_adapter: Arc<dyn CaTrustAdapter>,
    ) -> Self {
        let mgr = Self {
            ca_dir,
            fingerprint_sha1: sha1_hex(&ca_cert_der),
            fingerprint_sha256: sha256_colon_hex(&ca_cert_der),
            ca_cert_der,
            ca_cert_pem,
            ca_subject_der,
            ca_ski,
            ca_key,
            not_after,
            trust_adapter,
            leaf_cache: RwLock::new(HashMap::new()),
            mint_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_LEAF_MINTS)),
            rng: SystemRandom::new(),
            tls_provider: Arc::new(rustls::crypto::ring::default_provider()),
        };
        mgr.ensure_bundle_file();
        mgr
    }

    fn try_load_existing(
        ca_dir: &Path,
        cert_path: &Path,
        key_path: &Path,
        rng: &SystemRandom,
        trust_adapter: Arc<dyn CaTrustAdapter>,
    ) -> Result<Self, String> {
        let _ = harden_private_file_permissions(key_path);
        let cert_pem = std::fs::read_to_string(cert_path).map_err(|e| e.to_string())?;
        let mut key_pem = std::fs::read_to_string(key_path).map_err(|e| e.to_string())?;
        let cert_der = decode_pem(&cert_pem, "CERTIFICATE")?;
        let mut key_der = decode_pem(&key_pem, "PRIVATE KEY")?;
        zeroize_string(&mut key_pem);
        let key_res = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_der, rng)
            .map_err(|e| format!("invalid CA private key: {e:?}"));
        zeroize_bytes(&mut key_der);
        let ca_key = key_res?;
        let spki = build_ec_p256_spki(ca_key.public_key().as_ref());
        let meta = parse_x509_tbs(&cert_der)?;
        if meta.spki_der != spki {
            return Err("CA certificate public key does not match private key".to_string());
        }
        if Utc::now() > meta.not_after {
            return Err("CA certificate has expired".to_string());
        }
        Ok(Self::finish_init(
            Some(ca_dir.to_path_buf()),
            cert_der,
            cert_pem,
            meta.subject_der,
            compute_ski(&spki),
            ca_key,
            meta.not_after,
            trust_adapter,
        ))
    }

    fn generate_and_persist(
        ca_dir: Option<PathBuf>,
        rng: &SystemRandom,
        trust_adapter: Arc<dyn CaTrustAdapter>,
    ) -> Result<Self, String> {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
            .map_err(|_| "failed to generate CA ECDSA P-256 keypair".to_string())?;
        let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), rng)
            .map_err(|e| format!("failed to parse generated CA keypair: {e:?}"))?;
        let now_raw = Utc::now();
        let now = DateTime::from_timestamp(now_raw.timestamp(), 0).unwrap_or(now_raw);
        let (not_before, not_after) = (now - ChronoDuration::days(1), now + ChronoDuration::days(3650));
        let serial = random_serial(rng)?;
        let ca_subject_der = build_name_der(CA_COMMON_NAME, Some(CA_ORG_NAME));
        let spki = build_ec_p256_spki(ca_key.public_key().as_ref());
        let ca_ski = compute_ski(&spki);
        let ca_cert_der = build_signed_x509(
            &serial,
            &ca_subject_der,
            &ca_subject_der,
            not_before,
            not_after,
            &spki,
            &[
                der_extension(&[2, 5, 29, 19], true, &der_sequence(&[&der_boolean(true)])),
                der_extension(&[2, 5, 29, 15], true, &der_bit_string(1, &[0x06])),
                der_extension(&[2, 5, 29, 14], false, &der_tlv(0x04, &ca_ski)),
            ],
            &ca_key,
            rng,
        )?;
        let ca_cert_pem = encode_pem("CERTIFICATE", &ca_cert_der);
        let mut ca_key_pem = encode_pem("PRIVATE KEY", pkcs8.as_ref());
        if let Some(dir) = &ca_dir {
            let (cert_path, key_path) = (dir.join(CA_CERT_FILENAME), dir.join(CA_KEY_FILENAME));
            let key_res = atomic_write_private_file(&key_path, ca_key_pem.as_bytes());
            zeroize_string(&mut ca_key_pem);
            key_res?;
            if let Err(err) = atomic_write_file(&cert_path, ca_cert_pem.as_bytes(), false) {
                let _ = std::fs::remove_file(&key_path);
                return Err(err);
            }
        } else {
            zeroize_string(&mut ca_key_pem);
        }
        Ok(Self::finish_init(
            ca_dir,
            ca_cert_der,
            ca_cert_pem,
            ca_subject_der,
            ca_ski,
            ca_key,
            not_after,
            trust_adapter,
        ))
    }

    fn ensure_bundle_file(&self) {
        let Some(dir) = &self.ca_dir else { return };
        let bp = dir.join(CA_BUNDLE_FILENAME);
        if bp.is_file()
            && std::fs::read_to_string(&bp).is_ok_and(|s| {
                s.contains(self.ca_cert_pem.trim()) && s.matches("-----BEGIN CERTIFICATE-----").count() >= 2
            })
        {
            return;
        }
        self.rebuild_bundle_file();
    }

    fn rebuild_bundle_file(&self) {
        let Some(dir) = &self.ca_dir else { return };
        let bp = dir.join(CA_BUNDLE_FILENAME);
        let mut content = self.trust_adapter.system_roots_pem().unwrap_or_default();
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&self.ca_cert_pem);
        if let Err(err) = atomic_write_file(&bp, content.as_bytes(), false) {
            tracing::warn!("failed to write CA bundle {}: {err}", bp.display());
        }
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }
    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }
    pub fn ca_cert_path(&self) -> Option<PathBuf> {
        self.ca_dir.as_ref().map(|d| d.join(CA_CERT_FILENAME))
    }
    pub fn ca_bundle_path(&self) -> Option<PathBuf> {
        self.ca_dir.as_ref().map(|d| d.join(CA_BUNDLE_FILENAME))
    }

    pub fn status(&self) -> CaStatus {
        let cert_path = self.ca_cert_path().unwrap_or_default();
        let bundle_path = self.ca_bundle_path().unwrap_or_default();
        let supported = self.trust_adapter.platform_supported();
        let (trusted, detail) = if supported {
            match self.trust_adapter.is_trusted(&self.fingerprint_sha1, &cert_path) {
                Ok(true) => (true, "已在当前用户受信任根证书存储中".to_string()),
                Ok(false) => (false, "尚未导入系统受信任根证书存储".to_string()),
                Err(err) => (false, format!("检测信任状态失败: {err}")),
            }
        } else {
            (false, "当前平台不支持自动根证书导入".to_string())
        };
        CaStatus {
            ready: true,
            ca_cert_path: cert_path.to_string_lossy().into_owned(),
            ca_bundle_path: bundle_path.to_string_lossy().into_owned(),
            fingerprint_sha1: self.fingerprint_sha1.clone(),
            fingerprint_sha256: self.fingerprint_sha256.clone(),
            subject: format!("CN={CA_COMMON_NAME}, O={CA_ORG_NAME}"),
            not_after: self.not_after.to_rfc3339(),
            installed_in_os_store: trusted,
            os_trust_supported: supported,
            os_trust_detail: detail,
        }
    }

    pub fn install_trust(&self) -> Result<CaStatus, String> {
        let cert_path = self.ca_cert_path().ok_or("临时内存 CA 无法导入系统存储")?;
        let msg = self.trust_adapter.install_trust(&self.fingerprint_sha1, &cert_path)?;
        self.rebuild_bundle_file();
        let mut st = self.status();
        st.os_trust_detail = msg;
        Ok(st)
    }

    pub fn remove_trust(&self) -> Result<CaStatus, String> {
        let cert_path = self.ca_cert_path().ok_or("临时内存 CA 无需移除")?;
        let msg = self.trust_adapter.remove_trust(&self.fingerprint_sha1, &cert_path)?;
        let mut st = self.status();
        st.os_trust_detail = msg;
        Ok(st)
    }

    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        let normalized = validate_leaf_host(host)?;
        if let Some(cfg) = self.cached_leaf(&normalized) {
            return Ok(cfg);
        }
        let cfg = self.mint_server_config(&normalized)?;
        self.insert_cached_leaf(normalized, cfg.clone());
        Ok(cfg)
    }

    pub async fn server_config_for_host_async(self: &Arc<Self>, host: &str) -> Result<Arc<ServerConfig>, String> {
        let normalized = validate_leaf_host(host)?;
        if let Some(cfg) = self.cached_leaf(&normalized) {
            return Ok(cfg);
        }
        let _permit = self
            .mint_semaphore
            .acquire()
            .await
            .map_err(|_| "CA mint semaphore closed")?;
        if let Some(cfg) = self.cached_leaf(&normalized) {
            return Ok(cfg);
        }
        let (this, host_owned) = (self.clone(), normalized.clone());
        let cfg = tokio::task::spawn_blocking(move || this.mint_server_config(&host_owned))
            .await
            .map_err(|_| "leaf certificate minting task panicked".to_string())??;
        self.insert_cached_leaf(normalized, cfg.clone());
        Ok(cfg)
    }

    fn cached_leaf(&self, normalized: &str) -> Option<Arc<ServerConfig>> {
        self.leaf_cache
            .read()
            .get(normalized)
            .filter(|e| e.created_at.elapsed() < Duration::from_secs(LEAF_CACHE_REFRESH_SECS))
            .map(|e| e.server_config.clone())
    }

    fn insert_cached_leaf(&self, normalized: String, server_config: Arc<ServerConfig>) {
        let mut cache = self.leaf_cache.write();
        if cache.len() >= LEAF_CACHE_MAX_ENTRIES && !cache.contains_key(&normalized) {
            if let Some(k) = cache.iter().min_by_key(|(_, v)| v.created_at).map(|(k, _)| k.clone()) {
                cache.remove(&k);
            }
        }
        cache.insert(
            normalized,
            CachedLeaf {
                server_config,
                created_at: Instant::now(),
            },
        );
    }

    fn mint_server_config(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.rng)
            .map_err(|_| "failed to generate leaf ECDSA P-256 key".to_string())?;
        let leaf_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &self.rng)
            .map_err(|e| format!("failed to parse leaf key: {e:?}"))?;
        let now = Utc::now();
        let serial = random_serial(&self.rng)?;
        let cn = if host.len() > 64 {
            "Hide-Go Intercepted Host"
        } else {
            host
        };
        let spki = build_ec_p256_spki(leaf_key.public_key().as_ref());
        let leaf_ski = compute_ski(&spki);
        let san_gn = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => der_tlv(0x87, &v4.octets()),
            Ok(IpAddr::V6(v6)) => der_tlv(0x87, &v6.octets()),
            Err(_) => der_tlv(0x82, host.as_bytes()),
        };
        let leaf_der = build_signed_x509(
            &serial,
            &self.ca_subject_der,
            &build_name_der(cn, Some("Hide-Go Leaf")),
            now - ChronoDuration::days(1),
            now + ChronoDuration::days(LEAF_TTL_DAYS),
            &spki,
            &[
                der_extension(&[2, 5, 29, 19], true, &der_sequence(&[])),
                der_extension(&[2, 5, 29, 15], true, &der_bit_string(7, &[0x80])),
                der_extension(
                    &[2, 5, 29, 37],
                    false,
                    &der_sequence(&[&der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 1])]),
                ),
                der_extension(&[2, 5, 29, 17], false, &der_sequence(&[&san_gn])),
                der_extension(&[2, 5, 29, 14], false, &der_tlv(0x04, &leaf_ski)),
                der_extension(&[2, 5, 29, 35], false, &der_sequence(&[&der_tlv(0x80, &self.ca_ski)])),
            ],
            &self.ca_key,
            &self.rng,
        )?;
        let mut sc = ServerConfig::builder_with_provider(self.tls_provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol versions failed: {e}"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(leaf_der),
                    CertificateDer::from(self.ca_cert_der.clone()),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec())),
            )
            .map_err(|e| format!("rustls server cert config failed: {e}"))?;
        sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(sc))
    }
}

pub(crate) fn validate_leaf_host(host: &str) -> Result<String, String> {
    let trimmed = host.trim();
    let norm = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 253 {
        return Err("invalid target host length".to_string());
    }
    if norm.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("target host contains forbidden control or whitespace characters".to_string());
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if norm.contains('*') || !norm.is_ascii() {
        return Err("wildcard or non-ASCII DNS hostnames are not permitted for leaf minting".to_string());
    }
    for label in norm.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label in target host".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("invalid DNS label hyphen placement".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err("target host contains invalid DNS characters".to_string());
        }
    }
    Ok(norm)
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let enc = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in enc.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn decode_pem(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
    let start = pem.find(&begin).ok_or_else(|| format!("missing PEM header {begin}"))? + begin.len();
    let rest = &pem[start..];
    let stop = rest.find(&end).ok_or_else(|| format!("missing PEM footer {end}"))?;
    let body: String = rest[..stop].chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(body)
        .map_err(|e| format!("invalid PEM base64 for {label}: {e}"))
}

fn sha1_hex(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

fn sha256_colon_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn random_serial(rng: &SystemRandom) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 16];
    ring::rand::SecureRandom::fill(rng, &mut buf).map_err(|_| "RNG failure".to_string())?;
    buf[0] &= 0x7F;
    if buf[0] == 0 {
        buf[0] = 0x01;
    }
    Ok(buf.to_vec())
}

fn compute_ski(spki_der: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, spki_der).as_ref());
    out
}

// ===== Minimal RFC 5280 ASN.1 DER X.509 v3 Encoder / Parser =====

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(6 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = (len as u32).to_be_bytes();
        let start = be.iter().position(|&b| b != 0).unwrap_or(3);
        out.push(0x80 | (4 - start) as u8);
        out.extend_from_slice(&be[start..]);
    }
    out.extend_from_slice(content);
    out
}

fn der_concat(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    parts.iter().for_each(|p| inner.extend_from_slice(p));
    der_tlv(tag, &inner)
}
fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    der_concat(0x30, parts)
}
fn der_boolean(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}
fn der_bit_string(unused: u8, data: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(1 + data.len());
    inner.push(unused);
    inner.extend_from_slice(data);
    der_tlv(0x03, &inner)
}
fn der_integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let trimmed = bytes.iter().position(|&b| b != 0).map_or(&[0u8][..], |i| &bytes[i..]);
    if trimmed[0] & 0x80 != 0 {
        let mut p = Vec::with_capacity(trimmed.len() + 1);
        p.push(0);
        p.extend_from_slice(trimmed);
        der_tlv(0x02, &p)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    if arcs.len() >= 2 {
        body.push((arcs[0] * 40 + arcs[1]) as u8);
        for &(mut v) in &arcs[2..] {
            let (mut buf, mut idx) = ([0u8; 5], 4);
            buf[4] = (v & 0x7F) as u8;
            v >>= 7;
            while v > 0 {
                idx -= 1;
                buf[idx] = ((v & 0x7F) as u8) | 0x80;
                v >>= 7;
            }
            body.extend_from_slice(&buf[idx..]);
        }
    }
    der_tlv(0x06, &body)
}

fn der_x509_time(dt: DateTime<Utc>) -> Vec<u8> {
    let y = dt.year();
    if (1950..=2049).contains(&y) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            y.rem_euclid(100),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            y,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, s.as_bytes())
    }
}

struct ParsedCertTbs {
    not_after: DateTime<Utc>,
    subject_der: Vec<u8>,
    spki_der: Vec<u8>,
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);
type DerSlices<'a> = (&'a [u8], &'a [u8], &'a [u8]);

fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_string());
    }
    let (tag, lb) = (input[0], input[1]);
    let (hdr, len) = if lb < 0x80 {
        (2, lb as usize)
    } else {
        let n = (lb & 0x7F) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("invalid DER length".to_string());
        }
        (
            2 + n,
            input[2..2 + n].iter().fold(0usize, |acc, &b| (acc << 8) | b as usize),
        )
    };
    let end = hdr
        .checked_add(len)
        .filter(|&e| e <= input.len())
        .ok_or("DER length exceeds buffer")?;
    Ok((tag, &input[..end], &input[hdr..end], &input[end..]))
}

fn parse_der_x509_time(tag: u8, bytes: &[u8]) -> Result<DateTime<Utc>, String> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| "non-UTF8 X.509 time")?
        .strip_suffix('Z')
        .ok_or("X.509 time missing Z suffix")?;
    if !s.is_ascii() {
        return Err("non-ASCII X.509 time".to_string());
    }
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i32 = s[..2].parse().map_err(|_| "invalid UTCTime year")?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (
            s[..4].parse::<i32>().map_err(|_| "invalid GeneralizedTime year")?,
            &s[4..],
        ),
        _ => return Err("invalid X.509 time".to_string()),
    };
    let p2 = |i: usize| rest[i..i + 2].parse::<u32>().map_err(|_| "invalid time field");
    let date = NaiveDate::from_ymd_opt(year, p2(0)?, p2(2)?).ok_or("invalid X.509 date")?;
    let time = chrono::NaiveTime::from_hms_opt(p2(4)?, p2(6)?, p2(8)?).ok_or("invalid X.509 hms")?;
    Ok(Utc.from_utc_datetime(&NaiveDateTime::new(date, time)))
}

fn expect_tlv<'a>(input: &'a [u8], expected: u8, name: &str) -> Result<DerSlices<'a>, String> {
    let (tag, full, inner, rest) = read_der_tlv(input)?;
    if tag != expected {
        return Err(format!("missing X.509 {name}"));
    }
    Ok((full, inner, rest))
}

fn parse_x509_tbs(cert_der: &[u8]) -> Result<ParsedCertTbs, String> {
    let (_, cert_inner, trailing) = expect_tlv(cert_der, 0x30, "Certificate outer SEQUENCE")?;
    if !trailing.is_empty() {
        return Err("invalid X.509 Certificate outer SEQUENCE".to_string());
    }
    let (_, mut cur, _) = expect_tlv(cert_inner, 0x30, "TBSCertificate SEQUENCE")?;
    if cur.first().copied() == Some(0xA0) {
        cur = read_der_tlv(cur)?.3;
    }
    cur = expect_tlv(cur, 0x02, "serialNumber")?.2;
    cur = expect_tlv(cur, 0x30, "signature algorithm")?.2;
    cur = expect_tlv(cur, 0x30, "issuer")?.2;
    let (_, validity_inner, rest) = expect_tlv(cur, 0x30, "validity")?;
    let (nb_t, _, nb_b, val_rest) = read_der_tlv(validity_inner)?;
    let _ = parse_der_x509_time(nb_t, nb_b)?;
    let (na_t, _, na_b, val_trail) = read_der_tlv(val_rest)?;
    if !val_trail.is_empty() {
        return Err("unexpected trailing bytes in X.509 validity".to_string());
    }
    let not_after = parse_der_x509_time(na_t, na_b)?;
    let (subject_tlv, _, rest) = expect_tlv(rest, 0x30, "subject")?;
    let (spki_tlv, _, _) = expect_tlv(rest, 0x30, "subjectPublicKeyInfo")?;
    Ok(ParsedCertTbs {
        not_after,
        subject_der: subject_tlv.to_vec(),
        spki_der: spki_tlv.to_vec(),
    })
}

fn build_name_der(common_name: &str, org: Option<&str>) -> Vec<u8> {
    let mk_rdn =
        |oid: &[u32], val: &str| der_concat(0x31, &[&der_sequence(&[&der_oid(oid), &der_tlv(0x0C, val.as_bytes())])]);
    let mut rdns = Vec::new();
    if let Some(o) = org {
        rdns.push(mk_rdn(&[2, 5, 4, 10], o));
    }
    rdns.push(mk_rdn(&[2, 5, 4, 3], common_name));
    let refs: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    der_sequence(&refs)
}

fn build_ec_p256_spki(pub_key: &[u8]) -> Vec<u8> {
    let alg = der_sequence(&[
        &der_oid(&[1, 2, 840, 10045, 2, 1]),
        &der_oid(&[1, 2, 840, 10045, 3, 1, 7]),
    ]);
    der_sequence(&[&alg, &der_bit_string(0, pub_key)])
}

fn der_extension(oid: &[u32], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let (o, oct) = (der_oid(oid), der_tlv(0x04, value_der));
    if critical {
        der_sequence(&[&o, &der_boolean(true), &oct])
    } else {
        der_sequence(&[&o, &oct])
    }
}

#[allow(clippy::too_many_arguments)]
fn build_signed_x509(
    serial: &[u8],
    issuer_der: &[u8],
    subject_der: &[u8],
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    spki_der: &[u8],
    extensions: &[Vec<u8>],
    signing_key: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> Result<Vec<u8>, String> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
    let serial_der = der_integer_unsigned(serial);
    let sig_alg = der_sequence(&[&der_oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let validity = der_sequence(&[&der_x509_time(not_before), &der_x509_time(not_after)]);
    let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let ext_explicit = der_tlv(0xA3, &der_sequence(&ext_refs));
    let tbs = der_sequence(&[
        &version,
        &serial_der,
        &sig_alg,
        issuer_der,
        &validity,
        subject_der,
        spki_der,
        &ext_explicit,
    ]);
    let sig = signing_key
        .sign(rng, &tbs)
        .map_err(|_| "ECDSA signing failed".to_string())?;
    Ok(der_sequence(&[&tbs, &sig_alg, &der_bit_string(0, sig.as_ref())]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("hide-go-ca-test-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ca_persists_reloads_and_tracks_mock_trust() {
        let tmp = TempDir::new();
        let adapter = Arc::new(MockCaTrustAdapter::with_system_roots(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ));
        let mgr1 = CaManager::load_or_create(tmp.0.clone(), adapter.clone()).unwrap();
        let st1 = mgr1.status();
        assert!(st1.ready && !st1.installed_in_os_store);
        assert!(Path::new(&st1.ca_cert_path).is_file() && Path::new(&st1.ca_bundle_path).is_file());
        let bundle = std::fs::read_to_string(&st1.ca_bundle_path).unwrap();
        assert!(bundle.contains("AAAA") && bundle.contains(mgr1.ca_cert_pem().trim()));

        let mgr2 = CaManager::load_or_create(tmp.0.clone(), adapter).unwrap();
        assert_eq!(
            (mgr2.status().fingerprint_sha256, mgr2.status().fingerprint_sha1),
            (st1.fingerprint_sha256, st1.fingerprint_sha1)
        );
        assert!(mgr2.install_trust().unwrap().installed_in_os_store);
        assert!(!mgr2.remove_trust().unwrap().installed_in_os_store);
    }

    #[tokio::test]
    async fn minted_leaf_cert_completes_real_rustls_handshake_for_dns_and_ip() {
        let mgr = CaManager::ephemeral(Arc::new(MockCaTrustAdapter::new())).unwrap();
        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(CertificateDer::from(mgr.ca_cert_der().to_vec()))
            .unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        for host in ["api.openai.com", "127.0.0.1"] {
            let acceptor = TlsAcceptor::from(mgr.server_config_for_host(host).unwrap());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                tls.write_all(b"pong").await.unwrap();
                tls.shutdown().await.unwrap();
            });
            let mut tls = TlsConnector::from(client_cfg.clone())
                .connect(
                    rustls::pki_types::ServerName::try_from(host.to_string()).unwrap(),
                    tokio::net::TcpStream::connect(addr).await.unwrap(),
                )
                .await
                .unwrap();
            tls.write_all(b"ping").await.unwrap();
            let mut resp = [0u8; 4];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong");
            srv.await.unwrap();
        }
    }

    #[test]
    fn ca_rejects_wildcard_and_invalid_leaf_hosts_and_refuses_corrupt_overwrite() {
        let tmp = TempDir::new();
        let adapter = Arc::new(MockCaTrustAdapter::new());
        let mgr = CaManager::load_or_create(tmp.0.clone(), adapter.clone()).unwrap();
        assert_eq!(
            CaManager::load_or_create(tmp.0.clone(), adapter.clone())
                .unwrap()
                .status()
                .not_after,
            mgr.status().not_after
        );
        for bad in ["", "*.qoder.sh", "bad host", "evil\0.com", "café.com", "-bad.com"] {
            assert!(
                mgr.server_config_for_host(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        let other = CaManager::ephemeral(adapter.clone()).unwrap();
        let orig_key = std::fs::read_to_string(tmp.0.join(CA_KEY_FILENAME)).unwrap();
        std::fs::write(tmp.0.join(CA_CERT_FILENAME), other.ca_cert_pem()).unwrap();
        assert!(CaManager::load_or_create(tmp.0.clone(), adapter).is_err());
        assert_eq!(std::fs::read_to_string(tmp.0.join(CA_KEY_FILENAME)).unwrap(), orig_key);
    }

    #[test]
    fn run_command_with_timeout_handles_large_stdout_without_pipe_deadlock() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = hidden_system_command(r"WindowsPowerShell\v1.0\powershell.exe");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::Write('A' * 300000)",
            ]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "head -c 300000 /dev/zero | tr '\\0' 'A'"]);
            c
        };
        let out = run_command_with_timeout(
            {
                cmd.env_remove("HIDE_GO_DUMMY");
                cmd
            },
            Duration::from_secs(10),
        )
        .unwrap();
        assert!(out.status.success() && out.stdout.len() == 300_000);
    }
}
