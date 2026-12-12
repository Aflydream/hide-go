//! Local process-tree inspection, TCP socket-to-PID attribution, companion discovery,
//! and restart detection for running AI coding harnesses.
//!
//! Uses native OS APIs (`CreateToolhelp32Snapshot` + `GetExtendedTcpTable` on Windows,
//! `/proc` on Linux) with short-lived caching so hot-path proxy attribution runs in
//! sub-millisecond time without spawning shell subprocesses.

use crate::config::HarnessKind;
use crate::harness::HarnessProfile;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROCESS_CACHE_TTL: Duration = Duration::from_secs(4);
const TCP_OWNER_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_TCP_OWNER_CACHE: usize = 512;

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub started_epoch_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientAttribution {
    pub pid: u32,
    pub process_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessKind>,
    pub is_companion: bool,
}

impl ClientAttribution {
    pub fn display_label(&self) -> String {
        match (self.is_companion, self.harness) {
            (true, Some(h)) => format!("{} (via {})", self.process_name, h.display_name()),
            _ => self.process_name.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CompanionProcessInfo {
    pub pid: u32,
    pub name: String,
    pub relation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunningHarnessNotice {
    pub kind: HarnessKind,
    pub running_pids: Vec<u32>,
    pub primary_process: String,
    pub started_before_gateway: bool,
    pub configured: bool,
    pub has_live_traffic: bool,
    pub needs_restart: bool,
    #[serde(default)]
    pub companions: Vec<CompanionProcessInfo>,
}

#[derive(Debug, Clone)]
pub struct LocalListener {
    pub port: u16,
    pub pid: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessSnapshot {
    pub by_pid: HashMap<u32, ProcessEntry>,
    pub children: HashMap<u32, Vec<u32>>,
}

impl ProcessSnapshot {
    pub fn from_entries(entries: Vec<ProcessEntry>) -> Self {
        let mut by_pid = HashMap::with_capacity(entries.len());
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for e in entries {
            if e.ppid != 0 && e.ppid != e.pid {
                children.entry(e.ppid).or_default().push(e.pid);
            }
            by_pid.insert(e.pid, e);
        }
        Self { by_pid, children }
    }

    pub fn ancestors(&self, pid: u32) -> Vec<&ProcessEntry> {
        let (mut out, mut seen, mut cur) = (Vec::new(), HashSet::new(), pid);
        for _ in 0..16 {
            let Some(entry) = self.by_pid.get(&cur) else { break };
            if !seen.insert(cur) {
                break;
            }
            out.push(entry);
            if entry.ppid == 0 || entry.ppid == cur {
                break;
            }
            cur = entry.ppid;
        }
        out
    }

    pub fn descendants(&self, root_pid: u32) -> Vec<&ProcessEntry> {
        let (mut out, mut visited, mut queue) = (Vec::new(), HashSet::from([root_pid]), VecDeque::from([root_pid]));
        while let Some(pid) = queue.pop_front() {
            if let Some(kids) = self.children.get(&pid) {
                for &kid in kids {
                    if visited.insert(kid) {
                        if let Some(entry) = self.by_pid.get(&kid) {
                            out.push(entry);
                        }
                        queue.push_back(kid);
                    }
                }
            }
            if out.len() >= 64 {
                break;
            }
        }
        out
    }
}

type PeerAttributionCache = HashMap<(u16, u16), (Instant, Option<ClientAttribution>)>;

pub struct RuntimeMonitor {
    gateway_started_epoch: u64,
    connect_epochs: RwLock<HashMap<HarnessKind, u64>>,
    proc_cache: RwLock<Option<(Instant, ProcessSnapshot)>>,
    profile_cache: RwLock<Option<(Instant, Arc<Vec<HarnessProfile>>)>>,
    peer_cache: RwLock<PeerAttributionCache>,
}

impl Default for RuntimeMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeMonitor {
    pub fn new() -> Self {
        Self {
            gateway_started_epoch: now_epoch_secs(),
            connect_epochs: RwLock::new(HashMap::new()),
            proc_cache: RwLock::new(None),
            profile_cache: RwLock::new(None),
            peer_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn update_cached_profiles(&self, profiles: Vec<HarnessProfile>) {
        *self.profile_cache.write() = Some((Instant::now(), Arc::new(profiles)));
    }

    /// Zero-clone Arc view of cached harness profiles (replaces cloning ~120 strings per request).
    pub fn cached_profiles_arc(&self, proxy_port: u16) -> Arc<Vec<HarnessProfile>> {
        if let Some((at, profiles)) = self.profile_cache.read().as_ref() {
            if at.elapsed() < Duration::from_secs(60) {
                return profiles.clone();
            }
        }
        Arc::new(crate::harness::get_all_harness_profiles(proxy_port))
    }

    pub fn cached_profiles_or_static(&self, proxy_port: u16) -> Vec<HarnessProfile> {
        (*self.cached_profiles_arc(proxy_port)).clone()
    }

    pub fn gateway_started_epoch(&self) -> u64 {
        self.gateway_started_epoch
    }

    pub fn mark_harness_connected(&self, kind: HarnessKind) {
        self.connect_epochs.write().insert(kind, now_epoch_secs());
    }

    pub fn snapshot(&self) -> ProcessSnapshot {
        if let Some((at, snap)) = self.proc_cache.read().as_ref() {
            if at.elapsed() < PROCESS_CACHE_TTL {
                return snap.clone();
            }
        }
        let fresh = capture_os_process_snapshot();
        *self.proc_cache.write() = Some((Instant::now(), fresh.clone()));
        fresh
    }

    pub fn attribute_connection(
        &self,
        peer_addr: Option<SocketAddr>,
        server_port: u16,
        profiles: &[HarnessProfile],
    ) -> Option<ClientAttribution> {
        let addr = peer_addr?;
        if !addr.ip().is_loopback() || server_port == 0 {
            return None;
        }
        let key = (addr.port(), server_port);
        if let Some((at, cached)) = self.peer_cache.read().get(&key) {
            if at.elapsed() < TCP_OWNER_CACHE_TTL {
                return cached.clone();
            }
        }
        let attr = lookup_local_tcp_owner_pid(addr, server_port).and_then(|p| {
            let snap = self.snapshot();
            resolve_pid_attribution(&snap, p, profiles)
        });
        let mut cache = self.peer_cache.write();
        if cache.len() >= MAX_TCP_OWNER_CACHE {
            cache.retain(|_, (at, _)| at.elapsed() < TCP_OWNER_CACHE_TTL);
            if cache.len() >= MAX_TCP_OWNER_CACHE {
                cache.clear();
            }
        }
        cache.insert(key, (Instant::now(), attr.clone()));
        attr
    }

    pub fn inspect_running_harnesses(&self, profiles: &[HarnessProfile]) -> Vec<RunningHarnessNotice> {
        let snap = self.snapshot();
        let connect_epochs = self.connect_epochs.read().clone();
        evaluate_running_harnesses(&snap, profiles, self.gateway_started_epoch, &connect_epochs)
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalized_stem(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower)
        .to_string()
}

fn normalized_path_lower(p: &str) -> String {
    p.trim().replace('\\', "/").to_ascii_lowercase()
}

type HarnessProcSpec = (
    HarnessKind,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

const HARNESS_PROC_TABLE: &[HarnessProcSpec] = &[
    (HarnessKind::ClaudeCode, &["claude", "claude-code"], &[], &[]),
    (HarnessKind::Codex, &["codex"], &[], &[]),
    (
        HarnessKind::Antigravity,
        &["antigravity", "agy"],
        &[],
        &["/antigravity/", "/.gemini/antigravity/"],
    ),
    (HarnessKind::Zcode, &["zcode"], &[], &["/zcode/"]),
    (
        HarnessKind::Qoder,
        &["qoder", "qodercn"],
        &[],
        &["/qoder/", "/qodercn/"],
    ),
    (HarnessKind::Cursor, &["cursor"], &[], &["/cursor/"]),
    (HarnessKind::GrokBuild, &["grok", "grok-build", "grok bot"], &[], &[]),
    (
        HarnessKind::Pi,
        &["pi"],
        &[],
        &["/@earendil-works/pi-coding-agent/", "/.pi/agent/"],
    ),
    (
        HarnessKind::OpenKodo,
        &["openkodo", "openkodo-code"],
        &["openkodod"],
        &["/openkodo/"],
    ),
];

pub fn match_process_harness(entry: &ProcessEntry, profiles: &[HarnessProfile]) -> Option<HarnessKind> {
    let stem = normalized_stem(&entry.name);
    let exe_norm = entry.exe_path.as_deref().map(normalized_path_lower);

    if let Some(ref exe) = exe_norm {
        for profile in profiles {
            for install_path in &profile.install_paths {
                let ip = normalized_path_lower(install_path);
                if ip.is_empty() {
                    continue;
                }
                if *exe == ip {
                    return Some(profile.kind);
                }
                if !["/npm", "/.local/bin", ".json", ".toml", ".cmd"]
                    .iter()
                    .any(|s| ip.ends_with(s))
                {
                    let dir_prefix = if ip.ends_with('/') { ip } else { format!("{ip}/") };
                    if exe.starts_with(&dir_prefix) {
                        return Some(profile.kind);
                    }
                }
            }
        }
    }

    for &(kind, primary, helper_stems, _) in HARNESS_PROC_TABLE {
        if primary.contains(&stem.as_str()) || helper_stems.contains(&stem.as_str()) {
            return Some(kind);
        }
    }
    if let Some(ref exe) = exe_norm {
        for &(kind, _, _, path_frags) in HARNESS_PROC_TABLE {
            if path_frags.iter().any(|f| exe.contains(f)) {
                return Some(kind);
            }
        }
    }
    None
}

fn is_primary_harness_binary(kind: HarnessKind, stem: &str) -> bool {
    HARNESS_PROC_TABLE
        .iter()
        .find(|&&(k, _, _, _)| k == kind)
        .is_some_and(|&(_, primary, _, _)| primary.contains(&stem))
}

pub fn resolve_pid_attribution(
    snap: &ProcessSnapshot,
    pid: u32,
    profiles: &[HarnessProfile],
) -> Option<ClientAttribution> {
    let entry = snap.by_pid.get(&pid)?;
    let (harness, is_companion) = if let Some(kind) = match_process_harness(entry, profiles) {
        (
            Some(kind),
            !is_primary_harness_binary(kind, &normalized_stem(&entry.name)),
        )
    } else if let Some(kind) = snap
        .ancestors(pid)
        .into_iter()
        .skip(1)
        .find_map(|anc| match_process_harness(anc, profiles))
    {
        (Some(kind), true)
    } else {
        (None, false)
    };
    Some(ClientAttribution {
        pid,
        process_name: entry.name.clone(),
        exe_path: entry.exe_path.clone(),
        harness,
        is_companion,
    })
}

fn exe_install_dir(exe: &str) -> Option<String> {
    let norm = normalized_path_lower(&Path::new(exe).parent()?.to_string_lossy());
    (norm.len() >= 8
        && !["/system32", "/bin", "/usr/bin", "/npm"]
            .iter()
            .any(|s| norm.ends_with(s)))
    .then_some(norm)
}

pub fn evaluate_running_harnesses(
    snap: &ProcessSnapshot,
    profiles: &[HarnessProfile],
    gateway_started_epoch: u64,
    connect_epochs: &HashMap<HarnessKind, u64>,
) -> Vec<RunningHarnessNotice> {
    let own_pid = std::process::id();
    let mut grouped: HashMap<HarnessKind, Vec<&ProcessEntry>> = HashMap::new();
    for entry in snap.by_pid.values() {
        if entry.pid == own_pid || normalized_stem(&entry.name).starts_with("hide-go") {
            continue;
        }
        if let Some(kind) = match_process_harness(entry, profiles) {
            grouped.entry(kind).or_default().push(entry);
        }
    }

    let mut out = Vec::new();
    for profile in profiles {
        let Some(entries) = grouped.get(&profile.kind).filter(|v| !v.is_empty()) else {
            continue;
        };
        let primary_entries: Vec<&ProcessEntry> = entries
            .iter()
            .copied()
            .filter(|e| is_primary_harness_binary(profile.kind, &normalized_stem(&e.name)))
            .collect();
        let roots = if primary_entries.is_empty() {
            entries.as_slice()
        } else {
            primary_entries.as_slice()
        };

        let mut running_pids: Vec<u32> = roots.iter().map(|e| e.pid).collect();
        running_pids.sort_unstable();
        let primary_process = roots.first().map(|e| e.name.clone()).unwrap_or_default();
        let ref_epoch = connect_epochs
            .get(&profile.kind)
            .copied()
            .unwrap_or(gateway_started_epoch)
            .max(gateway_started_epoch);
        let started_before_gateway = roots
            .iter()
            .any(|e| e.started_epoch_secs.is_some_and(|s| s + 2 < ref_epoch));

        let root_dirs: HashSet<String> = roots
            .iter()
            .filter_map(|e| e.exe_path.as_deref().and_then(exe_install_dir))
            .collect();
        let mut seen_comp: HashSet<u32> = running_pids.iter().copied().collect();
        let mut companions: Vec<CompanionProcessInfo> = Vec::new();

        for &root_pid in &running_pids {
            for desc in snap.descendants(root_pid) {
                if desc.pid == own_pid || !seen_comp.insert(desc.pid) {
                    continue;
                }
                let stem = normalized_stem(&desc.name);
                if !stem.starts_with("hide-go") && !is_primary_harness_binary(profile.kind, &stem) {
                    companions.push(CompanionProcessInfo {
                        pid: desc.pid,
                        name: desc.name.clone(),
                        relation: "child".to_string(),
                    });
                }
            }
        }
        for entry in snap.by_pid.values() {
            if entry.pid == own_pid || !seen_comp.insert(entry.pid) {
                continue;
            }
            let stem = normalized_stem(&entry.name);
            if stem.starts_with("hide-go") || is_primary_harness_binary(profile.kind, &stem) {
                continue;
            }
            let same_dir = entry
                .exe_path
                .as_deref()
                .and_then(exe_install_dir)
                .is_some_and(|d| root_dirs.contains(&d));
            if same_dir || match_process_harness(entry, profiles) == Some(profile.kind) {
                companions.push(CompanionProcessInfo {
                    pid: entry.pid,
                    name: entry.name.clone(),
                    relation: "sibling".to_string(),
                });
            }
            if companions.len() >= 16 {
                break;
            }
        }
        companions.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.pid.cmp(&b.pid)));
        companions.truncate(12);

        let has_live_traffic = profile.traffic_count > 0;
        out.push(RunningHarnessNotice {
            kind: profile.kind,
            running_pids,
            primary_process,
            started_before_gateway,
            configured: profile.configured,
            has_live_traffic,
            needs_restart: profile.configured && !has_live_traffic && started_before_gateway,
            companions,
        });
    }
    out
}

pub fn list_local_loopback_listeners() -> Vec<LocalListener> {
    #[cfg(windows)]
    {
        win32::list_loopback_tcp_listeners()
    }
    #[cfg(target_os = "linux")]
    {
        linux::list_loopback_tcp_listeners()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn lookup_local_tcp_owner_pid(peer_addr: SocketAddr, server_port: u16) -> Option<u32> {
    #[cfg(windows)]
    {
        win32::lookup_tcp_owner_pid(peer_addr, server_port)
    }
    #[cfg(target_os = "linux")]
    {
        linux::lookup_tcp_owner_pid(peer_addr, server_port)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (peer_addr, server_port);
        None
    }
}

fn capture_os_process_snapshot() -> ProcessSnapshot {
    #[cfg(windows)]
    {
        ProcessSnapshot::from_entries(win32::capture_processes())
    }
    #[cfg(target_os = "linux")]
    {
        ProcessSnapshot::from_entries(linux::capture_processes())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        ProcessSnapshot::default()
    }
}

pub fn fresh_process_snapshot() -> ProcessSnapshot {
    capture_os_process_snapshot()
}

pub fn terminate_local_process(pid: u32) -> Result<(), String> {
    terminate_verified_local_process(pid, None, None)
}

pub fn terminate_verified_local_process(
    pid: u32,
    expected_exe_path: Option<&str>,
    expected_started_epoch_secs: Option<u64>,
) -> Result<(), String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("refusing to terminate protected or self process".to_string());
    }
    #[cfg(windows)]
    {
        win32::terminate_pid_verified(pid, expected_exe_path, expected_started_epoch_secs)
    }
    #[cfg(unix)]
    {
        let _ = expected_started_epoch_secs;
        #[cfg(target_os = "linux")]
        if let Some(expected_exe) = expected_exe_path {
            let live_exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            if live_exe.as_deref() != Some(expected_exe) {
                return Err(format!("process {pid} identity changed; refusing to signal"));
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = expected_exe_path;
        let kill_bin = if Path::new("/bin/kill").is_file() {
            "/bin/kill"
        } else {
            "kill"
        };
        let status = std::process::Command::new(kill_bin)
            .args(["-TERM", &pid.to_string()])
            .status()
            .map_err(|e| format!("failed to signal process {pid}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("process {pid} could not be terminated"))
        }
    }
}

#[cfg(windows)]
mod win32 {
    use super::{LocalListener, ProcessEntry, SocketAddr};
    use std::ffi::c_void;
    use std::net::IpAddr;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const MAX_PATH: usize = 260;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
    const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const NO_ERROR: u32 = 0;

    #[repr(C)]
    struct PROCESSENTRY32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; MAX_PATH],
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(clippy::upper_case_acronyms)]
    struct FILETIME {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        remote_addr: [u8; 16],
        remote_scope_id: u32,
        remote_port: u32,
        state: u32,
        owning_pid: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut PROCESSENTRY32W) -> i32;
        fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut PROCESSENTRY32W) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(h: *mut c_void, flags: u32, name: *mut u16, size: *mut u32) -> i32;
        fn GetProcessTimes(
            h: *mut c_void,
            c: *mut FILETIME,
            e: *mut FILETIME,
            k: *mut FILETIME,
            u: *mut FILETIME,
        ) -> i32;
        fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(table: *mut c_void, size: *mut u32, order: i32, af: u32, cls: u32, res: u32) -> u32;
    }

    struct SafeHandle(*mut c_void);
    impl SafeHandle {
        fn new(raw: *mut c_void) -> Option<Self> {
            (!raw.is_null() && raw != INVALID_HANDLE_VALUE).then_some(Self(raw))
        }
    }
    impl Drop for SafeHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn query_handle_exe(h: *mut c_void) -> Option<String> {
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        (unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0
            && len > 0
            && (len as usize) <= buf.len())
        .then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }

    fn query_handle_started(h: *mut c_void) -> Option<u64> {
        const WINDOWS_TO_UNIX_100NS: u64 = 116_444_736_000_000_000;
        let (mut c, mut e, mut k, mut u) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        (unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } != 0).then_some(())?;
        let ticks = ((c.dw_high_date_time as u64) << 32) | (c.dw_low_date_time as u64);
        ticks.checked_sub(WINDOWS_TO_UNIX_100NS).map(|d| d / 10_000_000)
    }

    pub fn capture_processes() -> Vec<ProcessEntry> {
        let Some(snap) = SafeHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return Vec::new();
        };
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::with_capacity(256);
        let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) };
        while ok != 0 {
            let pid = entry.th32_process_id;
            if pid > 4 {
                let nul = entry.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(MAX_PATH);
                let (exe_path, started_epoch_secs) =
                    SafeHandle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
                        .map_or((None, None), |h| (query_handle_exe(h.0), query_handle_started(h.0)));
                out.push(ProcessEntry {
                    pid,
                    ppid: entry.th32_parent_process_id,
                    name: String::from_utf16_lossy(&entry.sz_exe_file[..nul]),
                    exe_path,
                    started_epoch_secs,
                });
            }
            ok = unsafe { Process32NextW(snap.0, &mut entry) };
        }
        out
    }

    fn fetch_tcp_rows<T: Copy>(af: u32, table_class: u32) -> Vec<T> {
        let mut size: u32 = 0;
        if unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, table_class, 0) }
            != ERROR_INSUFFICIENT_BUFFER
            || size < 4
        {
            return Vec::new();
        }
        let mut buf = Vec::new();
        let mut ok = false;
        for _ in 0..4 {
            buf = vec![0u8; size as usize + 256];
            let mut actual = buf.len() as u32;
            let rc =
                unsafe { GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut actual, 0, af, table_class, 0) };
            if rc == NO_ERROR && (actual as usize) >= 4 {
                buf.truncate(actual as usize);
                ok = true;
                break;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER && actual > size {
                size = actual;
            } else {
                return Vec::new();
            }
        }
        if !ok {
            return Vec::new();
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = std::mem::size_of::<T>();
        let n = count.min(buf.len().saturating_sub(4) / row_size);
        (0..n)
            .map(|i| unsafe { std::ptr::read_unaligned(buf.as_ptr().add(4 + i * row_size) as *const T) })
            .collect()
    }

    #[inline]
    fn net_port(raw: u32) -> u16 {
        u16::from_be((raw & 0xFFFF) as u16)
    }

    pub fn lookup_tcp_owner_pid(peer_addr: SocketAddr, server_port: u16) -> Option<u32> {
        let client_port = peer_addr.port();
        match peer_addr.ip() {
            IpAddr::V4(v4) => {
                let target = u32::from_ne_bytes(v4.octets());
                fetch_tcp_rows::<MibTcpRowOwnerPid>(AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS)
                    .into_iter()
                    .find(|r| {
                        r.local_addr == target
                            && net_port(r.local_port) == client_port
                            && net_port(r.remote_port) == server_port
                            && r.owning_pid > 4
                    })
                    .map(|r| r.owning_pid)
            }
            IpAddr::V6(v6) => {
                let target = v6.octets();
                fetch_tcp_rows::<MibTcp6RowOwnerPid>(AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS)
                    .into_iter()
                    .find(|r| {
                        r.local_addr == target
                            && net_port(r.local_port) == client_port
                            && net_port(r.remote_port) == server_port
                            && r.owning_pid > 4
                    })
                    .map(|r| r.owning_pid)
            }
        }
    }

    pub fn list_loopback_tcp_listeners() -> Vec<LocalListener> {
        let mut out: Vec<LocalListener> = fetch_tcp_rows::<MibTcpRowOwnerPid>(AF_INET, TCP_TABLE_OWNER_PID_LISTENER)
            .into_iter()
            .filter(|r| matches!(r.local_addr.to_ne_bytes(), [127, 0, 0, 1] | [0, 0, 0, 0]) && r.owning_pid > 4)
            .filter_map(|r| {
                let port = net_port(r.local_port);
                (port > 0).then_some(LocalListener {
                    port,
                    pid: r.owning_pid,
                })
            })
            .collect();
        for r in fetch_tcp_rows::<MibTcp6RowOwnerPid>(AF_INET6, TCP_TABLE_OWNER_PID_LISTENER) {
            let is_lo = r.local_addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                || r.local_addr == [0u8; 16]
                || r.local_addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
            let port = net_port(r.local_port);
            if is_lo && r.owning_pid > 4 && port > 0 && !out.iter().any(|l| l.port == port && l.pid == r.owning_pid) {
                out.push(LocalListener {
                    port,
                    pid: r.owning_pid,
                });
            }
        }
        out
    }

    pub fn terminate_pid_verified(
        pid: u32,
        expected_exe_path: Option<&str>,
        expected_started_epoch_secs: Option<u64>,
    ) -> Result<(), String> {
        let Some(handle) =
            SafeHandle::new(unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
        else {
            return Err(format!(
                "unable to open process {pid} (insufficient permissions or already exited)"
            ));
        };
        if let Some(expected_exe) = expected_exe_path {
            if !query_handle_exe(handle.0)
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(expected_exe))
            {
                return Err(format!("process {pid} executable changed; refusing to terminate"));
            }
        }
        if let Some(expected_started) = expected_started_epoch_secs {
            if query_handle_started(handle.0) != Some(expected_started) {
                return Err(format!("process {pid} start time changed; refusing to terminate"));
            }
        }
        if unsafe { TerminateProcess(handle.0, 0) } != 0 {
            Ok(())
        } else {
            Err(format!("failed to terminate process {pid}"))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{LocalListener, ProcessEntry, SocketAddr};
    use std::collections::{HashMap, HashSet};
    use std::fs;

    pub fn capture_processes() -> Vec<ProcessEntry> {
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|ent| {
                let pid = ent.file_name().to_string_lossy().parse::<u32>().ok()?;
                let base = ent.path();
                let name = fs::read_to_string(base.join("comm")).ok()?.trim().to_string();
                if name.is_empty() {
                    return None;
                }
                let ppid = fs::read_to_string(base.join("stat"))
                    .ok()
                    .and_then(|s| s.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse::<u32>().ok())
                    .unwrap_or(0);
                let exe_path = fs::read_link(base.join("exe"))
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned());
                Some(ProcessEntry {
                    pid,
                    ppid,
                    name,
                    exe_path,
                    started_epoch_secs: None,
                })
            })
            .collect()
    }

    fn parse_proc_net_tcp_file(path: &str) -> Vec<(String, u16, u16, u8, u64)> {
        let Ok(raw) = fs::read_to_string(path) else {
            return Vec::new();
        };
        raw.lines()
            .skip(1)
            .filter_map(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 {
                    return None;
                }
                let (la, lp) = cols[1].split_once(':')?;
                let (_, rp) = cols[2].split_once(':')?;
                Some((
                    la.to_ascii_uppercase(),
                    u16::from_str_radix(lp, 16).ok()?,
                    u16::from_str_radix(rp, 16).ok()?,
                    u8::from_str_radix(cols[3], 16).ok()?,
                    cols[9].parse::<u64>().ok()?,
                ))
            })
            .collect()
    }

    fn map_inodes_to_pids(target_inodes: &HashSet<u64>) -> HashMap<u64, u32> {
        let mut map = HashMap::new();
        if target_inodes.is_empty() {
            return map;
        }
        let Ok(entries) = fs::read_dir("/proc") else { return map };
        for ent in entries.flatten() {
            let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(fds) = fs::read_dir(ent.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    let s = target.to_string_lossy();
                    if let Some(inode) = s
                        .strip_prefix("socket:[")
                        .and_then(|r| r.strip_suffix(']'))
                        .and_then(|x| x.parse().ok())
                    {
                        if target_inodes.contains(&inode) {
                            map.insert(inode, pid);
                        }
                    }
                }
            }
        }
        map
    }

    pub fn lookup_tcp_owner_pid(peer_addr: SocketAddr, server_port: u16) -> Option<u32> {
        let file = if peer_addr.is_ipv4() {
            "/proc/net/tcp"
        } else {
            "/proc/net/tcp6"
        };
        let inode = parse_proc_net_tcp_file(file)
            .into_iter()
            .find(|(_, lp, rp, st, inode)| *st == 0x01 && *lp == peer_addr.port() && *rp == server_port && *inode > 0)?
            .4;
        map_inodes_to_pids(&HashSet::from([inode])).remove(&inode)
    }

    pub fn list_loopback_tcp_listeners() -> Vec<LocalListener> {
        let rows: Vec<(u16, u64)> = ["/proc/net/tcp", "/proc/net/tcp6"]
            .into_iter()
            .flat_map(parse_proc_net_tcp_file)
            .filter(|(la, lp, _, st, inode)| {
                *st == 0x0A
                    && *lp > 0
                    && *inode > 0
                    && matches!(
                        la.as_str(),
                        "0100007F"
                            | "00000000"
                            | "00000000000000000000000001000000"
                            | "00000000000000000000000000000000"
                            | "0000000000000000FFFF00000100007F"
                    )
            })
            .map(|(_, lp, _, _, inode)| (lp, inode))
            .collect();
        let owners = map_inodes_to_pids(&rows.iter().map(|r| r.1).collect());
        let mut out: Vec<LocalListener> = Vec::new();
        for (port, inode) in rows {
            if let Some(&pid) = owners.get(&inode) {
                if !out.iter().any(|l| l.port == port && l.pid == pid) {
                    out.push(LocalListener { port, pid });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::get_all_harness_profiles;

    #[test]
    fn attributes_child_and_sibling_companions_and_flags_restart_until_traffic_arrives() {
        let mut profiles = get_all_harness_profiles(18787);
        for p in &mut profiles {
            if p.kind == HarnessKind::Pi {
                (p.installed, p.configured, p.install_paths) =
                    (true, true, vec![r"C:\Users\dev\AppData\Roaming\npm\pi.cmd".to_string()]);
            } else if p.kind == HarnessKind::Cursor {
                (p.installed, p.configured, p.install_paths) = (
                    true,
                    true,
                    vec![r"C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe".to_string()],
                );
            }
        }
        let mk = |pid, ppid, name: &str, exe: &str, ts| ProcessEntry {
            pid,
            ppid,
            name: name.to_string(),
            exe_path: Some(exe.to_string()),
            started_epoch_secs: Some(ts),
        };
        let snap = ProcessSnapshot::from_entries(vec![
            mk(
                1000,
                1,
                "pi.exe",
                r"C:\Users\dev\AppData\Roaming\npm\pi.exe",
                1_700_000_000,
            ),
            mk(
                1001,
                1000,
                "node.exe",
                r"C:\Program Files\nodejs\node.exe",
                1_700_000_005,
            ),
            mk(
                2000,
                1,
                "Cursor.exe",
                r"C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe",
                1_700_000_010,
            ),
            mk(
                2001,
                1,
                "crashpad_handler.exe",
                r"C:\Users\dev\AppData\Local\Programs\cursor\crashpad_handler.exe",
                1_700_000_011,
            ),
        ]);

        let attr_child = resolve_pid_attribution(&snap, 1001, &profiles).unwrap();
        assert_eq!(attr_child.harness, Some(HarnessKind::Pi));
        assert!(attr_child.is_companion);
        assert_eq!(attr_child.display_label(), "node.exe (via Pi)");

        let attr_sib = resolve_pid_attribution(&snap, 2001, &profiles).unwrap();
        assert_eq!(attr_sib.harness, Some(HarnessKind::Cursor));
        assert!(attr_sib.is_companion);

        let notices = evaluate_running_harnesses(&snap, &profiles, 1_700_000_500, &HashMap::new());
        let pi_notice = notices.iter().find(|n| n.kind == HarnessKind::Pi).unwrap();
        assert!(pi_notice.needs_restart);
        assert!(pi_notice
            .companions
            .iter()
            .any(|c| c.pid == 1001 && c.relation == "child"));

        let cur_notice = notices.iter().find(|n| n.kind == HarnessKind::Cursor).unwrap();
        assert!(cur_notice.needs_restart);
        assert!(cur_notice
            .companions
            .iter()
            .any(|c| c.pid == 2001 && c.relation == "sibling"));

        profiles
            .iter_mut()
            .find(|p| p.kind == HarnessKind::Pi)
            .unwrap()
            .traffic_count = 1;
        let after = evaluate_running_harnesses(&snap, &profiles, 1_700_000_500, &HashMap::new());
        assert!(!after.iter().find(|n| n.kind == HarnessKind::Pi).unwrap().needs_restart);
    }
}
