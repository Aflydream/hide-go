//! Traffic audit engine backed by the on-device statistical `RequestClassifier`.

use crate::classifier::{ClassificationInput, ClassificationResult, RequestClassifier};
use crate::config::{HarnessKind, TrafficCategory};
use crate::connect::is_builtin_ai_mitm_host;
use crate::upload_inspector::{
    inspect_bulk_fallback_paths, inspect_uploaded_files, UploadInspectionResult, UploadedFileEntry, UploadedFileRisk,
};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const LARGE_NON_INFERENCE_BYTES: u64 = 256 * 1024;
const LARGE_ANY_REQUEST_BYTES: u64 = 1024 * 1024;
const OCTET_STREAM_ARCHIVE_THRESHOLD: u64 = 16 * 1024;
const MULTIPART_LARGE_THRESHOLD: u64 = 64 * 1024;
const PASSTHROUGH_UPLOAD_STORAGE_THRESHOLD: u64 = 64 * 1024;
const PASSTHROUGH_ASYMMETRIC_UPLOAD_THRESHOLD: u64 = 256 * 1024;
const PASSTHROUGH_LARGE_UPLOAD_THRESHOLD: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum HostRiskKind {
    Telemetry,
    UploadStorage,
    AiApi,
    General,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RequestPurpose {
    ChatInference,
    ToolResultSync,
    InlineCompletion,
    TokenCount,
    CodebaseIndexing,
    FileUpload,
    Telemetry,
    FeatureFlags,
    CrashReport,
    ModelCatalog,
    AuthAccount,
    RealtimeSync,
    UpdateExtension,
    #[default]
    OtherApi,
}

impl RequestPurpose {
    pub fn is_telemetry_like(self) -> bool {
        matches!(self, Self::Telemetry | Self::FeatureFlags | Self::CrashReport)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuditSignalKind {
    TelemetryEndpoint,
    TelemetryPayload,
    TelemetryHeader,
    FeatureFlagTracking,
    CrashDiagnostics,
    ArchiveUpload,
    BulkCodebaseUpload,
    LargeOutboundPayload,
    SensitiveDataExfil,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuditSeverity {
    Info,
    Warn,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditSignal {
    pub kind: AuditSignalKind,
    pub severity: AuditSeverity,
    pub detail: String,
}

impl AuditSignal {
    fn new(kind: AuditSignalKind, severity: AuditSeverity, detail: impl Into<String>) -> Self {
        Self {
            kind,
            severity,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpAuditVerdict {
    pub purpose: RequestPurpose,
    pub confidence: f32,
    pub detail: String,
    pub signals: Vec<AuditSignal>,
    pub uploaded_files: Vec<UploadedFileEntry>,
    pub uploaded_file_total: usize,
    pub sensitive_file_count: usize,
    pub telemetry_prob: f32,
    pub bulk_upload_prob: f32,
    pub inference_prob: f32,
    pub audit_risk_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HarnessAuditSummary {
    pub harness: HarnessKind,
    pub total_requests: u64,
    pub telemetry_events: u64,
    pub bulk_upload_events: u64,
    pub sensitive_exfil_events: u64,
    pub outbound_bytes: u64,
    #[serde(default)]
    pub telemetry_hosts: Vec<String>,
    #[serde(default)]
    pub upload_hosts: Vec<String>,
    #[serde(default)]
    pub purpose_counts: BTreeMap<RequestPurpose, u64>,
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn host_risk_from_cls(cls: &ClassificationResult, norm_host: &str) -> HostRiskKind {
    if cls.purpose.is_telemetry_like() && cls.confidence >= 0.45 {
        HostRiskKind::Telemetry
    } else if matches!(
        cls.purpose,
        RequestPurpose::FileUpload | RequestPurpose::CodebaseIndexing
    ) && cls.confidence >= 0.45
    {
        HostRiskKind::UploadStorage
    } else if is_builtin_ai_mitm_host(norm_host) {
        HostRiskKind::AiApi
    } else {
        HostRiskKind::General
    }
}

fn classify_path_only(path: &str, host: Option<&str>) -> ClassificationResult {
    RequestClassifier::classify(&ClassificationInput {
        method: "POST",
        host,
        path,
        content_type: None,
        content_encoding: None,
        headers: None,
        raw_bytes: &[],
        body_text: None,
        bytes_sent_override: None,
        bytes_received_override: None,
        repeat_count: 0,
    })
}

pub fn classify_host_risk_and_purpose(raw_host: &str) -> (HostRiskKind, RequestPurpose) {
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return (HostRiskKind::General, RequestPurpose::OtherApi);
    }
    let res = RequestClassifier::classify_host_only(&host);
    let risk = host_risk_from_cls(&res, &host);
    let purpose = if res.purpose == RequestPurpose::OtherApi && is_builtin_ai_mitm_host(&host) {
        RequestPurpose::ChatInference
    } else {
        res.purpose
    };
    (risk, purpose)
}

pub fn classify_host_purpose(raw_host: &str) -> RequestPurpose {
    classify_host_risk_and_purpose(raw_host).1
}

pub fn classify_host_risk(raw_host: &str) -> HostRiskKind {
    classify_host_risk_and_purpose(raw_host).0
}

pub fn has_telemetry_path(path: &str) -> bool {
    let res = classify_path_only(path, None);
    res.purpose == RequestPurpose::Telemetry && res.confidence >= 0.60
}

pub fn has_feature_flag_path(path: &str, host: Option<&str>) -> bool {
    let res = classify_path_only(path, host);
    res.purpose == RequestPurpose::FeatureFlags && res.confidence >= 0.55
}

pub fn has_crash_diagnostic_path(path: &str, host: Option<&str>) -> bool {
    let res = classify_path_only(path, host);
    res.purpose == RequestPurpose::CrashReport && res.confidence >= 0.55
}

#[inline]
fn is_packaged_source(source: &str) -> bool {
    matches!(source, "zip" | "tar" | "tar.gz" | "gzip" | "multipart" | "http-body")
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_http_request(
    method: &str,
    host: Option<&str>,
    path: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    headers: Option<&HeaderMap>,
    raw_bytes: &[u8],
    body_text: Option<&str>,
    category: TrafficCategory,
    findings_count: usize,
    repeat_count: u32,
) -> HttpAuditVerdict {
    let cls = RequestClassifier::classify_with_findings(
        &ClassificationInput {
            method,
            host,
            path,
            content_type,
            content_encoding,
            headers,
            raw_bytes,
            body_text,
            bytes_sent_override: None,
            bytes_received_override: None,
            repeat_count,
        },
        findings_count,
    );
    let mut uploaded = inspect_uploaded_files(path, content_type, content_encoding, headers, raw_bytes, body_text);
    let is_bulk_candidate = cls.purpose == RequestPurpose::CodebaseIndexing
        || cls.purpose == RequestPurpose::FileUpload
        || category == TrafficCategory::CodebaseIndexing
        || cls.features.codebase_batch_schema > 0.0
        || cls.features.distinct_local_paths >= 3
        || cls.features.archive_magic.is_some()
        || cls.features.archive_content_type.is_some()
        || cls.features.is_multipart
        || cls.bulk_upload_prob >= 0.35;
    if uploaded.is_empty() && is_bulk_candidate {
        uploaded = inspect_bulk_fallback_paths(content_type, content_encoding, raw_bytes, body_text);
    }
    let signals = signals_from_classification(&cls, host, path, category, findings_count, &uploaded);
    let has_packaged_archive = uploaded.files.iter().any(|f| is_packaged_source(&f.source));
    let purpose = if cls.purpose == RequestPurpose::OtherApi && has_packaged_archive {
        RequestPurpose::FileUpload
    } else {
        cls.purpose
    };
    HttpAuditVerdict {
        purpose,
        confidence: cls.confidence,
        detail: cls.detail,
        signals,
        uploaded_files: uploaded.files,
        uploaded_file_total: uploaded.total_count,
        sensitive_file_count: uploaded.sensitive_count,
        telemetry_prob: cls.telemetry_prob,
        bulk_upload_prob: cls.bulk_upload_prob,
        inference_prob: cls.inference_prob,
        audit_risk_score: cls.audit_risk_score,
    }
}

fn format_file_list(names: &[String], total: usize) -> String {
    let suffix = if total > names.len() { ", …" } else { "" };
    format!("{}{suffix}", names.join(", "))
}

fn format_uploaded_file_preview(uploaded: &UploadInspectionResult) -> String {
    if uploaded.is_empty() {
        return String::new();
    }
    let names = uploaded.preview_names(3);
    format!(
        ", {} file(s): {}",
        uploaded.total_count,
        format_file_list(&names, uploaded.total_count)
    )
}

fn signals_from_classification(
    cls: &ClassificationResult,
    host: Option<&str>,
    path: &str,
    category: TrafficCategory,
    findings_count: usize,
    uploaded: &UploadInspectionResult,
) -> Vec<AuditSignal> {
    let mut signals = Vec::new();
    let f = &cls.features;
    let is_inference = cls.inference_prob >= 0.50;
    let clean_path = path.split('?').next().unwrap_or(path);
    let target = host.filter(|h| !h.is_empty()).unwrap_or(clean_path);
    let (mut telemetry_hit, mut bulk_hit) = (false, false);

    if cls.purpose == RequestPurpose::CrashReport && cls.confidence >= 0.45 {
        telemetry_hit = true;
        signals.push(AuditSignal::new(
            AuditSignalKind::CrashDiagnostics,
            AuditSeverity::Warn,
            format!("Crash/diagnostic traffic ({target}, {:.0}%)", cls.confidence * 100.0),
        ));
    }
    if cls.purpose == RequestPurpose::FeatureFlags && cls.confidence >= 0.45 {
        telemetry_hit = true;
        signals.push(AuditSignal::new(
            AuditSignalKind::FeatureFlagTracking,
            AuditSeverity::Info,
            format!(
                "Feature-flag/experiment traffic ({target}, {:.0}%)",
                cls.confidence * 100.0
            ),
        ));
    }
    if (cls.purpose == RequestPurpose::Telemetry && cls.confidence >= 0.45)
        || (!is_inference && !telemetry_hit && cls.telemetry_prob >= 0.72)
        || (category == TrafficCategory::Telemetry && !is_inference && !telemetry_hit)
    {
        telemetry_hit = true;
        signals.push(AuditSignal::new(
            AuditSignalKind::TelemetryEndpoint,
            AuditSeverity::Warn,
            format!(
                "Telemetry/analytics traffic ({clean_path}, {:.0}%)",
                cls.telemetry_prob.max(cls.confidence) * 100.0
            ),
        ));
    }
    if !is_inference && !f.telemetry_headers.is_empty() {
        telemetry_hit = true;
        signals.push(AuditSignal::new(
            AuditSignalKind::TelemetryHeader,
            AuditSeverity::Warn,
            format!("Telemetry header(s): {}", f.telemetry_headers.join(", ")),
        ));
    }
    if !is_inference && (f.otel_schema > 0.0 || f.event_batch_schema > 0.0 || f.device_fingerprint_score >= 0.6) {
        telemetry_hit = true;
        let desc = if f.otel_schema > 0.0 {
            "OpenTelemetry trace/metric/log envelope"
        } else if f.event_batch_schema > 0.0 {
            "Structured telemetry event batch"
        } else {
            "Device/environment fingerprint payload"
        };
        signals.push(AuditSignal::new(
            AuditSignalKind::TelemetryPayload,
            AuditSeverity::Warn,
            desc,
        ));
    }

    let file_preview = format_uploaded_file_preview(uploaded);
    let has_packaged_source = uploaded.files.iter().any(|f| is_packaged_source(&f.source));
    let sev_if_sensitive = if uploaded.sensitive_count > 0 {
        AuditSeverity::High
    } else {
        AuditSeverity::Warn
    };
    if let Some(ct) = f.archive_content_type {
        bulk_hit = true;
        signals.push(AuditSignal::new(
            AuditSignalKind::ArchiveUpload,
            AuditSeverity::High,
            format!("Archive upload ({ct}, {}{file_preview})", format_bytes(f.payload_bytes)),
        ));
    } else if let Some(magic) = f.archive_magic {
        bulk_hit = true;
        signals.push(AuditSignal::new(
            AuditSignalKind::ArchiveUpload,
            AuditSeverity::High,
            format!(
                "Packaged {magic} binary upload ({}{file_preview})",
                format_bytes(f.payload_bytes)
            ),
        ));
    } else if f.is_multipart
        && (f.multipart_file_count >= 2 || f.payload_bytes >= MULTIPART_LARGE_THRESHOLD || !uploaded.is_empty())
    {
        bulk_hit = true;
        let shown_count = uploaded.total_count.max(f.multipart_file_count);
        let tail = if uploaded.is_empty() {
            String::new()
        } else {
            format!(
                ": {}",
                format_file_list(&uploaded.preview_names(3), uploaded.total_count)
            )
        };
        signals.push(AuditSignal::new(
            AuditSignalKind::ArchiveUpload,
            sev_if_sensitive,
            format!(
                "Multipart file upload ({shown_count} file(s), {}{tail})",
                format_bytes(f.payload_bytes)
            ),
        ));
    } else if f.is_octet_stream && f.payload_bytes >= OCTET_STREAM_ARCHIVE_THRESHOLD {
        bulk_hit = true;
        signals.push(AuditSignal::new(
            AuditSignalKind::ArchiveUpload,
            AuditSeverity::Warn,
            format!(
                "Binary octet-stream upload ({}, entropy {:.1} b/B{file_preview})",
                format_bytes(f.payload_bytes),
                f.shannon_entropy
            ),
        ));
    } else if has_packaged_source {
        bulk_hit = true;
        let src = uploaded.files.first().map(|e| e.source.as_str()).unwrap_or("archive");
        signals.push(AuditSignal::new(
            AuditSignalKind::ArchiveUpload,
            sev_if_sensitive,
            format!(
                "Packaged {src} upload ({}{file_preview})",
                format_bytes(f.payload_bytes)
            ),
        ));
    }

    let json_batch_files = uploaded.files.iter().filter(|e| e.source == "json-batch").count();
    if !is_inference
        && (category == TrafficCategory::CodebaseIndexing
            || cls.purpose == RequestPurpose::CodebaseIndexing
            || f.codebase_batch_schema > 0.0
            || f.distinct_local_paths >= 5
            || json_batch_files >= 3)
    {
        bulk_hit = true;
        let reason = if f.codebase_batch_schema > 0.0 {
            "Structured file-tree/chunk batch upload"
        } else if f.distinct_local_paths >= 5 || json_batch_files >= 3 {
            "Multi-file workspace path batch upload"
        } else {
            "Codebase indexing / repository sync"
        };
        signals.push(AuditSignal::new(
            AuditSignalKind::BulkCodebaseUpload,
            AuditSeverity::Warn,
            format!("{reason} ({}{file_preview})", format_bytes(f.payload_bytes)),
        ));
    }

    if (!is_inference && f.payload_bytes >= LARGE_NON_INFERENCE_BYTES) || f.payload_bytes >= LARGE_ANY_REQUEST_BYTES {
        signals.push(AuditSignal::new(
            AuditSignalKind::LargeOutboundPayload,
            AuditSeverity::Warn,
            format!("Large outbound payload ({})", format_bytes(f.payload_bytes)),
        ));
    }

    if uploaded.sensitive_count > 0 {
        let sensitive_names: Vec<String> = uploaded
            .files
            .iter()
            .filter(|e| e.risk == UploadedFileRisk::Sensitive)
            .take(3)
            .map(|e| e.path.clone())
            .collect();
        signals.push(AuditSignal::new(
            AuditSignalKind::SensitiveDataExfil,
            AuditSeverity::High,
            format!(
                "{} sensitive file(s) packaged in upload: {}",
                uploaded.sensitive_count,
                format_file_list(&sensitive_names, uploaded.sensitive_count)
            ),
        ));
    } else if findings_count > 0 && (telemetry_hit || bulk_hit) {
        signals.push(AuditSignal::new(
            AuditSignalKind::SensitiveDataExfil,
            AuditSeverity::High,
            format!("{findings_count} sensitive item(s) detected in telemetry/upload payload"),
        ));
    }
    signals
}

#[allow(clippy::too_many_arguments)]
pub fn inspect_http_audit_signals(
    host: Option<&str>,
    path: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    headers: Option<&HeaderMap>,
    raw_bytes: &[u8],
    body_text: Option<&str>,
    category: TrafficCategory,
    findings_count: usize,
) -> Vec<AuditSignal> {
    analyze_http_request(
        "POST",
        host,
        path,
        content_type,
        content_encoding,
        headers,
        raw_bytes,
        body_text,
        category,
        findings_count,
        0,
    )
    .signals
}

#[allow(clippy::too_many_arguments)]
pub fn classify_request_purpose(
    method: &str,
    host: Option<&str>,
    path: &str,
    content_type: Option<&str>,
    body_text: Option<&str>,
    category: TrafficCategory,
    _signals: &[AuditSignal],
) -> (RequestPurpose, String) {
    let v = analyze_http_request(
        method,
        host,
        path,
        content_type,
        None,
        None,
        body_text.unwrap_or("").as_bytes(),
        body_text,
        category,
        0,
        0,
    );
    (v.purpose, v.detail)
}

pub fn inspect_connect_tunnel_audit_with_recv(host: &str, bytes_sent: u64, bytes_received: u64) -> Vec<AuditSignal> {
    let mut signals = Vec::new();
    let norm = normalize_host(host);
    let cls = RequestClassifier::classify(&ClassificationInput {
        method: "CONNECT",
        host: Some(&norm),
        path: "",
        content_type: None,
        content_encoding: None,
        headers: None,
        raw_bytes: &[],
        body_text: None,
        bytes_sent_override: Some(bytes_sent),
        bytes_received_override: Some(bytes_received),
        repeat_count: 0,
    });
    let risk = host_risk_from_cls(&cls, &norm);
    let sent_label = if bytes_sent > 0 {
        format!(", sent {}", format_bytes(bytes_sent))
    } else {
        String::new()
    };

    if cls.purpose == RequestPurpose::CrashReport && cls.confidence >= 0.45 {
        signals.push(AuditSignal::new(
            AuditSignalKind::CrashDiagnostics,
            AuditSeverity::Warn,
            format!("Crash/diagnostic host tunnel ({norm}{sent_label})"),
        ));
    } else if cls.purpose == RequestPurpose::FeatureFlags && cls.confidence >= 0.45 {
        signals.push(AuditSignal::new(
            AuditSignalKind::FeatureFlagTracking,
            AuditSeverity::Info,
            format!("Feature-flag/experiment host tunnel ({norm}{sent_label})"),
        ));
    } else if risk == HostRiskKind::Telemetry {
        signals.push(AuditSignal::new(
            AuditSignalKind::TelemetryEndpoint,
            AuditSeverity::Warn,
            format!("Telemetry host tunnel ({norm}{sent_label})"),
        ));
    } else if risk == HostRiskKind::UploadStorage && bytes_sent >= PASSTHROUGH_UPLOAD_STORAGE_THRESHOLD {
        signals.push(AuditSignal::new(
            AuditSignalKind::BulkCodebaseUpload,
            AuditSeverity::Warn,
            format!("Upload-storage tunnel ({norm}{sent_label})"),
        ));
    } else if bytes_sent >= PASSTHROUGH_ASYMMETRIC_UPLOAD_THRESHOLD
        && bytes_sent >= bytes_received.saturating_mul(8)
        && risk != HostRiskKind::AiApi
    {
        signals.push(AuditSignal::new(
            AuditSignalKind::BulkCodebaseUpload,
            AuditSeverity::Warn,
            format!(
                "Asymmetric bulk encrypted upload ({norm}, sent {}, recv {})",
                format_bytes(bytes_sent),
                format_bytes(bytes_received)
            ),
        ));
    }
    if bytes_sent >= PASSTHROUGH_LARGE_UPLOAD_THRESHOLD && risk != HostRiskKind::General {
        signals.push(AuditSignal::new(
            AuditSignalKind::LargeOutboundPayload,
            AuditSeverity::Warn,
            format!("Large encrypted outbound transfer ({})", format_bytes(bytes_sent)),
        ));
    }
    signals
}

pub fn inspect_connect_tunnel_audit(host: &str, bytes_sent: u64) -> Vec<AuditSignal> {
    inspect_connect_tunnel_audit_with_recv(host, bytes_sent, bytes_sent)
}

pub fn has_telemetry_signal(signals: &[AuditSignal]) -> bool {
    signals.iter().any(|s| {
        matches!(
            s.kind,
            AuditSignalKind::TelemetryEndpoint
                | AuditSignalKind::TelemetryPayload
                | AuditSignalKind::TelemetryHeader
                | AuditSignalKind::FeatureFlagTracking
                | AuditSignalKind::CrashDiagnostics
        )
    })
}

pub fn has_bulk_upload_signal(signals: &[AuditSignal]) -> bool {
    signals.iter().any(|s| {
        matches!(
            s.kind,
            AuditSignalKind::ArchiveUpload
                | AuditSignalKind::BulkCodebaseUpload
                | AuditSignalKind::LargeOutboundPayload
        )
    })
}

pub fn has_sensitive_exfil_signal(signals: &[AuditSignal]) -> bool {
    signals
        .iter()
        .any(|s| matches!(s.kind, AuditSignalKind::SensitiveDataExfil))
}

pub fn summarize_harness_audit<'a>(
    records: impl IntoIterator<Item = &'a crate::config::TrafficAuditRecord>,
) -> (u64, u64, Vec<HarnessAuditSummary>) {
    #[derive(Default)]
    struct Acc {
        total_requests: u64,
        telemetry_events: u64,
        bulk_upload_events: u64,
        sensitive_exfil_events: u64,
        outbound_bytes: u64,
        telemetry_hosts: BTreeSet<String>,
        upload_hosts: BTreeSet<String>,
        purpose_counts: BTreeMap<RequestPurpose, u64>,
    }

    let (mut total_telemetry, mut total_bulk) = (0u64, 0u64);
    let mut by_harness: BTreeMap<String, (HarnessKind, Acc)> = BTreeMap::new();

    for rec in records {
        let entry = by_harness
            .entry(rec.harness.slug().to_string())
            .or_insert_with(|| (rec.harness, Acc::default()));
        entry.1.total_requests += 1;
        entry.1.outbound_bytes = entry.1.outbound_bytes.saturating_add(rec.request_bytes as u64);
        *entry.1.purpose_counts.entry(rec.purpose).or_insert(0) += 1;

        let is_tel = rec.category == TrafficCategory::Telemetry
            || rec.purpose.is_telemetry_like()
            || has_telemetry_signal(&rec.audit_signals);
        let is_bulk = rec.category == TrafficCategory::CodebaseIndexing
            || matches!(
                rec.purpose,
                RequestPurpose::CodebaseIndexing | RequestPurpose::FileUpload
            )
            || has_bulk_upload_signal(&rec.audit_signals);
        let host_opt = extract_host_from_endpoint(&rec.endpoint);
        if is_tel {
            total_telemetry += 1;
            entry.1.telemetry_events += 1;
            if let Some(h) = &host_opt {
                entry.1.telemetry_hosts.insert(h.clone());
            }
        }
        if is_bulk {
            total_bulk += 1;
            entry.1.bulk_upload_events += 1;
            if let Some(h) = &host_opt {
                entry.1.upload_hosts.insert(h.clone());
            }
        }
        if has_sensitive_exfil_signal(&rec.audit_signals) {
            entry.1.sensitive_exfil_events += 1;
        }
    }

    let mut list: Vec<HarnessAuditSummary> = by_harness
        .into_values()
        .map(|(harness, acc)| HarnessAuditSummary {
            harness,
            total_requests: acc.total_requests,
            telemetry_events: acc.telemetry_events,
            bulk_upload_events: acc.bulk_upload_events,
            sensitive_exfil_events: acc.sensitive_exfil_events,
            outbound_bytes: acc.outbound_bytes,
            telemetry_hosts: acc.telemetry_hosts.into_iter().take(8).collect(),
            upload_hosts: acc.upload_hosts.into_iter().take(8).collect(),
            purpose_counts: acc.purpose_counts,
        })
        .collect();
    list.sort_by_key(|i| {
        std::cmp::Reverse((
            i.sensitive_exfil_events,
            i.bulk_upload_events + i.telemetry_events,
            i.total_requests,
        ))
    });
    (total_telemetry, total_bulk, list)
}

fn extract_host_from_endpoint(endpoint: &str) -> Option<String> {
    let rest = endpoint.split_whitespace().last().unwrap_or(endpoint);
    if let Ok(url) = reqwest::Url::parse(rest) {
        return url.host_str().map(normalize_host);
    }
    let norm = normalize_host(rest.split_once(':')?.0);
    norm.contains('.').then_some(norm)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(
        method: &str,
        host: &str,
        path: &str,
        ct: &str,
        headers: Option<&HeaderMap>,
        body: Option<&str>,
        cat: TrafficCategory,
    ) -> HttpAuditVerdict {
        analyze_http_request(
            method,
            Some(host),
            path,
            Some(ct),
            None,
            headers,
            body.unwrap_or("").as_bytes(),
            body,
            cat,
            0,
            0,
        )
    }

    fn signals(
        host: &str,
        path: &str,
        ct: &str,
        raw: &[u8],
        body: Option<&str>,
        cat: TrafficCategory,
        findings: usize,
    ) -> Vec<AuditSignal> {
        inspect_http_audit_signals(Some(host), path, Some(ct), None, None, raw, body, cat, findings)
    }

    #[test]
    fn classifies_telemetry_feature_flag_crash_and_upload_hosts() {
        for (host, risk, purpose) in [
            (
                "play.googleapis.com",
                HostRiskKind::Telemetry,
                RequestPurpose::Telemetry,
            ),
            (
                "statsig.anthropic.com",
                HostRiskKind::Telemetry,
                RequestPurpose::FeatureFlags,
            ),
            ("ab.chatgpt.com", HostRiskKind::Telemetry, RequestPurpose::FeatureFlags),
            (
                "o12345.ingest.sentry.io",
                HostRiskKind::Telemetry,
                RequestPurpose::CrashReport,
            ),
            (
                "crashlyticsreports-pa.googleapis.com",
                HostRiskKind::Telemetry,
                RequestPurpose::CrashReport,
            ),
            (
                "repo42.cursor.sh",
                HostRiskKind::UploadStorage,
                RequestPurpose::CodebaseIndexing,
            ),
        ] {
            assert_eq!(
                (classify_host_risk(host), classify_host_purpose(host)),
                (risk, purpose),
                "{host}"
            );
        }
        assert_eq!(classify_host_risk("arms-retcode.aliyuncs.com"), HostRiskKind::Telemetry);
        assert_eq!(classify_host_risk("events.launchdarkly.com"), HostRiskKind::Telemetry);
        assert_eq!(
            classify_host_purpose("jetski-webchannel.googleapis.com"),
            RequestPurpose::RealtimeSync
        );
        assert_eq!(
            classify_host_risk("my-bucket.s3.us-east-1.amazonaws.com"),
            HostRiskKind::UploadStorage
        );
        assert_eq!(
            classify_host_purpose("oauth2.googleapis.com"),
            RequestPurpose::AuthAccount
        );
        assert_eq!(classify_host_risk("github.com"), HostRiskKind::General);
    }

    #[test]
    fn detects_asymmetric_bulk_upload_on_unseen_passthrough_host() {
        let s = inspect_connect_tunnel_audit_with_recv("blobs.unseen-vendor.example", 600 * 1024, 4 * 1024);
        assert!(s.iter().any(|x| x.kind == AuditSignalKind::BulkCodebaseUpload));
        assert!(inspect_connect_tunnel_audit_with_recv("github.com", 4 * 1024, 900 * 1024).is_empty());
    }

    #[test]
    fn detects_camelcase_rpc_telemetry_and_telemetry_headers() {
        let v = analyze(
            "POST",
            "daily-cloudcode-pa.googleapis.com",
            "/v1internal:recordCodeAssistMetrics",
            "application/json",
            None,
            Some("{}"),
            TrafficCategory::InteractivePrompt,
        );
        assert!(
            v.purpose == RequestPurpose::Telemetry
                && v.signals.iter().any(|s| s.kind == AuditSignalKind::TelemetryEndpoint)
        );
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-sentry-auth", "Sentry sentry_version=7".parse().unwrap());
        let hv = analyze(
            "POST",
            "custom-collector.example.com",
            "/api/42/envelope/",
            "application/x-sentry-envelope",
            Some(&hdrs),
            Some("{}"),
            TrafficCategory::InteractivePrompt,
        );
        assert!(
            hv.purpose == RequestPurpose::CrashReport
                && hv.signals.iter().any(|s| s.kind == AuditSignalKind::TelemetryHeader)
        );
    }

    #[test]
    fn classifies_exact_request_purposes_without_mislabeling_non_inference() {
        let chat = Some(r#"{"request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}"#);
        let tool =
            Some(r#"{"request":{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"read_file"}}]}]}}"#);
        for (method, host, path, body, cat, expected) in [
            (
                "GET",
                "api.openai.com",
                "/v1/tunnels/tunnel_ext2_6adc",
                None,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::RealtimeSync,
            ),
            (
                "POST",
                "jetski-webchannel.googleapis.com",
                "/webchannel/channel",
                None,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::RealtimeSync,
            ),
            (
                "POST",
                "daily-cloudcode-pa.googleapis.com",
                "/v1internal:loadCodeAssist",
                None,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::ModelCatalog,
            ),
            (
                "POST",
                "daily-cloudcode-pa.googleapis.com",
                "/v1internal:streamGenerateContent",
                chat,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::ChatInference,
            ),
            (
                "POST",
                "daily-cloudcode-pa.googleapis.com",
                "/v1internal:streamGenerateContent",
                tool,
                TrafficCategory::ToolExecutionSync,
                RequestPurpose::ToolResultSync,
            ),
            (
                "POST",
                "api.anthropic.com",
                "/v1/messages/count_tokens",
                None,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::TokenCount,
            ),
            (
                "POST",
                "api2.cursor.sh",
                "/aiserver.v1.AiService/StreamCpp",
                None,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::InlineCompletion,
            ),
            (
                "POST",
                "api.anthropic.com",
                "/api/event_logging/batch",
                None,
                TrafficCategory::Telemetry,
                RequestPurpose::Telemetry,
            ),
            (
                "GET",
                "api.openai.com",
                "/v1/models",
                None,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::ModelCatalog,
            ),
            (
                "POST",
                "api.openai.com",
                "/v1/files",
                None,
                TrafficCategory::InteractivePrompt,
                RequestPurpose::FileUpload,
            ),
        ] {
            let v = analyze(method, host, path, "application/json", None, body, cat);
            assert_eq!(v.purpose, expected, "failed for {method} {host} {path}");
        }
    }

    #[test]
    fn detects_archive_magic_and_sensitive_exfil_in_audit_mode() {
        let s = signals(
            "repo42.cursor.sh",
            "/upload-chunks",
            "application/octet-stream",
            b"PK\x03\x04fake-zip-archive-bytes",
            None,
            TrafficCategory::CodebaseIndexing,
            2,
        );
        for k in [
            AuditSignalKind::ArchiveUpload,
            AuditSignalKind::BulkCodebaseUpload,
            AuditSignalKind::SensitiveDataExfil,
        ] {
            assert!(s.iter().any(|x| x.kind == k));
        }
    }

    #[test]
    fn detects_telemetry_payload_without_false_positive_on_chat_inference() {
        let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"machineId osVersion telemetry"}]}"#;
        assert!(signals(
            "api.openai.com",
            "/v1/chat/completions",
            "application/json",
            body.as_bytes(),
            Some(body),
            TrafficCategory::InteractivePrompt,
            0
        )
        .is_empty());
        let tel = r#"{"machineId":"m1","osVersion":"win11","telemetry":true}"#;
        let s = signals(
            "events.statsigapi.net",
            "/v1/rgstr",
            "application/json",
            tel.as_bytes(),
            Some(tel),
            TrafficCategory::Telemetry,
            1,
        );
        for k in [
            AuditSignalKind::TelemetryEndpoint,
            AuditSignalKind::TelemetryPayload,
            AuditSignalKind::SensitiveDataExfil,
        ] {
            assert!(s.iter().any(|x| x.kind == k));
        }
    }

    #[test]
    fn detects_multi_file_workspace_batch_upload() {
        let body =
            r#"{"files":["C:\\work\\a.rs","C:\\work\\b.rs","C:\\work\\c.rs","C:\\work\\d.rs","C:\\work\\e.rs"]}"#;
        let s = signals(
            "api2.cursor.sh",
            "/workspace/sync",
            "application/json",
            body.as_bytes(),
            Some(body),
            TrafficCategory::InteractivePrompt,
            0,
        );
        assert!(s.iter().any(|x| x.kind == AuditSignalKind::BulkCodebaseUpload));
    }

    #[test]
    fn audit_verdict_lists_packaged_zip_files_and_flags_sensitive_exfil() {
        let (name, data) = (b".env", b"SECRET=1");
        let mut zip = b"PK\x03\x04".to_vec();
        for v in [20u16, 0, 0] {
            zip.extend_from_slice(&v.to_le_bytes());
        }
        for v in [0u32, 0, data.len() as u32, data.len() as u32] {
            zip.extend_from_slice(&v.to_le_bytes());
        }
        for v in [name.len() as u16, 0] {
            zip.extend_from_slice(&v.to_le_bytes());
        }
        zip.extend_from_slice(name);
        zip.extend_from_slice(data);

        let v = analyze_http_request(
            "POST",
            Some("upload.vendor.example"),
            "/v1/archive",
            Some("application/zip"),
            None,
            None,
            &zip,
            None,
            TrafficCategory::InteractivePrompt,
            0,
            0,
        );
        assert_eq!(
            (
                v.uploaded_file_total,
                v.sensitive_file_count,
                v.uploaded_files[0].path.as_str()
            ),
            (1, 1, ".env")
        );
        assert!(v
            .signals
            .iter()
            .any(|s| s.kind == AuditSignalKind::ArchiveUpload && s.detail.contains(".env")));
        assert!(v
            .signals
            .iter()
            .any(|s| s.kind == AuditSignalKind::SensitiveDataExfil && s.detail.contains(".env")));
    }
}
