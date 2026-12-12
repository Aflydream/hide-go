//! Embedded neural + statistical request classifier for outbound traffic auditing.

use crate::audit::RequestPurpose;
use crate::audit_model::{AuditModel, AuditModelInput};
use crate::connect::is_builtin_ai_mitm_host;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use axum::http::HeaderMap;
use once_cell::sync::Lazy;
use regex::RegexSet;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::Value;

const NUM_CLASSES: usize = 14;
const MAX_JSON_INSPECT_BYTES: usize = 64 * 1024;
const MAX_AST_PARSE_BYTES: usize = 128 * 1024;
const MAX_ENTROPY_SAMPLE_BYTES: usize = 16 * 1024;
const MAX_AST_NODES: usize = 1024;

pub const ALL_PURPOSES: [RequestPurpose; NUM_CLASSES] = [
    RequestPurpose::ChatInference,
    RequestPurpose::ToolResultSync,
    RequestPurpose::InlineCompletion,
    RequestPurpose::TokenCount,
    RequestPurpose::CodebaseIndexing,
    RequestPurpose::FileUpload,
    RequestPurpose::Telemetry,
    RequestPurpose::FeatureFlags,
    RequestPurpose::CrashReport,
    RequestPurpose::ModelCatalog,
    RequestPurpose::AuthAccount,
    RequestPurpose::RealtimeSync,
    RequestPurpose::UpdateExtension,
    RequestPurpose::OtherApi,
];

fn class_idx(p: RequestPurpose) -> usize {
    p as usize
}

pub struct ClassificationInput<'a> {
    pub method: &'a str,
    pub host: Option<&'a str>,
    pub path: &'a str,
    pub content_type: Option<&'a str>,
    pub content_encoding: Option<&'a str>,
    pub headers: Option<&'a HeaderMap>,
    pub raw_bytes: &'a [u8],
    pub body_text: Option<&'a str>,
    pub bytes_sent_override: Option<u64>,
    pub bytes_received_override: Option<u64>,
    pub repeat_count: u32,
}

#[derive(Debug, Default, Clone)]
pub struct ExtractedFeatures {
    pub payload_bytes: u64,
    pub shannon_entropy: f32,
    pub printable_ratio: f32,
    pub archive_magic: Option<&'static str>,
    pub archive_content_type: Option<&'static str>,
    pub is_multipart: bool,
    pub multipart_file_count: usize,
    pub is_octet_stream: bool,
    pub is_protobuf: bool,
    pub is_sse_expected: bool,
    pub is_websocket: bool,
    pub is_connect_tunnel: bool,
    pub is_webchannel_query: bool,
    pub upload_asymmetry: f32,
    pub distinct_local_paths: usize,
    pub telemetry_headers: Vec<String>,
    pub json_parsed: bool,
    pub conversation_schema: f32,
    pub llm_params_schema: f32,
    pub tool_result_schema: f32,
    pub fim_schema: f32,
    pub event_batch_schema: f32,
    pub device_fingerprint_score: f32,
    pub otel_schema: f32,
    pub feature_flag_schema: f32,
    pub crash_schema: f32,
    pub codebase_batch_schema: f32,
    pub auth_schema: f32,
    pub catalog_schema: f32,
}

#[derive(Debug, Clone)]
pub struct ClassificationResult {
    pub purpose: RequestPurpose,
    pub confidence: f32,
    pub telemetry_prob: f32,
    pub bulk_upload_prob: f32,
    pub inference_prob: f32,
    pub audit_risk_score: f32,
    pub detail: String,
    pub features: ExtractedFeatures,
}

pub struct RequestClassifier;

impl RequestClassifier {
    pub fn classify(input: &ClassificationInput<'_>) -> ClassificationResult {
        Self::classify_with_findings(input, 0)
    }

    pub fn classify_with_findings(input: &ClassificationInput<'_>, findings_count: usize) -> ClassificationResult {
        use RequestPurpose::*;
        let features = extract_features(input);
        let mut morph_scores = [0.0f64; NUM_CLASSES];
        let mut reasons: Vec<(usize, f64, &'static str)> = Vec::with_capacity(16);

        let mut note = |p: RequestPurpose, weight: f64, tag: &'static str| {
            if weight > 0.35 && !tag.is_empty() {
                reasons.push((class_idx(p), weight, tag));
            }
        };
        if features.conversation_schema > 0.0 {
            note(
                ChatInference,
                4.6 * features.conversation_schema as f64,
                "conversation schema",
            );
            if features.tool_result_schema > 0.0 {
                note(
                    ToolResultSync,
                    6.0 * features.tool_result_schema as f64,
                    "tool result payload",
                );
            }
        }
        for &(val, p, mult, tag) in &[
            (
                features.llm_params_schema,
                ChatInference,
                2.4,
                "model inference parameters",
            ),
            (
                features.fim_schema,
                InlineCompletion,
                4.8,
                "FIM/cursor completion schema",
            ),
            (features.otel_schema, Telemetry, 6.8, "OpenTelemetry envelope"),
            (features.event_batch_schema, Telemetry, 3.9, "structured event batch"),
            (
                features.device_fingerprint_score,
                Telemetry,
                2.8,
                "device/env fingerprint fields",
            ),
            (
                features.feature_flag_schema,
                FeatureFlags,
                4.6,
                "feature-flag/experiment payload",
            ),
            (features.crash_schema, CrashReport, 5.0, "crash/stacktrace payload"),
            (
                features.codebase_batch_schema,
                CodebaseIndexing,
                4.8,
                "multi-file/chunk index batch",
            ),
            (features.auth_schema, AuthAccount, 4.4, "OAuth/session payload"),
        ] {
            if val > 0.0 {
                note(p, mult * val as f64, tag);
            }
        }
        if features.catalog_schema > 0.0 && features.conversation_schema == 0.0 {
            note(
                ModelCatalog,
                3.2 * features.catalog_schema as f64,
                "quota/catalog payload",
            );
        }
        if features.archive_magic.is_some() || features.archive_content_type.is_some() {
            note(FileUpload, 5.2, "compressed archive payload");
        }
        if features.is_multipart {
            note(
                FileUpload,
                if features.multipart_file_count >= 2 { 4.8 } else { 3.6 },
                "multipart file upload",
            );
        }
        if features.is_octet_stream && features.payload_bytes >= 16 * 1024 {
            note(FileUpload, 3.4, "binary octet-stream upload");
            if features.shannon_entropy >= 7.2 {
                note(FileUpload, 1.4, "high-entropy binary stream");
            }
        }
        if features.distinct_local_paths >= 5 && features.conversation_schema == 0.0 {
            note(CodebaseIndexing, 3.8, "multi-file workspace path batch");
        }
        if features.upload_asymmetry >= 0.7
            && features.payload_bytes >= 256 * 1024
            && features.conversation_schema == 0.0
        {
            note(FileUpload, 3.6, "asymmetric bulk upload");
        }
        if features.is_websocket {
            note(RealtimeSync, 6.2, "WebSocket transport");
        }
        if features.is_webchannel_query {
            note(RealtimeSync, 4.6, "WebChannel transport params");
        }
        if features.is_sse_expected && features.conversation_schema > 0.0 {
            note(ChatInference, 1.4, "streaming inference");
        }
        if !features.telemetry_headers.is_empty() && features.conversation_schema == 0.0 {
            let (p, w, n, tag) = if features.telemetry_headers.iter().any(|h| h.contains("sentry")) {
                (CrashReport, 4.4, 4.4, "crash SDK header")
            } else if features
                .telemetry_headers
                .iter()
                .any(|h| h.contains("statsig") || h.contains("launchdarkly"))
            {
                (FeatureFlags, 4.2, 4.2, "feature-flag SDK header")
            } else {
                (Telemetry, 3.8, 4.2, "telemetry SDK header")
            };
            morph_scores[class_idx(p)] += w;
            note(p, n, tag);
        }
        if input.repeat_count >= 4
            && features.payload_bytes > 0
            && features.payload_bytes <= 16 * 1024
            && features.conversation_schema == 0.0
        {
            note(Telemetry, 1.2, "periodic beacon cadence");
        }

        if let Some(host) = input.host {
            score_host_morphology(host, &mut morph_scores, &mut reasons);
        }
        if !input.path.is_empty() && input.path != "/" {
            score_path_morphology(input.path, input.method, &mut morph_scores, &mut reasons);
        }

        let is_ai_host = input.host.is_some_and(|h| {
            is_builtin_ai_mitm_host(
                &h.trim()
                    .trim_matches(['[', ']'])
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
            )
        });

        let pred = AuditModel::predict(&AuditModelInput {
            features: &features,
            method: input.method,
            repeat_count: input.repeat_count,
            morph_scores: &morph_scores,
            findings_count,
            is_builtin_ai_host: is_ai_host,
        });

        let purpose = pred.purpose;
        let best_idx = class_idx(purpose);
        let probs = pred.purpose_probs;
        let purpose_tel_prob =
            probs[class_idx(Telemetry)] + probs[class_idx(FeatureFlags)] + probs[class_idx(CrashReport)];
        let purpose_bulk_prob = probs[class_idx(CodebaseIndexing)] + probs[class_idx(FileUpload)];
        let inference_prob =
            probs[class_idx(ChatInference)] + probs[class_idx(ToolResultSync)] + probs[class_idx(InlineCompletion)];

        let telemetry_prob = if inference_prob >= 0.55 {
            purpose_tel_prob.min(pred.telemetry_risk)
        } else {
            purpose_tel_prob.max(pred.telemetry_risk).clamp(0.0, 1.0)
        };
        let bulk_upload_prob = if inference_prob >= 0.55 {
            purpose_bulk_prob.min(pred.bulk_upload_risk)
        } else {
            purpose_bulk_prob.max(pred.bulk_upload_risk).clamp(0.0, 1.0)
        };

        let mut win_reasons: Vec<(f64, &'static str)> = reasons
            .into_iter()
            .filter_map(|(idx, w, tag)| (idx == best_idx).then_some((w, tag)))
            .collect();
        win_reasons.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut top_tags: Vec<&str> = Vec::with_capacity(2);
        for (_, tag) in win_reasons {
            if !top_tags.contains(&tag) {
                top_tags.push(tag);
                if top_tags.len() >= 2 {
                    break;
                }
            }
        }
        let action = last_action_segment(input.path);
        let pct = (pred.confidence as f64 * 100.0).round() as u32;
        let detail = if !top_tags.is_empty() {
            if !action.is_empty() && action != "/" && !features.is_connect_tunnel {
                format!("{} ({action}, {pct}%)", top_tags.join(" + "))
            } else if let Some(h) = input.host.filter(|h| !h.is_empty()) {
                format!("{} ({h}, {pct}%)", top_tags.join(" + "))
            } else {
                format!("{} ({pct}%)", top_tags.join(" + "))
            }
        } else {
            let clean_path = input.path.split('?').next().unwrap_or(input.path);
            let target = if !action.is_empty() && action != "/" {
                action
            } else {
                input.host.unwrap_or(clean_path)
            };
            format!("{} {target} ({pct}%)", input.method.to_uppercase())
        };

        ClassificationResult {
            purpose,
            confidence: pred.confidence,
            telemetry_prob,
            bulk_upload_prob,
            inference_prob,
            audit_risk_score: pred.audit_risk_score,
            detail,
            features,
        }
    }

    pub fn classify_host_only(host: &str) -> ClassificationResult {
        Self::classify(&ClassificationInput {
            method: "CONNECT",
            host: Some(host),
            path: "",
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
}

/// Compute Shannon entropy in bits per byte (`0.0..=8.0`) over a bounded prefix.
pub fn shannon_entropy_bits(bytes: &[u8]) -> f32 {
    let sample = &bytes[..bytes.len().min(MAX_ENTROPY_SAMPLE_BYTES)];
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let inv = 1.0f64 / sample.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 * inv;
            -p * p.log2()
        })
        .sum();
    entropy as f32
}

/// Compute printable UTF-8/ASCII ratio (`0.0..=1.0`) over a bounded prefix.
pub fn printable_byte_ratio(bytes: &[u8]) -> f32 {
    let sample = &bytes[..bytes.len().min(MAX_ENTROPY_SAMPLE_BYTES)];
    if sample.is_empty() {
        return 1.0;
    }
    let printable = sample
        .iter()
        .filter(|&&b| matches!(b, 0x09 | 0x0A | 0x0D | 0x20..=0x7E) || b >= 0x80)
        .count();
    printable as f32 / sample.len() as f32
}

/// Split a path, host, or camelCase/PascalCase RPC identifier into lowercase tokens.
pub fn tokenize_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let (mut prev_lower_or_digit, mut prev_upper) = (false, false);
    let mut iter = input.chars().peekable();
    while let Some(ch) = iter.next() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev_lower_or_digit = false;
            prev_upper = false;
            continue;
        }
        let is_upper = ch.is_ascii_uppercase();
        let next_is_lower = iter.peek().is_some_and(|n| n.is_ascii_lowercase());
        if is_upper
            && ((prev_lower_or_digit && !current.is_empty()) || (prev_upper && next_is_lower && current.len() > 1))
        {
            words.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
        prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        prev_upper = is_upper;
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn detect_archive_magic(raw: &[u8], content_encoding: Option<&str>) -> Option<&'static str> {
    if raw.starts_with(b"PK\x03\x04") {
        Some("ZIP")
    } else if raw.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some("ZSTD")
    } else if raw.len() >= 263 && &raw[257..262] == b"ustar" {
        Some("TAR")
    } else if !content_encoding.is_some_and(|v| v.to_ascii_lowercase().contains("gzip"))
        && raw.len() >= 2
        && raw[0] == 0x1F
        && raw[1] == 0x8B
    {
        Some("GZIP")
    } else {
        None
    }
}

fn detect_archive_ct(ct_lower: &str) -> Option<&'static str> {
    [
        "application/zip",
        "application/x-tar",
        "application/gzip",
        "application/x-gzip",
        "application/zstd",
        "application/x-7z-compressed",
        "application/vnd.rar",
    ]
    .into_iter()
    .find(|&ct| ct_lower.contains(ct))
}

static TELEMETRY_HEADER_SET: Lazy<RegexSet> = Lazy::new(|| {
    RegexSet::new([
        r"(?i)(?:telemetry|sentry|statsig|datadog|otlp|honeycomb|posthog|mixpanel|amplitude|launchdarkly|segment-anonymous)",
        r"(?i)^dd-",
        r"(?i)^x-.*-(?:device|machine)-id$",
    ])
    .expect("valid telemetry header regex set")
});

static FILENAME_AC: Lazy<AhoCorasick> = Lazy::new(|| {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(["filename="])
        .expect("valid filename ac")
});

fn extract_telemetry_headers(headers: &HeaderMap) -> Vec<String> {
    let mut hits = Vec::new();
    for name in headers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        if TELEMETRY_HEADER_SET.is_match(&lower) && !hits.contains(&lower) {
            hits.push(lower);
        }
    }
    hits
}

fn count_distinct_local_paths(text: &str) -> usize {
    let mut seen: FxHashSet<&str> = FxHashSet::default();
    for token in text.split(['"', '\'', '\n', '\r', '\t', ',', '{', '}', '[', ']']) {
        let t = token.trim();
        if !(8..=260).contains(&t.len()) {
            continue;
        }
        let b = t.as_bytes();
        let is_win = b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
        if is_win || t.starts_with("/Users/") || t.starts_with("/home/") || t.starts_with("/workspace/") {
            seen.insert(t);
            if seen.len() >= 6 {
                break;
            }
        }
    }
    seen.len()
}

fn extract_features(input: &ClassificationInput<'_>) -> ExtractedFeatures {
    let mut f = ExtractedFeatures {
        payload_bytes: input.bytes_sent_override.unwrap_or(input.raw_bytes.len() as u64),
        shannon_entropy: shannon_entropy_bits(input.raw_bytes),
        printable_ratio: printable_byte_ratio(input.raw_bytes),
        archive_magic: detect_archive_magic(input.raw_bytes, input.content_encoding),
        is_websocket: input.method.eq_ignore_ascii_case("WS"),
        is_connect_tunnel: input.method.eq_ignore_ascii_case("CONNECT"),
        ..Default::default()
    };

    if let (Some(sent), Some(recv)) = (input.bytes_sent_override, input.bytes_received_override) {
        let total = sent.saturating_add(recv);
        if total > 0 {
            f.upload_asymmetry = sent as f32 / total as f32;
        }
    }

    let ct_lower = input.content_type.unwrap_or_default().to_ascii_lowercase();
    f.archive_content_type = detect_archive_ct(&ct_lower);
    f.is_multipart = ct_lower.contains("multipart/form-data");
    f.is_octet_stream = ct_lower.contains("application/octet-stream");
    f.is_protobuf = ct_lower.contains("protobuf") || ct_lower.contains("grpc") || ct_lower.contains("connect+");

    if let Some(hdrs) = input.headers {
        f.telemetry_headers = extract_telemetry_headers(hdrs);
        if hdrs
            .get(axum::http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
        {
            f.is_sse_expected = true;
        }
    }
    let path_lower = input.path.to_ascii_lowercase();
    if path_lower.contains("alt=sse") || path_lower.contains("stream") {
        f.is_sse_expected = true;
    }
    if (path_lower.contains("ver=") && (path_lower.contains("rid=") || path_lower.contains("aid=")))
        || path_lower.contains("webchannel")
    {
        f.is_webchannel_query = true;
    }

    if f.is_multipart && !input.raw_bytes.is_empty() {
        let bound = input.raw_bytes.len().min(MAX_JSON_INSPECT_BYTES);
        f.multipart_file_count = FILENAME_AC.find_iter(&input.raw_bytes[..bound]).count();
    }

    let sample_text: Option<&str> = input.body_text.or_else(|| {
        (!input.raw_bytes.is_empty() && f.printable_ratio > 0.85)
            .then(|| std::str::from_utf8(input.raw_bytes).ok())
            .flatten()
    });

    if let Some(txt) = sample_text {
        let mut end = txt.len().min(MAX_JSON_INSPECT_BYTES);
        while end > 0 && !txt.is_char_boundary(end) {
            end -= 1;
        }
        let slice = &txt[..end];
        if f.is_multipart && f.multipart_file_count == 0 {
            f.multipart_file_count = FILENAME_AC.find_iter(slice.as_bytes()).count();
        }
        f.distinct_local_paths = count_distinct_local_paths(slice);

        let trimmed = txt.trim();
        if trimmed.starts_with(['{', '[']) && trimmed.len() <= MAX_AST_PARSE_BYTES {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                f.json_parsed = true;
                extract_json_ast_features(&val, &mut f);
            }
        }
        if !f.json_parsed && !slice.is_empty() {
            let mut head_end = txt.len().min(24 * 1024);
            while head_end > 0 && !txt.is_char_boundary(head_end) {
                head_end -= 1;
            }
            extract_text_structural_fallback(&txt[..head_end], &mut f);
            if txt.len() > head_end {
                let mut tail_start = txt.len().saturating_sub(24 * 1024).max(head_end);
                while tail_start < txt.len() && !txt.is_char_boundary(tail_start) {
                    tail_start += 1;
                }
                if tail_start < txt.len() {
                    extract_text_structural_fallback(&txt[tail_start..], &mut f);
                }
            }
        }
    }
    f
}

static FINGERPRINT_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "machineid machine_id deviceid device_id osversion os_version appversion app_version anonymousid ",
        "anonymous_id distinct_id distinctid clientmetrics client_metrics eventbatch event_batch logevent ",
        "log_event telemetry requesttimems sessionduration clientinfo"
    )
    .split_whitespace()
    .collect()
});

static FF_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    "statsigmetadata statsig exposures featuregates feature_gates featureflags feature_flags dynamicconfigs experiments gate_value"
        .split_whitespace()
        .collect()
});

static CRASH_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    "stacktrace stack_trace exception breadcrumbs crashreport crash_report minidump sentry"
        .split_whitespace()
        .collect()
});

fn extract_json_ast_features(root: &Value, f: &mut ExtractedFeatures) {
    let (mut visited, mut fingerprint_hits, mut ff_hits, mut crash_hits, mut auth_hits, mut catalog_hits) =
        (0usize, 0u32, 0u32, 0u32, 0u32, 0u32);
    let (mut event_array_score, mut file_array_score) = (0.0f32, 0.0f32);
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];

    while let Some((node, depth)) = stack.pop() {
        visited += 1;
        if visited > MAX_AST_NODES || depth > 8 {
            break;
        }
        match node {
            Value::Object(map) => {
                if let Some(Value::Array(msgs)) = map.get("messages").or_else(|| map.get("contents")) {
                    if msgs.iter().take(8).any(|m| {
                        m.as_object().is_some_and(|o| {
                            o.contains_key("role") && (o.contains_key("content") || o.contains_key("parts"))
                        })
                    }) {
                        f.conversation_schema = (f.conversation_schema + 0.85).min(1.2);
                    }
                    if msgs.iter().rev().take(6).any(|m| contains_tool_result_frame(m, 0)) {
                        f.tool_result_schema = 1.0;
                    }
                }
                if let Some(input_val) = map
                    .get("input")
                    .filter(|_| map.contains_key("model") || map.contains_key("instructions"))
                {
                    match input_val {
                        Value::String(s) if !s.is_empty() => {
                            f.conversation_schema = (f.conversation_schema + 0.7).min(1.2)
                        }
                        Value::Array(items) if !items.is_empty() => {
                            f.conversation_schema = (f.conversation_schema + 0.85).min(1.2);
                            if items.iter().rev().take(6).any(|it| contains_tool_result_frame(it, 0)) {
                                f.tool_result_schema = 1.0;
                            }
                        }
                        _ => {}
                    }
                }
                if (map.contains_key("prefix") && map.contains_key("suffix"))
                    || ["cursorPosition", "cursor_position", "currentFile"]
                        .iter()
                        .any(|k| map.contains_key(*k))
                {
                    f.fim_schema = 1.0;
                }
                let mut llm_p: u32 = [
                    "model",
                    "max_tokens",
                    "maxOutputTokens",
                    "temperature",
                    "top_p",
                    "topP",
                    "tools",
                    "functionDeclarations",
                    "systemInstruction",
                    "generationConfig",
                    "thinkingConfig",
                ]
                .iter()
                .filter(|k| map.contains_key(**k))
                .count() as u32;
                if map.get("stream").and_then(Value::as_bool) == Some(true) {
                    f.is_sse_expected = true;
                    llm_p += 1;
                }
                if llm_p >= 2 {
                    f.llm_params_schema = (llm_p as f32 / 4.0).min(1.0);
                }
                if depth <= 3 {
                    for (k, v) in map {
                        let kl = k.to_ascii_lowercase();
                        let ks = kl.as_str();
                        if matches!(
                            ks,
                            "resourcespans"
                                | "resourcemetrics"
                                | "resourcelogs"
                                | "scopespans"
                                | "scopemetrics"
                                | "logsource"
                                | "sourceextension"
                        ) {
                            f.otel_schema = 1.0;
                        }
                        if FINGERPRINT_KEYS.contains(ks) {
                            fingerprint_hits += 1;
                        }
                        if FF_KEYS.contains(ks) {
                            ff_hits += 1;
                        }
                        if CRASH_KEYS.contains(ks) {
                            crash_hits += 1;
                        }
                        if matches!(
                            ks,
                            "grant_type"
                                | "refresh_token"
                                | "client_id"
                                | "id_token"
                                | "code_verifier"
                                | "redirect_uri"
                        ) {
                            auth_hits += 1;
                        }
                        if matches!(
                            ks,
                            "cloudaicompanionproject" | "tierid" | "quota" | "availablemodels" | "clientmetadata"
                        ) {
                            catalog_hits += 1;
                        }
                        if let Value::Array(arr) = v {
                            if !arr.is_empty() {
                                if matches!(
                                    ks,
                                    "events" | "batch" | "logs" | "metrics" | "spans" | "log_event" | "logevent"
                                ) && arr.iter().take(4).all(Value::is_object)
                                {
                                    event_array_score = (event_array_score + 0.9).min(1.2);
                                }
                                if matches!(ks, "files" | "chunks" | "documents" | "blobs" | "nodes" | "entries")
                                    && arr.iter().take(8).any(|item| {
                                        item.as_object().is_some_and(|o| {
                                            [
                                                "path",
                                                "relativePath",
                                                "relative_path",
                                                "filePath",
                                                "file_path",
                                                "merkle",
                                                "contents",
                                                "file_contents",
                                            ]
                                            .iter()
                                            .any(|fk| o.contains_key(*fk))
                                        })
                                    })
                                {
                                    file_array_score = (file_array_score + 0.9).min(1.2);
                                }
                            }
                        }
                        if matches!(ks, "merkle" | "roothash" | "root_hash" | "embedding" | "embeddings") {
                            file_array_score = (file_array_score + 0.7).min(1.2);
                        }
                        if depth < 3
                            && !matches!(ks, "tools" | "functions" | "functiondeclarations" | "systeminstruction")
                            && (v.is_object() || v.is_array())
                        {
                            stack.push((v, depth + 1));
                        }
                    }
                }
            }
            Value::Array(items) if depth < 2 => {
                if items.iter().take(6).any(|it| {
                    it.as_object().is_some_and(|o| {
                        ["event", "eventName", "event_name"].iter().any(|k| o.contains_key(*k))
                            && ["timestamp", "time", "ts"].iter().any(|k| o.contains_key(*k))
                    })
                }) {
                    event_array_score = (event_array_score + 0.9).min(1.2);
                }
                items
                    .iter()
                    .take(4)
                    .filter(|i| i.is_object())
                    .for_each(|i| stack.push((i, depth + 1)));
            }
            _ => {}
        }
    }

    f.event_batch_schema = event_array_score;
    f.codebase_batch_schema = file_array_score;
    if fingerprint_hits >= 2 {
        f.device_fingerprint_score = (fingerprint_hits as f32 / 3.0).min(1.2);
    } else if fingerprint_hits == 1 && (event_array_score > 0.0 || f.otel_schema > 0.0) {
        f.device_fingerprint_score = 0.6;
    }
    if ff_hits >= 1 {
        f.feature_flag_schema = (ff_hits as f32 / 2.0).min(1.0);
    }
    if crash_hits >= 2 {
        f.crash_schema = (crash_hits as f32 / 3.0).min(1.0);
    }
    if auth_hits >= 2 {
        f.auth_schema = (auth_hits as f32 / 2.5).min(1.0);
    }
    if catalog_hits >= 1 {
        f.catalog_schema = (catalog_hits as f32 / 2.0).min(1.0);
    }
}

fn contains_tool_result_frame(val: &Value, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    match val {
        Value::Object(map) => {
            map.get("role").and_then(Value::as_str) == Some("tool")
                || matches!(
                    map.get("type").and_then(Value::as_str),
                    Some("tool_result" | "function_call_output")
                )
                || map.contains_key("functionResponse")
                || map.contains_key("function_response")
                || map
                    .get("content")
                    .or_else(|| map.get("parts"))
                    .is_some_and(|c| contains_tool_result_frame(c, depth + 1))
        }
        Value::Array(arr) => arr.iter().take(12).any(|v| contains_tool_result_frame(v, depth + 1)),
        _ => false,
    }
}

fn has_top_level_json_array_key(trimmed: &str, key: &str) -> bool {
    if !trimmed.starts_with('{') {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let (mut depth, mut in_str, mut esc, mut i) = (0usize, false, false, 0usize);
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' if depth == 1 => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let field_name = &trimmed[start..i.min(bytes.len())];
                i = (i + 1).min(bytes.len());
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b':' {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if field_name.eq_ignore_ascii_case(key) && bytes.get(i) == Some(&b'[') {
                        return true;
                    }
                }
            }
            b'"' => {
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

/// Single-pass zero-allocation SIMD Aho-Corasick structural fallback for >128KB payloads.
static FALLBACK_AC: Lazy<AhoCorasick> = Lazy::new(|| {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build([
            // 0..4 llm_params
            "\"max_tokens\"",
            "\"temperature\"",
            "\"generationconfig\"",
            "\"systeminstruction\"",
            // 4..9 tool_result
            "\"tool_result\"",
            "\"function_call_output\"",
            "\"functionresponse\"",
            "\"role\":\"tool\"",
            "\"role\": \"tool\"",
            // 9..12 otel
            "resourcespans",
            "resourcemetrics",
            "resourcelogs",
            // 12..22 fingerprint (10 patterns)
            "machineid",
            "machine_id",
            "deviceid",
            "device_id",
            "osversion",
            "os_version",
            "clientmetrics",
            "eventbatch",
            "anonymousid",
            "distinct_id",
            // 22..27 files (5 patterns)
            "relativepath",
            "relative_path",
            "file_contents",
            "filecontents",
            "merkle",
        ])
        .expect("valid fallback ac")
});

fn extract_text_structural_fallback(slice: &str, f: &mut ExtractedFeatures) {
    let trimmed = slice.trim_start();
    if has_top_level_json_array_key(trimmed, "messages") || has_top_level_json_array_key(trimmed, "contents") {
        f.conversation_schema = f.conversation_schema.max(0.85);
    }
    let mut seen = 0u32;
    for m in FALLBACK_AC.find_overlapping_iter(slice) {
        seen |= 1u32 << m.pattern().as_usize();
    }
    if (seen & 0b1111) != 0 {
        f.llm_params_schema = f.llm_params_schema.max(0.7);
    }
    if (seen & (0b1_1111 << 4)) != 0 {
        f.tool_result_schema = f.tool_result_schema.max(0.95);
    }
    if (seen & (0b111 << 9)) != 0 {
        f.otel_schema = f.otel_schema.max(0.95);
    }
    let fp = ((seen >> 12) & 0x3FF).count_ones();
    if fp >= 2 {
        f.device_fingerprint_score = f.device_fingerprint_score.max((fp as f32 / 3.0).min(1.0));
    }
    let files = ((seen >> 22) & 0x1F).count_ones();
    if files >= 3 {
        f.codebase_batch_schema = f.codebase_batch_schema.max(0.85);
    }
}

fn build_prior_map(
    groups: &[(&'static str, RequestPurpose, f64, &'static str)],
) -> FxHashMap<&'static str, (RequestPurpose, f64, &'static str)> {
    let mut m = FxHashMap::default();
    for &(words, purpose, weight, tag) in groups {
        for tok in words.split_whitespace() {
            m.insert(tok, (purpose, weight, tag));
        }
    }
    m
}

static HOST_TOKEN_PRIORS: Lazy<FxHashMap<&'static str, (RequestPurpose, f64, &'static str)>> = Lazy::new(|| {
    use RequestPurpose::*;
    build_prior_map(&[
        ("telemetry metrics clientmetrics analytics firebaselogging logging otlp otel datadoghq posthog segment amplitude mixpanel honeycomb newrelic applicationinsights vortex mmstat retcode umeng rudderstack snowplowanalytics heapanalytics fullstory pendo clarity plausible measurement beacon cloudtrace monitoring", Telemetry, 4.4, "telemetry host morphology"),
        ("statsig statsigapi featuregates launchdarkly growthbook optimizely", FeatureFlags, 4.8, "feature-flag host morphology"),
        ("sentry crash crashlytics crashlyticsreports bugsnag rollbar backtrace raygun clouderrorreporting livediagnostics", CrashReport, 4.8, "crash/diagnostic host morphology"),
        ("webchannel realtime ws wss socket", RealtimeSync, 4.4, "realtime channel host"),
        ("oauth oauth2 auth auth0 login accounts sso", AuthAccount, 4.2, "auth/account host"),
        ("update updates releases marketplace downloads vsx", UpdateExtension, 4.0, "update/marketplace host"),
        ("upload uploads storage blob s3 cloudflarestorage", FileUpload, 3.6, "object-storage host"),
        ("repo repo1 repo42", CodebaseIndexing, 4.2, "code-sync host"),
    ])
});

static PATH_TOKEN_PRIORS: Lazy<FxHashMap<&'static str, (RequestPurpose, f64, &'static str)>> = Lazy::new(|| {
    use RequestPurpose::*;
    build_prior_map(&[
        ("telemetry analytics metrics metric traces otlp otel rgstr clearcut beacon beacons logevent logevents batchlog clientmetrics capture collect track identify ces", Telemetry, 4.4, "telemetry path/RPC token"),
        ("statsig featuregates featuregate featureflags featureflag experiments experiment abtest remoteconfig launchdarkly", FeatureFlags, 4.8, "feature-flag path token"),
        ("crash crashes crashlytics minidump sentry bugsnag rollbar feedback bugreport diagnostic diagnostics errorreporting errorreport", CrashReport, 4.8, "crash/diagnostic path token"),
        ("embeddings embedding merkle indexing codebase vector vectors repositoryservice reposervice chunks", CodebaseIndexing, 4.6, "codebase-indexing path token"),
        ("files uploads upload attachments archive bundle", FileUpload, 4.0, "file-upload path token"),
        ("tunnel tunnels webchannel realtime channel channels subscribe heartbeat keepalive ping health healthz healthservice liveness readiness", RealtimeSync, 4.6, "realtime/tunnel path token"),
        ("oauth oauth2 login logout signin signout auth authservice userinfo whoami billing subscription subscriptions license entitlement entitlements credits verify", AuthAccount, 4.4, "auth/account path token"),
        ("models quota quotas capabilities onboard onboarding loadcodeassist dashboardservice preferences settings", ModelCatalog, 4.2, "catalog/quota path token"),
        ("update updates upgrade releases release marketplace extensions extension plugins vsix changelog", UpdateExtension, 4.2, "update/extension path token"),
    ])
});

fn score_host_morphology(
    raw_host: &str,
    logits: &mut [f64; NUM_CLASSES],
    reasons: &mut Vec<(usize, f64, &'static str)>,
) {
    use RequestPurpose::*;
    let host = raw_host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return;
    }
    let mut bump = |p: RequestPurpose, w: f64, tag: &'static str| {
        let idx = class_idx(p);
        logits[idx] += w;
        if w > 0.35 && !tag.is_empty() {
            reasons.push((idx, w, tag));
        }
    };
    let labels: Vec<&str> = host.split('.').collect();
    let first = labels.first().copied().unwrap_or("");
    for tok in &tokenize_words(&host) {
        if let Some(&(purpose, weight, tag)) = HOST_TOKEN_PRIORS.get(tok.as_str()) {
            bump(purpose, weight, tag);
        }
    }
    if first == "ab" && host.contains("chatgpt") {
        bump(FeatureFlags, 4.8, "A/B experiment host");
    }
    if first == "play" && host.ends_with(".googleapis.com") {
        bump(Telemetry, 4.6, "Clearcut telemetry host");
    }
    if matches!(first, "t" | "events")
        && (host.ends_with(".cursor.sh") || host.ends_with(".x.ai") || host.contains("microsoft.com"))
    {
        bump(Telemetry, 4.4, "event-collector host");
    }
    if first == "dc" && host.ends_with(".visualstudio.com") {
        bump(Telemetry, 4.4, "IDE telemetry host");
    }
    if matches!(first, "events" | "logs" | "traces" | "collector") && labels.len() >= 3 {
        bump(Telemetry, 2.8, "event/log collector subdomain");
    }
    if host.contains("split.io") {
        bump(FeatureFlags, 4.6, "feature-flag host morphology");
    }
    if is_builtin_ai_mitm_host(&host) && !host.contains("webchannel") && !host.starts_with("repo") {
        bump(ChatInference, 0.7, "");
    }
}

fn score_path_morphology(
    path: &str,
    method: &str,
    logits: &mut [f64; NUM_CLASSES],
    reasons: &mut Vec<(usize, f64, &'static str)>,
) {
    use RequestPurpose::*;
    let path_only = path.split('?').next().unwrap_or(path);
    let path_lower = path_only.to_ascii_lowercase();
    let words = tokenize_words(path_only);
    let mut bump = |p: RequestPurpose, w: f64, tag: &'static str| {
        let idx = class_idx(p);
        logits[idx] += w;
        if w > 0.35 && !tag.is_empty() {
            reasons.push((idx, w, tag));
        }
    };
    let has = |w: &str| words.iter().any(|t| t == w);
    let has_any = |list: &[&str]| list.iter().any(|w| has(w));

    if path_lower.contains("count_tokens")
        || path_lower.contains("counttokens")
        || has("tokenize")
        || (has("count") && has_any(&["token", "tokens"]))
    {
        bump(TokenCount, 5.8, "token-count endpoint");
        return;
    }
    if [
        "/fim/",
        "streamcpp",
        "cppservice",
        "inlinecompletion",
        "autocomplete",
        "completecode",
    ]
    .iter()
    .any(|p| path_lower.contains(p))
        || (has_any(&["inline", "tab", "fim"]) && has_any(&["completion", "completions", "complete"]))
    {
        bump(InlineCompletion, 5.4, "inline-completion endpoint");
        return;
    }
    if [
        "/v1/messages",
        "/chat/completions",
        "/v1/completions",
        "/v1/responses",
        ":generatecontent",
        ":streamgeneratecontent",
        "/v1/complete",
        "streamunifiedchat",
        "aiservice/streamchat",
        "chatservice/",
    ]
    .iter()
    .any(|p| path_lower.contains(p))
    {
        bump(ChatInference, 4.4, "inference endpoint");
        return;
    }

    let is_get = method.eq_ignore_ascii_case("GET");
    for tok in &words {
        if let Some(&(purpose, weight, tag)) = PATH_TOKEN_PRIORS.get(tok.as_str()) {
            if purpose != FileUpload || !is_get {
                bump(purpose, weight, tag);
            }
        }
    }

    if has_any(&["event", "events", "log", "logs", "logging", "usage", "stats"])
        && has_any(&[
            "log", "logs", "logging", "batch", "record", "report", "submit", "send", "ingest",
        ])
    {
        bump(Telemetry, 4.4, "event-logging RPC verb");
    }
    if has_any(&["feature", "ab", "remote"]) && has_any(&["flag", "flags", "gate", "gates", "test", "config"]) {
        bump(FeatureFlags, 4.6, "feature-gate RPC verb");
    }
    if has_any(&["error", "exception", "bug", "issue"]) && has_any(&["report", "reports", "reporting", "submit", "log"])
    {
        bump(CrashReport, 4.6, "error-report RPC verb");
    }
    if (has("code") && has("assist") && has_any(&["load", "onboard", "status"]))
        || (has("user") && has_any(&["status", "quota"]))
        || (has("available") && has("models"))
    {
        bump(ModelCatalog, 4.5, "client catalog/quota RPC");
    }
    if has_any(&["workspace", "repo", "index"]) && has_any(&["sync", "upload"]) {
        bump(CodebaseIndexing, 4.4, "workspace sync RPC");
    }
    drop(bump);
    if path_lower.ends_with("/v1/initialize") && logits[class_idx(FeatureFlags)] > 0.0 {
        let idx = class_idx(FeatureFlags);
        logits[idx] += 2.2;
        reasons.push((idx, 2.2, "feature-flag init"));
    }
    if path_lower.contains("/envelope") && logits[class_idx(CrashReport)] > 0.0 {
        let idx = class_idx(CrashReport);
        logits[idx] += 2.2;
        reasons.push((idx, 2.2, "crash envelope"));
    }
}

fn last_action_segment(path: &str) -> &str {
    let without_query = path.split('?').next().unwrap_or(path);
    if let Some((_, rpc)) = without_query.rsplit_once(':') {
        if !rpc.is_empty() && !rpc.contains('/') {
            return rpc;
        }
    }
    without_query
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or(without_query)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify_post(host: &str, path: &str, body: &str, repeat_count: u32) -> ClassificationResult {
        RequestClassifier::classify(&ClassificationInput {
            method: "POST",
            host: Some(host),
            path,
            content_type: Some("application/json"),
            content_encoding: None,
            headers: None,
            raw_bytes: body.as_bytes(),
            body_text: Some(body),
            bytes_sent_override: None,
            bytes_received_override: None,
            repeat_count,
        })
    }

    #[test]
    fn generalizes_to_unseen_hosts_via_json_ast_and_statistics() {
        let res = classify_post(
            "pulse.acme-unseen.io",
            "/v2/ingest",
            r#"{"events":[{"event":"session_tick","ts":1732200000,"os_version":"win11","device_id":"d-99","app_version":"1.2.3"}]}"#,
            5,
        );
        assert!(res.purpose == RequestPurpose::Telemetry && res.confidence > 0.85 && res.telemetry_prob > 0.90);

        let chat = classify_post(
            "llm-gateway.unseen-corp.dev",
            "/custom/infer",
            r#"{"model":"qwen3-coder","stream":true,"temperature":0.2,"messages":[{"role":"user","content":"explain telemetry and machine_id"}]}"#,
            1,
        );
        assert!(chat.purpose == RequestPurpose::ChatInference && chat.confidence > 0.90 && chat.telemetry_prob < 0.05);

        let batch = classify_post(
            "sync.unseen-ide.dev",
            "/api/push",
            r#"{"merkle":"abc123","files":[{"relative_path":"src/a.rs","contents":"fn a(){}"},{"relative_path":"src/b.rs","contents":"fn b(){}"}]}"#,
            1,
        );
        assert!(batch.purpose == RequestPurpose::CodebaseIndexing && batch.bulk_upload_prob > 0.80);
    }

    #[test]
    fn detects_unseen_otel_and_header_telemetry_and_fim_completions() {
        let otel = classify_post(
            "collector.internal-vendor.net",
            "/api/submit",
            r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"tool.exec"}]}]}]}"#,
            1,
        );
        assert!(otel.purpose == RequestPurpose::Telemetry && otel.confidence > 0.90);

        let fim = classify_post(
            "api.custom-ai.dev",
            "/complete",
            r#"{"model":"codestral","prefix":"fn add(a: i32, b: i32) -> i32 {","suffix":"}","max_tokens":128}"#,
            1,
        );
        assert!(fim.purpose == RequestPurpose::InlineCompletion && fim.confidence > 0.80);
    }

    #[test]
    fn shannon_entropy_separates_text_from_compressed_binary() {
        let mut pseudo_random = [0u8; 256];
        for (i, b) in pseudo_random.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(shannon_entropy_bits(b"{\"hello\":\"world\",\"status\":\"ok\",\"count\":42}") < 5.0);
        assert!(shannon_entropy_bits(&pseudo_random) > 7.9);
    }
}
