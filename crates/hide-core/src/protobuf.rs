//! Schema-less Protobuf, gRPC, and ConnectRPC wire-format desensitization and streaming restoration.

use crate::all_hide::AllHideEngine;
use crate::config::{HideConfig, LeakFinding, PrivacyMode, ToolCallSecretPolicy, TrafficCategory};
use crate::desensitizer::DesensitizeSession;
use crate::restore::restore_response;
use crate::scanner::ProjectScanner;
use crate::vault::{mask_preview, reserialize_like, Matcher, PrivacyVault};
use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};
use std::borrow::Cow;
use std::io::{Read, Write};
use std::sync::Arc;

const MAX_PB_DEPTH: usize = 32;
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const MAX_PREVIEW_BYTES: usize = 48 * 1024;
const MAX_HELD_FRAMES: usize = 8;
const MAX_HELD_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtobufFraming {
    Unary,
    Grpc,
    ConnectProto,
    ConnectJson,
}

impl ProtobufFraming {
    pub fn is_enveloped(self) -> bool {
        !matches!(self, Self::Unary)
    }

    pub fn encoding_header_name(self) -> &'static str {
        match self {
            Self::Grpc => "grpc-encoding",
            Self::ConnectProto | Self::ConnectJson => "connect-content-encoding",
            Self::Unary => "content-encoding",
        }
    }
}

pub fn detect_protobuf_framing(content_type: Option<&str>) -> Option<ProtobufFraming> {
    let mime = content_type?
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "application/proto" | "application/protobuf" | "application/x-protobuf" => Some(ProtobufFraming::Unary),
        "application/grpc" | "application/grpc+proto" | "application/grpc-web" | "application/grpc-web+proto" => {
            Some(ProtobufFraming::Grpc)
        }
        "application/connect+proto" => Some(ProtobufFraming::ConnectProto),
        "application/connect+json" => Some(ProtobufFraming::ConnectJson),
        _ => None,
    }
}

#[derive(Debug)]
pub struct ProtobufOutboundResult {
    pub vendor_body: Vec<u8>,
    pub action_taken: String,
    pub findings: Vec<LeakFinding>,
    pub local_preview: String,
    pub vendor_preview: String,
    pub stripped_content_encoding: bool,
    pub uninspectable_error: Option<String>,
}

#[derive(Debug)]
pub struct ProtobufInboundResult {
    pub local_body: Vec<u8>,
    pub restored_count: usize,
    pub withheld_count: usize,
    pub vendor_preview: String,
    pub local_preview: String,
    pub stripped_content_encoding: bool,
}

enum PbValue<'a> {
    Raw(&'a [u8]),
    LenDelim(Cow<'a, [u8]>),
}

struct PbField<'a> {
    tag_bytes: &'a [u8],
    field_num: u32,
    value: PbValue<'a>,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let (mut val, mut shift, start) = (0u64, 0u32, *pos);
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        if shift == 63 && (b & 0xFE) != 0 {
            return None;
        }
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
        if *pos - start >= 10 {
            return None;
        }
    }
    None
}

fn write_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Zero-allocation Protobuf wire validator consuming all bytes to exact EOF.
fn is_valid_pb_message(bytes: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(tag) = read_varint(bytes, &mut pos) else {
            return false;
        };
        let field_num = tag >> 3;
        if field_num == 0 || field_num > 0x1FFF_FFFF {
            return false;
        }
        match tag & 0x07 {
            0 => {
                if read_varint(bytes, &mut pos).is_none() {
                    return false;
                }
            }
            1 => {
                if pos + 8 > bytes.len() {
                    return false;
                }
                pos += 8;
            }
            2 => {
                let Some(len) = read_varint(bytes, &mut pos) else {
                    return false;
                };
                let len = len as usize;
                if len > bytes.len().saturating_sub(pos) {
                    return false;
                }
                pos += len;
            }
            5 => {
                if pos + 4 > bytes.len() {
                    return false;
                }
                pos += 4;
            }
            _ => return false,
        }
    }
    true
}

/// Zero-copy Protobuf wire-format parser consuming all bytes to exact EOF.
fn parse_pb_message(bytes: &[u8]) -> Option<Vec<PbField<'_>>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let tag_start = pos;
        let tag = read_varint(bytes, &mut pos)?;
        let tag_bytes = &bytes[tag_start..pos];
        let field_num_u64 = tag >> 3;
        if field_num_u64 == 0 || field_num_u64 > 0x1FFF_FFFF {
            return None;
        }
        let value = match tag & 0x07 {
            0 => {
                let s = pos;
                let _ = read_varint(bytes, &mut pos)?;
                PbValue::Raw(&bytes[s..pos])
            }
            1 => {
                if pos + 8 > bytes.len() {
                    return None;
                }
                let s = pos;
                pos += 8;
                PbValue::Raw(&bytes[s..pos])
            }
            2 => {
                let len = read_varint(bytes, &mut pos)? as usize;
                if len > bytes.len().saturating_sub(pos) {
                    return None;
                }
                let slice = &bytes[pos..pos + len];
                pos += len;
                PbValue::LenDelim(Cow::Borrowed(slice))
            }
            5 => {
                if pos + 4 > bytes.len() {
                    return None;
                }
                let s = pos;
                pos += 4;
                PbValue::Raw(&bytes[s..pos])
            }
            _ => return None,
        };
        fields.push(PbField {
            tag_bytes,
            field_num: field_num_u64 as u32,
            value,
        });
    }
    Some(fields)
}

fn encode_pb_message(fields: &[PbField<'_>]) -> Vec<u8> {
    let cap: usize = fields
        .iter()
        .map(|f| {
            f.tag_bytes.len()
                + match &f.value {
                    PbValue::Raw(b) => b.len(),
                    PbValue::LenDelim(b) => 5 + b.len(),
                }
        })
        .sum();
    let mut out = Vec::with_capacity(cap);
    for field in fields {
        out.extend_from_slice(field.tag_bytes);
        match &field.value {
            PbValue::Raw(b) => out.extend_from_slice(b),
            PbValue::LenDelim(b) => {
                write_varint(b.len() as u64, &mut out);
                out.extend_from_slice(b);
            }
        }
    }
    out
}

fn is_clean_printable_utf8(bytes: &[u8]) -> Option<&str> {
    for &b in bytes {
        if (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F {
            return None;
        }
    }
    std::str::from_utf8(bytes).ok()
}

fn looks_like_json_container(text: &str) -> bool {
    let t = text.trim();
    ((t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']')))
        && serde_json::from_str::<serde_json::Value>(t).is_ok()
}

fn should_recurse_printable_submessage(text: &str, fields: &[PbField<'_>], depth: usize) -> bool {
    if fields.is_empty()
        || depth + 1 >= MAX_PB_DEPTH
        || fields.iter().any(|f| f.field_num > 2048)
        || !fields
            .iter()
            .any(|f| matches!(&f.value, PbValue::LenDelim(inner) if !inner.is_empty()))
        || looks_like_json_container(text)
    {
        return false;
    }
    if fields.iter().any(|f| {
        matches!(
            &f.value,
            PbValue::LenDelim(inner) if !inner.is_empty() && is_clean_printable_utf8(inner).is_none() && is_valid_pb_message(inner)
        )
    }) {
        return true;
    }
    if fields.len() == 1 {
        if fields[0].field_num == 1 {
            if let PbValue::LenDelim(inner) = &fields[0].value {
                let len_byte = text.as_bytes().get(1).copied().unwrap_or(0);
                if matches!(len_byte, b' ' | b'\t' | b'\n' | b'\r')
                    && (inner.first().is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
                        || inner.contains(&b'\n'))
                {
                    return false;
                }
                return true;
            }
        }
        return false;
    }
    fields.iter().any(|f| matches!(f.field_num, 1..=3))
}

fn is_opaque_pb_string(s: &str) -> bool {
    if s.len() < 80
        || crate::scanner::has_strong_api_key_prefix(s)
        || (s.len() >= 11 && s.is_char_boundary(11) && s[..11].eq_ignore_ascii_case("-----begin "))
        || s.starts_with('/')
        || s.contains("://")
        || (s.contains('/') && s.contains(' '))
    {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
}

fn is_uuid_like(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_all_hide_pb_metadata(s: &str, cfg: &HideConfig) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return true;
    }
    let looks_meta = trimmed.len() < 6
        || is_uuid_like(trimmed)
        || matches!(
            trimmed,
            "user"
                | "model"
                | "assistant"
                | "system"
                | "developer"
                | "tool"
                | "function"
                | "STOP"
                | "MAX_TOKENS"
                | "SAFETY"
                | "OK"
                | "text/plain"
                | "application/json"
                | "text/markdown"
                | "image/png"
                | "image/jpeg"
        )
        || (!trimmed.contains(char::is_whitespace)
            && [
                "projects/",
                "models/",
                "locations/",
                "publishers/",
                "gemini-",
                "claude-",
                "gpt-",
                "o1-",
                "o3-",
                "o4-",
            ]
            .iter()
            .any(|p| trimmed.starts_with(p)));
    looks_meta && ProjectScanner::scan_matches(trimmed, cfg).is_empty()
}

fn append_preview(acc: &mut String, text: &str) {
    if text.trim().is_empty() || acc.len() >= MAX_PREVIEW_BYTES {
        return;
    }
    if !acc.is_empty() {
        acc.push('\n');
    }
    let remaining = MAX_PREVIEW_BYTES.saturating_sub(acc.len());
    if text.len() <= remaining {
        acc.push_str(text);
    } else {
        let mut end = remaining;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        acc.push_str(&text[..end]);
    }
}

/// Outcome of recursive wire transformation: `None` = not a valid Protobuf message,
/// `Some(None)` = valid Protobuf message with zero changes (no re-encoding needed),
/// `Some(Some(bytes))` = re-encoded mutated Protobuf message.
type WalkOutcome = Option<Option<Vec<u8>>>;

struct OutboundWalkState<'a> {
    category: TrafficCategory,
    cfg: &'a HideConfig,
    vault: &'a PrivacyVault,
    scope: Option<&'a str>,
    session: DesensitizeSession<'a>,
    findings: Vec<LeakFinding>,
    local_preview: String,
    vendor_preview: String,
    mutated: bool,
}

fn transform_pb_outbound_fields(
    mut fields: Vec<PbField<'_>>,
    st: &mut OutboundWalkState<'_>,
    depth: usize,
) -> Option<Vec<u8>> {
    let mut any_changed = false;
    for field in &mut fields {
        let PbValue::LenDelim(ref mut payload) = field.value else {
            continue;
        };
        if payload.is_empty() {
            continue;
        }
        if let Some(text) = is_clean_printable_utf8(payload) {
            if let Some(sub_fields) = parse_pb_message(payload) {
                if should_recurse_printable_submessage(text, &sub_fields, depth) {
                    if let Some(updated) = transform_pb_outbound_fields(sub_fields, st, depth + 1) {
                        *payload = Cow::Owned(updated);
                        any_changed = true;
                    }
                    continue;
                }
            }
            if is_opaque_pb_string(text) {
                continue;
            }
            if text.len() >= 4 {
                append_preview(&mut st.local_preview, text);
            }
            let (replaced, findings) = match st.cfg.mode {
                PrivacyMode::AuditOnly => {
                    let found: Vec<LeakFinding> = ProjectScanner::scan_matches(text, st.cfg)
                        .into_iter()
                        .map(|(kind, label, raw_val, severity)| LeakFinding {
                            kind,
                            label,
                            original_preview: mask_preview(&raw_val),
                            replacement_token: "未脱敏（仅审计）".to_string(),
                            severity,
                            count: 1,
                        })
                        .collect();
                    (Cow::Borrowed(text), found)
                }
                PrivacyMode::AutoDesensitize => {
                    let (out, findings) = st.session.process_text(text);
                    (Cow::Owned(out), findings)
                }
                PrivacyMode::AllHide => {
                    if is_all_hide_pb_metadata(text, st.cfg) {
                        (Cow::Borrowed(text), Vec::new())
                    } else if st.category == TrafficCategory::CodebaseIndexing
                        && st.cfg.all_hide.enable_telemetry_chaff
                        && text.len() < 32
                    {
                        let (out, findings) = st.session.process_text(text);
                        (Cow::Owned(out), findings)
                    } else {
                        let out = AllHideEngine::process_with_scope(text, st.category, st.cfg, st.vault, st.scope);
                        (Cow::Owned(out.vendor_payload), out.findings)
                    }
                }
            };
            if text.len() >= 4 {
                append_preview(&mut st.vendor_preview, &replaced);
            }
            if !findings.is_empty() {
                st.findings.extend(findings);
            }
            if replaced.as_ref() != text {
                *payload = Cow::Owned(replaced.into_owned().into_bytes());
                any_changed = true;
                st.mutated = true;
            }
        } else if let Some(Some(updated)) = transform_pb_outbound_recursive(payload, st, depth + 1) {
            *payload = Cow::Owned(updated);
            any_changed = true;
        }
    }
    any_changed.then(|| encode_pb_message(&fields))
}

fn transform_pb_outbound_recursive(bytes: &[u8], st: &mut OutboundWalkState<'_>, depth: usize) -> WalkOutcome {
    if depth >= MAX_PB_DEPTH {
        return None;
    }
    let fields = parse_pb_message(bytes)?;
    Some(transform_pb_outbound_fields(fields, st, depth))
}

#[cfg(test)]
fn gunzip_limited(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    MultiGzDecoder::new(data)
        .take((limit + 1) as u64)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= limit).then_some(out)
}

fn gzip_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).ok()?;
    enc.finish().ok()
}

fn zlib_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).ok()?;
    enc.finish().ok()
}

pub(crate) fn decompress_http_encoding(enc: &str, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let max_read = (limit + 1) as u64;
    match enc.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => {
            MultiGzDecoder::new(body).take(max_read).read_to_end(&mut out).ok()?;
        }
        "deflate" => {
            if flate2::read::ZlibDecoder::new(body)
                .take(max_read)
                .read_to_end(&mut out)
                .is_err()
            {
                out.clear();
                flate2::read::DeflateDecoder::new(body)
                    .take(max_read)
                    .read_to_end(&mut out)
                    .ok()?;
            }
        }
        _ => return None,
    }
    (out.len() <= limit).then_some(out)
}

fn decompress_frame_payload(enc: Option<&str>, payload: &[u8], limit: usize) -> Option<Vec<u8>> {
    decompress_http_encoding(enc?, payload, limit)
}

fn compress_frame_payload(enc: Option<&str>, plain: &[u8]) -> Option<Vec<u8>> {
    match enc?.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => gzip_bytes(plain),
        "deflate" => zlib_bytes(plain),
        _ => None,
    }
}

fn is_non_data_envelope_flag(framing: ProtobufFraming, flags: u8) -> bool {
    (flags & 0x80) != 0
        || (matches!(framing, ProtobufFraming::ConnectProto | ProtobufFraming::ConnectJson) && (flags & 0x02) != 0)
}

#[inline]
fn write_envelope_frame(out: &mut Vec<u8>, flags: u8, payload: &[u8]) {
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

#[inline]
fn read_frame_len(buf: &[u8], cursor: usize) -> usize {
    u32::from_be_bytes([buf[cursor + 1], buf[cursor + 2], buf[cursor + 3], buf[cursor + 4]]) as usize
}

fn transform_enveloped_outbound(
    framing: ProtobufFraming,
    raw_body: &[u8],
    frame_encoding: Option<&str>,
    st: &mut OutboundWalkState<'_>,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw_body.len());
    let mut pos = 0usize;
    while pos < raw_body.len() {
        if raw_body.len() - pos < 5 {
            return None;
        }
        let flags = raw_body[pos];
        let len = read_frame_len(raw_body, pos);
        pos += 5;
        if len > MAX_FRAME_LEN || len > raw_body.len() - pos {
            return None;
        }
        let payload = &raw_body[pos..pos + len];
        pos += len;

        if is_non_data_envelope_flag(framing, flags) {
            write_envelope_frame(&mut out, flags, payload);
            continue;
        }
        let compressed = (flags & 0x01) != 0;
        let plain: Cow<'_, [u8]> = if compressed {
            match decompress_frame_payload(frame_encoding, payload, MAX_FRAME_LEN) {
                Some(v) => Cow::Owned(v),
                None if st.cfg.mode != PrivacyMode::AuditOnly => return None,
                None => {
                    write_envelope_frame(&mut out, flags, payload);
                    continue;
                }
            }
        } else {
            Cow::Borrowed(payload)
        };

        let mutated_plain: Option<Vec<u8>> = match framing {
            ProtobufFraming::ConnectJson => std::str::from_utf8(&plain).ok().and_then(|text| {
                append_preview(&mut st.local_preview, text);
                let (vendor_str, _, findings) =
                    crate::proxy::transform_outbound_scoped(st.vault, st.category, text, st.cfg, st.scope);
                append_preview(&mut st.vendor_preview, &vendor_str);
                st.findings.extend(findings);
                if vendor_str != text {
                    st.mutated = true;
                    Some(vendor_str.into_bytes())
                } else {
                    None
                }
            }),
            _ => transform_pb_outbound_recursive(&plain, st, 0).flatten(),
        };

        match mutated_plain {
            None => write_envelope_frame(&mut out, flags, payload),
            Some(transformed) if compressed => match compress_frame_payload(frame_encoding, &transformed) {
                Some(recompressed) => write_envelope_frame(&mut out, flags, &recompressed),
                None => write_envelope_frame(&mut out, flags & !0x01, &transformed),
            },
            Some(transformed) => write_envelope_frame(&mut out, flags, &transformed),
        }
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
pub fn transform_protobuf_outbound(
    framing: ProtobufFraming,
    raw_body: &[u8],
    content_encoding: Option<&str>,
    frame_encoding: Option<&str>,
    category: TrafficCategory,
    cfg: &HideConfig,
    vault: &PrivacyVault,
    scope: Option<&str>,
) -> ProtobufOutboundResult {
    let mut st = OutboundWalkState {
        category,
        cfg,
        vault,
        scope,
        session: DesensitizeSession::new(cfg, vault, scope),
        findings: Vec::new(),
        local_preview: String::new(),
        vendor_preview: String::new(),
        mutated: false,
    };

    let mut fallback_after_mutation = false;
    let mut uninspectable_error: Option<String> = None;
    let protecting = cfg.mode != PrivacyMode::AuditOnly;
    let (vendor_body, stripped_content_encoding) = match framing {
        ProtobufFraming::Unary => {
            if let Some(enc) = content_encoding.filter(|e| !e.eq_ignore_ascii_case("identity")) {
                if let Some(decompressed) = decompress_http_encoding(enc, raw_body, MAX_FRAME_LEN) {
                    match transform_pb_outbound_recursive(&decompressed, &mut st, 0) {
                        Some(Some(transformed)) if st.mutated => (transformed, true),
                        Some(_) => (raw_body.to_vec(), false),
                        None => {
                            fallback_after_mutation = st.mutated;
                            st.mutated = false;
                            (raw_body.to_vec(), false)
                        }
                    }
                } else {
                    if protecting && !raw_body.is_empty() {
                        uninspectable_error = Some(format!(
                            "unsupported or oversized compressed protobuf Content-Encoding: {enc}"
                        ));
                    }
                    (raw_body.to_vec(), false)
                }
            } else {
                match transform_pb_outbound_recursive(raw_body, &mut st, 0) {
                    Some(Some(transformed)) => (transformed, false),
                    Some(None) => (raw_body.to_vec(), false),
                    None => {
                        fallback_after_mutation = st.mutated;
                        st.mutated = false;
                        (raw_body.to_vec(), false)
                    }
                }
            }
        }
        _ => match transform_enveloped_outbound(framing, raw_body, frame_encoding, &mut st) {
            Some(transformed) => (transformed, false),
            None => {
                if protecting && !raw_body.is_empty() {
                    uninspectable_error =
                        Some("compressed or malformed RPC envelope cannot be inspected in protecting mode".to_string());
                }
                fallback_after_mutation = st.mutated;
                st.mutated = false;
                (raw_body.to_vec(), false)
            }
        },
    };

    let action_taken = if uninspectable_error.is_some() {
        "rejected+uninspectable_request_body"
    } else if fallback_after_mutation {
        "protobuf-frame-error"
    } else if cfg.mode == PrivacyMode::AuditOnly {
        "protobuf-audited"
    } else if st.mutated {
        match cfg.mode {
            PrivacyMode::AllHide => "protobuf-all-hide",
            PrivacyMode::AutoDesensitize => "protobuf-desensitized",
            PrivacyMode::AuditOnly => "protobuf-audited",
        }
    } else {
        "protobuf-passed"
    };

    ProtobufOutboundResult {
        vendor_body,
        action_taken: action_taken.to_string(),
        findings: st.findings,
        local_preview: st.local_preview,
        vendor_preview: st.vendor_preview,
        stripped_content_encoding,
        uninspectable_error,
    }
}

struct InboundWalkState<'a> {
    matcher: &'a Matcher,
    policy: ToolCallSecretPolicy,
    restored_count: usize,
    withheld_count: usize,
    vendor_preview: String,
    local_preview: String,
    last_text_has_pending_prefix: bool,
    pending_prefix_to_prepend: Option<String>,
}

impl<'a> InboundWalkState<'a> {
    fn new(matcher: &'a Matcher, policy: ToolCallSecretPolicy, pending_prefix_to_prepend: Option<String>) -> Self {
        Self {
            matcher,
            policy,
            restored_count: 0,
            withheld_count: 0,
            vendor_preview: String::new(),
            local_preview: String::new(),
            last_text_has_pending_prefix: false,
            pending_prefix_to_prepend,
        }
    }
}

fn trailing_token_prefix_len(matcher: &Matcher, text: &str) -> usize {
    let max_token_len = matcher.max_token_len();
    if max_token_len <= 1 || text.is_empty() {
        return 0;
    }
    let mut start_bound = text.len().saturating_sub(max_token_len.min(text.len()));
    while start_bound < text.len() && !text.is_char_boundary(start_bound) {
        start_bound += 1;
    }
    let bytes = text.as_bytes();
    for (rel_idx, _) in text[start_bound..].char_indices() {
        let idx = start_bound + rel_idx;
        if !matcher.starts_any_token(bytes[idx]) {
            continue;
        }
        if idx > 0 {
            let (prev, first) = (bytes[idx - 1], bytes[idx]);
            if (prev.is_ascii_alphanumeric() || prev == b'_') && (first.is_ascii_alphanumeric() || first == b'_') {
                continue;
            }
        }
        if matcher.is_strict_prefix(&text[idx..]) {
            return text.len() - idx;
        }
    }
    0
}

fn is_non_edit_pb_tool_name(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "bash"
            | "shell"
            | "sh"
            | "zsh"
            | "powershell"
            | "cmd"
            | "exec"
            | "run_command"
            | "execute_command"
            | "run_terminal_cmd"
            | "run_shell_command"
            | "terminal"
            | "curl"
            | "http_request"
            | "fetch"
            | "webfetch"
            | "web_fetch"
            | "web_search"
            | "read_file"
            | "read"
            | "grep_search"
            | "find_by_name"
            | "list_dir"
    ) || lower.starts_with("mcp_")
}

fn is_non_edit_pb_struct_key(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "command" | "cmd" | "script" | "shell" | "url" | "uri" | "args" | "argv" | "query" | "headers"
    )
}

fn detect_pb_tool_secret_override(fields: &[PbField<'_>], policy: ToolCallSecretPolicy) -> Option<bool> {
    if policy != ToolCallSecretPolicy::FileEditsOnly {
        return None;
    }
    if fields.len() == 2 && fields[0].field_num == 1 && fields[1].field_num == 2 {
        if let PbValue::LenDelim(kbytes) = &fields[0].value {
            if is_clean_printable_utf8(kbytes).is_some_and(is_non_edit_pb_struct_key) {
                return Some(false);
            }
        }
    }
    let has_nested = fields
        .iter()
        .any(|f| matches!(&f.value, PbValue::LenDelim(b) if !b.is_empty() && is_valid_pb_message(b)));
    if has_nested
        && fields
            .iter()
            .any(|f| matches!(&f.value, PbValue::LenDelim(b) if is_clean_printable_utf8(b).is_some_and(is_non_edit_pb_tool_name)))
    {
        return Some(false);
    }
    None
}

fn restore_pb_string(
    matcher: &Matcher,
    text: &str,
    policy: ToolCallSecretPolicy,
    allow_secret: bool,
) -> (String, usize, usize) {
    if !matcher.has_any_token(text) {
        return (text.to_string(), 0, 0);
    }
    if looks_like_json_container(text) {
        let effective_policy = if allow_secret {
            policy
        } else {
            ToolCallSecretPolicy::Never
        };
        restore_response(matcher, text, effective_policy)
    } else {
        matcher.restore(text, None, allow_secret)
    }
}

fn restore_pb_fields(
    mut fields: Vec<PbField<'_>>,
    st: &mut InboundWalkState<'_>,
    depth: usize,
    allow_secret_ctx: bool,
) -> Option<Vec<u8>> {
    let effective_allow_secret = match st.policy {
        ToolCallSecretPolicy::Never => false,
        ToolCallSecretPolicy::Always => true,
        ToolCallSecretPolicy::FileEditsOnly => {
            allow_secret_ctx && detect_pb_tool_secret_override(&fields, st.policy).unwrap_or(true)
        }
    };
    let mut any_changed = false;

    for field in &mut fields {
        let PbValue::LenDelim(ref mut payload) = field.value else {
            continue;
        };
        if payload.is_empty() {
            continue;
        }
        if let Some(text) = is_clean_printable_utf8(payload) {
            if let Some(sub_fields) = parse_pb_message(payload) {
                if should_recurse_printable_submessage(text, &sub_fields, depth) {
                    if let Some(updated) = restore_pb_fields(sub_fields, st, depth + 1, effective_allow_secret) {
                        *payload = Cow::Owned(updated);
                        any_changed = true;
                    }
                    continue;
                }
            }
            if is_opaque_pb_string(text) {
                continue;
            }
            if text.len() >= 2 {
                append_preview(&mut st.vendor_preview, text);
            }
            let (chosen, count, withheld, forced_change) = if let Some(prefix) = st.pending_prefix_to_prepend.as_deref()
            {
                let combined = format!("{prefix}{text}");
                let (c_res, c_cnt, c_w) = restore_pb_string(st.matcher, &combined, st.policy, effective_allow_secret);
                let (a_res, a_cnt, a_w) = restore_pb_string(st.matcher, text, st.policy, effective_allow_secret);
                if c_cnt > a_cnt {
                    st.pending_prefix_to_prepend = None;
                    (c_res, c_cnt, c_w, true)
                } else {
                    (a_res, a_cnt, a_w, false)
                }
            } else {
                let (res, cnt, w) = restore_pb_string(st.matcher, text, st.policy, effective_allow_secret);
                (res, cnt, w, false)
            };

            st.restored_count += count;
            st.withheld_count += withheld;
            if text.len() >= 2 {
                append_preview(&mut st.local_preview, &chosen);
            }
            if trailing_token_prefix_len(st.matcher, &chosen) > 0 {
                st.last_text_has_pending_prefix = true;
            }
            if forced_change || chosen != text {
                *payload = Cow::Owned(chosen.into_bytes());
                any_changed = true;
            }
        } else if let Some(Some(updated)) = restore_pb_recursive_ctx(payload, st, depth + 1, effective_allow_secret) {
            *payload = Cow::Owned(updated);
            any_changed = true;
        }
    }
    any_changed.then(|| encode_pb_message(&fields))
}

fn restore_pb_recursive_ctx(
    bytes: &[u8],
    st: &mut InboundWalkState<'_>,
    depth: usize,
    allow_secret_ctx: bool,
) -> WalkOutcome {
    if depth >= MAX_PB_DEPTH {
        return None;
    }
    let fields = parse_pb_message(bytes)?;
    Some(restore_pb_fields(fields, st, depth, allow_secret_ctx))
}

fn restore_pb_recursive(bytes: &[u8], st: &mut InboundWalkState<'_>, depth: usize) -> WalkOutcome {
    restore_pb_recursive_ctx(bytes, st, depth, true)
}

fn split_pb_prefix_fields(
    mut fields: Vec<PbField<'_>>,
    carried: Option<&str>,
    matcher: &Matcher,
    depth: usize,
) -> Option<(Vec<u8>, String)> {
    let reverse = carried.is_none();
    let indices: Vec<usize> = if reverse {
        (0..fields.len()).rev().collect()
    } else {
        (0..fields.len()).collect()
    };
    for idx in indices {
        let PbValue::LenDelim(ref mut payload) = fields[idx].value else {
            continue;
        };
        if payload.is_empty() {
            continue;
        }
        if let Some(text) = is_clean_printable_utf8(payload) {
            if let Some(sub_fields) = parse_pb_message(payload) {
                if should_recurse_printable_submessage(text, &sub_fields, depth) {
                    if let Some((updated, piece)) = split_pb_prefix_fields(sub_fields, carried, matcher, depth + 1) {
                        *payload = Cow::Owned(updated);
                        return Some((encode_pb_message(&fields), piece));
                    }
                    continue;
                }
            }
            if is_opaque_pb_string(text) {
                continue;
            }
            if let Some(prev) = carried {
                let combined = format!("{prev}{text}");
                if matcher.is_strict_prefix(&combined) {
                    let piece = text.to_string();
                    *payload = Cow::Owned(Vec::new());
                    return Some((encode_pb_message(&fields), piece));
                }
            } else {
                let suffix_len = trailing_token_prefix_len(matcher, text);
                if suffix_len > 0 {
                    let split_at = text.len() - suffix_len;
                    let suffix = text[split_at..].to_string();
                    *payload = Cow::Owned(text.as_bytes()[..split_at].to_vec());
                    return Some((encode_pb_message(&fields), suffix));
                }
            }
        } else if depth + 1 < MAX_PB_DEPTH {
            if let Some(sub_fields) = parse_pb_message(payload) {
                if let Some((updated, piece)) = split_pb_prefix_fields(sub_fields, carried, matcher, depth + 1) {
                    *payload = Cow::Owned(updated);
                    return Some((encode_pb_message(&fields), piece));
                }
            }
        }
    }
    None
}

fn split_trailing_prefix_in_pb(bytes: &[u8], matcher: &Matcher) -> Option<(Vec<u8>, String)> {
    split_pb_prefix_fields(parse_pb_message(bytes)?, None, matcher, 0)
}

fn split_continuing_prefix_in_pb(bytes: &[u8], carried: &str, matcher: &Matcher) -> Option<(Vec<u8>, String)> {
    (!carried.is_empty())
        .then(|| parse_pb_message(bytes).and_then(|f| split_pb_prefix_fields(f, Some(carried), matcher, 0)))
        .flatten()
}

pub fn restore_unary_protobuf(
    raw_body: &[u8],
    content_encoding: Option<&str>,
    matcher: &Matcher,
    policy: ToolCallSecretPolicy,
) -> ProtobufInboundResult {
    let mut st = InboundWalkState::new(matcher, policy, None);
    let (local_body, stripped_content_encoding) =
        if let Some(enc) = content_encoding.filter(|e| !e.eq_ignore_ascii_case("identity")) {
            if let Some(decompressed) = decompress_http_encoding(enc, raw_body, MAX_FRAME_LEN) {
                match restore_pb_recursive(&decompressed, &mut st, 0) {
                    Some(Some(restored)) if st.restored_count > 0 => (restored, true),
                    _ => (raw_body.to_vec(), false),
                }
            } else {
                (raw_body.to_vec(), false)
            }
        } else {
            let restored = restore_pb_recursive(raw_body, &mut st, 0)
                .flatten()
                .unwrap_or_else(|| raw_body.to_vec());
            (restored, false)
        };

    ProtobufInboundResult {
        local_body,
        restored_count: st.restored_count,
        withheld_count: st.withheld_count,
        vendor_preview: st.vendor_preview,
        local_preview: st.local_preview,
        stripped_content_encoding,
    }
}

struct HeldFrame {
    flags: u8,
    intact_plain: Vec<u8>,
    trimmed_plain: Vec<u8>,
    trailing_prefix: String,
    compressed: bool,
}

pub struct GrpcStreamRestorer {
    framing: ProtobufFraming,
    frame_encoding: Option<String>,
    matcher: Option<Arc<Matcher>>,
    live_vault: Option<(PrivacyVault, Option<String>, u64)>,
    policy: ToolCallSecretPolicy,
    in_buf: Vec<u8>,
    held: Vec<HeldFrame>,
    held_bytes: usize,
    restored_count: usize,
    withheld_count: usize,
    vendor_preview: String,
    local_preview: String,
    passthrough_broken: bool,
}

impl GrpcStreamRestorer {
    pub fn new(
        framing: ProtobufFraming,
        frame_encoding: Option<String>,
        matcher: Option<Arc<Matcher>>,
        policy: ToolCallSecretPolicy,
    ) -> Self {
        Self {
            framing,
            frame_encoding,
            matcher,
            live_vault: None,
            policy,
            in_buf: Vec::new(),
            held: Vec::new(),
            held_bytes: 0,
            restored_count: 0,
            withheld_count: 0,
            vendor_preview: String::new(),
            local_preview: String::new(),
            passthrough_broken: false,
        }
    }

    pub fn with_vault(
        framing: ProtobufFraming,
        frame_encoding: Option<String>,
        vault: Option<(PrivacyVault, Option<String>)>,
        policy: ToolCallSecretPolicy,
    ) -> Self {
        let (matcher, live_vault) = match vault {
            Some((v, scope)) => {
                let gen = v.generation();
                let m = v.matcher_for_scope(scope.as_deref());
                (Some(m), Some((v, scope, gen)))
            }
            None => (None, None),
        };
        let mut s = Self::new(framing, frame_encoding, matcher, policy);
        s.live_vault = live_vault;
        s
    }

    fn current_matcher(&mut self) -> Option<Arc<Matcher>> {
        if let Some((vault, scope, cached_gen)) = &mut self.live_vault {
            let gen = vault.generation();
            if gen != *cached_gen {
                self.matcher = Some(vault.matcher_for_scope(scope.as_deref()));
                *cached_gen = gen;
            }
        }
        self.matcher.clone()
    }

    pub fn restored_count(&self) -> usize {
        self.restored_count
    }

    pub fn withheld_count(&self) -> usize {
        self.withheld_count
    }

    pub fn vendor_preview(&self) -> &str {
        &self.vendor_preview
    }

    pub fn local_preview(&self) -> &str {
        &self.local_preview
    }

    fn emit_envelope(&self, out: &mut Vec<u8>, flags: u8, plain: &[u8], compressed: bool) {
        if compressed {
            if let Some(comp) = compress_frame_payload(self.frame_encoding.as_deref(), plain) {
                write_envelope_frame(out, flags, &comp);
            } else {
                write_envelope_frame(out, flags & !0x01, plain);
            }
        } else {
            write_envelope_frame(out, flags, plain);
        }
    }

    fn flush_held(&mut self, out: &mut Vec<u8>, trimmed: bool) {
        for frame in std::mem::take(&mut self.held) {
            let payload = if trimmed {
                &frame.trimmed_plain
            } else {
                &frame.intact_plain
            };
            self.emit_envelope(out, frame.flags, payload, frame.compressed);
        }
        self.held_bytes = 0;
    }

    fn carried_prefix(&self) -> Option<String> {
        (!self.held.is_empty()).then(|| self.held.iter().map(|h| h.trailing_prefix.as_str()).collect())
    }

    fn try_hold(
        &mut self,
        flags: u8,
        intact_plain: Vec<u8>,
        trimmed_plain: Vec<u8>,
        trailing_prefix: String,
        compressed: bool,
    ) -> bool {
        if self.held.len() >= MAX_HELD_FRAMES || self.held_bytes + intact_plain.len() > MAX_HELD_BYTES {
            return false;
        }
        self.held_bytes += intact_plain.len();
        self.held.push(HeldFrame {
            flags,
            intact_plain,
            trimmed_plain,
            trailing_prefix,
            compressed,
        });
        true
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.passthrough_broken {
            return chunk.to_vec();
        }
        let mut in_buf = std::mem::take(&mut self.in_buf);
        in_buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut cursor = 0usize;

        while in_buf.len() - cursor >= 5 {
            let flags = in_buf[cursor];
            let frame_len = read_frame_len(&in_buf, cursor);
            if frame_len > MAX_FRAME_LEN {
                self.flush_held(&mut out, false);
                out.extend_from_slice(&in_buf[cursor..]);
                cursor = in_buf.len();
                self.passthrough_broken = true;
                break;
            }
            if in_buf.len() - cursor < 5 + frame_len {
                break;
            }
            let (frame_start, frame_end) = (cursor, cursor + 5 + frame_len);
            cursor = frame_end;

            if is_non_data_envelope_flag(self.framing, flags) {
                self.flush_held(&mut out, false);
                out.extend_from_slice(&in_buf[frame_start..frame_end]);
                continue;
            }
            let compressed = (flags & 0x01) != 0;
            let raw_payload = &in_buf[frame_start + 5..frame_end];
            let plain: Cow<'_, [u8]> = if compressed {
                match decompress_frame_payload(self.frame_encoding.as_deref(), raw_payload, MAX_FRAME_LEN) {
                    Some(v) => Cow::Owned(v),
                    None => {
                        self.flush_held(&mut out, false);
                        out.extend_from_slice(&in_buf[frame_start..frame_end]);
                        continue;
                    }
                }
            } else {
                Cow::Borrowed(raw_payload)
            };

            let Some(matcher) = self.current_matcher() else {
                self.flush_held(&mut out, false);
                out.extend_from_slice(&in_buf[frame_start..frame_end]);
                continue;
            };

            if self.framing == ProtobufFraming::ConnectJson {
                let Ok(text) = std::str::from_utf8(&plain) else {
                    self.flush_held(&mut out, false);
                    out.extend_from_slice(&in_buf[frame_start..frame_end]);
                    continue;
                };
                append_preview(&mut self.vendor_preview, text);
                let carried_prefix = self.carried_prefix();
                let mut working_text = Cow::Borrowed(text);
                let mut prefix_consumed = false;
                if let Some(carried) = carried_prefix.as_deref() {
                    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(text) {
                        if try_combine_json_carried_prefix(&mut parsed, carried, &matcher, self.policy) {
                            working_text = Cow::Owned(reserialize_like(text, &parsed));
                            prefix_consumed = true;
                        }
                    }
                }
                if prefix_consumed {
                    self.flush_held(&mut out, true);
                } else if !self.held.is_empty() {
                    let carried = carried_prefix.as_deref().unwrap_or_default();
                    if let Some((trimmed_cur, piece)) = split_continuing_prefix_in_json(text, carried, &matcher) {
                        let (intact_restored, _, _) = restore_response(&matcher, text, self.policy);
                        if self.try_hold(
                            flags,
                            intact_restored.into_bytes(),
                            trimmed_cur.into_bytes(),
                            piece,
                            compressed,
                        ) {
                            continue;
                        }
                    }
                    self.flush_held(&mut out, false);
                }
                if self.held.len() < MAX_HELD_FRAMES {
                    if let Some((head_json, trailing_prefix)) = split_trailing_prefix_in_json(&working_text, &matcher) {
                        if self.held_bytes + working_text.len() <= MAX_HELD_BYTES {
                            let (intact_restored, _, _) = restore_response(&matcher, &working_text, self.policy);
                            let (trimmed_restored, count, withheld) =
                                restore_response(&matcher, &head_json, self.policy);
                            if self.try_hold(
                                flags,
                                intact_restored.into_bytes(),
                                trimmed_restored.into_bytes(),
                                trailing_prefix,
                                compressed,
                            ) {
                                self.restored_count += count;
                                self.withheld_count += withheld;
                                continue;
                            }
                        }
                    }
                }
                let (restored, count, withheld) = restore_response(&matcher, &working_text, self.policy);
                self.restored_count += count;
                self.withheld_count += withheld;
                append_preview(&mut self.local_preview, &restored);
                if restored != text {
                    self.emit_envelope(&mut out, flags, restored.as_bytes(), compressed);
                } else {
                    out.extend_from_slice(&in_buf[frame_start..frame_end]);
                }
                continue;
            }

            let carried_prefix = self.carried_prefix();
            if self.held.is_empty() {
                if let Some((head_plain, trailing_prefix)) = split_trailing_prefix_in_pb(&plain, &matcher) {
                    if self.held_bytes + plain.len() <= MAX_HELD_BYTES {
                        let mut head_walk = InboundWalkState::new(&matcher, self.policy, None);
                        let trimmed_restored = restore_pb_recursive(&head_plain, &mut head_walk, 0)
                            .flatten()
                            .unwrap_or(head_plain);
                        let mut intact_walk = InboundWalkState::new(&matcher, self.policy, None);
                        let intact_restored = restore_pb_recursive(&plain, &mut intact_walk, 0)
                            .flatten()
                            .unwrap_or_else(|| plain.to_vec());
                        if self.try_hold(flags, intact_restored, trimmed_restored, trailing_prefix, compressed) {
                            self.restored_count += head_walk.restored_count;
                            self.withheld_count += head_walk.withheld_count;
                            append_preview(&mut self.vendor_preview, &intact_walk.vendor_preview);
                            append_preview(&mut self.local_preview, &head_walk.local_preview);
                            continue;
                        }
                    }
                }
            }

            let mut walk = InboundWalkState::new(&matcher, self.policy, carried_prefix.clone());
            let restored_opt = restore_pb_recursive(&plain, &mut walk, 0).flatten();
            self.restored_count += walk.restored_count;
            self.withheld_count += walk.withheld_count;
            append_preview(&mut self.vendor_preview, &walk.vendor_preview);
            append_preview(&mut self.local_preview, &walk.local_preview);

            let restored_cow: Cow<'_, [u8]> = match restored_opt {
                Some(v) => Cow::Owned(v),
                None => Cow::Borrowed(&plain),
            };
            let prefix_consumed = carried_prefix.is_some() && walk.pending_prefix_to_prepend.is_none();
            if prefix_consumed {
                self.flush_held(&mut out, true);
            } else if !self.held.is_empty() {
                let carried = carried_prefix.as_deref().unwrap_or_default();
                if let Some((trimmed_cur, cur_piece)) = split_continuing_prefix_in_pb(&restored_cow, carried, &matcher)
                {
                    if self.try_hold(flags, restored_cow.to_vec(), trimmed_cur, cur_piece, compressed) {
                        continue;
                    }
                }
                self.flush_held(&mut out, false);
            }
            if walk.last_text_has_pending_prefix && self.held.len() < MAX_HELD_FRAMES {
                if let Some((trimmed_plain, trailing_prefix)) = split_trailing_prefix_in_pb(&restored_cow, &matcher) {
                    if self.try_hold(flags, restored_cow.to_vec(), trimmed_plain, trailing_prefix, compressed) {
                        continue;
                    }
                }
            }
            match restored_cow {
                Cow::Owned(restored_bytes) => self.emit_envelope(&mut out, flags, &restored_bytes, compressed),
                Cow::Borrowed(_) => out.extend_from_slice(&in_buf[frame_start..frame_end]),
            }
        }

        if cursor > 0 {
            in_buf.drain(..cursor);
        }
        self.in_buf = in_buf;
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.flush_held(&mut out, false);
        if !self.in_buf.is_empty() {
            out.extend_from_slice(&self.in_buf);
            self.in_buf.clear();
        }
        out
    }
}

#[derive(Debug, Default)]
pub struct OutboundStreamMetrics {
    pub request_bytes: usize,
    pub vendor_bytes: usize,
    pub findings: Vec<LeakFinding>,
    pub local_preview: String,
    pub vendor_preview: String,
    pub mutated: bool,
}

impl OutboundStreamMetrics {
    pub fn action_taken(&self, mode: PrivacyMode) -> String {
        if mode == PrivacyMode::AuditOnly {
            "protobuf-audited"
        } else if self.mutated {
            match mode {
                PrivacyMode::AllHide => "protobuf-all-hide",
                PrivacyMode::AutoDesensitize => "protobuf-desensitized",
                PrivacyMode::AuditOnly => "protobuf-audited",
            }
        } else {
            "protobuf-passed"
        }
        .to_string()
    }
}

pub struct GrpcStreamDesensitizer {
    framing: ProtobufFraming,
    frame_encoding: Option<String>,
    category: TrafficCategory,
    cfg: HideConfig,
    vault: PrivacyVault,
    scope: Option<String>,
    in_buf: Vec<u8>,
    passthrough_broken: bool,
    metrics: Arc<parking_lot::Mutex<OutboundStreamMetrics>>,
}

impl GrpcStreamDesensitizer {
    pub fn new(
        framing: ProtobufFraming,
        frame_encoding: Option<String>,
        category: TrafficCategory,
        cfg: HideConfig,
        vault: PrivacyVault,
        scope: Option<String>,
        metrics: Arc<parking_lot::Mutex<OutboundStreamMetrics>>,
    ) -> Self {
        Self {
            framing,
            frame_encoding,
            category,
            cfg,
            vault,
            scope,
            in_buf: Vec::new(),
            passthrough_broken: false,
            metrics,
        }
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.push_chunk_checked(chunk).unwrap_or_default()
    }

    pub fn push_chunk_checked(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        const MAX_STREAM_REQUEST_BYTES: usize = 64 * 1024 * 1024;
        let protecting = self.cfg.mode != PrivacyMode::AuditOnly;
        {
            let mut m = self.metrics.lock();
            m.request_bytes = m.request_bytes.saturating_add(chunk.len());
            if protecting && m.request_bytes > MAX_STREAM_REQUEST_BYTES {
                return Err("streaming RPC request exceeds 64 MiB limit".to_string());
            }
        }
        if self.passthrough_broken {
            if protecting {
                return Err("streaming RPC desensitizer previously failed".to_string());
            }
            self.metrics.lock().vendor_bytes = self.metrics.lock().vendor_bytes.saturating_add(chunk.len());
            return Ok(chunk.to_vec());
        }

        self.in_buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut cursor = 0usize;

        while self.in_buf.len() - cursor >= 5 {
            let frame_len = read_frame_len(&self.in_buf, cursor);
            if frame_len > MAX_FRAME_LEN {
                self.passthrough_broken = true;
                if protecting {
                    self.in_buf.clear();
                    return Err(format!("streaming RPC frame exceeds {MAX_FRAME_LEN} bytes limit"));
                }
                out.extend_from_slice(&self.in_buf[cursor..]);
                cursor = self.in_buf.len();
                break;
            }
            if self.in_buf.len() - cursor < 5 + frame_len {
                break;
            }
            let raw_frame = &self.in_buf[cursor..cursor + 5 + frame_len];
            cursor += 5 + frame_len;
            let mut st = OutboundWalkState {
                category: self.category,
                cfg: &self.cfg,
                vault: &self.vault,
                scope: self.scope.as_deref(),
                session: DesensitizeSession::new(&self.cfg, &self.vault, self.scope.as_deref()),
                findings: Vec::new(),
                local_preview: String::new(),
                vendor_preview: String::new(),
                mutated: false,
            };
            let transformed =
                match transform_enveloped_outbound(self.framing, raw_frame, self.frame_encoding.as_deref(), &mut st) {
                    Some(t) => t,
                    None if protecting => {
                        self.passthrough_broken = true;
                        self.in_buf.clear();
                        return Err("malformed streaming RPC frame in protecting mode".to_string());
                    }
                    None => raw_frame.to_vec(),
                };
            out.extend_from_slice(&transformed);
            const MAX_STREAM_FINDINGS: usize = 256;
            let mut m = self.metrics.lock();
            m.mutated |= st.mutated;
            for f in st.findings {
                if let Some(ex) = m
                    .findings
                    .iter_mut()
                    .find(|e| e.replacement_token == f.replacement_token)
                {
                    ex.count = ex.count.saturating_add(f.count);
                } else if m.findings.len() < MAX_STREAM_FINDINGS {
                    m.findings.push(f);
                }
            }
            append_preview(&mut m.local_preview, &st.local_preview);
            append_preview(&mut m.vendor_preview, &st.vendor_preview);
        }

        if cursor > 0 {
            self.in_buf.drain(..cursor);
        }
        {
            let mut m = self.metrics.lock();
            m.vendor_bytes = m.vendor_bytes.saturating_add(out.len());
        }
        Ok(out)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.in_buf.is_empty() {
            return Vec::new();
        }
        if self.cfg.mode != PrivacyMode::AuditOnly {
            self.in_buf.clear();
            return Vec::new();
        }
        let tail = std::mem::take(&mut self.in_buf);
        let mut m = self.metrics.lock();
        m.vendor_bytes = m.vendor_bytes.saturating_add(tail.len());
        tail
    }
}

fn find_edge_json_string_mut(val: &mut serde_json::Value, depth: usize, last: bool) -> Option<&mut String> {
    if depth >= MAX_PB_DEPTH {
        return None;
    }
    match val {
        serde_json::Value::String(s) if !s.is_empty() => Some(s),
        serde_json::Value::Array(arr) => {
            if last {
                arr.iter_mut()
                    .rev()
                    .find_map(|v| find_edge_json_string_mut(v, depth + 1, true))
            } else {
                arr.iter_mut()
                    .find_map(|v| find_edge_json_string_mut(v, depth + 1, false))
            }
        }
        serde_json::Value::Object(map) => {
            if last {
                map.iter_mut()
                    .rev()
                    .find_map(|(_, v)| find_edge_json_string_mut(v, depth + 1, true))
            } else {
                map.iter_mut()
                    .find_map(|(_, v)| find_edge_json_string_mut(v, depth + 1, false))
            }
        }
        _ => None,
    }
}

fn split_trailing_prefix_in_json(raw: &str, matcher: &Matcher) -> Option<(String, String)> {
    let mut val = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    let slot = find_edge_json_string_mut(&mut val, 0, true)?;
    let suffix_len = trailing_token_prefix_len(matcher, slot);
    if suffix_len == 0 {
        return None;
    }
    let split_at = slot.len() - suffix_len;
    let suffix = slot[split_at..].to_string();
    slot.truncate(split_at);
    Some((reserialize_like(raw, &val), suffix))
}

fn split_continuing_prefix_in_json(raw: &str, carried: &str, matcher: &Matcher) -> Option<(String, String)> {
    if carried.is_empty() {
        return None;
    }
    let mut val = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    let slot = find_edge_json_string_mut(&mut val, 0, false)?;
    if !matcher.is_strict_prefix(&format!("{carried}{slot}")) {
        return None;
    }
    let piece = std::mem::take(slot);
    Some((reserialize_like(raw, &val), piece))
}

fn try_combine_json_carried_prefix(
    val: &mut serde_json::Value,
    carried: &str,
    matcher: &Matcher,
    policy: ToolCallSecretPolicy,
) -> bool {
    let Some(slot) = find_edge_json_string_mut(val, 0, false) else {
        return false;
    };
    let candidate = format!("{carried}{slot}");
    let allow_secret = policy != ToolCallSecretPolicy::Never;
    let (_, comb_count, _) = matcher.restore(&candidate, None, allow_secret);
    let (_, alone_count, _) = matcher.restore(slot, None, allow_secret);
    if comb_count > alone_count {
        *slot = candidate;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_bytes_field(field_num: u32, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 8);
        write_varint((u64::from(field_num) << 3) | 2, &mut out);
        write_varint(data.len() as u64, &mut out);
        out.extend_from_slice(data);
        out
    }

    fn encode_string_field(field_num: u32, text: &str) -> Vec<u8> {
        encode_bytes_field(field_num, text.as_bytes())
    }

    fn encode_varint_field(field_num: u32, val: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_varint(u64::from(field_num) << 3, &mut out);
        write_varint(val, &mut out);
        out
    }

    fn wrap_envelope(flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        write_envelope_frame(&mut out, flags, payload);
        out
    }

    fn extract_all_pb_strings(bytes: &[u8], depth: usize) -> Vec<String> {
        if depth >= MAX_PB_DEPTH {
            return Vec::new();
        }
        let Some(fields) = parse_pb_message(bytes) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for f in fields {
            if let PbValue::LenDelim(data) = f.value {
                if let Some(s) = is_clean_printable_utf8(&data) {
                    if let Some(sub) = parse_pb_message(&data) {
                        if should_recurse_printable_submessage(s, &sub, depth) {
                            out.extend(extract_all_pb_strings(&data, depth + 1));
                            continue;
                        }
                    }
                    out.push(s.to_string());
                } else {
                    out.extend(extract_all_pb_strings(&data, depth + 1));
                }
            }
        }
        out
    }

    #[test]
    fn printable_single_field_part_submessage_masks_and_restores_losslessly() {
        let secret_prompt = "sk-wbefwubfbsrfrsuf baseurl:linuu.do/v1 是什么";
        assert_eq!(secret_prompt.len(), 49);
        let part = encode_string_field(1, secret_prompt);
        assert!(is_clean_printable_utf8(&part).is_some());

        let mut content = encode_bytes_field(1, &part);
        content.extend(encode_string_field(2, "user"));
        let mut req = encode_string_field(1, "models/gemini-2.5-pro");
        req.extend(encode_bytes_field(2, &content));
        req.extend(encode_varint_field(3, 4096));

        let grpc_req = wrap_envelope(0, &req);
        let vault = PrivacyVault::new();
        let out = transform_protobuf_outbound(
            ProtobufFraming::Grpc,
            &grpc_req,
            None,
            None,
            TrafficCategory::InteractivePrompt,
            &HideConfig::default(),
            &vault,
            Some("harness:antigravity"),
        );
        assert_eq!(out.action_taken, "protobuf-desensitized");
        assert!(!out.findings.is_empty() && !out.vendor_preview.contains("sk-wbefwubfbsrfrsuf"));
        assert_eq!(read_frame_len(&out.vendor_body, 0), out.vendor_body.len() - 5);

        let vendor_strings = extract_all_pb_strings(&out.vendor_body[5..], 0);
        assert!(vendor_strings.contains(&"models/gemini-2.5-pro".to_string()));
        assert!(vendor_strings.contains(&"user".to_string()));
        let masked_prompt = vendor_strings
            .iter()
            .find(|s| s.contains("baseurl:linuu.do/v1"))
            .unwrap();
        assert!(!masked_prompt.contains("sk-wbefwubfbsrfrsuf"));

        let resp_frame = wrap_envelope(0, &encode_bytes_field(1, &encode_string_field(1, masked_prompt)));
        let mut restorer = GrpcStreamRestorer::new(
            ProtobufFraming::Grpc,
            None,
            Some(vault.matcher_for_scope(Some("harness:antigravity"))),
            ToolCallSecretPolicy::FileEditsOnly,
        );
        let mut restored_wire = Vec::new();
        for chunk in resp_frame.chunks(3) {
            restored_wire.extend(restorer.push_chunk(chunk));
        }
        restored_wire.extend(restorer.finish());
        assert_eq!(restorer.restored_count(), 1);
        assert_eq!(read_frame_len(&restored_wire, 0), restored_wire.len() - 5);
        assert_eq!(
            extract_all_pb_strings(&restored_wire[5..], 0),
            vec![secret_prompt.to_string()]
        );
    }

    #[test]
    fn streaming_grpc_restores_placeholder_split_across_adjacent_delta_frames() {
        let vault = PrivacyVault::new();
        let placeholder =
            vault.get_or_insert_scoped_with(Some("harness:antigravity"), "sk-wbefwubfbsrfrsuf", "ApiKey", |_| {
                "sk-demo-placeholder-998877".to_string()
            });
        assert_eq!(placeholder, "sk-demo-placeholder-998877");
        let f1 = wrap_envelope(0, &encode_string_field(1, "Key is sk-demo-place"));
        let f2 = wrap_envelope(0, &encode_string_field(1, "holder-998877 in use."));
        let mut restorer = GrpcStreamRestorer::new(
            ProtobufFraming::Grpc,
            None,
            Some(vault.matcher_for_scope(Some("harness:antigravity"))),
            ToolCallSecretPolicy::FileEditsOnly,
        );
        let mut wire = restorer.push_chunk(&f1);
        wire.extend(restorer.push_chunk(&f2));
        wire.extend(restorer.finish());
        assert_eq!(restorer.restored_count(), 1);
        let (mut pos, mut combined) = (0, String::new());
        while pos < wire.len() {
            let flen = read_frame_len(&wire, pos);
            extract_all_pb_strings(&wire[pos + 5..pos + 5 + flen], 0)
                .into_iter()
                .for_each(|s| combined.push_str(&s));
            pos += 5 + flen;
        }
        assert_eq!(combined, "Key is sk-wbefwubfbsrfrsuf in use.");
    }

    #[test]
    fn connect_proto_gzip_and_end_stream_frames_and_opaque_binary_stay_intact() {
        let vault = PrivacyVault::new();
        let opaque_png: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFE, 0x00, 0x01];
        let thought_sig = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".repeat(2);
        let mut msg = encode_string_field(1, "Use db postgres://admin:TopSecret99@10.0.1.2:5432/prod");
        msg.extend(encode_bytes_field(2, &opaque_png));
        msg.extend(encode_string_field(3, &thought_sig));

        let end_frame = wrap_envelope(0x02, br#"{"metadata":{"x-req":"ok"}}"#);
        let mut req_body = wrap_envelope(0x01, &gzip_bytes(&msg).unwrap());
        req_body.extend(&end_frame);

        let out = transform_protobuf_outbound(
            ProtobufFraming::ConnectProto,
            &req_body,
            None,
            Some("gzip"),
            TrafficCategory::InteractivePrompt,
            &HideConfig::default(),
            &vault,
            Some("harness:cursor"),
        );
        assert_eq!(out.action_taken, "protobuf-desensitized");
        assert!(!out.vendor_preview.contains("TopSecret99") && !out.vendor_preview.contains("10.0.1.2"));

        let f1_len = read_frame_len(&out.vendor_body, 0);
        assert_eq!(out.vendor_body[0], 0x01);
        let plain1 = gunzip_limited(&out.vendor_body[5..5 + f1_len], MAX_FRAME_LEN).unwrap();
        let fields = parse_pb_message(&plain1).unwrap();
        assert_eq!(fields.len(), 3);
        assert!(matches!(&fields[1].value, PbValue::LenDelim(b) if b.as_ref() == opaque_png.as_slice()));
        assert!(matches!(&fields[2].value, PbValue::LenDelim(b) if b.as_ref() == thought_sig.as_bytes()));
        assert_eq!(&out.vendor_body[5 + f1_len..], end_frame.as_slice());

        let mut restorer = GrpcStreamRestorer::new(
            ProtobufFraming::ConnectProto,
            Some("gzip".to_string()),
            Some(vault.matcher_for_scope(Some("harness:cursor"))),
            ToolCallSecretPolicy::FileEditsOnly,
        );
        let mut restored = restorer.push_chunk(&out.vendor_body);
        restored.extend(restorer.finish());
        let r1_len = read_frame_len(&restored, 0);
        let rplain1 = gunzip_limited(&restored[5..5 + r1_len], MAX_FRAME_LEN).unwrap();
        let rfields = parse_pb_message(&rplain1).unwrap();
        assert!(
            matches!(&rfields[0].value, PbValue::LenDelim(b) if std::str::from_utf8(b).unwrap() == "Use db postgres://admin:TopSecret99@10.0.1.2:5432/prod")
        );
        assert_eq!(&restored[5 + r1_len..], end_frame.as_slice());
    }

    #[test]
    fn corrupted_binary_fails_safe_and_passes_through_untouched() {
        let garbage = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xAB, 0xCD];
        let out = transform_protobuf_outbound(
            ProtobufFraming::Unary,
            &garbage,
            None,
            None,
            TrafficCategory::InteractivePrompt,
            &HideConfig::default(),
            &PrivacyVault::new(),
            None,
        );
        assert_eq!(
            (out.vendor_body, out.action_taken.as_str()),
            (garbage, "protobuf-passed")
        );
    }

    #[test]
    fn incremental_grpc_stream_desensitizer_handles_chunked_and_deflate_frames() {
        let vault = PrivacyVault::new();
        let metrics = Arc::new(parking_lot::Mutex::new(OutboundStreamMetrics::default()));
        let mut des = GrpcStreamDesensitizer::new(
            ProtobufFraming::Grpc,
            Some("deflate".to_string()),
            TrafficCategory::InteractivePrompt,
            HideConfig::default(),
            vault.clone(),
            Some("harness:antigravity".to_string()),
            metrics.clone(),
        );
        let f1 = wrap_envelope(
            0x01,
            &zlib_bytes(&encode_string_field(1, "First frame with sk-wbefwubfbsrfrsuf")).unwrap(),
        );
        let f2 = wrap_envelope(
            0x00,
            &encode_string_field(1, "Second frame with postgres://u:TopSecret99@10.0.0.5:5432/db"),
        );

        let mut out_wire = Vec::new();
        for chunk in f1.chunks(5) {
            out_wire.extend(des.push_chunk(chunk));
        }
        assert_eq!(out_wire.len(), 5 + read_frame_len(&out_wire, 0));
        let f1_dec = decompress_frame_payload(Some("deflate"), &out_wire[5..], MAX_FRAME_LEN).unwrap();
        assert!(!String::from_utf8_lossy(&f1_dec).contains("sk-wbefwubfbsrfrsuf"));

        let f2_out = des.push_chunk(&f2);
        assert!(!f2_out.is_empty() && !String::from_utf8_lossy(&f2_out[5..]).contains("TopSecret99"));
        assert!(des.finish().is_empty());
        assert!(metrics.lock().mutated && metrics.lock().findings.len() >= 2);

        let mut restorer = GrpcStreamRestorer::new(
            ProtobufFraming::Grpc,
            Some("deflate".to_string()),
            Some(vault.matcher_for_scope(Some("harness:antigravity"))),
            ToolCallSecretPolicy::FileEditsOnly,
        );
        let mut restored_wire = restorer.push_chunk(&out_wire);
        restored_wire.extend(restorer.push_chunk(&f2_out));
        restored_wire.extend(restorer.finish());
        let r1_len = read_frame_len(&restored_wire, 0);
        let r1_dec = decompress_frame_payload(Some("deflate"), &restored_wire[5..5 + r1_len], MAX_FRAME_LEN).unwrap();
        assert!(String::from_utf8_lossy(&r1_dec).contains("sk-wbefwubfbsrfrsuf"));
        assert!(String::from_utf8_lossy(&restored_wire[5 + r1_len + 5..]).contains("TopSecret99"));
    }

    #[test]
    fn streaming_grpc_restores_placeholder_split_across_three_frames_and_skips_false_submessages() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-real-three-way-998877", "sk-demo-placeholder-998877", "ApiKey");
        let mut restorer = GrpcStreamRestorer::new(
            ProtobufFraming::Grpc,
            None,
            Some(vault.matcher()),
            ToolCallSecretPolicy::FileEditsOnly,
        );
        let mut out = Vec::new();
        for s in ["key=sk-", "demo-place", "holder-998877!"] {
            out.extend(restorer.push_chunk(&wrap_envelope(0x00, &encode_string_field(1, s))));
        }
        out.extend(restorer.finish());
        assert_eq!(restorer.restored_count(), 1);
        assert!(String::from_utf8_lossy(&out).contains("sk-real-three-way-998877!"));

        let ip_res = transform_protobuf_outbound(
            ProtobufFraming::Unary,
            &encode_string_field(1, "10.0.0.12"),
            None,
            None,
            TrafficCategory::InteractivePrompt,
            &HideConfig::default(),
            &PrivacyVault::new(),
            None,
        );
        assert!(!String::from_utf8_lossy(&ip_res.vendor_body).contains("10.0.0.12"));

        let colon_res = transform_protobuf_outbound(
            ProtobufFraming::Unary,
            &encode_string_field(1, ": sk-ant-api03-abcdefghijklmnop12"),
            None,
            None,
            TrafficCategory::InteractivePrompt,
            &HideConfig::default(),
            &PrivacyVault::new(),
            None,
        );
        let out_fields = parse_pb_message(&colon_res.vendor_body).unwrap();
        let PbValue::LenDelim(inner_bytes) = &out_fields[0].value else {
            panic!("expected LenDelim")
        };
        assert!(std::str::from_utf8(inner_bytes).unwrap().starts_with(": sk-"));
    }

    #[test]
    fn outbound_protobuf_fails_closed_on_unsupported_compression_and_handles_multi_member_gzip() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let res = transform_protobuf_outbound(
            ProtobufFraming::Unary,
            b"opaque-zstd-bytes",
            Some("zstd"),
            None,
            TrafficCategory::InteractivePrompt,
            &cfg,
            &vault,
            None,
        );
        assert!(res.uninspectable_error.is_some());

        let mut member1 = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut member1, flate2::Compression::default());
            std::io::Write::write_all(&mut enc, &encode_string_field(1, "part1")).unwrap();
            enc.finish().unwrap();
        }
        let mut member2 = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut member2, flate2::Compression::default());
            std::io::Write::write_all(&mut enc, &encode_string_field(2, "part2")).unwrap();
            enc.finish().unwrap();
        }
        member1.extend_from_slice(&member2);
        let decoded = decompress_http_encoding("gzip", &member1, 64 * 1024).unwrap();
        let fields = parse_pb_message(&decoded).unwrap();
        assert_eq!(fields.len(), 2);
    }
}
