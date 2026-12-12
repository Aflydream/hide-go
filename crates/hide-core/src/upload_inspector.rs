//! Inspects packaged outbound uploads (ZIP, TAR, GZIP/TAR.GZ, `multipart/form-data`,
//! structured JSON file/codebase batches, and header-declared binary uploads) to list
//! which files an application is sending and flag sensitive files.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use axum::http::HeaderMap;
use flate2::read::GzDecoder;
use memchr::memmem;
use once_cell::sync::Lazy;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;

const MAX_INSPECTED_FILES: usize = 128;
const MAX_TOTAL_TRACKED_FILES: usize = 10_000;
const MAX_GZIP_DECOMPRESS_BYTES: u64 = 2 * 1024 * 1024;
const MAX_JSON_PARSE_BYTES: usize = 1024 * 1024;
const MAX_JSON_NODES: usize = 4096;
const MAX_JSON_DEPTH: usize = 12;
const MAX_NESTED_DEPTH: usize = 2;
const MAX_PATH_LEN: usize = 512;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum UploadedFileRisk {
    Normal,
    Config,
    Sensitive,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UploadedFileEntry {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub risk: UploadedFileRisk,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadInspectionResult {
    pub files: Vec<UploadedFileEntry>,
    pub total_count: usize,
    pub sensitive_count: usize,
}

impl UploadInspectionResult {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn preview_names(&self, max: usize) -> Vec<String> {
        self.files.iter().take(max).map(|f| f.path.clone()).collect()
    }
}

/// Inspect an outbound HTTP request for packaged or batched files.
pub fn inspect_uploaded_files(
    path: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    headers: Option<&HeaderMap>,
    raw_bytes: &[u8],
    body_text: Option<&str>,
) -> UploadInspectionResult {
    if raw_bytes.is_empty() && body_text.is_none_or(str::is_empty) {
        return UploadInspectionResult::default();
    }

    let ct_lower = content_type.unwrap_or("").trim().to_ascii_lowercase();
    let header_name = extract_header_filename(headers);
    let outer_name = header_name.clone().or_else(|| extract_url_filename(path, &ct_lower));
    let mut collector = FileCollector::new();
    let mut inspected_utf8_json = false;

    if ct_lower.starts_with("multipart/") {
        inspect_multipart(content_type.unwrap_or(""), raw_bytes, 0, &mut collector);
    } else if !raw_bytes.is_empty() {
        inspected_utf8_json = inspect_bytes_payload(raw_bytes, content_type, outer_name.as_deref(), 0, &mut collector);
    }
    let _ = content_encoding;

    // Avoid re-parsing identical UTF-8 JSON text already inspected from `raw_bytes`.
    if collector.is_empty() {
        if let Some(text) = body_text.filter(|t| !inspected_utf8_json || t.len() != raw_bytes.len()) {
            inspect_json_text(text, outer_name.as_deref(), &mut collector);
        }
    }

    if collector.is_empty() && !raw_bytes.is_empty() {
        if let Some(name) = outer_name {
            let is_binary_or_file_ct = ct_lower.is_empty()
                || [
                    "octet-stream",
                    "zip",
                    "tar",
                    "gzip",
                    "pdf",
                    "msword",
                    "officedocument",
                    "sqlite",
                ]
                .iter()
                .any(|s| ct_lower.contains(s))
                || ["image/", "audio/", "video/"].iter().any(|p| ct_lower.starts_with(p));
            if is_binary_or_file_ct || header_name.is_some() {
                let source = detect_archive_format_label(raw_bytes, &ct_lower).unwrap_or("http-body");
                collector.push(
                    &name,
                    Some(raw_bytes.len() as u64),
                    source,
                    None,
                    clean_content_type(content_type),
                );
            }
        }
    }

    collector.finish()
}

fn inspect_bytes_payload(
    bytes: &[u8],
    content_type: Option<&str>,
    outer_name: Option<&str>,
    depth: usize,
    collector: &mut FileCollector,
) -> bool {
    if bytes.is_empty() || depth > MAX_NESTED_DEPTH {
        return false;
    }
    if is_zip_bytes(bytes) {
        inspect_zip(bytes, outer_name, collector);
        return false;
    }
    if is_gzip_bytes(bytes) {
        inspect_gzip(bytes, outer_name, depth, collector);
        return false;
    }
    if is_tar_bytes(bytes) {
        inspect_tar(bytes, "tar", outer_name, collector);
        return false;
    }
    if content_type
        .is_some_and(|ct| ct.trim_start().len() >= 10 && ct.trim_start()[..10].eq_ignore_ascii_case("multipart/"))
    {
        inspect_multipart(content_type.unwrap_or(""), bytes, depth, collector);
        return false;
    }
    if bytes.len() <= MAX_JSON_PARSE_BYTES && matches!(trim_ascii_start(bytes).first(), Some(b'{' | b'[')) {
        if let Ok(text) = std::str::from_utf8(bytes) {
            inspect_json_text(text, outer_name, collector);
            return true;
        }
    }
    false
}

fn trim_ascii_start(bytes: &[u8]) -> &[u8] {
    let idx = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    &bytes[idx..]
}

fn is_zip_bytes(b: &[u8]) -> bool {
    b.len() >= 4 && matches!(&b[..4], b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")
}

fn is_gzip_bytes(b: &[u8]) -> bool {
    b.len() >= 3 && b[0] == 0x1F && b[1] == 0x8B && b[2] == 0x08
}

fn is_tar_bytes(b: &[u8]) -> bool {
    b.len() >= 512 && (&b[257..262] == b"ustar" || verify_tar_header_checksum(&b[..512]))
}

fn detect_archive_format_label(bytes: &[u8], ct_lower: &str) -> Option<&'static str> {
    if is_zip_bytes(bytes) || ct_lower.contains("zip") {
        Some("zip")
    } else if is_gzip_bytes(bytes) || ct_lower.contains("gzip") {
        Some("gzip")
    } else if is_tar_bytes(bytes) || ct_lower.contains("tar") {
        Some("tar")
    } else if bytes.starts_with(b"\x37\x7A\xBC\xAF\x27\x1C") {
        Some("7z")
    } else if bytes.starts_with(b"\x28\xB5\x2F\xFD") {
        Some("zstd")
    } else if bytes.starts_with(b"\xFD\x37\x7A\x58\x5A\x00") {
        Some("xz")
    } else {
        None
    }
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> usize {
    u16::from_le_bytes([b[off], b[off + 1]]) as usize
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Inspect a ZIP archive via its Central Directory (falling back to Local File Headers) with zero decompression.
fn inspect_zip(bytes: &[u8], container: Option<&str>, collector: &mut FileCollector) {
    let before = collector.total_count;
    if let Some((cd_offset, cd_size)) = find_zip_central_directory(bytes) {
        let mut pos = cd_offset;
        let end = cd_offset.saturating_add(cd_size).min(bytes.len());
        while pos + 46 <= end
            && collector.total_count < MAX_TOTAL_TRACKED_FILES
            && &bytes[pos..pos + 4] == b"PK\x01\x02"
        {
            let uncomp_size = le_u32(bytes, pos + 24);
            let (name_len, extra_len, comment_len) = (
                le_u16(bytes, pos + 28),
                le_u16(bytes, pos + 30),
                le_u16(bytes, pos + 32),
            );
            let Some(name_end) = (pos + 46).checked_add(name_len).filter(|&e| e <= end) else {
                break;
            };
            let trimmed = String::from_utf8_lossy(&bytes[pos + 46..name_end]);
            let trimmed = trimmed.trim_matches('\0');
            if !trimmed.is_empty() && !trimmed.ends_with(['/', '\\']) {
                collector.push(
                    trimmed,
                    (uncomp_size != u32::MAX).then_some(uncomp_size as u64),
                    "zip",
                    container,
                    None,
                );
            }
            let Some(next) = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .filter(|&n| n > pos)
            else {
                break;
            };
            pos = next;
        }
    }
    if collector.total_count > before {
        return;
    }

    let mut pos = 0usize;
    while pos + 30 <= bytes.len()
        && collector.total_count < MAX_TOTAL_TRACKED_FILES
        && &bytes[pos..pos + 4] == b"PK\x03\x04"
    {
        let flags = le_u16(bytes, pos + 6);
        let (comp_size, uncomp_size) = (le_u32(bytes, pos + 18), le_u32(bytes, pos + 22));
        let (name_len, extra_len) = (le_u16(bytes, pos + 26), le_u16(bytes, pos + 28));
        let Some(name_end) = (pos + 30).checked_add(name_len).filter(|&e| e <= bytes.len()) else {
            break;
        };
        let trimmed = String::from_utf8_lossy(&bytes[pos + 30..name_end]);
        let trimmed = trimmed.trim_matches('\0');
        if !trimmed.is_empty() && !trimmed.ends_with(['/', '\\']) {
            let size_opt = ((flags & 0x08) == 0 && uncomp_size != u32::MAX).then_some(uncomp_size as u64);
            collector.push(trimmed, size_opt, "zip", container, None);
        }
        if (flags & 0x08) != 0 && comp_size == 0 {
            break;
        }
        let Some(next) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comp_size as usize))
            .filter(|&n| n > pos)
        else {
            break;
        };
        pos = next;
    }
}

fn find_zip_central_directory(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() < 22 {
        return None;
    }
    let min_start = bytes.len().saturating_sub(65_557);
    let mut search_end = bytes.len() - 18; // last possible byte after `PK\x05\x06`
    while search_end >= min_start + 4 {
        let rel = memmem::rfind(&bytes[min_start..search_end], b"PK\x05\x06")?;
        let i = min_start + rel;
        let comment_len = le_u16(bytes, i + 20);
        if i + 22 + comment_len == bytes.len() {
            let cd_size = le_u32(bytes, i + 12) as usize;
            let cd_offset = le_u32(bytes, i + 16) as usize;
            if cd_offset < bytes.len() && cd_offset.saturating_add(cd_size) <= i {
                return Some((cd_offset, cd_size));
            }
        }
        search_end = i + 3;
    }
    None
}

fn inspect_gzip(bytes: &[u8], outer_name: Option<&str>, depth: usize, collector: &mut FileCollector) {
    let gzip_fname = extract_gzip_fname(bytes);
    let effective_container = outer_name.or(gzip_fname.as_deref());
    let mut decompressed = Vec::new();
    let _ = GzDecoder::new(bytes)
        .take(MAX_GZIP_DECOMPRESS_BYTES)
        .read_to_end(&mut decompressed);

    if decompressed.is_empty() {
        if let Some(name) = gzip_fname {
            collector.push(&name, None, "gzip", outer_name, None);
        }
        return;
    }
    if is_tar_bytes(&decompressed) {
        inspect_tar(&decompressed, "tar.gz", effective_container, collector);
        return;
    }
    let before = collector.total_count;
    if depth < MAX_NESTED_DEPTH {
        if is_zip_bytes(&decompressed) {
            inspect_zip(&decompressed, effective_container, collector);
        } else if decompressed.len() <= MAX_JSON_PARSE_BYTES
            && matches!(trim_ascii_start(&decompressed).first(), Some(b'{' | b'['))
        {
            if let Ok(text) = std::str::from_utf8(&decompressed) {
                inspect_json_text(text, effective_container, collector);
            }
        }
    }
    if collector.total_count == before {
        if let Some(name) = gzip_fname {
            collector.push(&name, Some(decompressed.len() as u64), "gzip", outer_name, None);
        }
    }
}

fn extract_gzip_fname(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 10 || !is_gzip_bytes(bytes) || (bytes[3] & 0x08) == 0 {
        return None;
    }
    let mut pos = 10usize;
    if (bytes[3] & 0x04) != 0 {
        if pos + 2 > bytes.len() {
            return None;
        }
        pos = pos.checked_add(2)?.checked_add(le_u16(bytes, pos))?;
    }
    let end = memchr::memchr(0, bytes.get(pos..)?)?;
    let name = String::from_utf8_lossy(&bytes[pos..pos + end]).trim().to_string();
    (!name.is_empty()).then_some(name)
}

fn verify_tar_header_checksum(block: &[u8]) -> bool {
    if block.len() < 512 || block.iter().all(|&b| b == 0) {
        return false;
    }
    let Some(stored) = parse_tar_octal(&block[148..156]) else {
        return false;
    };
    let (mut unsigned_sum, mut signed_sum) = (0u64, 0i64);
    for (idx, &b) in block.iter().enumerate() {
        let v = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += v as u64;
        signed_sum += (v as i8) as i64;
    }
    stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u64)
}

fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut val = 0u64;
        for (i, &b) in field.iter().enumerate() {
            val = val
                .checked_shl(8)?
                .checked_add(u64::from(if i == 0 { b & 0x7F } else { b }))?;
        }
        return Some(val);
    }
    let trimmed = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        Some(0)
    } else {
        u64::from_str_radix(trimmed, 8).ok()
    }
}

fn read_cstr(slice: &[u8]) -> String {
    let end = memchr::memchr(0, slice).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn inspect_tar(bytes: &[u8], source: &str, container: Option<&str>, collector: &mut FileCollector) {
    let mut pos = 0usize;
    let mut next_long_name: Option<String> = None;

    while pos + 512 <= bytes.len() && collector.total_count < MAX_TOTAL_TRACKED_FILES {
        let hdr = &bytes[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) || (&hdr[257..262] != b"ustar" && !verify_tar_header_checksum(hdr)) {
            break;
        }
        let Some(size) = parse_tar_octal(&hdr[124..136]) else {
            break;
        };
        let (Ok(padded), Ok(size_usize)) = (usize::try_from(size.saturating_add(511) & !511), usize::try_from(size))
        else {
            break;
        };
        let data_start = pos + 512;
        let data_end = data_start.saturating_add(size_usize).min(bytes.len());

        match hdr[156] {
            b'L' if data_start < data_end => {
                let name = read_cstr(&bytes[data_start..data_end]);
                if !name.is_empty() {
                    next_long_name = Some(name);
                }
            }
            b'x' if data_start < data_end => {
                if let Some(p) = parse_pax_path(&bytes[data_start..data_end]) {
                    next_long_name = Some(p);
                }
            }
            0 | b'0' | b'7' => {
                let path = next_long_name.take().unwrap_or_else(|| {
                    let (name, prefix) = (read_cstr(&hdr[0..100]), read_cstr(&hdr[345..500]));
                    if !prefix.is_empty() && !name.is_empty() {
                        format!("{}/{}", prefix.trim_end_matches('/'), name.trim_start_matches('/'))
                    } else {
                        name
                    }
                });
                if !path.is_empty() && !path.ends_with(['/', '\\']) {
                    collector.push(&path, Some(size), source, container, None);
                }
            }
            _ => next_long_name = None,
        }

        let Some(next_pos) = data_start.checked_add(padded).filter(|&n| n > pos) else {
            break;
        };
        pos = next_pos;
    }
}

fn parse_pax_path(data: &[u8]) -> Option<String> {
    std::str::from_utf8(data).ok()?.lines().find_map(|line| {
        let val = line.split_once(' ')?.1.strip_prefix("path=")?.trim();
        (!val.is_empty()).then(|| val.to_string())
    })
}

/// Parse `multipart/form-data` parts using SIMD `memchr::memmem::Finder`, recursively unpacking nested archives.
fn inspect_multipart(content_type: &str, bytes: &[u8], depth: usize, collector: &mut FileCollector) {
    let boundary = extract_multipart_boundary(content_type)
        .or_else(|| sniff_multipart_boundary(bytes))
        .unwrap_or_default();
    if boundary.is_empty() {
        return;
    }
    let delim = format!("--{boundary}");
    let finder = memmem::Finder::new(delim.as_bytes());
    let mut cursor = 0usize;

    while let Some(rel_idx) = finder.find(&bytes[cursor..]) {
        let after_delim = cursor + rel_idx + delim.len();
        if after_delim >= bytes.len() || bytes[after_delim..].starts_with(b"--") {
            break;
        }
        let part_start = if bytes[after_delim..].starts_with(b"\r\n") {
            after_delim + 2
        } else if bytes[after_delim..].starts_with(b"\n") {
            after_delim + 1
        } else {
            after_delim
        };

        let next_rel = finder.find(&bytes[part_start..]);
        let mut part_end = next_rel.map_or(bytes.len(), |r| part_start + r);
        if part_end >= part_start + 2 && &bytes[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        } else if part_end > part_start && bytes[part_end - 1] == b'\n' {
            part_end -= 1;
        }
        if part_start < part_end {
            inspect_multipart_part(&bytes[part_start..part_end], depth, collector);
        }
        match next_rel {
            Some(r) => cursor = part_start + r,
            None => break,
        }
    }
}

fn inspect_multipart_part(part: &[u8], depth: usize, collector: &mut FileCollector) {
    let (hdr_bytes, body) = if let Some(idx) = memmem::find(part, b"\r\n\r\n") {
        (&part[..idx], &part[idx + 4..])
    } else if let Some(idx) = memmem::find(part, b"\n\n") {
        (&part[..idx], &part[idx + 2..])
    } else {
        return;
    };

    let (mut filename, mut field_name, mut part_ct) = (None, None, None);
    for line in String::from_utf8_lossy(hdr_bytes).lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let val = v.trim();
        if k.trim().eq_ignore_ascii_case("content-disposition") {
            filename = extract_disposition_filename(val).or(filename);
            field_name = parse_disposition_param(val, "name").or(field_name);
        } else if k.trim().eq_ignore_ascii_case("content-type") {
            part_ct = clean_content_type(Some(val));
        }
    }

    let is_archive_body = is_zip_bytes(body) || is_gzip_bytes(body) || is_tar_bytes(body);
    if filename.is_none() && !is_archive_body {
        if body.len() <= MAX_JSON_PARSE_BYTES && matches!(trim_ascii_start(body).first(), Some(b'{' | b'[')) {
            if let Ok(text) = std::str::from_utf8(body) {
                inspect_json_text(text, field_name.as_deref(), collector);
            }
        }
        return;
    }

    let label = filename.as_deref().or(field_name.as_deref()).unwrap_or("uploaded-file");
    let before = collector.total_count;
    if depth < MAX_NESTED_DEPTH && !body.is_empty() {
        inspect_bytes_payload(body, None, Some(label), depth + 1, collector);
    }
    if collector.total_count == before {
        collector.push(label, Some(body.len() as u64), "multipart", None, part_ct);
    }
}

fn parse_header_param(header: &str, key: &str, strip_single_quote: bool) -> Option<String> {
    header.split(';').skip(1).find_map(|part| {
        let (k, v) = part.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case(key) {
            return None;
        }
        let t = v.trim();
        let u = if strip_single_quote {
            t.trim_matches(['"', '\''])
        } else {
            t.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(t)
        };
        (!u.is_empty()).then(|| u.to_string())
    })
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    parse_header_param(content_type, "boundary", true)
}

fn parse_disposition_param(header: &str, key: &str) -> Option<String> {
    parse_header_param(header, key, false)
}

fn decode_rfc5987_value(raw: &str) -> String {
    let payload = raw.split("''").nth(1).unwrap_or(raw);
    let (bytes, mut out, mut i) = (payload.as_bytes(), Vec::with_capacity(payload.len()), 0usize);
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(val) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_disposition_filename(cd: &str) -> Option<String> {
    parse_disposition_param(cd, "filename*")
        .map(|v| decode_rfc5987_value(&v))
        .filter(|s| !s.is_empty())
        .or_else(|| parse_disposition_param(cd, "filename").filter(|s| !s.is_empty()))
}

fn sniff_multipart_boundary(bytes: &[u8]) -> Option<String> {
    let first_line_end = memchr::memchr(b'\n', bytes).unwrap_or(bytes.len().min(200));
    let rest = std::str::from_utf8(&bytes[..first_line_end])
        .ok()?
        .trim_end_matches('\r')
        .trim()
        .strip_prefix("--")?;
    ((4..=128).contains(&rest.len()) && !rest.ends_with("--")).then(|| rest.to_string())
}

fn extract_header_filename(headers: Option<&HeaderMap>) -> Option<String> {
    let hdrs = headers?;
    if let Some(cd) = hdrs.get("content-disposition").and_then(|v| v.to_str().ok()) {
        if let Some(name) = extract_disposition_filename(cd) {
            return Some(name);
        }
    }
    ["x-filename", "x-file-name", "x-upload-filename", "x-artifact-name"]
        .iter()
        .find_map(|&name| {
            let trimmed = hdrs.get(name)?.to_str().ok()?.trim().trim_matches('"');
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
}

static KNOWN_URL_FILE_EXTS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "zip tar gz tgz bz2 xz 7z zst rar pdf png jpg jpeg webp gif svg csv tsv xlsx docx pptx txt md log json ",
        "jsonl ndjson yaml yml toml xml sql sqlite db env pem key p12 pfx dmp bin vsix whl jar apk ipa rs ts tsx ",
        "js jsx py go java c cpp h cs"
    )
    .split_whitespace()
    .collect()
});

fn extract_url_filename(path: &str, ct_lower: &str) -> Option<String> {
    let last_seg = path.split('?').next().unwrap_or(path).rsplit('/').next()?.trim();
    if last_seg.is_empty() || last_seg.len() > 180 || !last_seg.contains('.') {
        return None;
    }
    let ext = last_seg.rsplit('.').next()?.to_ascii_lowercase();
    if !KNOWN_URL_FILE_EXTS.contains(ext.as_str()) {
        return None;
    }
    let is_archive_ext = matches!(ext.as_str(), "zip" | "tar" | "gz" | "tgz" | "7z" | "xz" | "zst" | "bz2");
    if is_archive_ext
        || ["octet-stream", "zip", "tar", "gzip", "pdf"]
            .iter()
            .any(|s| ct_lower.contains(s))
        || ct_lower.starts_with("image/")
    {
        Some(last_seg.to_string())
    } else {
        None
    }
}

fn clean_content_type(ct: Option<&str>) -> Option<String> {
    let raw = ct?.split(';').next()?.trim();
    (!raw.is_empty()).then(|| raw.to_ascii_lowercase())
}

static JSON_UPLOAD_KEY_AC: Lazy<AhoCorasick> = Lazy::new(|| {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(
            "\"file \"path\" \"uri\" \"documents\" \"uploads\" \"blobs\" \"artifacts\" \"attachments\" \
             \"entries\" \"chunks\" \"document\" \"source\" \"relative \"workspace \"codebase \"changed \
             \"indexed \"context"
                .split_whitespace(),
        )
        .expect("valid json upload prefilter")
});

fn inspect_json_text(text: &str, container: Option<&str>, collector: &mut FileCollector) {
    if text.len() > MAX_JSON_PARSE_BYTES {
        return;
    }
    let trimmed = text.trim();
    if trimmed.is_empty() || !JSON_UPLOAD_KEY_AC.is_match(trimmed) {
        return;
    }
    let mut nodes = 0usize;
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        walk_json_value(&val, None, container, 0, &mut nodes, collector);
        return;
    }
    for line in trimmed.lines().take(256) {
        let l = line.trim();
        if l.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<Value>(l) {
                walk_json_value(&val, None, container, 0, &mut nodes, collector);
                if nodes >= MAX_JSON_NODES || collector.total_count >= MAX_TOTAL_TRACKED_FILES {
                    break;
                }
            }
        }
    }
}

static FILE_COLLECTION_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "files documents uploads blobs artifacts attachments entries workspacefiles workspace_files sourcefiles ",
        "source_files contextfiles context_files codebasefiles codebase_files changedfiles changed_files ",
        "indexedfiles indexed_files filecontents file_contents chunks"
    )
    .split_whitespace()
    .collect()
});

const PAYLOAD_SIBLING_KEYS: &[&str] = &[
    "content",
    "contents",
    "text",
    "code",
    "data",
    "body",
    "source",
    "patch",
    "diff",
    "bytes",
    "size",
    "sizeBytes",
    "size_bytes",
    "sha256",
    "hash",
    "chunks",
    "lines",
    "file_data",
    "fileData",
    "media_type",
    "mime_type",
    "mimeType",
];

fn is_file_collection_key(key: &str) -> bool {
    FILE_COLLECTION_KEYS.contains(key.to_ascii_lowercase().as_str())
}

fn walk_json_value(
    val: &Value,
    parent_key: Option<&str>,
    container: Option<&str>,
    depth: usize,
    nodes: &mut usize,
    collector: &mut FileCollector,
) {
    if depth > MAX_JSON_DEPTH || *nodes >= MAX_JSON_NODES || collector.total_count >= MAX_TOTAL_TRACKED_FILES {
        return;
    }
    *nodes += 1;

    match val {
        Value::Array(arr) => {
            for item in arr {
                walk_json_value(item, parent_key, container, depth + 1, nodes, collector);
                if *nodes >= MAX_JSON_NODES || collector.total_count >= MAX_TOTAL_TRACKED_FILES {
                    break;
                }
            }
        }
        Value::Object(map) => {
            if map.contains_key("input_schema") || (map.contains_key("parameters") && map.contains_key("description")) {
                return;
            }
            if parent_key.is_some_and(is_file_collection_key) && !map.is_empty() {
                let mut map_entries = 0usize;
                for (k, v) in map {
                    if looks_like_file_path_or_name(k) {
                        if let Some(s) = v.as_str() {
                            collector.push(k, Some(s.len() as u64), "json-batch", container, None);
                            map_entries += 1;
                        }
                    }
                }
                if map_entries > 0 {
                    return;
                }
            }
            if try_extract_json_attachment(map, container, collector) == Some(true) {
                return;
            }
            if let Some(path_str) = extract_json_path_field(map) {
                if looks_like_file_path_or_name(path_str)
                    && (PAYLOAD_SIBLING_KEYS.iter().any(|k| map.contains_key(*k))
                        || parent_key.is_some_and(is_file_collection_key))
                {
                    let ct = ["contentType", "content_type", "mimeType", "mime_type", "media_type"]
                        .iter()
                        .find_map(|k| map.get(*k).and_then(Value::as_str))
                        .and_then(|s| clean_content_type(Some(s)));
                    let source = if parent_key.is_some_and(|k| k.eq_ignore_ascii_case("attachments")) {
                        "attachment"
                    } else {
                        "json-batch"
                    };
                    collector.push(path_str, extract_json_file_size(map), source, container, ct);
                }
            }
            for (k, v) in map {
                if matches!(k.as_str(), "tools" | "input_schema" | "json_schema") {
                    continue;
                }
                walk_json_value(v, Some(k), container, depth + 1, nodes, collector);
                if *nodes >= MAX_JSON_NODES || collector.total_count >= MAX_TOTAL_TRACKED_FILES {
                    break;
                }
            }
        }
        _ => {}
    }
}

fn try_extract_json_attachment(
    map: &serde_json::Map<String, Value>,
    container: Option<&str>,
    collector: &mut FileCollector,
) -> Option<bool> {
    let typ = map.get("type").and_then(Value::as_str).unwrap_or("");
    if typ.eq_ignore_ascii_case("document") {
        let source_obj = map.get("source").and_then(Value::as_object)?;
        let data = source_obj.get("data").and_then(Value::as_str)?;
        let media_type = source_obj
            .get("media_type")
            .and_then(Value::as_str)
            .and_then(|s| clean_content_type(Some(s)));
        let title = ["title", "name", "filename"]
            .iter()
            .find_map(|k| {
                map.get(*k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("document");
        let approx_size = estimate_decoded_size(data, source_obj.get("type").and_then(Value::as_str));
        collector.push(title, Some(approx_size), "attachment", container, media_type);
        return Some(true);
    }
    if typ.eq_ignore_ascii_case("file") {
        let file_obj = map.get("file").and_then(Value::as_object)?;
        let name = ["filename", "name"].iter().find_map(|k| {
            file_obj
                .get(*k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })?;
        let size = ["file_data", "data"]
            .iter()
            .find_map(|k| file_obj.get(*k).and_then(Value::as_str))
            .map(|d| estimate_decoded_size(d, Some("base64")));
        collector.push(name, size, "attachment", container, None);
        return Some(true);
    }
    None
}

fn estimate_decoded_size(data: &str, encoding_hint: Option<&str>) -> u64 {
    let payload = if let Some((_, rest)) = data.split_once(";base64,") {
        rest
    } else if encoding_hint == Some("base64") {
        data
    } else {
        return data.len() as u64;
    };
    let trimmed = payload.trim();
    let pad = trimmed.bytes().rev().take_while(|&b| b == b'=').count();
    ((trimmed.len() * 3) / 4).saturating_sub(pad) as u64
}

fn extract_json_path_field(map: &serde_json::Map<String, Value>) -> Option<&str> {
    const PATH_KEYS: &[&str] = &[
        "relativeWorkspacePath",
        "relative_workspace_path",
        "relativePath",
        "relative_path",
        "filePath",
        "file_path",
        "path",
        "fileName",
        "file_name",
        "filename",
        "fileUri",
        "uri",
    ];
    PATH_KEYS.iter().find_map(|&key| {
        let t = map.get(key)?.as_str()?.trim();
        (!t.is_empty() && t.len() <= MAX_PATH_LEN).then_some(t)
    })
}

fn extract_json_file_size(map: &serde_json::Map<String, Value>) -> Option<u64> {
    ["size", "sizeBytes", "size_bytes", "byteLength", "bytes"]
        .iter()
        .find_map(|k| map.get(*k).and_then(Value::as_u64))
        .or_else(|| {
            ["content", "contents", "text", "code", "body", "source", "patch", "diff"]
                .iter()
                .find_map(|k| map.get(*k).and_then(Value::as_str).map(|s| s.len() as u64))
        })
        .or_else(|| {
            ["data", "file_data", "fileData"]
                .iter()
                .find_map(|k| map.get(*k).and_then(Value::as_str))
                .map(|s| estimate_decoded_size(s, map.get("encoding").and_then(Value::as_str)))
        })
}

fn looks_like_file_path_or_name(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > MAX_PATH_LEN
        || s.contains(['\n', '\r'])
        || s.starts_with("http://")
        || s.starts_with("https://")
    {
        return false;
    }
    let clean = s.strip_prefix("file://").unwrap_or(s);
    if clean.contains(['/', '\\']) {
        return !clean.ends_with(['/', '\\']);
    }
    if clean.starts_with('.') && clean.len() >= 2 && !clean.contains(char::is_whitespace) {
        return true;
    }
    if matches!(
        clean.to_ascii_lowercase().as_str(),
        "dockerfile" | "makefile" | "gemfile" | "procfile" | "kubeconfig" | "id_rsa" | "id_ed25519" | "id_ecdsa"
    ) {
        return true;
    }
    clean.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && !ext.is_empty()
            && ext.len() <= 10
            && ext.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !clean.contains(' ')
    })
}

static SENSITIVE_FILE_NAMES: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts|.npmrc|.pypirc|.netrc|_netrc|",
        ".git-credentials|.dockercfg|kubeconfig|credentials|credentials.json|secrets.json|secrets.yaml|",
        "secrets.yml|secrets.toml|master.key|wallet.dat|cookies|cookies.sqlite|login data|local state|keychain.db"
    )
    .split('|')
    .collect()
});

static CONFIG_FILE_NAMES: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "settings.json config.json config.toml config.yaml config.yml application.yml application.yaml ",
        "application.properties appsettings.json appsettings.production.json docker-compose.yml docker-compose.yaml ",
        "dockerfile package.json cargo.toml .gitconfig .bashrc .zshrc .profile opencode.json models.json"
    )
    .split_whitespace()
    .collect()
});

pub fn classify_uploaded_file_risk(raw_path: &str) -> UploadedFileRisk {
    let trimmed = raw_path.trim();
    let norm = trimmed
        .strip_prefix("file:///")
        .or_else(|| trimmed.strip_prefix("file://"))
        .unwrap_or(trimmed)
        .replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    let Some(&file_name) = segments.last() else {
        return UploadedFileRisk::Normal;
    };

    if file_name == ".env"
        || (file_name.starts_with(".env.")
            && !matches!(
                file_name,
                ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
            ))
        || segments
            .iter()
            .any(|&seg| matches!(seg, ".ssh" | ".aws" | ".gnupg" | ".kube"))
        || lower.ends_with("/.docker/config.json")
        || lower == ".docker/config.json"
        || SENSITIVE_FILE_NAMES.contains(file_name)
        || (file_name.starts_with("service-account") && file_name.ends_with(".json"))
        || file_name.rsplit_once('.').is_some_and(|(_, ext)| {
            matches!(
                ext,
                "pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "kdbx" | "sqlite" | "sqlite3" | "db" | "dmp"
            )
        })
    {
        return UploadedFileRisk::Sensitive;
    }

    if lower.ends_with("/.git/config") || lower == ".git/config" || CONFIG_FILE_NAMES.contains(file_name) {
        return UploadedFileRisk::Config;
    }
    UploadedFileRisk::Normal
}

fn normalize_display_path(raw: &str) -> String {
    let t = raw.trim();
    let cleaned = t
        .strip_prefix("file:///")
        .or_else(|| t.strip_prefix("file://"))
        .unwrap_or(t)
        .trim_start_matches("./")
        .trim_start_matches(".\\");
    if cleaned.len() > MAX_PATH_LEN {
        let mut end = MAX_PATH_LEN;
        while !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &cleaned[..end])
    } else {
        cleaned.to_string()
    }
}

struct FileCollector {
    by_key: FxHashMap<(Option<String>, String), UploadedFileEntry>,
    total_count: usize,
    sensitive_count: usize,
}

impl FileCollector {
    fn new() -> Self {
        Self {
            by_key: FxHashMap::default(),
            total_count: 0,
            sensitive_count: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.total_count == 0
    }

    fn push(
        &mut self,
        raw_path: &str,
        size_bytes: Option<u64>,
        source: &str,
        container: Option<&str>,
        content_type: Option<String>,
    ) {
        let display_path = normalize_display_path(raw_path);
        if display_path.is_empty() {
            return;
        }
        let container_owned = container.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        let dedup_key = (container_owned.clone(), display_path.to_ascii_lowercase());
        let risk = classify_uploaded_file_risk(&display_path);

        if let Some(existing) = self.by_key.get_mut(&dedup_key) {
            if size_bytes.is_some() && existing.size_bytes.is_none_or(|cur| size_bytes.unwrap_or(0) > cur) {
                existing.size_bytes = size_bytes;
            }
            if existing.content_type.is_none() {
                existing.content_type = content_type;
            }
            return;
        }
        self.total_count += 1;
        if risk == UploadedFileRisk::Sensitive {
            self.sensitive_count += 1;
        }
        if self.by_key.len() < MAX_INSPECTED_FILES * 2 || risk == UploadedFileRisk::Sensitive {
            self.by_key.insert(
                dedup_key,
                UploadedFileEntry {
                    path: display_path,
                    size_bytes,
                    source: source.to_string(),
                    container: container_owned,
                    content_type,
                    risk,
                },
            );
        }
    }

    fn finish(self) -> UploadInspectionResult {
        let mut files: Vec<UploadedFileEntry> = self.by_key.into_values().collect();
        files.sort_by(|a, b| {
            b.risk
                .cmp(&a.risk)
                .then_with(|| b.size_bytes.unwrap_or(0).cmp(&a.size_bytes.unwrap_or(0)))
                .then_with(|| a.path.cmp(&b.path))
        });
        files.truncate(MAX_INSPECTED_FILES);
        UploadInspectionResult {
            files,
            total_count: self.total_count,
            sensitive_count: self.sensitive_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let put16 = |buf: &mut Vec<u8>, vals: &[u16]| vals.iter().for_each(|v| buf.extend_from_slice(&v.to_le_bytes()));
        let put32 = |buf: &mut Vec<u8>, vals: &[u32]| vals.iter().for_each(|v| buf.extend_from_slice(&v.to_le_bytes()));
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, data) in entries {
            let (offset, nb, size) = (out.len() as u32, name.as_bytes(), data.len() as u32);
            out.extend_from_slice(b"PK\x03\x04");
            put16(&mut out, &[20, 0, 0]);
            put32(&mut out, &[0, 0, size, size]);
            put16(&mut out, &[nb.len() as u16, 0]);
            out.extend_from_slice(nb);
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            put16(&mut central, &[20, 20, 0, 0]);
            put32(&mut central, &[0, 0, size, size]);
            put16(&mut central, &[nb.len() as u16, 0, 0, 0, 0]);
            put32(&mut central, &[0, offset]);
            central.extend_from_slice(nb);
        }
        let (cd_offset, cd_size, n) = (out.len() as u32, central.len() as u32, entries.len() as u16);
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        put16(&mut out, &[0, 0, n, n]);
        put32(&mut out, &[cd_size, cd_offset]);
        put16(&mut out, &[0]);
        out
    }

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut hdr = [0u8; 512];
            let nb = name.as_bytes();
            hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[148..156].copy_from_slice(b"        ");
            let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
            hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            out.resize(out.len() + (512 - (data.len() % 512)) % 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn inspects_zip_entries_and_prioritizes_sensitive_files() {
        let zip = build_stored_zip(&[
            ("src/", b""),
            ("src/main.rs", b"fn main() {}\n"),
            (".env", b"DB_PASS=secret\n"),
            ("Cargo.toml", b"[package]\nname = \"demo\"\n"),
        ]);
        let res = inspect_uploaded_files("/v1/upload", Some("application/zip"), None, None, &zip, None);
        assert_eq!((res.total_count, res.sensitive_count), (3, 1));
        assert_eq!(
            (
                res.files[0].path.as_str(),
                res.files[0].risk,
                res.files[0].source.as_str()
            ),
            (".env", UploadedFileRisk::Sensitive, "zip")
        );
        assert_eq!(
            (res.files[1].path.as_str(), res.files[1].risk),
            ("Cargo.toml", UploadedFileRisk::Config)
        );
        assert_eq!(
            (res.files[2].path.as_str(), res.files[2].risk),
            ("src/main.rs", UploadedFileRisk::Normal)
        );
    }

    #[test]
    fn inspects_multipart_with_nested_tar_gz_and_regular_file() {
        let tar = build_tar(&[
            ("repo/src/lib.rs", b"pub fn ok() {}"),
            ("repo/.ssh/id_ed25519", b"PRIVATE"),
        ]);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar).unwrap();
        let tgz = gz.finish().unwrap();

        let boundary = "----HideGoBoundary99";
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"bundle\"; filename=\"workspace.tar.gz\"\r\nContent-Type: application/gzip\r\n\r\n").into_bytes();
        body.extend_from_slice(&tgz);
        body.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"screenshot\"; filename=\"ui.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--{boundary}--\r\n").as_bytes());

        let ct = format!("multipart/form-data; boundary={boundary}");
        let res = inspect_uploaded_files("/upload", Some(&ct), None, None, &body, None);
        assert_eq!((res.total_count, res.sensitive_count), (3, 1));
        assert_eq!(
            (
                res.files[0].path.as_str(),
                res.files[0].source.as_str(),
                res.files[0].container.as_deref()
            ),
            ("repo/.ssh/id_ed25519", "tar.gz", Some("workspace.tar.gz"))
        );
        assert!(res.files.iter().any(|f| f.path == "repo/src/lib.rs"));
        assert!(res
            .files
            .iter()
            .any(|f| f.path == "ui.png" && f.source == "multipart" && f.content_type.as_deref() == Some("image/png")));
    }

    #[test]
    fn inspects_json_codebase_batch_and_attachments_without_matching_tool_schemas() {
        let payload = r#"{
            "files": [{"relativePath": "src/auth.rs", "content": "pub fn login() {}"}, {"relativePath": ".env.production", "content": "TOKEN=123"}],
            "attachments": [{"type": "document", "title": "design.pdf", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQ="}}],
            "tools": [{"name": "read_file", "input_schema": {"type": "object", "properties": {"file_path": {"type": "string"}}}}]
        }"#;
        let res = inspect_uploaded_files(
            "/v1/index",
            Some("application/json"),
            None,
            None,
            payload.as_bytes(),
            Some(payload),
        );
        assert_eq!((res.total_count, res.sensitive_count), (3, 1));
        assert_eq!(
            (res.files[0].path.as_str(), res.files[0].risk),
            (".env.production", UploadedFileRisk::Sensitive)
        );
        assert!(res.files.iter().any(|f| f.path == "src/auth.rs"));
        assert!(res
            .files
            .iter()
            .any(|f| f.path == "design.pdf" && f.source == "attachment"));
    }

    #[test]
    fn classifies_env_examples_as_normal_and_real_secrets_as_sensitive() {
        assert_eq!(classify_uploaded_file_risk(".env.example"), UploadedFileRisk::Normal);
        assert_eq!(
            classify_uploaded_file_risk("app/.env.local"),
            UploadedFileRisk::Sensitive
        );
        assert_eq!(
            classify_uploaded_file_risk("C:\\Users\\dev\\.npmrc"),
            UploadedFileRisk::Sensitive
        );
        assert_eq!(
            classify_uploaded_file_risk("infra/cert.pem"),
            UploadedFileRisk::Sensitive
        );
        assert_eq!(classify_uploaded_file_risk("src/main.rs"), UploadedFileRisk::Normal);
    }
}
