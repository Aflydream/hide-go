use crate::config::{FindingKind, HideConfig, LeakFinding};
use crate::protocol::{
    is_api_schema_container_key, is_content_entry_key, is_opaque_block, is_structural_key, is_tool_call_object,
};
use crate::scanner::{
    decode_inline_unicode, is_non_secret_quoted_literal, is_numeric_metadata_key, is_placeholder_token,
    is_sensitive_secret_key, resolve_overlaps, scan_spans_with_scanner, source_span, CompiledScanner, Span,
};
use crate::vault::{
    is_bare_ident_token, is_word_char, mask_preview, reserialize_like, Matcher, PrivacyVault, MAX_JSON_DEPTH,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub struct DesensitizeResult {
    pub transformed_payload: String,
    pub findings: Vec<LeakFinding>,
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const LOWER_ALNUM: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const UPPER_ALNUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";

const HOST_ROLES: &[&str] = &[
    "api", "core", "edge", "auth", "sync", "data", "mesh", "node", "gw", "app", "ops", "svc",
];
const FIRST_NAMES: &[&str] = &[
    "alex", "sam", "jordan", "taylor", "morgan", "casey", "riley", "quinn", "avery", "drew", "cameron", "devon",
];
const MAIL_DOMAINS: &[&str] = &["mail", "work", "dev", "team", "box", "org"];

struct DesensitizeCtx<'a> {
    raw_payload: &'a str,
    config: &'a HideConfig,
    scanner: &'a CompiledScanner,
    vault: &'a PrivacyVault,
    scope: Option<&'a str>,
    matcher: Option<Arc<Matcher>>,
    findings: &'a mut Vec<LeakFinding>,
    mutated: bool,
}

impl<'a> DesensitizeCtx<'a> {
    fn current_matcher(&mut self) -> Arc<Matcher> {
        if let Some(m) = &self.matcher {
            return m.clone();
        }
        let fresh = self.vault.matcher_for_scope(self.scope);
        self.matcher = Some(fresh.clone());
        fresh
    }

    fn invalidate_matcher(&mut self) {
        self.matcher = None;
    }
}

#[inline]
fn overlaps_sorted(ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    if ranges.is_empty() {
        return false;
    }
    let idx = ranges.partition_point(|&(a, _)| a < end);
    idx > 0 && ranges[idx - 1].1 > start
}

/// Format-preserving bidirectional semantic desensitizer.
///
/// JSON payloads are walked structurally (protocol identifiers, signed reasoning and binary
/// attachments are left untouched). Every string is rewritten in a single pass over the
/// detected spans, so replacement tokens are never re-scanned and every emitted token is
/// placed where the restorer's boundary rules will find it again.
pub struct SemanticDesensitizer;

impl SemanticDesensitizer {
    pub fn process(payload: &str, config: &HideConfig, vault: &PrivacyVault) -> DesensitizeResult {
        Self::process_with_scope(payload, config, vault, None)
    }

    /// Scope-aware desensitization so each vendor/upstream scope uses isolated
    /// placeholder namespaces and cannot cross-resolve tokens or reflect stored secrets.
    pub fn process_with_scope(
        payload: &str,
        config: &HideConfig,
        vault: &PrivacyVault,
        scope: Option<&str>,
    ) -> DesensitizeResult {
        let mut findings = Vec::new();
        let scanner = CompiledScanner::for_config(config);
        let mut dctx = DesensitizeCtx {
            raw_payload: payload,
            config,
            scanner: &scanner,
            vault,
            scope,
            matcher: None,
            findings: &mut findings,
            mutated: false,
        };
        let trimmed = payload.trim();
        if trimmed.starts_with(['{', '[', '"']) {
            if let Ok(mut json_val) = serde_json::from_str::<Value>(trimmed) {
                Self::desensitize_json_value_depth(&mut json_val, &mut dctx, 0, false);
                let transformed_payload = if dctx.mutated || !findings.is_empty() {
                    reserialize_like(trimmed, &json_val)
                } else {
                    payload.to_string()
                };
                return DesensitizeResult {
                    transformed_payload,
                    findings,
                };
            }
        }
        let transformed = Self::desensitize_text_ctx(payload, &mut dctx);
        DesensitizeResult {
            transformed_payload: transformed,
            findings,
        }
    }

    fn desensitize_json_value_depth(
        val: &mut Value,
        dctx: &mut DesensitizeCtx<'_>,
        depth: usize,
        in_user_content: bool,
    ) {
        if depth >= MAX_JSON_DEPTH {
            if let Value::String(s) = val {
                let next = Self::desensitize_text_ctx(s, dctx);
                if next != *s {
                    dctx.mutated = true;
                    *s = next;
                }
            }
            return;
        }
        match val {
            Value::Object(map) => {
                if is_opaque_block(map) {
                    // Signed thinking echoed back by the harness was restored on the way in;
                    // reseal it so it matches its signature again.
                    if map.get("type").and_then(Value::as_str) == Some("thinking") {
                        if let Some(Value::String(t)) = map.get_mut("thinking") {
                            let matcher = dctx.current_matcher();
                            let resealed = matcher.reseal(t);
                            if resealed != *t {
                                dctx.mutated = true;
                                *t = resealed;
                            }
                        }
                    } else if map.get("thought").and_then(Value::as_bool) == Some(true)
                        && (map.contains_key("thoughtSignature") || map.contains_key("thought_signature"))
                    {
                        if let Some(Value::String(t)) = map.get_mut("text") {
                            let matcher = dctx.current_matcher();
                            let resealed = matcher.reseal(t);
                            if resealed != *t {
                                dctx.mutated = true;
                                *t = resealed;
                            }
                        }
                    }
                    return;
                }
                let tool_call = is_tool_call_object(map);
                let protect_secrets = dctx.config.protect_secrets_and_keys;
                for (orig_key, mut value) in std::mem::take(map) {
                    let is_legacy_function_call_invocation = orig_key == "function_call"
                        && value
                            .as_object()
                            .is_some_and(|o| o.contains_key("arguments") || o.contains_key("args"));
                    if (!in_user_content
                        && is_api_schema_container_key(&orig_key)
                        && !is_legacy_function_call_invocation)
                        || (is_structural_key(&orig_key) && value.is_string())
                        || (tool_call && orig_key == "name" && value.is_string())
                    {
                        map.insert(orig_key, value);
                        continue;
                    }
                    let sensitive_field = protect_secrets && is_sensitive_secret_key(&orig_key);
                    let child_in_content = in_user_content || is_content_entry_key(&orig_key);
                    let new_key = Self::desensitize_text_ctx(&orig_key, dctx);
                    if new_key != orig_key {
                        dctx.mutated = true;
                    }
                    let mut key = new_key;
                    let secret = match &value {
                        Value::String(raw)
                            if sensitive_field
                                && !raw.trim().is_empty()
                                && !is_placeholder_token(raw)
                                && !is_non_secret_quoted_literal(raw)
                                && !dctx.vault.contains_token_in_scope(raw, dctx.scope)
                                && (!orig_key.eq_ignore_ascii_case("token") || raw.trim().len() >= 6) =>
                        {
                            Some(raw.clone())
                        }
                        Value::Number(_) if sensitive_field && !is_numeric_metadata_key(&orig_key) => {
                            Some(value.to_string())
                        }
                        _ => None,
                    };
                    if let Some(raw) = secret {
                        let token = Self::register_finding_token(
                            FindingKind::EnvSecret,
                            "Environment / Config Secret",
                            &raw,
                            "high",
                            1,
                            Some(&value),
                            dctx,
                        );
                        dctx.mutated = true;
                        value = Value::String(token);
                    } else {
                        Self::desensitize_json_value_depth(&mut value, dctx, depth + 1, child_in_content);
                    }
                    if map.contains_key(&key) {
                        let base = key.clone();
                        let mut suffix = 2usize;
                        while map.contains_key(&key) {
                            key = format!("{base}_{suffix}");
                            suffix += 1;
                        }
                    }
                    map.insert(key, value);
                }
            }
            Value::Array(arr) => arr
                .iter_mut()
                .for_each(|item| Self::desensitize_json_value_depth(item, dctx, depth + 1, in_user_content)),
            Value::String(s) => {
                let st = s.trim();
                if st.starts_with(['{', '[']) && depth + 1 < MAX_JSON_DEPTH {
                    if let Ok(mut inner) = serde_json::from_str::<Value>(st) {
                        let prev_mutated = dctx.mutated;
                        dctx.mutated = false;
                        Self::desensitize_json_value_depth(&mut inner, dctx, depth + 1, true);
                        let inner_mutated = dctx.mutated;
                        dctx.mutated = prev_mutated || inner_mutated;
                        if inner_mutated {
                            *s = reserialize_like(st, &inner);
                        }
                        return;
                    }
                }
                let next = Self::desensitize_text_ctx(s, dctx);
                if next != *s {
                    dctx.mutated = true;
                    *s = next;
                }
            }
            _ => {}
        }
    }

    fn desensitize_text_ctx(text: &str, dctx: &mut DesensitizeCtx<'_>) -> String {
        if text.len() < 3 && dctx.scanner.custom_rules.is_empty() {
            return text.to_string();
        }
        // Detect on the `\uXXXX`-decoded view, but rewrite the untouched source text.
        let decoded = decode_inline_unicode(text);
        let mut spans: Vec<Span> = match &decoded {
            Some(d) => scan_spans_with_scanner(&d.text, dctx.config, dctx.scanner)
                .into_iter()
                .map(|mut s| {
                    (s.start, s.end) = source_span(d, s.start, s.end, text);
                    s
                })
                .collect(),
            None => scan_spans_with_scanner(text, dctx.config, dctx.scanner),
        };
        let matcher = dctx.current_matcher();
        let has_remask = dctx.config.protect_secrets_and_keys && matcher.has_remaskable_secrets();
        if spans.is_empty() && !has_remask {
            return text.to_string();
        }
        let existing = matcher.token_ranges(text);
        drop(matcher);
        let (after_regex, did_replace_spans) = if spans.is_empty() {
            (text.to_string(), false)
        } else {
            spans.retain(|s| !overlaps_sorted(&existing, s.start, s.end));
            for span in &mut spans {
                Self::extend_to_token_boundary(text, span, dctx.config, dctx.scanner);
            }
            spans.retain(|s| !overlaps_sorted(&existing, s.start, s.end));

            let mut out = String::with_capacity(text.len());
            let mut last = 0;
            let mut replaced_any = false;
            for span in resolve_overlaps(spans) {
                let raw = &text[span.start..span.end];
                if raw.len() < 3 {
                    continue;
                }
                let token = Self::register_finding_token(span.kind, &span.label, raw, &span.severity, 1, None, dctx);
                out.push_str(&text[last..span.start]);
                out.push_str(&token);
                last = span.end;
                replaced_any = true;
            }
            out.push_str(&text[last..]);
            (out, replaced_any)
        };

        let matcher = dctx.current_matcher();
        if !dctx.config.protect_secrets_and_keys || !matcher.has_remaskable_secrets() {
            if did_replace_spans {
                dctx.mutated = true;
            }
            return after_regex;
        }
        let remask_existing = if did_replace_spans {
            matcher.token_ranges(&after_regex)
        } else {
            existing
        };
        let (remasked, remask_hits) = matcher.remask_secrets(&after_regex, &remask_existing);
        if did_replace_spans || !remask_hits.is_empty() {
            dctx.mutated = true;
        }
        for (raw_secret, token, count) in remask_hits {
            Self::record_finding(
                dctx.findings,
                FindingKind::EnvSecret,
                "Previously Seen Scope Secret",
                &raw_secret,
                &token,
                "high",
                count,
            );
        }
        remasked
    }

    fn record_finding(
        findings: &mut Vec<LeakFinding>,
        kind: FindingKind,
        label: &str,
        raw_val: &str,
        replacement_token: &str,
        severity: &str,
        occurrences: usize,
    ) {
        if let Some(existing) = findings.iter_mut().find(|f| f.replacement_token == replacement_token) {
            existing.count += occurrences;
        } else {
            findings.push(LeakFinding {
                kind,
                label: label.to_string(),
                original_preview: mask_preview(raw_val),
                replacement_token: replacement_token.to_string(),
                severity: severity.to_string(),
                count: occurrences,
            });
        }
    }

    /// A match glued to identifier characters (`ProjectTitanConfig`) would produce a token the
    /// restorer refuses to match. Mask the whole enclosing identifier instead.
    fn extend_to_token_boundary(text: &str, span: &mut Span, config: &HideConfig, scanner: &CompiledScanner) {
        let raw = &text[span.start..span.end];
        let sample = Self::format_token(span.kind, raw, &[0u8; 32], config, Some(scanner));
        if !is_bare_ident_token(&sample) {
            return;
        }
        while let Some(ch) = text[..span.start].chars().next_back().filter(|&c| is_word_char(c)) {
            span.start -= ch.len_utf8();
        }
        while let Some(ch) = text[span.end..].chars().next().filter(|&c| is_word_char(c)) {
            span.end += ch.len_utf8();
        }
    }

    fn register_finding_token(
        kind: FindingKind,
        label: &str,
        raw_val: &str,
        severity: &str,
        occurrences: usize,
        json_value: Option<&Value>,
        dctx: &mut DesensitizeCtx<'_>,
    ) -> String {
        let category_key = format!("{:?}", kind);
        let domain = format!("sem:{kind:?}");
        let vault = dctx.vault;
        let config = dctx.config;
        let scanner = dctx.scanner;
        let scope = dctx.scope;
        let raw_payload = dctx.raw_payload;

        let generator = |attempt: usize| -> String {
            // Skip any candidate that already appears verbatim in the inbound payload.
            for sub in 0..8usize {
                let effective_attempt = attempt.saturating_mul(8).saturating_add(sub);
                let digest = vault.keyed_bytes(&domain, scope, &config.project_salt, raw_val, effective_attempt);
                let token = Self::format_token(kind, raw_val, &digest, config, Some(scanner));
                if !raw_payload.contains(token.as_str()) {
                    return token;
                }
            }
            let digest = vault.keyed_bytes("sem:fallback", scope, &config.project_salt, raw_val, attempt + 1024);
            format!("tok_{}", encode_from_digest(&digest, 24, BASE62, b"fb"))
        };

        let (replacement_token, inserted_new) = match json_value {
            Some(value) => vault.get_or_insert_json_value_scoped_unique(scope, value, &category_key, generator),
            None => vault.get_or_insert_scoped_unique(scope, raw_val, &category_key, generator),
        };
        let mut alias_inserted = false;
        if kind == FindingKind::ProjectPath {
            alias_inserted =
                register_windows_path_restore_aliases(vault, scope, raw_val, &replacement_token, &category_key);
        } else if matches!(kind, FindingKind::InternalDomain | FindingKind::EmailOrPii) {
            alias_inserted =
                register_non_secret_case_aliases(vault, scope, kind, raw_val, &replacement_token, &category_key);
        }
        if inserted_new || alias_inserted {
            dctx.invalidate_matcher();
        }

        Self::record_finding(
            dctx.findings,
            kind,
            label,
            raw_val,
            &replacement_token,
            severity,
            occurrences,
        );
        replacement_token
    }

    /// Generate a deterministic format-preserving preview placeholder using unkeyed SHA-256
    /// over `project_salt` and `raw_val` (runtime gateway tokens use `PrivacyVault::keyed_bytes`).
    pub fn generate_semantic_token(kind: FindingKind, raw_val: &str, idx: usize, config: &HideConfig) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"hide-go-preview:");
        hasher.update(config.project_salt.as_bytes());
        hasher.update(b":");
        hasher.update(raw_val.as_bytes());
        hasher.update(idx.to_le_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        Self::format_token(kind, raw_val, &digest, config, None)
    }

    fn format_token(
        kind: FindingKind,
        raw_val: &str,
        digest: &[u8; 32],
        config: &HideConfig,
        scanner: Option<&CompiledScanner>,
    ) -> String {
        match kind {
            FindingKind::ApiKey => format_api_key_token(raw_val, digest),
            FindingKind::PrivateKey => format!("key_ref_{}", encode_from_digest(digest, 20, BASE62, b"pk")),
            FindingKind::DatabaseUrl => format_database_url_token(raw_val, digest),
            FindingKind::InternalIp => {
                let mut raw_u64 = [0u8; 8];
                raw_u64.copy_from_slice(&digest[..8]);
                benchmark_ip_keyed(u64::from_le_bytes(raw_u64))
            }
            FindingKind::InternalDomain => {
                let role = HOST_ROLES[(digest[0] as usize) % HOST_ROLES.len()];
                let tld = if digest[1] & 1 == 0 { "example" } else { "test" };
                let host_tag = encode_from_digest(digest, 6, LOWER_ALNUM, b"id");
                format!("{role}-{host_tag}.{tld}")
            }
            FindingKind::ProjectPath => {
                let mut dir_tag = encode_from_digest(digest, 8, LOWER_ALNUM, b"pp");
                if !dir_tag.bytes().any(|b| b.is_ascii_digit()) {
                    dir_tag.pop();
                    dir_tag.push((b'0' + (digest[30] % 10)) as char);
                } else if !dir_tag.bytes().any(|b| b.is_ascii_lowercase()) {
                    dir_tag.pop();
                    dir_tag.push((b'a' + (digest[31] % 26)) as char);
                }
                if let Some(drive) = raw_val
                    .chars()
                    .next()
                    .filter(|_| raw_val.as_bytes().get(1) == Some(&b':'))
                {
                    let sep = if raw_val.contains("\\\\") {
                        "\\\\"
                    } else if raw_val.contains('/') {
                        "/"
                    } else {
                        "\\"
                    };
                    format!("{drive}:{sep}work{sep}{dir_tag}")
                } else {
                    format!("/opt/work/{dir_tag}")
                }
            }
            FindingKind::EmailOrPii => format_email_or_pii_token(raw_val, digest),
            FindingKind::GitMetadata => format!("ref_{}", encode_from_digest(digest, 10, LOWER_ALNUM, b"gm")),
            FindingKind::EnvSecret => format!("sec_{}", encode_from_digest(digest, 18, BASE62, b"es")),
            FindingKind::CustomKeyword => {
                if let Some(sc) = scanner {
                    for rule in sc.custom_rules.iter().filter(|r| !r.replacement_hint.trim().is_empty()) {
                        if rule.regex.is_match(raw_val) {
                            let hint = rule.replacement_hint.trim();
                            let tag = encode_from_digest(digest, 8, LOWER_ALNUM, b"ck");
                            if let Some((first_label, rest)) = hint.split_once('.') {
                                return format!("{first_label}-{tag}.{rest}");
                            }
                            return format!("{hint}_{tag}");
                        }
                    }
                } else {
                    for rule in config
                        .custom_rules
                        .iter()
                        .filter(|r| r.enabled && !r.replacement_hint.trim().is_empty())
                    {
                        if crate::scanner::compile_custom_regex(&rule.pattern).is_ok_and(|re| re.is_match(raw_val)) {
                            let hint = rule.replacement_hint.trim();
                            let tag = encode_from_digest(digest, 8, LOWER_ALNUM, b"ck");
                            if let Some((first_label, rest)) = hint.split_once('.') {
                                return format!("{first_label}-{tag}.{rest}");
                            }
                            return format!("{hint}_{tag}");
                        }
                    }
                }
                format!("ref_{}", encode_from_digest(digest, 10, LOWER_ALNUM, b"cr"))
            }
            FindingKind::ProprietaryCodeSymbol => {
                format!("sym_{}", encode_from_digest(digest, 10, LOWER_ALNUM, b"cs"))
            }
        }
    }
}

fn register_windows_path_restore_aliases(
    vault: &PrivacyVault,
    scope: Option<&str>,
    raw_val: &str,
    token: &str,
    category: &str,
) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    if raw_val.len() < 3 || !raw_val.as_bytes()[0].is_ascii_alphabetic() || raw_val.as_bytes()[1] != b':' {
        return false;
    }
    let drive = bytes[0] as char;
    let alt_drive = if drive.is_ascii_uppercase() {
        drive.to_ascii_lowercase()
    } else {
        drive.to_ascii_uppercase()
    };
    let tok_rest = &token[2..];
    let raw_rest = &raw_val[2..];
    let tok_slash = tok_rest.replace("\\\\", "/").replace('\\', "/");
    let raw_slash = raw_rest.replace("\\\\", "/").replace('\\', "/");
    let tok_back = tok_slash.replace('/', "\\");
    let raw_back = raw_slash.replace('/', "\\");
    let tok_dback = tok_slash.replace('/', "\\\\");
    let raw_dback = raw_slash.replace('/', "\\\\");

    let mut inserted = false;
    for d in [drive, alt_drive] {
        for (t_body, r_body) in [
            (&tok_slash, &raw_slash),
            (&tok_back, &raw_back),
            (&tok_dback, &raw_dback),
        ] {
            let alias_tok = format!("{d}:{t_body}");
            if alias_tok == token {
                continue;
            }
            let alias_real = format!("{d}:{r_body}");
            if vault.register_restore_alias_scoped(scope, &alias_tok, &alias_real, category) {
                inserted = true;
            }
        }
    }
    let lower_drive = drive.to_ascii_lowercase();
    let posix_tok = format!("/{lower_drive}{tok_slash}");
    let posix_real = format!("/{lower_drive}{raw_slash}");
    if posix_tok != token && vault.register_restore_alias_scoped(scope, &posix_tok, &posix_real, category) {
        inserted = true;
    }
    inserted
}

/// Register capitalization variants for non-secret domain and email placeholders so sentence-case
/// or uppercase formatting in prose still restores cleanly.
fn register_non_secret_case_aliases(
    vault: &PrivacyVault,
    scope: Option<&str>,
    kind: FindingKind,
    raw_val: &str,
    token: &str,
    category: &str,
) -> bool {
    let mut inserted = false;
    let capitalize_first = |s: &str| -> Option<String> {
        let mut chars = s.chars();
        let first = chars.next()?;
        if !first.is_ascii_lowercase() {
            return None;
        }
        let mut out = String::with_capacity(s.len());
        out.push(first.to_ascii_uppercase());
        out.push_str(chars.as_str());
        Some(out)
    };
    match kind {
        FindingKind::InternalDomain => {
            if let Some(cap) = capitalize_first(token) {
                if vault.register_restore_alias_scoped(scope, &cap, raw_val, category) {
                    inserted = true;
                }
            }
            let upper = token.to_ascii_uppercase();
            if upper != token && vault.register_restore_alias_scoped(scope, &upper, raw_val, category) {
                inserted = true;
            }
        }
        FindingKind::EmailOrPii if token.contains('@') => {
            if let Some(cap) = capitalize_first(token) {
                if vault.register_restore_alias_scoped(scope, &cap, raw_val, category) {
                    inserted = true;
                }
            }
        }
        _ => {}
    }
    inserted
}

const SAFE_URL_QUERY_KEYS: &[&str] = &[
    "sslmode",
    "ssl",
    "tls",
    "charset",
    "encoding",
    "parsetime",
    "loc",
    "timeout",
    "connect_timeout",
    "socket_timeout",
    "read_timeout",
    "write_timeout",
    "statement_timeout",
    "pool_size",
    "max_connections",
    "min_connections",
    "max_pool_size",
    "min_pool_size",
    "max_idle_conns",
    "max_open_conns",
    "retrywrites",
    "retryreads",
    "w",
    "j",
    "readpreference",
    "directconnection",
    "compressors",
    "heartbeat",
    "protocol",
    "db",
    "format",
    "page",
    "limit",
    "offset",
    "sort",
    "order",
    "version",
    "v",
    "retry",
    "retries",
    "mode",
    "type",
    "channel_binding",
    "prefer_simple_protocol",
    "binary_parameters",
    "keepalives",
    "keepalives_idle",
];

const SAFE_HTTP_PATH_SEGMENTS: &[&str] = &[
    "api", "v1", "v2", "v3", "v4", "webhooks", "webhook", "hooks", "hook", "events", "health", "healthz", "ready",
    "readyz", "status", "metrics", "graphql", "rpc", "rest", "auth", "oauth", "oauth2", "token", "callback", "upload",
    "download", "files", "blobs", "objects", "items", "records", "query", "search", "stream", "ws", "sse",
];

fn is_safe_query_scalar(val: &str) -> bool {
    if val.is_empty() || val.len() > 24 {
        return false;
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return false;
    }
    // Reject values that look like IPv4 addresses or high-entropy secrets.
    if val.bytes().filter(|&b| b == b'.').count() == 3 && val.split('.').all(|p| p.parse::<u8>().is_ok()) {
        return false;
    }
    if val.len() >= 16 && crate::classifier::shannon_entropy_bits(val.as_bytes()) >= 3.5 {
        return false;
    }
    true
}

/// Format a synthetic database or authenticated service URL while preserving scheme, credential
/// presence, custom port (or omission for `mongodb+srv`), Redis numeric DB index, generic HTTP
/// route structure, and safe connection query options.
fn format_database_url_token(raw_val: &str, digest: &[u8; 32]) -> String {
    let (scheme, rest) = match raw_val.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("postgres", raw_val),
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    let is_http = matches!(scheme_lower.as_str(), "http" | "https");
    let is_redis = matches!(scheme_lower.as_str(), "redis" | "rediss");

    let (before_frag, has_frag) = match rest.split_once('#') {
        Some((head, _)) => (head, true),
        None => (rest, false),
    };
    let (before_query, query_opt) = match before_frag.split_once('?') {
        Some((head, q)) => (head, Some(q)),
        None => (before_frag, None),
    };
    let (authority, path_opt) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], Some(&before_query[idx..])),
        None => (before_query, None),
    };

    let (userinfo_opt, hostport) = match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };

    let port_opt = if let Some(after_bracket) = hostport.strip_prefix('[') {
        after_bracket
            .split_once("]:")
            .map(|(_, p)| p)
            .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
    } else {
        hostport
            .rsplit_once(':')
            .map(|(_, p)| p)
            .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
    };

    let user_tag = encode_from_digest(digest, 6, LOWER_ALNUM, b"du");
    let pass_tag = encode_from_digest(digest, 14, BASE62, b"dp");
    let host_tag = encode_from_digest(digest, 6, LOWER_ALNUM, b"dh");
    let db_tag = encode_from_digest(digest, 5, LOWER_ALNUM, b"dn");
    let role = HOST_ROLES[(digest[0] as usize) % HOST_ROLES.len()];
    let domain_suffix = if is_http { "service.example" } else { "db.example" };

    let mut out = String::with_capacity(raw_val.len() + 24);
    out.push_str(scheme);
    out.push_str("://");
    if let Some(ui) = userinfo_opt {
        if ui.starts_with(':') {
            out.push(':');
            out.push_str(&pass_tag);
        } else if ui.contains(':') {
            out.push_str("svc_");
            out.push_str(&user_tag);
            out.push(':');
            out.push_str(&pass_tag);
        } else {
            out.push_str("svc_");
            out.push_str(&user_tag);
        }
        out.push('@');
    }
    out.push_str(role);
    out.push('-');
    out.push_str(&host_tag);
    out.push('.');
    out.push_str(domain_suffix);
    if let Some(port) = port_opt {
        out.push(':');
        out.push_str(port);
    }

    if let Some(path) = path_opt {
        if path == "/" {
            out.push('/');
        } else if is_redis {
            let trimmed = path.trim_start_matches('/');
            if !trimmed.is_empty() && trimmed.len() <= 3 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                out.push('/');
                out.push_str(trimmed);
            } else {
                out.push_str("/0");
            }
        } else if is_http {
            for (seg_idx, seg) in path.trim_start_matches('/').split('/').enumerate() {
                out.push('/');
                if seg.is_empty() {
                    continue;
                }
                let lower = seg.to_ascii_lowercase();
                if SAFE_HTTP_PATH_SEGMENTS.contains(&lower.as_str()) {
                    out.push_str(seg);
                } else {
                    let tag_key = [b'p', b's', (seg_idx & 0xFF) as u8];
                    let seg_tag = encode_from_digest(digest, 6, LOWER_ALNUM, &tag_key);
                    out.push_str("seg_");
                    out.push_str(&seg_tag);
                }
            }
        } else {
            out.push_str("/app_");
            out.push_str(&db_tag);
        }
    }

    if let Some(query) = query_opt {
        if !query.is_empty() {
            out.push('?');
            for (q_idx, pair) in query.split('&').enumerate() {
                if q_idx > 0 {
                    out.push('&');
                }
                if let Some((k, v)) = pair.split_once('=') {
                    let k_lower = k.to_ascii_lowercase();
                    let benign_key = !k.is_empty()
                        && k.len() <= 28
                        && k.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
                    if SAFE_URL_QUERY_KEYS.contains(&k_lower.as_str()) && is_safe_query_scalar(v) {
                        out.push_str(k);
                        out.push('=');
                        out.push_str(v);
                    } else {
                        if benign_key {
                            out.push_str(k);
                        } else {
                            out.push_str(&format!("param_{q_idx}"));
                        }
                        out.push_str("=val_");
                        let tag_key = [b'q', b'v', (q_idx & 0xFF) as u8];
                        out.push_str(&encode_from_digest(digest, 8, LOWER_ALNUM, &tag_key));
                    }
                } else {
                    out.push_str(&format!("flag_{q_idx}"));
                }
            }
        }
    }

    if has_frag {
        out.push_str("#ref_");
        out.push_str(&encode_from_digest(digest, 6, LOWER_ALNUM, b"fr"));
    }

    out
}

fn format_email_or_pii_token(raw_val: &str, digest: &[u8; 32]) -> String {
    if raw_val.contains('@') {
        let first = FIRST_NAMES[(digest[0] as usize) % FIRST_NAMES.len()];
        let domain = MAIL_DOMAINS[(digest[1] as usize) % MAIL_DOMAINS.len()];
        let tag6 = encode_from_digest(digest, 6, LOWER_ALNUM, b"em");
        return format!("{first}.{tag6}@{domain}.example");
    }
    if crate::guard_model::is_valid_cn_resident_id(raw_val) {
        // Synthetic non-existent province `99` + valid ISO 7064 Mod 11-2 check digit
        let d3 = encode_from_digest(digest, 3, DIGITS, b"id");
        let prefix = format!("99010119900101{d3}");
        let arr: [u8; 17] = prefix.as_bytes().try_into().expect("17-byte id prefix");
        let check = crate::guard_model::cn_id_check_char(&arr);
        return format!("{prefix}{check}");
    }
    if crate::guard_model::is_valid_luhn_payment_card(raw_val) {
        // Synthetic reserved test BIN (`400000` / `620000`) with exact Luhn check digit,
        // preserving the original separator grouping (` ` or `-`).
        let total_digits = raw_val.bytes().filter(u8::is_ascii_digit).count();
        let bin: &[u8] = if raw_val.trim_start().starts_with('6') {
            &[6, 2, 0, 0, 0, 0]
        } else {
            &[4, 0, 0, 0, 0, 0]
        };
        let mut digits = Vec::with_capacity(total_digits);
        digits.extend_from_slice(bin);
        let fill = total_digits.saturating_sub(bin.len() + 1);
        let fill_str = encode_from_digest(digest, fill, DIGITS, b"cc");
        digits.extend(fill_str.bytes().map(|b| b - b'0'));
        digits.push(crate::guard_model::luhn_check_digit(&digits));
        let mut out = String::with_capacity(raw_val.len());
        let mut di = 0usize;
        for ch in raw_val.chars() {
            if ch.is_ascii_digit() {
                if let Some(&d) = digits.get(di) {
                    out.push((b'0' + d) as char);
                    di += 1;
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    let digit_count = raw_val.bytes().filter(u8::is_ascii_digit).count();
    let only_phone_chars = raw_val
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b' ' | b'(' | b')'));
    if digit_count >= 10 && only_phone_chars {
        let tail6 = encode_from_digest(digest, 6, DIGITS, b"ph");
        if raw_val.starts_with("+86") {
            let sep = if raw_val.contains('-') { '-' } else { ' ' };
            return format!("+86{sep}199{sep}00{}{sep}{}", &tail6[..2], &tail6[2..]);
        }
        if raw_val.starts_with('+') {
            return format!("+1-555-01{}-{}", &tail6[..2], &tail6[2..6]);
        }
        if raw_val.contains('-') {
            return format!("199-00{}-{}", &tail6[..2], &tail6[2..]);
        }
        if raw_val.contains(' ') {
            return format!("199 00{} {}", &tail6[..2], &tail6[2..]);
        }
        return format!("19900{tail6}");
    }
    if !raw_val.is_ascii() {
        let char_count = raw_val.chars().count();
        if char_count <= 4 && raw_val.chars().all(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) {
            const CJK_SURNAMES: &[&str] = &["林", "沈", "苏", "顾", "周", "陆", "许", "程", "宋", "唐", "梁", "谢"];
            const CJK_GIVEN_A: &[&str] = &["清", "知", "明", "言", "景", "安", "思", "予", "文", "柏", "青", "云"];
            const CJK_GIVEN_B: &[&str] = &["远", "行", "轩", "川", "宁", "然", "禾", "舟", "林", "溪", "松", "岚"];
            let s = CJK_SURNAMES[(digest[0] as usize) % CJK_SURNAMES.len()];
            let a = CJK_GIVEN_A[(digest[1] as usize) % CJK_GIVEN_A.len()];
            let b = CJK_GIVEN_B[(digest[2] as usize) % CJK_GIVEN_B.len()];
            return format!("{s}{a}{b}");
        }
        // Physical CJK address
        const CITIES: &[&str] = &["松柏市", "青溪市", "云杉市", "林岚市", "清河市", "南枫市"];
        const DISTRICTS: &[&str] = &["翠微区", "竹影区", "禾风区", "杏林区", "槐安区", "柳岸区"];
        const ROADS: &[&str] = &["林荫路", "清风路", "云杉大道", "松涛街", "溪畔路", "晨光街"];
        let city = CITIES[(digest[0] as usize) % CITIES.len()];
        let dist = DISTRICTS[(digest[1] as usize) % DISTRICTS.len()];
        let road = ROADS[(digest[2] as usize) % ROADS.len()];
        let num = 10 + (digest[3] as usize % 89);
        return format!("{city}{dist}{road}{num}号");
    }
    if raw_val.contains(' ') {
        if raw_val.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            const STREETS: &[&str] = &["Maple", "Cedar", "Birch", "Willow", "Alder", "Spruce"];
            let num = 100 + ((digest[0] as usize * 7 + digest[1] as usize) % 880);
            let st = STREETS[(digest[2] as usize) % STREETS.len()];
            return format!("{num} {st} Ave");
        }
        const LAST_NAMES: &[&str] = &["Reed", "Hayes", "Brooks", "Cole", "Lane", "Shaw", "West", "Grant"];
        let first = FIRST_NAMES[(digest[0] as usize) % FIRST_NAMES.len()];
        let cap_first = format!("{}{}", first[..1].to_ascii_uppercase(), &first[1..]);
        let last = LAST_NAMES[(digest[1] as usize) % LAST_NAMES.len()];
        return format!("{cap_first} {last}");
    }
    format!("acct_{}", encode_from_digest(digest, 8, LOWER_ALNUM, b"ac"))
}

fn format_api_key_token(raw_val: &str, digest: &[u8; 32]) -> String {
    if raw_val.starts_with("sk-ant-") {
        format!("sk-ant-api03-{}", encode_from_digest(digest, 24, BASE62, b"ak"))
    } else if raw_val.starts_with("sk-proj-") {
        format!("sk-proj-{}", encode_from_digest(digest, 24, BASE62, b"ak"))
    } else if raw_val.starts_with("sk_live_") || raw_val.starts_with("sk_test_") {
        format!("sk_test_{}", encode_from_digest(digest, 24, BASE62, b"ak"))
    } else if raw_val.starts_with("rk_live_") || raw_val.starts_with("rk_test_") {
        format!("rk_test_{}", encode_from_digest(digest, 24, BASE62, b"ak"))
    } else if raw_val.starts_with("sk-") {
        format!("sk-{}", encode_from_digest(digest, 28, BASE62, b"ak"))
    } else if raw_val.starts_with("github_pat_") {
        format!(
            "github_pat_{}_{}",
            encode_from_digest(digest, 22, BASE62, b"gp1"),
            encode_from_digest(digest, 24, BASE62, b"gp2")
        )
    } else if raw_val.starts_with("ghp_")
        || raw_val.starts_with("gho_")
        || raw_val.starts_with("ghu_")
        || raw_val.starts_with("ghs_")
        || raw_val.starts_with("ghr_")
    {
        let prefix = &raw_val[..4];
        format!("{prefix}{}", encode_from_digest(digest, 36, BASE62, b"gh"))
    } else if let Some(prefix) = ["glpat-", "glrt-", "glptt-", "gloass-"]
        .into_iter()
        .find(|p| raw_val.starts_with(p))
    {
        format!("{prefix}{}", encode_from_digest(digest, 20, BASE62, b"gl"))
    } else if raw_val.starts_with("AKIA") || raw_val.starts_with("ASIA") {
        format!("AKIA{}", encode_from_digest(digest, 16, UPPER_ALNUM, b"aw"))
    } else if raw_val.starts_with("AIza") {
        format!("AIza{}", encode_from_digest(digest, 35, BASE62, b"gg"))
    } else if raw_val.starts_with("xoxb-")
        || raw_val.starts_with("xoxp-")
        || raw_val.starts_with("xoxa-")
        || raw_val.starts_with("xoxr-")
        || raw_val.starts_with("xoxs-")
    {
        let prefix = &raw_val[..5];
        format!(
            "{prefix}{}-{}-{}",
            encode_from_digest(digest, 10, DIGITS, b"sx1"),
            encode_from_digest(digest, 10, DIGITS, b"sx2"),
            encode_from_digest(digest, 24, BASE62, b"sx3")
        )
    } else if raw_val.starts_with("hf_") {
        format!("hf_{}", encode_from_digest(digest, 30, BASE62, b"hf"))
    } else if raw_val.starts_with("npm_") {
        format!("npm_{}", encode_from_digest(digest, 36, BASE62, b"np"))
    } else if raw_val.starts_with("pypi-") {
        format!("pypi-AgEI{}", encode_from_digest(digest, 36, BASE62, b"py"))
    } else if raw_val.starts_with("gsk_") {
        format!("gsk_{}", encode_from_digest(digest, 24, BASE62, b"gs"))
    } else if raw_val.starts_with("pplx-") {
        format!("pplx-{}", encode_from_digest(digest, 28, BASE62, b"px"))
    } else if raw_val.starts_with("r8_") {
        format!("r8_{}", encode_from_digest(digest, 28, BASE62, b"r8"))
    } else if raw_val.starts_with("SG.") {
        format!(
            "SG.{}.{}",
            encode_from_digest(digest, 16, BASE62, b"sg1"),
            encode_from_digest(digest, 20, BASE62, b"sg2")
        )
    } else if raw_val.starts_with("LTAI") {
        format!("LTAI{}", encode_from_digest(digest, 20, BASE62, b"al"))
    } else if raw_val.starts_with("AKID") {
        format!("AKID{}", encode_from_digest(digest, 32, BASE62, b"tc"))
    } else if raw_val.starts_with("xai-") {
        format!("xai-{}", encode_from_digest(digest, 28, BASE62, b"xa"))
    } else if raw_val.starts_with("ok_live_") {
        format!("ok_test_{}", encode_from_digest(digest, 24, BASE62, b"ok"))
    } else if raw_val.starts_with("eyJ") {
        format_jwt_token(raw_val, digest)
    } else if raw_val.starts_with("https://hooks.slack.com/") {
        format!(
            "https://hooks.slack.com/services/T{}/B{}/{}",
            encode_from_digest(digest, 8, UPPER_ALNUM, b"wh1"),
            encode_from_digest(digest, 8, UPPER_ALNUM, b"wh2"),
            encode_from_digest(digest, 24, BASE62, b"wh3")
        )
    } else if raw_val.starts_with("https://") {
        format!(
            "https://webhook.example/hook/{}",
            encode_from_digest(digest, 24, BASE62, b"wb")
        )
    } else {
        format!("tok_{}", encode_from_digest(digest, 24, BASE62, b"ak"))
    }
}

const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = ((a as u32) << 16) | ((b as u32) << 8) | (c as u32);
        out.push(BASE64URL[((n >> 18) & 0x3F) as usize] as char);
        out.push(BASE64URL[((n >> 12) & 0x3F) as usize] as char);
        out.push(BASE64URL[((n >> 6) & 0x3F) as usize] as char);
        out.push(BASE64URL[(n & 0x3F) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(BASE64URL[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL[((n >> 12) & 0x3F) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(BASE64URL[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL[((n >> 12) & 0x3F) as usize] as char);
            out.push(BASE64URL[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

fn base64url_decode_short(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() > 256 {
        return None;
    }
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0usize;
    while i + 1 < vals.len() {
        let a = vals[i] as u32;
        let b = vals[i + 1] as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        if i + 2 < vals.len() {
            let c = vals[i + 2] as u32;
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
            if i + 3 < vals.len() {
                let d = vals[i + 3] as u32;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
        i += 4;
    }
    Some(out)
}

/// Emit a syntactically valid RFC 7519 JWT with valid base64url JSON header and payload,
/// preserving standard JWA algorithm identifiers (e.g. `RS256`, `ES256`, `HS256`) when present.
fn format_jwt_token(raw_val: &str, digest: &[u8; 32]) -> String {
    let alg = raw_val
        .split('.')
        .next()
        .and_then(base64url_decode_short)
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|v| v.get("alg").and_then(Value::as_str).map(str::to_owned))
        .filter(|a| {
            matches!(
                a.as_str(),
                "HS256"
                    | "HS384"
                    | "HS512"
                    | "RS256"
                    | "RS384"
                    | "RS512"
                    | "ES256"
                    | "ES384"
                    | "ES512"
                    | "PS256"
                    | "PS384"
                    | "PS512"
                    | "EdDSA"
            )
        })
        .unwrap_or_else(|| "HS256".to_string());
    let header_json = format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#);
    let sub_tag = encode_from_digest(digest, 12, LOWER_ALNUM, b"jw1");
    let payload_json = format!(r#"{{"sub":"usr_{sub_tag}"}}"#);
    let sig = encode_from_digest(digest, 43, BASE64URL, b"jw2");
    format!(
        "{}.{}.{}",
        base64url_encode(header_json.as_bytes()),
        base64url_encode(payload_json.as_bytes()),
        sig
    )
}

fn encode_from_digest(digest: &[u8; 32], len: usize, alphabet: &[u8], domain_tag: &[u8]) -> String {
    let mut out = String::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut hasher = Sha256::new();
        hasher.update(digest);
        hasher.update(domain_tag);
        hasher.update(counter.to_le_bytes());
        let block = hasher.finalize();
        for &b in block.as_slice() {
            if out.len() >= len {
                break;
            }
            out.push(alphabet[(b as usize) % alphabet.len()] as char);
        }
        counter += 1;
    }
    out
}

/// Map a keyed 64-bit value onto 198.18.0.0/15 (RFC 2544), skipping .0 and .255 host octets.
fn benchmark_ip_keyed(keyed: u64) -> String {
    let host = (keyed % 254) + 1;
    let third = (keyed >> 8) % 256;
    let second = 18 + ((keyed >> 16) % 2);
    format!("198.{second}.{third}.{host}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(input: &str) -> (String, String) {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let out = SemanticDesensitizer::process(input, &cfg, &vault).transformed_payload;
        let restored = vault.restore_text(&out).0;
        (out, restored)
    }

    #[test]
    fn kebab_case_words_are_not_api_keys() {
        let input = "Rename the crate risk-assessment-engine-v2 please";
        assert_eq!(roundtrip(input), (input.to_string(), input.to_string()));
    }

    #[test]
    fn codename_inside_identifier_masks_whole_identifier_and_restores() {
        let (out, restored) = roundtrip("struct ProjectTitanConfig { retries: u8 }");
        assert!(!out.contains("Titan"), "{out}");
        assert_eq!(restored, "struct ProjectTitanConfig { retries: u8 }");
    }

    #[test]
    fn real_value_in_placeholder_namespace_does_not_merge() {
        let input = "primary=10.200.200.200 backup=10.254.100.2 dr=198.18.0.1";
        let (out, restored) = roundtrip(input);
        assert!(
            !out.contains("10.200.200.200") && !out.contains("10.254.100.2"),
            "{out}"
        );
        assert_eq!(restored, input);
    }

    #[test]
    fn unicode_escapes_outside_matches_are_preserved() {
        let input = "let s = \"\\u0041\"; let k = \"\\u0073k-ant-api03-abcdefghijklmnop1234\";";
        let (out, restored) = roundtrip(input);
        assert!(
            out.contains("\\u0041") && !out.contains("abcdefghijklmnop1234"),
            "{out}"
        );
        assert_eq!(restored, input);
    }

    #[test]
    fn paths_keep_structure_and_new_children_restore() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let input = "cwd: /home/alice/titan\nfiles: /home/alice/titan/src/a.rs C:\\Users\\alice\\titan\\b.rs";
        let out = SemanticDesensitizer::process(input, &cfg, &vault).transformed_payload;
        assert!(
            !out.contains("/home/alice") && !out.contains("C:\\Users\\alice"),
            "{out}"
        );
        assert!(out.contains("/opt/work/") && out.contains("\\work\\"), "{out}");
        let unix_prefix = out
            .lines()
            .next()
            .unwrap()
            .trim_start_matches("cwd: ")
            .trim_end_matches("/titan");
        let reply = format!("Created {unix_prefix}/titan/src/new_module.rs");
        assert_eq!(
            vault.restore_text(&reply).0,
            "Created /home/alice/titan/src/new_module.rs"
        );
    }

    #[test]
    fn thinking_blocks_and_ids_are_byte_exact() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let body = serde_json::json!({"messages": [{"role": "assistant", "content": [
            {"type": "thinking", "thinking": "host 10.0.0.5", "signature": "sig=="},
            {"type": "tool_use", "id": "toolu_10.0.0.5", "name": "Bash", "input": {"command": "ssh 10.0.0.5"}}
        ]}]});
        let out: Value =
            serde_json::from_str(&SemanticDesensitizer::process(&body.to_string(), &cfg, &vault).transformed_payload)
                .unwrap();
        assert_eq!(out["messages"][0]["content"][0], body["messages"][0]["content"][0]);
        assert_eq!(out["messages"][0]["content"][1]["id"], "toolu_10.0.0.5");
        let cmd = out["messages"][0]["content"][1]["input"]["command"].as_str().unwrap();
        assert!(
            cmd.starts_with("ssh 198.18.") || cmd.starts_with("ssh 198.19."),
            "{cmd}"
        );
        assert!(!cmd.contains("10.0.0.5"), "{cmd}");
    }

    #[test]
    fn restored_thinking_is_resealed_to_the_signed_text() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        // Turn 1: the user's IP is masked; the model thinks about the placeholder.
        let masked_ip = SemanticDesensitizer::process("ssh 10.0.0.5", &cfg, &vault)
            .transformed_payload
            .trim_start_matches("ssh ")
            .to_string();
        let signed_thinking = format!("connect to {masked_ip} first");
        // The harness shows (and sends back) the restored thinking.
        let restored = vault.restore_plain_text(&signed_thinking).0;
        assert_eq!(restored, "connect to 10.0.0.5 first");
        let body = serde_json::json!({"messages": [{"role": "assistant", "content": [
            {"type": "thinking", "thinking": restored, "signature": "sig"}]}]});
        let out: Value =
            serde_json::from_str(&SemanticDesensitizer::process(&body.to_string(), &cfg, &vault).transformed_payload)
                .unwrap();
        assert_eq!(out["messages"][0]["content"][0]["thinking"], signed_thinking);
    }

    #[test]
    fn scopes_isolate_placeholders_and_remask_known_secrets() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let secret_payload = serde_json::json!({"client_secret": "very-secret-nonregex-value"}).to_string();
        let masked_a = SemanticDesensitizer::process_with_scope(&secret_payload, &cfg, &vault, Some("vendor-a"))
            .transformed_payload;
        let tok_a: Value = serde_json::from_str(&masked_a).unwrap();
        let placeholder_a = tok_a["client_secret"].as_str().unwrap();

        // Scope B must neither restore Scope A's token nor leave Scope B's own secret exposed later.
        assert_eq!(
            vault
                .matcher_for_scope(Some("vendor-b"))
                .restore(placeholder_a, None, true)
                .0,
            placeholder_a
        );
        let plain_echo = "Oops, my secret is very-secret-nonregex-value";
        let masked_plain =
            SemanticDesensitizer::process_with_scope(plain_echo, &cfg, &vault, Some("vendor-a")).transformed_payload;
        assert!(!masked_plain.contains("very-secret-nonregex-value"), "{masked_plain}");
        assert!(masked_plain.contains(placeholder_a), "{masked_plain}");
    }

    #[test]
    fn deep_json_does_not_overflow_stack() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let mut payload = String::new();
        for _ in 0..110 {
            payload.push_str("{\"a\":");
        }
        payload.push_str("\"10.0.0.1\"");
        for _ in 0..110 {
            payload.push('}');
        }
        let res = SemanticDesensitizer::process(&payload, &cfg, &vault);
        assert!(!res.transformed_payload.is_empty());
    }

    #[test]
    fn prefixed_camel_case_secrets_bcrypt_db_ports_and_remask_findings_work() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let scope = Some("claude-code:api.anthropic.com");

        let json_req = serde_json::json!({
            "stripeWebhookSecret": "whsec_real_secret_value_12345",
            "nextPageToken": "cursor_not_a_secret",
            "maxToken": 4096,
            "token": 42,
            "password": "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
            "db": "mysql://dbadmin:MySqlPass99@10.0.0.12:3306/orders",
            "win_fwd": "C:/Users/alice/my-repo/src/main.rs"
        })
        .to_string();

        let res = SemanticDesensitizer::process_with_scope(&json_req, &cfg, &vault, scope);
        let parsed: Value = serde_json::from_str(&res.transformed_payload).unwrap();
        assert_eq!(parsed["nextPageToken"], "cursor_not_a_secret");
        assert_eq!(parsed["maxToken"], 4096);
        assert_eq!(parsed["token"], 42);
        assert_ne!(parsed["stripeWebhookSecret"], "whsec_real_secret_value_12345");
        assert_ne!(
            parsed["password"],
            "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
        );
        let masked_db = parsed["db"].as_str().unwrap();
        assert!(
            masked_db.starts_with("mysql://") && masked_db.contains(":3306/"),
            "{masked_db}"
        );
        let masked_win = parsed["win_fwd"].as_str().unwrap();
        assert!(masked_win.starts_with("C:/work/") && masked_win.ends_with("/my-repo/src/main.rs"));

        let restored = vault
            .matcher_for_scope(scope)
            .restore_document(&res.transformed_payload, true)
            .0;
        let restored_val: Value = serde_json::from_str(&restored).unwrap();
        assert_eq!(restored_val["stripeWebhookSecret"], "whsec_real_secret_value_12345");
        assert_eq!(
            restored_val["password"],
            "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
        );
        assert_eq!(restored_val["win_fwd"], "C:/Users/alice/my-repo/src/main.rs");

        // Plain-text reappearance records an audit finding and preserves boundary safety
        let followup =
            SemanticDesensitizer::process_with_scope("Repeat whsec_real_secret_value_12345 now", &cfg, &vault, scope);
        assert!(!followup.transformed_payload.contains("whsec_real_secret_value_12345"));
        assert!(!followup.findings.is_empty());
    }

    #[test]
    fn keyed_tokens_isolate_across_vaults_and_roundtrip_cleanly() {
        let cfg = HideConfig::default();
        let join = |a: &str, b: &str| format!("{a}{b}");
        let sample = format!(
            "key={} ghp={} mail=alice@internal-ops.corp db=postgres://admin:RealPass99@10.20.30.40:5432/prod dom=auth.corp.internal path=/home/alice/app",
            join("sk-ant-api03-", "RealSecretValue0123456789"),
            join("ghp_", "0123456789abcdef0123456789abcdef1234"),
        );

        let v1 = PrivacyVault::new();
        let v2 = PrivacyVault::new();
        let out1 = SemanticDesensitizer::process_with_scope(&sample, &cfg, &v1, Some("harness:claude-code"))
            .transformed_payload;
        let out2 = SemanticDesensitizer::process_with_scope(&sample, &cfg, &v2, Some("harness:claude-code"))
            .transformed_payload;
        let out_other_scope =
            SemanticDesensitizer::process_with_scope(&sample, &cfg, &v1, Some("harness:codex")).transformed_payload;

        for marker in [
            "sk-sem-",
            "HIDE_",
            "placeholder",
            "svc-node-",
            "/workspace/user_",
            "dev_member_",
            "RealSecretValue0123456789",
            "RealPass99",
            "alice@internal-ops.corp",
            "10.20.30.40",
        ] {
            assert!(!out1.contains(marker), "found marker {marker} in {out1}");
        }
        assert_ne!(out1, out2, "distinct ephemeral vault keys must produce distinct tokens");
        assert_ne!(out1, out_other_scope, "distinct scopes must produce distinct tokens");

        // Double-pass inside the same vault must be 100% idempotent
        let second = SemanticDesensitizer::process_with_scope(&out1, &cfg, &v1, Some("harness:claude-code"));
        assert!(
            second.findings.is_empty(),
            "unexpected findings on second pass: {:?}",
            second.findings
        );
        assert_eq!(second.transformed_payload, out1);

        // Full roundtrip restoration
        let restored = v1
            .matcher_for_scope(Some("harness:claude-code"))
            .restore(&out1, None, true)
            .0;
        assert_eq!(restored, sample);
    }

    #[test]
    fn untouched_json_stays_byte_identical_and_cloud_code_fields_and_path_aliases_work() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();

        // 1. Clean JSON with non-alphabetical keys stays byte-identical (no key sorting churn)
        let clean = r#"{"z_key":1,"a_key":"hello world"}"#;
        let clean_res = SemanticDesensitizer::process_with_scope(clean, &cfg, &vault, Some("harness:antigravity"));
        assert!(clean_res.findings.is_empty());
        assert_eq!(clean_res.transformed_payload, clean);

        // 2. Cloud Code envelope preserves `project`, `requestId`, `functionCall.name`, and reseals signed thoughts
        vault.insert_explicit("sk-real-key-9876543210", "sk-masked-token-112233", "ApiKey");
        let cc_req = r#"{"project":"my-internal.corp.internal","requestId":"req-123","request":{"contents":[{"role":"model","parts":[{"thought":true,"text":"considering sk-real-key-9876543210","thoughtSignature":"sig-xyz"},{"functionCall":{"name":"write_file","args":{"path":"E:\\Aflydream\\1AI\\hidegoqo\\src\\main.rs"}}}]}]}}"#;
        let cc_res = SemanticDesensitizer::process_with_scope(cc_req, &cfg, &vault, None);
        let parsed: Value = serde_json::from_str(&cc_res.transformed_payload).unwrap();
        assert_eq!(parsed["project"], "my-internal.corp.internal");
        assert_eq!(parsed["requestId"], "req-123");
        assert_eq!(
            parsed["request"]["contents"][0]["parts"][0]["text"],
            "considering sk-masked-token-112233"
        );
        assert_eq!(
            parsed["request"]["contents"][0]["parts"][1]["functionCall"]["name"],
            "write_file"
        );
        let masked_path = parsed["request"]["contents"][0]["parts"][1]["functionCall"]["args"]["path"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!masked_path.contains("Aflydream"), "masked_path={masked_path}");

        // 3. Restoring Windows path works across `/` and lowercase drive letter variants!
        let slash_variant = masked_path.replace('\\', "/").replacen("E:", "e:", 1);
        let m = vault.matcher();
        assert_eq!(
            m.restore(&slash_variant, None, true).0,
            "e:/Aflydream/1AI/hidegoqo/src/main.rs"
        );

        // 4. Generated `work/<tag>` placeholder is recognized even in a fresh vault (no double-masking)
        let fresh_vault = PrivacyVault::new();
        let rescan = SemanticDesensitizer::process_with_scope(&masked_path, &cfg, &fresh_vault, None);
        assert!(
            rescan.findings.is_empty(),
            "placeholder path must not double-mask: {:?}",
            rescan.findings
        );
    }

    #[test]
    fn protect_secrets_and_keys_false_skips_remasking_vaulted_secrets() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-real-key-9876543210", "sk-masked-token-112233", "ApiKey");

        let mut cfg = HideConfig::default();
        cfg.protect_secrets_and_keys = false;
        let payload = r#"{"text":"secret value sk-real-key-9876543210"}"#;
        let res = SemanticDesensitizer::process_with_scope(payload, &cfg, &vault, None);
        assert_eq!(res.transformed_payload, payload);
        assert!(res.findings.is_empty());
    }

    #[test]
    fn database_url_and_jwt_placeholders_preserve_structure_and_roundtrip() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();

        // 1. Postgres URL preserves custom port and safe query options while masking credentials/host/db/token
        let pg = "postgres://admin:S3cr3tPass@10.0.1.5:5433/orders?sslmode=require&pool_size=20&token=rawTok99";
        let pg_out = SemanticDesensitizer::process(pg, &cfg, &vault).transformed_payload;
        assert!(pg_out.starts_with("postgres://svc_"), "{pg_out}");
        assert!(pg_out.contains(".db.example:5433/app_"), "{pg_out}");
        assert!(pg_out.contains("sslmode=require&pool_size=20&token=val_"), "{pg_out}");
        assert!(
            !pg_out.contains("admin")
                && !pg_out.contains("S3cr3tPass")
                && !pg_out.contains("orders")
                && !pg_out.contains("rawTok99")
        );
        assert_eq!(vault.restore_text(&pg_out).0, pg);

        // 2. mongodb+srv omits port (explicit ports are invalid for SRV) and keeps driver options
        let mongo = "mongodb+srv://dbuser:DbPass99@cluster0.corp.internal/billing?retryWrites=true&w=majority";
        let mongo_out = SemanticDesensitizer::process(mongo, &cfg, &vault).transformed_payload;
        assert!(mongo_out.starts_with("mongodb+srv://svc_"), "{mongo_out}");
        assert!(mongo_out.contains(".db.example/app_"), "{mongo_out}");
        assert!(!mongo_out.contains(":27017"), "{mongo_out}");
        assert!(mongo_out.contains("?retryWrites=true&w=majority"), "{mongo_out}");
        assert_eq!(vault.restore_text(&mongo_out).0, mongo);

        // 3. Credential-less Redis URL keeps numeric DB index without inventing fake userinfo
        let redis = "redis://10.0.0.5:6379/2";
        let redis_out = SemanticDesensitizer::process(redis, &cfg, &vault).transformed_payload;
        assert!(!redis_out.contains('@'), "{redis_out}");
        assert!(redis_out.ends_with(".db.example:6379/2"), "{redis_out}");
        assert_eq!(vault.restore_text(&redis_out).0, redis);

        // 4. Authenticated HTTPS URL keeps port, generic route segments, and safe query flags while masking proprietary path segments
        let http =
            "https://deploy_bot:SecretPass99@git.corp.internal:8443/api/v2/webhooks/acme-secret?retry=3&key=rawkey123";
        let http_out = SemanticDesensitizer::process(http, &cfg, &vault).transformed_payload;
        assert!(
            http_out.contains(".service.example:8443/api/v2/webhooks/seg_"),
            "{http_out}"
        );
        assert!(http_out.contains("?retry=3&key=val_"), "{http_out}");
        assert!(!http_out.contains("acme-secret") && !http_out.contains("rawkey123"));
        assert_eq!(vault.restore_text(&http_out).0, http);

        // 5. JWT placeholder emits valid base64url JSON header (preserving alg) and payload
        let jwt = format!(
            "{}.{}.{}",
            base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            base64url_encode(br#"{"sub":"alice@corp.io","org":"acme"}"#),
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        let jwt_out = SemanticDesensitizer::process(&jwt, &cfg, &vault).transformed_payload;
        let parts: Vec<&str> = jwt_out.split('.').collect();
        assert_eq!(parts.len(), 3, "{jwt_out}");
        let hdr_json: Value = serde_json::from_slice(&base64url_decode_short(parts[0]).unwrap()).unwrap();
        let pay_json: Value = serde_json::from_slice(&base64url_decode_short(parts[1]).unwrap()).unwrap();
        assert_eq!(hdr_json["alg"], "RS256");
        assert_eq!(hdr_json["typ"], "JWT");
        assert!(pay_json["sub"].as_str().unwrap().starts_with("usr_"));
        assert!(!jwt_out.contains("alice") && !jwt_out.contains("acme"));
        assert_eq!(vault.restore_text(&jwt_out).0, jwt);
    }

    #[test]
    fn non_secret_case_and_posix_path_aliases_restore_without_affecting_reseal() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let input = "host=db.ops.internal email=alice@acme-ops.io path=E:\\Users\\alice\\repo\\main.rs";
        let out = SemanticDesensitizer::process(input, &cfg, &vault).transformed_payload;

        let masked_host = out.split_whitespace().next().unwrap().strip_prefix("host=").unwrap();
        let masked_mail = out.split_whitespace().nth(1).unwrap().strip_prefix("email=").unwrap();
        let masked_path = out.split_whitespace().nth(2).unwrap().strip_prefix("path=").unwrap();

        let cap_host = format!("{}{}", masked_host[..1].to_ascii_uppercase(), &masked_host[1..]);
        let upper_host = masked_host.to_ascii_uppercase();
        let cap_mail = format!("{}{}", masked_mail[..1].to_ascii_uppercase(), &masked_mail[1..]);
        let posix_path = format!("/e{}", masked_path[2..].replace("\\\\", "/").replace('\\', "/"));

        let m = vault.matcher();
        assert_eq!(m.restore(&cap_host, None, true).0, "db.ops.internal");
        assert_eq!(m.restore(&upper_host, None, true).0, "db.ops.internal");
        assert_eq!(m.restore(&cap_mail, None, true).0, "alice@acme-ops.io");
        assert_eq!(m.restore(&posix_path, None, true).0, "/e/Users/alice/repo/main.rs");

        // Reseal must emit the canonical lowercase primary token, never an alias
        assert_eq!(
            m.reseal("connect to db.ops.internal"),
            format!("connect to {masked_host}")
        );
        assert_eq!(m.reseal("notify alice@acme-ops.io"), format!("notify {masked_mail}"));
    }

    #[test]
    fn openkodo_api_key_format_preserving_roundtrip() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let key = ["ok_live_", "9a8b7c6d5e4f3a2b1c0d9e8f"].concat();
        let input = format!("OPENKODO_API_KEY={key}");
        let res = SemanticDesensitizer::process(&input, &cfg, &vault);
        assert!(!res.transformed_payload.contains(&key));
        assert!(
            res.transformed_payload.contains("ok_test_"),
            "{}",
            res.transformed_payload
        );
        assert_eq!(vault.restore_text(&res.transformed_payload).0, input);
    }
}
