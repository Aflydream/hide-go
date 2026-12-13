use crate::config::{FindingKind, HideConfig, LeakFinding};
use crate::protocol::{
    is_api_schema_container_key, is_content_entry_key, is_opaque_block, is_structural_key, is_tool_call_object,
};
use crate::scanner::{
    decode_inline_unicode, is_non_secret_quoted_literal, is_numeric_metadata_key, is_placeholder_token,
    is_sensitive_secret_key, resolve_overlaps, scan_spans_with_scanner, source_span, CompiledScanner, Span,
};
use crate::vault::{
    has_pct_escape, is_bare_ident_token, is_secret_category, is_word_char, make_pct_secret, mask_preview,
    next_char_boundary, overlaps_sorted_range, pct_boundary_ok, pct_matches_slice, reserialize_like,
    shift_and_merge_ranges, BoundaryFlags, Matcher, PrivacyVault, MAX_JSON_DEPTH,
};
use once_cell::sync::Lazy;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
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

struct SessionSecret {
    raw: String,
    token: String,
    flags: BoundaryFlags,
    /// `(canonical_pct, lower_pct, ends_with_esc)`
    pct: Option<(String, String, bool)>,
}

struct DesensitizeCtx<'a> {
    raw_payload: &'a str,
    raw_pair_bits: Option<Box<[u64; 1024]>>,
    config: &'a HideConfig,
    scanner: &'a CompiledScanner,
    vault: &'a PrivacyVault,
    scope: Option<&'a str>,
    initial_matcher: Option<Arc<Matcher>>,
    /// Secrets newly inserted during this request, remasked incrementally via `memmem` without rebuilding automatons.
    session_new_secrets: Vec<SessionSecret>,
    findings: &'a mut Vec<LeakFinding>,
    finding_index: FxHashMap<String, usize>,
    mutated: bool,
}

impl<'a> DesensitizeCtx<'a> {
    fn new(
        raw_payload: &'a str,
        config: &'a HideConfig,
        scanner: &'a CompiledScanner,
        vault: &'a PrivacyVault,
        scope: Option<&'a str>,
        findings: &'a mut Vec<LeakFinding>,
    ) -> Self {
        Self {
            raw_payload,
            raw_pair_bits: None,
            config,
            scanner,
            vault,
            scope,
            initial_matcher: None,
            session_new_secrets: Vec::new(),
            findings,
            finding_index: FxHashMap::default(),
            mutated: false,
        }
    }

    #[inline]
    fn ensure_raw_pair_bits(&mut self) -> Option<&[u64; 1024]> {
        if self.raw_payload.len() < 1024 {
            return None;
        }
        Some(self.raw_pair_bits.get_or_insert_with(|| {
            let mut bits = Box::new([0u64; 1024]);
            for w in self.raw_payload.as_bytes().windows(2) {
                let k = u16::from_le_bytes([w[0], w[1]]) as usize;
                bits[k >> 6] |= 1u64 << (k & 63);
            }
            bits
        }))
    }

    #[inline]
    fn initial_matcher(&mut self) -> Arc<Matcher> {
        self.initial_matcher
            .get_or_insert_with(|| self.vault.matcher_for_scope(self.scope))
            .clone()
    }

    fn note_session_secret(&mut self, raw: &str, token: &str) {
        if raw.len() >= 6
            && !matches!(raw, "true" | "false" | "null")
            && !self.session_new_secrets.iter().any(|s| s.raw == raw)
        {
            let pos = self.session_new_secrets.partition_point(|s| s.raw.len() > raw.len());
            self.session_new_secrets.insert(
                pos,
                SessionSecret {
                    raw: raw.to_string(),
                    token: token.to_string(),
                    flags: BoundaryFlags::of(raw),
                    pct: make_pct_secret(raw).map(|(p, e)| {
                        let lower = p.to_ascii_lowercase();
                        (p, lower, e)
                    }),
                },
            );
        }
    }

    fn record_finding(
        &mut self,
        kind: FindingKind,
        label: &str,
        raw_val: &str,
        replacement_token: &str,
        severity: &str,
        occurrences: usize,
    ) {
        if let Some(&pos) = self.finding_index.get(replacement_token) {
            self.findings[pos].count += occurrences;
        } else {
            self.finding_index
                .insert(replacement_token.to_string(), self.findings.len());
            self.findings.push(LeakFinding {
                kind,
                label: label.to_string(),
                original_preview: mask_preview(raw_val),
                replacement_token: replacement_token.to_string(),
                severity: severity.to_string(),
                count: occurrences,
            });
        }
    }
}

/// Reusable multi-field desensitization session (e.g. across Protobuf string fields) that shares one
/// `CompiledScanner`, one initial `Matcher`, and incremental session secrets with zero mid-request rebuilds.
pub(crate) struct DesensitizeSession<'a> {
    config: &'a HideConfig,
    scanner: Arc<CompiledScanner>,
    vault: &'a PrivacyVault,
    scope: Option<&'a str>,
    initial_matcher: Option<Arc<Matcher>>,
    session_new_secrets: Vec<SessionSecret>,
}

impl<'a> DesensitizeSession<'a> {
    pub(crate) fn new(config: &'a HideConfig, vault: &'a PrivacyVault, scope: Option<&'a str>) -> Self {
        Self {
            config,
            scanner: CompiledScanner::for_config(config),
            vault,
            scope,
            initial_matcher: None,
            session_new_secrets: Vec::new(),
        }
    }

    pub(crate) fn process_text(&mut self, text: &str) -> (String, Vec<LeakFinding>) {
        let trimmed = text.trim();
        let mut findings = Vec::new();
        let mut dctx = DesensitizeCtx {
            raw_payload: text,
            raw_pair_bits: None,
            config: self.config,
            scanner: &self.scanner,
            vault: self.vault,
            scope: self.scope,
            initial_matcher: self.initial_matcher.take(),
            session_new_secrets: std::mem::take(&mut self.session_new_secrets),
            findings: &mut findings,
            finding_index: FxHashMap::default(),
            mutated: false,
        };
        let out = if trimmed.starts_with(['{', '[', '"']) {
            if let Ok(mut json_val) = serde_json::from_str::<Value>(trimmed) {
                SemanticDesensitizer::desensitize_json_value_depth(&mut json_val, &mut dctx, 0, false);
                if dctx.mutated || !dctx.findings.is_empty() {
                    reserialize_like(trimmed, &json_val)
                } else {
                    text.to_string()
                }
            } else {
                SemanticDesensitizer::desensitize_text_ctx(text, &mut dctx).into_owned()
            }
        } else {
            SemanticDesensitizer::desensitize_text_ctx(text, &mut dctx).into_owned()
        };
        self.initial_matcher = dctx.initial_matcher;
        self.session_new_secrets = dctx.session_new_secrets;
        (out, findings)
    }
}

struct LazyRanges<'a> {
    provided: Option<&'a [(usize, usize)]>,
    computed: Option<Vec<(usize, usize)>>,
    matcher: &'a Matcher,
}

impl<'a> LazyRanges<'a> {
    fn get(&mut self, text: &str) -> &[(usize, usize)] {
        self.provided
            .unwrap_or_else(|| self.computed.get_or_insert_with(|| self.matcher.token_ranges(text)))
    }

    fn apply_edits(&mut self, edits: &[(usize, usize, usize)]) {
        let base = self.provided.or(self.computed.as_deref()).unwrap_or(&[]);
        self.computed = Some(shift_and_merge_ranges(base, edits));
        self.provided = None;
    }
}

type SessionReplaceOutcome = (String, usize, Vec<(usize, usize, usize)>);

fn replace_session_matches(
    cur: &str,
    hay: &[u8],
    needle: &[u8],
    tok: &str,
    ranges_ctx: &mut LazyRanges<'_>,
    ok_fn: impl Fn(&str, usize, usize) -> bool,
) -> Option<SessionReplaceOutcome> {
    if needle.len() > hay.len() || memchr::memmem::find(hay, needle).is_none() {
        return None;
    }
    let ranges = ranges_ctx.get(cur);
    let (mut out, mut pos, mut copied, mut hits) = (String::new(), 0usize, 0usize, 0usize);
    let mut edits = Vec::new();
    while let Some(rel) = memchr::memmem::find(&hay[pos..], needle) {
        let (cand, end) = (pos + rel, pos + rel + needle.len());
        if !overlaps_sorted_range(ranges, cand, end) && ok_fn(cur, cand, end) {
            if out.is_empty() {
                out.reserve(cur.len());
            }
            out.push_str(&cur[copied..cand]);
            out.push_str(tok);
            hits += 1;
            edits.push((cand, end, tok.len()));
            pos = end;
            copied = end;
        } else {
            pos = next_char_boundary(cur, cand);
        }
    }
    if hits == 0 {
        return None;
    }
    out.push_str(&cur[copied..]);
    Some((out, hits, edits))
}

fn remask_session_secrets<'t>(
    text: &'t str,
    secrets: &[SessionSecret],
    provided_existing: Option<&[(usize, usize)]>,
    matcher: &Matcher,
) -> (Cow<'t, str>, Vec<(String, String, usize)>) {
    if secrets.is_empty() || text.len() < 6 {
        return (Cow::Borrowed(text), Vec::new());
    }
    let mut cur: Cow<'t, str> = Cow::Borrowed(text);
    let mut stats = Vec::new();
    let mut has_pct = has_pct_escape(cur.as_bytes());
    let mut cur_lower: Option<String> = None;
    let mut ranges_ctx = LazyRanges {
        provided: provided_existing,
        computed: None,
        matcher,
    };
    for s in secrets {
        if let Some((next, hits, edits)) = replace_session_matches(
            cur.as_ref(),
            cur.as_bytes(),
            s.raw.as_bytes(),
            &s.token,
            &mut ranges_ctx,
            |txt, c, _| s.flags.check(txt, c, s.raw.len(), None),
        ) {
            cur = Cow::Owned(next);
            has_pct = has_pct_escape(cur.as_bytes());
            cur_lower = None;
            ranges_ctx.apply_edits(&edits);
            stats.push((s.raw.clone(), s.token.clone(), hits));
        }
        if has_pct {
            if let Some((pct_orig, pct_l, ends_esc)) = &s.pct {
                if pct_l.len() <= cur.len() {
                    let hay_l = cur_lower.get_or_insert_with(|| cur.to_ascii_lowercase());
                    if let Some((next, hits, edits)) = replace_session_matches(
                        cur.as_ref(),
                        hay_l.as_bytes(),
                        pct_l.as_bytes(),
                        &s.token,
                        &mut ranges_ctx,
                        |txt, c, e| {
                            pct_boundary_ok(txt.as_bytes(), c, e, *ends_esc)
                                && pct_matches_slice(&txt.as_bytes()[c..], pct_orig.as_bytes())
                        },
                    ) {
                        cur = Cow::Owned(next);
                        has_pct = has_pct_escape(cur.as_bytes());
                        cur_lower = None;
                        ranges_ctx.apply_edits(&edits);
                        if let Some(e) = stats.iter_mut().find(|e| e.1 == s.token) {
                            e.2 += hits;
                        } else {
                            stats.push((s.raw.clone(), s.token.clone(), hits));
                        }
                    }
                }
            }
        }
    }
    (cur, stats)
}

#[inline]
fn is_plain_lower_ascii_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 20
        && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && !["hf_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "gsk_", "ok_live_"]
            .iter()
            .any(|p| key.starts_with(p))
}

/// Format-preserving bidirectional semantic desensitizer.
pub struct SemanticDesensitizer;

impl SemanticDesensitizer {
    pub fn process(payload: &str, config: &HideConfig, vault: &PrivacyVault) -> DesensitizeResult {
        Self::process_with_scope(payload, config, vault, None)
    }

    pub fn process_with_scope(
        payload: &str,
        config: &HideConfig,
        vault: &PrivacyVault,
        scope: Option<&str>,
    ) -> DesensitizeResult {
        let trimmed = payload.trim();
        if trimmed.starts_with(['{', '[', '"']) {
            if let Ok(mut json_val) = serde_json::from_str::<Value>(trimmed) {
                let (findings, mutated) =
                    Self::process_json_value_in_place(&mut json_val, payload, config, vault, scope);
                let transformed_payload = if mutated || !findings.is_empty() {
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
        let mut findings = Vec::new();
        let scanner = CompiledScanner::for_config(config);
        let mut dctx = DesensitizeCtx::new(payload, config, &scanner, vault, scope, &mut findings);
        let transformed = Self::desensitize_text_ctx(payload, &mut dctx).into_owned();
        DesensitizeResult {
            transformed_payload: transformed,
            findings,
        }
    }

    /// Transform an already-parsed JSON `Value` in place (shared with `AllHideEngine` to avoid double JSON parsing).
    pub(crate) fn process_json_value_in_place(
        json_val: &mut Value,
        raw_payload: &str,
        config: &HideConfig,
        vault: &PrivacyVault,
        scope: Option<&str>,
    ) -> (Vec<LeakFinding>, bool) {
        let mut findings = Vec::new();
        let scanner = CompiledScanner::for_config(config);
        let mut dctx = DesensitizeCtx::new(raw_payload, config, &scanner, vault, scope, &mut findings);
        Self::desensitize_json_value_depth(json_val, &mut dctx, 0, false);
        if dctx.config.protect_secrets_and_keys && !dctx.session_new_secrets.is_empty() {
            let fresh_matcher = vault.matcher_for_scope(scope);
            Self::remask_json_session_secrets(json_val, &mut dctx, &fresh_matcher, 0);
        }
        let mutated = dctx.mutated;
        (findings, mutated)
    }

    fn remask_json_session_secrets(val: &mut Value, dctx: &mut DesensitizeCtx<'_>, matcher: &Matcher, depth: usize) {
        if depth >= MAX_JSON_DEPTH {
            return;
        }
        match val {
            Value::Object(map) => {
                for v in map.values_mut() {
                    Self::remask_json_session_secrets(v, dctx, matcher, depth + 1);
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    Self::remask_json_session_secrets(item, dctx, matcher, depth + 1);
                }
            }
            Value::String(s) => {
                if s.len() < 4 {
                    return;
                }
                let (next, hits) = remask_session_secrets(s.as_str(), &dctx.session_new_secrets, None, matcher);
                if let Cow::Owned(replaced) = next {
                    for (raw, tok, count) in hits {
                        dctx.record_finding(
                            FindingKind::EnvSecret,
                            "Previously Seen Scope Secret",
                            &raw,
                            &tok,
                            "high",
                            count,
                        );
                    }
                    dctx.mutated = true;
                    *s = replaced;
                }
            }
            _ => {}
        }
    }

    fn reseal_field(map: &mut serde_json::Map<String, Value>, field: &str, dctx: &mut DesensitizeCtx<'_>) {
        if let Some(Value::String(t)) = map.get_mut(field) {
            let matcher = if dctx.session_new_secrets.is_empty() {
                dctx.initial_matcher()
            } else {
                dctx.vault.matcher_for_scope(dctx.scope)
            };
            let resealed = matcher.reseal(t);
            if resealed != *t {
                dctx.mutated = true;
                *t = resealed;
            }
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
                if let Cow::Owned(next) = Self::desensitize_text_ctx(s, dctx) {
                    dctx.mutated = true;
                    *s = next;
                }
            }
            return;
        }
        match val {
            Value::Object(map) => {
                if is_opaque_block(map) {
                    if map.get("type").and_then(Value::as_str) == Some("thinking") {
                        Self::reseal_field(map, "thinking", dctx);
                    } else if map.get("thought").and_then(Value::as_bool) == Some(true)
                        && (map.contains_key("thoughtSignature") || map.contains_key("thought_signature"))
                    {
                        Self::reseal_field(map, "text", dctx);
                    }
                    return;
                }
                let tool_call = is_tool_call_object(map);
                let protect_secrets = dctx.config.protect_secrets_and_keys;
                let mut renamed: Vec<(String, String)> = Vec::new();

                for (orig_key, value) in map.iter_mut() {
                    let is_legacy_fn = orig_key == "function_call"
                        && value
                            .as_object()
                            .is_some_and(|o| o.contains_key("arguments") || o.contains_key("args"));
                    if (!in_user_content && is_api_schema_container_key(orig_key) && !is_legacy_fn)
                        || (is_structural_key(orig_key) && value.is_string())
                        || (tool_call && orig_key == "name" && value.is_string())
                    {
                        continue;
                    }
                    let need_key_scan = if is_plain_lower_ascii_key(orig_key) {
                        dctx.scanner.custom_set.as_ref().is_some_and(|s| s.is_match(orig_key))
                            || (protect_secrets
                                && orig_key.len() >= 6
                                && (!dctx.session_new_secrets.is_empty()
                                    || dctx.initial_matcher().has_remaskable_secrets()))
                    } else {
                        true
                    };
                    if need_key_scan {
                        if let Cow::Owned(new_key) = Self::desensitize_text_ctx(orig_key, dctx) {
                            dctx.mutated = true;
                            renamed.push((orig_key.clone(), new_key));
                        }
                    }
                    let sensitive_field = protect_secrets && is_sensitive_secret_key(orig_key);
                    let secret = match &*value {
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
                        Value::Number(_) if sensitive_field && !is_numeric_metadata_key(orig_key) => {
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
                            Some(value),
                            dctx,
                        );
                        dctx.mutated = true;
                        *value = Value::String(token);
                    } else {
                        let child_in_content = in_user_content || is_content_entry_key(orig_key);
                        Self::desensitize_json_value_depth(value, dctx, depth + 1, child_in_content);
                    }
                }
                for (orig_key, mut key) in renamed {
                    if let Some(val) = map.remove(&orig_key) {
                        if map.contains_key(&key) {
                            let base = key.clone();
                            let mut suffix = 2usize;
                            while map.contains_key(&key) {
                                key = format!("{base}_{suffix}");
                                suffix += 1;
                            }
                        }
                        map.insert(key, val);
                    }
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
                if let Cow::Owned(next) = Self::desensitize_text_ctx(s, dctx) {
                    dctx.mutated = true;
                    *s = next;
                }
            }
            _ => {}
        }
    }

    fn desensitize_text_ctx<'t>(text: &'t str, dctx: &mut DesensitizeCtx<'_>) -> Cow<'t, str> {
        if text.len() < 3 && dctx.scanner.custom_rules.is_empty() {
            return Cow::Borrowed(text);
        }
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
        let init_matcher = dctx.initial_matcher();
        let has_init_remask = dctx.config.protect_secrets_and_keys && init_matcher.has_remaskable_secrets();
        let has_session_remask = dctx.config.protect_secrets_and_keys && !dctx.session_new_secrets.is_empty();
        if spans.is_empty() && !has_init_remask && !has_session_remask {
            return Cow::Borrowed(text);
        }

        let (existing_opt, after_regex, did_replace_spans) = if spans.is_empty() {
            (None, Cow::Borrowed(text), false)
        } else {
            let existing = init_matcher.token_ranges(text);
            spans.retain(|s| !overlaps_sorted_range(&existing, s.start, s.end));
            for span in &mut spans {
                Self::extend_to_token_boundary(text, span, dctx.scanner);
            }
            spans.retain(|s| !overlaps_sorted_range(&existing, s.start, s.end));

            let mut out = String::new();
            let mut last = 0;
            let mut replaced_any = false;
            let mut span_edits: Vec<(usize, usize, usize)> = Vec::new();
            for span in resolve_overlaps(spans) {
                let raw = &text[span.start..span.end];
                if raw.len() < 3 {
                    continue;
                }
                let token = Self::register_finding_token(span.kind, &span.label, raw, &span.severity, 1, None, dctx);
                if out.is_empty() {
                    out.reserve(text.len());
                }
                out.push_str(&text[last..span.start]);
                out.push_str(&token);
                span_edits.push((span.start, span.end, token.len()));
                last = span.end;
                replaced_any = true;
            }
            if replaced_any {
                out.push_str(&text[last..]);
                let protected = shift_and_merge_ranges(&existing, &span_edits);
                (Some(protected), Cow::Owned(out), true)
            } else {
                (Some(existing), Cow::Borrowed(text), false)
            }
        };

        if !dctx.config.protect_secrets_and_keys {
            if did_replace_spans {
                dctx.mutated = true;
            }
            return after_regex;
        }
        let has_session_remask = !dctx.session_new_secrets.is_empty();
        if !has_init_remask && !has_session_remask {
            if did_replace_spans {
                dctx.mutated = true;
            }
            return after_regex;
        }
        let remask_existing: Option<&[(usize, usize)]> = existing_opt.as_deref();
        let (mut remasked, mut remask_hits, post_init_ranges) = if has_init_remask {
            let (out, hits, updated_ranges) = init_matcher.remask_secrets_lazy(after_regex.as_ref(), remask_existing);
            let next = match out {
                Cow::Borrowed(_) => after_regex,
                Cow::Owned(s) => Cow::Owned(s),
            };
            (next, hits, updated_ranges)
        } else {
            (after_regex, Vec::new(), None)
        };
        if has_session_remask {
            let s_existing = post_init_ranges.as_deref().or(remask_existing);
            let (s_out, s_hits) =
                remask_session_secrets(remasked.as_ref(), &dctx.session_new_secrets, s_existing, &init_matcher);
            if let Cow::Owned(s) = s_out {
                remasked = Cow::Owned(s);
            }
            remask_hits.extend(s_hits);
        }
        if did_replace_spans || !remask_hits.is_empty() {
            dctx.mutated = true;
        }
        for (raw_secret, token, count) in remask_hits {
            dctx.record_finding(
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

    /// O(1) check whether a span's replacement token will be a bare ASCII identifier, extending
    /// the span to enclosing word boundaries when needed without running SHA-256.
    fn extend_to_token_boundary(text: &str, span: &mut Span, scanner: &CompiledScanner) {
        let raw = &text[span.start..span.end];
        if !kind_produces_bare_ident(span.kind, raw, scanner) {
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
        let category_key = format!("{kind:?}");
        let domain = format!("sem:{kind:?}");
        let _ = dctx.ensure_raw_pair_bits();
        let pair_bits = dctx.raw_pair_bits.as_deref();
        let (vault, config, scanner, scope, raw_payload) =
            (dctx.vault, dctx.config, dctx.scanner, dctx.scope, dctx.raw_payload);
        let raw_bytes = raw_payload.as_bytes();

        let generator = |attempt: usize| -> String {
            for sub in 0..8usize {
                let effective = attempt.saturating_mul(8).saturating_add(sub);
                let digest = vault.keyed_bytes(&domain, scope, &config.project_salt, raw_val, effective);
                let token = Self::format_token(kind, raw_val, &digest, config, Some(scanner));
                let tb = token.as_bytes();
                let definitely_absent = pair_bits.is_some_and(|bits| {
                    tb.windows(2).any(|w| {
                        let k = u16::from_le_bytes([w[0], w[1]]) as usize;
                        (bits[k >> 6] & (1u64 << (k & 63))) == 0
                    })
                });
                if definitely_absent || memchr::memmem::find(raw_bytes, tb).is_none() {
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
        if inserted_new {
            if kind == FindingKind::ProjectPath {
                register_windows_path_restore_aliases(vault, scope, raw_val, &replacement_token, &category_key);
            } else if matches!(kind, FindingKind::InternalDomain | FindingKind::EmailOrPii) {
                register_non_secret_case_aliases(vault, scope, kind, raw_val, &replacement_token, &category_key);
            }
            if is_secret_category(&category_key) && raw_val.len() >= 6 {
                dctx.note_session_secret(raw_val, &replacement_token);
            }
        }

        dctx.record_finding(kind, label, raw_val, &replacement_token, severity, occurrences);
        replacement_token
    }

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
                let raw_u64 = u64::from_le_bytes(digest[..8].try_into().unwrap());
                benchmark_ip_keyed(raw_u64)
            }
            FindingKind::InternalDomain => {
                let role = HOST_ROLES[(digest[0] as usize) % HOST_ROLES.len()];
                let tld = if digest[1] & 1 == 0 { "example" } else { "test" };
                format!("{role}-{}.{tld}", encode_from_digest(digest, 6, LOWER_ALNUM, b"id"))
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
                let matched_hint = if let Some(sc) = scanner {
                    sc.custom_rules
                        .iter()
                        .find(|r| !r.replacement_hint.trim().is_empty() && r.regex.is_match(raw_val))
                        .map(|r| r.replacement_hint.trim())
                } else {
                    config
                        .custom_rules
                        .iter()
                        .find(|r| {
                            r.enabled
                                && !r.replacement_hint.trim().is_empty()
                                && crate::scanner::compile_custom_regex(&r.pattern).is_ok_and(|re| re.is_match(raw_val))
                        })
                        .map(|r| r.replacement_hint.trim())
                };
                if let Some(hint) = matched_hint {
                    let tag = encode_from_digest(digest, 8, LOWER_ALNUM, b"ck");
                    return match hint.split_once('.') {
                        Some((first_label, rest)) => format!("{first_label}-{tag}.{rest}"),
                        None => format!("{hint}_{tag}"),
                    };
                }
                format!("ref_{}", encode_from_digest(digest, 10, LOWER_ALNUM, b"cr"))
            }
            FindingKind::ProprietaryCodeSymbol => {
                format!("sym_{}", encode_from_digest(digest, 10, LOWER_ALNUM, b"cs"))
            }
        }
    }
}

fn kind_produces_bare_ident(kind: FindingKind, raw_val: &str, scanner: &CompiledScanner) -> bool {
    match kind {
        FindingKind::PrivateKey
        | FindingKind::GitMetadata
        | FindingKind::EnvSecret
        | FindingKind::ProprietaryCodeSymbol => true,
        FindingKind::DatabaseUrl | FindingKind::InternalIp | FindingKind::InternalDomain | FindingKind::ProjectPath => {
            false
        }
        FindingKind::ApiKey => {
            !raw_val.starts_with("SG.") && !raw_val.starts_with("eyJ") && !raw_val.starts_with("https://")
        }
        FindingKind::EmailOrPii => {
            !raw_val.contains('@')
                && raw_val.is_ascii()
                && !(raw_val.contains(' ') && raw_val.as_bytes().first().is_some_and(u8::is_ascii_digit))
                && !crate::guard_model::is_valid_cn_resident_id(raw_val)
                && !crate::guard_model::is_valid_luhn_payment_card(raw_val)
                && !(raw_val.bytes().filter(u8::is_ascii_digit).count() >= 10
                    && raw_val
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b' ' | b'(' | b')')))
        }
        FindingKind::CustomKeyword => {
            if let Some(rule) = scanner
                .custom_rules
                .iter()
                .find(|r| !r.replacement_hint.trim().is_empty() && r.regex.is_match(raw_val))
            {
                let hint = rule.replacement_hint.trim();
                !hint.contains('.') && is_bare_ident_token(&format!("{hint}_a"))
            } else {
                true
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
    let (tb, rb) = (token.as_bytes(), raw_val.as_bytes());
    if tb.len() < 4
        || !tb[0].is_ascii_alphabetic()
        || tb[1] != b':'
        || rb.len() < 3
        || !rb[0].is_ascii_alphabetic()
        || rb[1] != b':'
    {
        return false;
    }
    let drive = tb[0] as char;
    let alt_drive = if drive.is_ascii_uppercase() {
        drive.to_ascii_lowercase()
    } else {
        drive.to_ascii_uppercase()
    };
    let tok_slash = token[2..].replace("\\\\", "/").replace('\\', "/");
    let raw_slash = raw_val[2..].replace("\\\\", "/").replace('\\', "/");
    let variants = [
        (tok_slash.clone(), raw_slash.clone()),
        (tok_slash.replace('/', "\\"), raw_slash.replace('/', "\\")),
        (tok_slash.replace('/', "\\\\"), raw_slash.replace('/', "\\\\")),
    ];
    let mut inserted = false;
    for d in [drive, alt_drive] {
        for (t_body, r_body) in &variants {
            let alias_tok = format!("{d}:{t_body}");
            if alias_tok != token
                && vault.register_restore_alias_scoped(scope, &alias_tok, &format!("{d}:{r_body}"), category)
            {
                inserted = true;
            }
        }
    }
    let lower_drive = drive.to_ascii_lowercase();
    let posix_tok = format!("/{lower_drive}{tok_slash}");
    if posix_tok != token
        && vault.register_restore_alias_scoped(scope, &posix_tok, &format!("/{lower_drive}{raw_slash}"), category)
    {
        inserted = true;
    }
    inserted
}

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
        let first = chars.next().filter(|c| c.is_ascii_lowercase())?;
        Some(format!("{}{}", first.to_ascii_uppercase(), chars.as_str()))
    };
    if kind == FindingKind::InternalDomain || (kind == FindingKind::EmailOrPii && token.contains('@')) {
        if let Some(cap) = capitalize_first(token) {
            inserted |= vault.register_restore_alias_scoped(scope, &cap, raw_val, category);
        }
    }
    if kind == FindingKind::InternalDomain {
        let upper = token.to_ascii_uppercase();
        if upper != token {
            inserted |= vault.register_restore_alias_scoped(scope, &upper, raw_val, category);
        }
    }
    inserted
}

static SAFE_URL_QUERY_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    "sslmode ssl tls charset encoding parsetime loc timeout connect_timeout socket_timeout read_timeout \
     write_timeout statement_timeout pool_size max_connections min_connections max_pool_size min_pool_size \
     max_idle_conns max_open_conns retrywrites retryreads w j readpreference directconnection compressors \
     heartbeat protocol db format page limit offset sort order version v retry retries mode type \
     channel_binding prefer_simple_protocol binary_parameters keepalives keepalives_idle"
        .split_whitespace()
        .collect()
});

static SAFE_HTTP_PATH_SEGMENTS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    "api v1 v2 v3 v4 webhooks webhook hooks hook events health healthz ready readyz status metrics \
     graphql rpc rest auth oauth oauth2 token callback upload download files blobs objects items \
     records query search stream ws sse"
        .split_whitespace()
        .collect()
});

fn is_safe_query_scalar(val: &str) -> bool {
    if val.is_empty()
        || val.len() > 24
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return false;
    }
    if val.bytes().filter(|&b| b == b'.').count() == 3 && val.split('.').all(|p| p.parse::<u8>().is_ok()) {
        return false;
    }
    !(val.len() >= 16 && crate::classifier::shannon_entropy_bits(val.as_bytes()) >= 3.5)
}

fn format_database_url_token(raw_val: &str, digest: &[u8; 32]) -> String {
    let (scheme, rest) = raw_val.split_once("://").unwrap_or(("postgres", raw_val));
    let is_http = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
    let is_redis = scheme.eq_ignore_ascii_case("redis") || scheme.eq_ignore_ascii_case("rediss");

    let (before_frag, has_frag) = match rest.split_once('#') {
        Some((h, _)) => (h, true),
        None => (rest, false),
    };
    let (before_query, query_opt) = match before_frag.split_once('?') {
        Some((h, q)) => (h, Some(q)),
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
    let port_opt = match hostport.strip_prefix('[') {
        Some(after) => after.split_once("]:").map(|(_, p)| p),
        None => hostport.rsplit_once(':').map(|(_, p)| p),
    }
    .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));

    let role = HOST_ROLES[(digest[0] as usize) % HOST_ROLES.len()];
    let mut out = String::with_capacity(raw_val.len() + 24);
    out.push_str(scheme);
    out.push_str("://");
    if let Some(ui) = userinfo_opt {
        let user_tag = encode_from_digest(digest, 6, LOWER_ALNUM, b"du");
        let pass_tag = encode_from_digest(digest, 14, BASE62, b"dp");
        if ui.starts_with(':') {
            out.push(':');
            out.push_str(&pass_tag);
        } else if ui.contains(':') {
            out.push_str(&format!("svc_{user_tag}:{pass_tag}"));
        } else {
            out.push_str(&format!("svc_{user_tag}"));
        }
        out.push('@');
    }
    out.push_str(&format!(
        "{role}-{}.{}",
        encode_from_digest(digest, 6, LOWER_ALNUM, b"dh"),
        if is_http { "service.example" } else { "db.example" }
    ));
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
                if SAFE_HTTP_PATH_SEGMENTS.contains(seg.to_ascii_lowercase().as_str()) {
                    out.push_str(seg);
                } else {
                    out.push_str("seg_");
                    out.push_str(&encode_from_digest(
                        digest,
                        6,
                        LOWER_ALNUM,
                        &[b'p', b's', seg_idx as u8],
                    ));
                }
            }
        } else {
            out.push_str("/app_");
            out.push_str(&encode_from_digest(digest, 5, LOWER_ALNUM, b"dn"));
        }
    }

    if let Some(query) = query_opt.filter(|q| !q.is_empty()) {
        out.push('?');
        for (q_idx, pair) in query.split('&').enumerate() {
            if q_idx > 0 {
                out.push('&');
            }
            if let Some((k, v)) = pair.split_once('=') {
                let benign_key = !k.is_empty()
                    && k.len() <= 28
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
                if SAFE_URL_QUERY_KEYS.contains(k.to_ascii_lowercase().as_str()) && is_safe_query_scalar(v) {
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
                    out.push_str(&encode_from_digest(digest, 8, LOWER_ALNUM, &[b'q', b'v', q_idx as u8]));
                }
            } else {
                out.push_str(&format!("flag_{q_idx}"));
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
        return format!(
            "{first}.{}@{domain}.example",
            encode_from_digest(digest, 6, LOWER_ALNUM, b"em")
        );
    }
    if crate::guard_model::is_valid_cn_resident_id(raw_val) {
        let prefix = format!("99010119900101{}", encode_from_digest(digest, 3, DIGITS, b"id"));
        let arr: [u8; 17] = prefix.as_bytes().try_into().expect("17-byte id prefix");
        return format!("{prefix}{}", crate::guard_model::cn_id_check_char(&arr));
    }
    if crate::guard_model::is_valid_luhn_payment_card(raw_val) {
        let total = raw_val.bytes().filter(u8::is_ascii_digit).count();
        let bin: &[u8] = if raw_val.trim_start().starts_with('6') {
            &[6, 2, 0, 0, 0, 0]
        } else {
            &[4, 0, 0, 0, 0, 0]
        };
        let mut digits = Vec::with_capacity(total);
        digits.extend_from_slice(bin);
        digits.extend(
            encode_from_digest(digest, total.saturating_sub(bin.len() + 1), DIGITS, b"cc")
                .bytes()
                .map(|b| b - b'0'),
        );
        digits.push(crate::guard_model::luhn_check_digit(&digits));
        let mut di = 0;
        return raw_val
            .chars()
            .map(|ch| {
                if ch.is_ascii_digit() {
                    let c = digits.get(di).map_or(ch, |&d| (b'0' + d) as char);
                    di += 1;
                    c
                } else {
                    ch
                }
            })
            .collect();
    }
    if raw_val.bytes().filter(u8::is_ascii_digit).count() >= 10
        && raw_val
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b' ' | b'(' | b')'))
    {
        let t = encode_from_digest(digest, 6, DIGITS, b"ph");
        return if raw_val.starts_with("+86") {
            let sep = if raw_val.contains('-') { '-' } else { ' ' };
            format!("+86{sep}199{sep}00{}{sep}{}", &t[..2], &t[2..])
        } else if raw_val.starts_with('+') {
            format!("+1-555-01{}-{}", &t[..2], &t[2..6])
        } else if raw_val.contains('-') {
            format!("199-00{}-{}", &t[..2], &t[2..])
        } else if raw_val.contains(' ') {
            format!("199 00{} {}", &t[..2], &t[2..])
        } else {
            format!("19900{t}")
        };
    }
    if !raw_val.is_ascii() {
        if raw_val.chars().count() <= 4 && raw_val.chars().all(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) {
            const SUR: &[&str] = &["林", "沈", "苏", "顾", "周", "陆", "许", "程", "宋", "唐", "梁", "谢"];
            const GA: &[&str] = &["清", "知", "明", "言", "景", "安", "思", "予", "文", "柏", "青", "云"];
            const GB: &[&str] = &["远", "行", "轩", "川", "宁", "然", "禾", "舟", "林", "溪", "松", "岚"];
            return format!(
                "{}{}{}",
                SUR[digest[0] as usize % SUR.len()],
                GA[digest[1] as usize % GA.len()],
                GB[digest[2] as usize % GB.len()]
            );
        }
        const CITIES: &[&str] = &["松柏市", "青溪市", "云杉市", "林岚市", "清河市", "南枫市"];
        const DISTS: &[&str] = &["翠微区", "竹影区", "禾风区", "杏林区", "槐安区", "柳岸区"];
        const ROADS: &[&str] = &["林荫路", "清风路", "云杉大道", "松涛街", "溪畔路", "晨光街"];
        return format!(
            "{}{}{}{}号",
            CITIES[digest[0] as usize % CITIES.len()],
            DISTS[digest[1] as usize % DISTS.len()],
            ROADS[digest[2] as usize % ROADS.len()],
            10 + (digest[3] as usize % 89)
        );
    }
    if raw_val.contains(' ') {
        if raw_val.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            const STREETS: &[&str] = &["Maple", "Cedar", "Birch", "Willow", "Alder", "Spruce"];
            let num = 100 + ((digest[0] as usize * 7 + digest[1] as usize) % 880);
            return format!("{num} {} Ave", STREETS[digest[2] as usize % STREETS.len()]);
        }
        const LASTS: &[&str] = &["Reed", "Hayes", "Brooks", "Cole", "Lane", "Shaw", "West", "Grant"];
        let first = FIRST_NAMES[digest[0] as usize % FIRST_NAMES.len()];
        return format!(
            "{}{} {}",
            first[..1].to_ascii_uppercase(),
            &first[1..],
            LASTS[digest[1] as usize % LASTS.len()]
        );
    }
    format!("acct_{}", encode_from_digest(digest, 8, LOWER_ALNUM, b"ac"))
}

fn format_api_key_token(raw_val: &str, digest: &[u8; 32]) -> String {
    type ApiPrefixSpec = (&'static str, &'static str, usize, &'static [u8], &'static [u8]);
    const SIMPLE_PREFIXES: &[ApiPrefixSpec] = &[
        ("sk-ant-", "sk-ant-api03-", 24, BASE62, b"ak"),
        ("sk-proj-", "sk-proj-", 24, BASE62, b"ak"),
        ("sk_live_", "sk_test_", 24, BASE62, b"ak"),
        ("sk_test_", "sk_test_", 24, BASE62, b"ak"),
        ("rk_live_", "rk_test_", 24, BASE62, b"ak"),
        ("rk_test_", "rk_test_", 24, BASE62, b"ak"),
        ("sk-", "sk-", 28, BASE62, b"ak"),
        ("AKIA", "AKIA", 16, UPPER_ALNUM, b"aw"),
        ("ASIA", "AKIA", 16, UPPER_ALNUM, b"aw"),
        ("AIza", "AIza", 35, BASE62, b"gg"),
        ("hf_", "hf_", 30, BASE62, b"hf"),
        ("npm_", "npm_", 36, BASE62, b"np"),
        ("pypi-", "pypi-AgEI", 36, BASE62, b"py"),
        ("gsk_", "gsk_", 24, BASE62, b"gs"),
        ("pplx-", "pplx-", 28, BASE62, b"px"),
        ("r8_", "r8_", 28, BASE62, b"r8"),
        ("LTAI", "LTAI", 20, BASE62, b"al"),
        ("AKID", "AKID", 32, BASE62, b"tc"),
        ("xai-", "xai-", 28, BASE62, b"xa"),
        ("ok_live_", "ok_test_", 24, BASE62, b"ok"),
    ];
    for &(match_pfx, emit_pfx, len, alpha, tag) in SIMPLE_PREFIXES {
        if raw_val.starts_with(match_pfx) {
            return format!("{emit_pfx}{}", encode_from_digest(digest, len, alpha, tag));
        }
    }
    if raw_val.starts_with("github_pat_") {
        format!(
            "github_pat_{}_{}",
            encode_from_digest(digest, 22, BASE62, b"gp1"),
            encode_from_digest(digest, 24, BASE62, b"gp2")
        )
    } else if ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .into_iter()
        .any(|p| raw_val.starts_with(p))
    {
        format!("{}{}", &raw_val[..4], encode_from_digest(digest, 36, BASE62, b"gh"))
    } else if let Some(prefix) = ["glpat-", "glrt-", "glptt-", "gloass-"]
        .into_iter()
        .find(|p| raw_val.starts_with(p))
    {
        format!("{prefix}{}", encode_from_digest(digest, 20, BASE62, b"gl"))
    } else if ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"]
        .into_iter()
        .any(|p| raw_val.starts_with(p))
    {
        format!(
            "{}{}-{}-{}",
            &raw_val[..5],
            encode_from_digest(digest, 10, DIGITS, b"sx1"),
            encode_from_digest(digest, 10, DIGITS, b"sx2"),
            encode_from_digest(digest, 24, BASE62, b"sx3")
        )
    } else if raw_val.starts_with("SG.") {
        format!(
            "SG.{}.{}",
            encode_from_digest(digest, 16, BASE62, b"sg1"),
            encode_from_digest(digest, 20, BASE62, b"sg2")
        )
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
        for shift in [18, 12, 6, 0] {
            out.push(BASE64URL[((n >> shift) & 0x3F) as usize] as char);
        }
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(BASE64URL[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL[((n >> 12) & 0x3F) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            for shift in [18, 12, 6] {
                out.push(BASE64URL[((n >> shift) & 0x3F) as usize] as char);
            }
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
        let (a, b) = (vals[i] as u32, vals[i + 1] as u32);
        out.push(((a << 2) | (b >> 4)) as u8);
        if i + 2 < vals.len() {
            let c = vals[i + 2] as u32;
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
            if i + 3 < vals.len() {
                out.push((((c & 0x03) << 6) | vals[i + 3] as u32) as u8);
            }
        }
        i += 4;
    }
    Some(out)
}

fn format_jwt_token(raw_val: &str, digest: &[u8; 32]) -> String {
    const ALGS: &[&str] = &[
        "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
        "EdDSA",
    ];
    let alg = raw_val
        .split('.')
        .next()
        .and_then(base64url_decode_short)
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|v| v.get("alg").and_then(Value::as_str).map(str::to_owned))
        .filter(|a| ALGS.contains(&a.as_str()))
        .unwrap_or_else(|| "HS256".to_string());
    let header = format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#);
    let payload = format!(
        r#"{{"sub":"usr_{}"}}"#,
        encode_from_digest(digest, 12, LOWER_ALNUM, b"jw1")
    );
    let sig = encode_from_digest(digest, 43, BASE64URL, b"jw2");
    format!(
        "{}.{}.{}",
        base64url_encode(header.as_bytes()),
        base64url_encode(payload.as_bytes()),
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
        for &b in hasher.finalize().as_slice() {
            if out.len() >= len {
                break;
            }
            out.push(alphabet[(b as usize) % alphabet.len()] as char);
        }
        counter += 1;
    }
    out
}

fn benchmark_ip_keyed(keyed: u64) -> String {
    format!(
        "198.{}.{}.{}",
        18 + ((keyed >> 16) % 2),
        (keyed >> 8) % 256,
        (keyed % 254) + 1
    )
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

    #[test]
    fn session_secret_remask_prefers_longest_match_and_protects_fresh_tokens() {
        let cfg = HideConfig::default();
        let vault = PrivacyVault::new();
        let short_secret = ["whsec_", "9a8b7c6d5e4f3a2b"].concat();
        let long_secret = format!("{short_secret}_9z8y7x6w5v");
        let input = format!(
            r#"{{"webhook_secret":"{short_secret}","signing_secret":"{long_secret}","note":"repeat {long_secret}"}}"#
        );
        let first = SemanticDesensitizer::process(&input, &cfg, &vault);
        assert!(
            !first.transformed_payload.contains(&short_secret),
            "{}",
            first.transformed_payload
        );
        assert!(
            !first.transformed_payload.contains(&long_secret),
            "{}",
            first.transformed_payload
        );
        assert_eq!(
            serde_json::from_str::<Value>(&vault.restore_text(&first.transformed_payload).0).unwrap(),
            serde_json::from_str::<Value>(&input).unwrap()
        );

        // Second pass on already-masked output must remain idempotent
        let second = SemanticDesensitizer::process(&first.transformed_payload, &cfg, &vault);
        assert_eq!(second.transformed_payload, first.transformed_payload);
    }
}
