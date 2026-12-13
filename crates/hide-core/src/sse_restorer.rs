//! SSE framing is decoded only after a complete LF/CRLF-delimited event arrives.
//! Text deltas use independent StreamRestorers; nested JSON / tool-argument deltas are
//! buffered until their channel ends and restored once with the protocol-aware restorer.

use crate::config::ToolCallSecretPolicy;
use crate::restore::{is_file_edit_tool, restore_tool_args_for_tool, restore_value};
use crate::stream_restorer::StreamRestorer;
use crate::vault::{Matcher, PrivacyVault};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, ErrorKind};
use std::sync::Arc;

const MAX_SSE_PENDING_BYTES: usize = 8 * 1024 * 1024;
const MAX_SSE_JSON_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const MAX_SSE_CHANNELS: usize = 256;
const MAX_SSE_ENDED: usize = 1024;

pub struct SseRestorer {
    vault: PrivacyVault,
    scope: Option<String>,
    cached_gen: u64,
    cached_matcher: Arc<Matcher>,
    policy: ToolCallSecretPolicy,
    withheld: usize,
    pending: Vec<u8>,
    scanned: usize,
    line_start: usize,
    channels: BTreeMap<Key, Channel>,
    deferred_anthropic_stops: Vec<(Key, Channel, String)>,
    tool_names: BTreeMap<ToolSlot, String>,
    ended: Vec<End>,
    restored: usize,
    length_truncated: bool,
    finished: bool,
    failed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ToolSlot {
    Chat(u64, u64),
    Anthropic(u64),
    ResponsesId(String),
    ResponsesIdx(u64),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Chat(u64, Option<u64>, &'static str),
    Anthropic(u64, &'static str),
    Responses {
        item_id: Option<String>,
        output_index: Option<u64>,
        content_index: u64,
        summary_index: u64,
        field: &'static str,
    },
    Gemini {
        candidate: u64,
        ordinal: u64,
        field: &'static str,
        wrapped: bool,
    },
}

enum Buffer {
    Text(StreamRestorer),
    Json { buf: String, strict_json: bool },
}

struct Channel {
    buffer: Buffer,
    envelope: Value,
    event: Option<String>,
    newline: &'static str,
}

enum TargetLoc {
    ChatDelta(usize, &'static str),
    ChatTool(usize, usize, &'static str),
    Anthropic(&'static str),
    Gemini { wrapped: bool, cand: usize, part: usize },
    Responses,
}

impl TargetLoc {
    fn get<'a>(&self, value: &'a Value) -> Option<&'a Value> {
        match *self {
            Self::ChatDelta(c, f) => value.get("choices")?.get(c)?.get("delta")?.get(f),
            Self::ChatTool(c, t, f) => value
                .get("choices")?
                .get(c)?
                .get("delta")?
                .get("tool_calls")?
                .get(t)?
                .get("function")?
                .get(f),
            Self::Anthropic(f) => value.get("delta")?.get(f),
            Self::Gemini { wrapped, cand, part } => {
                let root = if wrapped { value.get("response")? } else { value };
                root.get("candidates")?
                    .get(cand)?
                    .get("content")?
                    .get("parts")?
                    .get(part)?
                    .get("text")
            }
            Self::Responses => value.get("delta"),
        }
    }

    fn get_mut<'a>(&self, value: &'a mut Value) -> Option<&'a mut Value> {
        match *self {
            Self::ChatDelta(c, f) => value.get_mut("choices")?.get_mut(c)?.get_mut("delta")?.get_mut(f),
            Self::ChatTool(c, t, f) => value
                .get_mut("choices")?
                .get_mut(c)?
                .get_mut("delta")?
                .get_mut("tool_calls")?
                .get_mut(t)?
                .get_mut("function")?
                .get_mut(f),
            Self::Anthropic(f) => value.get_mut("delta")?.get_mut(f),
            Self::Gemini { wrapped, cand, part } => {
                let root = if wrapped { value.get_mut("response")? } else { value };
                root.get_mut("candidates")?
                    .get_mut(cand)?
                    .get_mut("content")?
                    .get_mut("parts")?
                    .get_mut(part)?
                    .get_mut("text")
            }
            Self::Responses => value.get_mut("delta"),
        }
    }
}

#[derive(serde::Deserialize)]
struct FastChatChunk<'a> {
    #[serde(rename = "type", default, borrow)]
    event_type: Option<&'a str>,
    #[serde(default, borrow)]
    choices: Option<Vec<FastChatChoice<'a>>>,
}

#[derive(serde::Deserialize)]
struct FastChatChoice<'a> {
    #[serde(default)]
    index: Option<u64>,
    #[serde(default)]
    finish_reason: Option<()>,
    #[serde(default, borrow)]
    delta: Option<FastChatDelta<'a>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FastChatDelta<'a> {
    #[serde(default, borrow)]
    content: Option<&'a str>,
    #[serde(default, borrow)]
    #[allow(dead_code)]
    role: Option<&'a str>,
}

struct Target {
    key: Key,
    loc: TargetLoc,
    nested_json: bool,
    strict_json: bool,
    allow_secret_text: bool,
}

#[derive(Clone)]
enum End {
    All,
    Chat(u64),
    Anthropic(u64),
    Gemini(u64),
    Responses {
        item_id: Option<String>,
        output_index: Option<u64>,
        content_index: Option<u64>,
        summary_index: Option<u64>,
        field: Option<&'static str>,
    },
}

impl End {
    fn matches(&self, key: &Key) -> bool {
        match (self, key) {
            (Self::All, _) => true,
            (Self::Chat(a), Key::Chat(b, _, _)) => a == b,
            (Self::Anthropic(a), Key::Anthropic(b, _)) => a == b,
            (Self::Gemini(a), Key::Gemini { candidate: b, .. }) => a == b,
            (
                Self::Responses {
                    item_id,
                    output_index,
                    content_index,
                    summary_index,
                    field,
                },
                Key::Responses {
                    item_id: oid,
                    output_index: oidx,
                    content_index: oc,
                    summary_index: os,
                    field: of,
                },
            ) => {
                let shared_id = item_id.is_some() && item_id == oid;
                let shared_idx = output_index.is_some() && output_index == oidx;
                let conflict_id = item_id.is_some() && oid.is_some() && item_id != oid;
                let conflict_idx = output_index.is_some() && oidx.is_some() && output_index != oidx;
                (shared_id || shared_idx)
                    && !conflict_id
                    && !conflict_idx
                    && content_index.is_none_or(|i| i == *oc)
                    && summary_index.is_none_or(|i| i == *os)
                    && field.is_none_or(|f| f == *of)
            }
            _ => false,
        }
    }
}

#[inline]
fn allow_secret_for(policy: ToolCallSecretPolicy, tool_name: Option<&str>) -> bool {
    match policy {
        ToolCallSecretPolicy::Always => true,
        ToolCallSecretPolicy::Never => false,
        ToolCallSecretPolicy::FileEditsOnly => tool_name.is_some_and(is_file_edit_tool),
    }
}

impl SseRestorer {
    pub fn new(vault: PrivacyVault) -> Self {
        Self::with_policy(vault, ToolCallSecretPolicy::default())
    }

    pub fn with_policy(vault: PrivacyVault, policy: ToolCallSecretPolicy) -> Self {
        Self::with_policy_scoped(vault, None, policy)
    }

    pub fn with_policy_scoped(vault: PrivacyVault, scope: Option<String>, policy: ToolCallSecretPolicy) -> Self {
        let cached_gen = vault.generation();
        let cached_matcher = vault.matcher_for_scope(scope.as_deref());
        Self {
            vault,
            scope,
            cached_gen,
            cached_matcher,
            policy,
            withheld: 0,
            pending: Vec::new(),
            scanned: 0,
            line_start: 0,
            channels: BTreeMap::new(),
            deferred_anthropic_stops: Vec::new(),
            tool_names: BTreeMap::new(),
            ended: Vec::new(),
            restored: 0,
            length_truncated: false,
            finished: false,
            failed: false,
        }
    }

    pub fn withheld(&self) -> usize {
        self.withheld
    }

    pub fn restored(&self) -> usize {
        self.restored
    }

    fn current_matcher(&mut self) -> Arc<Matcher> {
        let gen = self.vault.generation();
        if gen != self.cached_gen {
            self.cached_matcher = self.vault.matcher_for_scope(self.scope.as_deref());
            self.cached_gen = gen;
        }
        self.cached_matcher.clone()
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> io::Result<String> {
        if self.failed || self.finished {
            return Err(io::Error::new(ErrorKind::InvalidInput, "SSE restorer is closed"));
        }
        let result = self.push_inner(bytes);
        self.failed = result.is_err();
        result
    }

    fn push_inner(&mut self, bytes: &[u8]) -> io::Result<String> {
        if self.pending.len().saturating_add(bytes.len()) > MAX_SSE_PENDING_BYTES {
            return Err(invalid("SSE pending event exceeds size limit"));
        }
        self.pending.extend_from_slice(bytes);
        let mut consumed = 0usize;
        let mut output = String::with_capacity(bytes.len());
        let mut raw_buf = String::new();
        while let Some(rel_nl) = memchr::memchr(b'\n', &self.pending[self.scanned..]) {
            let nl = self.scanned + rel_nl;
            let line = &self.pending[self.line_start..nl];
            let blank = line.is_empty() || line == b"\r";
            self.scanned = nl + 1;
            self.line_start = self.scanned;
            if blank {
                let raw_slice = std::str::from_utf8(&self.pending[consumed..self.scanned]).map_err(invalid)?;
                raw_buf.clear();
                raw_buf.push_str(raw_slice);
                self.event_into(&raw_buf, &mut output)?;
                consumed = self.scanned;
            }
        }
        if consumed != 0 {
            if consumed == self.pending.len() {
                self.pending.clear();
            } else {
                self.pending.drain(..consumed);
            }
            self.scanned -= consumed;
            self.line_start -= consumed;
        }
        Ok(output)
    }

    pub fn finish(&mut self) -> io::Result<(String, usize)> {
        if self.failed {
            return Err(invalid("SSE restorer previously failed"));
        }
        if self.finished {
            return Ok((String::new(), self.restored));
        }
        let result = (|| {
            let mut prefix = String::new();
            if !self.pending.is_empty() {
                let pending_str = std::str::from_utf8(&self.pending).map_err(invalid)?.to_owned();
                let is_benign_eof = pending_str.lines().all(|l| {
                    let t = l.trim();
                    t.is_empty() || t.starts_with(':') || t == "data: [DONE]" || t == "data:[DONE]"
                });
                if is_benign_eof {
                    self.pending.clear();
                    self.scanned = 0;
                    self.line_start = 0;
                    let mut normalized = pending_str;
                    if !normalized.ends_with('\n') {
                        normalized.push('\n');
                    }
                    normalized.push('\n');
                    self.event_into(&normalized, &mut prefix)?;
                } else {
                    return Err(io::Error::new(ErrorKind::UnexpectedEof, "unterminated SSE event"));
                }
            }
            let tail = self.flush(&[End::All])?;
            prefix.push_str(&tail);
            Ok((prefix, self.restored))
        })();
        self.failed = result.is_err();
        self.finished = result.is_ok();
        result
    }

    fn event_into(&mut self, raw: &str, out: &mut String) -> io::Result<()> {
        let event = Event::parse(raw);
        let data = match &event.data {
            Some(d) => d.trim(),
            None => {
                out.push_str(raw);
                return Ok(());
            }
        };
        if data == "[DONE]" {
            out.push_str(&self.flush(&[End::All])?);
            self.ended.push(End::All);
            out.push_str(raw);
            return Ok(());
        }
        if self.try_fast_chat_text_delta(raw, data, &event, out) {
            return Ok(());
        }
        let mut value: Value = match serde_json::from_str(data) {
            Ok(v) => v,
            Err(error) if looks_json(data) || protocol_event(event.name.unwrap_or("")) => return Err(invalid(error)),
            Err(_) => {
                out.push_str(raw);
                return Ok(());
            }
        };
        let kind: Cow<'_, str> = match value.get("type").and_then(Value::as_str) {
            Some(s) => Cow::Owned(s.to_owned()),
            None => Cow::Borrowed(event.name.unwrap_or("")),
        };
        if is_length_truncation_event(&value, &kind) {
            self.length_truncated = true;
        }
        let mut changed = false;

        if !self.deferred_anthropic_stops.is_empty() && kind != "ping" {
            out.push_str(&self.flush_deferred_anthropic_stops()?);
        }

        // Move a final delta paired with `finish_reason` into a nonterminal prelude event first.
        let mut prelude_choices = Vec::new();
        if let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) {
            for choice in choices {
                if nonnull(choice, "finish_reason")
                    && choice
                        .get("delta")
                        .and_then(Value::as_object)
                        .is_some_and(|d| !d.is_empty())
                {
                    let idx = optional_index(choice, "index")?.unwrap_or(0);
                    let delta = std::mem::replace(&mut choice["delta"], json!({}));
                    prelude_choices.push(json!({"index": idx, "delta": delta, "finish_reason": null}));
                }
            }
        }
        if !prelude_choices.is_empty() {
            let mut prelude = chat_envelope(&value);
            prelude["choices"] = Value::Array(prelude_choices);
            let encoded = encode(&prelude, event.name, event.newline);
            self.event_into(&encoded, out)?;
            changed = true;
        }

        let targets = targets(&value, &kind)?;
        let mut inputs = Vec::with_capacity(targets.len());
        for t in &targets {
            match t.loc.get_mut(&mut value).map(std::mem::take) {
                Some(Value::String(s)) => inputs.push(s),
                _ => return Err(invalid("delta must be a JSON string")),
            }
            if let Some(slot) = t.loc.get_mut(&mut value) {
                *slot = Value::String(String::new());
            }
        }
        let matcher = self.current_matcher();
        let mut restored_done_snapshot: Option<(&'static str, Value)> = None;
        if let Some(field_name) = match kind.as_ref() {
            "response.function_call_arguments.done" | "response.mcp_call_arguments.done" => Some("arguments"),
            "response.custom_tool_call_input.done" => Some("input"),
            _ => None,
        } {
            if let Ok((item_id, output_index)) = response_id(&value) {
                let tracked_name = item_id
                    .as_ref()
                    .and_then(|id| self.tool_names.get(&ToolSlot::ResponsesId(id.clone())))
                    .or_else(|| output_index.and_then(|idx| self.tool_names.get(&ToolSlot::ResponsesIdx(idx))))
                    .map(String::as_str);
                if let Some(raw_field) = value.get_mut(field_name).map(std::mem::take) {
                    let allow = allow_secret_for(self.policy, tracked_name);
                    let restored_field = match raw_field {
                        Value::String(s) => {
                            if s.trim_start().starts_with(['{', '[']) {
                                if let Ok(mut parsed) = serde_json::from_str::<Value>(&s) {
                                    let (cnt, w) =
                                        restore_tool_args_for_tool(&matcher, &mut parsed, self.policy, tracked_name);
                                    self.restored += cnt;
                                    self.withheld += w;
                                    changed |= cnt > 0;
                                    Value::String(if cnt > 0 {
                                        crate::vault::reserialize_like(&s, &parsed)
                                    } else {
                                        s
                                    })
                                } else {
                                    let (out_s, cnt, w) = restore_truncated_json_string(&matcher, &s, allow);
                                    self.restored += cnt;
                                    self.withheld += w;
                                    changed |= cnt > 0;
                                    Value::String(out_s)
                                }
                            } else {
                                let (out_s, cnt, w) = matcher.restore(&s, None, allow);
                                self.restored += cnt;
                                self.withheld += w;
                                changed |= cnt > 0;
                                Value::String(out_s)
                            }
                        }
                        mut other => {
                            let (cnt, w) = restore_tool_args_for_tool(&matcher, &mut other, self.policy, tracked_name);
                            self.restored += cnt;
                            self.withheld += w;
                            changed |= cnt > 0;
                            other
                        }
                    };
                    restored_done_snapshot = Some((field_name, restored_field));
                }
            }
        }
        let maybe_envelope_token = data.as_bytes().contains(&b'\\') || matcher.has_any_token(data);
        if maybe_envelope_token {
            let (snapshot_restored, snapshot_withheld) = restore_value(&matcher, &mut value, self.policy);
            self.restored += snapshot_restored;
            self.withheld += snapshot_withheld;
            changed |= snapshot_restored > 0;
        }
        if let Some((field_name, field_val)) = restored_done_snapshot {
            if let Some(obj) = value.as_object_mut() {
                obj.insert(field_name.to_string(), field_val);
            }
        }
        self.observe_tool_names(&value, &kind)?;

        let ends = endings(&value, &kind)?;
        for (target, input) in targets.into_iter().zip(inputs) {
            if self.ended.iter().any(|end| end.matches(&target.key)) {
                return Err(invalid("text delta received after its channel ended"));
            }
            if !self.channels.contains_key(&target.key) && self.channels.len() >= MAX_SSE_CHANNELS {
                return Err(invalid("too many active SSE channels"));
            }
            let vault = &self.vault;
            let scope = &self.scope;
            let channel = self.channels.entry(target.key.clone()).or_insert_with(|| Channel {
                buffer: if target.nested_json {
                    Buffer::Json {
                        buf: String::new(),
                        strict_json: target.strict_json,
                    }
                } else {
                    Buffer::Text(StreamRestorer::with_secret_policy_scoped(
                        vault.clone(),
                        scope.clone(),
                        target.allow_secret_text,
                    ))
                },
                envelope: chat_envelope(&value),
                event: event.name.map(str::to_owned),
                newline: event.newline,
            });
            if channel.envelope.is_null() {
                channel.envelope = chat_envelope(&value);
            }
            let is_text = matches!(channel.buffer, Buffer::Text(_));
            let mut restored = match &mut channel.buffer {
                Buffer::Text(stream) => stream.push_chunk_with_matcher(&input, &matcher),
                Buffer::Json { buf, .. } => {
                    if buf.len().saturating_add(input.len()) > MAX_SSE_JSON_BUFFER_BYTES {
                        return Err(invalid("SSE nested JSON buffer exceeds size limit"));
                    }
                    buf.push_str(&input);
                    String::new()
                }
            };
            if is_text && ends.iter().any(|end| end.matches(&target.key)) {
                if let Some(Channel {
                    buffer: Buffer::Text(mut stream),
                    ..
                }) = self.channels.remove(&target.key)
                {
                    let (tail, total) = stream.finish_with_matcher(&matcher);
                    self.restored += total;
                    self.withheld += stream.withheld();
                    restored.push_str(&tail);
                }
            }
            changed |= restored != input;
            if let Key::Chat(choice_idx, Some(tool_idx), "name") = target.key {
                if !restored.is_empty() {
                    self.tool_names
                        .entry(ToolSlot::Chat(choice_idx, tool_idx))
                        .or_default()
                        .push_str(&restored);
                }
            }
            if let Some(slot) = target.loc.get_mut(&mut value) {
                *slot = Value::String(restored);
            }
        }

        if kind == "content_block_stop" && !self.length_truncated {
            if let [End::Anthropic(block_idx)] = ends.as_slice() {
                let pjson_key = Key::Anthropic(*block_idx, "partial_json");
                let is_incomplete = self.channels.get(&pjson_key).is_some_and(|ch| match &ch.buffer {
                    Buffer::Json { buf, .. } => !buf.is_empty() && serde_json::from_str::<Value>(buf).is_err(),
                    Buffer::Text(_) => false,
                });
                if is_incomplete {
                    if let Some(pjson_ch) = self.channels.remove(&pjson_key) {
                        out.push_str(&self.flush(&ends)?);
                        let rendered = if changed {
                            event.replace_data(&value)
                        } else {
                            raw.to_owned()
                        };
                        self.deferred_anthropic_stops.push((pjson_key, pjson_ch, rendered));
                        if self.ended.len().saturating_add(ends.len()) <= MAX_SSE_ENDED {
                            self.ended.extend(ends);
                        }
                        return Ok(());
                    }
                }
            }
        }
        if !ends.is_empty() {
            out.push_str(&self.flush(&ends)?);
            if self.ended.len().saturating_add(ends.len()) <= MAX_SSE_ENDED {
                self.ended.extend(ends);
            } else if !self.ended.iter().any(|e| matches!(e, End::All)) {
                self.ended.extend(ends.into_iter().filter(|e| matches!(e, End::All)));
            }
        }
        if changed {
            out.push_str(&event.replace_data(&value));
        } else {
            out.push_str(raw);
        }
        Ok(())
    }

    fn try_fast_chat_text_delta(&mut self, raw: &str, data: &str, event: &Event<'_>, out: &mut String) -> bool {
        if !self.deferred_anthropic_stops.is_empty()
            || !data.starts_with('{')
            || data.as_bytes().contains(&b'\\')
            || !event.name.unwrap_or("").is_empty()
        {
            return false;
        }
        let matcher = self.current_matcher();
        if matcher.has_any_token(data) {
            return false;
        }
        let Ok(chunk) = serde_json::from_str::<FastChatChunk<'_>>(data) else {
            return false;
        };
        if chunk.event_type.is_some() {
            return false;
        }
        let Some(choices) = chunk.choices else {
            return false;
        };
        if choices.len() != 1 {
            return false;
        }
        let choice = &choices[0];
        if choice.finish_reason.is_some() {
            return false;
        }
        let Some(text) = choice.delta.as_ref().and_then(|d| d.content) else {
            return false;
        };
        let key = Key::Chat(choice.index.unwrap_or(0), None, "content");
        if self.ended.iter().any(|end| end.matches(&key)) {
            return false;
        }
        if let Some(ch) = self.channels.get_mut(&key) {
            let Buffer::Text(stream) = &mut ch.buffer else {
                return false;
            };
            if stream.try_pass_through(text, &matcher) {
                out.push_str(raw);
                return true;
            }
            return false;
        }
        if self.channels.len() >= MAX_SSE_CHANNELS {
            return false;
        }
        let mut stream = StreamRestorer::with_secret_policy_scoped(self.vault.clone(), self.scope.clone(), true);
        if !stream.try_pass_through(text, &matcher) {
            return false;
        }
        self.channels.insert(
            key,
            Channel {
                buffer: Buffer::Text(stream),
                envelope: Value::Null,
                event: None,
                newline: event.newline,
            },
        );
        out.push_str(raw);
        true
    }

    fn observe_tool_names(&mut self, value: &Value, kind: &str) -> io::Result<()> {
        if kind == "content_block_start" {
            let block = index(value, "index")?;
            if let Some(name) = value.pointer("/content_block/name").and_then(Value::as_str) {
                self.tool_names
                    .entry(ToolSlot::Anthropic(block))
                    .or_default()
                    .push_str(name);
            }
        }
        if kind == "response.output_item.added" {
            if let Some(name) = value
                .pointer("/item/name")
                .or_else(|| value.pointer("/item/tool_name"))
                .and_then(Value::as_str)
            {
                if let Some(id) = value.pointer("/item/id").and_then(Value::as_str) {
                    self.tool_names
                        .insert(ToolSlot::ResponsesId(id.to_owned()), name.to_owned());
                }
                if let Some(out_idx) = optional_index(value, "output_index")? {
                    self.tool_names.insert(ToolSlot::ResponsesIdx(out_idx), name.to_owned());
                }
            }
        }
        Ok(())
    }

    fn tool_name_for(&self, key: &Key) -> Option<&str> {
        match key {
            Key::Chat(c, Some(t), _) => self.tool_names.get(&ToolSlot::Chat(*c, *t)).map(String::as_str),
            Key::Anthropic(idx, _) => self.tool_names.get(&ToolSlot::Anthropic(*idx)).map(String::as_str),
            Key::Responses {
                item_id, output_index, ..
            } => item_id
                .as_ref()
                .and_then(|id| self.tool_names.get(&ToolSlot::ResponsesId(id.clone())))
                .or_else(|| output_index.and_then(|idx| self.tool_names.get(&ToolSlot::ResponsesIdx(idx))))
                .map(String::as_str),
            _ => None,
        }
    }

    fn flush_deferred_anthropic_stops(&mut self) -> io::Result<String> {
        let deferred = std::mem::take(&mut self.deferred_anthropic_stops);
        if deferred.is_empty() {
            return Ok(String::new());
        }
        let matcher = self.current_matcher();
        let mut output = String::new();
        for (key, mut channel, stop_event) in deferred {
            let tool_name = self.tool_name_for(&key).map(str::to_owned);
            let (tail, count) = match &mut channel.buffer {
                Buffer::Json { buf, .. } if self.length_truncated => {
                    let allow = allow_secret_for(self.policy, tool_name.as_deref());
                    let (restored, count, withheld) = restore_truncated_json_string(&matcher, buf, allow);
                    self.withheld += withheld;
                    (restored, count)
                }
                Buffer::Json { buf, .. } => return Err(invalid(serde_json::from_str::<Value>(buf).unwrap_err())),
                Buffer::Text(_) => (String::new(), 0),
            };
            self.restored += count;
            if !tail.is_empty() {
                let delta = key.delta(channel.envelope, tail);
                output.push_str(&encode(&delta, channel.event.as_deref(), channel.newline));
            }
            output.push_str(&stop_event);
        }
        Ok(output)
    }

    fn flush(&mut self, ends: &[End]) -> io::Result<String> {
        let mut output = String::new();
        if ends.iter().any(|e| matches!(e, End::All)) && !self.deferred_anthropic_stops.is_empty() {
            output.push_str(&self.flush_deferred_anthropic_stops()?);
        }
        if self.channels.is_empty() {
            return Ok(output);
        }
        let mut keys: Vec<Key> = self
            .channels
            .keys()
            .filter(|key| ends.iter().any(|end| end.matches(key)))
            .cloned()
            .collect();
        if keys.is_empty() {
            return Ok(output);
        }
        // Flush text/tool-name channels before JSON argument channels so full tool names are known for policy checks.
        keys.sort_by_key(|k| match k {
            Key::Chat(_, Some(_), "name") => 0u8,
            _ => match self.channels.get(k).map(|c| &c.buffer) {
                Some(Buffer::Text(_)) => 1u8,
                _ => 2u8,
            },
        });
        let matcher = self.current_matcher();
        for key in keys {
            let Some(mut channel) = self.channels.remove(&key) else {
                continue;
            };
            let tool_name = self.tool_name_for(&key).map(str::to_owned);
            let (tail, count) = match &mut channel.buffer {
                Buffer::Text(stream) => {
                    let result = stream.finish_with_matcher(&matcher);
                    self.withheld += stream.withheld();
                    result
                }
                Buffer::Json { buf, .. } if buf.is_empty() => (String::new(), 0),
                Buffer::Json { buf, strict_json } => {
                    let allow = allow_secret_for(self.policy, tool_name.as_deref());
                    if *strict_json || buf.trim_start().starts_with(['{', '[']) {
                        match serde_json::from_str::<Value>(buf) {
                            Ok(mut parsed) => {
                                let (count, withheld) = restore_tool_args_for_tool(
                                    &matcher,
                                    &mut parsed,
                                    self.policy,
                                    tool_name.as_deref(),
                                );
                                self.withheld += withheld;
                                (parsed.to_string(), count)
                            }
                            Err(_) if self.length_truncated => {
                                let (restored, count, withheld) = restore_truncated_json_string(&matcher, buf, allow);
                                self.withheld += withheld;
                                (restored, count)
                            }
                            Err(err) => return Err(invalid(err)),
                        }
                    } else {
                        let (restored, count, withheld) = matcher.restore(buf, None, allow);
                        self.withheld += withheld;
                        (restored, count)
                    }
                }
            };
            self.restored += count;
            if let Key::Chat(choice_idx, Some(tool_idx), "name") = key {
                if !tail.is_empty() {
                    self.tool_names
                        .entry(ToolSlot::Chat(choice_idx, tool_idx))
                        .or_default()
                        .push_str(&tail);
                }
            }
            if !tail.is_empty() {
                let delta = key.delta(channel.envelope, tail);
                output.push_str(&encode(&delta, channel.event.as_deref(), channel.newline));
            }
        }
        Ok(output)
    }
}

impl Key {
    fn delta(&self, mut envelope: Value, text: String) -> Value {
        match self {
            Self::Chat(choice, tool, field) => {
                let delta = match tool {
                    Some(tool) => json!({"tool_calls": [{"index": tool, "function": {(*field): text}}]}),
                    None => json!({(*field): text}),
                };
                envelope["choices"] = json!([{"index": choice, "delta": delta, "finish_reason": null}]);
                envelope
            }
            Self::Anthropic(index, field) => json!({
                "type": "content_block_delta", "index": index,
                "delta": {
                    "type": match *field { "text" => "text_delta", "thinking" => "thinking_delta", _ => "input_json_delta" },
                    (*field): text
                }
            }),
            Self::Gemini {
                candidate: index,
                field,
                wrapped,
                ..
            } => {
                let mut part = json!({"text": text});
                if *field == "thought" {
                    part["thought"] = json!(true);
                }
                let candidates = json!([{"index": index, "content": {"role": "model", "parts": [part]}}]);
                if *wrapped {
                    envelope["response"] = json!({"candidates": candidates});
                } else {
                    envelope["candidates"] = candidates;
                }
                envelope
            }
            Self::Responses {
                item_id,
                output_index,
                content_index,
                summary_index,
                field,
            } => {
                let mut delta = json!({"type": format!("response.{field}.delta"), "delta": text});
                if let Some(id) = item_id {
                    delta["item_id"] = json!(id);
                }
                if let Some(index) = output_index {
                    delta["output_index"] = json!(index);
                }
                if matches!(*field, "output_text" | "refusal") {
                    delta["content_index"] = json!(content_index);
                }
                if *field == "reasoning_summary_text" {
                    delta["summary_index"] = json!(summary_index);
                }
                delta
            }
        }
    }
}

const RESPONSES_FIELDS: &[(&str, bool, bool)] = &[
    ("output_text", false, false),
    ("reasoning_summary_text", false, false),
    ("reasoning_text", false, false),
    ("audio_transcript", false, false),
    ("refusal", false, false),
    ("code_interpreter_call_code", false, false),
    ("function_call_arguments", true, true),
    ("mcp_call_arguments", true, true),
    ("custom_tool_call_input", true, false),
];

fn lookup_responses_field(kind: &str, suffix: &str) -> Option<(&'static str, bool, bool)> {
    let mid = kind.strip_prefix("response.")?.strip_suffix(suffix)?;
    RESPONSES_FIELDS.iter().copied().find(|&(f, _, _)| f == mid)
}

fn targets(value: &Value, kind: &str) -> io::Result<Vec<Target>> {
    let mut targets = Vec::new();
    let mut add = |key, loc: TargetLoc, nested_json, strict_json, allow_secret_text| -> io::Result<()> {
        if let Some(node) = loc.get(value).filter(|n| !n.is_null()) {
            if !node.is_string() {
                return Err(invalid("delta must be a JSON string"));
            }
            targets.push(Target {
                key,
                loc,
                nested_json,
                strict_json,
                allow_secret_text,
            });
        }
        Ok(())
    };
    if let Some(choices) = value.get("choices").and_then(Value::as_array) {
        for (pos, choice) in choices.iter().enumerate() {
            let cidx = optional_index(choice, "index")?.unwrap_or(pos as u64);
            for field in ["content", "reasoning_content"] {
                add(
                    Key::Chat(cidx, None, field),
                    TargetLoc::ChatDelta(pos, field),
                    false,
                    false,
                    true,
                )?;
            }
            if let Some(tools) = choice
                .get("delta")
                .and_then(|d| d.get("tool_calls"))
                .and_then(Value::as_array)
            {
                for (pt, tool) in tools.iter().enumerate() {
                    let tidx = optional_index(tool, "index")?.unwrap_or(pt as u64);
                    for field in ["name", "arguments"] {
                        let is_args = field == "arguments";
                        add(
                            Key::Chat(cidx, Some(tidx), field),
                            TargetLoc::ChatTool(pos, pt, field),
                            is_args,
                            is_args,
                            false,
                        )?;
                    }
                }
            }
        }
    }
    if kind == "content_block_delta" {
        let block = index(value, "index")?;
        for field in ["text", "thinking", "partial_json"] {
            let is_pj = field == "partial_json";
            add(
                Key::Anthropic(block, field),
                TargetLoc::Anthropic(field),
                is_pj,
                is_pj,
                true,
            )?;
        }
    }
    for (candidates_opt, wrapped) in [
        (value.get("candidates").and_then(Value::as_array), false),
        (
            value
                .get("response")
                .and_then(|r| r.get("candidates"))
                .and_then(Value::as_array),
            true,
        ),
    ] {
        let Some(candidates) = candidates_opt else { continue };
        for (pos, cand) in candidates.iter().enumerate() {
            let cidx = optional_index(cand, "index")?.unwrap_or(pos as u64);
            let Some(parts) = cand
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            let (mut text_ord, mut thought_ord) = (0u64, 0u64);
            for (ppos, part) in parts.iter().enumerate() {
                if part.get("text").is_some_and(Value::is_string) {
                    let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
                    let (field, ordinal) = if is_thought {
                        let o = thought_ord;
                        thought_ord += 1;
                        ("thought", o)
                    } else {
                        let o = text_ord;
                        text_ord += 1;
                        ("text", o)
                    };
                    add(
                        Key::Gemini {
                            candidate: cidx,
                            ordinal,
                            field,
                            wrapped,
                        },
                        TargetLoc::Gemini {
                            wrapped,
                            cand: pos,
                            part: ppos,
                        },
                        false,
                        false,
                        true,
                    )?;
                }
            }
        }
    }
    if let Some((field, nested_json, strict_json)) = lookup_responses_field(kind, ".delta") {
        let (item_id, output_index) = response_id(value)?;
        let content_index = optional_index(value, "content_index")?.unwrap_or(0);
        let summary_index = optional_index(value, "summary_index")?.unwrap_or(0);
        add(
            Key::Responses {
                item_id,
                output_index,
                content_index,
                summary_index,
                field,
            },
            TargetLoc::Responses,
            nested_json,
            strict_json,
            !nested_json,
        )?;
    }
    Ok(targets)
}

fn endings(value: &Value, kind: &str) -> io::Result<Vec<End>> {
    let mut ends = Vec::new();
    if let Some(choices) = value.get("choices").and_then(Value::as_array) {
        for (pos, choice) in choices.iter().enumerate() {
            if nonnull(choice, "finish_reason") {
                ends.push(End::Chat(optional_index(choice, "index")?.unwrap_or(pos as u64)));
            }
        }
    }
    for candidates in [
        value.get("candidates").and_then(Value::as_array),
        value.pointer("/response/candidates").and_then(Value::as_array),
    ]
    .into_iter()
    .flatten()
    {
        for (pos, cand) in candidates.iter().enumerate() {
            if nonnull(cand, "finishReason") {
                ends.push(End::Gemini(optional_index(cand, "index")?.unwrap_or(pos as u64)));
            }
        }
    }
    match kind {
        "message_stop"
        | "response.done"
        | "response.completed"
        | "response.failed"
        | "response.incomplete"
        | "response.cancelled" => ends.push(End::All),
        "content_block_stop" => ends.push(End::Anthropic(index(value, "index")?)),
        "response.content_part.done" | "response.output_item.done" => {
            let (item_id, output_index) = response_id(value)?;
            let field = (kind == "response.content_part.done").then_some("output_text");
            let content_index = field
                .map(|_| optional_index(value, "content_index"))
                .transpose()?
                .flatten()
                .or(field.map(|_| 0));
            ends.push(End::Responses {
                item_id,
                output_index,
                content_index,
                summary_index: None,
                field,
            });
        }
        _ => {
            if let Some((field, _, _)) = lookup_responses_field(kind, ".done") {
                let (item_id, output_index) = response_id(value)?;
                let content_index = matches!(field, "output_text" | "refusal")
                    .then(|| optional_index(value, "content_index").map(|o| o.unwrap_or(0)))
                    .transpose()?;
                let summary_index = (field == "reasoning_summary_text")
                    .then(|| optional_index(value, "summary_index").map(|o| o.unwrap_or(0)))
                    .transpose()?;
                ends.push(End::Responses {
                    item_id,
                    output_index,
                    content_index,
                    summary_index,
                    field: Some(field),
                });
            }
        }
    }
    Ok(ends)
}

fn index(value: &Value, field: &str) -> io::Result<u64> {
    optional_index(value, field)?.ok_or_else(|| invalid(format!("missing routing {field}")))
}

fn optional_index(value: &Value, field: &str) -> io::Result<Option<u64>> {
    value
        .get(field)
        .map(|v| v.as_u64().ok_or_else(|| invalid(format!("invalid routing {field}"))))
        .transpose()
}

fn response_id(value: &Value) -> io::Result<(Option<String>, Option<u64>)> {
    let item_id = value
        .get("item_id")
        .or_else(|| value.pointer("/item/id"))
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid("invalid response item_id"))
        })
        .transpose()?;
    let output_index = optional_index(value, "output_index")?;
    if item_id.is_none() && output_index.is_none() {
        return Err(invalid("response delta/done requires item_id or output_index"));
    }
    Ok((item_id, output_index))
}

fn nonnull(value: &Value, field: &str) -> bool {
    value.get(field).is_some_and(|v| !v.is_null())
}

fn is_length_truncation_event(value: &Value, kind: &str) -> bool {
    kind == "response.incomplete"
        || value.pointer("/delta/stop_reason").and_then(Value::as_str) == Some("max_tokens")
        || value.get("stop_reason").and_then(Value::as_str) == Some("max_tokens")
        || value.get("choices").and_then(Value::as_array).is_some_and(|cs| {
            cs.iter()
                .any(|c| c.get("finish_reason").and_then(Value::as_str) == Some("length"))
        })
        || [value.get("candidates"), value.pointer("/response/candidates")]
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
            .any(|cs| {
                cs.iter()
                    .any(|c| c.get("finishReason").and_then(Value::as_str) == Some("MAX_TOKENS"))
            })
}

fn chat_envelope(value: &Value) -> Value {
    let mut map = serde_json::Map::new();
    for field in [
        "id",
        "object",
        "created",
        "model",
        "system_fingerprint",
        "service_tier",
        "traceId",
        "responseId",
        "modelVersion",
    ] {
        if let Some(v) = value.get(field) {
            map.insert(field.to_string(), v.clone());
        }
    }
    Value::Object(map)
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.to_string())
}

fn escape_json_string_fragment(raw: &str, out: &mut String) {
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn restore_truncated_json_string(matcher: &Matcher, raw: &str, allow_secret: bool) -> (String, usize, usize) {
    if matcher.is_empty() || raw.is_empty() {
        return (raw.to_string(), 0, 0);
    }
    let mut out = String::with_capacity(raw.len());
    let (mut count, mut withheld, mut in_string, mut escaped, mut pos) = (0, 0, false, false, 0);
    while pos < raw.len() {
        if in_string && !escaped {
            if let Some(pair) = matcher.find_at(raw, pos, None) {
                if pair.secret && !allow_secret {
                    withheld += 1;
                    out.push_str(&pair.token);
                } else {
                    escape_json_string_fragment(&pair.original, &mut out);
                    count += 1;
                }
                pos += pair.token.len();
                continue;
            }
        }
        let ch = raw[pos..].chars().next().unwrap();
        out.push(ch);
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        }
        pos += ch.len_utf8();
    }
    (out, count, withheld)
}

fn looks_json(data: &str) -> bool {
    matches!(data.as_bytes().first(), Some(b'{' | b'[' | b'"' | b'-' | b'0'..=b'9'))
        || ["true", "false", "null"].iter().any(|p| data.starts_with(p))
}

fn protocol_event(name: &str) -> bool {
    name.starts_with("response.")
        || matches!(
            name,
            "message_start"
                | "message_delta"
                | "message_stop"
                | "content_block_start"
                | "content_block_delta"
                | "content_block_stop"
        )
}

struct Event<'a> {
    raw: &'a str,
    data: Option<Cow<'a, str>>,
    name: Option<&'a str>,
    newline: &'static str,
}

fn sse_field(line: &str) -> (&str, &str) {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let (name, value) = line.split_once(':').unwrap_or((line, ""));
    (name, value.strip_prefix(' ').unwrap_or(value))
}

impl<'a> Event<'a> {
    fn parse(raw: &'a str) -> Self {
        let mut data: Option<Cow<'a, str>> = None;
        let mut name = None;
        for line in raw.split_inclusive('\n') {
            let (field, value) = sse_field(line);
            match field {
                "data" => match &mut data {
                    Some(existing) => {
                        let s = existing.to_mut();
                        s.push('\n');
                        s.push_str(value);
                    }
                    None => data = Some(Cow::Borrowed(value)),
                },
                "event" => name = Some(value),
                _ => {}
            }
        }
        Self {
            raw,
            data,
            name,
            newline: if raw.contains("\r\n") { "\r\n" } else { "\n" },
        }
    }

    fn replace_data(&self, value: &Value) -> String {
        let mut output = String::with_capacity(self.raw.len());
        let mut written = false;
        for line in self.raw.split_inclusive('\n') {
            if sse_field(line).0 == "data" {
                if !written {
                    output.push_str(if line.starts_with("data: ") { "data: " } else { "data:" });
                    output.push_str(&value.to_string());
                    output.push_str(if line.ends_with("\r\n") { "\r\n" } else { "\n" });
                    written = true;
                }
            } else {
                output.push_str(line);
            }
        }
        output
    }
}

fn encode(value: &Value, event: Option<&str>, newline: &str) -> String {
    let mut output = String::new();
    if let Some(event) = event {
        output.push_str("event: ");
        output.push_str(event);
        output.push_str(newline);
    }
    output.push_str("data: ");
    output.push_str(&value.to_string());
    output.push_str(newline);
    output.push_str(newline);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(value: Value) -> String {
        encode(&value, None, "\n")
    }

    fn chat(choice: u64, text: &str) -> String {
        frame(json!({"id": "chat_1", "choices": [{"index": choice, "delta": {"content": text}}]}))
    }

    fn values(sse: &str) -> Vec<Value> {
        sse.replace("\r\n", "\n")
            .split("\n\n")
            .filter_map(|raw| Event::parse(raw).data.map(Cow::into_owned))
            .filter(|data| data.trim() != "[DONE]")
            .map(|data| serde_json::from_str(&data).expect("every JSON event must remain valid"))
            .collect()
    }

    fn chat_text(sse: &str, choice: u64, field: &str) -> String {
        let mut text = String::new();
        for value in values(sse) {
            if let Some(choices) = value["choices"].as_array() {
                for c in choices.iter().filter(|c| c["index"] == json!(choice)) {
                    if let Some(s) = c["delta"][field].as_str() {
                        text.push_str(s);
                    }
                }
            }
        }
        text
    }

    #[test]
    fn every_byte_utf8_chinese_and_braille() {
        let text = "中文网络分片 ⟦⠁⠃⣀⣿⟧ 完整";
        let input = chat(0, text) + "data: [DONE]\n\n";
        let mut restorer = SseRestorer::new(PrivacyVault::new());
        let mut output = String::new();
        for &byte in input.as_bytes() {
            output.push_str(&restorer.push_bytes(&[byte]).unwrap());
        }
        let (tail, count) = restorer.finish().unwrap();
        output.push_str(&tail);
        assert_eq!(chat_text(&output, 0, "content"), text);
        assert!(count == 0 && output.ends_with("data: [DONE]\n\n"));
    }

    #[test]
    fn split_token_is_escaped_and_content_is_incremental() {
        let vault = PrivacyVault::new();
        let secret = "原文\"quoted\"\n下一行";
        vault.insert_explicit(secret, "MASK_SECRET", "test");
        let mut restorer = SseRestorer::new(vault);
        let first = restorer.push_bytes(chat(0, "hello MASK_").as_bytes()).unwrap();
        assert_eq!(chat_text(&first, 0, "content"), "hello ");
        let second = restorer.push_bytes(chat(0, "SECRET !").as_bytes()).unwrap();
        let done = restorer.push_bytes(b"data: [DONE]\n\n").unwrap();
        let (tail, count) = restorer.finish().unwrap();
        assert_eq!(
            chat_text(&(first + &second + &done + &tail), 0, "content"),
            format!("hello {secret} !")
        );
        assert_eq!(count, 1);
    }

    #[test]
    fn choices_and_reasoning_never_share_token_prefixes() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("secret", "MASK_SECRET", "test");
        let mut restorer = SseRestorer::new(vault);
        let input = chat(4, "MASK_")
            + &frame(
                json!({"choices": [{"index": 9, "delta": {"content": "SECRET"}}, {"index": 4, "delta": {"reasoning_content": "SECRET"}}]}),
            )
            + "data: [DONE]\n\n";
        let output = restorer.push_bytes(input.as_bytes()).unwrap();
        assert_eq!(chat_text(&output, 4, "content"), "MASK_");
        assert_eq!(chat_text(&output, 9, "content"), "SECRET");
        assert_eq!(chat_text(&output, 4, "reasoning_content"), "SECRET");
        assert_eq!(restorer.finish().unwrap().1, 0);
    }

    #[test]
    fn done_and_eof_flush_tail_before_termination() {
        for with_done in [false, true] {
            let vault = PrivacyVault::new();
            vault.insert_explicit("real", "MASK_SECRET", "test");
            let mut restorer = SseRestorer::new(vault);
            let mut output = restorer.push_bytes(chat(0, "MASK_").as_bytes()).unwrap();
            if with_done {
                output.push_str(&restorer.push_bytes(b"data: [DONE]\n\n").unwrap());
            }
            let (tail, count) = restorer.finish().unwrap();
            output.push_str(&tail);
            assert_eq!((chat_text(&output, 0, "content").as_str(), count), ("MASK_", 0));
            if with_done {
                assert!(tail.is_empty() && output.find("MASK_").unwrap() < output.find("[DONE]").unwrap());
            }
            assert_eq!(restorer.finish().unwrap(), (String::new(), 0));
        }
    }

    #[test]
    fn final_delta_precedes_finish_reason_without_replaying_role() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("real", "MASK_SECRET", "test");
        let mut restorer = SseRestorer::new(vault);
        let input = frame(
            json!({"id": "chat_1", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "prefix MASK_SECRET"}, "finish_reason": "stop"}]}),
        );
        let output = restorer.push_bytes(input.as_bytes()).unwrap();
        assert_eq!(chat_text(&output, 0, "content"), "prefix real");
        let events = values(&output);
        assert_eq!(events.last().unwrap()["choices"][0]["finish_reason"], "stop");
        assert_eq!(
            events
                .iter()
                .filter(|v| v["choices"][0]["delta"].get("role").is_some())
                .count(),
            1
        );
        assert_eq!(restorer.finish().unwrap(), (String::new(), 1));
    }

    #[test]
    fn anthropic_json_fragments_restore_windows_paths_structurally() {
        let vault = PrivacyVault::new();
        let path = "C:\\Users\\alice\\\"private\"\nfile.rs";
        vault.insert_explicit(path, "MASK_PATH", "test");
        let mut restorer = SseRestorer::new(vault);
        let mut input = String::new();
        for fragment in ["{\"path\":\"MASK_", "PATH\",\"unchanged\":\"C:\\\\Temp\"}"] {
            input.push_str(&encode(
                &json!({"type": "content_block_delta", "index": 3, "delta": {"type": "input_json_delta", "partial_json": fragment}}),
                Some("content_block_delta"),
                "\n",
            ));
        }
        input.push_str(&encode(
            &json!({"type": "content_block_stop", "index": 3}),
            Some("content_block_stop"),
            "\n",
        ));
        input.push_str(&frame(json!({"type": "message_stop"})));
        let output = restorer.push_bytes(input.as_bytes()).unwrap();
        let arguments: String = values(&output)
            .iter()
            .filter_map(|v| v["delta"]["partial_json"].as_str())
            .collect();
        let parsed: Value = serde_json::from_str(&arguments).unwrap();
        assert_eq!(parsed["path"], path);
        assert_eq!(parsed["unchanged"], "C:\\Temp");
        assert!(output.find("private").unwrap() < output.find("event: content_block_stop").unwrap());
        assert_eq!(restorer.finish().unwrap(), (String::new(), 1));
    }

    #[test]
    fn tool_names_arguments_and_tools_are_independent() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("C:\\Users\\alice\\file.rs", "MASK_PATH", "test");
        vault.insert_explicit("read_file", "MASK_TOOL", "test");
        let mut restorer = SseRestorer::new(vault);
        let mut input = frame(json!({"choices": [{"index": 2, "delta": {"tool_calls": [
            {"index": 0, "id": "call_0", "type": "function", "function": {"name": "MASK_", "arguments": "{\"path\":\"MASK_"}},
            {"index": 1, "id": "call_1", "type": "function", "function": {"name": "TOOL", "arguments": "{\"path\":\"PATH\"}"}}
        ]}}]}));
        input.push_str(&frame(json!({"choices": [{"index": 2, "delta": {"tool_calls": [{"index": 0, "function": {"name": "TOOL", "arguments": "PATH\"}"}}]}, "finish_reason": "tool_calls"}]})));
        let output = restorer.push_bytes(input.as_bytes()).unwrap();
        let (mut args, mut names, mut ids) = ([String::new(), String::new()], [String::new(), String::new()], 0);
        for value in values(&output) {
            if let Some(tools) = value["choices"][0]["delta"]["tool_calls"].as_array() {
                for tool in tools {
                    let i = tool["index"].as_u64().unwrap() as usize;
                    args[i].push_str(tool["function"]["arguments"].as_str().unwrap_or(""));
                    names[i].push_str(tool["function"]["name"].as_str().unwrap_or(""));
                    ids += usize::from(tool.get("id").is_some());
                }
            }
        }
        assert_eq!(
            serde_json::from_str::<Value>(&args[0]).unwrap()["path"],
            "C:\\Users\\alice\\file.rs"
        );
        assert_eq!(serde_json::from_str::<Value>(&args[1]).unwrap()["path"], "PATH");
        assert_eq!((names, ids), (["read_file".to_string(), "TOOL".to_string()], 2));
        assert_eq!(restorer.finish().unwrap(), (String::new(), 2));
    }

    #[test]
    fn responses_route_by_item_output_and_content_and_flush_scoped_done() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("secret", "MASK_SECRET", "test");
        let mut restorer = SseRestorer::new(vault);
        let mut input = String::new();
        for (id, output, content, delta) in [("a", 0, 0, "MASK_"), ("b", 1, 0, "SECRET"), ("a", 0, 1, "SECRET")] {
            input.push_str(&encode(&json!({"type": "response.output_text.delta", "item_id": id, "output_index": output, "content_index": content, "delta": delta}), Some("response.output_text.delta"), "\n"));
        }
        input.push_str(&frame(
            json!({"type": "response.output_text.done", "item_id": "b", "output_index": 1, "content_index": 0}),
        ));
        input.push_str(&frame(json!({"type": "response.output_text.delta", "item_id": "a", "output_index": 0, "content_index": 0, "delta": "SECRET"})));
        input.push_str(&frame(
            json!({"type": "response.output_item.done", "output_index": 0, "item": {"id": "a"}}),
        ));
        let output = restorer.push_bytes(input.as_bytes()).unwrap();
        let events = values(&output);
        let mut texts = BTreeMap::<(String, u64), String>::new();
        for v in events.iter().filter(|v| v["type"] == "response.output_text.delta") {
            texts
                .entry((
                    v["item_id"].as_str().unwrap().to_owned(),
                    v["content_index"].as_u64().unwrap(),
                ))
                .or_default()
                .push_str(v["delta"].as_str().unwrap());
        }
        assert_eq!(texts[&("a".to_owned(), 0)], "secret");
        assert_eq!(texts[&("a".to_owned(), 1)], "SECRET");
        assert_eq!(texts[&("b".to_owned(), 0)], "SECRET");
        assert_eq!(events.last().unwrap()["type"], "response.output_item.done");
        assert_eq!(restorer.finish().unwrap(), (String::new(), 1));
    }

    #[test]
    fn responses_arguments_are_json_aware() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("C:\\private\\\"quoted\"", "MASK_PATH", "test");
        let mut restorer = SseRestorer::new(vault);
        let mut input = String::new();
        for fragment in ["{\"path\":\"MASK_", "PATH\"}"] {
            input.push_str(&frame(
                json!({"type": "response.function_call_arguments.delta", "item_id": "call", "delta": fragment}),
            ));
        }
        input.push_str(&frame(
            json!({"type": "response.function_call_arguments.done", "item_id": "call"}),
        ));
        let output = restorer.push_bytes(input.as_bytes()).unwrap();
        let arguments: String = values(&output).iter().filter_map(|v| v["delta"].as_str()).collect();
        assert_eq!(
            serde_json::from_str::<Value>(&arguments).unwrap()["path"],
            "C:\\private\\\"quoted\""
        );
        assert_eq!(restorer.finish().unwrap().1, 1);
    }

    #[test]
    fn unknown_events_comments_metadata_and_crlf_are_preserved() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("real", "MASK_SECRET", "test");
        let mut restorer = SseRestorer::new(vault);
        let unknown = ": keepalive\r\nevent: custom\r\nid: 17\r\nretry: 2000\r\ndata: plain 中文\r\ndata: second line\r\n\r\nevent: custom\r\ndata: {\"unknown\":\"MASK_SECRET\"}\r\n\r\n";
        assert_eq!(
            restorer.push_bytes(unknown.as_bytes()).unwrap(),
            unknown.replace("{\"unknown\":\"MASK_SECRET\"}", "{\"unknown\":\"real\"}")
        );
        let known = "event: message\r\nid: 18\r\nretry: 3000\r\ndata: {\"choices\":[{\"index\":0,\r\n: between data lines\r\ndata: \"delta\":{\"content\":\"MASK_SECRET!\"}}]}\r\n\r\n";
        let output = restorer.push_bytes(known.as_bytes()).unwrap();
        assert!(
            output.contains("event: message\r\nid: 18\r\nretry: 3000\r\n")
                && output.contains(": between data lines\r\n")
        );
        assert!(!output.replace("\r\n", "").contains('\n'));
        assert_eq!(chat_text(&output, 0, "content"), "real!");
        assert_eq!(restorer.finish().unwrap().1, 2);
    }

    #[test]
    fn anthropic_snapshots_thinking_and_tool_secrets() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("10.0.0.5", "198.18.0.1", "InternalIp");
        vault.insert_explicit("sk-ant-real-0123456789abcdef", "sk-sem-placeholder-key-0001", "ApiKey");
        vault.insert_explicit("deploy_titan", "fern_moss_100", "IsomorphicSymbol");
        let mut r = SseRestorer::new(vault);
        let ev = |v: Value| encode(&v, v["type"].as_str(), "\n");
        let input = [
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "host 198.18.0"}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": ".1 ok"}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig198.18.0.1"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "fern_moss_100", "input": {}}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"command\": \"curl -H k:sk-sem-placeholder-key-0001 198.18.0.1\"}"}}),
            json!({"type": "content_block_stop", "index": 1}),
            json!({"type": "message_stop"}),
        ]
        .into_iter()
        .map(ev)
        .collect::<String>();
        let out = r.push_bytes(input.as_bytes()).unwrap();
        let events = values(&out);
        let thinking: String = events.iter().filter_map(|v| v["delta"]["thinking"].as_str()).collect();
        assert_eq!(thinking, "host 10.0.0.5 ok");
        assert!(out.contains("\"signature\":\"sig198.18.0.1\""));
        assert!(events.iter().any(|v| v["content_block"]["name"] == "deploy_titan"));
        let args: String = events
            .iter()
            .filter_map(|v| v["delta"]["partial_json"].as_str())
            .collect();
        assert_eq!(
            serde_json::from_str::<Value>(&args).unwrap()["command"],
            "curl -H k:sk-sem-placeholder-key-0001 10.0.0.5"
        );
        assert_eq!(r.withheld(), 1);
    }

    #[test]
    fn gemini_stream_restores_text_and_final_chunk() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("real-secret", "MASK_SECRET", "test");
        let mut r = SseRestorer::new(vault);
        let input = frame(json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "a MASK_"}]}}]}))
            + &frame(
                json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "SECRET b"}]}, "finishReason": "STOP"}]}),
            );
        let out = r.push_bytes(input.as_bytes()).unwrap();
        let text: String = values(&out)
            .iter()
            .flat_map(|v| {
                v["candidates"][0]["content"]["parts"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|p| p["text"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(text, "a real-secret b");
        assert_eq!(values(&out).last().unwrap()["candidates"][0]["finishReason"], "STOP");
    }

    #[test]
    fn cloud_code_wrapped_response_stream_restores_split_key_and_thought_transition() {
        let vault = PrivacyVault::new();
        vault.insert_explicit(
            "sk-wuehbfybhsbchj4564sceuajnchskr",
            "sk-JJx3Ba1m2lUentN1vqsQNaMLY2bZ",
            "ApiKey",
        );
        let mut r = SseRestorer::new(vault);
        let input = frame(
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "thinking about sk-JJx3", "thought": true}, {"text": "sk-JJx3"}]}}]}, "traceId": "trace-cc-1"}),
        ) + &frame(
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "Ba1m2lUentN1vqs"}]}}]}, "traceId": "trace-cc-1"}),
        ) + &frame(
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "QNaMLY2bZ\n这看起来像一个 API 密钥"}]}, "finishReason": "STOP"}]}, "traceId": "trace-cc-1"}),
        );
        let mut out = r.push_bytes(input.as_bytes()).unwrap();
        let (tail, total) = r.finish().unwrap();
        out.push_str(&tail);
        let visible_text: String = values(&out)
            .iter()
            .flat_map(|v| {
                v["response"]["candidates"][0]["content"]["parts"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter(|p| p.get("thought").and_then(Value::as_bool) != Some(true))
            .filter_map(|p| p["text"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            visible_text,
            "sk-wuehbfybhsbchj4564sceuajnchskr\n这看起来像一个 API 密钥"
        );
        assert!(!out.contains("sk-JJx3Ba1m2lUentN1vqsQNaMLY2bZ") && total == 1);
    }

    #[test]
    fn cloud_code_wrapped_tail_flush_preserves_response_envelope_at_eof() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-real-secret-value-123456", "sk-placeholder-value-abcdef", "ApiKey");
        let mut r = SseRestorer::new(vault);
        let input = frame(
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "prefix sk-place"}]}}]}, "traceId": "trace-tail-1"}),
        );
        let mut out = r.push_bytes(input.as_bytes()).unwrap();
        out.push_str(&r.finish().unwrap().0);
        let events = values(&out);
        assert!(events.iter().all(|v| v.pointer("/response/candidates").is_some()));
        let text: String = events
            .iter()
            .flat_map(|v| {
                v["response"]["candidates"][0]["content"]["parts"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|p| p["text"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(text, "prefix sk-place");
    }

    #[test]
    fn chat_chunks_without_index_are_accepted() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("real", "MASK_SECRET", "test");
        let mut r = SseRestorer::new(vault);
        let out = r
            .push_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"MASK_SECRET \"}}]}\n\n")
            .unwrap();
        assert_eq!(values(&out)[0]["choices"][0]["delta"]["content"], "real ");
    }

    #[test]
    fn malformed_utf8_json_and_truncated_streams_return_errors() {
        for bytes in [
            b"data: {bad}\n\n".as_slice(),
            b"data: \xff\n\n".as_slice(),
            b"event: content_block_delta\ndata: not-json\n\n".as_slice(),
        ] {
            let mut restorer = SseRestorer::new(PrivacyVault::new());
            assert_eq!(restorer.push_bytes(bytes).unwrap_err().kind(), ErrorKind::InvalidData);
            assert!(restorer.finish().is_err());
        }
        let mut restorer = SseRestorer::new(PrivacyVault::new());
        assert!(restorer.push_bytes(b"data: {\"x\":1}\n").unwrap().is_empty());
        assert_eq!(restorer.finish().unwrap_err().kind(), ErrorKind::UnexpectedEof);
        let mut restorer = SseRestorer::new(PrivacyVault::new());
        assert!(restorer.push_bytes(b"data: \xe4").unwrap().is_empty());
        assert_eq!(restorer.finish().unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn incomplete_nested_json_errors_before_stop_or_at_eof() {
        for stop in [false, true] {
            let mut restorer = SseRestorer::new(PrivacyVault::new());
            let input = frame(
                json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"x\":\""}}),
            );
            restorer.push_bytes(input.as_bytes()).unwrap();
            if stop {
                let _ = restorer.push_bytes(frame(json!({"type": "content_block_stop", "index": 0})).as_bytes());
            }
            assert_eq!(restorer.finish().unwrap_err().kind(), ErrorKind::InvalidData);
        }

        let vault = PrivacyVault::new();
        vault.insert_explicit(
            "C:\\Users\\alice\\quote\"line\nend",
            "C:\\work\\a1b2c3d4",
            "ProjectPath",
        );
        let mut restorer = SseRestorer::new(vault);
        let mut out = String::new();
        for ev in [
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "edit_file", "input": {}}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"path\":\"C:\\work\\a1b2c3d4"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}}),
            json!({"type": "message_stop"}),
        ] {
            out.push_str(&restorer.push_bytes(frame(ev).as_bytes()).unwrap());
        }
        out.push_str(&restorer.finish().unwrap().0);
        let pj = out
            .split("\n\n")
            .filter_map(|c| c.strip_prefix("data: "))
            .filter_map(|s| serde_json::from_str::<Value>(s).ok())
            .filter_map(|v| {
                v.pointer("/delta/partial_json")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .find(|s| !s.is_empty())
            .expect("expected restored partial_json delta");
        assert_eq!(pj, "{\"path\":\"C:\\\\Users\\\\alice\\\\quote\\\"line\\nend");
    }

    #[test]
    fn responses_custom_tool_call_input_withholds_secrets_for_non_edit_tools() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-real-secret-999", "sk-sem-placeholder-key-0001", "ApiKey");
        let mut restorer = SseRestorer::with_policy(vault, ToolCallSecretPolicy::FileEditsOnly);
        let mut out = String::new();
        for ev in [
            json!({"type": "response.output_item.added", "output_index": 0, "item": {"id": "ct_1", "type": "custom_tool_call", "name": "Bash"}}),
            json!({"type": "response.custom_tool_call_input.delta", "item_id": "ct_1", "output_index": 0, "delta": "{\"content\":\"curl "}),
            json!({"type": "response.custom_tool_call_input.delta", "item_id": "ct_1", "output_index": 0, "delta": "sk-sem-placeholder-key-0001\"}"}),
            json!({"type": "response.custom_tool_call_input.done", "item_id": "ct_1", "output_index": 0}),
        ] {
            out.push_str(&restorer.push_bytes(frame(ev).as_bytes()).unwrap());
        }
        assert!(!out.contains("sk-real-secret-999") && restorer.withheld() == 1);
    }

    #[test]
    fn oversized_sse_pending_event_is_rejected() {
        let mut restorer = SseRestorer::new(PrivacyVault::new());
        let big = vec![b'a'; MAX_SSE_PENDING_BYTES + 1];
        assert_eq!(restorer.push_bytes(&big).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn chat_tool_name_flushes_before_arguments_under_file_edits_policy() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-real-stream-secret-42", "sk-sem-placeholder-key-0042", "ApiKey");
        let mut restorer = SseRestorer::with_policy(vault, ToolCallSecretPolicy::FileEditsOnly);
        let mut out = String::new();
        for ev in [
            json!({"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"edit_fil","arguments":""}}]}}]}),
            json!({"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"e"}}]}}]}),
            json!({"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"content\":\"sk-sem-placeholder-key-0042\"}"}}]}}]}),
            json!({"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}),
        ] {
            out.push_str(&restorer.push_bytes(frame(ev).as_bytes()).unwrap());
        }
        out.push_str(&restorer.finish().unwrap().0);
        assert!(out.contains("sk-real-stream-secret-42"), "{out}");
        assert_eq!(restorer.withheld(), 0);
    }

    #[test]
    fn anthropic_ping_does_not_flush_deferred_content_block_stop() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("C:\\Users\\alice\\app", "C:\\work\\a1b2c3d4", "ProjectPath");
        let mut restorer = SseRestorer::new(vault);
        let mut out = String::new();
        for ev in [
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "edit_file", "input": {}}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"path\":\"C:\\work\\a1b2c3d4"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "ping"}),
            json!({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}}),
            json!({"type": "message_stop"}),
        ] {
            out.push_str(&restorer.push_bytes(frame(ev).as_bytes()).unwrap());
        }
        out.push_str(&restorer.finish().unwrap().0);
        let ping_pos = out.find("\"type\":\"ping\"").unwrap();
        let stop_pos = out.find("\"type\":\"content_block_stop\"").unwrap();
        assert!(
            ping_pos < stop_pos,
            "ping should pass through before deferred stop: {out}"
        );
    }
}
