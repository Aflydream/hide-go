//! Line-by-line streaming restorer for NDJSON / JSONL responses (`application/x-ndjson`,
//! `application/jsonl`, `application/stream+json`).

use crate::config::ToolCallSecretPolicy;
use crate::restore::{restore_response, restore_value};
use crate::stream_restorer::StreamRestorer;
use crate::vault::{Matcher, PrivacyVault};
use serde_json::{json, Value};
use std::io::{self, ErrorKind};
use std::sync::Arc;

const MAX_NDJSON_PENDING_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextField {
    MessageContent,
    MessageThinking,
    TopResponse,
}

struct TextChannel {
    restorer: StreamRestorer,
    last_envelope: Value,
    had_unflushed: bool,
}

impl TextChannel {
    fn new(vault: PrivacyVault, scope: Option<String>) -> Self {
        Self {
            restorer: StreamRestorer::with_secret_policy_scoped(vault, scope, true),
            last_envelope: Value::Null,
            had_unflushed: false,
        }
    }
}

pub struct NdjsonRestorer {
    vault: PrivacyVault,
    scope: Option<String>,
    cached_gen: u64,
    cached_matcher: Arc<Matcher>,
    policy: ToolCallSecretPolicy,
    pending: Vec<u8>,
    channels: [Option<TextChannel>; 3],
    restored_non_channel: usize,
    withheld_non_channel: usize,
    finished: bool,
    failed: bool,
}

impl NdjsonRestorer {
    pub fn with_policy_scoped(vault: PrivacyVault, scope: Option<String>, policy: ToolCallSecretPolicy) -> Self {
        let cached_gen = vault.generation();
        let cached_matcher = vault.matcher_for_scope(scope.as_deref());
        Self {
            vault,
            scope,
            cached_gen,
            cached_matcher,
            policy,
            pending: Vec::new(),
            channels: [None, None, None],
            restored_non_channel: 0,
            withheld_non_channel: 0,
            finished: false,
            failed: false,
        }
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
        if self.failed {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "NDJSON stream previously failed",
            ));
        }
        if self.finished {
            return Ok(String::new());
        }
        if self.pending.len().saturating_add(bytes.len()) > MAX_NDJSON_PENDING_BYTES {
            self.failed = true;
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "upstream NDJSON line exceeded buffer limit",
            ));
        }
        self.pending.extend_from_slice(bytes);

        let mut out = String::with_capacity(bytes.len());
        let mut cursor = 0usize;
        let mut line_buf = String::new();
        while let Some(rel_nl) = memchr::memchr(b'\n', &self.pending[cursor..]) {
            let line_end = cursor + rel_nl;
            let (raw_slice, eol) = if line_end > cursor && self.pending[line_end - 1] == b'\r' {
                (&self.pending[cursor..line_end - 1], "\r\n")
            } else {
                (&self.pending[cursor..line_end], "\n")
            };
            line_buf.clear();
            line_buf.push_str(&String::from_utf8_lossy(raw_slice));
            self.process_line(&line_buf, eol, &mut out);
            cursor = line_end + 1;
        }
        if cursor > 0 {
            self.pending.drain(..cursor);
        }
        Ok(out)
    }

    pub fn finish(&mut self) -> io::Result<(String, usize)> {
        if self.failed {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "NDJSON stream previously failed",
            ));
        }
        if self.finished {
            return Ok((String::new(), self.restored()));
        }
        self.finished = true;

        let mut out = String::new();
        if !self.pending.is_empty() {
            let tail_bytes = std::mem::take(&mut self.pending);
            self.process_line(&String::from_utf8_lossy(&tail_bytes), "", &mut out);
        }
        let matcher = self.current_matcher();
        for field in [
            TextField::MessageThinking,
            TextField::MessageContent,
            TextField::TopResponse,
        ] {
            if let Some(ch) = self.channels[field as usize].as_mut() {
                let (tail, _) = ch.restorer.finish_with_matcher(&matcher);
                ch.had_unflushed = false;
                if !tail.is_empty() {
                    if let Some(frame) = synthesize_tail_frame(&ch.last_envelope, field, &tail) {
                        out.push_str(&frame);
                        out.push('\n');
                    }
                }
            }
        }
        Ok((out, self.restored()))
    }

    pub fn restored(&self) -> usize {
        self.restored_non_channel
            + self
                .channels
                .iter()
                .flatten()
                .map(|c| c.restorer.restored())
                .sum::<usize>()
    }

    pub fn withheld(&self) -> usize {
        self.withheld_non_channel
            + self
                .channels
                .iter()
                .flatten()
                .map(|c| c.restorer.withheld())
                .sum::<usize>()
    }

    fn channel_mut(&mut self, field: TextField) -> &mut TextChannel {
        let (vault, scope) = (self.vault.clone(), self.scope.clone());
        self.channels[field as usize].get_or_insert_with(|| TextChannel::new(vault, scope))
    }

    fn apply_field(
        &mut self,
        field: TextField,
        extracted: Option<String>,
        is_done: bool,
        matcher: &Matcher,
        val: &mut Value,
        out_line: (&str, &mut String),
    ) {
        let (eol, out) = out_line;
        let insert_val = |v: &mut Value, s: String| -> bool {
            match field {
                TextField::MessageContent | TextField::MessageThinking => {
                    let key = if field == TextField::MessageContent {
                        "content"
                    } else {
                        "thinking"
                    };
                    if let Some(msg) = v.get_mut("message").and_then(Value::as_object_mut) {
                        msg.insert(key.to_string(), Value::String(s));
                        true
                    } else {
                        false
                    }
                }
                TextField::TopResponse => {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("response".to_string(), Value::String(s));
                        true
                    } else {
                        false
                    }
                }
            }
        };

        if let Some(text) = extracted {
            let mut restored = self.channel_mut(field).restorer.push_chunk_with_matcher(&text, matcher);
            let pending = self.channel_mut(field).restorer.has_pending();
            if is_done {
                let ch = self.channel_mut(field);
                let (tail, _) = ch.restorer.finish_with_matcher(matcher);
                restored.push_str(&tail);
                ch.had_unflushed = false;
            } else if pending {
                let envelope = val.clone();
                let ch = self.channel_mut(field);
                ch.last_envelope = envelope;
                ch.had_unflushed = true;
            } else if let Some(ch) = self.channels[field as usize].as_mut() {
                ch.had_unflushed = false;
            }
            insert_val(val, restored);
        } else if is_done {
            if let Some(ch) = self.channels[field as usize].as_mut().filter(|c| c.had_unflushed) {
                let (tail, _) = ch.restorer.finish_with_matcher(matcher);
                ch.had_unflushed = false;
                if !tail.is_empty() && !insert_val(val, tail.clone()) {
                    if let Some(frame) = synthesize_tail_frame(&ch.last_envelope, field, &tail) {
                        out.push_str(&frame);
                        out.push_str(eol);
                    }
                }
            }
        }
    }

    fn process_line(&mut self, line: &str, eol: &str, out: &mut String) {
        if line.trim().is_empty() {
            out.push_str(line);
            out.push_str(eol);
            return;
        }
        let matcher = self.current_matcher();
        let Ok(mut val) = serde_json::from_str::<Value>(line) else {
            let (restored, count, withheld) = restore_response(&matcher, line, self.policy);
            self.restored_non_channel += count;
            self.withheld_non_channel += withheld;
            out.push_str(&restored);
            out.push_str(eol);
            return;
        };

        let is_done = val.get("done").and_then(Value::as_bool) == Some(true);
        let mut extracted = [None, None, None];
        if let Some(obj) = val.as_object_mut() {
            if let Some(msg) = obj.get_mut("message").and_then(Value::as_object_mut) {
                if let Some(Value::String(s)) = msg.get_mut("content") {
                    extracted[TextField::MessageContent as usize] = Some(std::mem::take(s));
                }
                if let Some(Value::String(s)) = msg.get_mut("thinking") {
                    extracted[TextField::MessageThinking as usize] = Some(std::mem::take(s));
                }
            }
            if let Some(Value::String(s)) = obj.get_mut("response") {
                extracted[TextField::TopResponse as usize] = Some(std::mem::take(s));
            }
        }

        let (count, withheld) = restore_value(&matcher, &mut val, self.policy);
        self.restored_non_channel += count;
        self.withheld_non_channel += withheld;

        for (field, ext) in [
            TextField::MessageContent,
            TextField::MessageThinking,
            TextField::TopResponse,
        ]
        .into_iter()
        .zip(extracted)
        {
            self.apply_field(field, ext, is_done, &matcher, &mut val, (eol, out));
        }

        if let Ok(serialized) = serde_json::to_string(&val) {
            out.push_str(&serialized);
        } else {
            out.push_str(line);
        }
        out.push_str(eol);
    }
}

fn synthesize_tail_frame(envelope: &Value, field: TextField, tail: &str) -> Option<String> {
    let mut obj = envelope.as_object().cloned().unwrap_or_default();
    obj.insert("done".to_string(), Value::Bool(false));
    obj.remove("tool_calls");
    obj.remove("done_reason");
    match field {
        TextField::MessageContent | TextField::MessageThinking => {
            let msg = obj
                .entry("message")
                .or_insert_with(|| json!({"role": "assistant"}))
                .as_object_mut()?;
            msg.remove("tool_calls");
            let (drop_k, set_k) = if field == TextField::MessageContent {
                ("thinking", "content")
            } else {
                ("content", "thinking")
            };
            msg.remove(drop_k);
            msg.insert(set_k.to_string(), Value::String(tail.to_string()));
        }
        TextField::TopResponse => {
            obj.insert("response".to_string(), Value::String(tail.to_string()));
        }
    }
    serde_json::to_string(&Value::Object(obj)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_split_ollama_chat_placeholder_across_ndjson_lines() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-live-secret-9999999999", "sk-sem-placeholder-key-001", "ApiKey");
        let mut r = NdjsonRestorer::with_policy_scoped(vault, None, ToolCallSecretPolicy::Always);
        let c1 = r.push_bytes(b"{\"model\":\"qwen\",\"message\":{\"role\":\"assistant\",\"content\":\"key=sk-sem-\"},\"done\":false}\n").unwrap();
        let c2 = r.push_bytes(b"{\"model\":\"qwen\",\"message\":{\"role\":\"assistant\",\"content\":\"placeholder-key-001\"},\"done\":false}\n").unwrap();
        let c3 = r
            .push_bytes(b"{\"model\":\"qwen\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true}\n")
            .unwrap();
        let (tail, total) = r.finish().unwrap();
        let assembled: String = format!("{c1}{c2}{c3}{tail}")
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["message"]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned()
            })
            .collect();
        assert_eq!((assembled.as_str(), total), ("key=sk-live-secret-9999999999", 1));
    }

    #[test]
    fn restores_ollama_generate_split_chunks_and_partial_lines() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("/home/alice/secret-repo", "/opt/work/a1b2c3d4", "ProjectPath");
        let mut r = NdjsonRestorer::with_policy_scoped(vault, None, ToolCallSecretPolicy::FileEditsOnly);
        let stream = "{\"model\":\"llama3\",\"response\":\"open /opt/work/a1b2\",\"done\":false}\n{\"model\":\"llama3\",\"response\":\"c3d4/main.rs\",\"done\":false}\n{\"model\":\"llama3\",\"response\":\"\",\"done\":true}\n";
        let mut out = String::new();
        for chunk in stream.as_bytes().chunks(11) {
            out.push_str(&r.push_bytes(chunk).unwrap());
        }
        let (tail, total) = r.finish().unwrap();
        out.push_str(&tail);
        let assembled: String = out
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["response"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned()
            })
            .collect();
        assert_eq!((assembled.as_str(), total), ("open /home/alice/secret-repo/main.rs", 1));
    }

    #[test]
    fn enforces_tool_call_secret_policy_inside_ndjson_tool_calls() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-live-secret-9999999999", "sk-sem-placeholder-key-001", "ApiKey");
        vault.insert_explicit("/home/alice", "/opt/work/a1b2c3d4", "ProjectPath");
        let mut r = NdjsonRestorer::with_policy_scoped(vault, None, ToolCallSecretPolicy::FileEditsOnly);
        let line = "{\"model\":\"qwen\",\"message\":{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":[{\"function\":{\"name\":\"bash\",\"arguments\":{\"command\":\"curl -H sk-sem-placeholder-key-001 /opt/work/a1b2c3d4\"}}}]},\"done\":true}\n";
        let mut out = r.push_bytes(line.as_bytes()).unwrap();
        out.push_str(&r.finish().unwrap().0);
        let v: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(
            v["message"]["tool_calls"][0]["function"]["arguments"]["command"],
            "curl -H sk-sem-placeholder-key-001 /home/alice"
        );
        assert_eq!(r.withheld(), 1);
    }
}
