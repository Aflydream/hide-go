use crate::vault::{Matcher, PrivacyVault};
use std::sync::Arc;

/// Hard upper bound on lookahead bytes retained across incomplete stream chunks.
pub(crate) const MAX_PENDING_BUFFER_BYTES: usize = 1024 * 1024;

/// Streaming restorer with sliding-window lookahead and lock-free generation caching.
pub struct StreamRestorer {
    vault: PrivacyVault,
    scope: Option<String>,
    matcher: Arc<Matcher>,
    cached_gen: u64,
    pending_buffer: String,
    left: Option<char>,
    allow_secret: bool,
    total_restored: usize,
    withheld: usize,
}

impl StreamRestorer {
    pub fn new(vault: PrivacyVault) -> Self {
        Self::with_secret_policy(vault, true)
    }

    pub fn with_secret_policy(vault: PrivacyVault, allow_secret: bool) -> Self {
        Self::with_secret_policy_scoped(vault, None, allow_secret)
    }

    pub fn with_secret_policy_scoped(vault: PrivacyVault, scope: Option<String>, allow_secret: bool) -> Self {
        let cached_gen = vault.generation();
        let matcher = vault.matcher_for_scope(scope.as_deref());
        Self {
            vault,
            scope,
            matcher,
            cached_gen,
            pending_buffer: String::new(),
            left: None,
            allow_secret,
            total_restored: 0,
            withheld: 0,
        }
    }

    pub fn restored(&self) -> usize {
        self.total_restored
    }

    pub fn withheld(&self) -> usize {
        self.withheld
    }

    pub fn has_pending(&self) -> bool {
        !self.pending_buffer.is_empty()
    }

    /// Zero-allocation fast pass-through when nothing is buffered and `chunk` cannot contain or start any token.
    #[inline]
    pub(crate) fn try_pass_through(&mut self, chunk: &str, matcher: &Matcher) -> bool {
        if !self.pending_buffer.is_empty() {
            return false;
        }
        let cb = chunk.as_bytes();
        if !matcher.is_empty()
            && (matcher.has_any_2byte_prefix(cb) || cb.last().is_some_and(|&b| matcher.starts_any_token(b)))
        {
            return false;
        }
        self.left = chunk.chars().next_back().or(self.left);
        true
    }

    fn refresh(&mut self) {
        let gen = self.vault.generation();
        if gen != self.cached_gen {
            self.matcher = self.vault.matcher_for_scope(self.scope.as_deref());
            self.cached_gen = gen;
        }
    }

    /// Push a new incoming stream chunk and return the safely restored prefix that can be emitted immediately.
    pub fn push_chunk(&mut self, chunk: &str) -> String {
        self.refresh();
        let matcher = self.matcher.clone();
        self.push_chunk_with_matcher(chunk, &matcher)
    }

    pub(crate) fn push_chunk_with_matcher(&mut self, chunk: &str, matcher: &Matcher) -> String {
        if chunk.is_empty() && self.pending_buffer.is_empty() {
            return String::new();
        }
        if matcher.is_empty() {
            if self.pending_buffer.is_empty() {
                self.left = chunk.chars().next_back().or(self.left);
                return chunk.to_owned();
            }
            self.pending_buffer.push_str(chunk);
            self.left = self.pending_buffer.chars().next_back().or(self.left);
            return std::mem::take(&mut self.pending_buffer);
        }

        if self.pending_buffer.is_empty() {
            let cb = chunk.as_bytes();
            if !matcher.has_any_2byte_prefix(cb) && !cb.last().is_some_and(|&b| matcher.starts_any_token(b)) {
                self.left = chunk.chars().next_back().or(self.left);
                return chunk.to_owned();
            }
        }
        self.pending_buffer.push_str(chunk);
        let buf = std::mem::take(&mut self.pending_buffer);
        let max_len = matcher.max_token_len();
        let bytes = buf.as_bytes();
        let mut output = String::with_capacity(buf.len());
        let mut pos = 0usize;

        while pos < buf.len() {
            let tail_start = buf.len().saturating_sub(max_len);
            if pos < tail_start {
                let next_hit = matcher
                    .first_token_match_start(&buf[pos..])
                    .map_or(tail_start, |rel| (pos + rel).min(tail_start));
                if next_hit > pos {
                    let mut safe = next_hit;
                    while safe > pos && !buf.is_char_boundary(safe) {
                        safe -= 1;
                    }
                    if safe > pos {
                        output.push_str(&buf[pos..safe]);
                        pos = safe;
                        continue;
                    }
                }
            }
            let rem = &buf[pos..];
            let can_start = if pos + 1 < bytes.len() {
                matcher.starts_any_2bytes(bytes[pos], bytes[pos + 1])
            } else {
                matcher.starts_any_token(bytes[pos])
            };
            if !can_start {
                let mut next = pos + 1;
                while next + 1 < bytes.len() && !matcher.starts_any_2bytes(bytes[next], bytes[next + 1]) {
                    next += 1;
                }
                if next + 1 == bytes.len() && !matcher.starts_any_token(bytes[next]) {
                    next = bytes.len();
                }
                while next > pos && !buf.is_char_boundary(next) {
                    next -= 1;
                }
                if next == pos {
                    let ch = rem.chars().next().unwrap();
                    output.push(ch);
                    pos += ch.len_utf8();
                } else {
                    output.push_str(&buf[pos..next]);
                    pos = next;
                }
                continue;
            }
            match matcher.probe_at(&buf, pos, self.left, rem.len() <= MAX_PENDING_BUFFER_BYTES) {
                crate::vault::TokenProbe::Prefix => break,
                crate::vault::TokenProbe::Match(pair) => {
                    let at_tail = pos + pair.token.len() == buf.len();
                    let word_final = pair.token.chars().next_back().is_some_and(crate::vault::is_word_char);
                    if at_tail && word_final && rem.len() <= MAX_PENDING_BUFFER_BYTES {
                        break;
                    }
                    if pair.secret && !self.allow_secret {
                        output.push_str(&pair.token);
                        self.withheld += 1;
                    } else {
                        output.push_str(&pair.original);
                        self.total_restored += 1;
                    }
                    pos += pair.token.len();
                }
                crate::vault::TokenProbe::None => {
                    let Some(ch) = rem.chars().next() else { break };
                    output.push(ch);
                    pos += ch.len_utf8();
                }
            }
        }
        if pos > 0 {
            self.left = buf[..pos].chars().next_back();
        }
        self.pending_buffer = buf[pos..].to_string();
        output
    }

    /// Flush remaining buffered content when the stream ends.
    pub fn finish(&mut self) -> (String, usize) {
        self.refresh();
        let matcher = self.matcher.clone();
        self.finish_with_matcher(&matcher)
    }

    pub(crate) fn finish_with_matcher(&mut self, matcher: &Matcher) -> (String, usize) {
        let remaining = std::mem::take(&mut self.pending_buffer);
        if remaining.is_empty() {
            return (String::new(), self.total_restored);
        }
        let (restored, count, withheld) = matcher.restore(&remaining, self.left, self.allow_secret);
        self.left = remaining.chars().next_back().or(self.left);
        self.total_restored += count;
        self.withheld += withheld;
        (restored, self.total_restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(vault: &PrivacyVault, chunks: &[&str]) -> String {
        let mut s = StreamRestorer::new(vault.clone());
        let mut out: String = chunks.iter().map(|c| s.push_chunk(c)).collect();
        out.push_str(&s.finish().0);
        out
    }

    #[test]
    fn streaming_matches_batch_without_rescanning_originals() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("note: TOKEN_B", "TOKEN_A", "x");
        vault.insert_explicit("real-b", "TOKEN_B", "x");
        assert_eq!(stream(&vault, &["TOKEN_A "]), vault.restore_plain_text("TOKEN_A ").0);
        assert_eq!(stream(&vault, &["TOKEN_A "]), "note: TOKEN_B ");
    }

    #[test]
    fn identifier_boundary_holds_across_chunks() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("real", "MASK", "x");
        assert_eq!(stream(&vault, &["XX", "MASK done"]), "XXMASK done");
        assert_eq!(stream(&vault, &["XX ", "MASK done"]), "XX real done");
    }

    #[test]
    fn every_split_point_equals_batch() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("10.0.0.10", "198.18.0.1", "InternalIp");
        vault.insert_explicit("10.0.0.19", "198.18.0.19", "InternalIp");
        vault.insert_explicit("real_fn", "fern_moss_100", "IsomorphicSymbol");
        let text = "at 198.18.0.19:80 and 198.18.0.1 call fern_moss_100() not xfern_moss_100";
        let batch = vault.restore_plain_text(text).0;
        for i in 0..text.len() {
            if text.is_char_boundary(i) {
                assert_eq!(stream(&vault, &[&text[..i], &text[i..]]), batch, "split at {i}");
            }
        }
    }
}
