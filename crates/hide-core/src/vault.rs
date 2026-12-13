use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use once_cell::sync::OnceCell;
use parking_lot::{Mutex, RwLock};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::atomic::{compiler_fence, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use uuid::Uuid;

/// Upper bound on live mappings. Older, least recently used non-secret entries are evicted first.
pub const MAX_VAULT_ENTRIES: usize = 50_000;
/// Hard ceiling even for credential-pinned entries so memory stays bounded under sustained load.
const HARD_MAX_VAULT_ENTRIES: usize = 100_000;
const EVICT_BATCH: usize = 5_000;
/// Maximum JSON nesting depth (including nested JSON-encoded strings) to prevent stack overflow.
pub(crate) const MAX_JSON_DEPTH: usize = 64;

/// A single entry in the bidirectional semantic vault.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultEntry {
    pub token: String,
    pub original_masked: String,
    pub original_raw: String,
    pub category: String,
    pub hit_count: usize,
    /// True when the original contains credential material (keys, passwords, DB URLs).
    pub secret: bool,
    #[serde(skip)]
    last_used: u64,
    #[serde(skip)]
    pub(crate) scope: Option<String>,
    /// True for restoration-only separator/case aliases that stay hidden from UI tables.
    #[serde(skip)]
    pub(crate) alias: bool,
}

impl std::fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEntry")
            .field("token", &self.token)
            .field("original_masked", &self.original_masked)
            .field("original_raw", &"[REDACTED]")
            .field("category", &self.category)
            .field("hit_count", &self.hit_count)
            .field("secret", &self.secret)
            .field("last_used", &self.last_used)
            .field("scope", &self.scope)
            .field("alias", &self.alias)
            .finish()
    }
}

/// Internal vault record keeping hot hit/LRU counters atomic so cache hits need only a read lock.
struct VaultRecord {
    entry: VaultEntry,
    hit_count: AtomicUsize,
    last_used: AtomicU64,
}

impl VaultRecord {
    fn new(entry: VaultEntry) -> Self {
        let hit_count = AtomicUsize::new(entry.hit_count);
        let last_used = AtomicU64::new(entry.last_used);
        Self {
            entry,
            hit_count,
            last_used,
        }
    }

    #[inline]
    fn touch(&self, tick: u64) {
        self.hit_count.fetch_add(1, Ordering::Relaxed);
        self.last_used.store(tick, Ordering::Relaxed);
    }

    fn snapshot(&self) -> VaultEntry {
        let mut e = self.entry.clone();
        e.hit_count = self.hit_count.load(Ordering::Relaxed);
        e.last_used = self.last_used.load(Ordering::Relaxed);
        e
    }
}

#[derive(Debug, Clone, Copy)]
pub enum DerivedContext {
    PlainText,
    JsonPayload,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
enum RegistrationKey {
    Original(Option<String>, String),
    Json(Option<String>, String),
    Derived(Option<String>, String, String, bool),
}

struct EntrySpec<'a> {
    raw_value: &'a str,
    category: &'a str,
    key: RegistrationKey,
    json_value: Option<Value>,
    secret: bool,
    scope: Option<String>,
}

impl<'a> EntrySpec<'a> {
    fn original(scope: Option<&str>, raw_value: &'a str, category: &'a str) -> Self {
        let s = scope.map(str::to_string);
        Self {
            raw_value,
            category,
            key: RegistrationKey::Original(s.clone(), raw_value.to_string()),
            json_value: None,
            secret: is_secret_category(category),
            scope: s,
        }
    }

    fn json(scope: Option<&str>, raw_value: &'a str, value: &Value, category: &'a str) -> Self {
        let s = scope.map(str::to_string);
        Self {
            raw_value,
            category,
            key: RegistrationKey::Json(s.clone(), raw_value.to_string()),
            json_value: Some(value.clone()),
            secret: is_secret_category(category),
            scope: s,
        }
    }
}

/// Categories whose originals are credentials.
pub fn is_secret_category(category: &str) -> bool {
    matches!(
        category,
        "ApiKey" | "PrivateKey" | "DatabaseUrl" | "EnvSecret" | "CipherGarble"
    )
}

struct SecretKey {
    bytes: [u8; 32],
    hmac_key: hmac::Key,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl SecretKey {
    fn from_bytes(bytes: [u8; 32]) -> Self {
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &bytes);
        Self { bytes, hmac_key }
    }
}

impl Default for SecretKey {
    fn default() -> Self {
        Self::from_bytes(generate_ephemeral_key())
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

#[derive(Default)]
struct VaultInner {
    source_to_token: FxHashMap<RegistrationKey, String>,
    token_to_real: FxHashMap<String, VaultRecord>,
    json_values: FxHashMap<String, Value>,
    counters: FxHashMap<String, usize>,
    scope_generations: FxHashMap<Option<String>, u64>,
    primary_count: usize,
    secret_count: usize,
    clear_generation: u64,
    generation: u64,
}

impl Drop for VaultInner {
    fn drop(&mut self) {
        for rec in self.token_to_real.values_mut() {
            zeroize_string(&mut rec.entry.original_raw);
        }
        for (mut key, _) in self.source_to_token.drain() {
            zeroize_registration_key(&mut key);
        }
    }
}

fn zeroize_registration_key(key: &mut RegistrationKey) {
    match key {
        RegistrationKey::Original(_, raw) | RegistrationKey::Json(_, raw) => zeroize_string(raw),
        RegistrationKey::Derived(_, _, orig, _) => zeroize_string(orig),
    }
}

impl std::fmt::Debug for VaultInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultInner")
            .field("entries", &self.token_to_real.len())
            .field("primary_count", &self.primary_count)
            .field("generation", &self.generation)
            .finish()
    }
}

fn zeroize_string(s: &mut String) {
    // SAFETY: writing zero bytes (`\0`, valid ASCII UTF-8) over initialized bytes preserves UTF-8.
    zeroize_bytes(unsafe { s.as_bytes_mut() });
    s.clear();
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn generate_ephemeral_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    if SystemRandom::new().fill(&mut key).is_ok() {
        return key;
    }
    let mut hasher = Sha256::new();
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    key.copy_from_slice(&hasher.finalize());
    key
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BoundaryFlags {
    first_num: bool,
    last_num: bool,
    bare_ident: bool,
}

impl BoundaryFlags {
    pub(crate) fn of(s: &str) -> Self {
        let first_num = s.chars().next().is_some_and(char::is_numeric);
        let last_num = s.chars().next_back().is_some_and(char::is_numeric);
        Self {
            first_num,
            last_num,
            bare_ident: is_bare_ident_token(s),
        }
    }

    #[inline]
    pub(crate) fn check(self, text: &str, pos: usize, len: usize, left: Option<char>) -> bool {
        let previous = text[..pos].chars().next_back().or(left);
        let next = text[pos + len..].chars().next();
        if (self.first_num && previous.is_some_and(char::is_numeric))
            || (self.last_num && next.is_some_and(char::is_numeric))
        {
            return false;
        }
        !self.bare_ident || (!previous.is_some_and(is_word_char) && !next.is_some_and(is_word_char))
    }
}

/// One token -> original mapping as seen by the restorer.
#[derive(Debug, Clone)]
pub struct Pair {
    pub token: String,
    pub original: String,
    pub secret: bool,
    pub alias: bool,
    tok_flags: BoundaryFlags,
    orig_flags: BoundaryFlags,
}

#[derive(Debug, Default)]
struct TrieNode {
    next: Vec<(u8, usize)>,
    pair_idx: Option<usize>,
}

impl TrieNode {
    #[inline]
    fn child(&self, b: u8) -> Option<usize> {
        self.next
            .binary_search_by_key(&b, |&(k, _)| k)
            .ok()
            .map(|idx| self.next[idx].1)
    }

    fn insert_edge(&mut self, b: u8, child: usize) {
        match self.next.binary_search_by_key(&b, |&(k, _)| k) {
            Ok(idx) => self.next[idx].1 = child,
            Err(idx) => self.next.insert(idx, (b, child)),
        }
    }
}

pub enum TokenProbe<'a> {
    None,
    Prefix,
    Match(&'a Pair),
}

/// Immutable lookup structure built from a vault snapshot. Uses lazy SIMD-accelerated Aho-Corasick
/// automatons + `memchr` / 2-byte bitset prefilters for bulk scanning/restoration/remasking and a compact
/// trie for streaming prefix checks.
pub struct Matcher {
    pairs: Vec<Pair>,
    trie: Vec<TrieNode>,
    root_next: [u32; 256],
    prefix2_bits: Option<Box<[u64; 1024]>>,
    min_len: usize,
    max_len: usize,
    distinct_first: [u8; 3],
    distinct_first_len: u8,
    has_secret_tokens: bool,
    json_values: FxHashMap<String, Value>,
    token_ac: OnceCell<Option<AhoCorasick>>,
    secret_token_ac: OnceCell<Option<AhoCorasick>>,
    by_original_first: Box<[Vec<usize>; 256]>,
    secret_orig_pairs: Vec<usize>,
    secret_orig_min_len: usize,
    secret_orig_first: [u8; 3],
    secret_orig_first_len: u8,
    secret_orig_ac: OnceCell<Option<AhoCorasick>>,
    /// `(pair_idx, percent_encoded_original, ends_with_pct_escape)`
    pct_secrets: Vec<(usize, String, bool)>,
    pct_secret_ac: OnceCell<Option<AhoCorasick>>,
    /// Lazy automaton over all non-alias originals for `reseal()`.
    orig_entries: Vec<usize>,
    orig_ac: OnceCell<Option<AhoCorasick>>,
}

impl std::fmt::Debug for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Matcher")
            .field("pairs", &self.pairs.len())
            .field("max_len", &self.max_len)
            .field("has_remaskable_secrets", &(!self.secret_orig_pairs.is_empty()))
            .finish()
    }
}

impl Default for Matcher {
    fn default() -> Self {
        Self {
            pairs: Vec::new(),
            trie: Vec::new(),
            root_next: [0u32; 256],
            prefix2_bits: None,
            min_len: 0,
            max_len: 0,
            distinct_first: [0u8; 3],
            distinct_first_len: 0,
            has_secret_tokens: false,
            json_values: FxHashMap::default(),
            token_ac: OnceCell::new(),
            secret_token_ac: OnceCell::new(),
            by_original_first: Box::new(std::array::from_fn(|_| Vec::new())),
            secret_orig_pairs: Vec::new(),
            secret_orig_min_len: 0,
            secret_orig_first: [0u8; 3],
            secret_orig_first_len: 0,
            secret_orig_ac: OnceCell::new(),
            pct_secrets: Vec::new(),
            pct_secret_ac: OnceCell::new(),
            orig_entries: Vec::new(),
            orig_ac: OnceCell::new(),
        }
    }
}

#[inline]
pub(crate) fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

pub(crate) fn make_pct_secret(raw: &str) -> Option<(String, bool)> {
    if !raw.bytes().any(|b| !is_rfc3986_unreserved(b)) {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if is_rfc3986_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    if out.len() <= raw.len() {
        return None;
    }
    let pb = out.as_bytes();
    let ends_esc = pb.len() >= 3
        && pb[pb.len() - 3] == b'%'
        && pb[pb.len() - 2].is_ascii_hexdigit()
        && pb[pb.len() - 1].is_ascii_hexdigit();
    Some((out, ends_esc))
}

#[inline]
pub(crate) fn overlaps_sorted_range(ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    if ranges.is_empty() {
        return false;
    }
    let idx = ranges.partition_point(|&(a, _)| a < end);
    idx > 0 && ranges[idx - 1].1 > start
}

#[inline]
pub(crate) fn next_char_boundary(text: &str, pos: usize) -> usize {
    if pos >= text.len() {
        return text.len();
    }
    let mut next = pos + 1;
    while next < text.len() && !text.is_char_boundary(next) {
        next += 1;
    }
    next
}

#[inline]
pub(crate) fn pct_boundary_ok(bytes: &[u8], cand: usize, end: usize, ends_with_esc: bool) -> bool {
    let left_ok = cand == 0 || (!bytes[cand - 1].is_ascii_alphanumeric() && !matches!(bytes[cand - 1], b'_' | b'%'));
    let right_ok = end >= bytes.len() || ends_with_esc || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
    left_ok && right_ok
}

pub(crate) fn pct_matches_slice(haystack: &[u8], pattern: &[u8]) -> bool {
    if haystack.len() < pattern.len() {
        return false;
    }
    let mut i = 0usize;
    while i < pattern.len() {
        let (hb, pb) = (haystack[i], pattern[i]);
        if pb == b'%' && i + 2 < pattern.len() {
            if hb != b'%'
                || !haystack[i + 1].eq_ignore_ascii_case(&pattern[i + 1])
                || !haystack[i + 2].eq_ignore_ascii_case(&pattern[i + 2])
            {
                return false;
            }
            i += 3;
        } else {
            if hb != pb {
                return false;
            }
            i += 1;
        }
    }
    true
}

pub(crate) fn has_pct_escape(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'%', bytes)
        .any(|i| i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit())
}

pub(crate) fn shift_and_merge_ranges(
    existing: &[(usize, usize)],
    edits: &[(usize, usize, usize)],
) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(existing.len() + edits.len());
    let (mut ei, mut delta) = (0usize, 0isize);
    for &(orig_s, orig_e, new_len) in edits {
        while ei < existing.len() && existing[ei].1 <= orig_s {
            let (s, e) = existing[ei];
            out.push(((s as isize + delta) as usize, (e as isize + delta) as usize));
            ei += 1;
        }
        let new_s = (orig_s as isize + delta) as usize;
        out.push((new_s, new_s + new_len));
        delta += new_len as isize - (orig_e - orig_s) as isize;
        while ei < existing.len() && existing[ei].0 < orig_e {
            ei += 1;
        }
    }
    while ei < existing.len() {
        let (s, e) = existing[ei];
        out.push(((s as isize + delta) as usize, (e as isize + delta) as usize));
        ei += 1;
    }
    out
}

fn build_ac<I, P>(patterns: I, kind: MatchKind, ascii_ci: bool, count: usize) -> Option<AhoCorasick>
where
    I: IntoIterator<Item = P>,
    P: AsRef<[u8]>,
{
    if count == 0 {
        return None;
    }
    AhoCorasickBuilder::new()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .match_kind(kind)
        .ascii_case_insensitive(ascii_ci)
        .build(patterns)
        .ok()
}

#[inline]
fn record_first_byte(first: &mut [u8; 3], len: &mut u8, b: u8) {
    let n = *len as usize;
    if n > 3 || first[..n].contains(&b) {
        return;
    }
    if n < 3 {
        first[n] = b;
    }
    *len = (*len).saturating_add(1);
}

#[inline]
fn find_any_of_first(first: &[u8; 3], len: u8, hay: &[u8]) -> Option<usize> {
    match len {
        0 => None,
        1 => memchr::memchr(first[0], hay),
        2 => memchr::memchr2(first[0], first[1], hay),
        3 => memchr::memchr3(first[0], first[1], first[2], hay),
        _ => Some(0),
    }
}

fn record_remask_hit(stats: &mut Vec<(String, String, usize)>, original: &str, token: &str) {
    if let Some(entry) = stats.iter_mut().find(|e| e.1 == token) {
        entry.2 += 1;
    } else {
        stats.push((original.to_string(), token.to_string(), 1));
    }
}

type RemaskHit = (String, String, usize);
type RawRemaskOut<'t> = (Cow<'t, str>, Vec<RemaskHit>, Option<Vec<(usize, usize)>>);

impl Matcher {
    fn from_entries<'a>(
        entries: impl Iterator<Item = &'a VaultEntry>,
        all_json_values: &FxHashMap<String, Value>,
    ) -> Self {
        let mut pairs: Vec<Pair> = entries
            .filter(|e| e.token.len() >= 2)
            .map(|e| Pair {
                tok_flags: BoundaryFlags::of(&e.token),
                orig_flags: BoundaryFlags::of(&e.original_raw),
                token: e.token.clone(),
                original: e.original_raw.clone(),
                secret: e.secret,
                alias: e.alias,
            })
            .collect();
        if pairs.is_empty() {
            return Self::default();
        }
        pairs.sort_by(|a, b| b.token.len().cmp(&a.token.len()).then_with(|| a.token.cmp(&b.token)));

        let mut trie = vec![TrieNode::default()];
        let mut prefix2_bits = Box::new([0u64; 1024]);
        for (i, p) in pairs.iter().enumerate() {
            let pb = p.token.as_bytes();
            if pb.len() >= 2 {
                let k = u16::from_le_bytes([pb[0], pb[1]]) as usize;
                prefix2_bits[k >> 6] |= 1u64 << (k & 63);
            }
            let mut node = 0usize;
            for &b in pb {
                node = match trie[node].child(b) {
                    Some(next) => next,
                    None => {
                        let next = trie.len();
                        trie.push(TrieNode::default());
                        trie[node].insert_edge(b, next);
                        next
                    }
                };
            }
            if trie[node].pair_idx.is_none() {
                trie[node].pair_idx = Some(i);
            }
        }
        let mut root_next = [0u32; 256];
        let mut distinct_first = [0u8; 3];
        let mut distinct_first_len = 0u8;
        for &(b, next) in &trie[0].next {
            root_next[b as usize] = next as u32;
            record_first_byte(&mut distinct_first, &mut distinct_first_len, b);
        }

        let has_secret_tokens = pairs.iter().any(|p| p.secret);
        let max_len = pairs[0].token.len();
        let min_len = pairs.last().map_or(0, |p| p.token.len());
        let mut json_values = FxHashMap::default();
        for p in &pairs {
            if let Some(v) = all_json_values.get(&p.token) {
                json_values.insert(p.token.clone(), v.clone());
            }
        }

        let mut orig_entries: Vec<usize> = (0..pairs.len())
            .filter(|&i| !pairs[i].alias && pairs[i].original.len() >= 3)
            .collect();
        orig_entries.sort_by(|&a, &b| pairs[b].original.len().cmp(&pairs[a].original.len()));

        let mut by_original_first: Box<[Vec<usize>; 256]> = Box::new(std::array::from_fn(|_| Vec::new()));
        let mut secret_orig_pairs = Vec::new();
        let mut secret_orig_min_len = usize::MAX;
        let mut secret_orig_first = [0u8; 3];
        let mut secret_orig_first_len = 0u8;
        let mut pct_secrets = Vec::new();
        for &i in &orig_entries {
            let p = &pairs[i];
            if let Some(&first_b) = p.original.as_bytes().first() {
                by_original_first[first_b as usize].push(i);
            }
            if p.secret && p.original.len() >= 6 && !matches!(p.original.as_str(), "true" | "false" | "null") {
                secret_orig_pairs.push(i);
                secret_orig_min_len = secret_orig_min_len.min(p.original.len());
                if let Some(&fb) = p.original.as_bytes().first() {
                    record_first_byte(&mut secret_orig_first, &mut secret_orig_first_len, fb);
                }
                if let Some((encoded, ends_esc)) = make_pct_secret(&p.original) {
                    pct_secrets.push((i, encoded, ends_esc));
                }
            }
        }
        if secret_orig_pairs.is_empty() {
            secret_orig_min_len = 0;
        }

        Self {
            pairs,
            trie,
            root_next,
            prefix2_bits: Some(prefix2_bits),
            min_len,
            max_len,
            distinct_first,
            distinct_first_len,
            has_secret_tokens,
            json_values,
            token_ac: OnceCell::new(),
            secret_token_ac: OnceCell::new(),
            by_original_first,
            secret_orig_pairs,
            secret_orig_min_len,
            secret_orig_first,
            secret_orig_first_len,
            secret_orig_ac: OnceCell::new(),
            pct_secrets,
            pct_secret_ac: OnceCell::new(),
            orig_entries,
            orig_ac: OnceCell::new(),
        }
    }

    fn build(inner: &VaultInner) -> Self {
        Self::from_entries(inner.token_to_real.values().map(|r| &r.entry), &inner.json_values)
    }

    fn build_scoped(inner: &VaultInner, scope: Option<&str>) -> Self {
        Self::from_entries(
            inner
                .token_to_real
                .values()
                .map(|r| &r.entry)
                .filter(|e| e.scope.as_deref() == scope),
            &inner.json_values,
        )
    }

    fn build_allowed(inner: &VaultInner, allowed: &HashSet<String>) -> Self {
        Self::from_entries(
            inner
                .token_to_real
                .values()
                .map(|r| &r.entry)
                .filter(|e| allowed.contains(&e.token)),
            &inner.json_values,
        )
    }

    pub fn json_value(&self, token: &str) -> Option<&Value> {
        self.json_values.get(token)
    }

    #[inline]
    fn token_ac(&self) -> Option<&AhoCorasick> {
        self.token_ac
            .get_or_init(|| {
                build_ac(
                    self.pairs.iter().map(|p| p.token.as_str()),
                    MatchKind::LeftmostLongest,
                    false,
                    self.pairs.len(),
                )
            })
            .as_ref()
    }

    #[inline]
    fn secret_token_ac(&self) -> Option<&AhoCorasick> {
        self.secret_token_ac
            .get_or_init(|| {
                build_ac(
                    self.pairs.iter().filter(|p| p.secret).map(|p| p.token.as_str()),
                    MatchKind::Standard,
                    false,
                    self.pairs.len(),
                )
            })
            .as_ref()
    }

    #[inline]
    fn secret_orig_ac(&self) -> Option<&AhoCorasick> {
        self.secret_orig_ac
            .get_or_init(|| {
                build_ac(
                    self.secret_orig_pairs.iter().map(|&i| self.pairs[i].original.as_str()),
                    MatchKind::LeftmostLongest,
                    false,
                    self.secret_orig_pairs.len(),
                )
            })
            .as_ref()
    }

    #[inline]
    fn pct_secret_ac(&self) -> Option<&AhoCorasick> {
        self.pct_secret_ac
            .get_or_init(|| {
                build_ac(
                    self.pct_secrets.iter().map(|(_, s, _)| s.as_str()),
                    MatchKind::LeftmostLongest,
                    true,
                    self.pct_secrets.len(),
                )
            })
            .as_ref()
    }

    /// True if any secret-flagged vault token appears as a substring in `text`.
    pub fn contains_secret_token(&self, text: &str) -> bool {
        if !self.has_secret_tokens || text.len() < self.min_len {
            return false;
        }
        let bytes = text.as_bytes();
        if bytes.len() <= 512 && !self.has_any_2byte_prefix(bytes) {
            return false;
        }
        self.secret_token_ac().is_some_and(|ac| ac.is_match(text))
    }

    /// Exact inverse of restoration: put tokens back where their originals appear.
    pub fn reseal(&self, text: &str) -> String {
        if self.orig_entries.is_empty() || text.len() < 3 {
            return text.to_string();
        }
        let ac = self.orig_ac.get_or_init(|| {
            build_ac(
                self.orig_entries.iter().map(|&i| self.pairs[i].original.as_str()),
                MatchKind::LeftmostLongest,
                false,
                self.orig_entries.len(),
            )
        });
        let Some(ac) = ac.as_ref() else {
            return text.to_string();
        };
        let mut out: Option<String> = None;
        let (mut pos, mut copied) = (0usize, 0usize);
        while pos < text.len() {
            let Some(m) = ac.find(&text[pos..]) else {
                break;
            };
            let cand = pos + m.start();
            let p = &self.pairs[self.orig_entries[m.pattern().as_usize()]];
            let chosen = if p.orig_flags.check(text, cand, p.original.len(), None) {
                Some(p)
            } else {
                let rem = &text[cand..];
                self.by_original_first[text.as_bytes()[cand] as usize]
                    .iter()
                    .map(|&i| &self.pairs[i])
                    .find(|q| {
                        rem.starts_with(q.original.as_str()) && q.orig_flags.check(text, cand, q.original.len(), None)
                    })
            };
            if let Some(hit) = chosen {
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                buf.push_str(&text[copied..cand]);
                buf.push_str(&hit.token);
                pos = cand + hit.original.len();
                copied = pos;
            } else {
                pos = next_char_boundary(text, cand);
            }
        }
        match out {
            None => text.to_string(),
            Some(mut buf) => {
                buf.push_str(&text[copied..]);
                buf
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn has_remaskable_secrets(&self) -> bool {
        !self.secret_orig_pairs.is_empty()
    }

    #[inline]
    pub fn starts_any_2bytes(&self, b0: u8, b1: u8) -> bool {
        let Some(bits) = self.prefix2_bits.as_ref() else {
            return false;
        };
        let k = u16::from_le_bytes([b0, b1]) as usize;
        (bits[k >> 6] & (1u64 << (k & 63))) != 0
    }

    #[inline]
    pub fn has_any_2byte_prefix(&self, bytes: &[u8]) -> bool {
        bytes.windows(2).any(|w| self.starts_any_2bytes(w[0], w[1]))
    }

    #[inline]
    pub fn has_any_token(&self, text: &str) -> bool {
        if self.pairs.is_empty() || text.len() < self.min_len {
            return false;
        }
        let bytes = text.as_bytes();
        let limit = bytes.len() - self.min_len + 1;
        if bytes.len() <= 512 {
            if !self.has_any_2byte_prefix(&bytes[..bytes.len().min(limit + 1)]) {
                return false;
            }
        } else if self.distinct_first_len <= 3
            && find_any_of_first(&self.distinct_first, self.distinct_first_len, &bytes[..limit]).is_none()
        {
            return false;
        }
        self.token_ac().is_some_and(|ac| ac.is_match(text))
    }

    #[inline]
    pub fn max_token_len(&self) -> usize {
        self.max_len
    }

    /// First index in `bytes` whose byte could start any registered token (SIMD `memchr` when <=3 first bytes).
    #[inline]
    pub fn find_first_token_start_byte(&self, bytes: &[u8]) -> Option<usize> {
        if self.pairs.is_empty() || bytes.is_empty() {
            return None;
        }
        if self.distinct_first_len <= 3 {
            find_any_of_first(&self.distinct_first, self.distinct_first_len, bytes)
        } else {
            bytes.iter().position(|&b| self.root_next[b as usize] != 0)
        }
    }

    #[inline]
    pub fn first_token_match_start(&self, text: &str) -> Option<usize> {
        if self.pairs.is_empty() || text.len() < self.min_len {
            return None;
        }
        let bytes = text.as_bytes();
        let limit = bytes.len() - self.min_len + 1;
        let offset = if self.distinct_first_len <= 3 {
            find_any_of_first(&self.distinct_first, self.distinct_first_len, &bytes[..limit])?
        } else {
            0
        };
        let start = if offset == 0 || text.is_char_boundary(offset) {
            offset
        } else {
            0
        };
        self.token_ac()?.find(&text[start..]).map(|m| start + m.start())
    }

    #[inline]
    pub fn starts_any_token(&self, b: u8) -> bool {
        self.root_next[b as usize] != 0
    }

    pub fn pairs(&self) -> &[Pair] {
        &self.pairs
    }

    /// Longest token at `text[pos..]` that respects identifier/number boundaries.
    pub fn find_at(&self, text: &str, pos: usize, left: Option<char>) -> Option<&Pair> {
        match self.probe_at(text, pos, left, false) {
            TokenProbe::Match(p) => Some(p),
            _ => None,
        }
    }

    /// Single-pass trie probe returning whether `text[pos..]` is a strict prefix of a longer token,
    /// or otherwise the longest boundary-valid token match at `pos`.
    pub fn probe_at(&self, text: &str, pos: usize, left: Option<char>, check_prefix: bool) -> TokenProbe<'_> {
        let bytes = text.as_bytes();
        if self.trie.is_empty() || pos >= bytes.len() {
            return TokenProbe::None;
        }
        let rem_len = bytes.len() - pos;
        if rem_len >= 2 && !self.starts_any_2bytes(bytes[pos], bytes[pos + 1]) {
            return TokenProbe::None;
        }
        let mut node = self.root_next[bytes[pos] as usize] as usize;
        if node == 0 {
            return TokenProbe::None;
        }
        let mut matched: Option<&Pair> = None;
        if let Some(idx) = self.trie[node].pair_idx {
            let p = &self.pairs[idx];
            if p.tok_flags.check(text, pos, p.token.len(), left) {
                matched = Some(p);
            }
        }
        let mut walked_all = true;
        for &b in &bytes[pos + 1..] {
            let Some(next) = self.trie[node].child(b) else {
                walked_all = false;
                break;
            };
            node = next;
            if let Some(idx) = self.trie[node].pair_idx {
                let p = &self.pairs[idx];
                if p.tok_flags.check(text, pos, p.token.len(), left) {
                    matched = Some(p);
                }
            }
        }
        if check_prefix && walked_all && rem_len < self.max_len && !self.trie[node].next.is_empty() {
            return TokenProbe::Prefix;
        }
        matched.map_or(TokenProbe::None, TokenProbe::Match)
    }

    /// True if `rem` could still grow into a registered token.
    pub fn is_strict_prefix(&self, rem: &str) -> bool {
        if rem.is_empty() || rem.len() >= self.max_len || self.trie.is_empty() {
            return false;
        }
        let bytes = rem.as_bytes();
        let mut node = self.root_next[bytes[0] as usize] as usize;
        if node == 0 {
            return false;
        }
        for &b in &bytes[1..] {
            let Some(next) = self.trie[node].child(b) else {
                return false;
            };
            node = next;
        }
        !self.trie[node].next.is_empty()
    }

    /// Find the next valid token match at or after `from`, SIMD-skipping non-matching spans.
    #[inline]
    fn find_next_token(&self, text: &str, from: usize, left: Option<char>) -> Option<(usize, &Pair)> {
        if self.pairs.is_empty() || text.len().saturating_sub(from) < self.min_len {
            return None;
        }
        let bytes = text.as_bytes();
        let mut pos = from;
        if from == 0 && bytes.len() <= 512 && !self.has_any_2byte_prefix(bytes) {
            return None;
        }
        if self.distinct_first_len <= 3 {
            let limit = bytes.len() - self.min_len + 1;
            let rel = find_any_of_first(&self.distinct_first, self.distinct_first_len, &bytes[pos..limit])?;
            let cand = pos + rel;
            if text.is_char_boundary(cand) {
                pos = cand;
            }
        }
        let ac = self.token_ac()?;
        while pos + self.min_len <= text.len() {
            let m = ac.find(&text[pos..])?;
            let cand = pos + m.start();
            let p = &self.pairs[m.pattern().as_usize()];
            if p.tok_flags.check(text, cand, p.token.len(), left) {
                return Some((cand, p));
            }
            if let Some(shorter) = self.find_at(text, cand, left) {
                return Some((cand, shorter));
            }
            pos = next_char_boundary(text, cand);
        }
        None
    }

    /// Fast zero-allocation check for whether any registered vault token appears in `text`.
    pub fn contains_any_token(&self, text: &str) -> bool {
        !text.is_empty() && self.find_next_token(text, 0, None).is_some()
    }

    /// Byte ranges of registered tokens already present in `text` (never re-masked).
    pub fn token_ranges(&self, text: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while let Some((cand, p)) = self.find_next_token(text, pos, None) {
            let end = cand + p.token.len();
            out.push((cand, end));
            pos = end;
        }
        out
    }

    /// Single-pass restoration. Replacement values are never re-scanned. Secret originals
    /// are only emitted when `allow_secret` is set; otherwise the token stays in place.
    pub fn restore(&self, text: &str, left: Option<char>, allow_secret: bool) -> (String, usize, usize) {
        if self.pairs.is_empty() || text.is_empty() {
            return (text.to_string(), 0, 0);
        }
        let mut out: Option<String> = None;
        let (mut count, mut withheld, mut pos, mut copied) = (0usize, 0usize, 0usize, 0usize);
        while let Some((cand, p)) = self.find_next_token(text, pos, left) {
            let end = cand + p.token.len();
            if p.secret && !allow_secret {
                withheld += 1;
                pos = end;
                continue;
            }
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[copied..cand]);
            buf.push_str(&p.original);
            count += 1;
            pos = end;
            copied = end;
        }
        match out {
            None => (text.to_string(), count, withheld),
            Some(mut buf) => {
                buf.push_str(&text[copied..]);
                (buf, count, withheld)
            }
        }
    }

    /// Re-mask verbatim occurrences (and URL percent-encoded forms) of known secret originals in `text`
    /// outside `existing_ranges`. Returns the rewritten text and `(raw, token, count)`.
    pub fn remask_secrets(
        &self,
        text: &str,
        existing_ranges: &[(usize, usize)],
    ) -> (String, Vec<(String, String, usize)>) {
        let (out, stats, _) = self.remask_secrets_lazy(text, Some(existing_ranges));
        (out.into_owned(), stats)
    }

    pub(crate) fn remask_secrets_lazy<'t>(
        &self,
        text: &'t str,
        existing_ranges: Option<&[(usize, usize)]>,
    ) -> RawRemaskOut<'t> {
        if self.secret_orig_pairs.is_empty() || text.len() < 6 {
            return (Cow::Borrowed(text), Vec::new(), None);
        }
        let (first_pass, mut stats, first_ranges) = self.remask_raw_pass(text, existing_ranges);
        if self.pct_secrets.is_empty() || !has_pct_escape(first_pass.as_bytes()) {
            return (first_pass, stats, first_ranges);
        }
        let pct_in_ranges = first_ranges.as_deref().or(existing_ranges);
        let (second_pass, pct_stats, second_ranges) = self.remask_pct_pass(first_pass.as_ref(), pct_in_ranges);
        for (raw, tok, count) in pct_stats {
            if let Some(entry) = stats.iter_mut().find(|e| e.1 == tok) {
                entry.2 += count;
            } else {
                stats.push((raw, tok, count));
            }
        }
        let final_out = match second_pass {
            Cow::Borrowed(_) => first_pass,
            Cow::Owned(s) => Cow::Owned(s),
        };
        (final_out, stats, second_ranges.or(first_ranges))
    }

    fn remask_raw_pass<'t>(&self, text: &'t str, existing_ranges: Option<&[(usize, usize)]>) -> RawRemaskOut<'t> {
        if self.secret_orig_pairs.is_empty() || text.len() < self.secret_orig_min_len {
            return (Cow::Borrowed(text), Vec::new(), None);
        }
        if self.secret_orig_first_len <= 3 {
            let limit = text.len() - self.secret_orig_min_len + 1;
            if find_any_of_first(
                &self.secret_orig_first,
                self.secret_orig_first_len,
                &text.as_bytes()[..limit],
            )
            .is_none()
            {
                return (Cow::Borrowed(text), Vec::new(), None);
            }
        }
        let Some(ac) = self.secret_orig_ac() else {
            return (Cow::Borrowed(text), Vec::new(), None);
        };
        let mut out: Option<String> = None;
        let mut stats = Vec::new();
        let mut edits: Vec<(usize, usize, usize)> = Vec::new();
        let mut lazy_ranges: Option<Vec<(usize, usize)>> = None;
        let (mut pos, mut copied) = (0usize, 0usize);
        while pos < text.len() {
            let Some(m) = ac.find(&text[pos..]) else {
                break;
            };
            let ranges = existing_ranges.unwrap_or_else(|| lazy_ranges.get_or_insert_with(|| self.token_ranges(text)));
            let cand = pos + m.start();
            let p = &self.pairs[self.secret_orig_pairs[m.pattern().as_usize()]];
            let chosen = if !overlaps_sorted_range(ranges, cand, cand + p.original.len())
                && p.orig_flags.check(text, cand, p.original.len(), None)
            {
                Some(p)
            } else {
                let rem = &text[cand..];
                self.by_original_first[text.as_bytes()[cand] as usize]
                    .iter()
                    .map(|&i| &self.pairs[i])
                    .find(|q| {
                        q.secret
                            && q.original.len() >= 6
                            && !matches!(q.original.as_str(), "true" | "false" | "null")
                            && rem.starts_with(q.original.as_str())
                            && !overlaps_sorted_range(ranges, cand, cand + q.original.len())
                            && q.orig_flags.check(text, cand, q.original.len(), None)
                    })
            };
            if let Some(hit) = chosen {
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                buf.push_str(&text[copied..cand]);
                buf.push_str(&hit.token);
                record_remask_hit(&mut stats, &hit.original, &hit.token);
                let orig_end = cand + hit.original.len();
                edits.push((cand, orig_end, hit.token.len()));
                pos = orig_end;
                copied = pos;
            } else {
                pos = next_char_boundary(text, cand);
            }
        }
        let next_ranges = if edits.is_empty() {
            lazy_ranges
        } else {
            let base = existing_ranges.or(lazy_ranges.as_deref()).unwrap_or(&[]);
            Some(shift_and_merge_ranges(base, &edits))
        };
        let res = match out {
            None => Cow::Borrowed(text),
            Some(mut buf) => {
                buf.push_str(&text[copied..]);
                Cow::Owned(buf)
            }
        };
        (res, stats, next_ranges)
    }

    fn remask_pct_pass<'t>(&self, text: &'t str, existing_ranges: Option<&[(usize, usize)]>) -> RawRemaskOut<'t> {
        let Some(ac) = self.pct_secret_ac() else {
            return (Cow::Borrowed(text), Vec::new(), None);
        };
        let bytes = text.as_bytes();
        let mut out: Option<String> = None;
        let mut stats = Vec::new();
        let mut edits: Vec<(usize, usize, usize)> = Vec::new();
        let mut lazy_ranges: Option<Vec<(usize, usize)>> = None;
        let (mut pos, mut copied) = (0usize, 0usize);
        while pos < text.len() {
            let Some(m) = ac.find(&text[pos..]) else {
                break;
            };
            let ranges = existing_ranges.unwrap_or_else(|| lazy_ranges.get_or_insert_with(|| self.token_ranges(text)));
            let cand = pos + m.start();
            let check_item = |pair_idx: usize, pct: &str, ends_with_esc: bool| -> Option<(usize, usize)> {
                let pb = pct.as_bytes();
                let end = cand + pb.len();
                (end <= bytes.len()
                    && !overlaps_sorted_range(ranges, cand, end)
                    && pct_boundary_ok(bytes, cand, end, ends_with_esc)
                    && pct_matches_slice(&bytes[cand..], pb))
                .then_some((pair_idx, pb.len()))
            };
            let (idx0, ref pct0, esc0) = self.pct_secrets[m.pattern().as_usize()];
            let hit = check_item(idx0, pct0, esc0).or_else(|| {
                self.pct_secrets
                    .iter()
                    .find_map(|&(idx, ref pct, esc)| check_item(idx, pct, esc))
            });
            if let Some((pair_idx, match_len)) = hit {
                let p = &self.pairs[pair_idx];
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                buf.push_str(&text[copied..cand]);
                buf.push_str(&p.token);
                record_remask_hit(&mut stats, &p.original, &p.token);
                let orig_end = cand + match_len;
                edits.push((cand, orig_end, p.token.len()));
                pos = orig_end;
                copied = pos;
            } else {
                pos = next_char_boundary(text, cand);
            }
        }
        let next_ranges = if edits.is_empty() {
            lazy_ranges
        } else {
            let base = existing_ranges.or(lazy_ranges.as_deref()).unwrap_or(&[]);
            Some(shift_and_merge_ranges(base, &edits))
        };
        match out {
            None => (Cow::Borrowed(text), stats, next_ranges),
            Some(mut buf) => {
                buf.push_str(&text[copied..]);
                (Cow::Owned(buf), stats, next_ranges)
            }
        }
    }

    /// Restore keys and string values of a JSON document structurally.
    pub fn restore_json_value(&self, value: &mut Value, allow_secret: bool) -> usize {
        if self.pairs.is_empty() {
            return 0;
        }
        let mut touched_secret = false;
        self.restore_json_value_depth(value, allow_secret, 0, &mut touched_secret)
    }

    fn restore_json_value_depth(
        &self,
        value: &mut Value,
        allow_secret: bool,
        depth: usize,
        touched_secret: &mut bool,
    ) -> usize {
        if depth >= MAX_JSON_DEPTH {
            if let Value::String(text) = value {
                if !*touched_secret && self.contains_secret_token(text) {
                    *touched_secret = true;
                }
                let (restored, n, _) = self.restore(text, None, allow_secret);
                if n > 0 {
                    *text = restored;
                }
                return n;
            }
            return 0;
        }
        match value {
            Value::Object(map) => {
                let mut count = 0usize;
                let mut renamed: Vec<(String, String)> = Vec::new();
                for (orig_key, item) in map.iter_mut() {
                    if self.contains_any_token(orig_key) {
                        if !*touched_secret && self.contains_secret_token(orig_key) {
                            *touched_secret = true;
                        }
                        let (restored_key, n, _) = self.restore(orig_key, None, allow_secret);
                        count += n;
                        if restored_key != *orig_key {
                            renamed.push((orig_key.clone(), restored_key));
                        }
                    }
                    count += self.restore_json_value_depth(item, allow_secret, depth + 1, touched_secret);
                }
                for (orig_key, restored_key) in renamed {
                    if !map.contains_key(&restored_key) {
                        if let Some(val) = map.remove(&orig_key) {
                            map.insert(restored_key, val);
                        }
                    }
                }
                count
            }
            Value::Array(items) => items
                .iter_mut()
                .map(|v| self.restore_json_value_depth(v, allow_secret, depth + 1, touched_secret))
                .sum(),
            Value::String(text) => {
                if allow_secret {
                    if let Some(original) = self.json_values.get(text.as_str()) {
                        if !*touched_secret && self.contains_secret_token(text) {
                            *touched_secret = true;
                        }
                        *value = original.clone();
                        return 1;
                    }
                }
                let trimmed = text.trim_start();
                if depth + 1 < MAX_JSON_DEPTH && (trimmed.starts_with('{') || trimmed.starts_with('[')) {
                    if let Ok(mut inner) = serde_json::from_str::<Value>(text) {
                        let n = self.restore_json_value_depth(&mut inner, allow_secret, depth + 1, touched_secret);
                        if n > 0 {
                            *text = reserialize_like(text, &inner);
                        }
                        return n;
                    }
                }
                if !*touched_secret && self.contains_secret_token(text) {
                    *touched_secret = true;
                }
                let (restored, n, _) = self.restore(text, None, allow_secret);
                if n > 0 {
                    *text = restored;
                }
                n
            }
            _ => 0,
        }
    }

    fn restore_document_with_secret_flag(&self, text: &str, allow_secret: bool) -> (String, usize, bool) {
        if text.is_empty() || self.pairs.is_empty() {
            return (text.to_string(), 0, false);
        }
        let trimmed = text.trim_start();
        if trimmed.starts_with(['{', '[', '"']) {
            if let Ok(mut value) = serde_json::from_str::<Value>(text) {
                let mut touched_secret = false;
                let count = self.restore_json_value_depth(&mut value, allow_secret, 0, &mut touched_secret);
                if count == 0 {
                    return (text.to_string(), 0, touched_secret);
                }
                return (reserialize_like(text, &value), count, touched_secret);
            }
        }
        let touched_secret = self.contains_secret_token(text);
        let (out, n, _) = self.restore(text, None, allow_secret);
        (out, n, touched_secret)
    }

    /// JSON-aware restore of a full document, falling back to plain text.
    pub fn restore_document(&self, text: &str, allow_secret: bool) -> (String, usize) {
        let (out, count, _) = self.restore_document_with_secret_flag(text, allow_secret);
        (out, count)
    }
}

/// Serialize `value` compactly or pretty-printed, matching the style of `original`.
pub fn reserialize_like(original: &str, value: &Value) -> String {
    let t = original.trim_start();
    if t.starts_with("{\n") || t.starts_with("[\n") || t.starts_with("{\r\n") {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
    } else {
        serde_json::to_string(value).unwrap_or_else(|_| value.to_string())
    }
}

/// Matcher snapshot tagged with the vault generation it was built from.
type CachedMatcher = (u64, Arc<Matcher>);

/// Thread-safe bidirectional mapping vault ("AI sees semantic tokens, Vendor never sees real values").
#[derive(Debug, Clone, Default)]
pub struct PrivacyVault {
    inner: Arc<RwLock<VaultInner>>,
    matcher: Arc<Mutex<Option<CachedMatcher>>>,
    scoped_matchers: Arc<Mutex<FxHashMap<Option<String>, CachedMatcher>>>,
    secret_key: Arc<RwLock<SecretKey>>,
    generation_atomic: Arc<AtomicU64>,
    tick_atomic: Arc<AtomicU64>,
}

impl PrivacyVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lock-free monotonic generation counter for fast matcher cache validation in stream restorers.
    #[inline]
    pub(crate) fn generation(&self) -> u64 {
        self.generation_atomic.load(Ordering::Acquire)
    }

    /// Return the vault's ephemeral 256-bit secret key without locking `VaultInner`.
    pub fn secret_key(&self) -> [u8; 32] {
        self.secret_key.read().bytes
    }

    fn hmac_sha256(&self, parts: &[&[u8]]) -> [u8; 32] {
        let key_guard = self.secret_key.read();
        let mut ctx = hmac::Context::with_key(&key_guard.hmac_key);
        for part in parts {
            ctx.update(part);
        }
        let tag = ctx.sign();
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Derive a 32-byte HMAC-SHA256 digest bound to the vault's secret key, salt, scope, and input.
    pub fn keyed_bytes(
        &self,
        domain: &str,
        scope: Option<&str>,
        project_salt: &str,
        input: &str,
        attempt: usize,
    ) -> [u8; 32] {
        let attempt_bytes = attempt.to_le_bytes();
        self.hmac_sha256(&[
            b"hide-go-hmac-v2:",
            domain.as_bytes(),
            b"\0",
            project_salt.as_bytes(),
            b"\0",
            scope.unwrap_or("").as_bytes(),
            b"\0",
            input.as_bytes(),
            b"\0",
            &attempt_bytes,
        ])
    }

    /// Derive a keyed, unguessable hex tag from the vault's secret key.
    pub fn keyed_tag(&self, domain: &str, scope: Option<&str>, index: usize, hex_len: usize) -> String {
        let idx_bytes = index.to_le_bytes();
        let digest = self.hmac_sha256(&[
            b"hide-go-token-v1:",
            domain.as_bytes(),
            b":",
            scope.unwrap_or("").as_bytes(),
            b":",
            &idx_bytes,
        ]);
        let full_hex = hex::encode(digest);
        full_hex[..hex_len.min(full_hex.len())].to_string()
    }

    /// Derive a keyed 64-bit value from the vault's secret key (e.g. for RFC 2544 IP mapping).
    pub fn keyed_u64(&self, domain: &str, scope: Option<&str>, index: usize) -> u64 {
        let idx_bytes = index.to_le_bytes();
        let d = self.hmac_sha256(&[
            b"hide-go-u64-v1:",
            domain.as_bytes(),
            b":",
            scope.unwrap_or("").as_bytes(),
            b":",
            &idx_bytes,
        ]);
        u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
    }

    /// Cached restorer view of all current mappings.
    pub fn matcher(&self) -> Arc<Matcher> {
        let generation = self.generation();
        let mut cache = self.matcher.lock();
        if let Some((g, m)) = cache.as_ref() {
            if *g == generation {
                return m.clone();
            }
        }
        let inner = self.inner.read();
        let m = Arc::new(Matcher::build(&inner));
        *cache = Some((inner.generation, m.clone()));
        m
    }

    /// Restorer view restricted strictly to entries registered under `scope`, cached per-scope generation.
    pub fn matcher_for_scope(&self, scope: Option<&str>) -> Arc<Matcher> {
        let key = scope.map(str::to_string);
        let scope_gen = {
            let inner = self.inner.read();
            inner
                .scope_generations
                .get(&key)
                .copied()
                .unwrap_or(inner.clear_generation)
        };
        if let Some((g, m)) = self.scoped_matchers.lock().get(&key) {
            if *g == scope_gen {
                return m.clone();
            }
        }
        let inner = self.inner.read();
        let current_gen = inner
            .scope_generations
            .get(&key)
            .copied()
            .unwrap_or(inner.clear_generation);
        let m = Arc::new(Matcher::build_scoped(&inner, scope));
        drop(inner);
        let mut cache = self.scoped_matchers.lock();
        if cache.len() >= 64 {
            cache.clear();
        }
        if cache.get(&key).is_none_or(|(g, _)| *g < current_gen) {
            cache.insert(key, (current_gen, m.clone()));
        }
        m
    }

    /// Restorer view restricted strictly to an explicit outbound token allowlist.
    pub fn matcher_for_tokens(&self, allowed_tokens: &HashSet<String>) -> Arc<Matcher> {
        Arc::new(Matcher::build_allowed(&self.inner.read(), allowed_tokens))
    }

    /// True if `token` is registered in this vault under `scope` (or any scope if `scope` is `None`).
    pub fn contains_token_in_scope(&self, token: &str, scope: Option<&str>) -> bool {
        self.inner
            .read()
            .token_to_real
            .get(token)
            .is_some_and(|r| scope.is_none_or(|s| r.entry.scope.as_deref() == Some(s)))
    }

    /// Return `(raw_secret, token)` pairs for credential entries in `scope` (length >= 6).
    pub fn secret_raw_entries(&self, scope: Option<&str>) -> Vec<(String, String)> {
        let inner = self.inner.read();
        let mut out: Vec<(String, String)> = inner
            .token_to_real
            .values()
            .map(|r| &r.entry)
            .filter(|e| e.secret && e.original_raw.len() >= 6 && scope.is_none_or(|s| e.scope.as_deref() == Some(s)))
            .map(|e| (e.original_raw.clone(), e.token.clone()))
            .collect();
        out.sort_by_key(|entry| std::cmp::Reverse(entry.0.len()));
        out
    }

    /// Look up the original raw value for an exact token if registered in this vault.
    pub fn get_raw_by_token(&self, token: &str) -> Option<String> {
        self.get_raw_by_token_scoped(token, None)
    }

    /// Look up the original raw value for an exact token restricted to `scope` (when `Some`).
    pub fn get_raw_by_token_scoped(&self, token: &str, scope: Option<&str>) -> Option<String> {
        let inner = self.inner.read();
        let entry = &inner.token_to_real.get(token)?.entry;
        scope
            .is_none_or(|s| entry.scope.as_deref() == Some(s))
            .then(|| entry.original_raw.clone())
    }

    pub fn get_or_insert_with<F: FnOnce(usize) -> String>(
        &self,
        raw_value: &str,
        category: &str,
        generator: F,
    ) -> String {
        self.get_or_insert_scoped_with(None, raw_value, category, generator)
    }

    pub fn get_or_insert_scoped_with<F: FnOnce(usize) -> String>(
        &self,
        scope: Option<&str>,
        raw_value: &str,
        category: &str,
        generator: F,
    ) -> String {
        if raw_value.trim().is_empty() {
            return raw_value.to_string();
        }
        self.register_counter_with(EntrySpec::original(scope, raw_value, category), generator)
    }

    pub fn insert_explicit(&self, raw_value: &str, token: &str, category: &str) -> String {
        if raw_value.is_empty() || token.is_empty() || raw_value == token {
            return token.to_string();
        }
        self.get_or_insert_with(raw_value, category, |_| token.to_string())
    }

    pub fn register_derived_with<F: FnOnce(usize) -> String>(
        &self,
        transformed_value: &str,
        category: &str,
        context: DerivedContext,
        generator: F,
    ) -> String {
        self.register_derived_scoped_with(None, transformed_value, category, context, generator)
    }

    fn matcher_opt_scope(&self, scope: Option<&str>) -> Arc<Matcher> {
        if scope.is_some() {
            self.matcher_for_scope(scope)
        } else {
            self.matcher()
        }
    }

    pub fn register_derived_scoped_with<F: FnOnce(usize) -> String>(
        &self,
        scope: Option<&str>,
        transformed_value: &str,
        category: &str,
        context: DerivedContext,
        generator: F,
    ) -> String {
        if transformed_value.is_empty() {
            return String::new();
        }
        let matcher = self.matcher_opt_scope(scope);
        let (orig, jv, secret, key, owned_scope) =
            prepare_derived(scope, transformed_value, category, context, &matcher);
        let spec = EntrySpec {
            raw_value: &orig,
            category,
            key,
            json_value: jv,
            secret,
            scope: owned_scope,
        };
        self.register_counter_with(spec, generator)
    }

    pub fn get_or_insert_json_value_with<F: FnOnce(usize) -> String>(
        &self,
        value: &Value,
        category: &str,
        generator: F,
    ) -> String {
        self.get_or_insert_json_value_scoped_with(None, value, category, generator)
    }

    pub fn get_or_insert_json_value_scoped_with<F: FnOnce(usize) -> String>(
        &self,
        scope: Option<&str>,
        value: &Value,
        category: &str,
        generator: F,
    ) -> String {
        if let Value::String(raw) = value {
            return self.get_or_insert_scoped_with(scope, raw, category, generator);
        }
        let raw = value.to_string();
        self.register_counter_with(EntrySpec::json(scope, &raw, value, category), generator)
    }

    pub fn get_or_insert_scoped_unique<F: FnMut(usize) -> String>(
        &self,
        scope: Option<&str>,
        raw_value: &str,
        category: &str,
        generator: F,
    ) -> (String, bool) {
        if raw_value.trim().is_empty() {
            return (raw_value.to_string(), false);
        }
        self.register_unique_with(EntrySpec::original(scope, raw_value, category), generator)
    }

    pub fn get_or_insert_json_value_scoped_unique<F: FnMut(usize) -> String>(
        &self,
        scope: Option<&str>,
        value: &Value,
        category: &str,
        generator: F,
    ) -> (String, bool) {
        if let Value::String(raw) = value {
            return self.get_or_insert_scoped_unique(scope, raw, category, generator);
        }
        let raw = value.to_string();
        self.register_unique_with(EntrySpec::json(scope, &raw, value, category), generator)
    }

    pub fn register_derived_scoped_unique<F: FnMut(usize) -> String>(
        &self,
        scope: Option<&str>,
        transformed_value: &str,
        category: &str,
        context: DerivedContext,
        generator: F,
    ) -> (String, bool) {
        if transformed_value.is_empty() {
            return (String::new(), false);
        }
        let matcher = self.matcher_opt_scope(scope);
        self.register_derived_scoped_unique_with_matcher(
            scope,
            transformed_value,
            category,
            context,
            &matcher,
            generator,
        )
    }

    pub(crate) fn register_plain_derived_scoped_unique<F: FnMut(usize) -> String>(
        &self,
        scope: Option<&str>,
        original: &str,
        category: &str,
        generator: F,
    ) -> (String, bool) {
        if original.is_empty() {
            return (String::new(), false);
        }
        let owned_scope = scope.map(str::to_string);
        let key = RegistrationKey::Derived(owned_scope.clone(), category.to_string(), original.to_string(), false);
        let spec = EntrySpec {
            raw_value: original,
            category,
            key,
            json_value: None,
            secret: is_secret_category(category),
            scope: owned_scope,
        };
        self.register_unique_with(spec, generator)
    }

    pub fn register_derived_scoped_unique_with_matcher<F: FnMut(usize) -> String>(
        &self,
        scope: Option<&str>,
        transformed_value: &str,
        category: &str,
        context: DerivedContext,
        matcher: &Matcher,
        generator: F,
    ) -> (String, bool) {
        if transformed_value.is_empty() {
            return (String::new(), false);
        }
        let (orig, jv, secret, key, owned_scope) =
            prepare_derived(scope, transformed_value, category, context, matcher);
        let spec = EntrySpec {
            raw_value: &orig,
            category,
            key,
            json_value: jv,
            secret,
            scope: owned_scope,
        };
        self.register_unique_with(spec, generator)
    }

    fn lookup_existing_locked(&self, guard: &VaultInner, key: &RegistrationKey) -> Option<String> {
        let existing = guard.source_to_token.get(key)?;
        let tick = self.tick_atomic.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(rec) = guard.token_to_real.get(existing) {
            rec.touch(tick);
        }
        Some(existing.clone())
    }

    #[inline]
    fn lookup_existing_read_only(&self, key: &RegistrationKey) -> Option<String> {
        self.lookup_existing_locked(&self.inner.read(), key)
    }

    #[inline]
    fn bump_generation(&self, guard: &mut VaultInner, scope: Option<String>) {
        guard.generation += 1;
        let next = guard.generation;
        guard.scope_generations.insert(scope, next);
        self.generation_atomic.store(next, Ordering::Release);
    }

    fn register_unique_with<F: FnMut(usize) -> String>(&self, spec: EntrySpec<'_>, mut generator: F) -> (String, bool) {
        if let Some(existing) = self.lookup_existing_read_only(&spec.key) {
            return (existing, false);
        }
        for attempt in 0..64usize {
            let candidate = generator(attempt);
            if candidate.len() < 2 {
                continue;
            }
            let mut guard = self.inner.write();
            if let Some(existing) = self.lookup_existing_locked(&guard, &spec.key) {
                return (existing, false);
            }
            if !guard.token_to_real.contains_key(&candidate) {
                self.commit_entry(&mut guard, spec, candidate.clone());
                return (candidate, true);
            }
        }
        let mut guard = self.inner.write();
        if let Some(existing) = self.lookup_existing_locked(&guard, &spec.key) {
            return (existing, false);
        }
        let seed = next_counter(&mut guard, spec.scope.as_deref(), spec.category);
        let token = disambiguate_token(&guard.token_to_real, &generator(64 + seed), seed);
        self.commit_entry(&mut guard, spec, token.clone());
        (token, true)
    }

    fn register_counter_with<F: FnOnce(usize) -> String>(&self, spec: EntrySpec<'_>, generator: F) -> String {
        if let Some(existing) = self.lookup_existing_read_only(&spec.key) {
            return existing;
        }
        let mut guard = self.inner.write();
        if let Some(existing) = self.lookup_existing_locked(&guard, &spec.key) {
            return existing;
        }
        let index = next_counter(&mut guard, spec.scope.as_deref(), spec.category);
        let token = disambiguate_token(&guard.token_to_real, &generator(index), index);
        self.commit_entry(&mut guard, spec, token.clone());
        token
    }

    fn commit_entry(&self, guard: &mut VaultInner, spec: EntrySpec<'_>, token: String) {
        let tick = self.tick_atomic.fetch_add(1, Ordering::Relaxed) + 1;
        guard.source_to_token.insert(spec.key, token.clone());
        if let Some(value) = spec.json_value {
            guard.json_values.insert(token.clone(), value);
        }
        let prev = guard.token_to_real.insert(
            token.clone(),
            VaultRecord::new(VaultEntry {
                token: token.clone(),
                original_masked: mask_preview(spec.raw_value),
                original_raw: spec.raw_value.to_string(),
                category: spec.category.to_string(),
                hit_count: 1,
                secret: spec.secret,
                last_used: tick,
                scope: spec.scope.clone(),
                alias: false,
            }),
        );
        let was_secret = prev.as_ref().is_some_and(|p| p.entry.secret);
        if prev.is_none_or(|p| p.entry.alias) {
            guard.primary_count += 1;
        }
        if spec.secret && !was_secret {
            guard.secret_count += 1;
        } else if !spec.secret && was_secret {
            guard.secret_count = guard.secret_count.saturating_sub(1);
        }
        self.bump_generation(guard, spec.scope);
        maybe_evict(guard, &token, &self.generation_atomic);
    }

    pub fn restore_text(&self, text: &str) -> (String, usize) {
        self.matcher().restore_document(text, true)
    }

    pub fn restore_plain_text(&self, text: &str) -> (String, usize) {
        let (out, n, _) = self.matcher().restore(text, None, true);
        (out, n)
    }

    pub fn has_any_token_in(&self, text: &str) -> bool {
        self.matcher().contains_any_token(text)
    }

    pub fn snapshot_pairs(&self) -> Vec<(String, String)> {
        self.matcher()
            .pairs
            .iter()
            .map(|p| (p.token.clone(), p.original.clone()))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.inner.read().primary_count
    }

    pub fn revision(&self) -> (u64, u64) {
        (self.generation(), self.tick_atomic.load(Ordering::Relaxed))
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().token_to_real.is_empty()
    }

    pub fn list_entries(&self) -> Vec<VaultEntry> {
        let guard = self.inner.read();
        let mut entries: Vec<VaultEntry> = guard
            .token_to_real
            .values()
            .filter(|r| !r.entry.alias)
            .map(VaultRecord::snapshot)
            .collect();
        entries.sort_by(|a, b| b.hit_count.cmp(&a.hit_count).then(a.token.cmp(&b.token)));
        entries
    }

    /// Register a restoration-only alias token without overwriting an existing token mapping.
    pub fn register_restore_alias_scoped(
        &self,
        scope: Option<&str>,
        alias_token: &str,
        real_value: &str,
        category: &str,
    ) -> bool {
        if alias_token.is_empty() || real_value.is_empty() || alias_token == real_value {
            return false;
        }
        if self.inner.read().token_to_real.contains_key(alias_token) {
            return false;
        }
        let mut guard = self.inner.write();
        if guard.token_to_real.contains_key(alias_token) {
            return false;
        }
        let tick = self.tick_atomic.fetch_add(1, Ordering::Relaxed) + 1;
        let owned_scope = scope.map(str::to_string);
        let is_secret = is_secret_category(category);
        guard.token_to_real.insert(
            alias_token.to_string(),
            VaultRecord::new(VaultEntry {
                token: alias_token.to_string(),
                original_masked: mask_preview(real_value),
                original_raw: real_value.to_string(),
                category: category.to_string(),
                hit_count: 1,
                secret: is_secret,
                last_used: tick,
                scope: owned_scope.clone(),
                alias: true,
            }),
        );
        if is_secret {
            guard.secret_count += 1;
        }
        self.bump_generation(&mut guard, owned_scope);
        maybe_evict(&mut guard, alias_token, &self.generation_atomic);
        true
    }

    pub fn clear(&self) {
        let mut guard = self.inner.write();
        for rec in guard.token_to_real.values_mut() {
            zeroize_string(&mut rec.entry.original_raw);
        }
        for (mut key, _) in guard.source_to_token.drain() {
            zeroize_registration_key(&mut key);
        }
        guard.token_to_real.clear();
        guard.json_values.clear();
        guard.counters.clear();
        guard.primary_count = 0;
        guard.secret_count = 0;
        {
            let mut key_guard = self.secret_key.write();
            zeroize_bytes(&mut key_guard.bytes);
            *key_guard = SecretKey::from_bytes(generate_ephemeral_key());
        }
        guard.generation += 1;
        guard.clear_generation = guard.generation;
        guard.scope_generations.clear();
        self.generation_atomic.store(guard.generation, Ordering::Release);
        drop(guard);
        *self.matcher.lock() = None;
        self.scoped_matchers.lock().clear();
    }
}

fn prepare_derived(
    scope: Option<&str>,
    transformed_value: &str,
    category: &str,
    context: DerivedContext,
    matcher: &Matcher,
) -> (String, Option<Value>, bool, RegistrationKey, Option<String>) {
    let may_have_token = !matcher.is_empty()
        && ((matches!(context, DerivedContext::JsonPayload) && transformed_value.as_bytes().contains(&b'\\'))
            || matcher.has_any_token(transformed_value));
    let (folds_secret, original, json_value) = if may_have_token {
        let (orig, folds) = match context {
            DerivedContext::PlainText => (
                matcher.restore(transformed_value, None, true).0,
                matcher.contains_secret_token(transformed_value),
            ),
            DerivedContext::JsonPayload => {
                let (o, _, touched) = matcher.restore_document_with_secret_flag(transformed_value, true);
                (o, touched || matcher.contains_secret_token(transformed_value))
            }
        };
        let jv = matcher.json_values.get(transformed_value).cloned();
        (folds, orig, jv)
    } else {
        (false, transformed_value.to_string(), None)
    };
    let owned_scope = scope.map(str::to_string);
    let key = RegistrationKey::Derived(
        owned_scope.clone(),
        category.to_string(),
        original.clone(),
        json_value.is_some(),
    );
    (
        original,
        json_value,
        folds_secret || is_secret_category(category),
        key,
        owned_scope,
    )
}

fn next_counter(guard: &mut VaultInner, scope: Option<&str>, category: &str) -> usize {
    let counter_key = match scope {
        Some(s) => format!("{s}::{category}"),
        None => category.to_string(),
    };
    *guard.counters.entry(counter_key).and_modify(|c| *c += 1).or_insert(1)
}

fn select_oldest_tokens<'a>(candidates: impl Iterator<Item = (u64, &'a str)>, limit: usize) -> Vec<String> {
    let mut items: Vec<(u64, &'a str)> = candidates.collect();
    if items.is_empty() || limit == 0 {
        return Vec::new();
    }
    if items.len() > limit {
        items.select_nth_unstable_by_key(limit, |&(lu, _)| lu);
        items.truncate(limit);
    }
    items.into_iter().map(|(_, t)| t.to_string()).collect()
}

fn maybe_evict(guard: &mut VaultInner, keep: &str, gen_atomic: &AtomicU64) {
    let total = guard.token_to_real.len();
    if total <= MAX_VAULT_ENTRIES {
        return;
    }
    let non_secret = total.saturating_sub(guard.secret_count);
    if total > HARD_MAX_VAULT_ENTRIES || non_secret >= EVICT_BATCH || non_secret > MAX_VAULT_ENTRIES {
        evict_least_recent(guard, keep, gen_atomic);
    }
}

fn evict_least_recent(guard: &mut VaultInner, keep: &str, gen_atomic: &AtomicU64) {
    let over_hard = guard.token_to_real.len() > HARD_MAX_VAULT_ENTRIES;
    let mut evicted: FxHashSet<String> = select_oldest_tokens(
        guard
            .token_to_real
            .values()
            .filter(|r| !r.entry.secret && r.entry.token != keep)
            .map(|r| (r.last_used.load(Ordering::Relaxed), r.entry.token.as_str())),
        EVICT_BATCH,
    )
    .into_iter()
    .collect();

    if over_hard && evicted.len() < EVICT_BATCH {
        let rem = EVICT_BATCH - evicted.len();
        let extra = select_oldest_tokens(
            guard
                .token_to_real
                .values()
                .filter(|r| r.entry.token != keep && !evicted.contains(&r.entry.token))
                .map(|r| (r.last_used.load(Ordering::Relaxed), r.entry.token.as_str())),
            rem,
        );
        evicted.extend(extra);
    }
    if evicted.is_empty() {
        return;
    }

    let mut touched_scopes: Vec<Option<String>> = Vec::new();
    for t in &evicted {
        if let Some(mut rec) = guard.token_to_real.remove(t) {
            if !rec.entry.alias {
                guard.primary_count = guard.primary_count.saturating_sub(1);
            }
            if rec.entry.secret {
                guard.secret_count = guard.secret_count.saturating_sub(1);
            }
            zeroize_string(&mut rec.entry.original_raw);
            if !touched_scopes.contains(&rec.entry.scope) {
                touched_scopes.push(rec.entry.scope);
            }
        }
    }
    guard.json_values.retain(|t, _| !evicted.contains(t));
    let mut kept_sources = FxHashMap::with_capacity_and_hasher(guard.source_to_token.len(), Default::default());
    for (mut k, v) in guard.source_to_token.drain() {
        if evicted.contains(&v) {
            zeroize_registration_key(&mut k);
        } else {
            kept_sources.insert(k, v);
        }
    }
    guard.source_to_token = kept_sources;
    guard.generation += 1;
    let next_gen = guard.generation;
    for sc in touched_scopes {
        guard.scope_generations.insert(sc, next_gen);
    }
    gen_atomic.store(next_gen, Ordering::Release);
}

fn is_ipv4_literal(s: &str) -> bool {
    let mut parts = s.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), Some(d), None)
            if a.parse::<u8>().is_ok()
                && b.parse::<u8>().is_ok()
                && c.parse::<u8>().is_ok()
                && d.parse::<u8>().is_ok()
    )
}

fn disambiguate_token(token_to_real: &FxHashMap<String, VaultRecord>, candidate: &str, start_idx: usize) -> String {
    if !token_to_real.contains_key(candidate) {
        return candidate.to_string();
    }
    let mut step = start_idx.max(2);
    loop {
        let next = if candidate.starts_with("// [") {
            match candidate.find(']') {
                Some(end) => {
                    let (prefix, rest) = candidate.split_at(end);
                    match prefix.rfind('-') {
                        Some(dash) => format!("{}-{step:02}{rest}", &prefix[..dash]),
                        None => format!("{prefix}-{step:02}{rest}"),
                    }
                }
                None => format!("{candidate} (#{step})"),
            }
        } else if candidate.starts_with('"') && candidate.ends_with('"') && candidate.len() >= 2 {
            format!("\"{}_{step:02}\"", &candidate[1..candidate.len() - 1])
        } else if let Some(stem) = candidate.strip_suffix('⟧') {
            if crate::scanner::is_braille_cipher_block(candidate) {
                let extra: String = (step as u32)
                    .to_le_bytes()
                    .iter()
                    .map(|&b| char::from_u32(0x2800 + b as u32).unwrap_or('⣿'))
                    .collect();
                format!("{stem}{extra}⟧")
            } else {
                format!("{stem}#{step}⟧")
            }
        } else if let Some(stem) = candidate.strip_suffix(">>") {
            format!("{stem}_{step:02}>>")
        } else if is_ipv4_literal(candidate) {
            let n = step.saturating_sub(1);
            format!("198.{}.{}.{}", 18 + (n / 254 / 256) % 2, (n / 254) % 256, n % 254 + 1)
        } else if let Some((local, domain)) = candidate.split_once('@') {
            format!("{local}_{step:02}@{domain}")
        } else if let Some(stem) = candidate.strip_suffix(".example.internal") {
            format!("{stem}-{step:02}.example.internal")
        } else {
            format!("{candidate}_{step:02}")
        };

        if !token_to_real.contains_key(&next) {
            return next;
        }
        step += 1;
    }
}

/// ASCII identifier characters used for token word-boundary checks.
#[inline]
pub(crate) fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

/// True if the token behaves like a bare ASCII identifier (needs ASCII word boundaries on both sides).
pub(crate) fn is_bare_ident_token(token: &str) -> bool {
    let (Some(first), Some(last)) = (token.chars().next(), token.chars().next_back()) else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && is_word_char(last)
        && !token.contains("://")
        && !token.contains(['/', '\\', '@', '.'])
}

/// O(1) masked preview with zero `Vec<char>` allocation.
pub fn mask_preview(raw: &str) -> String {
    let mut chars = raw.chars();
    let (Some(c0), Some(c1)) = (chars.next(), chars.next()) else {
        return "****".to_string();
    };
    if chars.nth(9).is_none() {
        return "****".to_string();
    }
    let mut rev = raw.chars().rev();
    let (Some(e1), Some(e0)) = (rev.next(), rev.next()) else {
        return "****".to_string();
    };
    format!("{c0}{c1}••••{e0}{e1}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_keeps_vault_bounded_and_preserves_secrets() {
        let vault = PrivacyVault::new();
        let secret_tok = vault.insert_explicit("sk-ant-real-secret-9999", "sk-sem-keep-0001", "ApiKey");
        for i in 0..(MAX_VAULT_ENTRIES + 10) {
            vault.insert_explicit(&format!("raw-{i}"), &format!("TOK_{i}"), "ProjectPath");
        }
        assert!(vault.len() <= MAX_VAULT_ENTRIES);
        assert_eq!(
            vault.get_raw_by_token(&secret_tok).as_deref(),
            Some("sk-ant-real-secret-9999")
        );
        let last = MAX_VAULT_ENTRIES + 9;
        assert_eq!(
            vault.get_raw_by_token(&format!("TOK_{last}")).as_deref(),
            Some(format!("raw-{last}").as_str())
        );
        assert!(vault.get_raw_by_token("TOK_0").is_none());
    }

    #[test]
    fn secret_tokens_can_be_withheld() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("sk-real", "sk-sem-placeholder-key-0001", "ApiKey");
        vault.insert_explicit("/home/a", "/workspace/proj_01", "ProjectPath");
        let (out, n, withheld) =
            vault
                .matcher()
                .restore("sk-sem-placeholder-key-0001 /workspace/proj_01/x", None, false);
        assert_eq!(out, "sk-sem-placeholder-key-0001 /home/a/x");
        assert_eq!((n, withheld), (1, 1));
    }

    #[test]
    fn derived_entries_inherit_secret_flag() {
        let vault = PrivacyVault::new();
        let tok = vault.insert_explicit("sk-real-123", "sk-sem-placeholder-key-0001", "ApiKey");
        let lit = vault.register_derived_with(
            &format!("key={tok} x"),
            "StrictStringLiteral",
            DerivedContext::PlainText,
            |i| format!("<<HIDE_STR_{i:03}>>"),
        );
        let entry = vault.list_entries().into_iter().find(|e| e.token == lit).unwrap();
        assert!(entry.secret);
        assert_eq!(entry.original_raw, "key=sk-real-123 x");
    }

    #[test]
    fn scoped_matcher_isolates_cross_vendor_tokens() {
        let vault = PrivacyVault::new();
        let tok_a = vault.get_or_insert_scoped_with(Some("vendor-a"), "sk-secret-a", "ApiKey", |_| {
            "sk-sem-aaaa1111-0001".to_string()
        });
        let tok_b = vault.get_or_insert_scoped_with(Some("vendor-b"), "sk-secret-b", "ApiKey", |_| {
            "sk-sem-bbbb2222-0001".to_string()
        });
        let matcher_b = vault.matcher_for_scope(Some("vendor-b"));
        let (out, n, _) = matcher_b.restore(&format!("a={tok_a} b={tok_b}"), None, true);
        assert_eq!(out, format!("a={tok_a} b=sk-secret-b"));
        assert_eq!(n, 1);
    }

    #[test]
    fn mask_preview_withholds_short_secrets() {
        assert_eq!(mask_preview("123456"), "****");
        assert_eq!(mask_preview("P@ssw0rd123"), "****");
        assert_eq!(mask_preview("P@ssw0rd1234"), "P@••••34");
    }

    #[test]
    fn remask_secrets_respects_boundaries_and_existing_tokens() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("alpha_key", "<<ENV_SECRET_ALPHA>>", "EnvSecret");
        vault.insert_explicit("/home/bob", "/workspace/user_01", "ProjectPath");
        let matcher = vault.matcher();

        let input = "alpha_key_config=alpha_key path=/home/bob existing=<<ENV_SECRET_ALPHA>>";
        let ranges = matcher.token_ranges(input);
        let (out, hits) = matcher.remask_secrets(input, &ranges);
        assert_eq!(
            out,
            "alpha_key_config=<<ENV_SECRET_ALPHA>> path=/home/bob existing=<<ENV_SECRET_ALPHA>>"
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].2, 1);
    }

    #[test]
    fn remask_secrets_catches_percent_encoded_secrets_in_urls() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("abc+secret/xyz=", "sec_9f8e7d6c", "EnvSecret");
        let matcher = vault.matcher();

        let upper = "GET https://example.com/?k=abc%2Bsecret%2Fxyz%3D&ok=1";
        let (out_u, hits_u) = matcher.remask_secrets(upper, &[]);
        assert_eq!(out_u, "GET https://example.com/?k=sec_9f8e7d6c&ok=1");
        assert_eq!(hits_u.len(), 1);

        let lower = "GET https://example.com/?k=abc%2bsecret%2fxyz%3d";
        let (out_l, _) = matcher.remask_secrets(lower, &[]);
        assert_eq!(out_l, "GET https://example.com/?k=sec_9f8e7d6c");
    }

    #[test]
    fn unique_registration_avoids_collisions_and_tracks_insertion_flag() {
        let vault = PrivacyVault::new();
        let (t1, ins1) = vault.get_or_insert_scoped_unique(Some("s1"), "secret-a", "ApiKey", |attempt| {
            format!("tok_same_{attempt}")
        });
        assert!(ins1);
        assert_eq!(t1, "tok_same_0");

        let (t1_again, ins1_again) =
            vault.get_or_insert_scoped_unique(Some("s1"), "secret-a", "ApiKey", |_| "tok_same_0".to_string());
        assert!(!ins1_again);
        assert_eq!(t1_again, "tok_same_0");

        let (t2, ins2) = vault.get_or_insert_scoped_unique(Some("s1"), "secret-b", "ApiKey", |attempt| {
            format!("tok_same_{attempt}")
        });
        assert!(ins2);
        assert_eq!(t2, "tok_same_1");
    }

    #[test]
    fn root_trie_handles_multibyte_utf8_and_braille_tokens_cleanly() {
        let vault = PrivacyVault::new();
        vault.insert_explicit("密钥A", "tok_alpha_99", "EnvSecret");
        vault.insert_explicit("密钥B", "⟦⠀⠁⟧", "CipherGarble");
        let text = "中文前缀—tok_alpha_99——⟦⠀⠁⟧结尾";
        let m = vault.matcher();
        assert_eq!(m.restore(text, None, true).0, "中文前缀—密钥A——密钥B结尾");
    }

    #[test]
    fn clear_drops_cached_matchers_and_json_values_respect_allow_secret() {
        let vault = PrivacyVault::new();
        let (tok, _) =
            vault.get_or_insert_json_value_scoped_unique(Some("s1"), &serde_json::json!(998877), "EnvSecret", |_| {
                "sec_num_token_001".to_string()
            });
        let m_before = vault.matcher_for_scope(Some("s1"));
        let mut withheld_doc = serde_json::json!({"pin": tok});
        assert_eq!(m_before.restore_json_value(&mut withheld_doc, false), 0);
        assert_eq!(withheld_doc["pin"], "sec_num_token_001");

        let mut allowed_doc = serde_json::json!({"pin": "sec_num_token_001"});
        assert_eq!(m_before.restore_json_value(&mut allowed_doc, true), 1);
        assert_eq!(allowed_doc["pin"], 998877);

        vault.clear();
        assert!(vault.matcher.lock().is_none());
        assert!(vault.scoped_matchers.lock().is_empty());
        assert!(vault.matcher_for_scope(Some("s1")).is_empty());
    }
}
