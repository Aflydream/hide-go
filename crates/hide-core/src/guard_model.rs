//! Hybrid on-device privacy guard model combining deterministic validators with a compact
//! 2-layer contextual MLP scorer over bilingual (Chinese/English/code-mixed) sliding windows.

use crate::classifier::shannon_entropy_bits;
use crate::config::{FindingKind, HideConfig};
use crate::scanner::{is_non_secret_quoted_literal, is_placeholder_or_template_secret, is_placeholder_token, Span};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, PatternID};
use once_cell::sync::Lazy;
use regex::{Regex, RegexSet};
use rustc_hash::FxHashSet;
use std::collections::BTreeMap;

const CONTEXT_WINDOW_CHARS: usize = 72;
const MAX_GUARD_CANDIDATES_PER_STRING: usize = 512;
const MAX_UNSEGMENTED_BLOB_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardEntity {
    Secret,
    Phone,
    IdCard,
    PaymentCard,
    Email,
    Person,
    Address,
    Account,
    InternalIp,
    Other,
}

#[derive(Debug, Clone)]
pub struct ScoredSpan {
    pub span: Span,
    pub entity: GuardEntity,
    pub confidence: f32,
    pub priority: u8,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SpanFeatures(pub [f32; 16]);

const CN_ID_WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const CN_ID_CHECK: &[u8; 11] = b"10X98765432";

/// Validate a Chinese 18-digit Resident Identity Card number (GB 11643-1999 / ISO 7064 Mod 11-2).
pub fn is_valid_cn_resident_id(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 18 || !b[..17].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let last = b[17].to_ascii_uppercase();
    let prov = (b[0] - b'0') * 10 + (b[1] - b'0');
    if !(last.is_ascii_digit() || last == b'X')
        || !matches!(prov, 11..=15 | 21..=23 | 31..=37 | 41..=46 | 50..=54 | 61..=65 | 71 | 81 | 82)
    {
        return false;
    }
    let year =
        (b[6] - b'0') as u16 * 1000 + (b[7] - b'0') as u16 * 100 + (b[8] - b'0') as u16 * 10 + (b[9] - b'0') as u16;
    let month = (b[10] - b'0') * 10 + (b[11] - b'0');
    let day = (b[12] - b'0') * 10 + (b[13] - b'0');
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if !(1900..=2099).contains(&year) || day < 1 || day > max_day {
        return false;
    }
    let sum: u32 = b[..17]
        .iter()
        .enumerate()
        .map(|(i, &c)| (c - b'0') as u32 * CN_ID_WEIGHTS[i])
        .sum();
    CN_ID_CHECK[(sum % 11) as usize] == last
}

/// Compute the ISO 7064 Mod 11-2 check character for a 17-digit Resident ID prefix.
pub fn cn_id_check_char(prefix17: &[u8; 17]) -> char {
    let sum: u32 = prefix17
        .iter()
        .enumerate()
        .map(|(i, &c)| c.saturating_sub(b'0') as u32 * CN_ID_WEIGHTS[i])
        .sum();
    CN_ID_CHECK[(sum % 11) as usize] as char
}

fn luhn_sum(digits: &[u8], mut double: bool) -> u32 {
    let mut sum = 0u32;
    for &d in digits.iter().rev() {
        let mut v = d as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum
}

/// Validate a payment / bank card number via IIN/BIN prefix and exact Luhn Mod 10 checksum.
pub fn is_valid_luhn_payment_card(raw: &str) -> bool {
    let (mut digits, mut n) = ([0u8; 20], 0usize);
    for b in raw.bytes().filter(u8::is_ascii_digit) {
        if n >= digits.len() {
            return false;
        }
        digits[n] = b - b'0';
        n += 1;
    }
    if !(13..=19).contains(&n) {
        return false;
    }
    let s = &digits[..n];
    if s.iter().all(|&d| d == s[0]) {
        return false;
    }
    let p6 = s[..6].iter().fold(0u32, |a, &d| a * 10 + d as u32);
    let p2 = s[0] as u16 * 10 + s[1] as u16;
    let p4 = s[..4].iter().fold(0u16, |a, &d| a * 10 + d as u16);
    let valid_bin = s[0] == 4
        || (51..=55).contains(&p2)
        || (2221..=2720).contains(&p4)
        || p2 == 62
        || ((p2 == 34 || p2 == 37) && n == 15)
        || (3528..=3589).contains(&p4)
        || p4 == 6011
        || p2 == 65;
    !matches!(p6, 400000 | 620000 | 123456) && valid_bin && luhn_sum(s, false).is_multiple_of(10)
}

/// Compute Luhn check digit for a partial card digit sequence (so synthetic cards remain valid).
pub fn luhn_check_digit(prefix_digits: &[u8]) -> u8 {
    ((10 - (luhn_sum(prefix_digits, true) % 10)) % 10) as u8
}

fn is_valid_cn_mobile(raw: &str) -> bool {
    let (mut buf, mut n) = ([0u8; 16], 0usize);
    for b in raw.bytes().filter(u8::is_ascii_digit) {
        if n >= buf.len() {
            return false;
        }
        buf[n] = b;
        n += 1;
    }
    let core = match n {
        13 if buf[0] == b'8' && buf[1] == b'6' => &buf[2..13],
        11 => &buf[..11],
        _ => return false,
    };
    if core[0] != b'1'
        || !(b'3'..=b'9').contains(&core[1])
        || core.starts_with(b"19900")
        || matches!(
            core,
            b"13800138000" | b"13900139000" | b"13812345678" | b"13912345678" | b"18888888888" | b"13000000000"
        )
    {
        return false;
    }
    let mut counts = [0u8; 10];
    core.iter().for_each(|&c| counts[(c - b'0') as usize] += 1);
    !counts.iter().any(|&c| c >= 8)
}

fn build_ci_ac(words: &str) -> AhoCorasick {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(words.split_whitespace())
        .expect("valid cue automaton")
}

#[inline]
fn count_distinct_ac2(ac: &AhoCorasick, haystack: &str) -> usize {
    let mut first: Option<PatternID> = None;
    for m in ac.find_overlapping_iter(haystack) {
        match first {
            None => first = Some(m.pattern()),
            Some(p) if p != m.pattern() => return 2,
            _ => {}
        }
    }
    usize::from(first.is_some())
}

fn suffix_chars(s: &str, max_chars: usize) -> &str {
    let cut = s
        .char_indices()
        .rev()
        .nth(max_chars.saturating_sub(1))
        .map_or(0, |(i, _)| i);
    &s[cut..]
}

fn prefix_chars(s: &str, max_chars: usize) -> &str {
    let cut = s.char_indices().nth(max_chars).map_or(s.len(), |(i, _)| i);
    &s[..cut]
}

fn is_pure_hex_hash_or_uuid(raw: &str) -> bool {
    let t = raw.trim();
    if matches!(t.len(), 32 | 40 | 64) && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let b = t.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

static PLACEHOLDER_SUBSTR_AC: Lazy<AhoCorasick> = Lazy::new(|| {
    build_ci_ac("changeme your_api_key your-api-key your_secret your-secret your_token your-token your_password your-password replace_me replace-me insert_here dummy_key fake_key test_secret_placeholder")
});
static VERSION_CUE_AC: Lazy<AhoCorasick> =
    Lazy::new(|| build_ci_ac("version semver release build sdk protocol schema_version api_version"));
static TIMESTAMP_CUE_AC: Lazy<AhoCorasick> =
    Lazy::new(|| build_ci_ac("timestamp created_at updated_at expires_at epoch millis datetime date="));
static XML_COUNTER_TAG_AC: Lazy<AhoCorasick> =
    Lazy::new(|| build_ci_ac("token usage count metric duration latency timestamp bytes size line id"));
static DATA_URI_AC: Lazy<AhoCorasick> =
    Lazy::new(|| build_ci_ac("data:image/ data:font/ data:audio/ data:video/ ;base64,"));
static NEG_METADATA_AC: Lazy<AhoCorasick> = Lazy::new(|| {
    build_ci_ac(concat!(
        "sha256 sha512 sha1 md5 checksum digest commit revision etag uuid guid trace_id traceid request_id requestid ",
        "span_id spanid total_tokens input_tokens output_tokens prompt_tokens completion_tokens max_tokens token_count ",
        "cache_read cache_creation timestamp created_at updated_at expires_at order_id order_no tracking invoice ",
        "version semver build_id next_page page_token cursor fixture mock_ dummy_ sample_ example_ placeholder schema ",
        "thought_signature thoughtsignature"
    ))
});

static POS_ACS: Lazy<[AhoCorasick; 9]> = Lazy::new(|| {
    [
    build_ci_ac("password passwd pwd passphrase secret api_key apikey access_key auth_token access_token refresh_token bearer cookie set-cookie authorization private_key client_secret signing_key webhook_secret token credential 密码 口令 密钥 秘钥 令牌 授权码 私钥 通行证"),
    build_ci_ac("phone mobile tel telephone cell contact whatsapp sms call 手机 手机号 电话 联系电话 联系方式 座机 来电"),
    build_ci_ac("id_card idcard identity citizen national_id resident 身份证 身份证号 证件号 证件号码 公民身份"),
    build_ci_ac("card credit debit visa mastercard unionpay amex payment billing pan bank 银行卡 卡号 信用卡 储蓄卡 借记卡 付款卡 收款卡"),
    build_ci_ac("email e-mail mail mailto contact from to cc author 邮箱 邮件 联系邮箱 电子邮箱"),
    build_ci_ac("name full_name fullname customer recipient contact patient employee cardholder 姓名 联系人 收件人 寄件人 持卡人 法人 客户 患者 员工 我叫"),
    build_ci_ac("address addr street shipping billing residence home location 地址 住址 收货地址 家庭住址 联系地址 办公地址 寄送至 位于"),
    build_ci_ac("wechat weixin vx qq alipay employee_id member_id account 微信 微信号 qq号 支付宝 工号 会员号 账号 账户"),
    build_ci_ac("host ip server endpoint redis postgres mysql mongo ssh http:// https:// bind listen addr upstream proxy db 内网 服务器 节点 主机"),
]
});

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.is_char_boundary(s.len() - suffix.len())
        && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn looks_like_placeholder_value(raw: &str, entity: GuardEntity) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_placeholder_token(raw) || is_placeholder_or_template_secret(raw) {
        return true;
    }
    let unq = trimmed.trim_matches(['"', '\'', ' ']);
    if unq.len() >= 6 && unq.bytes().all(|b| b.eq_ignore_ascii_case(&unq.as_bytes()[0])) {
        return true;
    }
    if PLACEHOLDER_SUBSTR_AC.is_match(trimmed)
        || "sk-your- sk-xxx sk-000000 ghp_000000 ghp_xxxx"
            .split_whitespace()
            .any(|p| starts_with_ci(trimmed, p))
    {
        return true;
    }
    match entity {
        GuardEntity::Email => trimmed.split_once('@').is_some_and(|(local, domain)| {
            "example.com example.org example.net test.com localhost localhost.localdomain users.noreply.github.com noreply.github.com invalid"
                .split_whitespace()
                .any(|d| domain.eq_ignore_ascii_case(d))
                || ends_with_ci(domain, ".example")
                || ends_with_ci(domain, ".example.com")
                || "noreply no-reply donotreply".split_whitespace().any(|l| local.eq_ignore_ascii_case(l))
                || starts_with_ci(local, "dependabot")
        }),
        GuardEntity::InternalIp => {
            matches!(trimmed, "0.0.0.0" | "127.0.0.1")
                || "255.255. 192.0.2. 198.51.100. 203.0.113. 198.18. 198.19."
                    .split_whitespace()
                    .any(|p| trimmed.starts_with(p))
        }
        GuardEntity::Phone => {
            if ["+1-555-01", "+1 555-01", "199-00"].iter().any(|p| trimmed.starts_with(p)) {
                return true;
            }
            let (mut buf, mut n) = ([0u8; 6], 0usize);
            for b in trimmed.bytes().filter(u8::is_ascii_digit).take(6) {
                buf[n] = b;
                n += 1;
            }
            (n == 6 && &buf == b"155501") || (n >= 5 && &buf[..5] == b"19900")
        }
        GuardEntity::Person => "john doe|jane doe|foo bar|test user|admin user|张三|李四|王五"
            .split('|')
            .any(|p| trimmed.eq_ignore_ascii_case(p)),
        _ => false,
    }
}

fn looks_like_timestamp_or_version(raw: &str, tight_left: &str, tight_right: &str, entity: GuardEntity) -> bool {
    if entity == GuardEntity::InternalIp {
        return ends_with_ci(tight_left, "v") || ends_with_ci(tight_left, "v.") || VERSION_CUE_AC.is_match(tight_left);
    }
    if matches!(
        entity,
        GuardEntity::Phone | GuardEntity::PaymentCard | GuardEntity::Account
    ) {
        let (mut count, mut d0, mut d1) = (0usize, 0u8, 0u8);
        for b in raw.bytes().filter(u8::is_ascii_digit) {
            if count == 0 {
                d0 = b;
            } else if count == 1 {
                d1 = b;
            }
            count += 1;
        }
        return (count == 13 && d0 == b'1' && matches!(d1, b'6' | b'7'))
            || TIMESTAMP_CUE_AC.is_match(tight_left)
            || (starts_with_ci(tight_right, "t") && tight_right.contains(':'));
    }
    false
}

fn is_inside_xml_counter_or_data_uri(tight_left: &str, tight_right: &str) -> bool {
    let (lt, rt) = (tight_left.trim_end(), tight_right.trim_start());
    if lt.ends_with('>') && rt.starts_with("</") {
        if let Some(open) = lt.rfind('<') {
            if XML_COUNTER_TAG_AC.is_match(&lt[open + 1..lt.len() - 1]) {
                return true;
            }
        }
    }
    DATA_URI_AC.is_match(tight_left)
}

fn is_in_long_base64_blob(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let is_b64 = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=');
    let (mut l, mut r) = (start, end);
    while l > 0 && is_b64(b[l - 1]) && start - l < 200 {
        l -= 1;
    }
    while r < b.len() && is_b64(b[r]) && r - end < 200 {
        r += 1;
    }
    (start - l) + (r - end) >= 128
}

fn is_code_identifier_shape(raw: &str) -> bool {
    if raw.len() < 4 || raw.contains(' ') {
        return false;
    }
    if raw.contains('<') && raw.ends_with('>') {
        return true;
    }
    if raw.contains('.') && !raw.starts_with("eyJ") {
        let mut count = 0usize;
        let ok = raw.split('.').all(|s| {
            count += 1;
            !s.is_empty()
                && s.as_bytes()[0].is_ascii_alphabetic()
                && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        });
        if count >= 2 && ok {
            return true;
        }
    }
    raw.bytes().all(|b| b.is_ascii_lowercase() || matches!(b, b'_' | b'-')) && raw.contains(['_', '-'])
}

fn has_clean_boundaries(text: &str, start: usize, end: usize, entity: GuardEntity) -> bool {
    let (prev, next) = (text[..start].chars().next_back(), text[end..].chars().next());
    match entity {
        GuardEntity::InternalIp => {
            prev.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '.')
                && next.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '.')
        }
        GuardEntity::Person | GuardEntity::Address => true,
        _ => prev.is_none_or(|c| !c.is_ascii_alphanumeric()) && next.is_none_or(|c| !c.is_ascii_alphanumeric()),
    }
}

fn extract_span_features(
    text: &str,
    start: usize,
    end: usize,
    entity: GuardEntity,
    exact_validator: bool,
) -> SpanFeatures {
    let raw = &text[start..end];
    let left = suffix_chars(&text[..start.min(text.len())], CONTEXT_WINDOW_CHARS);
    let right = prefix_chars(&text[end.min(text.len())..], CONTEXT_WINDOW_CHARS);
    let entropy_norm = (shannon_entropy_bits(raw.as_bytes()) / 6.0).clamp(0.0, 1.0);
    let (mut has_l, mut has_u, mut has_d, mut has_s) = (false, false, false, false);
    for &b in raw.as_bytes() {
        if b.is_ascii_lowercase() {
            has_l = true;
        } else if b.is_ascii_uppercase() {
            has_u = true;
        } else if b.is_ascii_digit() {
            has_d = true;
        } else if b.is_ascii_punctuation() || b >= 0x80 {
            has_s = true;
        }
    }
    let char_class_balance = (has_l as u8 + has_u as u8 + has_d as u8 + has_s as u8) as f32 / 4.0;
    let char_len = raw.chars().count();
    let length_score = match entity {
        GuardEntity::Secret => ((char_len as f32 - 5.0) / 24.0).clamp(0.0, 1.0),
        GuardEntity::Phone => {
            if (10..=18).contains(&char_len) {
                1.0
            } else {
                0.3
            }
        }
        GuardEntity::IdCard => {
            if char_len == 18 {
                1.0
            } else {
                0.0
            }
        }
        GuardEntity::PaymentCard => {
            if (13..=23).contains(&char_len) {
                1.0
            } else {
                0.2
            }
        }
        GuardEntity::Address => ((char_len as f32 - 6.0) / 14.0).clamp(0.0, 1.0),
        _ => (char_len as f32 / 16.0).clamp(0.0, 1.0),
    };
    let (pos_left, pos_right) = POS_ACS.get(entity as usize).map_or((0.0, 0.0), |ac| {
        (
            count_distinct_ac2(ac, left) as f32 / 2.0,
            count_distinct_ac2(ac, right) as f32 / 2.0,
        )
    });
    let (tight_left, tight_right) = (suffix_chars(left, 36), prefix_chars(right, 24));
    let neg_metadata = ((count_distinct_ac2(&NEG_METADATA_AC, tight_left)
        + count_distinct_ac2(&NEG_METADATA_AC, tight_right)) as f32)
        .min(2.0)
        / 2.0;
    let b2f = |v: bool| f32::from(u8::from(v));
    let placeholder = looks_like_placeholder_value(raw, entity);
    let is_quoted = start > 0
        && matches!(text.as_bytes()[start - 1], b'"' | b'\'')
        && text.as_bytes().get(end) == Some(&text.as_bytes()[start - 1]);
    SpanFeatures([
        entropy_norm,
        char_class_balance,
        length_score,
        b2f(exact_validator && !placeholder),
        pos_left,
        pos_right,
        neg_metadata,
        b2f(placeholder),
        b2f(is_pure_hex_hash_or_uuid(raw)),
        b2f(looks_like_timestamp_or_version(raw, tight_left, tight_right, entity)),
        b2f(is_inside_xml_counter_or_data_uri(tight_left, tight_right)),
        b2f(left
            .trim_end_matches([' ', '\t', '"', '\''])
            .ends_with(['=', ':', '：', '是', '为'])),
        b2f(entity == GuardEntity::Secret
            && !is_quoted
            && !crate::scanner::has_strong_api_key_prefix(raw)
            && is_code_identifier_shape(raw)),
        b2f(raw.starts_with('$')
            || ends_with_ci(tight_left, "process.env.")
            || ends_with_ci(tight_left, "os.environ[")),
        b2f(is_in_long_base64_blob(text, start, end)),
        b2f(has_clean_boundaries(text, start, end, entity)),
    ])
}

struct EntityWeights {
    bias: f32,
    wx: [f32; 16],
    wh: [f32; 4],
}

static WEIGHTS: [EntityWeights; 10] = [
    EntityWeights {
        bias: -0.35,
        wx: [
            1.35, 0.75, 0.55, 2.75, 1.85, 0.45, -2.60, -5.60, -1.80, -2.20, -3.40, 0.85, -3.20, -3.40, -2.80, 0.65,
        ],
        wh: [0.85, 1.10, -1.15, -0.75],
    },
    EntityWeights {
        bias: -0.55,
        wx: [
            0.0, 0.0, 0.0, 1.55, 2.40, 0.80, -2.90, -4.20, 0.0, -3.20, -3.40, 0.65, 0.0, 0.0, 0.0, 0.85,
        ],
        wh: [0.0, 0.75, -1.20, -0.55],
    },
    EntityWeights {
        bias: -0.60,
        wx: [
            0.0, 0.0, 0.0, 3.30, 1.40, 0.50, -2.60, -4.20, 0.0, -2.60, -3.20, 0.0, 0.0, 0.0, 0.0, 0.75,
        ],
        wh: [0.0, 1.10, -1.05, 0.0],
    },
    EntityWeights {
        bias: -1.10,
        wx: [
            0.0, 0.0, 0.0, 2.55, 2.20, 0.65, -2.80, -4.40, 0.0, -2.80, -3.20, 0.55, 0.0, 0.0, 0.0, 0.75,
        ],
        wh: [0.0, 0.90, -1.25, -0.60],
    },
    EntityWeights {
        bias: 0.65,
        wx: [
            0.0, 0.0, 0.0, 1.30, 1.10, 0.0, -1.60, -4.60, 0.0, 0.0, -2.60, 0.0, 0.0, 0.0, -2.20, 0.65,
        ],
        wh: [0.0, 0.70, -1.05, 0.0],
    },
    EntityWeights {
        bias: -1.35,
        wx: [
            0.0, 0.0, 0.0, 0.90, 2.80, 0.50, -2.60, -4.50, 0.0, 0.0, -2.80, 1.05, 0.0, 0.0, 0.0, 0.45,
        ],
        wh: [0.85, 0.0, -1.25, -1.10],
    },
    EntityWeights {
        bias: -0.35,
        wx: [
            0.0, 0.0, 0.65, 2.15, 1.60, 0.0, -2.20, -3.80, 0.0, 0.0, -2.80, 0.55, 0.0, 0.0, 0.0, 0.45,
        ],
        wh: [0.0, 0.90, -1.10, 0.0],
    },
    EntityWeights {
        bias: -1.25,
        wx: [
            0.0, 0.0, 0.0, 0.90, 2.75, 0.50, -2.90, -4.20, 0.0, -2.60, -3.00, 1.00, 0.0, 0.0, 0.0, 0.65,
        ],
        wh: [0.80, 0.0, -1.20, -1.05],
    },
    EntityWeights {
        bias: 0.75,
        wx: [
            0.0, 0.0, 0.0, 1.15, 1.05, 0.0, -1.40, -4.20, 0.0, -3.40, -2.40, 0.0, 0.0, 0.0, 0.0, 0.65,
        ],
        wh: [0.0, 0.65, -1.05, 0.0],
    },
    EntityWeights {
        bias: 1.80,
        wx: [
            0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, -3.60, 0.0, 0.0, -2.40, 0.0, 0.0, 0.0, 0.0, 0.0,
        ],
        wh: [0.0; 4],
    },
];

/// Compact 2-layer MLP + residual skip scorer producing calibrated sensitivity probability `(0, 1)`.
pub fn score_features(entity: GuardEntity, f: &SpanFeatures) -> f32 {
    let x = &f.0;
    let h = [
        (1.2 * x[0] + 0.8 * x[1] + 1.5 * x[4] + 0.6 * x[11] + 0.5 * x[15] - 1.4 * x[6] - 1.6 * x[12] - 1.0).max(0.0),
        (2.4 * x[3] + 0.7 * x[4] + 0.5 * x[15] - 2.6 * x[7] - 1.5 * x[10] - 0.8).max(0.0),
        (2.2 * x[6] + 2.5 * x[7] + 1.8 * x[8] + 2.4 * x[9] + 2.8 * x[10] + 2.2 * x[13] + 2.0 * x[14] - 0.9).max(0.0),
        (1.2 - 1.8 * x[3] - 1.6 * x[4] - 0.9 * x[5] + 1.1 * x[12]).max(0.0),
    ];
    let w = &WEIGHTS[entity as usize];
    let logit = w.bias + (0..16).map(|i| w.wx[i] * x[i]).sum::<f32>() + (0..4).map(|j| w.wh[j] * h[j]).sum::<f32>();
    1.0 / (1.0 + (-logit).exp())
}

type Validator = fn(&str, usize, usize) -> Option<bool>;

struct Proposer {
    regex: Regex,
    capture_group: usize,
    is_secret: bool,
    kind: FindingKind,
    entity: GuardEntity,
    label: &'static str,
    severity: &'static str,
    priority: u8,
    validate: Validator,
}

struct ProposerBank {
    set: RegexSet,
    proposers: Vec<Proposer>,
}

static NON_PERSON_CJK_WORDS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    "系统 用户 管理员 测试 未知 默认 示例 客服 暂无 空值 字段 参数 名称 配置 服务 接口 模块 公司 部门 团队 账号 密码 地址 信息"
        .split_whitespace()
        .collect()
});

#[allow(clippy::type_complexity)]
fn build_bank(
    specs: &[(
        &str,
        usize,
        bool,
        FindingKind,
        GuardEntity,
        &'static str,
        &'static str,
        u8,
        Validator,
    )],
) -> ProposerBank {
    ProposerBank {
        set: RegexSet::new(specs.iter().map(|s| s.0)).expect("valid proposer set"),
        proposers: specs
            .iter()
            .map(
                |&(pat, capture_group, is_secret, kind, entity, label, severity, priority, validate)| Proposer {
                    regex: Regex::new(pat).expect("valid proposer regex"),
                    capture_group,
                    is_secret,
                    kind,
                    entity,
                    label,
                    severity,
                    priority,
                    validate,
                },
            )
            .collect(),
    }
}

static ASCII_BANK: Lazy<ProposerBank> = Lazy::new(|| {
    use FindingKind::{EmailOrPii, EnvSecret};
    use GuardEntity::*;
    build_bank(&[
        (
            r#"(?i)\b(?:password|passphrase|secret|auth\s+token|api\s+token|access\s+token|pin\s+code)\s+(?:is|=|:)\s*["']?([A-Za-z0-9!@#$%^&*+=._~/?-]{6,96})["']?"#,
            1,
            true,
            EnvSecret,
            Secret,
            "Contextual Secret (Guard)",
            "high",
            3,
            |t, s, e| {
                let raw = &t[s..e];
                let q = s > 0
                    && matches!(t.as_bytes()[s - 1], b'"' | b'\'')
                    && t.as_bytes().get(e) == Some(&t.as_bytes()[s - 1]);
                (raw.len() >= 6
                    && !is_placeholder_token(raw)
                    && !is_non_secret_quoted_literal(raw)
                    && (q || !is_code_identifier_shape(raw)))
                .then_some(false)
            },
        ),
        (
            r"(?i)\b(?:session_id|sessionid|jsessionid|phpsessid|connect\.sid|auth_token|access_token|refresh_token|csrftoken|_session|sid)=([A-Za-z0-9._~+/=%-]{12,160})",
            1,
            true,
            EnvSecret,
            Secret,
            "Session Cookie Token (Guard)",
            "high",
            4,
            |t, s, e| (e - s >= 12 && !is_placeholder_token(&t[s..e])).then_some(true),
        ),
        (
            r#"(?i)(?:\bcurl\b[^\n]{0,120}\s(?:-u|--user)\s+|\b--password[=\s]+)["']?([^\s"']{6,96})["']?"#,
            1,
            true,
            EnvSecret,
            Secret,
            "CLI Credential (Guard)",
            "high",
            4,
            |t, s, e| {
                let raw = &t[s..e];
                (raw.len() >= 6 && !is_placeholder_token(raw) && !is_non_secret_quoted_literal(raw)).then_some(true)
            },
        ),
        (
            r"\b[1-8]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b",
            0,
            false,
            EmailOrPii,
            IdCard,
            "National ID Card (Guard)",
            "high",
            4,
            |t, s, e| is_valid_cn_resident_id(&t[s..e]).then_some(true),
        ),
        (
            r"\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|62\d{2}|3[47]\d{2}|35\d{2}|6011|65\d{2})(?:[\s-]?\d{4}){2,3}(?:[\s-]?\d{1,3})?\b",
            0,
            false,
            EmailOrPii,
            PaymentCard,
            "Payment Card Number (Guard)",
            "high",
            4,
            |t, s, e| {
                let raw = &t[s..e];
                is_valid_luhn_payment_card(raw).then_some(raw.contains([' ', '-']))
            },
        ),
        (
            r"(?:\+?86[\s-]?)?1[3-9]\d(?:[\s-]?\d{4}){2}",
            0,
            false,
            EmailOrPii,
            Phone,
            "Phone Number (Guard)",
            "medium",
            3,
            |t, s, e| {
                let raw = &t[s..e];
                is_valid_cn_mobile(raw).then_some(raw.starts_with('+') || raw.contains(['-', ' ']))
            },
        ),
        (
            r"\+(?:1|44|49|33|81|82|65|61|852|853|886)[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{3,4}",
            0,
            false,
            EmailOrPii,
            Phone,
            "Phone Number (Guard)",
            "medium",
            3,
            |t, s, e| {
                (10..=15)
                    .contains(&t[s..e].bytes().filter(u8::is_ascii_digit).count())
                    .then_some(true)
            },
        ),
        (
            r"\b\d{1,5}\s+[A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){0,3}\s+(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|Ln\.?|Drive|Dr\.?|Court|Ct\.?|Way|Place|Pl\.?)\b",
            0,
            false,
            EmailOrPii,
            Address,
            "Physical Address (Guard)",
            "medium",
            3,
            |_, _, _| Some(true),
        ),
        (
            r#"(?i)\b(?:full_name|customer_name|recipient_name|contact_name|cardholder|patient_name|legal_name)\s*[:=]\s*["']?([A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,20})["']?"#,
            1,
            false,
            EmailOrPii,
            Person,
            "Personal Name (Guard)",
            "medium",
            3,
            |_, _, _| Some(true),
        ),
        (
            r#"(?i)(?:vx|wechat|wechat_id|qq_number|employee_id|member_id)(?:\s*[:=]\s*|\s+)["']?([A-Za-z0-9_-]{5,32})["']?"#,
            1,
            false,
            EmailOrPii,
            Account,
            "Account Identifier (Guard)",
            "medium",
            3,
            |t, s, e| (!is_placeholder_token(&t[s..e])).then_some(true),
        ),
    ])
});

static CJK_BANK: Lazy<ProposerBank> = Lazy::new(|| {
    use FindingKind::{EmailOrPii, EnvSecret};
    use GuardEntity::*;
    build_bank(&[
        (
            r#"(?:密码|口令|密钥|秘钥|令牌|授权码|私钥|通行证)(?:\s*(?:是|为|[:：=])\s*)["'「『]?([A-Za-z0-9!@#$%^&*+=._~/?-]{6,96})["'」』]?"#,
            1,
            true,
            EnvSecret,
            Secret,
            "Contextual Secret (Guard)",
            "high",
            3,
            |t, s, e| {
                let raw = &t[s..e];
                (raw.len() >= 6 && !is_placeholder_token(raw) && !is_non_secret_quoted_literal(raw)).then_some(false)
            },
        ),
        (
            r"[\p{Han}]{2,6}(?:省|自治区|市)[\p{Han}]{1,6}(?:市|区|县|旗)[\p{Han}A-Za-z0-9\-]{2,36}(?:路|街|大道|道|巷|弄|社区|广场|大厦|公寓|小区|园区|号院|号楼|号|栋|单元|室)(?:[\p{Han}A-Za-z0-9\-]{0,20}(?:座|栋|楼|单元|层|室|号))?",
            0,
            false,
            EmailOrPii,
            Address,
            "Physical Address (Guard)",
            "medium",
            3,
            |t, s, e| (t[s..e].chars().count() >= 9).then_some(true),
        ),
        (
            r#"(?:姓名|联系人|收件人|寄件人|持卡人|法人|客户姓名|员工姓名|患者姓名|我叫)(?:\s*[:：=是]?\s*)["']?([\p{Han}]{2,4})["']?"#,
            1,
            false,
            EmailOrPii,
            Person,
            "Personal Name (Guard)",
            "medium",
            3,
            |t, s, e| (!NON_PERSON_CJK_WORDS.contains(&t[s..e])).then_some(true),
        ),
        (
            r#"(?i)(?:微信号|微信|qq号|支付宝|工号|会员号)(?:\s*[:：=是]?\s*)["']?([A-Za-z0-9_-]{5,32})["']?"#,
            1,
            false,
            EmailOrPii,
            Account,
            "Account Identifier (Guard)",
            "medium",
            3,
            |t, s, e| (!is_placeholder_token(&t[s..e])).then_some(true),
        ),
    ])
});

fn run_proposer_bank(
    bank: &ProposerBank,
    text: &str,
    config: &HideConfig,
    threshold: f32,
    proposed: &mut Vec<ScoredSpan>,
) {
    let hits = bank.set.matches(text);
    if !hits.matched_any() {
        return;
    }
    for idx in hits {
        if proposed.len() >= MAX_GUARD_CANDIDATES_PER_STRING {
            break;
        }
        let p = &bank.proposers[idx];
        if !(if p.is_secret {
            config.protect_secrets_and_keys
        } else {
            config.protect_personal_info
        }) {
            continue;
        }
        let push_cand = |proposed: &mut Vec<ScoredSpan>, start: usize, end: usize| {
            if let Some(exact) = (p.validate)(text, start, end) {
                let conf = SpanGuardModel::score_span(text, start, end, p.entity, exact);
                if conf >= threshold {
                    proposed.push(ScoredSpan {
                        span: Span {
                            start,
                            end,
                            kind: p.kind,
                            label: p.label.into(),
                            severity: p.severity.into(),
                        },
                        entity: p.entity,
                        confidence: conf,
                        priority: p.priority,
                    });
                }
            }
        };
        if p.capture_group == 0 {
            for m in p.regex.find_iter(text) {
                if proposed.len() >= MAX_GUARD_CANDIDATES_PER_STRING {
                    break;
                }
                push_cand(proposed, m.start(), m.end());
            }
        } else {
            for caps in p.regex.captures_iter(text) {
                if proposed.len() >= MAX_GUARD_CANDIDATES_PER_STRING {
                    break;
                }
                if let Some(m) = caps.get(p.capture_group) {
                    push_cand(proposed, m.start(), m.end());
                }
            }
        }
    }
}

pub struct SpanGuardModel;

impl SpanGuardModel {
    fn classify_rule_span(span: &Span, raw: &str) -> (GuardEntity, bool, u8) {
        match span.kind {
            FindingKind::CustomKeyword => (GuardEntity::Other, true, 5),
            FindingKind::PrivateKey | FindingKind::DatabaseUrl => (GuardEntity::Secret, true, 5),
            FindingKind::ProjectPath => (GuardEntity::Other, true, 4),
            FindingKind::ApiKey => {
                let strong = crate::scanner::has_strong_api_key_prefix(raw);
                (GuardEntity::Secret, strong, if strong { 5 } else { 4 })
            }
            FindingKind::EnvSecret => (GuardEntity::Secret, span.label == "High-Entropy Credential", 3),
            FindingKind::EmailOrPii => (GuardEntity::Email, raw.contains('@'), 3),
            FindingKind::InternalIp => (GuardEntity::InternalIp, true, 3),
            FindingKind::InternalDomain | FindingKind::GitMetadata => (GuardEntity::Other, true, 3),
            FindingKind::ProprietaryCodeSymbol => (GuardEntity::Other, true, 2),
        }
    }

    pub fn score_span(text: &str, start: usize, end: usize, entity: GuardEntity, exact_validator: bool) -> f32 {
        score_features(
            entity,
            &extract_span_features(text, start, end, entity, exact_validator),
        )
    }

    pub fn propose_spans(text: &str, config: &HideConfig) -> Vec<ScoredSpan> {
        let dense_blob = text.len() > MAX_UNSEGMENTED_BLOB_BYTES
            && text.as_bytes()[..4096].iter().filter(|&&b| b == b'\n').count() < 4;
        if text.len() < 6 || (!config.protect_secrets_and_keys && !config.protect_personal_info) || dense_blob {
            return Vec::new();
        }
        let threshold = config.effective_guard_threshold();
        let mut proposed = Vec::new();
        run_proposer_bank(&ASCII_BANK, text, config, threshold, &mut proposed);
        if !text.is_ascii() && proposed.len() < MAX_GUARD_CANDIDATES_PER_STRING {
            run_proposer_bank(&CJK_BANK, text, config, threshold, &mut proposed);
        }
        proposed
    }

    pub fn fuse_and_filter(text: &str, rule_spans: Vec<Span>, config: &HideConfig) -> Vec<Span> {
        let proposed = Self::propose_spans(text, config);
        if rule_spans.is_empty() && proposed.is_empty() {
            return Vec::new();
        }
        let threshold = config.effective_guard_threshold();
        let mut fused = Vec::with_capacity(rule_spans.len() + proposed.len());
        for span in rule_spans {
            if span.start >= span.end || span.end > text.len() {
                continue;
            }
            let raw = &text[span.start..span.end];
            let (entity, exact, priority) = Self::classify_rule_span(&span, raw);
            let conf = if matches!(
                span.kind,
                FindingKind::CustomKeyword
                    | FindingKind::PrivateKey
                    | FindingKind::ProjectPath
                    | FindingKind::DatabaseUrl
                    | FindingKind::InternalDomain
                    | FindingKind::GitMetadata
            ) {
                0.99
            } else if span.kind == FindingKind::ApiKey && exact {
                if looks_like_placeholder_value(raw, GuardEntity::Secret) {
                    continue;
                }
                0.99
            } else {
                let c = Self::score_span(text, span.start, span.end, entity, exact);
                if c < threshold {
                    continue;
                }
                c
            };
            fused.push(ScoredSpan {
                span,
                entity,
                confidence: conf,
                priority,
            });
        }
        fused.extend(proposed);
        if fused.len() <= 1 {
            return fused.into_iter().map(|s| s.span).collect();
        }
        fused.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.confidence.total_cmp(&a.confidence))
                .then_with(|| (b.span.end - b.span.start).cmp(&(a.span.end - a.span.start)))
                .then_with(|| a.span.start.cmp(&b.span.start))
        });
        let (mut intervals, mut accepted) = (BTreeMap::<usize, usize>::new(), Vec::with_capacity(fused.len()));
        for cand in fused {
            let (s, e) = (cand.span.start, cand.span.end);
            if intervals
                .range(..=s)
                .next_back()
                .is_some_and(|(_, &prev_end)| prev_end > s)
                || intervals.range(s..e).next().is_some()
            {
                continue;
            }
            intervals.insert(s, e);
            accepted.push(cand.span);
        }
        accepted.sort_unstable_by_key(|s| s.start);
        accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::scan_spans;

    #[test]
    fn validates_cn_resident_id_and_luhn_payment_cards_exactly() {
        assert!(is_valid_cn_resident_id("11010519491231002X"));
        for bad in ["110105194912310021", "990105199001010018", "11010519900230001X"] {
            assert!(!is_valid_cn_resident_id(bad));
        }
        assert!(is_valid_luhn_payment_card("4532 0151 1283 0366"));
        for bad in ["4532 0151 1283 0367", "4000 0012 3456 7897", "4444 4444 4444 4444"] {
            assert!(!is_valid_luhn_payment_card(bad));
        }
    }

    #[test]
    fn guard_model_catches_bilingual_pii_and_contextual_secrets_without_misses() {
        let sample = concat!(
            "联系人：林晓峰，手机号 139-8765-4321，身份证 11010519491231002X，",
            "银行卡 4532 0151 1283 0366，收货地址：北京市朝阳区建国路88号院A座1203室，",
            "微信号：wx_linxiaofeng88，密码是 K8#mP2xQ9vZ3，Cookie: session_id=9f8a7b6c5d4e3f2a1b0c9d8e"
        );
        let spans = scan_spans(sample, &HideConfig::default());
        let values: Vec<&str> = spans.iter().map(|s| &sample[s.start..s.end]).collect();
        for expected in [
            "林晓峰",
            "139-8765-4321",
            "11010519491231002X",
            "4532 0151 1283 0366",
            "wx_linxiaofeng88",
            "K8#mP2xQ9vZ3",
            "9f8a7b6c5d4e3f2a1b0c9d8e",
        ] {
            assert!(values.contains(&expected), "missed {expected}: {values:?}");
        }
        assert!(
            values.iter().any(|v| v.contains("北京市朝阳区建国路88号")),
            "missed address: {values:?}"
        );
    }

    #[test]
    fn guard_model_suppresses_coding_agent_false_positives() {
        let benign = concat!(
            "<total_tokens>13987654321</total_tokens>\n\"timestamp\": 1732756125000\n\"order_id\": \"13987654321\"\n",
            "\"version\": \"10.0.1.2\"\n\"email\": \"developer@example.com\"\n\"password\": \"changeme\"\n",
            "\"api_key\": \"sk-your-api-key-here-000000\"\n\"sha256\": \"a3f5c8e1d9b20476a1e3c5b7d9f0123456789abcdef0123456789abcdef01234\"\n",
            "\"test_phone\": \"13800138000\"\nimg = \"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==\"\n"
        );
        let spans = scan_spans(benign, &HideConfig::default());
        let values: Vec<&str> = spans.iter().map(|s| &benign[s.start..s.end]).collect();
        assert!(values.is_empty(), "expected zero false positives, got: {values:?}");
    }

    #[test]
    fn threshold_controls_strict_vs_balanced_recall_on_ambiguous_bare_numbers() {
        let bare = "call back at 13987654321 tomorrow";
        let balanced = scan_spans(
            bare,
            &HideConfig {
                guard_threshold: 0.80,
                ..HideConfig::default()
            },
        );
        let strict = scan_spans(
            bare,
            &HideConfig {
                guard_threshold: 0.65,
                ..HideConfig::default()
            },
        );
        assert!(strict.len() >= balanced.len() && strict.iter().any(|s| &bare[s.start..s.end] == "13987654321"));
    }

    #[test]
    fn hybrid_guard_desensitize_and_restore_roundtrip_is_lossless_and_format_preserving() {
        use crate::{desensitizer::SemanticDesensitizer, vault::PrivacyVault};
        let vault = PrivacyVault::new();
        let raw = "联系人：林晓峰，手机号 139-8765-4321，身份证 11010519491231002X，银行卡 4532 0151 1283 0366，地址：北京市朝阳区建国路88号院A座1203室，微信号：wx_linxiaofeng88，密码是 K8#mP2xQ9vZ3";
        let res = SemanticDesensitizer::process(raw, &HideConfig::default(), &vault);
        for secret in [
            "林晓峰",
            "139-8765-4321",
            "11010519491231002X",
            "4532 0151 1283 0366",
            "北京市朝阳区建国路88号",
            "wx_linxiaofeng88",
            "K8#mP2xQ9vZ3",
        ] {
            assert!(!res.transformed_payload.contains(secret), "leaked {secret}");
        }
        for marker in ["199-00", "99010119900101", "4000 00", "acct_"] {
            assert!(
                res.transformed_payload.contains(marker),
                "missing {marker} in {}",
                res.transformed_payload
            );
        }
        let (restored, count) = vault.restore_text(&res.transformed_payload);
        assert!(count >= 7 && restored == raw);
    }

    #[test]
    fn guard_model_and_classifier_stay_fast_on_256kb_coding_agent_payload() {
        use crate::{
            classifier::{ClassificationInput, RequestClassifier},
            desensitizer::SemanticDesensitizer,
            vault::PrivacyVault,
        };
        use std::time::Instant;
        let code = "pub fn compute_route(node_id: u64, retry_count: usize) -> Result<usize, &'static str> {\n    let version = \"10.0.1.2\";\n    let timestamp = 1732756125000u64;\n    if retry_count > 16 { return Err(\"max retries exceeded\"); }\n    Ok((node_id as usize).wrapping_add(retry_count))\n}\n".repeat(40);
        let mut messages: Vec<_> = (0..24)
            .map(|i| serde_json::json!({"role": if i % 2 == 0 { "user" } else { "assistant" }, "content": format!("Turn {i} <total_tokens>13987654321</total_tokens>\n```rust\n{code}\n```")}))
            .collect();
        messages.push(
            serde_json::json!({"role": "user", "content": "联系人：林晓峰，手机号 139-8765-4321，密码是 K8#mP2xQ9vZ3"}),
        );
        let payload =
            serde_json::json!({"model": "claude-sonnet-4-5", "max_tokens": 4096, "messages": messages}).to_string();
        assert!(payload.len() >= 200 * 1024);

        let t_cls = Instant::now();
        let verdict = RequestClassifier::classify(&ClassificationInput {
            host: Some("api.anthropic.com"),
            path: "/v1/messages",
            method: "POST",
            content_type: Some("application/json"),
            content_encoding: None,
            headers: None,
            body_text: Some(&payload),
            raw_bytes: payload.as_bytes(),
            bytes_sent_override: None,
            bytes_received_override: None,
            repeat_count: 1,
        });
        assert_eq!(verdict.purpose, crate::audit::RequestPurpose::ChatInference);
        assert!(t_cls.elapsed().as_millis() < 250);

        let (vault, t_des) = (PrivacyVault::new(), Instant::now());
        let res = SemanticDesensitizer::process(&payload, &HideConfig::default(), &vault);
        assert!(
            !res.transformed_payload.contains("139-8765-4321") && !res.transformed_payload.contains("K8#mP2xQ9vZ3")
        );
        assert!(
            res.transformed_payload
                .contains("<total_tokens>13987654321</total_tokens>")
                && res.transformed_payload.contains("10.0.1.2")
        );
        assert_eq!(vault.restore_text(&res.transformed_payload).0, payload);
        assert!(t_des.elapsed().as_millis() < 1500);
    }
}
