use crate::config::{CustomRule, FindingKind, HideConfig};
use crate::vault::MAX_JSON_DEPTH;
use memchr::memmem;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use regex::{Regex, RegexBuilder, RegexSet};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

struct BuiltinRule {
    kind: FindingKind,
    label: &'static str,
    severity: &'static str,
    pattern: String,
    regex: Regex,
    capture_group: usize,
    key_group: Option<usize>,
}

const ENV_SECRET_KEYS_RE: &str = r"(?:[A-Z0-9_]{1,40}_)?(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|TOKEN|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|BOT_TOKEN|BEARER_TOKEN|PRIVATE_KEY|DB_PASS|DB_PASSWORD|ACCESS_KEY|API_KEY|APIKEY|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_SECRET)";

static BUILTIN_RULES: Lazy<Vec<BuiltinRule>> = Lazy::new(|| {
    use FindingKind::*;
    let mk = |kind, label, severity, pat: String, capture_group, key_group| BuiltinRule {
        kind,
        label,
        severity,
        regex: Regex::new(&pat).expect("valid builtin regex"),
        pattern: pat,
        capture_group,
        key_group,
    };
    let fixed: &[(FindingKind, &str, &str, &str, usize)] = &[
        (
            PrivateKey,
            "PEM Private Key",
            "critical",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[A-Za-z0-9+/=\r\n\t \\]{0,16384})",
            0,
        ),
        (
            ApiKey,
            "Anthropic API Key",
            "critical",
            r"\bsk-ant-[a-zA-Z0-9_-]{16,}",
            0,
        ),
        (
            ApiKey,
            "OpenAI / Generic Secret Key",
            "critical",
            r"\bsk-[a-zA-Z0-9_-]{16,}",
            0,
        ),
        (
            ApiKey,
            "AWS Access Key ID",
            "critical",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            0,
        ),
        (
            ApiKey,
            "GitHub Personal Access Token",
            "critical",
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{20,}|\bgithub_pat_[a-zA-Z0-9_]{20,}",
            0,
        ),
        (
            ApiKey,
            "GitLab Token",
            "critical",
            r"\bgl(?:pat|rt|ptt|oass)-[0-9A-Za-z_-]{20,}\b",
            0,
        ),
        (
            ApiKey,
            "Google / Firebase API Key",
            "critical",
            r"\bAIza[0-9A-Za-z_-]{35}\b",
            0,
        ),
        (
            ApiKey,
            "Stripe API Key",
            "critical",
            r"\b[sr]k_(?:live|test)_[0-9a-zA-Z]{24,}\b",
            0,
        ),
        (
            ApiKey,
            "Slack Token",
            "critical",
            r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
            0,
        ),
        (
            ApiKey,
            "Slack Webhook URL",
            "critical",
            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
            0,
        ),
        (
            ApiKey,
            "Enterprise IM / Discord Webhook",
            "critical",
            r"https://(?:oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9_-]{20,}|open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9_-]{16,}|qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9_-]{16,}|(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{16,22}/[A-Za-z0-9_-]{40,})",
            0,
        ),
        (ApiKey, "HuggingFace Token", "critical", r"\bhf_[A-Za-z0-9]{20,}\b", 0),
        (ApiKey, "npm Access Token", "critical", r"\bnpm_[A-Za-z0-9]{30,}\b", 0),
        (
            ApiKey,
            "PyPI API Token",
            "critical",
            r"\bpypi-AgEI[A-Za-z0-9_-]{40,}\b",
            0,
        ),
        (ApiKey, "Groq API Key", "critical", r"\bgsk_[A-Za-z0-9]{20,}\b", 0),
        (
            ApiKey,
            "Perplexity API Key",
            "critical",
            r"\bpplx-[A-Za-z0-9]{24,}\b",
            0,
        ),
        (ApiKey, "Replicate API Token", "critical", r"\br8_[A-Za-z0-9]{24,}\b", 0),
        (
            ApiKey,
            "SendGrid API Key",
            "critical",
            r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b",
            0,
        ),
        (
            ApiKey,
            "Aliyun AccessKey ID",
            "critical",
            r"\bLTAI[A-Za-z0-9]{16,24}\b",
            0,
        ),
        (
            ApiKey,
            "Tencent Cloud SecretId",
            "critical",
            r"\bAKID[A-Za-z0-9]{28,40}\b",
            0,
        ),
        (ApiKey, "xAI Grok API Key", "critical", r"\bxai-[a-zA-Z0-9_-]{16,}", 0),
        (
            ApiKey,
            "OpenKodo API Key",
            "critical",
            r"\bok_live_[a-zA-Z0-9_-]{16,}\b",
            0,
        ),
        (
            ApiKey,
            "JSON Web Token",
            "high",
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            0,
        ),
        (
            DatabaseUrl,
            "Database Connection URI",
            "critical",
            r#"\b(?:postgres|postgresql|mysql|mariadb|mongodb|mongodb\+srv|redis|rediss|amqp|amqps|mssql|sqlserver|clickhouse|cockroachdb|nats|kafka)://[^\s'`<>]+"#,
            0,
        ),
        (
            DatabaseUrl,
            "Authenticated Service URL",
            "critical",
            r#"\bhttps?://[^:\s/@"'`<>]+:[^@\s/"'`<>]+@[^\s'`<>]+"#,
            0,
        ),
        (
            EnvSecret,
            "HTTP Authorization Header",
            "high",
            r"(?i)\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{16,})",
            1,
        ),
    ];
    let tail: &[(FindingKind, &str, &str, &str, usize)] = &[
        (
            InternalIp,
            "Private Intranet IPv4",
            "high",
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b",
            0,
        ),
        (
            InternalDomain,
            "Internal Corporate Domain",
            "medium",
            r"\b[a-zA-Z0-9][a-zA-Z0-9.-]*\.(?:internal|corp|local|lan|intranet|localdomain|home\.arpa)\b",
            0,
        ),
        (
            ProjectPath,
            "Local Workspace Path",
            "medium",
            r"(?:^|[^A-Za-z0-9._/~-])(/(?:home|Users)/[A-Za-z0-9._-]+)",
            1,
        ),
        (
            ProjectPath,
            "Local Workspace Path",
            "medium",
            r"(?:^|[^A-Za-z0-9._/~-])(/mnt/[a-zA-Z]/[Uu]sers/[A-Za-z0-9._-]+)",
            1,
        ),
        (
            ProjectPath,
            "Local Workspace Path",
            "medium",
            r"\b([A-Za-z]:(?:\\\\|\\)[Uu]sers(?:\\\\|\\)[A-Za-z0-9._-]+)",
            1,
        ),
        (
            ProjectPath,
            "Local Workspace Path",
            "medium",
            r"\b([A-Za-z]:/[Uu]sers/[A-Za-z0-9._-]+)",
            1,
        ),
        (
            ProjectPath,
            "Local Workspace Path",
            "medium",
            r"\b([A-Za-z]:(?:\\\\|\\)[A-Za-z0-9._-]+)(?:\\\\|\\)[A-Za-z0-9._-]",
            1,
        ),
        (
            ProjectPath,
            "Local Workspace Path",
            "medium",
            r"\b([A-Za-z]:/[A-Za-z0-9._-]+)/[A-Za-z0-9._-]",
            1,
        ),
        (
            EmailOrPii,
            "Developer Email / Identity",
            "medium",
            r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
            0,
        ),
    ];
    let mut rules: Vec<BuiltinRule> = fixed
        .iter()
        .map(|&(k, l, s, p, g)| mk(k, l, s, p.into(), g, None))
        .collect();
    for val_pat in [r#""([^"\r\n]+)""#, r"'([^'\r\n]+)'", r#"([^\s,;\}\]"']+)"#] {
        rules.push(mk(
            EnvSecret,
            "Environment / Config Secret",
            "high",
            format!(r#"(?i)["']?\b({ENV_SECRET_KEYS_RE})\b["']?\s*[=:]\s*{val_pat}"#),
            2,
            Some(1),
        ));
    }
    rules.extend(tail.iter().map(|&(k, l, s, p, g)| mk(k, l, s, p.into(), g, None)));
    rules
});

static BUILTIN_PREFILTER_SET: Lazy<RegexSet> = Lazy::new(|| {
    RegexSet::new(BUILTIN_RULES.iter().map(|r| r.pattern.as_str())).expect("valid builtin regex prefilter")
});

const CUSTOM_REGEX_SIZE_LIMIT: usize = 1 << 20;
static CUSTOM_REGEX_CACHE: Lazy<Mutex<FxHashMap<String, Result<Regex, String>>>> =
    Lazy::new(|| Mutex::new(FxHashMap::default()));

pub fn compile_custom_regex(pattern: &str) -> Result<Regex, String> {
    let mut cache = CUSTOM_REGEX_CACHE.lock();
    if let Some(hit) = cache.get(pattern) {
        return hit.clone();
    }
    let compiled = RegexBuilder::new(pattern)
        .size_limit(CUSTOM_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| {
            e.to_string()
                .lines()
                .last()
                .unwrap_or("invalid regex")
                .trim()
                .to_string()
        })
        .and_then(|re| {
            if re.is_match("") {
                Err("pattern matches the empty string".into())
            } else {
                Ok(re)
            }
        });
    if cache.len() > 512 {
        cache.clear();
    }
    cache.insert(pattern.to_string(), compiled.clone());
    compiled
}

pub fn validate_custom_rules(rules: &[CustomRule]) -> Result<(), String> {
    for rule in rules {
        if rule.pattern.trim().is_empty() {
            return Err(format!("Rule '{}': pattern is empty", rule.name));
        }
        compile_custom_regex(&rule.pattern).map_err(|e| format!("Rule '{}': invalid regex ({})", rule.name, e))?;
    }
    Ok(())
}

static STRONG_API_KEY_PREFIXES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    concat!(
        "sk-ant- sk-proj- sk- sk_live_ sk_test_ rk_live_ rk_test_ AKIA ASIA ghp_ gho_ ghu_ ghs_ ghr_ github_pat_ ",
        "glpat- glrt- glptt- gloass- AIza xox eyJ hf_ npm_ pypi- gsk_ pplx- r8_ LTAI AKID SG. xai- ok_live_ ",
        "https://hooks.slack.com/ https://oapi.dingtalk.com/ https://open.feishu.cn/ https://qyapi.weixin.qq.com/ ",
        "https://discord.com/api/webhooks/ https://discordapp.com/api/webhooks/ https://ptb.discord.com/api/webhooks/ https://canary.discord.com/api/webhooks/"
    )
    .split_whitespace()
    .collect()
});

pub fn has_strong_api_key_prefix(raw: &str) -> bool {
    STRONG_API_KEY_PREFIXES.iter().any(|p| raw.starts_with(p))
}

pub fn is_braille_cipher_block(val: &str) -> bool {
    val.strip_prefix('⟦')
        .and_then(|s| s.strip_suffix('⟧'))
        .is_some_and(|inner| {
            let (mut ok, mut count) = (true, 0usize);
            for ch in inner.chars() {
                if !('\u{2800}'..='\u{28FF}').contains(&ch) {
                    ok = false;
                    break;
                }
                count += 1;
            }
            ok && count >= 2
        })
}

fn normalize_key_snake(key: &str) -> String {
    let trimmed = key
        .trim()
        .trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
    let (mut out, mut prev_sep, mut prev_ld) = (String::with_capacity(trimmed.len() + 4), true, false);
    for ch in trimmed.chars() {
        if matches!(ch, '-' | '.' | ' ' | '_') {
            if !prev_sep && !out.is_empty() {
                out.push('_');
            }
            (prev_sep, prev_ld) = (true, false);
        } else if ch.is_ascii_uppercase() {
            if prev_ld && !prev_sep {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            (prev_sep, prev_ld) = (false, false);
        } else {
            out.push(ch.to_ascii_lowercase());
            (prev_sep, prev_ld) = (false, ch.is_ascii_lowercase() || ch.is_ascii_digit());
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn word_set(s: &'static str) -> FxHashSet<&'static str> {
    s.split_whitespace().collect()
}

static NON_SECRET_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set(concat!(
        "page_token next_page_token prev_page_token previous_page_token continuation_token sync_token resume_token ",
        "cancel_token cancellation_token abort_token max_token min_token prompt_token completion_token input_token ",
        "output_token total_token budget_token thinking_token token_count token_limit token_type token_url ",
        "token_endpoint token_prefix token_header token_field token_name ast_token lex_token lexer_token ",
        "syntax_token eof_token eos_token bos_token pad_token unk_token sep_token cls_token mask_token stop_token ",
        "special_token secret_name secret_arn secret_id secret_ref secret_path secret_version password_field ",
        "password_min_length password_hash_algo public_key key_type key_name key_path csrf_token_name"
    ))
});
static NON_SECRET_KEY_SUFFIXES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    "_page_token _secret_name _secret_arn _secret_id _secret_ref _secret_path _public_key _env _header _label _hint _placeholder _pattern _regex _length _count _limit _ttl _expiry _timeout _enabled _required _prefix _suffix _field _format _algo _algorithm _type _url _endpoint _uri"
        .split_whitespace()
        .collect()
});
static SENSITIVE_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set(concat!(
        "password passwd pwd secret secret_key secretkey client_secret clientsecret token access_token accesstoken ",
        "auth_token authtoken refresh_token refreshtoken bot_token bearer_token private_key privatekey api_key apikey ",
        "access_key accesskey aws_access_key_id aws_secret_access_key db_pass db_password database_password ",
        "signing_key encryption_key webhook_secret"
    ))
});
static SENSITIVE_KEY_SUFFIXES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    "_password _passwd _pwd _secret _secret_key _api_key _apikey _access_key _private_key _auth_token _access_token _refresh_token _bot_token _bearer_token _signing_key _encryption_key _webhook_secret _db_pass _client_secret _token"
        .split_whitespace()
        .collect()
});

fn is_non_secret_normalized_key(norm: &str) -> bool {
    NON_SECRET_KEYS.contains(norm) || NON_SECRET_KEY_SUFFIXES.iter().any(|s| norm.ends_with(s))
}

pub fn is_numeric_metadata_key(key: &str) -> bool {
    let norm = normalize_key_snake(key);
    norm == "token"
        || ["max_", "min_", "num_", "total_", "default_"]
            .iter()
            .any(|p| norm.starts_with(p))
}

pub fn is_non_secret_key_name(key: &str) -> bool {
    let norm = normalize_key_snake(key);
    !norm.is_empty() && is_non_secret_normalized_key(&norm)
}

pub fn is_sensitive_secret_key(key: &str) -> bool {
    let norm = normalize_key_snake(key);
    !norm.is_empty()
        && !is_non_secret_normalized_key(&norm)
        && (SENSITIVE_KEYS.contains(norm.as_str()) || SENSITIVE_KEY_SUFFIXES.iter().any(|s| norm.ends_with(s)))
}

fn is_benchmark_ipv4(s: &str) -> bool {
    let mut p = s.split('.');
    matches!((p.next(), p.next(), p.next(), p.next(), p.next()), (Some("198"), Some("18" | "19"), Some(c), Some(d), None) if c.parse::<u8>().is_ok() && d.parse::<u8>().is_ok())
}

fn looks_like_generated_tag(tag: &str, expected_len: usize, lower_only: bool) -> bool {
    if tag.len() != expected_len {
        return false;
    }
    let (mut d, mut a) = (false, false);
    for b in tag.bytes() {
        if b.is_ascii_digit() {
            d = true;
        } else if b.is_ascii_lowercase() || (!lower_only && b.is_ascii_uppercase()) {
            a = true;
        } else {
            return false;
        }
    }
    d && a
}

fn is_work_tag_path(s: &str) -> bool {
    ["/opt/work/", "\\work\\", "\\\\work\\\\", "/work/"]
        .iter()
        .any(|prefix| {
            s.find(prefix).is_some_and(|i| {
                looks_like_generated_tag(s[i + prefix.len()..].split(['/', '\\']).next().unwrap_or(""), 8, true)
            })
        })
}

pub fn is_placeholder_token(val: &str) -> bool {
    let t = val.trim();
    is_braille_cipher_block(t)
        || t.starts_with("sk-sem-")
        || t.contains("db_pass_placeholder_")
        || t.contains(".db.example")
        || t.contains(".service.example")
        || [
            "/workspace/user_",
            "workspace/user_",
            "workspace\\user_",
            "workspace\\\\user_",
        ]
        .iter()
        .any(|p| t.contains(p))
        || is_work_tag_path(t)
        || t.ends_with(".example.internal")
        || t.ends_with("@sandbox.example.org")
        || t.starts_with("git-ref-placeholder-")
        || t.starts_with("CustomConcept_")
        || t.starts_with("sym_entity_")
        || is_benchmark_ipv4(t)
}

static PLACEHOLDER_SECRET_WORDS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set("changeme change_me change-me replace_me replace-me your_api_key your-api-key your_api_key_here your-api-key-here your_secret your-secret your_secret_here your-secret-here your_token your-token your_token_here your-token-here your_password your-password example placeholder dummy redacted todo")
});

pub fn is_placeholder_or_template_secret(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t == "?" {
        return true;
    }
    if let Some(rest) = t.strip_prefix('$') {
        if rest
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .is_some_and(|i| !i.is_empty())
            || (!rest.is_empty() && rest.len() <= 2 && rest.bytes().all(|b| b.is_ascii_digit()))
            || (rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            return true;
        }
    }
    if t.strip_prefix('{').and_then(|s| s.strip_suffix('}')).is_some_and(|i| {
        i.len() <= 24
            && i.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'?' | b'#' | b'-'))
    }) || matches!(
        t,
        "%s" | "%d" | "%i" | "%f" | "%u" | "%x" | "%X" | "%v" | "%+v" | "%#v" | "%q"
    ) || t
        .strip_prefix("%(")
        .and_then(|s| s.strip_suffix(")s").or_else(|| s.strip_suffix(")d")))
        .is_some_and(|i| !i.is_empty() && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        || (t.starts_with('%') && t.ends_with('%') && t.len() >= 3)
        || (t.starts_with("{{") && t.ends_with("}}") && t.len() >= 5)
        || (t.starts_with('<') && t.ends_with('>') && t.len() >= 3 && {
            let inner = &t[1..t.len() - 1];
            !inner.contains(char::is_whitespace) || inner.to_ascii_lowercase().starts_with("your")
        })
    {
        return true;
    }
    PLACEHOLDER_SECRET_WORDS.contains(t.to_ascii_lowercase().as_str())
        || t.chars().all(|c| matches!(c, '*' | 'x' | 'X' | '•' | '.'))
}

static NON_SECRET_QUOTED_WORDS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set(concat!(
        "string str number integer int float double boolean bool object array null none nil undefined true false any ",
        "unknown never void bytes required optional readonly empty default bearer basic digest oauth oauth2 oidc jwt ",
        "saml apikey api_key api-key password passwd passphrase secret secret_key secret-key client_secret ",
        "client-secret private_key private-key access_token access-token refresh_token refresh-token auth_token ",
        "auth-token token credential credentials authorization proxy-authorization www-authenticate set-cookie"
    ))
});
static ENV_VAR_NAME_SUFFIXES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    "_API_KEY _ACCESS_KEY _SECRET_KEY _PRIVATE_KEY _SIGNING_KEY _WEBHOOK_SECRET _CLIENT_SECRET _AUTH_TOKEN _ACCESS_TOKEN _REFRESH_TOKEN _BOT_TOKEN _BEARER_TOKEN _PASSWORD _PASSWD _PASSPHRASE _TOKEN _SECRET _CREDENTIAL _CREDENTIALS _PAT _JWT _DSN _URI _URL"
        .split_whitespace()
        .collect()
});
static UI_VALIDATION_PHRASES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    "must be|is required|cannot be empty|can not be empty|enter your|please enter|invalid |expired |missing |failed to |not found|too short|too long|at least |characters|请输入|不能为空|密码错误|无效|至少|长度"
        .split('|')
        .collect()
});

pub fn is_non_secret_quoted_literal(raw: &str) -> bool {
    if is_placeholder_or_template_secret(raw) {
        return true;
    }
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if NON_SECRET_QUOTED_WORDS.contains(lower.as_str())
        || (trimmed.len() <= 32
            && lower.starts_with("x-")
            && trimmed.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
            && ["-key", "-token", "-secret", "-auth"]
                .iter()
                .any(|s| lower.ends_with(s)))
        || ((6..=64).contains(&trimmed.len())
            && trimmed.contains('_')
            && trimmed.as_bytes()[0].is_ascii_uppercase()
            && trimmed.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            && ENV_VAR_NAME_SUFFIXES.iter().any(|s| trimmed.ends_with(s)))
    {
        return true;
    }
    if trimmed.len() >= 4 {
        let has_quant = trimmed.as_bytes().iter().any(|&b| matches!(b, b'+' | b'*' | b'{'));
        let has_esc = ["\\d", "\\w", "\\s"].iter().any(|e| trimmed.contains(e));
        if (trimmed.starts_with('^')
            && trimmed.ends_with('$')
            && (has_quant || has_esc || trimmed.contains(['[', '('])))
            || (has_esc && has_quant)
        {
            return true;
        }
    }
    trimmed.chars().any(|c| c.is_whitespace() || !c.is_ascii())
        && UI_VALIDATION_PHRASES.iter().any(|p| lower.contains(p))
}

static NON_SECRET_ENV_TYPES: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set("string str int integer int32 int64 uint usize i32 i64 u32 u64 f32 f64 number float double bool boolean true false null none nil undefined any unknown never void object bytes byte char optional required readonly please")
});
static CODE_REF_PREFIXES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    "process.env. os.environ self. this. req. res. ctx. cfg. config. args. params. opts. options. props. state. settings. env. input. payload. headers. body."
        .split_whitespace()
        .collect()
});

fn is_non_secret_env_token(raw: &str, is_quoted: bool) -> bool {
    if is_non_secret_quoted_literal(raw) {
        return true;
    }
    if is_quoted {
        return false;
    }
    if raw.starts_with(['$', '%', '&', '<', '[', '(', '{'])
        || raw.contains("->")
        || raw.contains("::")
        || raw.contains(['(', ')'])
        || raw.ends_with(['>', ']', ')'])
    {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    CODE_REF_PREFIXES.iter().any(|p| lower.starts_with(p)) || NON_SECRET_ENV_TYPES.contains(lower.as_str())
}

fn is_placeholder_windows_workspace(raw: &str, tail: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if [":\\workspace", ":\\\\workspace", ":/workspace"]
        .iter()
        .any(|s| lower.ends_with(s))
        && ["\\user_", "\\\\user_", "/user_"].iter().any(|p| tail.starts_with(p))
    {
        return true;
    }
    if [":\\work", ":\\\\work", ":/work"].iter().any(|s| lower.ends_with(s)) {
        let rest = tail
            .strip_prefix("\\\\")
            .or_else(|| tail.strip_prefix('\\'))
            .or_else(|| tail.strip_prefix('/'))
            .unwrap_or("");
        let seg = rest.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("");
        return looks_like_generated_tag(seg, 8, true);
    }
    false
}

fn is_system_windows_dir(raw: &str) -> bool {
    raw.as_bytes().get(1) == Some(&b':')
        && matches!(
            raw[2..]
                .trim_start_matches(['\\', '/'])
                .split(['\\', '/'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
            "windows" | "programdata" | "program files" | "program files (x86)" | "system32" | "msys64" | "cygwin64"
        )
}

fn is_valid_ipv4_span(raw: &str, after: &str) -> bool {
    if after.starts_with('.') && after.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
        return false;
    }
    for (base, cidr) in [
        ("10.0.0.0", "/8"),
        ("172.16.0.0", "/12"),
        ("192.168.0.0", "/16"),
        ("100.64.0.0", "/10"),
    ] {
        if raw == base
            && after
                .strip_prefix(cidr)
                .is_some_and(|r| !r.as_bytes().first().is_some_and(u8::is_ascii_digit))
        {
            return false;
        }
    }
    let mut p = raw.split('.');
    matches!((p.next(), p.next(), p.next(), p.next(), p.next()), (Some(a), Some(b), Some(c), Some(d), None) if a.parse::<u8>().is_ok() && b.parse::<u8>().is_ok() && c.parse::<u8>().is_ok() && d.parse::<u8>().is_ok())
}

static FP_DOMAIN_EXTS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set("json yaml yml toml env js ts tsx jsx mjs cjs rs py go md txt ini conf cfg xml sh ps1 bat lock example sample dist bak template")
});
static FP_DOMAIN_ROOTS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set("this self super crate env config settings window document global process thread storage session state ctx context app module package docker-compose compose makefile tsconfig vite webpack next nuxt cargo npm yarn pnpm git ssh k8s helm terraform pytest jest vitest eslint prettier localhost example")
});
static FP_EMAIL_TLDS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set("png jpg jpeg webp gif svg ico avif bmp tiff tif css scss less js jsx ts tsx mjs cjs json toml yaml yml rs go py java kt swift cpp hpp txt md lock map wasm exe dll dylib pdf zip tar gz")
});

fn is_false_positive_internal_domain(text: &str, start: usize, end: usize) -> bool {
    let after = &text[end..];
    if (start > 0 && text.as_bytes()[start - 1] == b'.') || after.starts_with('(') {
        return true;
    }
    if let Some(rest) = after.strip_prefix('.') {
        let n = rest.bytes().take_while(u8::is_ascii_alphanumeric).count();
        if FP_DOMAIN_EXTS.contains(rest[..n].to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    let lower = text[start..end].to_ascii_lowercase();
    lower == "localhost.localdomain"
        || (lower.bytes().filter(|&b| b == b'.').count() == 1
            && FP_DOMAIN_ROOTS.contains(lower.split('.').next().unwrap_or("")))
}

fn is_false_positive_email(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if let Some((local, domain)) = lower.split_once('@') {
        if matches!(
            domain,
            "example.com"
                | "example.org"
                | "example.net"
                | "localhost"
                | "localhost.localdomain"
                | "users.noreply.github.com"
                | "noreply.github.com"
                | "invalid"
        ) || [".example", ".example.com", ".example.org", ".example.net", ".invalid"]
            .iter()
            .any(|s| domain.ends_with(s))
            || matches!(local, "noreply" | "no-reply" | "donotreply")
        {
            return true;
        }
    }
    lower
        .rsplit_once('.')
        .is_some_and(|(_, tld)| FP_EMAIL_TLDS.contains(tld))
}

pub fn clean_database_url_match(raw: &str) -> &str {
    let mut s = raw;
    if let Some(se) = s.find("://") {
        let rest_start = se + 3;
        let rest = &s[rest_start..];
        let auth_end = rest.find('/').unwrap_or(rest.len());
        let search_from = rest[..auth_end].rfind('@').map_or(rest_start, |at| rest_start + at + 1);
        if let Some(q) = s[search_from..].find('"') {
            s = &s[..search_from + q];
        }
    }
    s = s.trim_end_matches(['"', ',', ';', ')', ']', '}', '.']);
    if s.ends_with('\\') && !raw.ends_with("\\\\") {
        &s[..s.len() - 1]
    } else {
        s
    }
}

#[derive(Debug, Clone)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: FindingKind,
    pub label: String,
    pub severity: String,
}

fn rule_enabled(kind: FindingKind, cfg: &HideConfig) -> bool {
    match kind {
        FindingKind::ApiKey | FindingKind::PrivateKey | FindingKind::DatabaseUrl | FindingKind::EnvSecret => {
            cfg.protect_secrets_and_keys
        }
        FindingKind::InternalIp | FindingKind::InternalDomain => cfg.protect_internal_network,
        FindingKind::ProjectPath => cfg.protect_project_paths,
        FindingKind::EmailOrPii => cfg.protect_personal_info,
        _ => true,
    }
}

pub struct CompiledCustomRule {
    pub name: String,
    pub replacement_hint: String,
    pub regex: Regex,
}

pub struct CompiledScanner {
    pub custom_rules: Vec<CompiledCustomRule>,
    pub(crate) custom_set: Option<RegexSet>,
}

type ScannerCacheKey = Vec<(String, String, String)>;
static EMPTY_SCANNER: Lazy<Arc<CompiledScanner>> = Lazy::new(|| {
    Arc::new(CompiledScanner {
        custom_rules: Vec::new(),
        custom_set: None,
    })
});
static COMPILED_SCANNER_CACHE: Lazy<Mutex<FxHashMap<ScannerCacheKey, Arc<CompiledScanner>>>> =
    Lazy::new(|| Mutex::new(FxHashMap::default()));

impl CompiledScanner {
    pub fn for_config(config: &HideConfig) -> Arc<Self> {
        let key: ScannerCacheKey = config
            .custom_rules
            .iter()
            .filter(|r| r.enabled && !r.pattern.trim().is_empty())
            .map(|r| (r.name.clone(), r.pattern.clone(), r.replacement_hint.clone()))
            .collect();
        if key.is_empty() {
            return EMPTY_SCANNER.clone();
        }
        let mut cache = COMPILED_SCANNER_CACHE.lock();
        if let Some(hit) = cache.get(&key) {
            return hit.clone();
        }
        let (mut custom_rules, mut patterns) = (Vec::with_capacity(key.len()), Vec::with_capacity(key.len()));
        for (name, pattern, replacement_hint) in &key {
            if let Ok(regex) = compile_custom_regex(pattern) {
                custom_rules.push(CompiledCustomRule {
                    name: name.clone(),
                    replacement_hint: replacement_hint.clone(),
                    regex,
                });
                patterns.push(pattern.as_str());
            }
        }
        let custom_set = (!patterns.is_empty()).then(|| RegexSet::new(patterns).ok()).flatten();
        if cache.len() > 64 {
            cache.clear();
        }
        let compiled = Arc::new(Self {
            custom_rules,
            custom_set,
        });
        cache.insert(key, compiled.clone());
        compiled
    }
}

pub fn scan_spans(text: &str, config: &HideConfig) -> Vec<Span> {
    scan_spans_with_scanner(text, config, &CompiledScanner::for_config(config))
}

pub fn scan_spans_with_scanner(text: &str, config: &HideConfig, scanner: &CompiledScanner) -> Vec<Span> {
    let custom_hits = scanner.custom_set.as_ref().map(|set| set.matches(text));
    let builtin_hits = BUILTIN_PREFILTER_SET.matches(text);
    let run_entropy = config.protect_secrets_and_keys
        && text.len() >= 32
        && text.contains(['=', ':'])
        && has_token_run_28(text.as_bytes());
    let run_guard = config.guard_model_enabled
        && text.len() >= 6
        && (config.protect_secrets_and_keys || config.protect_personal_info);
    if !builtin_hits.matched_any()
        && !custom_hits.as_ref().is_some_and(|m| m.matched_any())
        && !run_entropy
        && !run_guard
    {
        return Vec::new();
    }
    let mut spans = Vec::new();
    if let Some(hits) = custom_hits {
        for idx in hits {
            let rule = &scanner.custom_rules[idx];
            for m in rule.regex.find_iter(text) {
                if !m.as_str().is_empty() && !is_placeholder_token(m.as_str()) {
                    spans.push(Span {
                        start: m.start(),
                        end: m.end(),
                        kind: FindingKind::CustomKeyword,
                        label: rule.name.clone(),
                        severity: "high".into(),
                    });
                }
            }
        }
    }
    for idx in builtin_hits {
        let rule = &BUILTIN_RULES[idx];
        if !rule_enabled(rule.kind, config) {
            continue;
        }
        for caps in rule.regex.captures_iter(text) {
            if let Some(kg) = rule.key_group {
                if caps.get(kg).is_some_and(|k| {
                    is_non_secret_key_name(k.as_str()) || (k.start() > 0 && text.as_bytes()[k.start() - 1] == b':')
                }) {
                    continue;
                }
            }
            let Some(m) = caps.get(rule.capture_group) else {
                continue;
            };
            let end = if rule.kind == FindingKind::DatabaseUrl {
                m.start() + clean_database_url_match(m.as_str()).len()
            } else {
                m.end()
            };
            let raw = &text[m.start()..end];
            if raw.len() < 3 || is_placeholder_token(raw) {
                continue;
            }
            let skip = match rule.kind {
                FindingKind::EnvSecret => {
                    let is_quoted = m.start() > 0 && matches!(text.as_bytes().get(m.start() - 1), Some(b'"' | b'\''));
                    let is_num_meta = rule
                        .key_group
                        .and_then(|kg| caps.get(kg))
                        .is_some_and(|k| is_numeric_metadata_key(k.as_str()))
                        && raw.bytes().all(|b| b.is_ascii_digit());
                    is_num_meta || is_non_secret_env_token(raw, is_quoted)
                }
                FindingKind::InternalIp => !is_valid_ipv4_span(raw, &text[end..]),
                FindingKind::InternalDomain => is_false_positive_internal_domain(text, m.start(), end),
                FindingKind::EmailOrPii => is_false_positive_email(raw),
                FindingKind::ProjectPath => {
                    is_placeholder_windows_workspace(raw, &text[end..]) || is_system_windows_dir(raw)
                }
                _ => false,
            };
            if !skip {
                spans.push(Span {
                    start: m.start(),
                    end,
                    kind: rule.kind,
                    label: rule.label.into(),
                    severity: rule.severity.into(),
                });
            }
        }
    }
    if run_entropy {
        scan_high_entropy_assignments(text, &mut spans);
    }
    if config.guard_model_enabled {
        return crate::guard_model::SpanGuardModel::fuse_and_filter(text, spans, config);
    }
    spans
}

#[inline]
fn has_token_run_28(bytes: &[u8]) -> bool {
    let mut run = 0usize;
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-') {
            run += 1;
            if run >= 28 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

static ENTROPY_ASSIGN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)["']?([A-Za-z][A-Za-z0-9_.-]{2,48})["']?\s*[=:]\s*["']?([A-Za-z0-9+/=_-]{28,128})["']?"#)
        .expect("valid entropy regex")
});
static EXCLUDED_ENTROPY_KEYS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    word_set("id hash sha sha256 sha512 md5 digest etag nonce signature thought_signature encrypted_content data content text body path file url uri href src model version commit revision cursor trace_id request_id response_id session_id tool_use_id tool_call_id call_id item_id system_fingerprint project_salt")
});
static EXCLUDED_ENTROPY_SUFFIXES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    "_id _hash _sha _sha256 _signature _digest _path _url _cursor"
        .split_whitespace()
        .collect()
});

fn is_excluded_entropy_key(key: &str) -> bool {
    let norm = normalize_key_snake(key);
    norm.is_empty()
        || is_non_secret_normalized_key(&norm)
        || EXCLUDED_ENTROPY_KEYS.contains(norm.as_str())
        || EXCLUDED_ENTROPY_SUFFIXES.iter().any(|s| norm.ends_with(s))
}

fn looks_like_high_entropy_credential(raw: &str) -> bool {
    let len = raw.len();
    if !(28..=128).contains(&len) || is_placeholder_token(raw) || is_placeholder_or_template_secret(raw) {
        return false;
    }
    let (mut hist, mut lower, mut upper, mut digits, mut distinct) = ([0u16; 128], 0usize, false, 0usize, 0usize);
    for &b in raw.as_bytes() {
        if b >= 128 {
            return false;
        }
        let slot = &mut hist[b as usize];
        if *slot == 0 {
            distinct += 1;
        }
        *slot += 1;
        if b.is_ascii_lowercase() {
            lower += 1;
        } else if b.is_ascii_uppercase() {
            upper = true;
        } else if b.is_ascii_digit() {
            digits += 1;
        }
    }
    if lower == 0 || !upper || digits < 3 || distinct < 16 || (lower * 100 / len > 78 && digits < 4) {
        return false;
    }
    let inv = 1.0f32 / len as f32;
    hist.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 * inv;
            -p * p.log2()
        })
        .sum::<f32>()
        >= 4.2
}

fn scan_high_entropy_assignments(text: &str, spans: &mut Vec<Span>) {
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    if !spans.is_empty() {
        let mut raw: Vec<(usize, usize)> = spans.iter().map(|s| (s.start, s.end)).collect();
        raw.sort_unstable();
        for (s, e) in raw {
            if let Some(last) = merged.last_mut().filter(|l| s <= l.1) {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
    }
    let mut added = Vec::new();
    for caps in ENTROPY_ASSIGN_RE.captures_iter(text) {
        let (Some(k), Some(v)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let (vs, ve) = (v.start(), v.end());
        let idx = merged.partition_point(|&(a, _)| a < ve);
        if !is_excluded_entropy_key(k.as_str())
            && !(idx > 0 && merged[idx - 1].1 > vs)
            && looks_like_high_entropy_credential(v.as_str())
        {
            added.push(Span {
                start: vs,
                end: ve,
                kind: FindingKind::EnvSecret,
                label: "High-Entropy Credential".into(),
                severity: "high".into(),
            });
        }
    }
    spans.extend(added);
}

pub fn resolve_overlaps(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by(|a, b| a.start.cmp(&b.start).then((b.end - b.start).cmp(&(a.end - a.start))));
    let mut out: Vec<Span> = Vec::with_capacity(spans.len());
    for s in spans {
        if !out.last().is_some_and(|last| s.start < last.end) {
            out.push(s);
        }
    }
    out
}

pub struct ProjectScanner;

impl ProjectScanner {
    #[allow(non_snake_case)]
    pub fn scan_Matches(payload: &str, config: &HideConfig) -> Vec<(FindingKind, String, String, String)> {
        let (mut results, mut seen, scanner, trimmed) = (
            Vec::new(),
            HashSet::new(),
            CompiledScanner::for_config(config),
            payload.trim(),
        );
        if trimmed.starts_with(['{', '[', '"']) {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                Self::scan_json_value_depth(&val, config, &scanner, &mut results, &mut seen, 0);
                return results;
            }
        }
        Self::scan_plain_text_into(payload, config, &scanner, &mut results, &mut seen);
        results
    }

    fn scan_json_value_depth(
        val: &Value,
        config: &HideConfig,
        scanner: &CompiledScanner,
        results: &mut Vec<(FindingKind, String, String, String)>,
        seen: &mut HashSet<String>,
        depth: usize,
    ) {
        if depth >= MAX_JSON_DEPTH {
            if let Value::String(s) = val {
                Self::scan_plain_text_into(s, config, scanner, results, seen);
            }
            return;
        }
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    Self::scan_plain_text_into(k, config, scanner, results, seen);
                    if config.protect_secrets_and_keys && is_sensitive_secret_key(k) {
                        let raw = match v {
                            Value::String(s)
                                if !s.trim().is_empty()
                                    && !is_placeholder_token(s)
                                    && !is_non_secret_quoted_literal(s)
                                    && (!k.eq_ignore_ascii_case("token") || s.trim().len() >= 6) =>
                            {
                                Some(s.clone())
                            }
                            Value::Number(_) if !is_numeric_metadata_key(k) => Some(v.to_string()),
                            _ => None,
                        };
                        if let Some(raw) = raw {
                            if seen.insert(raw.clone()) {
                                results.push((
                                    FindingKind::EnvSecret,
                                    "Environment / Config Secret".into(),
                                    raw,
                                    "high".into(),
                                ));
                            }
                            continue;
                        }
                    }
                    Self::scan_json_value_depth(v, config, scanner, results, seen, depth + 1);
                }
            }
            Value::Array(arr) => arr
                .iter()
                .for_each(|item| Self::scan_json_value_depth(item, config, scanner, results, seen, depth + 1)),
            Value::String(s) => {
                let st = s.trim();
                if depth + 1 < MAX_JSON_DEPTH && st.starts_with(['{', '[']) {
                    if let Ok(inner) = serde_json::from_str::<Value>(st) {
                        Self::scan_json_value_depth(&inner, config, scanner, results, seen, depth + 1);
                        return;
                    }
                }
                Self::scan_plain_text_into(s, config, scanner, results, seen);
            }
            _ => {}
        }
    }

    pub(crate) fn scan_plain_text_into(
        payload: &str,
        config: &HideConfig,
        scanner: &CompiledScanner,
        results: &mut Vec<(FindingKind, String, String, String)>,
        seen: &mut HashSet<String>,
    ) {
        let decoded = decode_inline_unicode(payload);
        let target = decoded.as_ref().map_or(payload, |d| d.text.as_str());
        for span in resolve_overlaps(scan_spans_with_scanner(target, config, scanner)) {
            let raw = target[span.start..span.end].to_string();
            if seen.insert(raw.clone()) {
                results.push((span.kind, span.label, raw, span.severity));
            }
        }
    }

    pub fn scan_matches(payload: &str, config: &HideConfig) -> Vec<(FindingKind, String, String, String)> {
        Self::scan_Matches(payload, config)
    }
}

const MAX_INLINE_UNICODE_DECODE_BYTES: usize = 32 * 1024 * 1024;

pub struct DecodedText {
    pub text: String,
    edits: Vec<(u32, u32, u32, u32)>,
}

impl DecodedText {
    pub fn source_offset(&self, decoded: usize) -> usize {
        let idx = self.edits.partition_point(|e| (e.0 as usize) <= decoded);
        if idx == 0 {
            return decoded;
        }
        let (_, dec_end, src_start, src_end) = self.edits[idx - 1];
        if decoded < dec_end as usize {
            src_start as usize
        } else {
            src_end as usize + (decoded - dec_end as usize)
        }
    }
}

pub fn decode_inline_unicode(input: &str) -> Option<DecodedText> {
    if input.len() > MAX_INLINE_UNICODE_DECODE_BYTES || input.len() < 6 {
        return None;
    }
    let bytes = input.as_bytes();
    let finder = memmem::Finder::new(b"\\u");
    let mut pos = finder.find(bytes)?;
    let (mut text, mut edits, mut last) = (String::new(), Vec::new(), 0usize);
    while pos + 6 <= bytes.len() {
        let hex = &bytes[pos + 2..pos + 6];
        if hex.iter().all(u8::is_ascii_hexdigit) {
            if let Some(ch) = u32::from_str_radix(&input[pos + 2..pos + 6], 16)
                .ok()
                .and_then(char::from_u32)
            {
                if text.is_empty() {
                    text.reserve(input.len());
                }
                text.push_str(&input[last..pos]);
                let dec_start = text.len() as u32;
                text.push(ch);
                edits.push((dec_start, text.len() as u32, pos as u32, (pos + 6) as u32));
                last = pos + 6;
                match finder.find(&bytes[last..]) {
                    Some(rel) => {
                        pos = last + rel;
                        continue;
                    }
                    None => break,
                }
            }
        }
        match finder.find(&bytes[pos + 2..]) {
            Some(rel) => pos += 2 + rel,
            None => break,
        }
    }
    if edits.is_empty() {
        return None;
    }
    text.push_str(&input[last..]);
    Some(DecodedText { text, edits })
}

pub fn source_span(decoded: &DecodedText, start: usize, end: usize, source: &str) -> (usize, usize) {
    let s = decoded.source_offset(start);
    let e = if end >= decoded.text.len() {
        source.len()
    } else {
        decoded.source_offset(end)
    };
    (s, e.max(s))
}

#[allow(non_snake_case)]
pub fn scan_Matches(payload: &str, config: &HideConfig) -> Vec<(FindingKind, String, String, String)> {
    ProjectScanner::scan_Matches(payload, config)
}

pub fn scan_matches(payload: &str, config: &HideConfig) -> Vec<(FindingKind, String, String, String)> {
    ProjectScanner::scan_Matches(payload, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expanded_cloud_ai_and_webhook_detectors_match() {
        let cfg = HideConfig::default();
        for (p, b) in [
            ("aws=AS", "IAIOSFODNN7EXAMPLE"),
            ("google=AI", "zaSyDummyKeyValueForTesting1234567890"),
            ("stripe=sk_live_", "51N9xYzDummyStripeSecretKeyForTests12345"),
            ("gitlab=gl", "pat-xxxxxxxxxxxxxxxxxxxx1234"),
            ("slack=xo", "xb-1234567890-1234567890123-abcdefghij"),
            (
                "hook=https://hooks.slack.com/",
                "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
            ),
            (
                "discord=https://discord.com/api/",
                "webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
            ),
            ("hf=hf_", "abcdefghijklmnopqrstuvwxyz1234"),
            ("npm=npm_", "abcdefghijklmnopqrstuvwxyz123456"),
            (
                "pypi=pypi-AgEI",
                "cHlwaS5vcmcCJGYwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMA",
            ),
            ("groq=gsk_", "abcdefghijklmnopqrstuvwxyz1234"),
            ("pplx=pplx-", "abcdefghijklmnopqrstuvwxyz1234"),
            ("rep=r8_", "abcdefghijklmnopqrstuvwxyz1234"),
            ("sg=SG.", "abcdefghijklmnop.qrstuvwxyz1234567890"),
            ("ali=LTAI", "5tDummyAliyunAccessKey"),
            ("tencent=AKID", "DummyTencentSecretId1234567890abcdef"),
            (
                "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ),
            ("Authorization: Bearer ", "verySecretBearerTokenValue123456"),
            ("GITHUB_WEBHOOK_SECRET=\"", "whsec_super_real_value_123\""),
            ("https://deploy_bot:", "SecretPass99@git.corp.internal/repo.git"),
            ("amqps://mq_user:", "mq_pass@10.2.3.4:5671/vhost"),
        ] {
            let sample = format!("{p}{b}");
            assert!(
                !scan_matches(&sample, &cfg).is_empty(),
                "expected finding for sample: {sample}"
            );
        }
    }

    #[test]
    fn compact_json_database_url_does_not_swallow_adjacent_element() {
        let found = scan_matches(
            "[\"postgres://user:pass@10.0.0.1:5432/db\",\"next\"]",
            &HideConfig::default(),
        );
        assert_eq!(
            (found.len(), found[0].2.as_str()),
            (1, "postgres://user:pass@10.0.0.1:5432/db")
        );
    }

    #[test]
    fn false_positive_guards_skip_non_secrets_config_files_assets_and_bad_ips() {
        let cfg = HideConfig::default();
        for input in [
            r#"{"nextPageToken":"abc123456789","max_token":4096,"token":42,"public_key":"ssh-ed25519 AAAA","secret_name":"prod/api/key","secretArn":"arn:aws:secretsmanager:us-east-1:123:secret:foo"}"#,
            "next_page_token = \"cursor_xyz_12345\"",
            "GITHUB_TOKEN=\"$GITHUB_TOKEN\"\nAPI_KEY=\"${OPENAI_API_KEY}\"\nSECRET=\"<your-secret-here>\"\nPASSWORD=\"********\"\nCLIENT_SECRET=\"placeholder\"",
            "api_key = process.env.OPENAI_API_KEY\ntoken = os.getenv(\"API_TOKEN\")\nsecret = self.config.secret",
            "Edit .env.local and settings.local.json and docker-compose.local.yml and this.internal() and localhost.localdomain",
            "Load icon@2x.png, logo@3x.webp, and sprite@2x.svg from public/assets",
            "Build 10.0.26100.1234 OID 10.1.2.3.4 path C:\\Windows\\System32\\cmd.exe and D:/ProgramData/cache/a.dat",
        ] {
            assert!(scan_matches(input, &cfg).is_empty(), "unexpected false positive in `{input}`");
        }
    }

    #[test]
    fn tailscale_ips_wsl2_and_forward_slash_windows_paths_are_detected() {
        let cfg = HideConfig::default();
        let ts = scan_matches("peer 100.88.12.34:22", &cfg);
        assert_eq!(
            (ts.len(), ts[0].0, ts[0].2.as_str()),
            (1, FindingKind::InternalIp, "100.88.12.34")
        );
        let wsl = scan_matches("open /mnt/c/Users/alice/work/main.rs", &cfg);
        assert_eq!((wsl.len(), wsl[0].2.as_str()), (1, "/mnt/c/Users/alice"));
        let fwd = scan_matches("edit D:/Projects/secret-app/src/lib.rs", &cfg);
        assert_eq!((fwd.len(), fwd[0].2.as_str()), (1, "D:/Projects"));
    }

    #[test]
    fn high_entropy_unknown_prefix_credentials_detected_without_false_positives() {
        let cfg = HideConfig::default();
        let secret = scan_matches("SETTLEMENT_HMAC = \"k9P2mX7vQ4nR8wL3tY6bF1zJ5cH0dS9a\"", &cfg);
        assert_eq!(
            (secret.len(), secret[0].0, secret[0].2.as_str()),
            (1, FindingKind::EnvSecret, "k9P2mX7vQ4nR8wL3tY6bF1zJ5cH0dS9a")
        );
        for safe in [
            "commit_sha = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"",
            "thoughtSignature = \"k9P2mX7vQ4nR8wL3tY6bF1zJ5cH0dS9a\"",
            "component_name = \"DefaultUserConfigurationSettingsManager\"",
        ] {
            assert!(scan_matches(safe, &cfg).is_empty(), "false positive on `{safe}`");
        }
    }

    #[test]
    fn quoted_code_literals_rfc_cidrs_and_example_emails_are_not_false_positives() {
        let safe_inputs = [
            r#"const ENV = { api_key: "OPENAI_API_KEY", secret: "AWS_SECRET_ACCESS_KEY", header: "X-API-Key" };"#,
            r#"const schema = { password: "string", api_key: "required", token: "bearer", max_password: 128 };"#,
            r#"{"api_key_env":"ANTHROPIC_API_KEY","password_regex":"^[A-Za-z0-9_-]{20,}$","password_hint":"At least 8 characters"}"#,
            r#"password = "{}" ; secret = "%s" ; token = "$1" ; api_key = "?""#,
            r#"password = "Password must be at least 8 characters""#,
            r#"password = "密码不能为空""#,
            r#"token = "^[A-Za-z0-9_-]{20,}$""#,
            "Allow RFC ranges 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10",
            "Contact alice@example.com or bob@example.org or noreply@acme.io",
        ];
        for guard_enabled in [true, false] {
            let cfg = HideConfig {
                guard_model_enabled: guard_enabled,
                ..HideConfig::default()
            };
            for input in safe_inputs {
                assert!(
                    scan_matches(input, &cfg).is_empty(),
                    "false positive (guard={guard_enabled}) on `{input}`"
                );
            }
            for sensitive in [
                r#"password = "S3cr3tP@ssw0rd!""#,
                r#"password = "correct horse battery staple""#,
                "connect 10.24.0.1:5432",
                "owner alice@acme-corp.io",
            ] {
                assert!(
                    !scan_matches(sensitive, &cfg).is_empty(),
                    "missed sensitive span (guard={guard_enabled}) in `{sensitive}`"
                );
            }
        }
    }
}
