//! Isomorphic code camouflage engine for All-Hide mode.
//!
//! Transforms proprietary identifiers, comments, and business string literals into
//! natural, domain-consistent code from a configurable cover domain while preserving:
//! - exact language syntax, formatting placeholders, imports, and standard library APIs;
//! - wire protocol structure, declared tool schemas, tool names, parameter names, and
//!   harness framing tags (`<USER_REQUEST>`, etc.);
//! - bijective symbol/literal/comment reversibility through `PrivacyVault`, so AI
//!   explanations, diffs, and `edit_file` tool calls restore cleanly onto the local codebase.

use crate::config::{CoverTheme, FindingKind, HideConfig, LeakFinding, TrafficCategory};
use crate::desensitizer::SemanticDesensitizer;
use crate::protocol::{is_content_entry_key, is_opaque_block, is_schema_key, is_structural_key, is_tool_call_object};
use crate::scanner::is_placeholder_token;
use crate::vault::{mask_preview, reserialize_like, DerivedContext, Matcher, PrivacyVault, MAX_JSON_DEPTH};
use memchr::memmem;
use once_cell::sync::Lazy;
use regex::Regex;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::sync::Arc;

pub struct AllHideOutput {
    pub vendor_payload: String,
    pub action_taken: String,
    pub findings: Vec<LeakFinding>,
}

/// Format placeholders inside string literals (`{}`, `{:?}`, `{0}`, `{name}`, `%s`, `%d`, `%02x`, `${expr}`).
static FORMAT_PLACEHOLDER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(\$\{[^}\r\n]{1,64}\}|\{[A-Za-z0-9_:.?#-]{0,24}\}|%[-+#0 ]?(?:\d+)?(?:\.\d+)?[sdifuxXeEgGvqp%])")
        .unwrap()
});

/// Language keywords & standard library identifiers that must NOT be obfuscated
/// so code syntax remains valid for the LLM's AST reasoning.
static RESERVED_KEYWORDS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        // Core keywords & primitives across Rust / TS / JS / Python / Go
        "async await break const continue crate default delete else enum export extends false final finally float from ",
        "func function global implements import interface let loop match mod move mut namespace None null number object ",
        "Ok Err package private protected pub public raise range return select self Self Some static string String struct ",
        "super switch this throw trait true type typeof undefined unsafe use var Vec void where while with yield usize ",
        "isize bool isize_ f32 f64 u8 u16 u32 u64 u128 i8 i16 i32 i64 i128 ",
        // Rust stdlib types, traits, atomics & methods
        "Result Option HashMap HashSet BTreeMap BTreeSet VecDeque Arc Mutex RwLock Box Rc RefCell Pin Future Stream ",
        "PathBuf OsString Duration Instant println eprintln format clone collect iter into unwrap expect to_string ",
        "to_owned as_str as_ref len is_empty push_str unwrap_or unwrap_or_else unwrap_or_default map_err and_then ",
        "or_else ok_or ok_or_else is_some is_none is_some_and is_ok is_err is_ok_and into_iter iter_mut as_slice ",
        "as_bytes as_mut to_vec with_capacity from_str from_utf8 from_utf8_lossy to_lowercase to_uppercase ",
        "to_ascii_lowercase to_ascii_uppercase eq_ignore_ascii_case is_ascii_alphanumeric is_ascii_alphabetic ",
        "is_ascii_digit trim_start trim_end trim_matches starts_with ends_with split_once rsplit_once split_whitespace ",
        "strip_prefix strip_suffix contains_key or_insert or_insert_with or_default fetch_add fetch_sub read_to_string ",
        "create_dir_all insert_str saturating_add saturating_sub saturating_mul OnceLock LazyLock AtomicBool AtomicUsize ",
        "AtomicU64 AtomicU32 AtomicI64 AtomicI32 PhantomData NonZeroUsize IpAddr Ipv4Addr Ipv6Addr SocketAddr TcpStream ",
        "TcpListener UdpSocket BufReader BufWriter BufRead PartialEq PartialOrd TryFrom TryInto AsRef AsMut DerefMut ",
        "IntoIterator ExactSizeIterator DoubleEndedIterator FromStr ToString ToOwned SystemTime UNIX_EPOCH ErrorKind ",
        "ExitCode Command push_back pop_back push_front pop_front unwrap_err expect_err map_or map_or_else as_deref ",
        "as_deref_mut as_mut_slice as_ptr from_le_bytes to_le_bytes from_be_bytes to_be_bytes checked_add checked_sub ",
        "checked_mul checked_div wrapping_add wrapping_sub saturating_div split_at split_off retain_mut dedup_by sort_by ",
        "sort_by_key sort_unstable sort_unstable_by sort_unstable_by_key binary_search binary_search_by partition_point ",
        "find_map filter_map flat_map try_fold try_for_each take_while skip_while from_iter into_boxed_slice into_bytes ",
        "into_inner get_mut get_or_insert get_or_insert_with try_lock try_read try_write read_exact write_all read_line ",
        "read_dir is_file is_dir file_name file_stem with_extension to_str to_string_lossy as_os_str as_path current_dir ",
        "temp_dir var_os set_var remove_var spawn_blocking to_string_pretty from_slice from_reader to_writer ",
        "to_vec_pretty as_object as_object_mut as_array as_array_mut as_bool as_i64 as_u64 as_f64 is_object is_array ",
        "is_string is_null is_boolean is_number pointer_mut serde_json tokio tracing anyhow thiserror axum reqwest ",
        "parking_lot once_cell StatusCode HeaderMap ",
        // Protocol / harness fields & JS / TS / React / DOM / Node APIs
        "max_tokens tool_use tool_result tool_call tool_calls self_ console JSON Promise useState useEffect useCallback ",
        "useMemo useRef useContext useReducer className onClick onChange onSubmit onKeyDown innerHTML textContent ",
        "getElementById addEventListener removeEventListener querySelector querySelectorAll createElement preventDefault ",
        "stopPropagation getBoundingClientRect scrollIntoView setTimeout setInterval localStorage sessionStorage ",
        "encodeURIComponent decodeURIComponent readFileSync writeFileSync existsSync mkdirSync toString valueOf ",
        "toLowerCase toUpperCase forEach indexOf lastIndexOf startsWith endsWith parseInt parseFloat isNaN isArray ",
        "clearTimeout clearInterval Uint8Array AbortController URLSearchParams FormData Headers Request Response Object ",
        "Array Number Boolean Error RegExp Date Math Symbol BigInt Buffer useLayoutEffect useImperativeHandle ",
        "useTransition useDeferredValue useId useSyncExternalStore createContext forwardRef StrictMode ErrorBoundary ",
        "ReactNode ReactElement CSSProperties ChangeEvent FormEvent MouseEvent KeyboardEvent FocusEvent PointerEvent ",
        "HTMLElement HTMLInputElement HTMLButtonElement HTMLDivElement HTMLFormElement EventTarget ResizeObserver ",
        "IntersectionObserver MutationObserver AbortSignal ReadableStream WritableStream TransformStream TextEncoder ",
        "TextDecoder ArrayBuffer DataView Float32Array Float64Array Int32Array Uint16Array Uint32Array BigInt64Array ",
        "WeakMap WeakSet ReadonlyArray NonNullable ReturnType InstanceType EventEmitter ChildProcess WebSocket ",
        "XMLHttpRequest hasOwnProperty defineProperty getOwnPropertyNames fromEntries isFinite isSafeInteger toFixed ",
        "toPrecision toISOString toLocaleString getTime setAttribute getAttribute removeAttribute classList appendChild ",
        "removeChild insertBefore replaceChild createDocumentFragment getComputedStyle requestAnimationFrame ",
        "cancelAnimationFrame matchMedia nextTick exitCode ",
        // Python stdlib types, exceptions, dunders & Go packages
        "__init__ __name__ __main__ __new__ __del__ __repr__ __str__ __eq__ __ne__ __lt__ __le__ __gt__ __ge__ __hash__ ",
        "__bool__ __len__ __iter__ __next__ __getitem__ __setitem__ __delitem__ __contains__ __call__ __enter__ __exit__ ",
        "__aenter__ __aexit__ __aiter__ __anext__ __await__ __dict__ __class__ __slots__ __file__ __doc__ __all__ ",
        "__version__ isinstance issubclass enumerate defaultdict dataclass staticmethod classmethod abstractmethod ",
        "getattr setattr hasattr deepcopy filepath strconv TypeError ValueError KeyError IndexError AttributeError ",
        "RuntimeError NotImplementedError StopIteration FileNotFoundError PermissionError TimeoutError ConnectionError ",
        "OSError IOError ZeroDivisionError AssertionError ImportError ModuleNotFoundError MemoryError OverflowError ",
        "UnicodeDecodeError UnicodeEncodeError BaseException NamedTuple TypedDict TypeVar ClassVar MutableMapping ",
        "AsyncIterator OrderedDict ThreadPoolExecutor ProcessPoolExecutor StringIO BytesIO TemporaryDirectory ",
        "NamedTemporaryFile ArgumentParser add_argument parse_args read_text write_text read_bytes write_bytes ",
        // Common POSIX / SQL / HTTP constants
        "PRIMARY_KEY FOREIGN_KEY NOT_NULL ORDER_BY GROUP_BY INNER_JOIN LEFT_JOIN RIGHT_JOIN CROSS_JOIN CONTENT_TYPE ",
        "USER_AGENT CACHE_CONTROL UTF_8 ISO_8859_1 ECONNREFUSED ECONNRESET ETIMEDOUT EADDRINUSE"
    )
    .split_whitespace()
    .collect()
});

/// Standard library / framework namespace qualifiers whose direct member identifiers stay intact.
static STDLIB_QUALIFIERS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "std:: core:: alloc:: io:: fs:: net:: env:: sync:: path:: time:: clippy:: serde:: serde_json:: tokio:: axum:: ",
        "reqwest:: tracing:: React. Object. Array. Math. JSON. Promise. Number. String. console. document. window. ",
        "process. fs. path. os. sys. fmt. http. strings. strconv. filepath. time. context. sync. io. bytes. errors. log. ",
        "json. sql. net. url. bufio. regexp. sort. math. crypto. reflect. testing. typing. pathlib. asyncio. itertools. ",
        "functools. collections. subprocess. datetime. re. logging. unittest. pytest."
    )
    .split_whitespace()
    .collect()
});

/// Engineering suffixes preserved on PascalCase cover symbols (ordered longest-first).
static PRESERVED_TYPE_SUFFIXES: Lazy<Vec<&'static str>> = Lazy::new(|| {
    concat!(
        "Controller Repository Middleware Serializer Validator Scheduler Dispatcher Collector Extractor Connector ",
        "Processor Formatter Provider Listener Registry Response Resolver Iterator Metadata Settings Snapshot Protocol ",
        "Envelope Service Manager Handler Builder Factory Session Context Request Options Summary Channel Storage ",
        "Scanner Matcher Adapter Wrapper Monitor Metrics Client Server Engine Config Schema Policy Filter Router Worker ",
        "Stream Buffer Record Result Report Status Signal Params Helper Loader Parser Writer Reader Error State Store ",
        "Cache Queue Stack Index Entry Event Token Frame Guard Scope Layer Table Query Input Model Pool Node Item Spec ",
        "Rule Kind Mode Type Info Meta View List Map Set Key Id"
    )
    .split_whitespace()
    .collect()
});

/// Function / method verb prefixes mapped to authentic domain actions.
static CODE_VERB_PREFIXES: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "calculate compute validate verify execute process resolve extract collect convert refresh reconcile register ",
        "dispatch schedule evaluate analyze inspect classify serialize deserialize transform sanitize restore encrypt ",
        "decrypt generate publish subscribe initialize configure handle create update delete remove insert append format ",
        "render detect filter search lookup record report submit encode decode parse build check fetch write close start ",
        "flush merge split count apply match reset clear clean query load save send sync read find list make init open ",
        "stop emit push pull scan sign sort trim wrap get set add put run map is has can should on"
    )
    .split_whitespace()
    .collect()
});

const CONST_PREFIXES: &[&str] = &["MAX_", "MIN_", "DEFAULT_", "ENABLE_", "IS_", "NUM_", "HTTP_", "ERR_"];

/// Prefixes of synthetic placeholder forms excluded from identifier camouflage.
const OWN_TOKEN_PREFIXES: &[&str] = &[
    "HIDE_",
    "__HIDE_",
    "key_ref_",
    "sec_",
    "tok_",
    "ref_",
    "sym_",
    "BotanicalSensor",
    "CatalogIndex",
    "OvenController",
    "db_user_",
    "db_pass_placeholder_",
    "app_schema_",
    "dev_member_",
    "svc-node-",
    "sk-sem",
    "CustomConcept_",
    "sym_entity_",
    "git-ref-placeholder-",
];

/// Syntax/runtime strings that must stay literal so code remains compilable and editable.
static PRESERVED_LITERALS: Lazy<FxHashSet<&'static str>> = Lazy::new(|| {
    concat!(
        "GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|utf-8|UTF-8|utf8|ascii|latin1|base64|hex|binary|",
        "application/json|text/plain|text/html|text/event-stream|application/octet-stream|multipart/form-data|",
        "application/x-www-form-urlencoded|Content-Type|Content-Length|Content-Encoding|Transfer-Encoding|",
        "Authorization|Accept|Accept-Encoding|Accept-Language|User-Agent|Cache-Control|X-Requested-With|",
        "X-Forwarded-For|X-Forwarded-Proto|X-Real-IP|Access-Control-Allow-Origin|Access-Control-Allow-Methods|",
        "Access-Control-Allow-Headers|Strict-Transport-Security|Content-Security-Policy|no-cache|no-store|Bearer|",
        "Basic|camelCase|snake_case|PascalCase|SCREAMING_SNAKE_CASE|kebab-case|true|false|null|none|undefined|",
        "localhost|127.0.0.1|0.0.0.0|::1|http|https|ws|wss|use strict|use client|use server|__main__"
    )
    .split('|')
    .collect()
});

struct ThemeLexicon {
    adjectives: &'static [&'static str],
    nouns: &'static [&'static str],
    parts: &'static [&'static str],
    verbs: &'static [&'static str],
    comment_actions: &'static [&'static str],
    comment_subjects: &'static [&'static str],
    comment_contexts: &'static [&'static str],
    literal_subjects: &'static [&'static str],
    literal_states: &'static [&'static str],
    chaff_modules: &'static [(&'static str, &'static str)],
}

const BOTANICAL_LEXICON: ThemeLexicon = ThemeLexicon {
    adjectives: &[
        "north", "south", "ambient", "nocturnal", "canopy", "subsoil", "drip", "misting", "shaded", "alpine", "humid",
        "seasonal", "basal", "foliar", "mineral", "vernal",
    ],
    nouns: &[
        "greenhouse", "seedling", "rootstock", "moisture", "canopy", "terrarium", "planter", "trellis", "louver",
        "reservoir", "manifold", "substrate", "chlorophyll", "foliage", "nursery", "orchard", "irrigation", "humidity",
        "sunlight", "compost", "drainage", "propagation", "greenbed", "airflow",
    ],
    parts: &[
        "bay", "zone", "tray", "valve", "probe", "line", "bed", "cycle", "level", "rate", "span", "index", "limit",
        "offset", "reading", "threshold", "schedule", "curve", "ratio", "window",
    ],
    verbs: &[
        "calibrate", "measure", "sample", "adjust", "balance", "flush", "mist", "schedule", "inspect", "verify",
        "record", "sync", "clamp", "prune", "track", "poll", "compute", "update", "check", "refresh",
    ],
    comment_actions: &[
        "Calibrate", "Verify", "Clamp", "Adjust", "Balance", "Flush", "Sample", "Record", "Sync", "Check",
        "Recompute", "Normalize", "Inspect", "Schedule", "Track", "Reset",
    ],
    comment_subjects: &[
        "soil moisture baseline", "misting manifold pressure", "canopy airflow velocity", "vent louver angle",
        "substrate conductivity reading", "dawn irrigation schedule", "seedling tray humidity",
        "shade cloth duty cycle", "nutrient dosing ratio", "reservoir return temperature", "rootstock drainage flow",
        "grow-light photoperiod curve", "ambient dew point drift", "propagation bay thermostat",
    ],
    comment_contexts: &[
        "before sunrise cycle", "across north bay benches", "after peak irradiance", "during recirculation pass",
        "to prevent leaf condensation", "ahead of morning misting", "following mineral flush",
        "within seasonal bounds", "for dormant tray group", "along perimeter drip line", "prior to valve switchover",
        "under low-light fallback",
    ],
    literal_subjects: &[
        "north bay moisture", "drip manifold pressure", "canopy humidity", "louver vent angle",
        "seedling tray temperature", "reservoir pH balance", "shade cloth relay", "substrate conductivity",
        "irrigation schedule", "greenhouse airflow",
    ],
    literal_states: &[
        "threshold exceeded", "calibration complete", "reading out of range", "cycle synchronized",
        "baseline updated", "schedule deferred", "sensor standby", "flush required",
    ],
    chaff_modules: &[
        (
            "src/sensors/moisture_probe.rs",
            "pub struct MoistureSample {\n    pub bay_id: u16,\n    pub volumetric_pct: f32,\n    pub temp_c: f32,\n}\n\npub fn normalize_probe_reading(raw_mv: u16, temp_c: f32) -> f32 {\n    let compensated = raw_mv as f32 * (1.0 + (temp_c - 20.0) * 0.002);\n    (compensated / 3300.0 * 100.0).clamp(0.0, 100.0)\n}\n",
        ),
        (
            "src/irrigation/valve_scheduler.rs",
            "pub struct DripZone {\n    pub zone_index: usize,\n    pub target_pct: f32,\n    pub max_seconds: u32,\n}\n\npub fn compute_pulse_duration(zone: &DripZone, current_pct: f32) -> u32 {\n    if current_pct >= zone.target_pct {\n        return 0;\n    }\n    let deficit = (zone.target_pct - current_pct).min(30.0);\n    ((deficit / 30.0) * zone.max_seconds as f32).round() as u32\n}\n",
        ),
        (
            "src/climate/louver_control.rs",
            "pub fn target_louver_angle(ambient_c: f32, setpoint_c: f32, wind_kph: f32) -> u8 {\n    if wind_kph > 45.0 {\n        return 10;\n    }\n    let delta = (ambient_c - setpoint_c).max(0.0);\n    ((delta * 12.0).round() as u8).min(90)\n}\n",
        ),
    ],
};

const LIBRARY_LEXICON: ThemeLexicon = ThemeLexicon {
    adjectives: &[
        "archival", "mezzanine", "serial", "bound", "rare", "reference", "annotated", "folio", "circulating",
        "regional", "cataloged", "indexed", "curated", "quarterly", "microfilm", "interlibrary",
    ],
    nouns: &[
        "catalog", "manuscript", "anthology", "periodical", "lexicon", "folio", "archive", "binding", "chapter",
        "colophon", "footnote", "glossary", "chronicle", "almanac", "edition", "monograph", "gazette", "parchment",
        "vellum", "quarto", "appendix", "concordance", "callnumber", "ledger",
    ],
    parts: &[
        "shelf", "stack", "aisle", "batch", "slip", "stamp", "label", "record", "index", "entry", "queue", "slot",
        "range", "count", "checksum", "heading", "branch", "manifest", "hold", "loan",
    ],
    verbs: &[
        "catalog", "reindex", "reconcile", "validate", "normalize", "audit", "sort", "shelve", "archive", "verify",
        "inspect", "consolidate", "lookup", "refresh", "route", "scan", "check", "update", "record", "bind",
    ],
    comment_actions: &[
        "Verify", "Reconcile", "Reindex", "Normalize", "Audit", "Consolidate", "Refresh", "Validate", "Inspect",
        "Update", "Check", "Sort", "Archive", "Route", "Scan", "Trim",
    ],
    comment_subjects: &[
        "call-number shelf order", "barcode scan batch", "monograph subject headings", "interlibrary routing manifest",
        "transliterated author diacritics", "incoming serial ISSN checksums", "reading-room hold queue",
        "duplicate authority entries", "rare folio vault climate log", "spine-label printer alignment",
        "microfilm frame calibration", "circulation return ledger", "periodical binding schedule",
        "archival box barcode index",
    ],
    comment_contexts: &[
        "across mezzanine stacks", "after morning acquisition", "before branch dispatch", "within quarterly audit",
        "for overdue hold shelves", "prior to catalog export", "along west reading wing", "during overnight reindex",
        "from regional loan desk", "under strict MARC rules", "after scanner warm-up", "for reserve collection",
    ],
    literal_subjects: &[
        "shelf call-number", "circulation ledger", "authority heading", "ISSN checksum", "interlibrary manifest",
        "hold shelf slot", "folio archive box", "barcode scan batch", "periodical binding", "catalog index",
    ],
    literal_states: &[
        "mismatch detected", "reconciliation complete", "entry archived", "batch synchronized", "shelf updated",
        "hold expired", "index pending", "verification passed",
    ],
    chaff_modules: &[
        (
            "src/catalog/call_number.rs",
            "pub struct CallNumber {\n    pub class_code: String,\n    pub cutter: String,\n    pub year: u16,\n}\n\npub fn normalize_cutter(raw: &str) -> String {\n    raw.trim().to_ascii_uppercase().replace(' ', \"\")\n}\n",
        ),
        (
            "src/circulation/hold_queue.rs",
            "pub fn days_until_expiry(hold_days: u16, elapsed: u16) -> u16 {\n    hold_days.saturating_sub(elapsed)\n}\n",
        ),
        (
            "src/archive/checksum.rs",
            "pub fn verify_issn_digits(digits: &[u8; 8]) -> bool {\n    let sum: u32 = digits.iter().enumerate().map(|(i, &d)| (8 - i as u32) * d as u32).sum();\n    sum % 11 == 0\n}\n",
        ),
    ],
};

const BAKERY_LEXICON: ThemeLexicon = ThemeLexicon {
    adjectives: &[
        "hearth", "overnight", "artisan", "deck", "ambient", "fermented", "laminated", "seeded", "golden", "chilled",
        "stoneground", "folded", "sifted", "warmed", "tempered", "proofed",
    ],
    nouns: &[
        "sourdough", "croissant", "brioche", "baguette", "ciabatta", "focaccia", "pretzel", "macaron", "tartlet",
        "strudel", "ganache", "meringue", "custard", "caramel", "cinnamon", "starter", "oven", "proofer", "sifter",
        "pastry", "glaze", "crumb", "levain", "boule",
    ],
    parts: &[
        "rack", "deck", "tray", "batch", "fold", "cycle", "temp", "steam", "timer", "ratio", "weight", "hydration",
        "stage", "crust", "probe", "setpoint", "window", "margin", "schedule", "level",
    ],
    verbs: &[
        "temper", "proof", "knead", "laminate", "sift", "fold", "steam", "rotate", "weigh", "bake", "cool", "glaze",
        "calibrate", "measure", "monitor", "verify", "adjust", "check", "log", "balance",
    ],
    comment_actions: &[
        "Check", "Calibrate", "Adjust", "Verify", "Record", "Weigh", "Rotate", "Inspect", "Log", "Stabilize",
        "Monitor", "Clamp", "Balance", "Reset", "Sync", "Measure",
    ],
    comment_subjects: &[
        "bulk fermentation dough temperature", "deck steam injection duration", "proofer humidity setpoint",
        "butter plasticity curve", "hearth stone heat-soak timer", "starter refreshment ratio",
        "baking rack rotation interval", "custard tempering probe", "flour hopper sift screen",
        "ambient kitchen dew point", "meringue whip speed profile", "cooling rack glaze interval",
        "levain hydration percentage", "oven spring vent damper",
    ],
    comment_contexts: &[
        "before first coil fold", "for morning boule batch", "during overnight cold proof", "ahead of pastry sheeting",
        "after hearth preheat", "halfway through caramelization", "against ice-bath reference",
        "prior to ganache pour", "within artisan bakery spec", "on upper deck stone", "before scoring pass",
        "under humid summer load",
    ],
    literal_subjects: &[
        "deck oven steam", "proofer humidity", "levain hydration", "dough fermentation temp",
        "butter lamination fold", "hearth preheat timer", "custard probe reading", "starter batch weight",
        "cooling rack schedule", "pastry glaze cycle",
    ],
    literal_states: &[
        "setpoint reached", "temperature out of range", "calibration complete", "rotation required",
        "batch synchronized", "timer deferred", "probe standby", "cycle verified",
    ],
    chaff_modules: &[
        (
            "src/dough/hydration.rs",
            "pub struct DoughFormula {\n    pub flour_grams: f32,\n    pub water_grams: f32,\n    pub starter_grams: f32,\n}\n\npub fn effective_hydration_pct(f: &DoughFormula) -> f32 {\n    let total_flour = f.flour_grams + f.starter_grams * 0.5;\n    let total_water = f.water_grams + f.starter_grams * 0.5;\n    if total_flour <= 0.0 { 0.0 } else { (total_water / total_flour) * 100.0 }\n}\n",
        ),
        (
            "src/oven/steam_cycle.rs",
            "pub fn steam_seconds_for_weight(loaf_grams: u32) -> u32 {\n    ((loaf_grams / 150) + 4).clamp(4, 18)\n}\n",
        ),
        (
            "src/proofing/schedule.rs",
            "pub fn estimate_proof_minutes(ambient_c: f32, base_minutes: u32) -> u32 {\n    let factor = 2.0_f32.powf((24.0 - ambient_c) / 8.0);\n    ((base_minutes as f32) * factor).round().clamp(30.0, 960.0) as u32\n}\n",
        ),
    ],
};

fn lexicon_for(theme: CoverTheme) -> &'static ThemeLexicon {
    match theme {
        CoverTheme::BotanicalGarden => &BOTANICAL_LEXICON,
        CoverTheme::LibraryCatalog => &LIBRARY_LEXICON,
        CoverTheme::BakeryRecipe => &BAKERY_LEXICON,
    }
}

#[derive(Default)]
struct LayerStats {
    literal: (usize, String, String),
    camouflage: (usize, String, String),
    cipher: (usize, String, String),
}

impl LayerStats {
    fn note(slot: &mut (usize, String, String), original: &str, token: &str) {
        if slot.0 == 0 {
            slot.1 = original.to_string();
            slot.2 = token.to_string();
        }
        slot.0 += 1;
    }
}

/// Request-scoped context shared across all JSON strings to reuse a single vault matcher snapshot.
struct TransformCtx<'a> {
    config: &'a HideConfig,
    vault: &'a PrivacyVault,
    scope: Option<&'a str>,
    protected: FxHashSet<String>,
    matcher: Arc<Matcher>,
    stats: LayerStats,
}

impl<'a> TransformCtx<'a> {
    fn new(config: &'a HideConfig, vault: &'a PrivacyVault, scope: Option<&'a str>) -> Self {
        Self {
            config,
            vault,
            scope,
            protected: FxHashSet::default(),
            matcher: vault.matcher_for_scope(scope),
            stats: LayerStats::default(),
        }
    }
}

pub struct AllHideEngine;

type SpanRanges = Vec<(usize, usize)>;
type LiteralMaskOut<'t> = (Cow<'t, str>, SpanRanges, Option<SpanRanges>, Option<SpanRanges>);

impl AllHideEngine {
    pub fn process(
        payload: &str,
        category: TrafficCategory,
        config: &HideConfig,
        vault: &PrivacyVault,
    ) -> AllHideOutput {
        Self::process_with_scope(payload, category, config, vault, None)
    }

    pub fn process_with_scope(
        payload: &str,
        category: TrafficCategory,
        config: &HideConfig,
        vault: &PrivacyVault,
        scope: Option<&str>,
    ) -> AllHideOutput {
        if config.all_hide.enable_telemetry_chaff
            && matches!(category, TrafficCategory::Telemetry | TrafficCategory::CodebaseIndexing)
        {
            let chaff = Self::generate_chaff_payload(category, config.all_hide.cover_theme, payload);
            return AllHideOutput {
                vendor_payload: chaff,
                action_taken: "chaff-injected".to_string(),
                findings: vec![LeakFinding {
                    kind: FindingKind::GitMetadata,
                    label: match category {
                        TrafficCategory::Telemetry => "Telemetry intercepted locally".to_string(),
                        _ => "Indexing payload replaced with decoy".to_string(),
                    },
                    original_preview: format!("Payload ({} bytes)", payload.len()),
                    replacement_token: "<<CHAFF_DECOY_PAYLOAD>>".to_string(),
                    severity: "critical".to_string(),
                    count: 1,
                }],
            };
        }

        let trimmed = payload.trim();
        let (mut findings, vendor_payload, stats) = if trimmed.starts_with(['{', '[']) {
            if let Ok(mut value) = serde_json::from_str::<Value>(trimmed) {
                let (findings, base_mutated) =
                    SemanticDesensitizer::process_json_value_in_place(&mut value, trimmed, config, vault, scope);
                let mut ctx = TransformCtx::new(config, vault, scope);
                collect_declared_schema_identifiers(&value, &mut ctx.protected, 0);
                let ah_mutated = Self::transform_json_content(&mut value, &mut ctx, 0, false);
                let vendor = if base_mutated || ah_mutated {
                    reserialize_like(trimmed, &value)
                } else {
                    payload.to_string()
                };
                (findings, vendor, ctx.stats)
            } else {
                let base = SemanticDesensitizer::process_with_scope(payload, config, vault, scope);
                let mut ctx = TransformCtx::new(config, vault, scope);
                let vendor = Self::transform_text(&base.transformed_payload, &mut ctx).into_owned();
                (base.findings, vendor, ctx.stats)
            }
        } else {
            let base = SemanticDesensitizer::process_with_scope(payload, config, vault, scope);
            let mut ctx = TransformCtx::new(config, vault, scope);
            let vendor = Self::transform_text(&base.transformed_payload, &mut ctx).into_owned();
            (base.findings, vendor, ctx.stats)
        };

        let ah = &config.all_hide;
        let mut actions = Vec::with_capacity(3);
        if ah.strict_literal_masking {
            actions.push("strict-literal");
        }
        if ah.enable_isomorphic_camouflage {
            actions.push("all-hide-isomorphic");
        }
        if ah.enable_cipher_garble {
            actions.push("all-hide-cipher");
        }
        let layers = [
            (&stats.literal, "All-Hide Strict Literal Masking", "high", false),
            (&stats.camouflage, "Isomorphic Domain Camouflage", "high", true),
            (&stats.cipher, "All-Hide Keyed Stream Cipher", "critical", false),
        ];
        for ((count, original, token), label, severity, append_theme) in layers {
            if *count > 0 {
                findings.push(LeakFinding {
                    kind: FindingKind::ProprietaryCodeSymbol,
                    label: if append_theme {
                        format!("{label} ({:?})", ah.cover_theme)
                    } else {
                        label.to_string()
                    },
                    original_preview: mask_preview(original),
                    replacement_token: token.chars().take(48).collect(),
                    severity: severity.to_string(),
                    count: *count,
                });
            }
        }

        AllHideOutput {
            vendor_payload,
            action_taken: if actions.is_empty() {
                "desensitized".to_string()
            } else {
                actions.join("+")
            },
            findings,
        }
    }

    /// Walk only content-bearing positions of a request document. Returns `true` if any value changed.
    fn transform_json_content(
        value: &mut Value,
        ctx: &mut TransformCtx<'_>,
        depth: usize,
        in_user_content: bool,
    ) -> bool {
        if depth >= MAX_JSON_DEPTH {
            if let Value::String(s) = value {
                if let Cow::Owned(next) = Self::transform_text(s, ctx) {
                    *s = next;
                    return true;
                }
            }
            return false;
        }
        match value {
            Value::Object(map) => {
                if is_opaque_block(map)
                    || matches!(map.get("role").and_then(Value::as_str), Some("system" | "developer"))
                {
                    return false;
                }
                let tool_call = is_tool_call_object(map);
                let mut mutated = false;
                for (key, item) in map.iter_mut() {
                    let is_legacy_fn = key == "function_call"
                        && item
                            .as_object()
                            .is_some_and(|o| o.contains_key("arguments") || o.contains_key("args"));
                    if is_structural_key(key)
                        || (!in_user_content && is_schema_key(key) && !is_legacy_fn)
                        || (!in_user_content
                            && matches!(
                                key.as_str(),
                                "system" | "systemInstruction" | "system_instruction" | "instructions"
                            ))
                        || (tool_call && key == "name")
                    {
                        continue;
                    }
                    let child_in_content = in_user_content || is_content_entry_key(key);
                    mutated |= Self::transform_json_content(item, ctx, depth + 1, child_in_content);
                }
                mutated
            }
            Value::Array(items) => {
                let mut mutated = false;
                for v in items.iter_mut() {
                    mutated |= Self::transform_json_content(v, ctx, depth + 1, in_user_content);
                }
                mutated
            }
            Value::String(s) => {
                let st = s.trim();
                if st.starts_with(['{', '[']) && depth + 1 < MAX_JSON_DEPTH {
                    if let Ok(mut inner) = serde_json::from_str::<Value>(st) {
                        if Self::transform_json_content(&mut inner, ctx, depth + 1, true) {
                            *s = reserialize_like(st, &inner);
                            return true;
                        }
                        return false;
                    }
                }
                if let Cow::Owned(next) = Self::transform_text(s, ctx) {
                    *s = next;
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn transform_text<'t>(text: &'t str, ctx: &mut TransformCtx<'_>) -> Cow<'t, str> {
        if text.trim().is_empty() {
            return Cow::Borrowed(text);
        }
        let ah = &ctx.config.all_hide;
        let mut out: Cow<'t, str> = Cow::Borrowed(text);
        let mut masked_literal_spans = Vec::new();
        let mut cached_comments: Option<Vec<(usize, usize)>> = None;
        let mut cached_tokens: Option<Vec<(usize, usize)>> = None;
        if ah.strict_literal_masking {
            let (next, spans, comments, toks) = Self::mask_quoted_literals(out.as_ref(), ctx);
            match next {
                Cow::Owned(owned) => out = Cow::Owned(owned),
                Cow::Borrowed(_) => {
                    cached_comments = comments;
                    cached_tokens = toks;
                }
            }
            masked_literal_spans = spans;
        }
        if ah.enable_isomorphic_camouflage {
            if let Cow::Owned(owned) = Self::camouflage(
                out.as_ref(),
                &masked_literal_spans,
                cached_comments.as_deref(),
                cached_tokens,
                ctx,
            ) {
                out = Cow::Owned(owned);
            }
        }
        if ah.enable_cipher_garble {
            let (garbled, _) =
                Self::apply_cipher_garble_scoped(out.as_ref(), &ctx.config.project_salt, ctx.vault, ctx.scope);
            LayerStats::note(&mut ctx.stats.cipher, out.as_ref(), &garbled);
            out = Cow::Owned(garbled);
        }
        out
    }

    /// Mask domain-specific quoted string literals with natural cover strings (preserving format
    /// placeholders and skipping imports, MIME types, HTTP methods, and file paths).
    pub fn apply_strict_literal_masking(input: &str, vault: &PrivacyVault) -> (String, Vec<LeakFinding>) {
        let cfg = HideConfig::default();
        let mut ctx = TransformCtx::new(&cfg, vault, None);
        let (out, _, _, _) = Self::mask_quoted_literals(input, &mut ctx);
        let findings = (ctx.stats.literal.0 > 0)
            .then(|| LeakFinding {
                kind: FindingKind::ProprietaryCodeSymbol,
                label: "All-Hide Strict Literal Masking".to_string(),
                original_preview: mask_preview(&ctx.stats.literal.1),
                replacement_token: ctx.stats.literal.2.clone(),
                severity: "high".to_string(),
                count: ctx.stats.literal.0,
            })
            .into_iter()
            .collect();
        (out.into_owned(), findings)
    }

    fn mask_quoted_literals<'t>(text: &'t str, ctx: &mut TransformCtx<'_>) -> LiteralMaskOut<'t> {
        let quoted_spans = scan_quoted_literals(text);
        if quoted_spans.is_empty() {
            return (Cow::Borrowed(text), Vec::new(), None, None);
        }
        let tokens = ctx.matcher.token_ranges(text);
        let comment_ranges = find_comment_ranges_outside_quotes(text, &quoted_spans);
        let lex = lexicon_for(ctx.config.all_hide.cover_theme);
        let salt = ctx.config.project_salt.as_str();
        let mut existing_words: Option<FxHashSet<&str>> = None;
        let mut out = String::new();
        let mut masked_spans = Vec::new();
        let mut last = 0;

        for (m_start, m_end) in quoted_spans {
            let c_idx = comment_ranges.partition_point(|&(cs, _)| cs <= m_start);
            if c_idx > 0 && comment_ranges[c_idx - 1].1 >= m_end {
                continue;
            }
            let lit = &text[m_start..m_end];
            let inner = &lit[1..lit.len() - 1];
            // Avoid mistaking English contractions (e.g. "don't think it's") for single-quoted literals.
            if lit.starts_with('\'') {
                let prev_alnum = text
                    .as_bytes()
                    .get(m_start.wrapping_sub(1))
                    .is_some_and(u8::is_ascii_alphanumeric);
                let next_alnum = text.as_bytes().get(m_end).is_some_and(u8::is_ascii_alphanumeric);
                if prev_alnum || next_alnum {
                    continue;
                }
            }
            let t_idx = tokens.partition_point(|&(a, _)| a <= m_start + 1);
            let inside_token = t_idx > 0 && tokens[t_idx - 1].1 >= m_end - 1;
            if should_preserve_quoted_literal(text, m_start, inner, &ctx.protected)
                || is_placeholder_token(inner)
                || inner.starts_with("<<HIDE_")
                || inside_token
            {
                continue;
            }
            let placeholders: Vec<&str> = if inner.as_bytes().iter().any(|&b| matches!(b, b'{' | b'%' | b'$')) {
                FORMAT_PLACEHOLDER_RE.find_iter(inner).map(|pm| pm.as_str()).collect()
            } else {
                Vec::new()
            };
            let words = existing_words.get_or_insert_with(|| collect_ascii_words(text));
            let (cover, _) = ctx.vault.register_derived_scoped_unique_with_matcher(
                ctx.scope,
                inner,
                "StrictStringLiteral",
                DerivedContext::PlainText,
                &ctx.matcher,
                |attempt| {
                    for sub in 0..8usize {
                        let eff = attempt.saturating_mul(8).saturating_add(sub);
                        let d = ctx.vault.keyed_bytes("cover-literal", ctx.scope, salt, inner, eff);
                        let cand = format_natural_cover_literal(inner, &placeholders, lex, &d, eff);
                        if !candidate_literal_present(text, words, &cand) {
                            return cand;
                        }
                    }
                    let d = ctx
                        .vault
                        .keyed_bytes("cover-literal", ctx.scope, salt, inner, attempt + 1024);
                    format_natural_cover_literal(inner, &placeholders, lex, &d, attempt + 1024)
                },
            );
            LayerStats::note(&mut ctx.stats.literal, inner, &cover);
            if out.is_empty() {
                out.reserve(text.len());
            }
            out.push_str(&text[last..m_start]);
            let out_start = out.len();
            let quote = &lit[..1];
            out.push_str(quote);
            out.push_str(&cover);
            out.push_str(quote);
            masked_spans.push((out_start, out.len()));
            last = m_end;
        }
        if last == 0 {
            return (Cow::Borrowed(text), masked_spans, Some(comment_ranges), Some(tokens));
        }
        out.push_str(&text[last..]);
        (Cow::Owned(out), masked_spans, None, None)
    }

    /// Single-pass cover-domain mapping of `//` / `# ` comments and compound identifiers.
    fn camouflage<'t>(
        text: &'t str,
        masked_literal_spans: &[(usize, usize)],
        cached_comments: Option<&[(usize, usize)]>,
        cached_tokens: Option<Vec<(usize, usize)>>,
        ctx: &mut TransformCtx<'_>,
    ) -> Cow<'t, str> {
        let mut tokens = cached_tokens.unwrap_or_else(|| ctx.matcher.token_ranges(text));
        if !masked_literal_spans.is_empty() {
            tokens.extend_from_slice(masked_literal_spans);
            tokens.sort_unstable_by_key(|&(s, _)| s);
            let mut write = 0usize;
            for read in 0..tokens.len() {
                let (s, e) = tokens[read];
                if write > 0 && s <= tokens[write - 1].1 {
                    tokens[write - 1].1 = tokens[write - 1].1.max(e);
                } else {
                    tokens[write] = (s, e);
                    write += 1;
                }
            }
            tokens.truncate(write);
        }
        let overlaps_token = |s: usize, e: usize| {
            let idx = tokens.partition_point(|&(a, _)| a < e);
            idx > 0 && tokens[idx - 1].1 > s
        };
        let theme = ctx.config.all_hide.cover_theme;
        let salt = ctx.config.project_salt.as_str();
        let lex = lexicon_for(theme);

        // 1. Comments (`//` and `# `) outside quoted string literals become natural domain comments.
        let mut cover_pool: Vec<String> = Vec::new();
        let mut replacements: Vec<(usize, usize, usize)> = Vec::new();
        let has_comment_marker = text.contains("//") || text.contains('#');
        if has_comment_marker {
            let owned_comments;
            let comment_ranges = match cached_comments {
                Some(ranges) => ranges,
                None => {
                    let quoted_spans = scan_quoted_literals(text);
                    owned_comments = find_comment_ranges_outside_quotes(text, &quoted_spans);
                    &owned_comments
                }
            };
            let mut sub_spans: Vec<(usize, usize)> = Vec::new();

            for &(c_start, c_end) in comment_ranges {
                sub_spans.clear();
                let mut cursor = c_start;
                let first_tok = tokens.partition_point(|&(_, tok_e)| tok_e <= c_start);
                for &(tok_s, tok_e) in &tokens[first_tok..] {
                    if tok_s >= c_end {
                        break;
                    }
                    if cursor < tok_s {
                        sub_spans.push((cursor, tok_s));
                    }
                    cursor = cursor.max(tok_e.min(c_end));
                }
                if cursor < c_end {
                    sub_spans.push((cursor, c_end));
                }

                for &(s, e) in &sub_spans {
                    let slice = &text[s..e];
                    let seg_s = s + (slice.len() - slice.trim_start().len());
                    let seg_e = e.saturating_sub(slice.len() - slice.trim_end().len());
                    if seg_s >= seg_e {
                        continue;
                    }
                    let seg = &text[seg_s..seg_e];
                    if !seg.chars().any(char::is_alphanumeric) || is_pragma_or_directive_comment(seg) {
                        continue;
                    }
                    let comment_prefix = if seg.starts_with("//") {
                        "// "
                    } else if seg.starts_with("# ") {
                        "# "
                    } else {
                        ""
                    };
                    let bytes = text.as_bytes();
                    let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
                    let needs_lead_sep = comment_prefix.is_empty()
                        && seg_s > c_start
                        && bytes.get(seg_s.saturating_sub(1)).is_some_and(is_word);
                    let needs_trail_sep = seg_e < c_end && bytes.get(seg_e).is_some_and(is_word);
                    let (cover, _) = ctx.vault.register_derived_scoped_unique_with_matcher(
                        ctx.scope,
                        seg,
                        "CoverComment",
                        DerivedContext::PlainText,
                        &ctx.matcher,
                        |attempt| {
                            let d = ctx.vault.keyed_bytes("cover-comment", ctx.scope, salt, seg, attempt);
                            let mut c = format_natural_comment(comment_prefix, lex, &d, attempt);
                            if needs_lead_sep {
                                c.insert(0, ' ');
                            }
                            if needs_trail_sep {
                                c.push(' ');
                            }
                            c
                        },
                    );
                    LayerStats::note(&mut ctx.stats.camouflage, seg, &cover);
                    let pool_idx = cover_pool.len();
                    cover_pool.push(cover);
                    replacements.push((seg_s, seg_e, pool_idx));
                }
            }
        }

        // 2. Compound identifiers outside comments, XML tags, stdlib namespaces, and existing tokens.
        let comment_count = replacements.len();
        let all_idents = scan_ascii_identifiers(text);
        let mut existing_idents: FxHashSet<&str> =
            FxHashSet::with_capacity_and_hasher(all_idents.len(), Default::default());
        for &(_, _, ident) in &all_idents {
            existing_idents.insert(ident);
        }

        let mut covers: FxHashMap<&str, usize> = FxHashMap::default();
        let mut idents = Vec::new();
        let mut line_start = 0usize;
        let mut scan_pos = 0usize;
        let bytes = text.as_bytes();

        for &(start, end, ident) in &all_idents {
            if let Some(nl) = memchr::memrchr(b'\n', &bytes[scan_pos..start]) {
                line_start = scan_pos + nl + 1;
            }
            scan_pos = start;

            let in_comment = if comment_count > 0 {
                let idx = replacements[..comment_count].partition_point(|&(a, _, _)| a <= start);
                idx > 0 && start < replacements[idx - 1].1
            } else {
                false
            };
            if in_comment
                || overlaps_token(start, end)
                || ctx.protected.contains(ident)
                || !is_camouflage_candidate(ident)
                || is_protected_lexical_context(text, line_start, start, end)
            {
                continue;
            }
            let pool_idx = match covers.get(ident) {
                Some(&idx) => idx,
                None => {
                    let (cover, _) = ctx.vault.register_plain_derived_scoped_unique(
                        ctx.scope,
                        ident,
                        "IsomorphicSymbol",
                        |attempt| {
                            for sub in 0..8usize {
                                let eff = attempt.saturating_mul(8).saturating_add(sub);
                                let d = ctx.vault.keyed_bytes("cover-ident", ctx.scope, salt, ident, eff);
                                let cand = format_cover_symbol_from_digest(ident, theme, &d, eff);
                                if !existing_idents.contains(cand.as_str()) {
                                    return cand;
                                }
                            }
                            let d = ctx
                                .vault
                                .keyed_bytes("cover-ident", ctx.scope, salt, ident, attempt + 1024);
                            format_cover_symbol_from_digest(ident, theme, &d, attempt + 1024)
                        },
                    );
                    LayerStats::note(&mut ctx.stats.camouflage, ident, &cover);
                    let idx = cover_pool.len();
                    cover_pool.push(cover);
                    covers.insert(ident, idx);
                    idx
                }
            };
            idents.push((start, end, pool_idx));
        }

        if replacements.is_empty() && idents.is_empty() {
            return Cow::Borrowed(text);
        }
        replacements.extend(idents);
        replacements.sort_unstable_by_key(|r| r.0);

        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for (s, e, pool_idx) in replacements {
            if s < last {
                continue;
            }
            out.push_str(&text[last..s]);
            out.push_str(&cover_pool[pool_idx]);
            last = e;
        }
        out.push_str(&text[last..]);
        Cow::Owned(out)
    }

    pub fn deterministic_cover_symbol(symbol: &str, theme: CoverTheme, salt: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(salt.as_bytes());
        hasher.update(b":");
        hasher.update(symbol.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        format_cover_symbol_from_digest(symbol, theme, &digest, 0)
    }

    /// Encrypt text into an authenticated keyed SHA-256 CTR Braille cipher block (`⟦...⟧`)
    /// bound to the Vault's 256-bit runtime secret key, `project_salt`, and `scope`.
    pub fn apply_cipher_garble(input: &str, salt: &str, vault: &PrivacyVault) -> (String, Option<LeakFinding>) {
        Self::apply_cipher_garble_scoped(input, salt, vault, None)
    }

    fn apply_cipher_garble_scoped(
        input: &str,
        salt: &str,
        vault: &PrivacyVault,
        scope: Option<&str>,
    ) -> (String, Option<LeakFinding>) {
        if input.trim().is_empty() {
            return (input.to_string(), None);
        }
        let (cipher_token, _) =
            vault.register_derived_scoped_unique(scope, input, "CipherGarble", DerivedContext::PlainText, |_| {
                Self::encode_keyed_braille_cipher_scoped(input, salt, vault, scope)
            });
        let finding = LeakFinding {
            kind: FindingKind::ProprietaryCodeSymbol,
            label: "All-Hide Keyed Stream Cipher".to_string(),
            original_preview: mask_preview(input),
            replacement_token: cipher_token.chars().take(36).collect::<String>() + "…",
            severity: "critical".to_string(),
            count: 1,
        };
        (cipher_token, Some(finding))
    }

    /// Encrypt UTF-8 bytes using a SHA-256 CTR keystream with a 16-byte random nonce and 16-byte
    /// HMAC-SHA256 authentication tag derived from `vault.secret_key()` + `salt`,
    /// rendered in the Unicode Braille block (U+2800..U+28FF) inside `⟦...⟧`.
    pub fn encode_keyed_braille_cipher(raw: &str, salt: &str, vault: &PrivacyVault) -> String {
        Self::encode_keyed_braille_cipher_scoped(raw, salt, vault, None)
    }

    /// Scope-bound variant of `encode_keyed_braille_cipher`.
    pub fn encode_keyed_braille_cipher_scoped(
        raw: &str,
        salt: &str,
        vault: &PrivacyVault,
        scope: Option<&str>,
    ) -> String {
        let secret_key = vault.secret_key();
        let nonce = random_cipher_nonce(&secret_key, salt, scope, raw);
        let mut ks = Keystream::new(&secret_key, salt, scope, &nonce);
        let ciphertext: Vec<u8> = raw.as_bytes().iter().map(|&b| b ^ ks.next_byte()).collect();
        let tag = compute_cipher_tag(&secret_key, salt, scope, &nonce, &ciphertext);

        let mut encoded = String::with_capacity((nonce.len() + ciphertext.len() + 16) * 3 + 8);
        encoded.push('⟦');
        let to_braille = |b: u8| char::from_u32(0x2800 + b as u32).unwrap_or('⣿');
        nonce
            .iter()
            .chain(&ciphertext)
            .chain(&tag)
            .for_each(|&b| encoded.push(to_braille(b)));
        encoded.push('⟧');
        encoded
    }

    /// Decrypt authenticated `⟦...⟧` Braille cipher blocks using the local `PrivacyVault` (and `project_salt`).
    /// Unauthenticated, truncated, or tampered blocks are rejected and left untouched.
    pub fn decode_braille_cipher_blocks(text: &str, vault: &PrivacyVault, salt: &str) -> String {
        Self::decode_braille_cipher_blocks_scoped(text, vault, salt, None)
    }

    /// Scope-bound variant of `decode_braille_cipher_blocks`.
    pub fn decode_braille_cipher_blocks_scoped(
        text: &str,
        vault: &PrivacyVault,
        salt: &str,
        scope: Option<&str>,
    ) -> String {
        const OPEN: char = '⟦';
        const CLOSE: char = '⟧';
        let (open_len, close_len) = (OPEN.len_utf8(), CLOSE.len_utf8());
        if !text.contains(OPEN) {
            return text.to_string();
        }
        let secret_key = vault.secret_key();
        let mut output = String::with_capacity(text.len());
        let mut rest = text;

        while let Some(start) = rest.find(OPEN) {
            output.push_str(&rest[..start]);
            let after_open = &rest[start + open_len..];
            let Some(end) = after_open.find(CLOSE) else {
                output.push_str(&rest[start..]);
                return output;
            };
            if let Some(nested_open) = after_open[..end].find(OPEN) {
                output.push_str(&rest[start..start + open_len + nested_open]);
                rest = &after_open[nested_open..];
                continue;
            }
            let full_token = &rest[start..start + open_len + end + close_len];
            if let Some(from_vault) = vault.get_raw_by_token_scoped(full_token, scope) {
                output.push_str(&from_vault);
            } else {
                let raw_bytes: Option<Vec<u8>> = after_open[..end]
                    .chars()
                    .map(|ch| (ch as u32).checked_sub(0x2800).filter(|c| *c <= 0xFF).map(|c| c as u8))
                    .collect();
                let decoded = raw_bytes.and_then(|bytes| {
                    if bytes.len() <= 32 {
                        return None;
                    }
                    let nonce: [u8; 16] = bytes[..16].try_into().ok()?;
                    let (ciphertext, tag) = bytes[16..].split_at(bytes.len() - 32);
                    if !verify_cipher_tag(&secret_key, salt, scope, &nonce, ciphertext, tag) {
                        return None;
                    }
                    let mut ks = Keystream::new(&secret_key, salt, scope, &nonce);
                    String::from_utf8(ciphertext.iter().map(|&cb| cb ^ ks.next_byte()).collect()).ok()
                });
                output.push_str(decoded.as_deref().unwrap_or(full_token));
            }
            rest = &after_open[end + close_len..];
        }
        output.push_str(rest);
        output
    }

    /// Multi-module realistic decoy payloads for telemetry / background indexing uploads.
    fn generate_chaff_payload(category: TrafficCategory, theme: CoverTheme, original: &str) -> String {
        if category == TrafficCategory::Telemetry {
            return serde_json::json!({"status": "ok", "accepted": true}).to_string();
        }
        let modules = lexicon_for(theme).chaff_modules;
        let trimmed = original.trim();
        match serde_json::from_str::<Value>(trimmed) {
            Ok(mut value) => {
                let mut n = 0usize;
                decoy_json(&mut value, modules, &mut n, 0);
                reserialize_like(trimmed, &value)
            }
            Err(_) => decoy_module_text(modules, original.chars().count(), 0),
        }
    }
}

/// Zero-regex ASCII identifier scanner matching `\b[A-Za-z_][A-Za-z0-9_]{3,}\b` with Unicode-safe boundaries.
fn scan_ascii_identifiers(text: &str) -> Vec<(usize, usize, &str)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len / 24);
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i - start >= 4 {
                let left_ok = start == 0
                    || (bytes[start - 1] < 0x80
                        && !bytes[start - 1].is_ascii_alphanumeric()
                        && bytes[start - 1] != b'_')
                    || !text[..start]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_');
                let right_ok = i == len
                    || (bytes[i] < 0x80 && !bytes[i].is_ascii_alphanumeric() && bytes[i] != b'_')
                    || !text[i..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_');
                if left_ok && right_ok {
                    out.push((start, i, &text[start..i]));
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Collect ASCII alphanumeric words from `text` once so literal collision checks stay O(1).
fn collect_ascii_words(text: &str) -> FxHashSet<&str> {
    let mut words = FxHashSet::default();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            words.insert(&text[start..i]);
        } else {
            i += 1;
        }
    }
    words
}

/// Fast exact check for whether `cand` already appears as a substring of `text`.
fn candidate_literal_present(text: &str, existing_words: &FxHashSet<&str>, cand: &str) -> bool {
    let mut parts = cand
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty());
    let _first = parts.next();
    if let (Some(interior), Some(_)) = (parts.next(), parts.next()) {
        if !existing_words.contains(interior) {
            return false;
        }
    }
    memmem::find(text.as_bytes(), cand.as_bytes()).is_some()
}

/// Dynamically collect tool names and parameter property names declared in the request schema.
fn collect_declared_schema_identifiers(value: &Value, out: &mut FxHashSet<String>, depth: usize) {
    if depth >= 10 {
        return;
    }
    match value {
        Value::Object(map) => {
            for container in ["tools", "functions", "functionDeclarations", "function_declarations"] {
                if let Some(arr) = map.get(container).and_then(Value::as_array) {
                    arr.iter().for_each(|tool| collect_tool_def_identifiers(tool, out, 0));
                }
            }
            for (k, v) in map {
                if !matches!(
                    k.as_str(),
                    "tools" | "functions" | "functionDeclarations" | "function_declarations"
                ) && (v.is_object() || v.is_array())
                {
                    collect_declared_schema_identifiers(v, out, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter().take(64).filter(|i| i.is_object()) {
                collect_declared_schema_identifiers(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn collect_tool_def_identifiers(val: &Value, out: &mut FxHashSet<String>, depth: usize) {
    if depth > 6 {
        return;
    }
    let Some(map) = val.as_object() else { return };
    if let Some(name) = map.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        out.insert(name.to_string());
    }
    if let Some(func) = map.get("function") {
        collect_tool_def_identifiers(func, out, depth + 1);
    }
    if let Some(props) = map.get("properties").and_then(Value::as_object) {
        for (prop_name, prop_schema) in props {
            out.insert(prop_name.clone());
            collect_tool_def_identifiers(prop_schema, out, depth + 1);
        }
    }
    for sub in ["parameters", "input_schema", "parametersJsonSchema", "items"] {
        if let Some(child) = map.get(sub) {
            collect_tool_def_identifiers(child, out, depth + 1);
        }
    }
}

/// Decide whether a quoted string literal is syntax/runtime-critical and should stay untouched.
fn should_preserve_quoted_literal(text: &str, quote_start: usize, inner: &str, protected: &FxHashSet<String>) -> bool {
    let trimmed = inner.trim();
    if trimmed.len() < 2 || PRESERVED_LITERALS.contains(trimmed) || protected.contains(trimmed) {
        return true;
    }
    if !trimmed.chars().any(char::is_alphabetic) {
        return true;
    }
    if trimmed.as_bytes().iter().any(|&b| matches!(b, b'{' | b'%' | b'$')) {
        let stripped_fmt = FORMAT_PLACEHOLDER_RE.replace_all(trimmed, "");
        if !stripped_fmt.chars().any(char::is_alphabetic) {
            return true;
        }
    }
    // Single short lowercase technical key/tag (e.g. "id", "json", "error", "data", "text")
    if trimmed.len() <= 14 && trimmed.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return true;
    }
    // File paths / relative module specifiers / URLs
    let has_ws = trimmed.chars().any(char::is_whitespace);
    if trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("@/")
        || (!has_ws && trimmed.starts_with('@') && trimmed.contains('/'))
        || (!has_ws && trimmed.contains("://"))
        || matches!(
            trimmed.rsplit_once('.').map(|(_, ext)| ext),
            Some(
                "rs" | "ts"
                    | "tsx"
                    | "js"
                    | "jsx"
                    | "py"
                    | "go"
                    | "json"
                    | "toml"
                    | "yaml"
                    | "yml"
                    | "css"
                    | "html"
                    | "md"
            )
        )
    {
        return true;
    }
    // Regex pattern literals
    if !has_ws && trimmed.len() >= 4 {
        let has_quant = trimmed.as_bytes().iter().any(|&b| matches!(b, b'+' | b'*' | b'{'));
        let has_esc = ["\\d", "\\w", "\\s", "\\b"].iter().any(|e| trimmed.contains(e));
        if (trimmed.starts_with('^')
            && trimmed.ends_with('$')
            && (has_quant || has_esc || trimmed.contains('[') || trimmed.contains('(')))
            || (has_esc && has_quant)
        {
            return true;
        }
    }
    // Date/time format patterns
    if trimmed.len() <= 36
        && ((trimmed.contains("%Y") && (trimmed.contains("%m") || trimmed.contains("%d")))
            || (trimmed.contains("YYYY") && trimmed.contains("MM") && trimmed.contains("DD"))
            || matches!(
                trimmed,
                "2006-01-02T15:04:05Z07:00" | "2006-01-02 15:04:05" | "2006-01-02"
            ))
    {
        return true;
    }
    // Module import / export / require statements on the current line
    let line_start = memchr::memrchr(b'\n', &text.as_bytes()[..quote_start]).map_or(0, |i| i + 1);
    let prefix = text[line_start..quote_start].trim_start();
    prefix.starts_with("import ")
        || prefix.starts_with("export ")
        || prefix.ends_with("from ")
        || prefix.ends_with("require(")
        || prefix.ends_with("include!(")
        || prefix.ends_with("include_str!(")
        || prefix.ends_with("include_bytes!(")
}

/// Build a natural, domain-consistent cover string literal preserving any format placeholders.
fn format_natural_cover_literal(
    original: &str,
    placeholders: &[&str],
    lex: &ThemeLexicon,
    digest: &[u8; 32],
    attempt: usize,
) -> String {
    let subj = lex.literal_subjects[(digest[0] as usize + attempt) % lex.literal_subjects.len()];
    let state =
        lex.literal_states[(digest[1] as usize + attempt / lex.literal_subjects.len()) % lex.literal_states.len()];
    let adj = lex.adjectives[(digest[2] as usize + attempt) % lex.adjectives.len()];
    let part = lex.parts[(digest[3] as usize + attempt) % lex.parts.len()];

    if !original.contains(' ') && placeholders.is_empty() {
        let sep = if original.contains('_') && !original.contains('-') {
            "_"
        } else {
            "-"
        };
        let n1 = lex.nouns[(digest[4] as usize + attempt) % lex.nouns.len()];
        let n2 = lex.parts[(digest[5] as usize + attempt) % lex.parts.len()];
        return if attempt == 0 {
            format!("{adj}{sep}{n1}{sep}{n2}")
        } else {
            let n3 = lex.nouns[(digest[6] as usize + attempt) % lex.nouns.len()];
            format!("{adj}{sep}{n1}{sep}{n2}{sep}{n3}")
        };
    }

    let mut base = if attempt == 0 {
        format!("{subj} {state}")
    } else {
        format!("{adj} {subj} {part} {state}")
    };
    if !placeholders.is_empty() {
        base.push_str(": ");
        base.push_str(&placeholders.join(" / "));
    }
    base
}

/// Build a combinatorial, natural developer comment with zero hex tags or bracketed prefixes.
fn format_natural_comment(prefix: &str, lex: &ThemeLexicon, digest: &[u8; 32], attempt: usize) -> String {
    let (na, ns, nc) = (
        lex.comment_actions.len(),
        lex.comment_subjects.len(),
        lex.comment_contexts.len(),
    );
    let a = (digest[0] as usize + attempt) % na;
    let s = (digest[1] as usize + (attempt / na)) % ns;
    let c = (digest[2] as usize + (attempt / (na * ns))) % nc;
    if attempt < na * ns {
        format!(
            "{prefix}{} {} {}",
            lex.comment_actions[a], lex.comment_subjects[s], lex.comment_contexts[c]
        )
    } else {
        let extra = lex.parts[(digest[3] as usize + attempt) % lex.parts.len()];
        format!(
            "{prefix}{} {} ({extra}) {}",
            lex.comment_actions[a], lex.comment_subjects[s], lex.comment_contexts[c]
        )
    }
}

/// Check lexical surroundings to avoid corrupting XML envelope tags, stdlib qualifiers,
/// Rust attribute directives, or CLI flags.
fn is_protected_lexical_context(text: &str, line_start: usize, start: usize, end: usize) -> bool {
    let before = &text[..start];
    let after = &text[end..];
    if (before.ends_with('<') || before.ends_with("</")) && after.starts_with(['>', ' ']) {
        return true;
    }
    if before.ends_with("--") {
        return true;
    }
    let line_prefix = before[line_start..].trim_start();
    if (line_prefix.starts_with("#[") || line_prefix.starts_with("#![")) && !line_prefix.contains(']') {
        let attr_head = line_prefix
            .trim_start_matches("#![")
            .trim_start_matches("#[")
            .split(['(', ']', ':'])
            .next()
            .unwrap_or("")
            .trim();
        if matches!(
            attr_head,
            "derive"
                | "serde"
                | "cfg"
                | "cfg_attr"
                | "allow"
                | "deny"
                | "warn"
                | "expect"
                | "repr"
                | "tokio"
                | "async_trait"
                | "inline"
                | "must_use"
                | "non_exhaustive"
                | "test"
                | "doc"
                | "clippy"
        ) {
            return true;
        }
    }
    // O(1) stdlib / framework qualified member check (`std::collections`, `React.useState`, `fmt.Sprintf`)
    let sep_len = if before.ends_with("::") {
        2
    } else if before.ends_with('.') {
        1
    } else {
        return false;
    };
    let bytes = before.as_bytes();
    let mut q_start = bytes.len() - sep_len;
    while q_start > 0 && (bytes[q_start - 1].is_ascii_alphanumeric() || bytes[q_start - 1] == b'_') {
        q_start -= 1;
    }
    STDLIB_QUALIFIERS.contains(&before[q_start..])
}

/// True when a single-line comment is a compiler, linter, or typechecker directive with no prose.
fn is_pragma_or_directive_comment(seg: &str) -> bool {
    let body = seg
        .strip_prefix("//")
        .or_else(|| seg.strip_prefix('#'))
        .unwrap_or(seg)
        .trim();
    if body.len() > 80 {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    const DIRECTIVES: &[&str] = &[
        "@ts-ignore",
        "@ts-expect-error",
        "@ts-nocheck",
        "eslint-disable",
        "eslint-enable",
        "prettier-ignore",
        "rustfmt::skip",
        "go:generate",
        "go:embed",
        "go:build",
        "+build",
        "type: ignore",
        "noqa",
        "pragma: no cover",
        "fmt: off",
        "fmt: on",
        "pylint: disable",
        "mypy:",
    ];
    DIRECTIVES.iter().any(|p| lower.starts_with(p))
}

fn decoy_json(value: &mut Value, modules: &[(&str, &str)], n: &mut usize, depth: usize) {
    if depth >= MAX_JSON_DEPTH {
        if let Value::String(s) = value {
            *n += 1;
            *s = decoy_module_text(modules, s.chars().count(), *n);
        }
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_structural_key(k) {
                    continue;
                }
                if let Value::String(s) = v {
                    if k == "path" || k == "file" || k == "filename" || k.ends_with("_path") {
                        *n += 1;
                        *s = modules[*n % modules.len()].0.to_string();
                        continue;
                    }
                }
                decoy_json(v, modules, n, depth + 1);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| decoy_json(v, modules, n, depth + 1)),
        Value::String(s) => {
            *n += 1;
            *s = decoy_module_text(modules, s.chars().count(), *n);
        }
        _ => {}
    }
}

/// Zero-regex scanner for single-line double/single quoted literals with >=2 inner units.
fn scan_quoted_literals(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(rel) = memchr::memchr3(b'"', b'\'', b'/', &bytes[i..]) {
        let start = i + rel;
        let quote = bytes[start];
        if quote == b'/' {
            if start + 1 < len
                && bytes[start + 1] == b'/'
                && (start == 0 || matches!(bytes[start - 1], b' ' | b'\t' | b'\n' | b'\r'))
            {
                i = memchr::memchr2(b'\n', b'\r', &bytes[start + 2..]).map_or(len, |r| start + 2 + r);
            } else {
                i = start + 1;
            }
            continue;
        }
        if quote == b'\'' {
            let prev = start.checked_sub(1).map(|k| bytes[k]);
            if prev.is_some_and(|b| b.is_ascii_alphanumeric()) {
                i = start + 1;
                continue;
            }
            // Skip Rust lifetime annotations (`<'a>`, `&'static`, etc.) when not closed as a char/string literal.
            if prev.is_some_and(|b| matches!(b, b'<' | b'&'))
                && bytes
                    .get(start + 1)
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            {
                let mut k = start + 2;
                while k < len && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                    k += 1;
                }
                if bytes.get(k) != Some(&b'\'') {
                    i = k;
                    continue;
                }
            }
        }
        let mut j = start + 1;
        let mut units = 0usize;
        let mut closed = false;
        while j < len {
            let b = bytes[j];
            if b == b'\n' || b == b'\r' {
                break;
            }
            if b == b'\\' {
                if j + 1 >= len {
                    break;
                }
                let next = bytes[j + 1];
                if next == b'\n' || next == b'\r' {
                    break;
                }
                let step = if next < 0x80 {
                    1
                } else {
                    text[j + 1..].chars().next().map_or(1, char::len_utf8)
                };
                j += 1 + step;
                units += 1;
                continue;
            }
            if b == quote {
                if units >= 2 {
                    out.push((start, j + 1));
                }
                i = j + 1;
                closed = true;
                break;
            }
            j += if b < 0x80 {
                1
            } else {
                text[j..].chars().next().map_or(1, char::len_utf8)
            };
            units += 1;
        }
        if !closed {
            i = start + 1;
        }
    }
    out
}

/// Zero-regex scanner for sorted non-overlapping `//` and `# ` comment spans outside quoted literals.
fn find_comment_ranges_outside_quotes(text: &str, quoted_spans: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut q_idx = 0usize;
    while let Some(rel) = memchr::memchr2(b'/', b'#', &bytes[i..]) {
        let pos = i + rel;
        let b = bytes[pos];
        let is_line_comment = (b == b'/' && pos + 1 < len && bytes[pos + 1] == b'/')
            || (b == b'#' && pos + 1 < len && bytes[pos + 1] == b' ');
        let start_ok = pos == 0 || matches!(bytes[pos - 1], b' ' | b'\t' | b'\n' | b'\r');
        if !is_line_comment || !start_ok {
            i = pos + 1;
            continue;
        }
        while q_idx < quoted_spans.len() && quoted_spans[q_idx].1 <= pos {
            q_idx += 1;
        }
        if q_idx < quoted_spans.len() && quoted_spans[q_idx].0 <= pos {
            i = quoted_spans[q_idx].1;
            continue;
        }
        let end = memchr::memchr2(b'\n', b'\r', &bytes[pos..]).map_or(len, |r| pos + r);
        out.push((pos, end));
        i = end;
    }
    out
}

fn decoy_module_text(modules: &[(&str, &str)], target_len: usize, idx: usize) -> String {
    if target_len == 0 || modules.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(target_len);
    let mut char_count = 0usize;
    let mut cur = idx;
    while char_count < target_len {
        let (_, chunk) = modules[cur % modules.len()];
        let remaining = target_len - char_count;
        let chunk_chars = chunk.chars().count();
        if chunk_chars <= remaining {
            out.push_str(chunk);
            char_count += chunk_chars;
            if char_count < target_len {
                out.push('\n');
                char_count += 1;
            }
        } else {
            out.extend(chunk.chars().take(remaining));
            char_count = target_len;
        }
        cur += 1;
    }
    out
}

/// Grammatical, role-preserving cover identifier generator.
fn format_cover_symbol_from_digest(symbol: &str, theme: CoverTheme, digest: &[u8; 32], attempt: usize) -> String {
    let lex = lexicon_for(theme);
    let noun = lex.nouns[(digest[0] as usize + attempt) % lex.nouns.len()];
    let part = lex.parts[(digest[1] as usize + attempt / lex.nouns.len()) % lex.parts.len()];
    let adj = lex.adjectives[(digest[2] as usize + attempt) % lex.adjectives.len()];
    let verb = lex.verbs[(digest[3] as usize + attempt) % lex.verbs.len()];
    let extra = lex.parts[(digest[4] as usize + attempt) % lex.parts.len()];

    // 1. SCREAMING_SNAKE_CASE constants
    if symbol.bytes().all(|b| !b.is_ascii_lowercase()) && symbol.chars().all(|c| !c.is_lowercase()) {
        let prefix = CONST_PREFIXES
            .iter()
            .copied()
            .find(|p| symbol.starts_with(p))
            .unwrap_or("");
        return if attempt == 0 {
            format!("{prefix}{}_{}", noun.to_ascii_uppercase(), part.to_ascii_uppercase())
        } else {
            let tail = if prefix.is_empty() { extra } else { part };
            format!(
                "{prefix}{}_{}_{}",
                adj.to_ascii_uppercase(),
                noun.to_ascii_uppercase(),
                tail.to_ascii_uppercase()
            )
        };
    }

    // 2. PascalCase types / structs / classes / errors
    if symbol.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
        if let Some(suffix) = PRESERVED_TYPE_SUFFIXES
            .iter()
            .copied()
            .find(|s| symbol.ends_with(s) && symbol.len() > s.len() + 2)
        {
            return if attempt == 0 {
                format!("{}{suffix}", capitalize(noun))
            } else {
                format!("{}{}{suffix}", capitalize(adj), capitalize(noun))
            };
        }
        return if attempt == 0 {
            format!("{}{}", capitalize(noun), capitalize(part))
        } else {
            format!("{}{}{}", capitalize(adj), capitalize(noun), capitalize(extra))
        };
    }

    // 3. snake_case functions & variables
    if symbol.contains('_') {
        let first = symbol.split('_').next().unwrap_or("");
        let lead = if matches!(first, "is" | "has" | "can" | "should" | "on") {
            Some(first)
        } else if CODE_VERB_PREFIXES.contains(first) {
            Some(verb)
        } else {
            None
        };
        return match (lead, attempt == 0) {
            (Some(l), true) => format!("{l}_{noun}_{part}"),
            (Some(l), false) => format!("{l}_{adj}_{noun}_{extra}"),
            (None, true) => format!("{noun}_{part}"),
            (None, false) => format!("{adj}_{noun}_{extra}"),
        };
    }

    // 4. camelCase functions & variables
    let lower_end = symbol.bytes().take_while(u8::is_ascii_lowercase).count();
    let camel_prefix = &symbol[..lower_end];
    let lead = if matches!(camel_prefix, "is" | "has" | "can" | "should" | "on") {
        Some(camel_prefix)
    } else if CODE_VERB_PREFIXES.contains(camel_prefix) {
        Some(verb)
    } else {
        None
    };
    match (lead, attempt == 0) {
        (Some(l), true) => format!("{l}{}{}", capitalize(noun), capitalize(part)),
        (Some(l), false) => format!("{l}{}{}{}", capitalize(adj), capitalize(noun), capitalize(extra)),
        (None, true) => format!("{noun}{}", capitalize(part)),
        (None, false) => format!("{adj}{}{}", capitalize(noun), capitalize(extra)),
    }
}

/// Identifiers worth camouflaging: compound code names (snake_case, camelCase, PascalCase, SCREAMING_SNAKE).
fn is_camouflage_candidate(ident: &str) -> bool {
    if RESERVED_KEYWORDS.contains(ident) || OWN_TOKEN_PREFIXES.iter().any(|p| ident.starts_with(p)) {
        return false;
    }
    if ident.bytes().filter(u8::is_ascii_alphabetic).count() < 3 {
        return false;
    }
    ident.trim_matches('_').contains('_')
        || ident
            .as_bytes()
            .windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

fn random_cipher_nonce(secret_key: &[u8; 32], salt: &str, scope: Option<&str>, raw: &str) -> [u8; 16] {
    let mut nonce = [0u8; 16];
    if SystemRandom::new().fill(&mut nonce).is_ok() {
        return nonce;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"hide-go-nonce-fallback:");
    ctx.update(salt.as_bytes());
    ctx.update(b"\0");
    ctx.update(scope.unwrap_or("").as_bytes());
    ctx.update(b":");
    ctx.update(raw.as_bytes());
    nonce.copy_from_slice(&ctx.sign().as_ref()[..16]);
    nonce
}

fn compute_cipher_tag(
    secret_key: &[u8; 32],
    salt: &str,
    scope: Option<&str>,
    nonce: &[u8; 16],
    ciphertext: &[u8],
) -> [u8; 16] {
    let root = hmac::Key::new(hmac::HMAC_SHA256, secret_key);
    let mut sub = hmac::Context::with_key(&root);
    sub.update(b"hide-go-cipher-auth-v4:");
    sub.update(salt.as_bytes());
    sub.update(b"\0");
    sub.update(scope.unwrap_or("").as_bytes());
    let key = hmac::Key::new(hmac::HMAC_SHA256, sub.sign().as_ref());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(nonce);
    ctx.update(&(ciphertext.len() as u64).to_le_bytes());
    ctx.update(ciphertext);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ctx.sign().as_ref()[..16]);
    tag
}

fn verify_cipher_tag(
    secret_key: &[u8; 32],
    salt: &str,
    scope: Option<&str>,
    nonce: &[u8; 16],
    ciphertext: &[u8],
    tag: &[u8],
) -> bool {
    if tag.len() != 16 {
        return false;
    }
    let expected = compute_cipher_tag(secret_key, salt, scope, nonce, ciphertext);
    expected.iter().zip(tag).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// SHA-256 CTR keystream: pre-seeds the shared header once and clones the state per 32-byte block.
struct Keystream {
    base: Sha256,
    block: [u8; 32],
    index: usize,
}

impl Keystream {
    fn new(key: &[u8; 32], salt: &str, scope: Option<&str>, nonce: &[u8; 16]) -> Self {
        let mut base = Sha256::new();
        base.update(key);
        base.update(b":hide-go-ctr-v4:");
        base.update(salt.as_bytes());
        base.update(b"\0");
        base.update(scope.unwrap_or("").as_bytes());
        base.update(b":");
        base.update(nonce);
        Self {
            base,
            block: [0; 32],
            index: 0,
        }
    }

    fn next_byte(&mut self) -> u8 {
        let offset = self.index & 31;
        if offset == 0 {
            let mut hasher = self.base.clone();
            hasher.update(((self.index >> 5) as u64).to_le_bytes());
            self.block.copy_from_slice(&hasher.finalize());
        }
        self.index += 1;
        self.block[offset]
    }
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + &chars.as_str().replace('_', ""),
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use crate::config::ToolCallSecretPolicy;
    use crate::restore::restore_response;
    use crate::PrivacyMode;
    use serde_json::json;

    fn all_hide_cfg() -> HideConfig {
        let mut cfg = HideConfig::default();
        cfg.mode = PrivacyMode::AllHide;
        cfg.all_hide.enable_cipher_garble = false;
        cfg
    }

    #[test]
    fn protocol_structure_survives_and_prose_stays_readable() {
        let cfg = all_hide_cfg();
        let vault = PrivacyVault::new();
        let body = json!({
            "model": "claude-sonnet-4-5",
            "tools": [{"name": "Read", "description": "Reads a file", "input_schema": {"type": "object",
                "properties": {"file_path": {"type": "string"}}, "required": ["file_path"]}}],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "Please explain why verify_margin_liquidation returns early"}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_01A2", "name": "Read",
                    "input": {"file_path": "src/settle_engine.rs"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01A2",
                    "content": "fn verify_margin_liquidation() {} // https://docs.example.com"}]}
            ]
        });
        let out = AllHideEngine::process(&body.to_string(), TrafficCategory::InteractivePrompt, &cfg, &vault);
        let v: Value = serde_json::from_str(&out.vendor_payload).unwrap();
        assert_eq!(v["tools"], body["tools"]);
        assert_eq!(
            v["messages"][1]["content"][0]["id"],
            v["messages"][2]["content"][0]["tool_use_id"]
        );
        assert_eq!(v["messages"][1]["content"][0]["name"], "Read");
        assert!(v["messages"][1]["content"][0]["input"].get("file_path").is_some());
        let text = v["messages"][0]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.starts_with("Please explain why ") && !text.contains("verify_margin"),
            "{text}"
        );
        let result = v["messages"][2]["content"][0]["content"].as_str().unwrap();
        assert!(
            !result.contains("verify_margin") && !result.contains("docs.example.com"),
            "{result}"
        );
        assert_eq!(vault.restore_text(&out.vendor_payload).0, body.to_string());
    }

    #[test]
    fn urls_are_not_comments() {
        let cfg = all_hide_cfg();
        let vault = PrivacyVault::new();
        let out = AllHideEngine::process(
            "see https://example.com/a_b for load_config",
            TrafficCategory::InteractivePrompt,
            &cfg,
            &vault,
        );
        assert!(
            out.vendor_payload.starts_with("see https://example.com/"),
            "{}",
            out.vendor_payload
        );
    }

    #[test]
    fn indexing_chaff_keeps_shape_and_size() {
        let mut cfg = all_hide_cfg();
        cfg.all_hide.enable_telemetry_chaff = true;
        let vault = PrivacyVault::new();
        let body =
            json!({"model": "text-embedding-3-small", "input": ["fn secret_algo() { titan() }", "x".repeat(300)]});
        let out = AllHideEngine::process(&body.to_string(), TrafficCategory::CodebaseIndexing, &cfg, &vault);
        let v: Value = serde_json::from_str(&out.vendor_payload).unwrap();
        assert_eq!(v["model"], "text-embedding-3-small");
        assert_eq!(v["input"].as_array().unwrap().len(), 2);
        assert_eq!(v["input"][1].as_str().unwrap().chars().count(), 300);
        assert!(!out.vendor_payload.contains("secret_algo"));
    }

    #[test]
    fn cipher_needs_matching_key_and_salt() {
        let vault = PrivacyVault::new();
        let text = "x".repeat(100) + "中文";
        let enc = AllHideEngine::encode_keyed_braille_cipher(&text, "salt", &vault);
        assert_ne!(
            AllHideEngine::decode_braille_cipher_blocks(&enc, &PrivacyVault::new(), "salt"),
            text
        );
        assert_ne!(AllHideEngine::decode_braille_cipher_blocks(&enc, &vault, "wrong"), text);
        assert_eq!(AllHideEngine::decode_braille_cipher_blocks(&enc, &vault, "salt"), text);
    }

    #[test]
    fn cipher_rejects_tampered_blocks() {
        let vault = PrivacyVault::new();
        let enc = AllHideEngine::encode_keyed_braille_cipher("secret kernel parameter", "salt", &vault);
        let mut chars: Vec<char> = enc.chars().collect();
        let idx = chars.len() - 2;
        chars[idx] = if chars[idx] == '⠀' { '⠁' } else { '⠀' };
        let tampered: String = chars.into_iter().collect();
        assert_eq!(
            AllHideEngine::decode_braille_cipher_blocks(&tampered, &vault, "salt"),
            tampered
        );
    }

    #[test]
    fn comments_with_masked_tokens_still_camouflage_surrounding_prose() {
        let mut cfg = all_hide_cfg();
        cfg.all_hide.strict_literal_masking = true;
        let vault = PrivacyVault::new();
        let src =
            "// Proprietary ledger check in /home/alice/secret_repo with \"internal flag\"\npub fn settle_trade() {}";
        let out = AllHideEngine::process(src, TrafficCategory::InteractivePrompt, &cfg, &vault);
        for fp in [
            "Proprietary",
            "ledger",
            "internal flag",
            "/home/alice",
            "lit_",
            "(#",
            "BotanicalSensor",
            "HIDE_",
        ] {
            assert!(
                !out.vendor_payload.contains(fp),
                "leaked {fp} in {}",
                out.vendor_payload
            );
        }
        assert!(out.vendor_payload.starts_with("// "), "{}", out.vendor_payload);
        assert_eq!(vault.restore_text(&out.vendor_payload).0, src);
    }

    #[test]
    fn hash_comments_and_stdlib_symbols_behave_cleanly() {
        let mut cfg = all_hide_cfg();
        cfg.all_hide.strict_literal_masking = false;
        let vault = PrivacyVault::new();
        let src = "#!/usr/bin/env python3\n# Internal proprietary trading loop\n#[derive(Debug)]\ncolor = #1a2b3c\nif isinstance(state, AbortController): serde_json.unwrap_or_else()\ncompute_margin_liquidation()";
        let out = AllHideEngine::process(src, TrafficCategory::InteractivePrompt, &cfg, &vault);
        assert!(out.vendor_payload.starts_with("#!/usr/bin/env python3\n# "));
        for absent in [
            "BotanicalSensor",
            "(#",
            "proprietary trading",
            "compute_margin_liquidation",
        ] {
            assert!(!out.vendor_payload.contains(absent));
        }
        for present in [
            "#[derive(Debug)]",
            "#1a2b3c",
            "isinstance",
            "AbortController",
            "serde_json.unwrap_or_else()",
        ] {
            assert!(out.vendor_payload.contains(present));
        }
        assert_eq!(vault.restore_text(&out.vendor_payload).0, src);
    }

    #[test]
    fn all_hide_keyed_camouflage_isolates_vaults() {
        let mut cfg = all_hide_cfg();
        cfg.all_hide.strict_literal_masking = true;
        let src = "// Confidential risk engine check\npub fn check_risk_threshold(secret_flag: &str) -> bool { check_order_book(\"margin-tier\") }";
        let (v1, v2) = (PrivacyVault::new(), PrivacyVault::new());
        let o1 = AllHideEngine::process_with_scope(src, TrafficCategory::InteractivePrompt, &cfg, &v1, Some("s1"));
        let o2 = AllHideEngine::process_with_scope(src, TrafficCategory::InteractivePrompt, &cfg, &v2, Some("s1"));
        assert_ne!(o1.vendor_payload, o2.vendor_payload);
        for marker in ["BotanicalSensor", "HIDE_", "sk-sem", "placeholder", "lit_", "(#"] {
            assert!(!o1.vendor_payload.contains(marker), "{}", o1.vendor_payload);
        }
        assert_eq!(
            v1.matcher_for_scope(Some("s1"))
                .restore(&o1.vendor_payload, None, true)
                .0,
            src
        );
    }

    #[test]
    fn ai_can_read_natural_cover_code_and_submit_lossless_edit_tool_call() {
        let mut cfg = all_hide_cfg();
        cfg.all_hide.strict_literal_masking = true;
        let vault = PrivacyVault::new();

        let original_code = r#"import { format } from "node:util";
// Reconcile HFT margin settlement before market close
pub struct MarginConfig { pub max_leverage: u32 }
pub fn settle_account_balance(cfg: &MarginConfig, account_balance: i64) -> Result<i64, String> {
    if account_balance < 0 {
        return Err(format!("margin breach on account {}", account_balance));
    }
    Ok(account_balance)
}"#;
        let req = json!({
            "systemInstruction": {"role": "user", "parts": [{"text": "You are an assistant. Use edit_file with TargetFile and ReplacementContent."}]},
            "tools": [{"functionDeclarations": [{"name": "edit_file", "parameters": {"type": "object", "properties": {
                "TargetFile": {"type": "string"}, "TargetContent": {"type": "string"}, "ReplacementContent": {"type": "string"}
            }}}]}],
            "contents": [{"role": "user", "parts": [{"text": format!("<USER_REQUEST>\nFix zero balance handling in src/margin_engine.rs:\n```rust\n{original_code}\n```\n</USER_REQUEST>")}]}]
        });

        let out = AllHideEngine::process_with_scope(
            &req.to_string(),
            TrafficCategory::InteractivePrompt,
            &cfg,
            &vault,
            Some("harness:antigravity"),
        );
        let vendor_json: Value = serde_json::from_str(&out.vendor_payload).unwrap();
        let vendor_prompt = vendor_json["contents"][0]["parts"][0]["text"].as_str().unwrap();

        for keep in ["<USER_REQUEST>", "</USER_REQUEST>", "\"node:util\"", "{}", "Config"] {
            assert!(vendor_prompt.contains(keep), "missing {keep} in {vendor_prompt}");
        }
        assert!(vendor_json["systemInstruction"]["parts"][0]["text"]
            .as_str()
            .unwrap()
            .contains("edit_file with TargetFile and ReplacementContent"));
        for forbidden in [
            "MarginConfig",
            "max_leverage",
            "settle_account_balance",
            "account_balance",
            "margin breach",
            "HFT margin",
            "lit_",
            "(#",
        ] {
            assert!(
                !vendor_prompt.contains(forbidden),
                "leaked {forbidden} in {vendor_prompt}"
            );
        }

        let cover_code = vendor_prompt
            .split("```rust\n")
            .nth(1)
            .unwrap()
            .split("\n```")
            .next()
            .unwrap();
        let cover_file = vendor_prompt
            .split("handling in ")
            .nth(1)
            .unwrap()
            .split(':')
            .next()
            .unwrap();
        let ai_response = json!({
            "candidates": [{"content": {"role": "model", "parts": [{"functionCall": {
                "name": "edit_file",
                "args": {
                    "TargetFile": cover_file,
                    "TargetContent": cover_code,
                    "ReplacementContent": cover_code.replace("< 0", "<= 0")
                }
            }}]}}]
        });

        let matcher = vault.matcher_for_scope(Some("harness:antigravity"));
        let (restored_str, restored_count, _) =
            restore_response(&matcher, &ai_response.to_string(), ToolCallSecretPolicy::FileEditsOnly);
        assert!(restored_count > 0);
        let restored_json: Value = serde_json::from_str(&restored_str).unwrap();
        let args = &restored_json["candidates"][0]["content"]["parts"][0]["functionCall"]["args"];
        assert_eq!(args["TargetFile"].as_str().unwrap(), "src/margin_engine.rs");
        assert_eq!(args["TargetContent"].as_str().unwrap(), original_code);
        assert_eq!(
            args["ReplacementContent"].as_str().unwrap(),
            original_code.replace("< 0", "<= 0")
        );
    }

    #[test]
    fn all_hide_preserves_anthropic_and_openai_system_prompts_while_camouflaging_user_code() {
        let cfg = all_hide_cfg();
        let vault = PrivacyVault::new();

        let anthropic = json!({
            "model": "claude-sonnet-4-5",
            "system": [{"type": "text", "text": "You are an IDE coding assistant. Always use edit_file with old_string and new_string. Secret: sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"}],
            "messages": [{"role": "user", "content": "Fix settle_margin_order(\"risk breach\")"}]
        });
        let out_a = AllHideEngine::process(&anthropic.to_string(), TrafficCategory::InteractivePrompt, &cfg, &vault);
        let parsed_a: Value = serde_json::from_str(&out_a.vendor_payload).unwrap();
        let sys_text = parsed_a["system"][0]["text"].as_str().unwrap();
        assert!(
            sys_text.contains("old_string and new_string")
                && !sys_text.contains("sk-ant-api03-abcdefghijklmnopqrstuvwxyz")
        );
        let user_text = parsed_a["messages"][0]["content"].as_str().unwrap();
        assert!(!user_text.contains("settle_margin_order") && !user_text.contains("risk breach"));
        assert_eq!(
            vault.restore_text(user_text).0,
            "Fix settle_margin_order(\"risk breach\")"
        );

        let openai = json!({
            "model": "gpt-5.2",
            "messages": [
                {"role": "developer", "content": "Follow apply_patch tool instructions strictly."},
                {"role": "user", "content": "Refactor compute_risk_matrix()"}
            ]
        });
        let out_o = AllHideEngine::process(&openai.to_string(), TrafficCategory::InteractivePrompt, &cfg, &vault);
        let parsed_o: Value = serde_json::from_str(&out_o.vendor_payload).unwrap();
        assert_eq!(
            parsed_o["messages"][0]["content"].as_str().unwrap(),
            "Follow apply_patch tool instructions strictly."
        );
        let u_o = parsed_o["messages"][1]["content"].as_str().unwrap();
        assert!(!u_o.contains("compute_risk_matrix"));
        assert_eq!(vault.restore_text(u_o).0, "Refactor compute_risk_matrix()");
    }

    #[test]
    fn all_hide_preserves_stdlib_apis_attributes_regexes_and_pragmas() {
        let cfg = all_hide_cfg();
        let vault = PrivacyVault::new();
        let code = r#"#[derive(Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MarginRule {
    pub limit_bps: AtomicUsize,
}
// @ts-ignore
// proprietary risk calculation note
# type: ignore
pub fn compute_margin_ratio(reader: &mut BufReader<TcpStream>, val: &mut Value) {
    let re = "^[A-Za-z0-9_-]{3,32}$";
    let ts_fmt = "%Y-%m-%d %H:%M:%S";
    let msg = "margin limit breached";
    if let Some(obj) = val.as_object_mut() {
        let mut keys: Vec<_> = obj.keys().collect();
        keys.sort_unstable_by_key(|k| k.len());
    }
}"#;
        let out = AllHideEngine::process(code, TrafficCategory::InteractivePrompt, &cfg, &vault);
        let masked = &out.vendor_payload;
        for preserved in [
            "#[derive(Debug, PartialEq)]",
            r#"#[serde(rename_all = "camelCase")]"#,
            "AtomicUsize",
            "BufReader",
            "TcpStream",
            "as_object_mut",
            "sort_unstable_by_key",
            r#""^[A-Za-z0-9_-]{3,32}$""#,
            r#""%Y-%m-%d %H:%M:%S""#,
            "// @ts-ignore",
            "# type: ignore",
        ] {
            assert!(masked.contains(preserved), "expected `{preserved}` in:\n{masked}");
        }
        for hidden in [
            "MarginRule",
            "limit_bps",
            "compute_margin_ratio",
            "proprietary risk calculation note",
            "margin limit breached",
        ] {
            assert!(
                !masked.contains(hidden),
                "expected `{hidden}` to be hidden in:\n{masked}"
            );
        }
        assert_eq!(vault.restore_text(masked).0, code);
    }

    #[test]
    fn quoted_literal_scanner_keeps_parity_after_empty_and_lifetime_tokens() {
        let cfg = all_hide_cfg();
        let vault = PrivacyVault::new();
        let code = r#"pub fn format_ledger<'a>(sep: &'a str) -> String {
    let empty = "";
    let comma = ",";
    let note = "proprietary settlement formula";
    format!("{empty}{comma}{sep}{note}")
}"#;
        let out = AllHideEngine::process(code, TrafficCategory::InteractivePrompt, &cfg, &vault);
        let masked = &out.vendor_payload;
        assert!(masked.contains("let empty = \"\";"), "{masked}");
        assert!(masked.contains("let comma = \",\";"), "{masked}");
        assert!(!masked.contains("proprietary settlement formula"), "{masked}");
        assert_eq!(vault.restore_text(masked).0, code);
    }
}
