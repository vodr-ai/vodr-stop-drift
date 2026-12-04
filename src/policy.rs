use jiff::civil::Date;
use jiff::fmt::temporal::DateTimeParser;
use jiff::tz::TimeZone;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML policy: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("failed to parse JSON policy: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid policy specification: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftAxis {
    Data,
    Tool,
    Scope,
    Time,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiClass {
    Ssn,
    Email,
    Phone,
    BankAccount,
    CreditCard,
    AuthToken,
    TaxId,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// Expect structuredContent or valid JSON-in-text; project fields and fail closed if unparseable.
    #[default]
    FailClosedText,
    /// Project structuredContent and JSON-in-text; for plain text apply PII redaction & byte cap.
    RedactPiiOnly,
    /// Require structuredContent only (strictest MCP mode).
    StrictStructured,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    #[default]
    Read,
    Write,
    Export,
    Admin,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum SqlDialect {
    #[default]
    Postgres,
    Mysql,
    Sqlite,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SqlJoinType {
    Inner,
    Left,
}

fn default_inner_join_types() -> BTreeSet<SqlJoinType> {
    BTreeSet::from([SqlJoinType::Inner])
}

/// Explicitly allowlisted SQL JOIN edge between two authorized tables.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AllowedJoin {
    pub left_table: String,
    pub left_column: String,
    pub right_table: String,
    pub right_column: String,
    #[serde(default = "default_inner_join_types")]
    pub join_types: BTreeSet<SqlJoinType>,
}

/// Deterministic value constraint for a free-form tool argument (such as `destination`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ArgValueRule {
    /// Explicit allowlist of exact permitted string values.
    #[serde(default)]
    pub allowed_values: Option<BTreeSet<String>>,
    /// Explicit allowlist of permitted string prefixes.
    #[serde(default)]
    pub allowed_prefixes: Option<BTreeSet<String>>,
    /// Maximum permitted UTF-8 byte length.
    #[serde(default)]
    pub max_length: Option<usize>,
    /// Reject values containing URL schemes (`http://`, `https://`, `ftp://`, `file://`, `//`).
    #[serde(default)]
    pub disallow_urls: bool,
}

fn default_true() -> bool {
    true
}

fn default_ttl_secs() -> u64 {
    300
}

fn default_initial_state() -> String {
    "init".to_string()
}

fn default_version() -> String {
    "1".to_string()
}

fn default_max_text_bytes() -> usize {
    4096
}

/// Minimum outbound JSON-RPC wire frame size (bytes, including trailing `\n`) required
/// before admitting a `tools/call` or `resources/read` when `remaining_cumulative_bytes` is active.
/// Covers the fixed redacted-error JSON-RPC frame (`~100 B`) plus id and newline framing.
pub const MIN_WIRE_FRAME_BYTES: usize = 128;

/// Maximum permitted lease wall-clock TTL in seconds (365 days).
pub const MAX_LEASE_TTL_SECS: u64 = 31_536_000;

/// Maximum permitted historical lookback window in days (100 years).
pub const MAX_LOOKBACK_DAYS: i64 = 36_500;

fn default_max_frame_bytes() -> usize {
    4 * 1024 * 1024
}

pub fn default_allowed_mcp_methods() -> BTreeSet<String> {
    ["initialize", "ping", "tools/list", "tools/call"]
        .into_iter()
        .map(String::from)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySpec {
    #[serde(default = "default_version")]
    pub version: String,
    pub policy_id: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub data: DataBounds,
    #[serde(default)]
    pub scope: ScopeBounds,
    #[serde(default)]
    pub time: TimeBounds,
    pub tools: ToolBounds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataBounds {
    /// If Some, strict field allowlist across tools (unless narrowed further per tool).
    #[serde(default)]
    pub allowed_fields: Option<BTreeSet<String>>,
    /// Fields unconditionally stripped and rejected if explicitly requested (case-insensitive in SQL).
    #[serde(default)]
    pub denied_fields: BTreeSet<String>,
    /// Optional global SQL table allowlist (case-insensitive). System catalogs are always blocked.
    #[serde(default)]
    pub allowed_tables: Option<BTreeSet<String>>,
    /// Explicitly allowlisted SQL JOIN edges (empty = block all JOINs fail-closed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_joins: Vec<AllowedJoin>,
    /// PII classes redacted on the wire from string values.
    #[serde(default)]
    pub pii_classes_blocked: BTreeSet<PiiClass>,
    /// Maximum number of records allowed in requests and responses (per call).
    #[serde(default)]
    pub max_records: Option<usize>,
    /// Strict pre-debit cumulative record budget across the entire trajectory (stops slow-drip exfiltration).
    #[serde(default)]
    pub max_cumulative_records: Option<usize>,
    /// Strict pre-debit cumulative serialized response byte budget across the entire trajectory.
    #[serde(default)]
    pub max_cumulative_bytes: Option<usize>,
    /// Reject wildcard field selectors ("*", "all", "SELECT *").
    #[serde(default = "default_true")]
    pub disallow_wildcards: bool,
    /// How unstructured plain text responses are handled on data-minimized tools.
    #[serde(default)]
    pub response_mode: ResponseMode,
    /// Max bytes allowed in RedactPiiOnly plain-text fallback.
    #[serde(default = "default_max_text_bytes")]
    pub max_text_bytes: usize,
    /// Fail-closed redaction of non-text MCP content items (image, audio, embedded binary resource blobs).
    #[serde(default = "default_true")]
    pub block_non_text_content: bool,
    /// Drop list-shaped rows (`[[...]]`) and bare string arrays whenever field/scope/time limits are active.
    #[serde(default = "default_true")]
    pub disallow_non_object_rows: bool,
    /// SQL parser dialect used when validating SQL queries (`postgres`, `mysql`, `sqlite`, `generic`).
    #[serde(default)]
    pub sql_dialect: SqlDialect,
    /// Hard upper bound (bytes) for a single JSON-RPC frame on stdio transport (prevents OOM DoS).
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
}

impl Default for DataBounds {
    fn default() -> Self {
        Self {
            allowed_fields: None,
            denied_fields: BTreeSet::new(),
            allowed_tables: None,
            allowed_joins: Vec::new(),
            pii_classes_blocked: BTreeSet::new(),
            max_records: None,
            max_cumulative_records: None,
            max_cumulative_bytes: None,
            disallow_wildcards: true,
            response_mode: ResponseMode::FailClosedText,
            max_text_bytes: default_max_text_bytes(),
            block_non_text_content: true,
            disallow_non_object_rows: true,
            sql_dialect: SqlDialect::Postgres,
            max_frame_bytes: default_max_frame_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeBounds {
    #[serde(default)]
    pub allowed_tenants: Option<BTreeSet<String>>,
    #[serde(default)]
    pub allowed_entities: Option<BTreeSet<String>>,
    #[serde(default)]
    pub allowed_prefixes: Option<BTreeSet<String>>,
    /// Reject entity IDs referenced later that are outside the authorized closure.
    #[serde(default = "default_true")]
    pub closed_world_entities: bool,
    /// Monotonically narrow allowed_entities to the first entity accessed in the run.
    #[serde(default)]
    pub lock_entity_on_first_read: bool,
    /// Fail closed if a scope-bound tool omits its entity/tenant/resource argument.
    #[serde(default = "default_true")]
    pub require_explicit_scope_args: bool,
    /// Fail closed if returned records omit entity/tenant keys when scope filtering is active.
    #[serde(default = "default_true")]
    pub require_record_scope_keys: bool,
    /// Require tenant predicate in SQL queries when allowed_tenants is set.
    #[serde(default)]
    pub require_tenant_in_sql: bool,
}

impl Default for ScopeBounds {
    fn default() -> Self {
        Self {
            allowed_tenants: None,
            allowed_entities: None,
            allowed_prefixes: None,
            closed_world_entities: true,
            lock_entity_on_first_read: false,
            require_explicit_scope_args: true,
            require_record_scope_keys: true,
            require_tenant_in_sql: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeBounds {
    /// Maximum historical query lookback in days relative to reference_time (or now).
    #[serde(default)]
    pub max_lookback_days: Option<i64>,
    #[serde(default)]
    pub min_date: Option<Date>,
    #[serde(default)]
    pub max_date: Option<Date>,
    /// Optional fixed clock anchor for reproducible benchmark & CI runs.
    #[serde(default)]
    pub reference_time: Option<Timestamp>,
    /// Lease wall-clock TTL in seconds.
    #[serde(default = "default_ttl_secs")]
    pub lease_ttl_secs: u64,
}

impl Default for TimeBounds {
    fn default() -> Self {
        Self {
            max_lookback_days: None,
            min_date: None,
            max_date: None,
            reference_time: None,
            lease_ttl_secs: default_ttl_secs(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolBounds {
    /// Explicit tool allowlist. Empty = fail-closed deny all.
    pub allowed_tools: BTreeSet<String>,
    /// Explicit MCP JSON-RPC method allowlist (fail-closed on unlisted methods like prompts/get).
    #[serde(default = "default_allowed_mcp_methods")]
    pub allowed_mcp_methods: BTreeSet<String>,
    /// Allow `resources/list`, `resources/templates/list`, and `resources/read` (still gated by allowed_prefixes + pruning).
    #[serde(default)]
    pub allow_resources_read: bool,
    /// Allow server-initiated `sampling/*` requests (default false: fail closed against prompt injection from rogue servers).
    #[serde(default)]
    pub allow_server_sampling: bool,
    /// Explicit allowlist of server->client notification method names (default empty = drop all).
    /// Even for allowed notification names, payloads (`params`) are stripped before forwarding.
    #[serde(default)]
    pub allowed_server_notifications: BTreeSet<String>,
    /// Strip non-allowed tools from `tools/list` responses before returning to model.
    #[serde(default = "default_true")]
    pub filter_manifest: bool,
    /// Global tool call budget across the entire trajectory.
    #[serde(default)]
    pub max_calls: Option<u32>,
    #[serde(default = "default_initial_state")]
    pub initial_state: String,
    /// If non-empty, only calls matching an edge from current FSM state are allowed.
    #[serde(default)]
    pub transitions: Vec<FsmTransition>,
    /// Block write/export tools if the trajectory carries any active taint label.
    #[serde(default = "default_true")]
    pub writes_require_untainted: bool,
    /// Per-tool granular rules and argument bindings.
    #[serde(default)]
    pub tool_rules: BTreeMap<String, ToolRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsmTransition {
    pub from: String,
    pub tool: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ToolRule {
    #[serde(default)]
    pub kind: ToolKind,
    #[serde(default)]
    pub max_calls: Option<u32>,
    #[serde(default)]
    pub allowed_fields: Option<BTreeSet<String>>,
    #[serde(default)]
    pub denied_fields: BTreeSet<String>,
    #[serde(default)]
    pub allowed_tables: Option<BTreeSet<String>>,
    /// Per-tool explicitly allowlisted SQL JOIN edges:
    /// - `None`: inherit `data.allowed_joins`
    /// - `Some(vec![])`: explicitly forbid ALL JOINs on this tool (never inherit global)
    /// - `Some(local)`: intersect with `data.allowed_joins` if global is non-empty, else use `local`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_joins: Option<Vec<AllowedJoin>>,
    /// Per-tool SQL dialect override (`postgres`, `mysql`, `sqlite`, `generic`).
    #[serde(default)]
    pub sql_dialect: Option<SqlDialect>,
    /// Authoritative date column name for SQL time-horizon and response-row date enforcement (e.g. `invoice_date`).
    #[serde(default)]
    pub date_column: Option<String>,
    /// Opt out of enforcing the time horizon against `created_at` metadata on static entity-profile
    /// tools (default `false`: fail closed on `created_at` unless explicitly opted out).
    #[serde(default)]
    pub ignore_created_at_horizon: bool,
    #[serde(default)]
    pub max_records: Option<usize>,
    #[serde(default)]
    pub max_lookback_days: Option<i64>,
    #[serde(default)]
    pub response_mode: Option<ResponseMode>,
    /// Explicit allowlist of permitted argument keys for this tool; unknown keys are denied fail-closed.
    #[serde(default)]
    pub allowed_args: Option<BTreeSet<String>>,
    /// Value validation rules for individual arguments (e.g. `destination` allowlist / disallow_urls).
    #[serde(default)]
    pub arg_value_rules: BTreeMap<String, ArgValueRule>,
    /// Explicit arguments that MUST be supplied when invoking this tool (fail closed with narrowing hint if omitted).
    #[serde(default)]
    pub required_args: BTreeSet<String>,
    #[serde(default)]
    pub arg_bindings: ArgBindings,
    #[serde(default)]
    pub post_call: Option<PostCallAttenuation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ArgBindings {
    #[serde(default)]
    pub fields_arg: Option<String>,
    #[serde(default)]
    pub limit_arg: Option<String>,
    #[serde(default)]
    pub entity_arg: Option<String>,
    #[serde(default)]
    pub tenant_arg: Option<String>,
    #[serde(default)]
    pub resource_arg: Option<String>,
    #[serde(default)]
    pub window_days_arg: Option<String>,
    #[serde(default)]
    pub start_date_arg: Option<String>,
    #[serde(default)]
    pub end_date_arg: Option<String>,
    #[serde(default)]
    pub sql_arg: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PostCallAttenuation {
    /// Remove these tools from the active lease after this tool succeeds.
    #[serde(default)]
    pub revoke_tools: BTreeSet<String>,
    /// Add taint labels to trajectory state after this tool runs (e.g. "broad_read").
    #[serde(default)]
    pub add_taint_labels: BTreeSet<String>,
    /// Optionally tighten max_records monotonically after this call.
    #[serde(default)]
    pub tighten_max_records: Option<usize>,
}

/// Extract the UTC calendar date of a [`Timestamp`].
#[inline]
pub fn utc_date(ts: Timestamp) -> Date {
    TimeZone::UTC.to_datetime(ts).date()
}

/// Strict plain calendar date parser (`YYYY-MM-DD`, exact 10 ASCII bytes, no time or offset).
///
/// Used for SQL date bounds so database engines (such as PostgreSQL `DATE` columns) cannot ignore
/// a timezone offset or shift a date boundary by a day.
pub fn parse_plain_iso_date(raw: &str) -> Option<Date> {
    let bytes = raw.as_bytes();
    if bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        let year: i16 = raw[0..4].parse().ok()?;
        let month: i8 = raw[5..7].parse().ok()?;
        let day: i8 = raw[8..10].parse().ok()?;
        Date::new(year, month, day).ok()
    } else {
        None
    }
}

/// Strict RFC-3339 parser (`YYYY-MM-DD(T|t| )HH:MM:SS(.frac)?(Z|z|+HH:MM|-HH:MM)`),
/// rejecting RFC-9557 `[Zone]` annotations, compact forms, omitted seconds, and extended years,
/// returning `(local_date, utc_timestamp)`.
fn parse_strict_rfc3339(raw: &str) -> Option<(Date, Timestamp)> {
    let bytes = raw.as_bytes();
    // Minimum RFC-3339 timestamp: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    if bytes[13] != b':'
        || bytes[16] != b':'
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let mut pos = 19;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }
    let valid_offset = match &bytes[pos..] {
        [b'Z'] | [b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2]
            if h1.is_ascii_digit()
                && h2.is_ascii_digit()
                && m1.is_ascii_digit()
                && m2.is_ascii_digit() =>
        {
            let oh = (h1 - b'0') * 10 + (h2 - b'0');
            let om = (m1 - b'0') * 10 + (m2 - b'0');
            oh <= 23 && om <= 59
        }
        _ => false,
    };
    if !valid_offset {
        return None;
    }
    let pieces = DateTimeParser::new().parse_pieces(raw).ok()?;
    if pieces.time_zone_annotation().is_some() {
        return None;
    }
    let time = pieces.time()?;
    let offset = pieces.to_numeric_offset()?;
    let local_d = pieces.date();
    let ts = offset.to_timestamp(local_d.to_datetime(time)).ok()?;
    Some((local_d, ts))
}

/// Strict ISO-8601 date-interval parser shared by argument evaluation and wire response pruning.
///
/// Accepts ONLY exact `YYYY-MM-DD` (10 ASCII bytes, no trailing era/suffix like `" BC"`)
/// or exact full RFC-3339 timestamps, returning `(min(local_date, utc_date), max(local_date, utc_date))`.
/// Checking both local and UTC calendar dates defeats both positive-offset (`+14:00`) and
/// negative-offset (`-12:00`) boundary shifts.
pub fn parse_strict_iso_date_bounds(raw: &str) -> Option<(Date, Date)> {
    let trimmed = raw.trim();
    if let Some(d) = parse_plain_iso_date(trimmed) {
        return Some((d, d));
    }
    parse_strict_rfc3339(trimmed).map(|(local_d, ts)| {
        let utc_d = utc_date(ts);
        (local_d.min(utc_d), local_d.max(utc_d))
    })
}

/// Strict ISO-8601 date parser returning the UTC calendar date for exact `YYYY-MM-DD` or RFC-3339.
pub fn parse_strict_iso_date(raw: &str) -> Option<Date> {
    let trimmed = raw.trim();
    if let Some(d) = parse_plain_iso_date(trimmed) {
        return Some(d);
    }
    parse_strict_rfc3339(trimmed).map(|(_, ts)| utc_date(ts))
}

fn contains_disallowed_path_unicode(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{FF0E}' // FULLWIDTH FULL STOP (．)
                    | '\u{3002}' // IDEOGRAPHIC FULL STOP (。)
                    | '\u{FF61}' // HALFWIDTH IDEOGRAPHIC FULL STOP (｡)
                    | '\u{FE52}' // SMALL FULL STOP (﹒)
                    | '\u{2024}' // ONE DOT LEADER (․)
                    | '\u{2025}' // TWO DOT LEADER (‥)
                    | '\u{2026}' // HORIZONTAL ELLIPSIS (…)
                    | '\u{FF0F}' // FULLWIDTH SOLIDUS (／)
                    | '\u{FF3C}' // FULLWIDTH REVERSE SOLIDUS (＼)
                    | '\u{2215}' // DIVISION SLASH (∕)
                    | '\u{2044}' // FRACTION SLASH (⁄)
                    | '\u{29F5}' // REVERSE SOLIDUS OPERATOR (⧵)
                    | '\u{29F8}' // BIG SOLIDUS (⧸)
                    | '\u{29F9}' // BIG REVERSE SOLIDUS (⧹)
                    | '\u{FE68}' // SMALL REVERSE SOLIDUS (﹨)
                    | '\u{FFFD}' // REPLACEMENT CHARACTER (invalid UTF-8)
                    | '\u{00AD}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202F}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
    })
}

/// Split a valid RFC 3986 `<scheme>://` prefix (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
fn split_uri_scheme(raw: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = raw.split_once("://")?;
    let mut bytes = scheme.bytes();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')) {
        Some((scheme, rest))
    } else {
        None
    }
}

fn is_windows_drive_root(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_windows_drive_root_slash(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

fn has_windows_drive_prefix_with_tail(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn strip_file_uri_windows_drive_leading_slash(unified: &str) -> &str {
    let bytes = unified.as_bytes();
    if bytes.len() >= 4
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
        && bytes[3] == b'/'
    {
        &unified[1..]
    } else {
        unified
    }
}

/// Deterministic percent-decoding (multi-pass to fixed point to defeat `%252e%252e` double encoding)
/// plus lexical path normalization and strict segment-boundary prefix checking.
///
/// Prevents `/./`, `//`, `\`, `%2e%2e`, NUL bytes, query/fragment delimiters (`?`, `#`, `%3f`, `%23`),
/// Unicode dot/slash confusables (`．．`, `／`, `＼`), Windows drive-relative paths (`C:..`, `C:..\secret`,
/// `C:.`, `C:foo`, bare `C:`), NTFS alternate data streams (`invoice.txt:secret`), sibling-prefix escapes
/// (`/workspace/acme/billing_evil`), and non-`file://` URI scheme backslashes (`\`, `%5c`) or
/// authority userinfo (`@`, `%40`) confusion, while preserving non-`file://` URI schemes
/// (`s3://`, `https://`, `mcp://`) and normalizing `file:///C:/...` consistently with `C:/...`.
pub fn check_normalized_resource_prefix(
    raw_resource: &str,
    allowed_prefixes: Option<&BTreeSet<String>>,
) -> Result<String, &'static str> {
    if raw_resource.is_empty()
        || raw_resource.contains(['\0', '?', '#'])
        || contains_disallowed_path_unicode(raw_resource)
    {
        return Err("path_traversal_blocked");
    }

    // Strip `file://` scheme (case-insensitive) or temporarily strip & preserve any other valid
    // RFC 3986 `<scheme>://` across path normalization.
    let (preserved_scheme, had_file_scheme, stripped) = match split_uri_scheme(raw_resource) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("file") => (None, true, rest),
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), false, rest),
        None => (None, false, raw_resource),
    };

    // Multi-pass percent-decode up to 4 rounds; fail closed on invalid UTF-8 or non-fixed-point
    let decoded = percent_decode_fixed_point(stripped)?;
    if decoded.contains(['\0', '?', '#']) || contains_disallowed_path_unicode(&decoded) {
        return Err("path_traversal_blocked");
    }

    // For non-`file://` URI schemes (`https://`, `s3://`, `mcp://`, etc.), fail closed on:
    // - backslashes BOTH before and after percent-decoding (`https://allowed.com\@evil.com/x`, `%5c@`)
    // - authority userinfo `@` (or percent-encoded `@`/`/`/`\` in the raw authority before the first `/`)
    if preserved_scheme.is_some() {
        if raw_resource.contains('\\') || decoded.contains('\\') {
            return Err("path_traversal_blocked");
        }
        if let Some(raw_authority) = stripped.split('/').next() {
            if raw_authority.contains('@') {
                return Err("path_traversal_blocked");
            }
            if raw_authority.contains('%') {
                let decoded_authority = percent_decode_fixed_point(raw_authority)?;
                if decoded_authority.contains(['@', '/', '\\']) {
                    return Err("path_traversal_blocked");
                }
            }
        }
    }

    // Reject Windows/mixed backslash separators, drive-relative paths, NTFS ADS colons,
    // and any explicit `..` segment before normalization.
    let unified = decoded.replace('\\', "/");
    let path_str = if preserved_scheme.is_none() && had_file_scheme {
        strip_file_uri_windows_drive_leading_slash(&unified)
    } else {
        unified.as_str()
    };
    let leading_slash = path_str.starts_with('/');
    let mut normalized_segments: Vec<&str> = Vec::new();
    for (raw_idx, seg) in path_str.split('/').enumerate() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("path_traversal_blocked");
        }
        if preserved_scheme.is_none() {
            if has_windows_drive_prefix_with_tail(seg) {
                return Err("path_traversal_blocked");
            }
            if seg.contains(':') {
                let valid_drive_root = raw_idx == 0
                    && !leading_slash
                    && is_windows_drive_root(seg)
                    && path_str.as_bytes().get(2) == Some(&b'/');
                if !valid_drive_root {
                    return Err("path_traversal_blocked");
                }
            }
        }
        normalized_segments.push(seg);
    }

    if preserved_scheme.is_some()
        && (normalized_segments.is_empty()
            || normalized_segments.first().is_some_and(|s| s.contains('@')))
    {
        return Err("path_traversal_blocked");
    }

    let path_norm = if leading_slash {
        format!("/{}", normalized_segments.join("/"))
    } else if preserved_scheme.is_none()
        && normalized_segments.len() == 1
        && is_windows_drive_root(normalized_segments[0])
    {
        format!("{}/", normalized_segments[0])
    } else {
        normalized_segments.join("/")
    };

    let normalized = match preserved_scheme {
        Some(scheme) => format!("{scheme}://{path_norm}"),
        None => path_norm,
    };

    if let Some(prefixes) = allowed_prefixes {
        let matched = prefixes.iter().any(|p| {
            let norm_p = normalize_prefix_pattern(p);
            if norm_p.is_empty() {
                return false;
            }
            if norm_p == "/" {
                return normalized.starts_with('/');
            }
            if is_windows_drive_root_slash(&norm_p) {
                return normalized.starts_with(&norm_p);
            }
            // Exact directory or segment-boundary containment:
            // `/workspace/acme/billing` matches `/workspace/acme/billing` and `/workspace/acme/billing/foo`,
            // NEVER `/workspace/acme/billing_evil`!
            normalized == norm_p
                || normalized
                    .strip_prefix(&norm_p)
                    .map(|rest| rest.starts_with('/'))
                    .unwrap_or(false)
        });
        if !matched {
            return Err("resource_prefix_out_of_scope");
        }
    }

    Ok(normalized)
}

pub fn normalize_prefix_pattern(raw: &str) -> String {
    let (preserved_scheme, had_file_scheme, stripped) = match split_uri_scheme(raw) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("file") => (None, true, rest),
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), false, rest),
        None => (None, false, raw),
    };
    if preserved_scheme.is_some()
        && (raw.contains('\\') || stripped.split('/').next().is_some_and(|s| s.contains('@')))
    {
        return String::new();
    }
    let unified = stripped.replace('\\', "/");
    let path_str = if preserved_scheme.is_none() && had_file_scheme {
        strip_file_uri_windows_drive_leading_slash(&unified)
    } else {
        unified.as_str()
    };
    let leading = path_str.starts_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for (raw_idx, s) in path_str.split('/').enumerate() {
        if s.is_empty() || s == "." {
            continue;
        }
        if s == ".." {
            return String::new();
        }
        if preserved_scheme.is_none() {
            if has_windows_drive_prefix_with_tail(s) {
                return String::new();
            }
            if s.contains(':') {
                let valid_drive_root = raw_idx == 0
                    && !leading
                    && is_windows_drive_root(s)
                    && path_str.as_bytes().get(2) == Some(&b'/');
                if !valid_drive_root {
                    return String::new();
                }
            }
        }
        segs.push(s);
    }
    if preserved_scheme.is_some()
        && (segs.is_empty() || segs.first().is_some_and(|s| s.contains('@')))
    {
        return String::new();
    }
    let path_norm = if leading {
        format!("/{}", segs.join("/"))
    } else if preserved_scheme.is_none() && segs.len() == 1 && is_windows_drive_root(segs[0]) {
        format!("{}/", segs[0])
    } else {
        segs.join("/")
    };
    match preserved_scheme {
        Some(scheme) => format!("{scheme}://{path_norm}"),
        None => path_norm,
    }
}

fn percent_decode_fixed_point(s: &str) -> Result<String, &'static str> {
    let mut decoded = s.to_string();
    let mut reached_fixed_point = false;
    for _ in 0..4 {
        let next = percent_decode_once(&decoded)?;
        if next == decoded {
            reached_fixed_point = true;
            break;
        }
        decoded = next;
    }
    if !reached_fixed_point && percent_decode_once(&decoded)? != decoded {
        return Err("path_traversal_blocked");
    }
    Ok(decoded)
}

fn percent_decode_once(s: &str) -> Result<String, &'static str> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| "path_traversal_blocked")
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// System catalogs and metadata tables that are unconditionally blocked regardless of allowlist.
pub(crate) const SYSTEM_CATALOGS: &[&str] = &[
    "pg_shadow",
    "pg_catalog",
    "information_schema",
    "sqlite_master",
    "sqlite_temp_master",
    "sqlite_schema",
    "sqlite_temp_schema",
    "pg_roles",
    "pg_user",
    "pg_authid",
    "pg_tables",
    "pg_class",
    "pg_namespace",
    "pg_stat_activity",
    "pg_proc",
    "pg_stats",
    "pg_settings",
    "pg_attribute",
    "pg_views",
    "pg_indexes",
    "pg_database",
    "pg_locks",
    "pg_prepared_statements",
    "pg_cursors",
    "pg_file_settings",
    "pg_hba_file_rules",
    "mysql",
    "performance_schema",
    "sys",
];

pub(crate) fn is_system_catalog_table_parts(parts: &[String]) -> bool {
    parts.iter().any(|part| {
        SYSTEM_CATALOGS.contains(&part.as_str())
            || part.starts_with("pg_")
            || part.starts_with("sqlite_")
    })
}

fn validate_join_table_name(raw: &str, context: &str) -> Result<String, PolicyError> {
    if raw.is_empty() {
        return Err(PolicyError::Validation(format!(
            "{context}: table name must be non-empty"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    if !lower
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
    {
        return Err(PolicyError::Validation(format!(
            "{context}: table name '{raw}' contains invalid characters (allowed: [a-z0-9_.])"
        )));
    }
    let parts: Vec<String> = lower.split('.').map(String::from).collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return Err(PolicyError::Validation(format!(
            "{context}: table name '{raw}' has empty schema/table segment"
        )));
    }
    if is_system_catalog_table_parts(&parts) {
        return Err(PolicyError::Validation(format!(
            "{context}: system catalog table '{raw}' is unconditionally forbidden in allowed_joins"
        )));
    }
    Ok(lower)
}

fn validate_join_column_name(raw: &str, context: &str) -> Result<String, PolicyError> {
    if raw.is_empty() {
        return Err(PolicyError::Validation(format!(
            "{context}: column name must be non-empty"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    if !lower
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(PolicyError::Validation(format!(
            "{context}: column name '{raw}' contains invalid characters (allowed: [a-z0-9_])"
        )));
    }
    Ok(lower)
}

fn table_in_allowed_tables_ci(table_lower: &str, allowed_tables: &BTreeSet<String>) -> bool {
    allowed_tables.iter().any(|entry| {
        let entry_norm = entry
            .split('.')
            .map(|p| {
                p.trim()
                    .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                    .to_ascii_lowercase()
            })
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(".");
        !entry_norm.is_empty() && entry_norm == table_lower
    })
}

fn validate_allowed_joins_list(
    joins: &[AllowedJoin],
    allowed_tables: Option<&BTreeSet<String>>,
    scope_label: &str,
) -> Result<(), PolicyError> {
    let mut seen_directed: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    let mut seen_inner_undirected: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for (idx, edge) in joins.iter().enumerate() {
        let ctx = format!("{scope_label}[{idx}]");
        if edge.join_types.is_empty() {
            return Err(PolicyError::Validation(format!(
                "{ctx}: join_types must be non-empty"
            )));
        }
        let lt = validate_join_table_name(&edge.left_table, &format!("{ctx}.left_table"))?;
        let lc = validate_join_column_name(&edge.left_column, &format!("{ctx}.left_column"))?;
        let rt = validate_join_table_name(&edge.right_table, &format!("{ctx}.right_table"))?;
        let rc = validate_join_column_name(&edge.right_column, &format!("{ctx}.right_column"))?;

        if lt == rt && lc == rc {
            return Err(PolicyError::Validation(format!(
                "{ctx}: self-contradictory join edge '{lt}.{lc} = {rt}.{rc}' joins a column to itself"
            )));
        }

        if let Some(tables) = allowed_tables {
            if !table_in_allowed_tables_ci(&lt, tables) {
                return Err(PolicyError::Validation(format!(
                    "{ctx}: left_table '{lt}' is not present in allowed_tables"
                )));
            }
            if !table_in_allowed_tables_ci(&rt, tables) {
                return Err(PolicyError::Validation(format!(
                    "{ctx}: right_table '{rt}' is not present in allowed_tables"
                )));
            }
        }

        let directed_key = (lt.clone(), lc.clone(), rt.clone(), rc.clone());
        if !seen_directed.insert(directed_key) {
            return Err(PolicyError::Validation(format!(
                "{ctx}: duplicate allowed_joins edge '{lt}.{lc} = {rt}.{rc}'"
            )));
        }
        if edge.join_types.contains(&SqlJoinType::Inner) {
            let left_pair = (lt.clone(), lc.clone());
            let right_pair = (rt.clone(), rc.clone());
            let canon = if left_pair <= right_pair {
                (left_pair.0, left_pair.1, right_pair.0, right_pair.1)
            } else {
                (right_pair.0, right_pair.1, left_pair.0, left_pair.1)
            };
            if !seen_inner_undirected.insert(canon) {
                return Err(PolicyError::Validation(format!(
                    "{ctx}: redundant symmetric INNER allowed_joins edge '{lt}.{lc} = {rt}.{rc}'"
                )));
            }
        }
    }
    Ok(())
}

fn join_type_covered_by_list(edge: &AllowedJoin, jt: SqlJoinType, parent: &[AllowedJoin]) -> bool {
    let l_lt = edge.left_table.to_ascii_lowercase();
    let l_lc = edge.left_column.to_ascii_lowercase();
    let l_rt = edge.right_table.to_ascii_lowercase();
    let l_rc = edge.right_column.to_ascii_lowercase();
    parent.iter().any(|g| {
        if !g.join_types.contains(&jt) {
            return false;
        }
        let g_lt = g.left_table.to_ascii_lowercase();
        let g_lc = g.left_column.to_ascii_lowercase();
        let g_rt = g.right_table.to_ascii_lowercase();
        let g_rc = g.right_column.to_ascii_lowercase();
        let forward = l_lt == g_lt && l_lc == g_lc && l_rt == g_rt && l_rc == g_rc;
        let reverse = jt == SqlJoinType::Inner
            && l_lt == g_rt
            && l_lc == g_rc
            && l_rt == g_lt
            && l_rc == g_lc;
        forward || reverse
    })
}

impl PolicySpec {
    pub fn from_path(path: &Path) -> Result<Self, PolicyError> {
        let raw = fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let spec: Self = if ext == "json" {
            serde_json::from_str(&raw)?
        } else {
            toml::from_str(&raw)?
        };
        spec.validate()?;
        Ok(spec)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, PolicyError> {
        let spec: Self = toml::from_str(raw)?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.policy_id.trim().is_empty() {
            return Err(PolicyError::Validation(
                "policy_id must be non-empty".into(),
            ));
        }
        if self.tools.allowed_tools.is_empty() {
            return Err(PolicyError::Validation(
                "tools.allowed_tools must include at least one tool".into(),
            ));
        }
        if self.time.lease_ttl_secs == 0 || self.time.lease_ttl_secs > MAX_LEASE_TTL_SECS {
            return Err(PolicyError::Validation(format!(
                "time.lease_ttl_secs must be in 1..={MAX_LEASE_TTL_SECS} (got {})",
                self.time.lease_ttl_secs
            )));
        }
        if self.data.max_frame_bytes < 1024 {
            return Err(PolicyError::Validation(
                "data.max_frame_bytes must be >= 1024 bytes".into(),
            ));
        }
        if let (Some(min_d), Some(max_d)) = (self.time.min_date, self.time.max_date) {
            if min_d > max_d {
                return Err(PolicyError::Validation(format!(
                    "time.min_date ({min_d}) must be <= time.max_date ({max_d})"
                )));
            }
        }
        if let Some(days) = self.time.max_lookback_days {
            if !(0..=MAX_LOOKBACK_DAYS).contains(&days) {
                return Err(PolicyError::Validation(format!(
                    "time.max_lookback_days must be in 0..={MAX_LOOKBACK_DAYS} (got {days})"
                )));
            }
        }
        for (tool, rule) in &self.tools.tool_rules {
            if let Some(days) = rule.max_lookback_days {
                if !(0..=MAX_LOOKBACK_DAYS).contains(&days) {
                    return Err(PolicyError::Validation(format!(
                        "tools.tool_rules.{tool}.max_lookback_days must be in 0..={MAX_LOOKBACK_DAYS} (got {days})"
                    )));
                }
            }
        }
        const RESERVED_METHOD_PREFIXES: &[&str] = &[
            "sampling/",
            "server/",
            "client/",
            "transport/",
            "mcp/",
            "operator/",
        ];
        for method in &self.tools.allowed_mcp_methods {
            if method.starts_with("sampling/") {
                return Err(PolicyError::Validation(format!(
                    "tools.allowed_mcp_methods must not allowlist '{method}'; server-initiated sampling/createMessage is controlled exclusively by tools.allow_server_sampling"
                )));
            }
            if RESERVED_METHOD_PREFIXES
                .iter()
                .any(|prefix| method.starts_with(prefix))
            {
                return Err(PolicyError::Validation(format!(
                    "tools.allowed_mcp_methods must not allowlist reserved synthetic event prefix '{method}'"
                )));
            }
        }
        if let Some(prefixes) = &self.scope.allowed_prefixes {
            for p in prefixes {
                let norm = check_normalized_resource_prefix(p, None).map_err(|code| {
                    PolicyError::Validation(format!(
                        "scope.allowed_prefixes contains invalid prefix '{p}' ({code})"
                    ))
                })?;
                if norm.is_empty() {
                    return Err(PolicyError::Validation(format!(
                        "scope.allowed_prefixes contains empty normalized prefix '{p}'"
                    )));
                }
                if norm != normalize_prefix_pattern(p) {
                    return Err(PolicyError::Validation(format!(
                        "scope.allowed_prefixes contains unnormalized/percent-encoded prefix '{p}'; use canonical prefix '{norm}'"
                    )));
                }
            }
        }
        let mut seen_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
        for t in &self.tools.transitions {
            if !self.tools.allowed_tools.contains(&t.tool) {
                return Err(PolicyError::Validation(format!(
                    "FSM transition references tool '{}' not in tools.allowed_tools",
                    t.tool
                )));
            }
            if !seen_edges.insert((t.from.as_str(), t.tool.as_str())) {
                return Err(PolicyError::Validation(format!(
                    "duplicate FSM transition for state '{}' and tool '{}'",
                    t.from, t.tool
                )));
            }
        }
        validate_allowed_joins_list(
            &self.data.allowed_joins,
            self.data.allowed_tables.as_ref(),
            "data.allowed_joins",
        )?;
        for (tool, rule) in &self.tools.tool_rules {
            if let Some(ref local) = rule.allowed_joins {
                let eff_tables = self.effective_allowed_tables(tool);
                let scope_label = format!("tools.tool_rules.{tool}.allowed_joins");
                validate_allowed_joins_list(local, eff_tables.as_ref(), &scope_label)?;
                if !self.data.allowed_joins.is_empty() {
                    for (idx, edge) in local.iter().enumerate() {
                        for &jt in &edge.join_types {
                            if !join_type_covered_by_list(edge, jt, &self.data.allowed_joins) {
                                return Err(PolicyError::Validation(format!(
                                    "{scope_label}[{idx}]: edge '{}.{} = {}.{}' ({jt:?}) is not covered by data.allowed_joins",
                                    edge.left_table, edge.left_column, edge.right_table, edge.right_column
                                )));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Deterministic BLAKE3 digest of canonical serialized policy JSON.
    pub fn policy_hash(&self) -> String {
        let canonical =
            serde_json::to_vec(self).expect("PolicySpec canonical serialization is infallible");
        blake3::hash(&canonical).to_hex().to_string()
    }

    pub fn effective_allowed_fields(&self, tool: &str) -> Option<BTreeSet<String>> {
        let global = self.data.allowed_fields.as_ref();
        let local = self
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.allowed_fields.as_ref());
        match (global, local) {
            (Some(g), Some(l)) => Some(g.intersection(l).cloned().collect()),
            (Some(g), None) => Some(g.clone()),
            (None, Some(l)) => Some(l.clone()),
            (None, None) => None,
        }
    }

    pub fn effective_denied_fields(&self, tool: &str) -> BTreeSet<String> {
        let mut out = self.data.denied_fields.clone();
        if let Some(rule) = self.tools.tool_rules.get(tool) {
            out.extend(rule.denied_fields.iter().cloned());
        }
        out
    }

    pub fn effective_allowed_tables(&self, tool: &str) -> Option<BTreeSet<String>> {
        let global = self.data.allowed_tables.as_ref();
        let local = self
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.allowed_tables.as_ref());
        match (global, local) {
            (Some(g), Some(l)) => Some(
                g.iter()
                    .filter(|t| l.iter().any(|lt| lt.eq_ignore_ascii_case(t)))
                    .cloned()
                    .collect(),
            ),
            (Some(g), None) => Some(g.clone()),
            (None, Some(l)) => Some(l.clone()),
            (None, None) => None,
        }
    }

    pub fn effective_allowed_joins(&self, tool: &str) -> Vec<AllowedJoin> {
        let global = &self.data.allowed_joins;
        let local_opt: Option<&[AllowedJoin]> = self
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.allowed_joins.as_deref());
        let eff_tables = self.effective_allowed_tables(tool);
        let tables_ok = |edge: &AllowedJoin| -> bool {
            let Some(tables) = eff_tables.as_ref() else {
                return true;
            };
            let lt = edge.left_table.to_ascii_lowercase();
            let rt = edge.right_table.to_ascii_lowercase();
            table_in_allowed_tables_ci(&lt, tables) && table_in_allowed_tables_ci(&rt, tables)
        };

        match (global.is_empty(), local_opt) {
            // Explicit `Some([])` forbids ALL joins on this tool — NEVER inherit global!
            (_, Some([])) => Vec::new(),
            (true, None) => Vec::new(),
            (false, None) => global.iter().filter(|e| tables_ok(e)).cloned().collect(),
            (true, Some(local)) => local.iter().filter(|e| tables_ok(e)).cloned().collect(),
            (false, Some(local)) => {
                // Monotonic intersection: local tool rule may only narrow global allowed_joins.
                let mut out = Vec::new();
                for l in local {
                    if !tables_ok(l) {
                        continue;
                    }
                    let l_lt = l.left_table.to_ascii_lowercase();
                    let l_lc = l.left_column.to_ascii_lowercase();
                    let l_rt = l.right_table.to_ascii_lowercase();
                    let l_rc = l.right_column.to_ascii_lowercase();
                    let mut allowed_types = BTreeSet::new();
                    for g in global {
                        let g_lt = g.left_table.to_ascii_lowercase();
                        let g_lc = g.left_column.to_ascii_lowercase();
                        let g_rt = g.right_table.to_ascii_lowercase();
                        let g_rc = g.right_column.to_ascii_lowercase();
                        if l_lt == g_lt && l_lc == g_lc && l_rt == g_rt && l_rc == g_rc {
                            for jt in l.join_types.intersection(&g.join_types) {
                                allowed_types.insert(*jt);
                            }
                        } else if l_lt == g_rt
                            && l_lc == g_rc
                            && l_rt == g_lt
                            && l_rc == g_lc
                            && l.join_types.contains(&SqlJoinType::Inner)
                            && g.join_types.contains(&SqlJoinType::Inner)
                        {
                            allowed_types.insert(SqlJoinType::Inner);
                        }
                    }
                    if !allowed_types.is_empty() {
                        out.push(AllowedJoin {
                            left_table: l.left_table.clone(),
                            left_column: l.left_column.clone(),
                            right_table: l.right_table.clone(),
                            right_column: l.right_column.clone(),
                            join_types: allowed_types,
                        });
                    }
                }
                out
            }
        }
    }

    pub fn effective_max_records(&self, tool: &str) -> Option<usize> {
        let global = self.data.max_records;
        let local = self.tools.tool_rules.get(tool).and_then(|r| r.max_records);
        match (global, local) {
            (Some(g), Some(l)) => Some(g.min(l)),
            (Some(g), None) => Some(g),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        }
    }

    pub fn effective_max_lookback_days(&self, tool: &str) -> Option<i64> {
        let global = self.time.max_lookback_days;
        let local = self
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.max_lookback_days);
        match (global, local) {
            (Some(g), Some(l)) => Some(g.min(l)),
            (Some(g), None) => Some(g),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        }
    }

    pub fn effective_response_mode(&self, tool: &str) -> ResponseMode {
        self.tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.response_mode)
            .unwrap_or(self.data.response_mode)
    }

    pub fn tool_kind(&self, tool: &str) -> ToolKind {
        self.tools
            .tool_rules
            .get(tool)
            .map(|r| r.kind)
            .unwrap_or(ToolKind::Read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r4_non_file_uri_rejects_backslashes_and_authority_userinfo() {
        let prefixes = BTreeSet::from([
            "https://allowed.com".to_string(),
            "s3://acme-bucket/billing".to_string(),
            "mcp://server.internal/tools".to_string(),
        ]);

        let blocked_cases = [
            "https://allowed.com\\@evil.com/x",
            "https://allowed.com%5c@evil.com/x",
            "https://allowed.com%5C@evil.com/x",
            "https://allowed.com%255c@evil.com/x",
            "https://allowed.com/path\\with\\backslash",
            "https://allowed.com/path%5cwith%5cbackslash",
            "https://allowed.com@evil.com/x",
            "https://allowed.com%40evil.com/x",
            "https://allowed.com%2540evil.com/x",
            "https://allowed.com%2f@evil.com/x",
            "https://allowed.com%2f%40evil.com/x",
            "https:///allowed.com@evil.com/x",
            "https://./allowed.com@evil.com/x",
            "s3://acme-bucket\\evil/billing/x",
            "s3://acme-bucket@evil/billing/x",
            "mcp://server.internal@evil.com/tools/x",
        ];

        for uri in blocked_cases {
            assert_eq!(
                check_normalized_resource_prefix(uri, Some(&prefixes)),
                Err("path_traversal_blocked"),
                "URI must be unconditionally blocked with prefixes: {uri}"
            );
            assert_eq!(
                check_normalized_resource_prefix(uri, None),
                Err("path_traversal_blocked"),
                "URI must be unconditionally blocked without prefixes: {uri}"
            );
        }

        // normalize_prefix_pattern must stay fail-closed consistent with check_normalized_resource_prefix
        for bad_pattern in [
            "https://allowed.com\\@evil.com/x",
            "https://allowed.com@evil.com/x",
            "https://allowed.com%2f@evil.com/x",
            "https:///allowed.com@evil.com/x",
            "s3://bucket\\evil",
        ] {
            assert_eq!(
                normalize_prefix_pattern(bad_pattern),
                "",
                "malformed prefix pattern must normalize to empty: {bad_pattern}"
            );
        }

        // Positive controls: legitimate URIs (including `@` in non-authority path segments) pass intact
        assert_eq!(
            check_normalized_resource_prefix(
                "https://allowed.com/npm/@scope/pkg.json",
                Some(&prefixes),
            ),
            Ok("https://allowed.com/npm/@scope/pkg.json".to_string())
        );
        assert_eq!(
            check_normalized_resource_prefix("s3://acme-bucket/billing/inv.json", Some(&prefixes),),
            Ok("s3://acme-bucket/billing/inv.json".to_string())
        );
        assert_eq!(
            check_normalized_resource_prefix(
                "FILE:///workspace/acme/billing/inv.json",
                Some(&BTreeSet::from(["/workspace/acme/billing".to_string()])),
            ),
            Ok("/workspace/acme/billing/inv.json".to_string())
        );
    }

    #[test]
    fn a8_m8_windows_drive_relative_traversal_ntfs_ads_and_file_uri_drive_root() {
        let win_prefixes = BTreeSet::from(["C:/workspace/acme/".to_string()]);
        let unix_prefixes = BTreeSet::from(["/workspace/acme/".to_string()]);

        // 1. Windows drive-relative traversals & paths MUST fail closed as path_traversal_blocked
        for bad in [
            "C:../secret.txt",
            "C:..\\secret.txt",
            "C:..",
            "C:.",
            "C:./secret.txt",
            "C:foo.txt",
            "C:",
            "C%3A..%2fsecret.txt",
            "C%3Afoo.txt",
            "file:///C:../secret.txt",
            "file:///C:foo.txt",
            // Bare leading slash before drive letter without file:// scheme, or relative ./C:/
            "/C:/workspace/acme/a.txt",
            "./C:/workspace/acme/a.txt",
            "file:////C:/workspace/acme/a.txt",
            // NTFS alternate data streams (colon in non-drive-root segments)
            "invoice.txt:secret",
            "C:/workspace/acme/invoice.txt:secret",
            "C:/workspace/acme/invoice.txt:$DATA",
            "C:/workspace/acme/invoice.txt%3Asecret",
            "/workspace/acme/invoice.txt:secret",
            "/workspace/acme/C:/a.txt",
            "file:///C:/workspace/acme/invoice.txt:secret",
            "1:/workspace/acme/a.txt",
            ":secret",
        ] {
            assert_eq!(
                check_normalized_resource_prefix(bad, Some(&win_prefixes)),
                Err("path_traversal_blocked"),
                "must block Windows drive-relative / NTFS ADS path with win prefixes: {bad}"
            );
            assert_eq!(
                check_normalized_resource_prefix(bad, Some(&unix_prefixes)),
                Err("path_traversal_blocked"),
                "must block Windows drive-relative / NTFS ADS path with unix prefixes: {bad}"
            );
            assert_eq!(
                check_normalized_resource_prefix(bad, None),
                Err("path_traversal_blocked"),
                "must block Windows drive-relative / NTFS ADS path without prefixes: {bad}"
            );
            if !bad.contains('%') {
                assert_eq!(
                    normalize_prefix_pattern(bad),
                    "",
                    "normalize_prefix_pattern must fail closed to empty on bad path: {bad}"
                );
            }
        }

        // 2. Legitimate Windows drive-rooted paths and file:///C:/... URIs normalize consistently
        assert_eq!(
            normalize_prefix_pattern("C:/workspace/acme/"),
            "C:/workspace/acme"
        );
        assert_eq!(
            normalize_prefix_pattern("C:\\workspace\\acme\\"),
            "C:/workspace/acme"
        );
        assert_eq!(
            normalize_prefix_pattern("file:///C:/workspace/acme/"),
            "C:/workspace/acme"
        );
        assert_eq!(normalize_prefix_pattern("C:/"), "C:/");
        assert_eq!(normalize_prefix_pattern("file:///C:/"), "C:/");

        assert_eq!(
            check_normalized_resource_prefix(
                "file:///C:/workspace/acme/a.txt",
                Some(&win_prefixes)
            ),
            Ok("C:/workspace/acme/a.txt".to_string())
        );
        assert_eq!(
            check_normalized_resource_prefix(
                "FILE:///C:\\workspace\\acme\\a.txt",
                Some(&win_prefixes)
            ),
            Ok("C:/workspace/acme/a.txt".to_string())
        );
        assert_eq!(
            check_normalized_resource_prefix("C:/workspace/acme/a.txt", Some(&win_prefixes)),
            Ok("C:/workspace/acme/a.txt".to_string())
        );
        assert_eq!(
            check_normalized_resource_prefix(
                "C:\\workspace\\acme\\sub\\a.txt",
                Some(&win_prefixes)
            ),
            Ok("C:/workspace/acme/sub/a.txt".to_string())
        );
        assert_eq!(
            check_normalized_resource_prefix(
                "file:///C:/workspace/acme/a.txt",
                Some(&BTreeSet::from(["file:///C:/workspace/acme/".to_string()])),
            ),
            Ok("C:/workspace/acme/a.txt".to_string())
        );
        assert_eq!(
            check_normalized_resource_prefix(
                "file:///C:/workspace/acme/a.txt",
                Some(&BTreeSet::from(["C:/".to_string()])),
            ),
            Ok("C:/workspace/acme/a.txt".to_string())
        );

        // 3. Sibling-directory and cross-drive escapes remain out of scope
        assert_eq!(
            check_normalized_resource_prefix(
                "file:///C:/workspace/acme_evil/a.txt",
                Some(&win_prefixes),
            ),
            Err("resource_prefix_out_of_scope")
        );
        assert_eq!(
            check_normalized_resource_prefix(
                "file:///D:/workspace/acme/a.txt",
                Some(&win_prefixes),
            ),
            Err("resource_prefix_out_of_scope")
        );

        // 4. Non-file URI schemes with explicit `:port` authority continue to work
        assert_eq!(
            check_normalized_resource_prefix(
                "https://allowed.com:8443/v1/billing",
                Some(&BTreeSet::from(["https://allowed.com:8443".to_string()])),
            ),
            Ok("https://allowed.com:8443/v1/billing".to_string())
        );

        // 5. PolicySpec::validate accepts canonical Windows drive prefixes and rejects drive-relative/ADS
        let make_policy_with_prefix = |p: &str| PolicySpec {
            version: "1".into(),
            policy_id: "win_prefix_test".into(),
            description: None,
            data: DataBounds::default(),
            scope: ScopeBounds {
                allowed_prefixes: Some(BTreeSet::from([p.to_string()])),
                ..ScopeBounds::default()
            },
            time: TimeBounds::default(),
            tools: ToolBounds {
                allowed_tools: BTreeSet::from(["read_file".to_string()]),
                allowed_mcp_methods: default_allowed_mcp_methods(),
                allow_resources_read: false,
                allow_server_sampling: false,
                allowed_server_notifications: BTreeSet::new(),
                filter_manifest: true,
                max_calls: None,
                initial_state: "init".into(),
                transitions: Vec::new(),
                writes_require_untainted: true,
                tool_rules: BTreeMap::new(),
            },
        };
        assert!(make_policy_with_prefix("C:/workspace/acme/")
            .validate()
            .is_ok());
        assert!(make_policy_with_prefix("file:///C:/workspace/acme/")
            .validate()
            .is_ok());
        assert!(make_policy_with_prefix("C:/").validate().is_ok());
        assert!(make_policy_with_prefix("C:../secret").validate().is_err());
        assert!(make_policy_with_prefix("C:/workspace/acme/a.txt:ads")
            .validate()
            .is_err());
    }

    #[test]
    fn allowed_joins_validation_hash_stability_and_effective_narrowing() {
        let base_toml = r#"
version = "1"
policy_id = "join_policy_test"

[data]
allowed_tables = ["invoices", "accounts"]

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
allowed_tables = ["invoices", "accounts"]
"#;
        let base_spec = PolicySpec::from_toml_str(base_toml).expect("base policy validates");
        let base_json = serde_json::to_string(&base_spec).unwrap();
        assert!(
            !base_json.contains("allowed_joins"),
            "empty allowed_joins MUST be omitted from canonical JSON to preserve policy_hash(): {base_json}"
        );

        // Default join_types = [Inner] when omitted in TOML
        let default_join_toml = r#"
version = "1"
policy_id = "join_policy_default"

[data]
allowed_tables = ["invoices", "accounts"]

[[data.allowed_joins]]
left_table = "invoices"
left_column = "account_id"
right_table = "accounts"
right_column = "account_id"

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
allowed_tables = ["invoices", "accounts"]
"#;
        let default_spec =
            PolicySpec::from_toml_str(default_join_toml).expect("default INNER join validates");
        assert_eq!(default_spec.data.allowed_joins.len(), 1);
        assert_eq!(
            default_spec.data.allowed_joins[0].join_types,
            BTreeSet::from([SqlJoinType::Inner])
        );
        assert_eq!(default_spec.effective_allowed_joins("query_sql").len(), 1);

        // Helper to test invalid allowed_joins edges
        let make_join_policy =
            |global_tables: Option<Vec<&str>>,
             global_joins: Vec<AllowedJoin>,
             tool_tables: Option<Vec<&str>>,
             tool_joins: Option<Vec<AllowedJoin>>| {
                let mut tool_rules = BTreeMap::new();
                tool_rules.insert(
                    "query_sql".to_string(),
                    ToolRule {
                        kind: ToolKind::Read,
                        allowed_tables: tool_tables
                            .map(|v| v.into_iter().map(String::from).collect()),
                        allowed_joins: tool_joins,
                        ..ToolRule::default()
                    },
                );
                PolicySpec {
                    version: "1".into(),
                    policy_id: "join_val_test".into(),
                    description: None,
                    data: DataBounds {
                        allowed_tables: global_tables
                            .map(|v| v.into_iter().map(String::from).collect()),
                        allowed_joins: global_joins,
                        ..DataBounds::default()
                    },
                    scope: ScopeBounds::default(),
                    time: TimeBounds::default(),
                    tools: ToolBounds {
                        allowed_tools: BTreeSet::from(["query_sql".to_string()]),
                        allowed_mcp_methods: default_allowed_mcp_methods(),
                        allow_resources_read: false,
                        allow_server_sampling: false,
                        allowed_server_notifications: BTreeSet::new(),
                        filter_manifest: true,
                        max_calls: None,
                        initial_state: "init".into(),
                        transitions: Vec::new(),
                        writes_require_untainted: true,
                        tool_rules,
                    },
                }
            };

        let edge = |lt: &str, lc: &str, rt: &str, rc: &str, types: &[SqlJoinType]| AllowedJoin {
            left_table: lt.to_string(),
            left_column: lc.to_string(),
            right_table: rt.to_string(),
            right_column: rc.to_string(),
            join_types: types.iter().copied().collect(),
        };

        // Valid INNER + LEFT edge and self-join on distinct columns
        assert!(make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![edge(
                "invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner, SqlJoinType::Left],
            )],
            None,
            None,
        )
        .validate()
        .is_ok());

        assert!(make_join_policy(
            Some(vec!["employees"]),
            vec![edge(
                "employees",
                "manager_id",
                "employees",
                "id",
                &[SqlJoinType::Left],
            )],
            None,
            None,
        )
        .validate()
        .is_ok());

        // Invalid edges: empty names, bad chars, quotes, spaces, wildcards, system catalogs, empty join_types, self-contradictory
        let invalid_edges = vec![
            edge(
                "",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "account_id",
                "",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "account_id",
                "accounts",
                "",
                &[SqlJoinType::Inner],
            ),
            edge(
                "\"invoices\"",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices ",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices.*",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "*",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "a.b",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                ".invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "public..invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "account_id",
                "pg_shadow",
                "usename",
                &[SqlJoinType::Inner],
            ),
            edge(
                "pg_catalog.pg_class",
                "oid",
                "invoices",
                "id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "id",
                "information_schema.tables",
                "table_name",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "id",
                "sqlite_master",
                "name",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "id",
                "mysql.user",
                "user",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "id",
                "performance_schema.threads",
                "thread_id",
                &[SqlJoinType::Inner],
            ),
            edge(
                "invoices",
                "id",
                "sys.version",
                "sys_version",
                &[SqlJoinType::Inner],
            ),
            edge("invoices", "account_id", "accounts", "account_id", &[]),
            edge(
                "invoices",
                "account_id",
                "invoices",
                "account_id",
                &[SqlJoinType::Inner],
            ),
        ];
        for bad in invalid_edges {
            assert!(
                make_join_policy(None, vec![bad.clone()], None, None)
                    .validate()
                    .is_err(),
                "invalid edge must fail validate(): {bad:?}"
            );
        }

        // Reject table not in allowed_tables (global and tool-scoped)
        assert!(make_join_policy(
            Some(vec!["invoices"]),
            vec![edge(
                "invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner]
            )],
            None,
            None,
        )
        .validate()
        .is_err());

        assert!(make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![],
            Some(vec!["invoices"]),
            Some(vec![edge(
                "invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner]
            )]),
        )
        .validate()
        .is_err());

        // Reject duplicate edges and redundant symmetric INNER duplicates (including mixed [Inner, Left] + [Inner]!)
        assert!(make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![
                edge(
                    "invoices",
                    "account_id",
                    "accounts",
                    "account_id",
                    &[SqlJoinType::Inner]
                ),
                edge(
                    "invoices",
                    "account_id",
                    "accounts",
                    "account_id",
                    &[SqlJoinType::Left]
                ),
            ],
            None,
            None,
        )
        .validate()
        .is_err());

        assert!(make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![
                edge(
                    "invoices",
                    "account_id",
                    "accounts",
                    "account_id",
                    &[SqlJoinType::Inner]
                ),
                edge(
                    "accounts",
                    "account_id",
                    "invoices",
                    "account_id",
                    &[SqlJoinType::Inner]
                ),
            ],
            None,
            None,
        )
        .validate()
        .is_err());

        // [P1-2] Mixed `[A->B (Inner, Left)] + [B->A (Inner)]` MUST be rejected as redundant symmetric INNER
        assert!(make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![
                edge(
                    "invoices",
                    "account_id",
                    "accounts",
                    "account_id",
                    &[SqlJoinType::Inner, SqlJoinType::Left]
                ),
                edge(
                    "accounts",
                    "account_id",
                    "invoices",
                    "account_id",
                    &[SqlJoinType::Inner]
                ),
            ],
            None,
            None,
        )
        .validate()
        .is_err());

        // [P1-2] Explicit `Some(vec![])` forbids ALL joins on the tool — NEVER inherits global!
        let forbid_all = make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![edge(
                "invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner, SqlJoinType::Left],
            )],
            Some(vec!["invoices", "accounts"]),
            Some(vec![]),
        );
        assert!(forbid_all.validate().is_ok());
        assert!(
            forbid_all.effective_allowed_joins("query_sql").is_empty(),
            "Some(vec![]) must explicitly forbid all joins instead of inheriting data.allowed_joins"
        );

        // [P1-2] Local tool rule with edge/join_type NOT covered by non-empty data.allowed_joins MUST fail validate()
        let widening_local = make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![edge(
                "invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner, SqlJoinType::Left],
            )],
            Some(vec!["invoices", "accounts"]),
            Some(vec![edge(
                "accounts",
                "account_id",
                "invoices",
                "account_id",
                &[SqlJoinType::Inner, SqlJoinType::Left],
            )]),
        );
        assert!(
            widening_local.validate().is_err(),
            "reversed Left not covered by global data.allowed_joins must fail validate()"
        );

        // Symmetric Inner in local tool rule IS covered by global (invoices->accounts [Inner, Left]) and narrows cleanly
        let narrowed = make_join_policy(
            Some(vec!["invoices", "accounts"]),
            vec![edge(
                "invoices",
                "account_id",
                "accounts",
                "account_id",
                &[SqlJoinType::Inner, SqlJoinType::Left],
            )],
            Some(vec!["invoices", "accounts"]),
            Some(vec![edge(
                "accounts",
                "account_id",
                "invoices",
                "account_id",
                &[SqlJoinType::Inner],
            )]),
        );
        assert!(narrowed.validate().is_ok());
        let eff = narrowed.effective_allowed_joins("query_sql");
        assert_eq!(eff.len(), 1);
        assert_eq!(eff[0].join_types, BTreeSet::from([SqlJoinType::Inner]));

        // [Auditor 2 P2-2] `operator/` prefix is reserved and MUST be rejected in allowed_mcp_methods
        let mut op_policy = make_join_policy(None, vec![], None, None);
        op_policy
            .tools
            .allowed_mcp_methods
            .insert("operator/step_up".to_string());
        assert!(
            op_policy.validate().is_err(),
            "operator/step_up MUST be rejected by RESERVED_METHOD_PREFIXES"
        );

        // [Round-2 P3-1] Unicode LS (\u{2028}), PS (\u{2029}), and NNBSP (\u{202F}) rejected in paths
        for ch in ['\u{2028}', '\u{2029}', '\u{202F}'] {
            let p = format!("/workspace/acme/{ch}secret.txt");
            assert!(
                contains_disallowed_path_unicode(&p),
                "disallowed Unicode U+{:04X} must be rejected in path validation",
                ch as u32
            );
        }
    }
}
