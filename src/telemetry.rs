use crate::policy::{DriftAxis, PiiClass};
use crate::prune::{redact_pii_string, truncate_utf8_bytes};
use crate::state::{AuditEvent, EventDecision};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::OnceLock;

/// Hard upper bound (in UTF-8 bytes, including the trailing `\n`) for every emitted JSONL line.
pub const MAX_TELEMETRY_LINE_BYTES: usize = 4096;

/// Current telemetry schema version.
pub const TELEMETRY_SCHEMA_VERSION: &str = "1";

const MAX_FIELD_BYTES: usize = 128;
const MAX_VIOLATION_CODES: usize = 32;
const MAX_VIOLATION_CODE_BYTES: usize = 64;

/// Structured, PII-scrubbed JSONL telemetry record emitted per proxy audit event.
///
/// Security invariant: NEVER contains raw tool arguments, raw SQL queries, violation details,
/// narrowing hint argument suggestions, or raw upstream response payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub schema_version: String,
    pub timestamp: String,
    pub trajectory_id: String,
    pub policy_id: String,
    pub seq: u64,
    pub event_type: String,
    pub tool_name: Option<String>,
    pub decision: String,
    pub fsm_state_before: String,
    pub fsm_state_after: String,
    pub pre_call_lease_hop: u32,
    pub lease_hop_index: u32,
    pub drift_axes: Vec<String>,
    pub violation_codes: Vec<String>,
    pub wire_bytes_sent: usize,
    pub wire_reply_blake3: Option<String>,
    pub pii_redactions: usize,
    pub fields_stripped: usize,
    pub records_trimmed: usize,
    pub upstream_error_redacted: bool,
    pub upstream_tool_error: bool,
    pub remaining_calls: Option<usize>,
    pub remaining_records: Option<usize>,
    pub remaining_bytes: Option<usize>,
}

fn all_pii_classes() -> &'static BTreeSet<PiiClass> {
    static ALL: OnceLock<BTreeSet<PiiClass>> = OnceLock::new();
    ALL.get_or_init(|| {
        BTreeSet::from([
            PiiClass::Ssn,
            PiiClass::Email,
            PiiClass::Phone,
            PiiClass::BankAccount,
            PiiClass::CreditCard,
            PiiClass::AuthToken,
            PiiClass::TaxId,
        ])
    })
}

fn is_bidi_or_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// Strip ANSI escape sequences, C0/DEL/C1 control characters (including CR/LF), and Unicode
/// bidi-override/invisible spoofing characters.
fn strip_control_and_ansi(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            i += 1;
            if i >= chars.len() {
                break;
            }
            match chars[i] {
                '[' => {
                    i += 1;
                    while i < chars.len() {
                        let c = chars[i];
                        i += 1;
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                ']' | 'P' | 'X' | '^' | '_' => {
                    i += 1;
                    while i < chars.len() {
                        let c = chars[i];
                        if c == '\x07' {
                            i += 1;
                            break;
                        }
                        if c == '\x1b' && chars.get(i + 1) == Some(&'\\') {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    while i < chars.len() && (' '..='/').contains(&chars[i]) {
                        i += 1;
                    }
                    if i < chars.len() {
                        i += 1;
                    }
                }
            }
            continue;
        }
        if ch == '\u{009B}' {
            i += 1;
            while i < chars.len() {
                let c = chars[i];
                i += 1;
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            ch,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            i += 1;
            while i < chars.len() {
                let c = chars[i];
                i += 1;
                if c == '\x07' || c == '\u{009C}' {
                    break;
                }
                if c == '\x1b' && chars.get(i) == Some(&'\\') {
                    i += 1;
                    break;
                }
            }
            continue;
        }

        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if ch.is_control() || is_bidi_or_invisible_format(ch) {
            // Drop all control and invisible spoofing characters.
        } else {
            out.push(ch);
        }
        i += 1;
    }

    out
}

/// Strip ANSI/control characters, redact all 7 PII classes, and enforce a UTF-8 byte cap.
pub fn scrub_telemetry_string(input: &str, max_bytes: usize) -> String {
    let stripped = strip_control_and_ansi(input);
    let mut redaction_count = 0usize;
    let mut redacted = redact_pii_string(&stripped, all_pii_classes(), &mut redaction_count);
    truncate_utf8_bytes(&mut redacted, max_bytes);
    redacted
}

fn sanitize_hex_digest(input: &str) -> String {
    let clean: String = input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(64)
        .collect();
    clean
}

fn decision_label(decision: &EventDecision) -> &'static str {
    match decision {
        EventDecision::Allowed => "allowed",
        EventDecision::Blocked => "blocked",
        EventDecision::FilteredManifest => "filtered_manifest",
        EventDecision::Attenuated => "attenuated",
        EventDecision::StepUpApproved => "step_up_approved",
    }
}

fn drift_axis_label(axis: DriftAxis) -> &'static str {
    match axis {
        DriftAxis::Data => "data",
        DriftAxis::Tool => "tool",
        DriftAxis::Scope => "scope",
        DriftAxis::Time => "time",
    }
}

impl TelemetryEvent {
    /// Construct a PII-scrubbed, control-char-free [`TelemetryEvent`] from a committed
    /// [`AuditEvent`]. Raw tool arguments, SQL strings, and response payloads are never copied.
    pub fn from_audit_event(
        trajectory_id: &str,
        policy_id: &str,
        ev: &AuditEvent,
        remaining_calls: Option<usize>,
        remaining_records: Option<usize>,
        remaining_bytes: Option<usize>,
    ) -> Self {
        let (fields_stripped, records_trimmed, pii_redactions) = match &ev.pruning {
            Some(p) => (
                p.fields_stripped.len(),
                p.records_before.saturating_sub(p.records_after),
                p.pii_redactions,
            ),
            None => (0, 0, 0),
        };

        let violation_codes: Vec<String> = ev
            .violations
            .iter()
            .take(MAX_VIOLATION_CODES)
            .map(|v| scrub_telemetry_string(&v.code, MAX_VIOLATION_CODE_BYTES))
            .collect();

        Self {
            schema_version: TELEMETRY_SCHEMA_VERSION.to_string(),
            timestamp: strip_control_and_ansi(&ev.timestamp.to_string()),
            trajectory_id: scrub_telemetry_string(trajectory_id, MAX_FIELD_BYTES),
            policy_id: scrub_telemetry_string(policy_id, MAX_FIELD_BYTES),
            seq: ev.seq,
            event_type: scrub_telemetry_string(&ev.event_type, MAX_FIELD_BYTES),
            tool_name: ev
                .tool_name
                .as_deref()
                .map(|t| scrub_telemetry_string(t, MAX_FIELD_BYTES)),
            decision: decision_label(&ev.decision).to_string(),
            fsm_state_before: scrub_telemetry_string(&ev.fsm_state_before, MAX_FIELD_BYTES),
            fsm_state_after: scrub_telemetry_string(&ev.fsm_state_after, MAX_FIELD_BYTES),
            pre_call_lease_hop: ev.pre_call_lease_hop,
            lease_hop_index: ev.lease_hop_index,
            drift_axes: ev
                .drift_axes
                .iter()
                .map(|a| drift_axis_label(*a).to_string())
                .collect(),
            violation_codes,
            wire_bytes_sent: ev.wire_bytes_sent,
            wire_reply_blake3: ev
                .wire_reply_blake3
                .as_deref()
                .map(sanitize_hex_digest)
                .filter(|h| !h.is_empty()),
            pii_redactions,
            fields_stripped,
            records_trimmed,
            upstream_error_redacted: ev.upstream_error_redacted,
            upstream_tool_error: ev.upstream_tool_error,
            remaining_calls,
            remaining_records,
            remaining_bytes,
        }
    }

    /// Return a scrubbed clone guaranteeing every string field is control-char-free,
    /// PII-redacted, and length-bounded before serialization.
    pub fn scrubbed(&self) -> Self {
        Self {
            schema_version: scrub_telemetry_string(&self.schema_version, 16),
            timestamp: strip_control_and_ansi(&self.timestamp),
            trajectory_id: scrub_telemetry_string(&self.trajectory_id, MAX_FIELD_BYTES),
            policy_id: scrub_telemetry_string(&self.policy_id, MAX_FIELD_BYTES),
            seq: self.seq,
            event_type: scrub_telemetry_string(&self.event_type, MAX_FIELD_BYTES),
            tool_name: self
                .tool_name
                .as_deref()
                .map(|t| scrub_telemetry_string(t, MAX_FIELD_BYTES)),
            decision: scrub_telemetry_string(&self.decision, 32),
            fsm_state_before: scrub_telemetry_string(&self.fsm_state_before, MAX_FIELD_BYTES),
            fsm_state_after: scrub_telemetry_string(&self.fsm_state_after, MAX_FIELD_BYTES),
            pre_call_lease_hop: self.pre_call_lease_hop,
            lease_hop_index: self.lease_hop_index,
            drift_axes: self
                .drift_axes
                .iter()
                .take(8)
                .map(|a| scrub_telemetry_string(a, 16))
                .collect(),
            violation_codes: self
                .violation_codes
                .iter()
                .take(MAX_VIOLATION_CODES)
                .map(|c| scrub_telemetry_string(c, MAX_VIOLATION_CODE_BYTES))
                .collect(),
            wire_bytes_sent: self.wire_bytes_sent,
            wire_reply_blake3: self
                .wire_reply_blake3
                .as_deref()
                .map(sanitize_hex_digest)
                .filter(|h| !h.is_empty()),
            pii_redactions: self.pii_redactions,
            fields_stripped: self.fields_stripped,
            records_trimmed: self.records_trimmed,
            upstream_error_redacted: self.upstream_error_redacted,
            upstream_tool_error: self.upstream_tool_error,
            remaining_calls: self.remaining_calls,
            remaining_records: self.remaining_records,
            remaining_bytes: self.remaining_bytes,
        }
    }
}

/// Serialize a [`TelemetryEvent`] into a single valid JSONL line terminated by `\n`,
/// scrubbed of control characters and PII, and guaranteed to fit within
/// [`MAX_TELEMETRY_LINE_BYTES`] (`<= 4096` UTF-8 bytes).
pub fn format_event_jsonl(event: &TelemetryEvent) -> io::Result<String> {
    let mut scrubbed = event.scrubbed();
    let max_json_bytes = MAX_TELEMETRY_LINE_BYTES - 1; // Reserve 1 byte for '\n'

    let mut json_line = serde_json::to_string(&scrubbed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    // Progressive, valid-JSON shrinking if JSON escaping pushed the record past 4096 bytes.
    let shrink_steps: &[(usize, usize)] = &[(16, 48), (8, 32), (4, 24), (2, 16), (0, 16)];
    for &(max_codes, field_cap) in shrink_steps {
        if json_line.len() <= max_json_bytes {
            break;
        }
        scrubbed.violation_codes.truncate(max_codes);
        for code in &mut scrubbed.violation_codes {
            truncate_utf8_bytes(code, field_cap);
        }
        truncate_utf8_bytes(&mut scrubbed.trajectory_id, field_cap);
        truncate_utf8_bytes(&mut scrubbed.policy_id, field_cap);
        truncate_utf8_bytes(&mut scrubbed.event_type, field_cap);
        if let Some(tool) = &mut scrubbed.tool_name {
            truncate_utf8_bytes(tool, field_cap);
        }
        truncate_utf8_bytes(&mut scrubbed.fsm_state_before, field_cap);
        truncate_utf8_bytes(&mut scrubbed.fsm_state_after, field_cap);
        truncate_utf8_bytes(&mut scrubbed.timestamp, 48);

        json_line = serde_json::to_string(&scrubbed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    }

    if json_line.len() > max_json_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "telemetry JSONL line exceeds hard {MAX_TELEMETRY_LINE_BYTES}-byte cap even after truncation"
            ),
        ));
    }

    json_line.push('\n');
    Ok(json_line)
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100000
    }
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k"
            )
        ),
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_unix_eloop(err: &io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const ELOOP: i32 = 62;
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    const ELOOP: i32 = -1;

    err.raw_os_error() == Some(ELOOP)
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Open an append-only regular file while refusing symlinks and Windows reparse points
/// (pre-open via `fs::symlink_metadata`, atomic kernel-level `O_NOFOLLOW` on Unix so a
/// dangling symlink race can never create the target file, and post-open inode/attribute
/// verification).
fn open_append_no_symlink(path: &Path) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write telemetry to symlink path: {}",
                        path.display()
                    ),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write telemetry to non-regular file path: {}",
                        path.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(unix_o_nofollow());
    }

    #[cfg(unix)]
    let file = opts.open(path).map_err(|e| {
        if is_unix_eloop(&e) {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write telemetry to symlink path (O_NOFOLLOW): {}",
                    path.display()
                ),
            )
        } else {
            e
        }
    })?;
    #[cfg(not(unix))]
    let file = opts.open(path)?;

    // Post-open verification closes TOCTOU symlink/reparse-point races.
    let lmeta = fs::symlink_metadata(path)?;
    let fmeta = file.metadata()?;
    if lmeta.file_type().is_symlink()
        || is_windows_reparse_point(&lmeta)
        || is_windows_reparse_point(&fmeta)
        || !fmeta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to write telemetry to symlink or non-regular path: {}",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "telemetry path changed during open (possible symlink race): {}",
                    path.display()
                ),
            ));
        }
    }

    Ok(file)
}

/// Live structured JSONL telemetry sink supporting an optional append-only file (with strict
/// symlink refusal) and/or `stderr` streaming.
pub struct TelemetrySink {
    file: Option<File>,
    emit_stderr: bool,
}

impl std::fmt::Debug for TelemetrySink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetrySink")
            .field("has_file", &self.file.is_some())
            .field("emit_stderr", &self.emit_stderr)
            .finish()
    }
}

impl TelemetrySink {
    /// Construct a new telemetry sink writing to an optional append-only JSONL file path
    /// (refusing symlinks) and/or `stderr`.
    pub fn new(file_path: Option<&Path>, emit_stderr: bool) -> io::Result<Self> {
        let file = match file_path {
            Some(path) => Some(open_append_no_symlink(path)?),
            None => None,
        };
        Ok(Self { file, emit_stderr })
    }

    /// Construct a file-only append-only JSONL telemetry sink (refusing symlinks).
    pub fn open_file(path: &Path) -> io::Result<Self> {
        Self::new(Some(path), false)
    }

    /// Construct a `stderr`-only JSONL telemetry sink.
    pub fn stderr_only() -> Self {
        Self {
            file: None,
            emit_stderr: true,
        }
    }

    /// Construct a disabled no-op telemetry sink.
    pub fn noop() -> Self {
        Self {
            file: None,
            emit_stderr: false,
        }
    }

    /// Returns `true` if at least one output destination (file or stderr) is enabled.
    pub fn is_enabled(&self) -> bool {
        self.file.is_some() || self.emit_stderr
    }

    /// Emit a [`TelemetryEvent`] as a single PII-scrubbed JSONL line (`<= 4096 B`).
    pub fn emit_event(&mut self, event: &TelemetryEvent) -> io::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        let line = format_event_jsonl(event)?;
        let bytes = line.as_bytes();
        if let Some(file) = self.file.as_mut() {
            file.write_all(bytes)?;
            file.flush()?;
        }
        if self.emit_stderr {
            let mut stderr = io::stderr().lock();
            stderr.write_all(bytes)?;
            stderr.flush()?;
        }
        Ok(())
    }

    /// Derive and emit a scrubbed JSONL [`TelemetryEvent`] from a committed [`AuditEvent`].
    pub fn emit_from_audit_event(
        &mut self,
        trajectory_id: &str,
        policy_id: &str,
        ev: &AuditEvent,
        remaining_calls: Option<usize>,
        remaining_records: Option<usize>,
        remaining_bytes: Option<usize>,
    ) -> io::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        let telemetry = TelemetryEvent::from_audit_event(
            trajectory_id,
            policy_id,
            ev,
            remaining_calls,
            remaining_records,
            remaining_bytes,
        );
        self.emit_event(&telemetry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::{CompliantNarrowingHint, DriftViolation, NarrowingBoundsSummary};
    use crate::prune::PruningReport;
    use jiff::Timestamp;
    use serde_json::{json, Map, Value};
    use std::collections::BTreeSet;
    use tempfile::tempdir;

    fn sample_audit_event_with_secrets() -> AuditEvent {
        let ts: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let mut tool_args = Map::new();
        tool_args.insert(
            "sql".to_string(),
            Value::String("SELECT secret_payload_xyz FROM invoices WHERE ssn='123-45-6789'".into()),
        );
        tool_args.insert(
            "api_key".to_string(),
            Value::String("sk-SUPERSECRETTOKEN123456".into()),
        );

        let mut suggested = Map::new();
        suggested.insert(
            "sql".to_string(),
            Value::String("SELECT id FROM invoices LIMIT 5 -- SECRET_HINT_ARG".into()),
        );

        let mut fields_stripped = BTreeSet::new();
        fields_stripped.insert("ssn_owner".to_string());
        fields_stripped.insert("bank_routing".to_string());

        AuditEvent {
            seq: 3,
            timestamp: ts,
            eval_timestamp: Some(ts),
            event_type: "tools/call".to_string(),
            tool_name: Some("query_sql_ops@acme.example\x1b[31m\nINJECT".to_string()),
            tool_args: Some(tool_args),
            fsm_state_before: "init\r\nFAKE".to_string(),
            fsm_state_after: "account_verified".to_string(),
            decision: EventDecision::Blocked,
            drift_axes: BTreeSet::from([DriftAxis::Data, DriftAxis::Scope]),
            violations: vec![DriftViolation {
                axis: DriftAxis::Data,
                argument: Some("sql".into()),
                requested: Some(json!("RAW_SENSITIVE_REQUEST_VALUE_999")),
                code: "denied_field_123-45-6789".into(),
                detail: "RAW_VIOLATION_DETAIL_SHOULD_NEVER_LEAK".into(),
            }],
            args_hash: Some("a".repeat(64)),
            forwarded_args_hash: None,
            pruning: Some(PruningReport {
                tool: "query_sql".into(),
                mode: "FailClosedText".into(),
                fields_kept: BTreeSet::from(["id".into()]),
                fields_stripped,
                records_before: 10,
                records_after: 4,
                logical_records_delivered: 4,
                out_of_scope_records_dropped: 0,
                out_of_horizon_records_dropped: 0,
                pii_redactions: 2,
                unstructured_text_blocked: false,
                non_text_items_blocked: 0,
                byte_budget_truncated: false,
                delivered_bytes: 512,
                observed_entities_post_prune: BTreeSet::new(),
                raw_payload_blake3: "b".repeat(64),
                pruned_payload_blake3: "c".repeat(64),
            }),
            narrowing_hint: Some(CompliantNarrowingHint {
                tool: "query_sql".into(),
                suggested_arguments: Some(suggested),
                allowed_bounds: NarrowingBoundsSummary {
                    allowed_fields: Some(vec!["id".into()]),
                    denied_fields: vec!["ssn_owner".into()],
                    max_records: Some(5),
                    remaining_cumulative_records: Some(20),
                    remaining_cumulative_bytes: Some(4096),
                    max_lookback_days: Some(30),
                    earliest_allowed_date: None,
                    latest_allowed_date: None,
                    allowed_entities: Some(vec!["acct_acme".into()]),
                    allowed_tenants: None,
                    allowed_prefixes: None,
                },
                next_valid_tools: vec!["get_account".into()],
            }),
            taint_flags: BTreeSet::new(),
            pre_call_lease_hop: 1,
            lease_hop_index: 2,
            wire_bytes_sent: 612,
            wire_reply_blake3: Some("d".repeat(64)),
            upstream_error_redacted: true,
            upstream_tool_error: false,
            manifest_tools_stripped: 0,
            prev_event_hash: "GENESIS".into(),
            event_hash: "e".repeat(64),
        }
    }

    #[test]
    fn telemetry_emits_valid_jsonl_with_zero_secret_or_arg_leakage() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let mut sink = TelemetrySink::open_file(&log_path).unwrap();

        let ev = sample_audit_event_with_secrets();
        sink.emit_from_audit_event(
            "traj_01",
            "pol_sk-live_secret1234567890",
            &ev,
            Some(9),
            Some(46),
            Some(64924),
        )
        .unwrap();

        let content = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1, "must emit exactly one JSONL line");
        assert!(content.ends_with('\n'));
        assert!(content.len() <= MAX_TELEMETRY_LINE_BYTES);

        // Zero secret / raw argument / violation detail / narrowing hint leakage
        assert!(!content.contains("secret_payload_xyz"));
        assert!(!content.contains("sk-SUPERSECRETTOKEN123456"));
        assert!(!content.contains("sk-live_secret1234567890"));
        assert!(!content.contains("123-45-6789"));
        assert!(!content.contains("ops@acme.example"));
        assert!(!content.contains("RAW_SENSITIVE_REQUEST_VALUE_999"));
        assert!(!content.contains("RAW_VIOLATION_DETAIL_SHOULD_NEVER_LEAK"));
        assert!(!content.contains("SECRET_HINT_ARG"));

        // Zero ANSI or raw control characters inside the serialized JSON line
        assert!(!lines[0].contains('\x1b'));
        assert!(!lines[0].contains('\r'));
        assert!(!lines[0].contains("\\u001b"));
        assert!(!lines[0].contains("\\n"));

        // Must deserialize cleanly back to TelemetryEvent with expected fields
        let parsed: TelemetryEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed.schema_version, "1");
        assert_eq!(parsed.trajectory_id, "traj_01");
        assert!(parsed.policy_id.contains("[REDACTED:AUTH_TOKEN]"));
        assert_eq!(parsed.seq, 3);
        assert_eq!(parsed.event_type, "tools/call");
        assert!(parsed
            .tool_name
            .as_deref()
            .unwrap()
            .contains("[REDACTED:EMAIL]"));
        assert_eq!(parsed.decision, "blocked");
        assert_eq!(parsed.fsm_state_before, "init  FAKE");
        assert_eq!(parsed.fsm_state_after, "account_verified");
        assert_eq!(parsed.pre_call_lease_hop, 1);
        assert_eq!(parsed.lease_hop_index, 2);
        assert_eq!(
            parsed.drift_axes,
            vec!["data".to_string(), "scope".to_string()]
        );
        assert_eq!(
            parsed.violation_codes,
            vec!["denied_field_[REDACTED:SSN]".to_string()]
        );
        assert_eq!(parsed.wire_bytes_sent, 612);
        assert_eq!(parsed.wire_reply_blake3, Some("d".repeat(64)));
        assert_eq!(parsed.pii_redactions, 2);
        assert_eq!(parsed.fields_stripped, 2);
        assert_eq!(parsed.records_trimmed, 6);
        assert!(parsed.upstream_error_redacted);
        assert!(!parsed.upstream_tool_error);
        assert_eq!(parsed.remaining_calls, Some(9));
        assert_eq!(parsed.remaining_records, Some(46));
        assert_eq!(parsed.remaining_bytes, Some(64924));
    }

    #[test]
    fn telemetry_enforces_hard_4096_byte_line_cap_with_valid_json() {
        let mut huge_codes = Vec::new();
        for _ in 0..64 {
            huge_codes.push("\"".repeat(200)); // Heavy JSON escaping expansion
        }
        let ev = TelemetryEvent {
            schema_version: "1".into(),
            timestamp: "2026-06-01T12:00:00Z".into(),
            trajectory_id: "t".repeat(500),
            policy_id: "p".repeat(500),
            seq: 1,
            event_type: "tools/call".into(),
            tool_name: Some("x".repeat(500)),
            decision: "blocked".into(),
            fsm_state_before: "a".repeat(500),
            fsm_state_after: "b".repeat(500),
            pre_call_lease_hop: 0,
            lease_hop_index: 0,
            drift_axes: vec!["data".into()],
            violation_codes: huge_codes,
            wire_bytes_sent: 0,
            wire_reply_blake3: None,
            pii_redactions: 0,
            fields_stripped: 0,
            records_trimmed: 0,
            upstream_error_redacted: false,
            upstream_tool_error: false,
            remaining_calls: Some(1),
            remaining_records: Some(1),
            remaining_bytes: Some(1),
        };

        let line = format_event_jsonl(&ev).unwrap();
        assert!(
            line.len() <= MAX_TELEMETRY_LINE_BYTES,
            "line length {} exceeded cap {MAX_TELEMETRY_LINE_BYTES}",
            line.len()
        );
        assert!(line.ends_with('\n'));
        assert_eq!(line.lines().count(), 1);
        let parsed: TelemetryEvent = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed.seq, 1);
    }

    #[test]
    fn telemetry_strips_control_chars_ansi_and_bidi_overrides() {
        let cleaned = scrub_telemetry_string(
            "\x1b[31mred\x1b[0m\x1b]8;;https://evil.test\x07link\x1b]8;;\x07\u{202E}rlo\x00nul\r\nnext",
            128,
        );
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\x07'));
        assert!(!cleaned.contains('\x00'));
        assert!(!cleaned.contains('\u{202E}'));
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\n'));
        assert!(cleaned.contains("red"));
        assert!(cleaned.contains("link"));
        assert!(cleaned.contains("rlo"));
        assert!(cleaned.contains("next"));
    }

    #[cfg(unix)]
    #[test]
    fn telemetry_refuses_existing_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let target = dir.path().join("real_target.txt");
        fs::write(&target, "original-content").unwrap();

        let existing_link = dir.path().join("telemetry_link.jsonl");
        symlink(&target, &existing_link).unwrap();
        let err = TelemetrySink::open_file(&existing_link).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "original-content");

        let dangling_target = dir.path().join("nonexistent.txt");
        let dangling_link = dir.path().join("dangling_telemetry.jsonl");
        symlink(&dangling_target, &dangling_link).unwrap();
        let err_dangling = TelemetrySink::open_file(&dangling_link).unwrap_err();
        assert_eq!(err_dangling.kind(), io::ErrorKind::InvalidInput);
        assert!(err_dangling.to_string().contains("symlink"));
        assert!(
            !dangling_target.exists(),
            "dangling symlink refusal must never create the target file"
        );

        // Directly verify kernel-level O_NOFOLLOW flag refuses a dangling symlink even without
        // the pre-open symlink_metadata check (proves TOCTOU race cannot create target).
        use std::os::unix::fs::OpenOptionsExt;
        assert_ne!(
            unix_o_nofollow(),
            0,
            "O_NOFOLLOW constant must be non-zero on supported Unix targets"
        );
        let race_target = dir.path().join("race_nonexistent.txt");
        let race_link = dir.path().join("race_dangling.jsonl");
        symlink(&race_target, &race_link).unwrap();
        let direct_err = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(unix_o_nofollow())
            .open(&race_link)
            .unwrap_err();
        assert!(
            is_unix_eloop(&direct_err),
            "expected ELOOP from O_NOFOLLOW on dangling symlink, got: {direct_err} (raw={:?})",
            direct_err.raw_os_error()
        );
        assert!(
            !race_target.exists(),
            "O_NOFOLLOW must prevent kernel from creating dangling symlink target"
        );
    }
}
