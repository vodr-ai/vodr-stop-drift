use crate::enforce::{bound_error_snippet, CompliantNarrowingHint};
use crate::lease::{CapabilityLease, KeyMode, StepUpApproval};
use crate::policy::DriftAxis;
use crate::state::{
    verify_receipt_with_options, AuditEvent, ComplianceReceipt, EventDecision,
    ReceiptVerificationReport, VerifyOptions,
};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};
use std::str::FromStr;

/// Output rendering format for compliance receipt inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectFormat {
    Text,
    Markdown,
    Json,
}

impl fmt::Display for InspectFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text => f.write_str("text"),
            Self::Markdown => f.write_str("markdown"),
            Self::Json => f.write_str("json"),
        }
    }
}

impl FromStr for InspectFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "txt" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unsupported inspect format '{}' (expected text, markdown, or json)",
                sanitize_terminal_text(other)
            )),
        }
    }
}

/// Human-readable summary of a single monotonic lease hop in the Ed25519 chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseHopSummary {
    pub hop_index: u32,
    pub lease_id: String,
    pub issued_at: String,
    pub expires_at: String,
    pub reason: String,
    pub allowed_tools: Vec<String>,
    pub remaining_global_calls: Option<u32>,
    pub remaining_cumulative_records: Option<usize>,
    pub remaining_cumulative_bytes: Option<usize>,
    pub lease_hash_prefix: String,
}

/// Sanitized summary of an operator-signed [`StepUpApproval`] recorded in a compliance receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpSummary {
    pub approval_id: String,
    pub parent_hash_prefix: String,
    pub approved_at: String,
    pub valid_until: String,
    pub add_global_calls: u32,
    pub extend_ttl_secs: u64,
    pub clear_taint_labels: Vec<String>,
    pub reason: String,
}

/// Single sanitized timeline row derived from an [`AuditEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptTimelineEntry {
    pub seq: u64,
    pub timestamp: String,
    pub event_type: String,
    pub tool_name: Option<String>,
    pub decision: String,
    pub fsm_transition: String,
    pub lease_hop_transition: String,
    pub drift_axes: Vec<String>,
    pub violation_codes: Vec<String>,
    pub narrowing_hint_summary: Option<String>,
    pub fields_stripped: usize,
    pub records_trimmed: usize,
    pub pii_redactions: usize,
    pub wire_bytes_sent: usize,
    pub upstream_error_redacted: bool,
}

/// Complete sanitized inspection report for a [`ComplianceReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptInspectionReport {
    pub trajectory_id: String,
    pub policy_id: String,
    pub policy_hash: String,
    pub key_mode: String,
    pub verifying_key_hex: String,
    pub response_pruning_enabled: bool,
    pub started_at: String,
    pub finished_at: String,
    pub verification_status: String,
    pub verification_error: Option<String>,
    pub step_up_approvals_verified: usize,
    pub total_events: usize,
    pub allowed_calls: usize,
    pub blocked_calls: usize,
    pub blocked_mcp_methods: usize,
    pub total_pii_redactions: usize,
    pub total_fields_stripped: usize,
    pub total_wire_bytes_to_client: usize,
    pub lease_hops: Vec<LeaseHopSummary>,
    pub step_up_approvals: Vec<StepUpSummary>,
    pub timeline: Vec<ReceiptTimelineEntry>,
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

/// Strip ANSI escape sequences (CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC, 8-bit C1 controls),
/// neutralize all remaining control characters (`\r`, `\n`, `\t` -> single space; others dropped),
/// and remove Unicode bidi-override / invisible spoofing characters so untrusted receipt strings
/// can never inject terminal escape codes or forge multi-line output.
pub fn sanitize_terminal_text(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];

        // 7-bit ESC sequences (CSI, OSC, DCS/SOS/PM/APC, or 2-byte ESC)
        if ch == '\x1b' {
            i += 1;
            if i >= chars.len() {
                break;
            }
            match chars[i] {
                // CSI: ESC [ params (0x30..=0x3F) intermediates (0x20..=0x2F) final (0x40..=0x7E)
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
                // OSC / DCS / SOS / PM / APC: terminated by BEL (\x07) or ST (ESC \)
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
                // Standard 2-byte or intermediate ESC sequence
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

        // 8-bit C1 CSI (\u{009B})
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

        // 8-bit C1 OSC / DCS / SOS / PM / APC (\u{009D}, \u{0090}, \u{0098}, \u{009E}, \u{009F})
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
            // Drop all other C0/DEL/C1 controls and Unicode bidi/invisible spoofing chars.
        } else {
            out.push(ch);
        }
        i += 1;
    }

    out
}

/// Sanitize control/ANSI sequences and escape Markdown and HTML metacharacters so untrusted
/// receipt fields cannot break Markdown tables, forge links/headings, or inject raw HTML.
/// Intraword underscores (e.g., `billing_minimal_30d`, `get_account`) are preserved per
/// CommonMark intraword emphasis rules, while boundary underscores (`_em_`, `__strong__`) are escaped.
pub fn escape_markdown(input: &str) -> String {
    let clean = sanitize_terminal_text(input);
    let chars: Vec<char> = clean.chars().collect();
    let mut out = String::with_capacity(clean.len() + 16);

    for (idx, &ch) in chars.iter().enumerate() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '*' => out.push_str("\\*"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '#' => out.push_str("\\#"),
            '~' => out.push_str("\\~"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '_' => {
                let prev_alnum = idx > 0 && chars[idx - 1].is_ascii_alphanumeric();
                let next_alnum = idx + 1 < chars.len() && chars[idx + 1].is_ascii_alphanumeric();
                if prev_alnum && next_alnum {
                    out.push('_');
                } else {
                    out.push_str("\\_");
                }
            }
            other => out.push(other),
        }
    }

    out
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

fn key_mode_label(mode: KeyMode) -> &'static str {
    match mode {
        KeyMode::Ephemeral => "ephemeral",
        KeyMode::OperatorPinned => "operator_pinned",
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

fn hash_prefix(hash: &str) -> String {
    let clean = sanitize_terminal_text(hash);
    clean.chars().take(16).collect()
}

fn summarize_narrowing_hint(hint: &CompliantNarrowingHint) -> String {
    let mut parts: Vec<String> = Vec::new();
    let tool = sanitize_terminal_text(&hint.tool);
    if !tool.is_empty() {
        parts.push(format!("tool={tool}"));
    }
    if !hint.next_valid_tools.is_empty() {
        let tools: Vec<String> = hint
            .next_valid_tools
            .iter()
            .take(4)
            .map(|t| sanitize_terminal_text(t))
            .collect();
        let suffix = if hint.next_valid_tools.len() > 4 {
            ",..."
        } else {
            ""
        };
        parts.push(format!("next_tools=[{}{suffix}]", tools.join(",")));
    }
    if !hint.suggested_arguments.is_empty() {
        let arg_keys: Vec<String> = hint
            .suggested_arguments
            .keys()
            .take(5)
            .map(|k| sanitize_terminal_text(k))
            .collect();
        let suffix = if hint.suggested_arguments.len() > 5 {
            ",..."
        } else {
            ""
        };
        parts.push(format!("suggest_args=[{}{suffix}]", arg_keys.join(",")));
    }
    let b = &hint.allowed_bounds;
    if let Some(max_rec) = b.max_records {
        parts.push(format!("max_records={max_rec}"));
    }
    if let Some(days) = b.max_lookback_days {
        parts.push(format!("max_lookback_days={days}"));
    }
    if let Some(earliest) = &b.earliest_allowed_date {
        parts.push(format!("earliest={}", sanitize_terminal_text(earliest)));
    }
    if let Some(fields) = &b.allowed_fields {
        parts.push(format!("allowed_fields={}", fields.len()));
    }
    if let Some(entities) = &b.allowed_entities {
        parts.push(format!("allowed_entities={}", entities.len()));
    }
    if let Some(rem_r) = b.remaining_cumulative_records {
        parts.push(format!("rem_records={rem_r}"));
    }
    if let Some(rem_b) = b.remaining_cumulative_bytes {
        parts.push(format!("rem_bytes={rem_b}"));
    }
    bound_error_snippet(&parts.join("; "), 256)
}

fn summarize_lease_hop(hop: &CapabilityLease) -> LeaseHopSummary {
    LeaseHopSummary {
        hop_index: hop.hop_index,
        lease_id: sanitize_terminal_text(&hop.lease_id),
        issued_at: sanitize_terminal_text(&hop.issued_at.to_string()),
        expires_at: sanitize_terminal_text(&hop.expires_at.to_string()),
        reason: bound_error_snippet(&sanitize_terminal_text(&hop.reason), 160),
        allowed_tools: hop
            .bounds
            .tools
            .allowed_tools
            .iter()
            .map(|t| sanitize_terminal_text(t))
            .collect(),
        remaining_global_calls: hop.bounds.remaining_global_calls,
        remaining_cumulative_records: hop.bounds.remaining_cumulative_records,
        remaining_cumulative_bytes: hop.bounds.remaining_cumulative_bytes,
        lease_hash_prefix: hash_prefix(&hop.lease_hash),
    }
}

fn summarize_step_up_approval(approval: &StepUpApproval) -> StepUpSummary {
    StepUpSummary {
        approval_id: sanitize_terminal_text(&approval.approval_id),
        parent_hash_prefix: hash_prefix(&approval.parent_lease_hash),
        approved_at: sanitize_terminal_text(&approval.approved_at.to_string()),
        valid_until: sanitize_terminal_text(&approval.valid_until.to_string()),
        add_global_calls: approval.grant.add_global_calls,
        extend_ttl_secs: approval.grant.extend_ttl_secs,
        clear_taint_labels: approval
            .grant
            .clear_taint_labels
            .iter()
            .map(|t| sanitize_terminal_text(t))
            .collect(),
        reason: bound_error_snippet(&sanitize_terminal_text(&approval.reason), 160),
    }
}

fn timeline_entry_from_event(ev: &AuditEvent) -> ReceiptTimelineEntry {
    let fsm_before = sanitize_terminal_text(&ev.fsm_state_before);
    let fsm_after = sanitize_terminal_text(&ev.fsm_state_after);
    let (fields_stripped, records_trimmed, pii_redactions) = match &ev.pruning {
        Some(p) => (
            p.fields_stripped.len(),
            p.records_before.saturating_sub(p.records_after),
            p.pii_redactions,
        ),
        None => (0, 0, 0),
    };

    ReceiptTimelineEntry {
        seq: ev.seq,
        timestamp: sanitize_terminal_text(&ev.timestamp.to_string()),
        event_type: sanitize_terminal_text(&ev.event_type),
        tool_name: ev.tool_name.as_deref().map(sanitize_terminal_text),
        decision: decision_label(&ev.decision).to_string(),
        fsm_transition: format!("{fsm_before} -> {fsm_after}"),
        lease_hop_transition: format!("{} -> {}", ev.pre_call_lease_hop, ev.lease_hop_index),
        drift_axes: ev
            .drift_axes
            .iter()
            .map(|a| drift_axis_label(*a).to_string())
            .collect(),
        violation_codes: ev
            .violations
            .iter()
            .map(|v| sanitize_terminal_text(&v.code))
            .collect(),
        narrowing_hint_summary: ev.narrowing_hint.as_ref().map(summarize_narrowing_hint),
        fields_stripped,
        records_trimmed,
        pii_redactions,
        wire_bytes_sent: ev.wire_bytes_sent,
        upstream_error_redacted: ev.upstream_error_redacted,
    }
}

fn verification_outcome_status(
    res: Result<ReceiptVerificationReport, crate::state::StateError>,
) -> (String, Option<String>, usize) {
    match res {
        Ok(rep)
            if rep.layer1_structural_ok
                && rep.layer2_semantic_replay_ok
                && rep.layer2_recount_ok =>
        {
            ("verified".to_string(), None, rep.step_up_approvals_verified)
        }
        Ok(_) => (
            "failed".to_string(),
            Some("incomplete layer 1/layer 2 receipt verification report".to_string()),
            0,
        ),
        Err(err) => (
            "failed".to_string(),
            Some(bound_error_snippet(
                &sanitize_terminal_text(&err.to_string()),
                512,
            )),
            0,
        ),
    }
}

/// Inspect a [`ComplianceReceipt`], running two-layer offline cryptographic & semantic
/// verification (`verify_receipt_with_options`) and returning a fully sanitized
/// [`ReceiptInspectionReport`].
///
/// When `verify_opts` is `None`, defaults to local verification permitting ephemeral keys
/// (`allow_ephemeral: true`, `allow_unpruned: false`). Pass `Some(&VerifyOptions)` to pin an
/// operator verifying key or require strict trust rules.
pub fn inspect_receipt(
    receipt: &ComplianceReceipt,
    verify_opts: Option<&VerifyOptions>,
) -> ReceiptInspectionReport {
    let default_opts = VerifyOptions {
        trusted_pubkey_hex: None,
        allow_ephemeral: true,
        allow_unpruned: false,
        deny_step_ups: false,
    };
    let effective_opts = verify_opts.unwrap_or(&default_opts);
    let (verification_status, verification_error, step_up_approvals_verified) =
        verification_outcome_status(verify_receipt_with_options(receipt, effective_opts));

    let lease_hops: Vec<LeaseHopSummary> = receipt
        .lease_chain
        .iter()
        .map(summarize_lease_hop)
        .collect();
    let step_up_approvals: Vec<StepUpSummary> = receipt
        .step_up_approvals
        .iter()
        .map(summarize_step_up_approval)
        .collect();
    let timeline: Vec<ReceiptTimelineEntry> = receipt
        .events
        .iter()
        .map(timeline_entry_from_event)
        .collect();

    ReceiptInspectionReport {
        trajectory_id: sanitize_terminal_text(&receipt.trajectory_id),
        policy_id: sanitize_terminal_text(&receipt.policy_id),
        policy_hash: sanitize_terminal_text(&receipt.policy_hash),
        key_mode: key_mode_label(receipt.key_mode).to_string(),
        verifying_key_hex: sanitize_terminal_text(&receipt.verifying_key_hex),
        response_pruning_enabled: receipt.response_pruning_enabled,
        started_at: sanitize_terminal_text(&receipt.started_at.to_string()),
        finished_at: sanitize_terminal_text(&receipt.finished_at.to_string()),
        verification_status,
        verification_error,
        step_up_approvals_verified,
        total_events: receipt.events.len(),
        allowed_calls: receipt.summary.allowed_calls,
        blocked_calls: receipt.summary.blocked_calls,
        blocked_mcp_methods: receipt.summary.blocked_mcp_methods,
        total_pii_redactions: receipt.summary.total_pii_redactions,
        total_fields_stripped: receipt.summary.total_fields_stripped,
        total_wire_bytes_to_client: receipt.summary.total_wire_bytes_to_client,
        lease_hops,
        step_up_approvals,
        timeline,
    }
}

fn sanitize_report(report: &ReceiptInspectionReport) -> ReceiptInspectionReport {
    ReceiptInspectionReport {
        trajectory_id: sanitize_terminal_text(&report.trajectory_id),
        policy_id: sanitize_terminal_text(&report.policy_id),
        policy_hash: sanitize_terminal_text(&report.policy_hash),
        key_mode: sanitize_terminal_text(&report.key_mode),
        verifying_key_hex: sanitize_terminal_text(&report.verifying_key_hex),
        response_pruning_enabled: report.response_pruning_enabled,
        started_at: sanitize_terminal_text(&report.started_at),
        finished_at: sanitize_terminal_text(&report.finished_at),
        verification_status: sanitize_terminal_text(&report.verification_status),
        verification_error: report
            .verification_error
            .as_deref()
            .map(sanitize_terminal_text),
        step_up_approvals_verified: report.step_up_approvals_verified,
        total_events: report.total_events,
        allowed_calls: report.allowed_calls,
        blocked_calls: report.blocked_calls,
        blocked_mcp_methods: report.blocked_mcp_methods,
        total_pii_redactions: report.total_pii_redactions,
        total_fields_stripped: report.total_fields_stripped,
        total_wire_bytes_to_client: report.total_wire_bytes_to_client,
        lease_hops: report
            .lease_hops
            .iter()
            .map(|h| LeaseHopSummary {
                hop_index: h.hop_index,
                lease_id: sanitize_terminal_text(&h.lease_id),
                issued_at: sanitize_terminal_text(&h.issued_at),
                expires_at: sanitize_terminal_text(&h.expires_at),
                reason: sanitize_terminal_text(&h.reason),
                allowed_tools: h
                    .allowed_tools
                    .iter()
                    .map(|t| sanitize_terminal_text(t))
                    .collect(),
                remaining_global_calls: h.remaining_global_calls,
                remaining_cumulative_records: h.remaining_cumulative_records,
                remaining_cumulative_bytes: h.remaining_cumulative_bytes,
                lease_hash_prefix: sanitize_terminal_text(&h.lease_hash_prefix),
            })
            .collect(),
        step_up_approvals: report
            .step_up_approvals
            .iter()
            .map(|s| StepUpSummary {
                approval_id: sanitize_terminal_text(&s.approval_id),
                parent_hash_prefix: sanitize_terminal_text(&s.parent_hash_prefix),
                approved_at: sanitize_terminal_text(&s.approved_at),
                valid_until: sanitize_terminal_text(&s.valid_until),
                add_global_calls: s.add_global_calls,
                extend_ttl_secs: s.extend_ttl_secs,
                clear_taint_labels: s
                    .clear_taint_labels
                    .iter()
                    .map(|t| sanitize_terminal_text(t))
                    .collect(),
                reason: sanitize_terminal_text(&s.reason),
            })
            .collect(),
        timeline: report
            .timeline
            .iter()
            .map(|e| ReceiptTimelineEntry {
                seq: e.seq,
                timestamp: sanitize_terminal_text(&e.timestamp),
                event_type: sanitize_terminal_text(&e.event_type),
                tool_name: e.tool_name.as_deref().map(sanitize_terminal_text),
                decision: sanitize_terminal_text(&e.decision),
                fsm_transition: sanitize_terminal_text(&e.fsm_transition),
                lease_hop_transition: sanitize_terminal_text(&e.lease_hop_transition),
                drift_axes: e
                    .drift_axes
                    .iter()
                    .map(|a| sanitize_terminal_text(a))
                    .collect(),
                violation_codes: e
                    .violation_codes
                    .iter()
                    .map(|c| sanitize_terminal_text(c))
                    .collect(),
                narrowing_hint_summary: e
                    .narrowing_hint_summary
                    .as_deref()
                    .map(sanitize_terminal_text),
                fields_stripped: e.fields_stripped,
                records_trimmed: e.records_trimmed,
                pii_redactions: e.pii_redactions,
                wire_bytes_sent: e.wire_bytes_sent,
                upstream_error_redacted: e.upstream_error_redacted,
            })
            .collect(),
    }
}

fn verification_badge(status: &str) -> &'static str {
    if status.eq_ignore_ascii_case("verified") {
        "VERIFIED"
    } else {
        "FAILED / TAMPERED"
    }
}

fn fmt_opt_u32(v: Option<u32>) -> String {
    v.map_or_else(|| "unlimited".to_string(), |n| n.to_string())
}

fn fmt_opt_usize(v: Option<usize>) -> String {
    v.map_or_else(|| "unlimited".to_string(), |n| n.to_string())
}

fn render_text(report: &ReceiptInspectionReport) -> String {
    let mut out = String::new();
    let badge = verification_badge(&report.verification_status);

    let _ = writeln!(out, "=== Compliance Receipt Inspection [{badge}] ===");
    let _ = writeln!(
        out,
        "Verification      : {} ({})",
        badge, report.verification_status
    );
    if let Some(err) = &report.verification_error {
        let _ = writeln!(out, "Verification Err  : {err}");
    }
    let _ = writeln!(out, "Trajectory ID     : {}", report.trajectory_id);
    let _ = writeln!(out, "Policy ID         : {}", report.policy_id);
    let _ = writeln!(out, "Policy Hash       : {}", report.policy_hash);
    let _ = writeln!(out, "Key Mode          : {}", report.key_mode);
    let _ = writeln!(out, "Verifying Key     : {}", report.verifying_key_hex);
    let _ = writeln!(
        out,
        "Response Pruning  : {}",
        if report.response_pruning_enabled {
            "enabled"
        } else {
            "DISABLED (unpruned)"
        }
    );
    let _ = writeln!(
        out,
        "Step-Up Approvals : {} recorded ({} verified)",
        report.step_up_approvals.len(),
        report.step_up_approvals_verified
    );
    let _ = writeln!(
        out,
        "Window            : {} .. {}",
        report.started_at, report.finished_at
    );
    let _ = writeln!(
        out,
        "Totals            : events={} allowed_calls={} blocked_calls={} blocked_mcp_methods={} fields_stripped={} pii_redactions={} wire_bytes={}",
        report.total_events,
        report.allowed_calls,
        report.blocked_calls,
        report.blocked_mcp_methods,
        report.total_fields_stripped,
        report.total_pii_redactions,
        report.total_wire_bytes_to_client
    );

    let _ = writeln!(out, "\nLease Hops ({}):", report.lease_hops.len());
    if report.lease_hops.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for hop in &report.lease_hops {
            let _ = writeln!(
                out,
                "  hop={} id={} hash={}.. issued={} expires={} calls_rem={} records_rem={} bytes_rem={} tools={} reason={}",
                hop.hop_index,
                hop.lease_id,
                hop.lease_hash_prefix,
                hop.issued_at,
                hop.expires_at,
                fmt_opt_u32(hop.remaining_global_calls),
                fmt_opt_usize(hop.remaining_cumulative_records),
                fmt_opt_usize(hop.remaining_cumulative_bytes),
                hop.allowed_tools.len(),
                hop.reason
            );
        }
    }

    if !report.step_up_approvals.is_empty() {
        let _ = writeln!(
            out,
            "\nStep-Up Approvals ({}, verified={}):",
            report.step_up_approvals.len(),
            report.step_up_approvals_verified
        );
        for s in &report.step_up_approvals {
            let cleared = if s.clear_taint_labels.is_empty() {
                "-".to_string()
            } else {
                s.clear_taint_labels.join(",")
            };
            let _ = writeln!(
                out,
                "  id={} parent={}.. approved={} valid_until={} add_calls={} extend_ttl_secs={} clear_taints=[{}] reason={}",
                s.approval_id,
                s.parent_hash_prefix,
                s.approved_at,
                s.valid_until,
                s.add_global_calls,
                s.extend_ttl_secs,
                cleared,
                s.reason
            );
        }
    }

    let _ = writeln!(out, "\nEvent Timeline ({}):", report.timeline.len());
    if report.timeline.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for ev in &report.timeline {
            let tool = ev.tool_name.as_deref().unwrap_or("-");
            let axes = if ev.drift_axes.is_empty() {
                "-".to_string()
            } else {
                ev.drift_axes.join(",")
            };
            let codes = if ev.violation_codes.is_empty() {
                "-".to_string()
            } else {
                ev.violation_codes.join(",")
            };
            let _ = writeln!(
                out,
                "  #{:<3} {} | {:<18} | tool={:<20} | {:<17} | fsm={} | hop={} | axes={} | violations={} | stripped={} trimmed={} pii={} wire={}B{}",
                ev.seq,
                ev.timestamp,
                ev.event_type,
                tool,
                ev.decision,
                ev.fsm_transition,
                ev.lease_hop_transition,
                axes,
                codes,
                ev.fields_stripped,
                ev.records_trimmed,
                ev.pii_redactions,
                ev.wire_bytes_sent,
                if ev.upstream_error_redacted {
                    " | upstream_err_redacted=true"
                } else {
                    ""
                }
            );
            if let Some(hint) = &ev.narrowing_hint_summary {
                let _ = writeln!(out, "       hint: {hint}");
            }
        }
    }

    out
}

fn render_markdown(report: &ReceiptInspectionReport) -> String {
    let mut out = String::new();
    let badge = verification_badge(&report.verification_status);

    let _ = writeln!(out, "# Compliance Receipt Inspection — **{badge}**\n");
    if let Some(err) = &report.verification_error {
        let _ = writeln!(out, "> **Verification Failed:** {}\n", escape_markdown(err));
    }

    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| :--- | :--- |");
    let _ = writeln!(
        out,
        "| Verification | **{}** ({}) |",
        badge,
        escape_markdown(&report.verification_status)
    );
    let _ = writeln!(
        out,
        "| Trajectory ID | {} |",
        escape_markdown(&report.trajectory_id)
    );
    let _ = writeln!(
        out,
        "| Policy ID | {} |",
        escape_markdown(&report.policy_id)
    );
    let _ = writeln!(
        out,
        "| Policy Hash | {} |",
        escape_markdown(&report.policy_hash)
    );
    let _ = writeln!(out, "| Key Mode | {} |", escape_markdown(&report.key_mode));
    let _ = writeln!(
        out,
        "| Verifying Key | {} |",
        escape_markdown(&report.verifying_key_hex)
    );
    let _ = writeln!(
        out,
        "| Response Pruning | {} |",
        if report.response_pruning_enabled {
            "enabled"
        } else {
            "**DISABLED (unpruned)**"
        }
    );
    let _ = writeln!(
        out,
        "| Step-Up Approvals | {} recorded ({} verified) |",
        report.step_up_approvals.len(),
        report.step_up_approvals_verified
    );
    let _ = writeln!(
        out,
        "| Started At | {} |",
        escape_markdown(&report.started_at)
    );
    let _ = writeln!(
        out,
        "| Finished At | {} |",
        escape_markdown(&report.finished_at)
    );
    let _ = writeln!(out, "| Total Events | {} |", report.total_events);
    let _ = writeln!(out, "| Allowed Calls | {} |", report.allowed_calls);
    let _ = writeln!(out, "| Blocked Calls | {} |", report.blocked_calls);
    let _ = writeln!(
        out,
        "| Blocked MCP Methods | {} |",
        report.blocked_mcp_methods
    );
    let _ = writeln!(
        out,
        "| Fields Stripped | {} |",
        report.total_fields_stripped
    );
    let _ = writeln!(out, "| PII Redactions | {} |", report.total_pii_redactions);
    let _ = writeln!(
        out,
        "| Wire Bytes to Client | {} |",
        report.total_wire_bytes_to_client
    );

    let _ = writeln!(out, "\n## Lease Hops ({})\n", report.lease_hops.len());
    if report.lease_hops.is_empty() {
        let _ = writeln!(out, "_No lease hops recorded._");
    } else {
        let _ = writeln!(
            out,
            "| Hop | Lease ID | Hash | Calls Rem | Records Rem | Bytes Rem | Tools | Reason |"
        );
        let _ = writeln!(
            out,
            "| ---: | :--- | :--- | ---: | ---: | ---: | ---: | :--- |"
        );
        for hop in &report.lease_hops {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                hop.hop_index,
                escape_markdown(&hop.lease_id),
                escape_markdown(&hop.lease_hash_prefix),
                fmt_opt_u32(hop.remaining_global_calls),
                fmt_opt_usize(hop.remaining_cumulative_records),
                fmt_opt_usize(hop.remaining_cumulative_bytes),
                hop.allowed_tools.len(),
                escape_markdown(&hop.reason),
            );
        }
    }

    if !report.step_up_approvals.is_empty() {
        let _ = writeln!(
            out,
            "\n## Step-Up Approvals ({} recorded, {} verified)\n",
            report.step_up_approvals.len(),
            report.step_up_approvals_verified
        );
        let _ = writeln!(
            out,
            "| Approval ID | Parent Hash | Approved At | Valid Until | +Calls | +TTL (s) | Clear Taints | Reason |"
        );
        let _ = writeln!(
            out,
            "| :--- | :--- | :--- | :--- | ---: | ---: | :--- | :--- |"
        );
        for s in &report.step_up_approvals {
            let cleared = if s.clear_taint_labels.is_empty() {
                "-".to_string()
            } else {
                s.clear_taint_labels
                    .iter()
                    .map(|t| escape_markdown(t))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                escape_markdown(&s.approval_id),
                escape_markdown(&s.parent_hash_prefix),
                escape_markdown(&s.approved_at),
                escape_markdown(&s.valid_until),
                s.add_global_calls,
                s.extend_ttl_secs,
                cleared,
                escape_markdown(&s.reason),
            );
        }
    }

    let _ = writeln!(out, "\n## Event Timeline ({})\n", report.timeline.len());
    if report.timeline.is_empty() {
        let _ = writeln!(out, "_No events recorded._");
    } else {
        let _ = writeln!(
            out,
            "| Seq | Event | Tool | Decision | FSM | Lease Hop | Drift Axes | Violations | Pruned (F/R/PII) | Wire Bytes | Hint |"
        );
        let _ = writeln!(
            out,
            "| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- |"
        );
        for ev in &report.timeline {
            let tool = ev
                .tool_name
                .as_deref()
                .map(escape_markdown)
                .unwrap_or_else(|| "-".to_string());
            let axes = if ev.drift_axes.is_empty() {
                "-".to_string()
            } else {
                ev.drift_axes
                    .iter()
                    .map(|a| escape_markdown(a))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let codes = if ev.violation_codes.is_empty() {
                "-".to_string()
            } else {
                ev.violation_codes
                    .iter()
                    .map(|c| escape_markdown(c))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let hint = ev
                .narrowing_hint_summary
                .as_deref()
                .map(escape_markdown)
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {}/{}/{} | {} | {} |",
                ev.seq,
                escape_markdown(&ev.event_type),
                tool,
                escape_markdown(&ev.decision),
                escape_markdown(&ev.fsm_transition),
                escape_markdown(&ev.lease_hop_transition),
                axes,
                codes,
                ev.fields_stripped,
                ev.records_trimmed,
                ev.pii_redactions,
                ev.wire_bytes_sent,
                hint,
            );
        }
    }

    out
}

/// Render a [`ReceiptInspectionReport`] in human-readable Text, Markdown, or pretty JSON.
/// All untrusted strings are sanitized against terminal/ANSI control injection (and Markdown
/// metacharacter injection in `InspectFormat::Markdown`).
pub fn render_inspection(report: &ReceiptInspectionReport, format: InspectFormat) -> String {
    let clean = sanitize_report(report);
    match format {
        InspectFormat::Text => render_text(&clean),
        InspectFormat::Markdown => render_markdown(&clean),
        InspectFormat::Json => {
            serde_json::to_string_pretty(&clean).expect("ReceiptInspectionReport JSON infallible")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::{evaluate_tool_call, EvaluationContext};
    use crate::lease::{AttenuationDelta, LeaseChain};
    use crate::policy::{
        default_allowed_mcp_methods, ArgBindings, DataBounds, FsmTransition, PiiClass, PolicySpec,
        ScopeBounds, TimeBounds, ToolBounds, ToolKind, ToolRule,
    };
    use crate::prune::prune_mcp_tool_result_at;
    use crate::state::{TrajectoryLedger, WireReplyMeta};
    use jiff::{SignedDuration, Timestamp};
    use serde_json::{json, Map, Value};
    use std::collections::{BTreeMap, BTreeSet};

    fn sample_policy(now: Timestamp) -> PolicySpec {
        let mut tool_rules = BTreeMap::new();
        tool_rules.insert(
            "get_account".to_string(),
            ToolRule {
                kind: ToolKind::Read,
                allowed_fields: Some(BTreeSet::from([
                    "account_id".to_string(),
                    "company_name".to_string(),
                ])),
                ignore_created_at_horizon: true,
                allowed_args: Some(BTreeSet::from(["account_id".to_string()])),
                required_args: BTreeSet::from(["account_id".to_string()]),
                arg_bindings: ArgBindings {
                    entity_arg: Some("account_id".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        tool_rules.insert(
            "list_invoices".to_string(),
            ToolRule {
                kind: ToolKind::Read,
                allowed_fields: Some(BTreeSet::from([
                    "id".to_string(),
                    "account_id".to_string(),
                    "total".to_string(),
                ])),
                max_records: Some(2),
                allowed_args: Some(BTreeSet::from([
                    "account_id".to_string(),
                    "limit".to_string(),
                ])),
                required_args: BTreeSet::from(["account_id".to_string()]),
                arg_bindings: ArgBindings {
                    entity_arg: Some("account_id".to_string()),
                    limit_arg: Some("limit".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        PolicySpec {
            version: "1".into(),
            policy_id: "inspect_test_policy".into(),
            description: Some("Inspect test policy".into()),
            data: DataBounds {
                denied_fields: BTreeSet::from(["ssn_owner".to_string()]),
                pii_classes_blocked: BTreeSet::from([PiiClass::Ssn, PiiClass::Email]),
                max_records: Some(2),
                max_cumulative_records: Some(10),
                max_cumulative_bytes: Some(8192),
                ..DataBounds::default()
            },
            scope: ScopeBounds {
                allowed_entities: Some(BTreeSet::from(["acct_acme".to_string()])),
                ..ScopeBounds::default()
            },
            time: TimeBounds {
                reference_time: Some(now),
                lease_ttl_secs: 300,
                ..TimeBounds::default()
            },
            tools: ToolBounds {
                allowed_tools: BTreeSet::from([
                    "get_account".to_string(),
                    "list_invoices".to_string(),
                ]),
                allowed_mcp_methods: default_allowed_mcp_methods(),
                allow_resources_read: false,
                allow_server_sampling: false,
                allowed_server_notifications: BTreeSet::new(),
                filter_manifest: true,
                max_calls: Some(5),
                initial_state: "init".into(),
                transitions: vec![
                    FsmTransition {
                        from: "init".into(),
                        tool: "get_account".into(),
                        to: "account_verified".into(),
                    },
                    FsmTransition {
                        from: "account_verified".into(),
                        tool: "list_invoices".into(),
                        to: "account_verified".into(),
                    },
                ],
                writes_require_untainted: true,
                tool_rules,
            },
        }
    }

    fn build_verified_sample_receipt() -> ComplianceReceipt {
        let t0: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let t1 = t0.checked_add(SignedDuration::from_secs(1)).unwrap();
        let t2 = t0.checked_add(SignedDuration::from_secs(2)).unwrap();
        let t3 = t0.checked_add(SignedDuration::from_secs(3)).unwrap();
        let policy = sample_policy(t0);
        let mut chain =
            LeaseChain::new_deterministic(&policy, "traj_inspect_01".into(), t0, [7u8; 32]);
        let mut ledger = TrajectoryLedger::open_in_memory(
            "traj_inspect_01".into(),
            policy.policy_id.clone(),
            policy.policy_hash(),
            &chain.active().lease_hash,
            &chain.verifying_key_hex(),
            policy.tools.initial_state.clone(),
            t0,
        )
        .unwrap();

        // Event 1: blocked call (list_invoices before get_account + excessive limit -> narrowing hint)
        let mut blocked_args = Map::new();
        blocked_args.insert("account_id".into(), Value::String("acct_acme".into()));
        blocked_args.insert("limit".into(), json!(50));
        let blocked_ctx = EvaluationContext {
            current_fsm_state: ledger.current_fsm_state().to_string(),
            active_taints: ledger.active_taints().clone(),
            observed_entities: ledger.observed_entities().clone(),
            now: t1,
        };
        let blocked_eval =
            evaluate_tool_call(chain.active(), "list_invoices", &blocked_args, &blocked_ctx);
        assert!(!blocked_eval.allowed);
        let blocked_args_hash = blake3::hash(&serde_json::to_vec(&blocked_args).unwrap())
            .to_hex()
            .to_string();
        let blocked_reply = json!({"jsonrpc":"2.0","id":1,"result":{"isError":true}});
        let blocked_wire = serde_json::to_vec(&blocked_reply).unwrap();
        let blocked_wire_hash = blake3::hash(&blocked_wire).to_hex().to_string();
        let hop0 = chain.active().hop_index;
        ledger
            .append_event_with_wire(
                t1,
                "tools/call",
                Some("list_invoices".into()),
                Some(blocked_args),
                ledger.current_fsm_state().to_string(),
                EventDecision::Blocked,
                blocked_eval.drift_axes,
                blocked_eval.violations,
                Some(blocked_args_hash),
                None,
                blocked_eval.narrowing_hint,
                hop0,
                hop0,
                WireReplyMeta {
                    wire_bytes_sent: blocked_wire.len() + 1,
                    wire_reply_blake3: Some(blocked_wire_hash),
                    eval_timestamp: Some(t1),
                    ..Default::default()
                },
            )
            .unwrap();

        // Event 2: allowed get_account with pruning (strips ssn_owner + redacts email PII)
        let mut ok_args = Map::new();
        ok_args.insert("account_id".into(), Value::String("acct_acme".into()));
        let ok_ctx = EvaluationContext {
            current_fsm_state: ledger.current_fsm_state().to_string(),
            active_taints: ledger.active_taints().clone(),
            observed_entities: ledger.observed_entities().clone(),
            now: t2,
        };
        let ok_eval = evaluate_tool_call(chain.active(), "get_account", &ok_args, &ok_ctx);
        assert!(ok_eval.allowed);
        let mut raw_res = json!({
            "structuredContent": {
                "account_id": "acct_acme",
                "company_name": "Acme contact ops@acme.example",
                "ssn_owner": "123-45-6789"
            }
        });
        let pruning =
            prune_mcp_tool_result_at("get_account", &mut raw_res, &chain.active().bounds, t2);
        let ok_wire = serde_json::to_vec(&raw_res).unwrap();
        let wire_bytes = ok_wire.len() + 1;
        let ok_wire_hash = blake3::hash(&ok_wire).to_hex().to_string();
        let ok_args_hash = blake3::hash(&serde_json::to_vec(&ok_args).unwrap())
            .to_hex()
            .to_string();
        let fwd_args_hash =
            blake3::hash(&serde_json::to_vec(&ok_eval.canonical_arguments).unwrap())
                .to_hex()
                .to_string();

        let pre_hop = chain.active().hop_index;
        chain
            .attenuate(
                AttenuationDelta {
                    decrement_tool_call: Some("get_account".into()),
                    debit_records: pruning.logical_records_delivered,
                    debit_bytes: wire_bytes.max(pruning.delivered_bytes),
                    ..Default::default()
                },
                "post_call_get_account",
                t2,
            )
            .unwrap();
        let post_hop = chain.active().hop_index;

        ledger.record_entity("acct_acme", "arg").unwrap();
        ledger
            .append_event_with_wire(
                t2,
                "tools/call",
                Some("get_account".into()),
                Some(ok_args),
                ok_eval.next_fsm_state,
                EventDecision::Allowed,
                ok_eval.drift_axes,
                ok_eval.violations,
                Some(ok_args_hash),
                Some(pruning),
                None,
                pre_hop,
                post_hop,
                WireReplyMeta {
                    wire_bytes_sent: wire_bytes,
                    wire_reply_blake3: Some(ok_wire_hash),
                    forwarded_args_hash: Some(fwd_args_hash),
                    eval_timestamp: Some(t2),
                    ..Default::default()
                },
            )
            .unwrap();

        ledger.finalize_receipt(&chain, t3).unwrap()
    }

    #[test]
    fn inspect_verified_receipt_renders_text_markdown_and_json() {
        let receipt = build_verified_sample_receipt();
        let report = inspect_receipt(&receipt, None);

        assert_eq!(report.verification_status, "verified");
        assert!(report.verification_error.is_none());
        assert_eq!(report.total_events, 2);
        assert_eq!(report.allowed_calls, 1);
        assert_eq!(report.blocked_calls, 1);
        assert_eq!(report.total_fields_stripped, 1);
        assert_eq!(report.total_pii_redactions, 1);
        assert_eq!(report.lease_hops.len(), 2);
        assert_eq!(report.timeline.len(), 2);

        // Event 1 should summarize violations and narrowing hint
        let blocked = &report.timeline[0];
        assert_eq!(blocked.decision, "blocked");
        assert!(blocked
            .violation_codes
            .iter()
            .any(|c| c == "invalid_fsm_transition"));
        assert!(blocked.narrowing_hint_summary.is_some());
        assert!(blocked
            .narrowing_hint_summary
            .as_deref()
            .unwrap()
            .contains("next_tools=[get_account]"));

        // Event 2 should reflect pruning and hop transition
        let allowed = &report.timeline[1];
        assert_eq!(allowed.decision, "allowed");
        assert_eq!(allowed.fsm_transition, "init -> account_verified");
        assert_eq!(allowed.lease_hop_transition, "0 -> 1");
        assert_eq!(allowed.fields_stripped, 1);
        assert_eq!(allowed.pii_redactions, 1);

        let text = render_inspection(&report, InspectFormat::Text);
        assert!(text.contains("[VERIFIED]"));
        assert!(text.contains("inspect_test_policy"));
        assert!(text.contains("init -> account_verified"));
        assert!(text.contains("hint:"));

        let md = render_inspection(&report, InspectFormat::Markdown);
        assert!(md.contains("**VERIFIED**"));
        assert!(md.contains("| Policy ID | inspect_test_policy |"));
        assert!(md.contains("| 2 | tools/call | get_account | allowed |"));

        let json_str = render_inspection(&report, InspectFormat::Json);
        let parsed: ReceiptInspectionReport = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed, report);
    }

    #[test]
    fn inspect_tampered_receipt_shows_failed_badge_and_error() {
        let mut receipt = build_verified_sample_receipt();
        receipt.summary.blocked_calls = 0; // Tamper summary after signing

        let report = inspect_receipt(&receipt, None);
        assert_eq!(report.verification_status, "failed");
        assert!(report.verification_error.is_some());

        let text = render_inspection(&report, InspectFormat::Text);
        assert!(text.contains("[FAILED / TAMPERED]"));
        assert!(text.contains("Verification Err"));

        let md = render_inspection(&report, InspectFormat::Markdown);
        assert!(md.contains("**FAILED / TAMPERED**"));
        assert!(md.contains("> **Verification Failed:**"));
    }

    #[test]
    fn inspect_neutralizes_ansi_escapes_bidi_and_markdown_injection() {
        let mut receipt = build_verified_sample_receipt();
        receipt.policy_id =
            "\x1b[31mFAKE\x1b[0m|evil\x1b]8;;https://evil.test\x07click\x1b]8;;\x07\n<script>_x_"
                .into();
        receipt.events[0].tool_name =
            Some("\x1b[2J[pwn](https://evil.test)|`code`\u{202E}txt".into());
        receipt.lease_chain[0].reason = "root\x1b[32m_ok_\r\ninjected".into();

        let report = inspect_receipt(&receipt, None);
        assert_eq!(report.verification_status, "failed");

        for rendered in [
            render_inspection(&report, InspectFormat::Text),
            render_inspection(&report, InspectFormat::Markdown),
            render_inspection(&report, InspectFormat::Json),
        ] {
            assert!(
                !rendered.contains('\x1b'),
                "ESC byte leaked in output: {rendered}"
            );
            assert!(
                !rendered.contains('\x07'),
                "BEL byte leaked in output: {rendered}"
            );
            assert!(
                !rendered.contains('\u{202E}'),
                "RLO bidi override leaked: {rendered}"
            );
            assert!(!rendered.contains("[31m"), "CSI params leaked: {rendered}");
            assert!(
                !rendered.contains("https://evil.test\x07"),
                "OSC leaked: {rendered}"
            );
        }

        let md = render_inspection(&report, InspectFormat::Markdown);
        assert!(md.contains("&lt;script&gt;"));
        assert!(md.contains("\\[pwn\\]\\(https://evil.test\\)"));
        assert!(md.contains("\\|`code\\`") || md.contains("\\|\\`code\\`"));
        assert!(md.contains("\\_x\\_"));
    }

    #[test]
    fn inspect_respects_pinned_verify_options() {
        let receipt = build_verified_sample_receipt();
        let strict_opts = VerifyOptions {
            trusted_pubkey_hex: None,
            allow_ephemeral: false,
            allow_unpruned: false,
            deny_step_ups: false,
        };
        let rejected = inspect_receipt(&receipt, Some(&strict_opts));
        assert_eq!(rejected.verification_status, "failed");
        assert!(rejected
            .verification_error
            .as_deref()
            .unwrap()
            .contains("unpinned receipt verification rejected"));

        let pinned_opts = VerifyOptions {
            trusted_pubkey_hex: Some(receipt.verifying_key_hex.clone()),
            allow_ephemeral: false,
            allow_unpruned: false,
            deny_step_ups: false,
        };
        let accepted = inspect_receipt(&receipt, Some(&pinned_opts));
        assert_eq!(accepted.verification_status, "verified");
        assert!(accepted.verification_error.is_none());
        assert!(accepted.response_pruning_enabled);
        assert_eq!(accepted.step_up_approvals_verified, 0);
        assert!(accepted.step_up_approvals.is_empty());
    }

    #[test]
    fn inspect_surfaces_step_up_approvals_and_response_pruning_flag_across_formats() {
        use crate::lease::{mint_step_up_approval, StepUpGrant};
        use crate::proxy::{ProxyConfig, ProxySession};
        use ed25519_dalek::SigningKey;

        let t0: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let t1 = t0.checked_add(SignedDuration::from_secs(5)).unwrap();
        let policy = sample_policy(t0);
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());

        let mut session = ProxySession::new(
            &policy,
            ProxyConfig {
                signing_key: Some(sk),
                key_mode: KeyMode::OperatorPinned,
                trusted_pubkey_hex: Some(pub_hex.clone()),
                enable_response_pruning: false,
                fixed_clock: Some(t0),
                ..ProxyConfig::default()
            },
        )
        .unwrap();

        let sk_for_step = SigningKey::from_bytes(&[42u8; 32]);
        let approval = mint_step_up_approval(
            &sk_for_step,
            session.trajectory_id().to_string(),
            session.active_lease_hash().to_string(),
            StepUpGrant {
                add_global_calls: 4,
                extend_ttl_secs: 120,
                clear_taint_labels: BTreeSet::from(["ext_taint\x1b[31m".to_string()]),
            },
            "operator\x1b]0;evil\x07|approved".to_string(),
            t0,
            300,
        )
        .unwrap();
        let expected_id = approval.approval_id.clone();
        session.apply_step_up_approval(approval).unwrap();
        let receipt = session
            .ledger
            .finalize_receipt(&session.lease_chain, t1)
            .unwrap();

        // With allow_unpruned=false, verification fails -> step_up_approvals_verified=0,
        // while response_pruning_enabled=false and step_up_approvals summary are still surfaced!
        let strict_opts = VerifyOptions {
            trusted_pubkey_hex: Some(pub_hex.clone()),
            allow_ephemeral: false,
            allow_unpruned: false,
            deny_step_ups: false,
        };
        let unpruned_rejected = inspect_receipt(&receipt, Some(&strict_opts));
        assert_eq!(unpruned_rejected.verification_status, "failed");
        assert!(!unpruned_rejected.response_pruning_enabled);
        assert_eq!(unpruned_rejected.step_up_approvals_verified, 0);
        assert_eq!(unpruned_rejected.step_up_approvals.len(), 1);

        // With allow_unpruned=true and pinned pubkey, verification succeeds and reports 1 verified step-up.
        let ok_opts = VerifyOptions {
            trusted_pubkey_hex: Some(pub_hex),
            allow_ephemeral: false,
            allow_unpruned: true,
            deny_step_ups: false,
        };
        let report = inspect_receipt(&receipt, Some(&ok_opts));
        assert_eq!(report.verification_status, "verified");
        assert!(report.verification_error.is_none());
        assert!(!report.response_pruning_enabled);
        assert_eq!(report.step_up_approvals_verified, 1);
        assert_eq!(report.step_up_approvals.len(), 1);
        let summary = &report.step_up_approvals[0];
        assert_eq!(summary.approval_id, expected_id);
        assert_eq!(summary.add_global_calls, 4);
        assert_eq!(summary.extend_ttl_secs, 120);
        assert_eq!(summary.clear_taint_labels, vec!["ext_taint".to_string()]);
        assert_eq!(summary.reason, "operator|approved");

        let text = render_inspection(&report, InspectFormat::Text);
        assert!(text.contains("DISABLED (unpruned)"));
        assert!(text.contains("Step-Up Approvals : 1 recorded (1 verified)"));
        assert!(text.contains(&expected_id));
        assert!(!text.contains('\x1b'));

        let md = render_inspection(&report, InspectFormat::Markdown);
        assert!(md.contains("**DISABLED (unpruned)**"));
        assert!(md.contains("| Step-Up Approvals | 1 recorded (1 verified) |"));
        assert!(md.contains("## Step-Up Approvals (1 recorded, 1 verified)"));
        assert!(md.contains("operator\\|approved"));
        assert!(!md.contains('\x1b'));

        let json_str = render_inspection(&report, InspectFormat::Json);
        let parsed: ReceiptInspectionReport = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed, report);
    }
}
