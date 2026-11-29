use crate::enforce::{
    evaluate_tool_call, CompliantNarrowingHint, DriftViolation, EvaluationContext,
};
use crate::lease::{
    verify_lease_chain, AttenuationDelta, CapabilityLease, KeyMode, LeaseChain, LeaseError,
};
use crate::policy::{check_normalized_resource_prefix, DriftAxis, MIN_WIRE_FRAME_BYTES};
use crate::prune::PruningReport;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use jiff::Timestamp;
use rand::Rng;
use rusqlite::{params, Connection, ErrorCode, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Default total elapsed wall-clock budget for a single SQLite ledger operation across
/// BOTH internal `busy_timeout` waits and jittered retry backoff.
pub const DEFAULT_SQLITE_LOCK_BUDGET: Duration = Duration::from_secs(5);

/// Maximum per-attempt SQLite `busy_timeout` slice so retries and lease-expiry checks
/// stay responsive without stalling shutdown or crossing TTL deadlines.
const SQLITE_BUSY_SLICE: Duration = Duration::from_millis(50);

#[derive(Debug, Error)]
pub enum StateError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("lease verification error: {0}")]
    Lease(#[from] LeaseError),
    #[error("receipt verification failed: {0}")]
    ReceiptVerification(String),
    #[error("capability lease expired ({now} > {expires_at}) before ledger commit")]
    LeaseExpiredBeforeCommit {
        now: Timestamp,
        expires_at: Timestamp,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventDecision {
    Allowed,
    Blocked,
    FilteredManifest,
    Attenuated,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireReplyMeta {
    pub wire_bytes_sent: usize,
    pub wire_reply_blake3: Option<String>,
    pub upstream_error_redacted: bool,
    pub forwarded_args_hash: Option<String>,
    pub upstream_tool_error: bool,
    pub manifest_tools_stripped: usize,
    pub eval_timestamp: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize)]
struct AuditEventCanonical<'a> {
    seq: u64,
    timestamp: Timestamp,
    eval_timestamp: Option<Timestamp>,
    event_type: &'a str,
    tool_name: Option<&'a str>,
    tool_args: Option<&'a Map<String, Value>>,
    fsm_state_before: &'a str,
    fsm_state_after: &'a str,
    decision: &'a EventDecision,
    drift_axes: &'a BTreeSet<DriftAxis>,
    violations: &'a [DriftViolation],
    args_hash: Option<&'a str>,
    forwarded_args_hash: Option<&'a str>,
    pruning: Option<&'a PruningReport>,
    narrowing_hint: Option<&'a CompliantNarrowingHint>,
    taint_flags: &'a BTreeSet<String>,
    pre_call_lease_hop: u32,
    lease_hop_index: u32,
    wire_bytes_sent: usize,
    wire_reply_blake3: Option<&'a str>,
    upstream_error_redacted: bool,
    upstream_tool_error: bool,
    manifest_tools_stripped: usize,
    prev_event_hash: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_timestamp: Option<Timestamp>,
    pub event_type: String,
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_args: Option<Map<String, Value>>,
    pub fsm_state_before: String,
    pub fsm_state_after: String,
    pub decision: EventDecision,
    pub drift_axes: BTreeSet<DriftAxis>,
    pub violations: Vec<DriftViolation>,
    pub args_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_args_hash: Option<String>,
    pub pruning: Option<PruningReport>,
    pub narrowing_hint: Option<CompliantNarrowingHint>,
    pub taint_flags: BTreeSet<String>,
    pub pre_call_lease_hop: u32,
    pub lease_hop_index: u32,
    #[serde(default)]
    pub wire_bytes_sent: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_reply_blake3: Option<String>,
    #[serde(default)]
    pub upstream_error_redacted: bool,
    #[serde(default)]
    pub upstream_tool_error: bool,
    #[serde(default)]
    pub manifest_tools_stripped: usize,
    pub prev_event_hash: String,
    pub event_hash: String,
}

impl AuditEvent {
    pub fn compute_hash(&self) -> String {
        let body = AuditEventCanonical {
            seq: self.seq,
            timestamp: self.timestamp,
            eval_timestamp: self.eval_timestamp,
            event_type: &self.event_type,
            tool_name: self.tool_name.as_deref(),
            tool_args: self.tool_args.as_ref(),
            fsm_state_before: &self.fsm_state_before,
            fsm_state_after: &self.fsm_state_after,
            decision: &self.decision,
            drift_axes: &self.drift_axes,
            violations: &self.violations,
            args_hash: self.args_hash.as_deref(),
            forwarded_args_hash: self.forwarded_args_hash.as_deref(),
            pruning: self.pruning.as_ref(),
            narrowing_hint: self.narrowing_hint.as_ref(),
            taint_flags: &self.taint_flags,
            pre_call_lease_hop: self.pre_call_lease_hop,
            lease_hop_index: self.lease_hop_index,
            wire_bytes_sent: self.wire_bytes_sent,
            wire_reply_blake3: self.wire_reply_blake3.as_deref(),
            upstream_error_redacted: self.upstream_error_redacted,
            upstream_tool_error: self.upstream_tool_error,
            manifest_tools_stripped: self.manifest_tools_stripped,
            prev_event_hash: &self.prev_event_hash,
        };
        let bytes =
            serde_json::to_vec(&body).expect("AuditEvent canonical serialization infallible");
        blake3::hash(&bytes).to_hex().to_string()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptSummary {
    pub total_tool_calls: usize,
    pub allowed_calls: usize,
    pub blocked_calls: usize,
    pub manifest_tools_stripped: usize,
    pub drift_attempts_by_axis: BTreeMap<DriftAxis, usize>,
    pub total_fields_stripped: usize,
    pub total_records_trimmed: usize,
    pub total_out_of_scope_records_dropped: usize,
    pub total_out_of_horizon_records_dropped: usize,
    pub total_pii_redactions: usize,
    pub unstructured_payloads_blocked: usize,
    #[serde(default)]
    pub non_text_items_blocked: usize,
    #[serde(default)]
    pub blocked_mcp_methods: usize,
    pub total_logical_records_delivered: usize,
    pub total_bytes_delivered: usize,
    #[serde(default)]
    pub total_wire_bytes_to_client: usize,
    #[serde(default)]
    pub upstream_errors_redacted: usize,
    #[serde(default)]
    pub server_notifications_dropped: usize,
    pub byte_budget_truncations: usize,
    pub lease_hops: usize,
    pub final_fsm_state: String,
    pub active_taints: BTreeSet<String>,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
struct ReceiptCanonicalBody<'a> {
    schema_version: &'a str,
    trajectory_id: &'a str,
    policy_id: &'a str,
    policy_hash: &'a str,
    started_at: Timestamp,
    finished_at: Timestamp,
    verifying_key_hex: &'a str,
    key_mode: KeyMode,
    response_pruning_enabled: bool,
    summary: &'a ReceiptSummary,
    lease_chain: &'a [CapabilityLease],
    events: &'a [AuditEvent],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceReceipt {
    pub schema_version: String,
    pub trajectory_id: String,
    pub policy_id: String,
    pub policy_hash: String,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub verifying_key_hex: String,
    #[serde(default)]
    pub key_mode: KeyMode,
    #[serde(default = "default_true_flag")]
    pub response_pruning_enabled: bool,
    pub summary: ReceiptSummary,
    pub lease_chain: Vec<CapabilityLease>,
    pub events: Vec<AuditEvent>,
    pub receipt_hash: String,
    pub receipt_signature_hex: String,
}

impl ComplianceReceipt {
    pub fn compute_hash(&self) -> String {
        let body = ReceiptCanonicalBody {
            schema_version: &self.schema_version,
            trajectory_id: &self.trajectory_id,
            policy_id: &self.policy_id,
            policy_hash: &self.policy_hash,
            started_at: self.started_at,
            finished_at: self.finished_at,
            verifying_key_hex: &self.verifying_key_hex,
            key_mode: self.key_mode,
            response_pruning_enabled: self.response_pruning_enabled,
            summary: &self.summary,
            lease_chain: &self.lease_chain,
            events: &self.events,
        };
        let bytes = serde_json::to_vec(&body)
            .expect("ComplianceReceipt canonical serialization infallible");
        blake3::hash(&bytes).to_hex().to_string()
    }

    pub fn write_to_path(&self, path: &Path) -> Result<(), StateError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let formatted = serde_json::to_string_pretty(self)?;
        fs::write(path, formatted)?;
        Ok(())
    }

    pub fn read_from_path(path: &Path) -> Result<Self, StateError> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }
}

/// Output of two-layer offline receipt verification (Layer 1 Structural + Layer 2 Semantic Replay).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptVerificationReport {
    pub layer1_structural_ok: bool,
    pub layer2_semantic_replay_ok: bool,
    pub layer2_recount_ok: bool,
    pub lease_hops_verified: usize,
    pub events_hash_verified: usize,
    pub tool_calls_replayed: usize,
    pub budget_overruns_detected: usize,
}

/// Trust anchor options for offline receipt verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Expected operator-pinned Ed25519 verifying key hex (64 hex chars).
    pub trusted_pubkey_hex: Option<String>,
    /// Permit verifying receipts signed with self-asserted ephemeral keys (when `trusted_pubkey_hex` is `None`).
    pub allow_ephemeral: bool,
    /// Permit verifying receipts recorded with wire-level response pruning disabled (`--no-response-pruning`).
    pub allow_unpruned: bool,
}

/// Convenience wrapper verifying both Layer 1 (cryptographic/structural) and Layer 2 (semantic replay + recount)
/// with ephemeral keys allowed (for local/in-process library and benchmark callers).
pub fn verify_receipt(receipt: &ComplianceReceipt) -> Result<(), StateError> {
    verify_receipt_detailed(receipt).map(|_| ())
}

/// Full two-layer offline auditor with ephemeral keys permitted by default (delegates to `verify_receipt_with_options`).
pub fn verify_receipt_detailed(
    receipt: &ComplianceReceipt,
) -> Result<ReceiptVerificationReport, StateError> {
    verify_receipt_with_options(
        receipt,
        &VerifyOptions {
            trusted_pubkey_hex: None,
            allow_ephemeral: true,
            allow_unpruned: false,
        },
    )
}

/// Full two-layer offline auditor with operator-pinned key trust verification:
/// - Trust check: enforces `--trusted-pubkey` match or rejects ephemeral keys unless `allow_ephemeral` is true,
///   and rejects unpruned receipts (`response_pruning_enabled == false`) unless `allow_unpruned` is true.
/// - Layer 1 (Structural): Ed25519 signatures, BLAKE3 receipt/lease/event chains, strict monotonic hop partial order.
/// - Layer 2 (Semantic Replay + Independent Recount): re-executes `evaluate_tool_call` on every recorded
///   tool call and replays MCP method/resource gates against exact pre-call lease hops, FSM state, taint set,
///   entity closure, monotonic timestamps, wire reply metadata, and pre-debit call/record/byte budgets, then
///   independently recounts `ReceiptSummary`.
pub fn verify_receipt_with_options(
    receipt: &ComplianceReceipt,
    opts: &VerifyOptions,
) -> Result<ReceiptVerificationReport, StateError> {
    // ------------------------------------------------------------------
    // LAYER 0: SIGNING KEY TRUST & PRUNING ATTESTATION POLICY
    // ------------------------------------------------------------------
    if let Some(expected) = &opts.trusted_pubkey_hex {
        let expected_trimmed = expected.trim();
        if !receipt
            .verifying_key_hex
            .eq_ignore_ascii_case(expected_trimmed)
        {
            return Err(StateError::ReceiptVerification(format!(
                "untrusted receipt signing key: expected {}, found {}",
                expected_trimmed, receipt.verifying_key_hex
            )));
        }
    } else if !opts.allow_ephemeral {
        return Err(StateError::ReceiptVerification(format!(
            "unpinned receipt verification rejected (key_mode={:?}): no --trusted-pubkey trust anchor supplied; pass --trusted-pubkey <hex-or-path> to pin an operator verifying key, or pass --allow-ephemeral to permit unpinned verification",
            receipt.key_mode
        )));
    }
    if !receipt.response_pruning_enabled && !opts.allow_unpruned {
        return Err(StateError::ReceiptVerification(
            "unpruned receipt verification rejected (response_pruning_enabled=false): wire-level response pruning was disabled during this session; pass --allow-unpruned to permit verifying an unpruned receipt"
                .into(),
        ));
    }

    // ------------------------------------------------------------------
    // LAYER 1: STRUCTURAL & CRYPTOGRAPHIC INTEGRITY
    // ------------------------------------------------------------------
    if receipt.schema_version != "1" {
        return Err(StateError::ReceiptVerification(format!(
            "unsupported receipt schema_version '{}'",
            receipt.schema_version
        )));
    }

    let vk_bytes = hex::decode(&receipt.verifying_key_hex)
        .map_err(|e| StateError::ReceiptVerification(format!("invalid verifying_key_hex: {e}")))?;
    let vk_arr: [u8; 32] = vk_bytes.try_into().map_err(|_| {
        StateError::ReceiptVerification("verifying key must be exactly 32 bytes".into())
    })?;
    let vk = VerifyingKey::from_bytes(&vk_arr).map_err(|e| {
        StateError::ReceiptVerification(format!("invalid Ed25519 verifying key: {e}"))
    })?;

    // 1a. Verify receipt digest and signature
    let computed_receipt_hash = receipt.compute_hash();
    if computed_receipt_hash != receipt.receipt_hash {
        return Err(StateError::ReceiptVerification(format!(
            "receipt_hash mismatch: expected {}, computed {}",
            receipt.receipt_hash, computed_receipt_hash
        )));
    }
    let sig_bytes = hex::decode(&receipt.receipt_signature_hex).map_err(|e| {
        StateError::ReceiptVerification(format!("invalid receipt_signature_hex: {e}"))
    })?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        StateError::ReceiptVerification("receipt signature must be 64 bytes".into())
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(receipt.receipt_hash.as_bytes(), &sig)
        .map_err(|e| {
            StateError::ReceiptVerification(format!("receipt signature verification failed: {e}"))
        })?;

    // 1b. Verify full monotonic Ed25519 lease chain
    verify_lease_chain(&receipt.lease_chain, &vk)?;
    let root_lease = receipt
        .lease_chain
        .first()
        .ok_or_else(|| StateError::ReceiptVerification("lease_chain is empty".into()))?;
    if root_lease.policy_hash != receipt.policy_hash {
        return Err(StateError::ReceiptVerification(
            "root lease policy_hash does not match receipt policy_hash".into(),
        ));
    }
    if root_lease.trajectory_id != receipt.trajectory_id {
        return Err(StateError::ReceiptVerification(format!(
            "root lease trajectory_id '{}' does not match receipt trajectory_id '{}'",
            root_lease.trajectory_id, receipt.trajectory_id
        )));
    }
    if receipt.started_at != root_lease.issued_at {
        return Err(StateError::ReceiptVerification(format!(
            "receipt started_at {} does not match root lease issued_at {}",
            receipt.started_at, root_lease.issued_at
        )));
    }
    if receipt.started_at > receipt.finished_at {
        return Err(StateError::ReceiptVerification(format!(
            "receipt started_at {} > finished_at {}",
            receipt.started_at, receipt.finished_at
        )));
    }

    // 1c. Verify event BLAKE3 hash chain
    let mut prev_hash = "GENESIS".to_string();
    for (idx, ev) in receipt.events.iter().enumerate() {
        if ev.seq != (idx as u64) + 1 {
            return Err(StateError::ReceiptVerification(format!(
                "non-contiguous event seq at index {idx}: found {}",
                ev.seq
            )));
        }
        if ev.prev_event_hash != prev_hash {
            return Err(StateError::ReceiptVerification(format!(
                "broken event hash chain at seq {}: expected prev {}, found {}",
                ev.seq, prev_hash, ev.prev_event_hash
            )));
        }
        let computed = ev.compute_hash();
        if computed != ev.event_hash {
            return Err(StateError::ReceiptVerification(format!(
                "tampered event payload at seq {}: expected {}, computed {}",
                ev.seq, ev.event_hash, computed
            )));
        }
        prev_hash = ev.event_hash.clone();
    }

    // ------------------------------------------------------------------
    // LAYER 2: OFFLINE SEMANTIC POLICY-ENFORCEMENT REPLAY + RECOUNT
    // ------------------------------------------------------------------
    let mut replayed_fsm = root_lease.bounds.tools.initial_state.clone();
    let mut replayed_taints: BTreeSet<String> = BTreeSet::new();
    let mut replayed_entities: BTreeSet<String> = BTreeSet::new();
    let mut prev_timestamp = root_lease.issued_at;
    let mut replayed_initialized = false;
    let mut expected_hop: u32 = 0;
    let mut tool_calls_replayed: usize = 0;

    let mut recount = ReceiptSummary {
        manifest_tools_stripped: 0,
        lease_hops: receipt.lease_chain.len(),
        ..Default::default()
    };

    for ev in &receipt.events {
        if ev.timestamp < prev_timestamp || ev.timestamp > receipt.finished_at {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: event timestamp {} outside valid monotonic range [{}, {}]",
                ev.seq, ev.timestamp, prev_timestamp, receipt.finished_at
            )));
        }
        if let Some(et) = ev.eval_timestamp {
            if et < root_lease.issued_at || et > ev.timestamp {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: eval_timestamp {} outside valid range [root issued_at {}, event timestamp {}]",
                    ev.seq, et, root_lease.issued_at, ev.timestamp
                )));
            }
        }
        if (ev.pre_call_lease_hop as usize) >= receipt.lease_chain.len()
            || (ev.lease_hop_index as usize) >= receipt.lease_chain.len()
        {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: lease hop index out of bounds (pre={}, post={}, chain_len={})",
                ev.seq,
                ev.pre_call_lease_hop,
                ev.lease_hop_index,
                receipt.lease_chain.len()
            )));
        }
        if ev.pre_call_lease_hop != expected_hop {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: expected pre_call_lease_hop {}, found {}",
                ev.seq, expected_hop, ev.pre_call_lease_hop
            )));
        }
        if ev.lease_hop_index < ev.pre_call_lease_hop {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: lease hop regressed from {} to {}",
                ev.seq, ev.pre_call_lease_hop, ev.lease_hop_index
            )));
        }
        if ev.fsm_state_before != replayed_fsm {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: fsm_state_before '{}' does not match replayed state '{}'",
                ev.seq, ev.fsm_state_before, replayed_fsm
            )));
        }

        if ev.event_type == "tools/call" {
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            if !pre_hop
                .bounds
                .tools
                .allowed_mcp_methods
                .contains("tools/call")
            {
                if ev.decision != EventDecision::Blocked {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: tools/call marked {:?} while disabled in allowed_mcp_methods",
                        ev.seq, ev.decision
                    )));
                }
                recount.total_tool_calls += 1;
                recount.blocked_calls += 1;
                for ax in &ev.drift_axes {
                    *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
                }
                if ev.fsm_state_after != replayed_fsm {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: blocked disabled tools/call mutated FSM state",
                        ev.seq
                    )));
                }
                if ev.lease_hop_index != ev.pre_call_lease_hop {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: blocked disabled tools/call mutated lease hop",
                        ev.seq
                    )));
                }
                if ev.taint_flags != replayed_taints {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: blocked disabled tools/call mutated taint set",
                        ev.seq
                    )));
                }
            } else if ev.decision == EventDecision::Blocked
                && ev.tool_args.is_none()
                && ev
                    .violations
                    .iter()
                    .any(|v| v.code == "invalid_request_shape")
            {
                // Fail-closed malformed `tools/call` rejected before evaluate_tool_call
                // (e.g., non-object params or non-object params.arguments such as an array).
                recount.total_tool_calls += 1;
                recount.blocked_calls += 1;
                for ax in &ev.drift_axes {
                    *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
                }
                if ev.fsm_state_after != replayed_fsm {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: blocked malformed tools/call mutated FSM state",
                        ev.seq
                    )));
                }
                if ev.lease_hop_index != ev.pre_call_lease_hop {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: blocked malformed tools/call mutated lease hop",
                        ev.seq
                    )));
                }
                if ev.taint_flags != replayed_taints {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: blocked malformed tools/call mutated taint set",
                        ev.seq
                    )));
                }
            } else {
                if ev.decision != EventDecision::Allowed && ev.decision != EventDecision::Blocked {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: invalid decision {:?} for tools/call",
                        ev.seq, ev.decision
                    )));
                }
                tool_calls_replayed += 1;
                recount.total_tool_calls += 1;

                let tool_name = ev.tool_name.as_deref().ok_or_else(|| {
                    StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: tools/call missing tool_name",
                        ev.seq
                    ))
                })?;
                let args = ev.tool_args.as_ref().ok_or_else(|| {
                    StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: tools/call missing tool_args for semantic replay",
                        ev.seq
                    ))
                })?;

                // Recompute args_hash from canonical tool_args
                let args_bytes = serde_json::to_vec(args)?;
                let computed_args_hash = blake3::hash(&args_bytes).to_hex().to_string();
                if ev.args_hash.as_deref() != Some(computed_args_hash.as_str()) {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: args_hash mismatch against tool_args",
                        ev.seq
                    )));
                }

                let post_hop = &receipt.lease_chain[ev.lease_hop_index as usize];

                if ev.decision == EventDecision::Allowed {
                    if ev.eval_timestamp.is_none() {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): allowed tools/call missing eval_timestamp",
                            ev.seq, tool_name
                        )));
                    }
                    if ev.timestamp > pre_hop.expires_at {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): allowed tools/call timestamp {} exceeds lease expires_at {}",
                            ev.seq, tool_name, ev.timestamp, pre_hop.expires_at
                        )));
                    }
                }

                let ctx = EvaluationContext {
                    current_fsm_state: replayed_fsm.clone(),
                    active_taints: replayed_taints.clone(),
                    observed_entities: replayed_entities.clone(),
                    now: ev.eval_timestamp.unwrap_or(ev.timestamp),
                };
                let replayed_eval = evaluate_tool_call(pre_hop, tool_name, args, &ctx);

                let recorded_allowed = ev.decision == EventDecision::Allowed;
                if replayed_eval.allowed != recorded_allowed {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {} ({}): policy verdict mismatch! replayed allowed={}, recorded decision={:?}, replayed violations={:?}",
                        ev.seq, tool_name, replayed_eval.allowed, ev.decision, replayed_eval.violations
                    )));
                }
                if replayed_eval.drift_axes != ev.drift_axes {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {} ({}): drift_axes mismatch! replayed {:?}, recorded {:?}",
                        ev.seq, tool_name, replayed_eval.drift_axes, ev.drift_axes
                    )));
                }
                if replayed_eval.violations != ev.violations {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {} ({}): violations mismatch between replay and receipt",
                        ev.seq, tool_name
                    )));
                }

                if recorded_allowed {
                    recount.allowed_calls += 1;
                    if ev.wire_bytes_sent == 0 || ev.wire_reply_blake3.is_none() {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): allowed tools/call must record wire_bytes_sent > 0 and wire_reply_blake3",
                            ev.seq, tool_name
                        )));
                    }

                    // Require and verify forwarded_args_hash matches canonical re-serialized arguments
                    let Some(recorded_fwd_hash) = ev.forwarded_args_hash.as_deref() else {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): allowed tools/call missing forwarded_args_hash",
                            ev.seq, tool_name
                        )));
                    };
                    let canon_bytes = serde_json::to_vec(&replayed_eval.canonical_arguments)?;
                    let computed_fwd_hash = blake3::hash(&canon_bytes).to_hex().to_string();
                    if recorded_fwd_hash != computed_fwd_hash {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): forwarded_args_hash mismatch against canonical_arguments",
                            ev.seq, tool_name
                        )));
                    }

                    let upstream_failed = ev.upstream_error_redacted || ev.upstream_tool_error;
                    if upstream_failed {
                        // Upstream JSON-RPC error or tool isError=true MUST NOT advance FSM,
                        // lock entity scope, apply post-call taints, or deliver upstream payload/records.
                        if ev.pruning.is_some() {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): upstream error cannot carry pruning payload",
                                ev.seq, tool_name
                            )));
                        }
                        if ev.fsm_state_after != replayed_fsm {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): upstream error mutated FSM state '{}' -> '{}'",
                                ev.seq, tool_name, replayed_fsm, ev.fsm_state_after
                            )));
                        }
                        if ev.taint_flags != replayed_taints {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): upstream error mutated taint_flags {:?} != replayed {:?}",
                                ev.seq, tool_name, ev.taint_flags, replayed_taints
                            )));
                        }
                    } else {
                        if receipt.response_pruning_enabled && ev.pruning.is_none() {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): allowed non-error tools/call missing pruning report while response_pruning_enabled=true",
                                ev.seq, tool_name
                            )));
                        }
                        if ev.fsm_state_after != replayed_eval.next_fsm_state {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): fsm_state_after '{}' != replayed '{}'",
                                ev.seq, tool_name, ev.fsm_state_after, replayed_eval.next_fsm_state
                            )));
                        }
                        if let Some(ent) = &replayed_eval.referenced_entity {
                            replayed_entities.insert(ent.clone());
                        }
                        if let Some(pr) = &ev.pruning {
                            for ent in &pr.observed_entities_post_prune {
                                replayed_entities.insert(ent.clone());
                            }
                        }
                        // Verify scope.lock_entity_on_first_read post-call attenuation
                        if pre_hop.bounds.scope.lock_entity_on_first_read {
                            if let Some(ent) = &replayed_eval.referenced_entity {
                                let currently_wide = pre_hop
                                    .bounds
                                    .scope
                                    .allowed_entities
                                    .as_ref()
                                    .is_none_or(|s| s.len() > 1);
                                if currently_wide
                                    && !post_hop
                                        .bounds
                                        .scope
                                        .allowed_entities
                                        .as_ref()
                                        .is_some_and(|s| s.len() == 1 && s.contains(ent))
                                {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} ({}): post-call failed to lock scope.allowed_entities to ['{}'] (found {:?})",
                                        ev.seq, tool_name, ent, post_hop.bounds.scope.allowed_entities
                                    )));
                                }
                            }
                        }
                        // Replay post-call taint propagation & verify post-call lease attenuations
                        if let Some(post_rule) = pre_hop
                            .bounds
                            .tools
                            .tool_rules
                            .get(tool_name)
                            .and_then(|r| r.post_call.as_ref())
                        {
                            for lbl in &post_rule.add_taint_labels {
                                replayed_taints.insert(lbl.clone());
                            }
                            for revoked in &post_rule.revoke_tools {
                                if post_hop.bounds.tools.allowed_tools.contains(revoked) {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} ({}): post_call failed to revoke tool '{}'",
                                        ev.seq, tool_name, revoked
                                    )));
                                }
                            }
                            if let Some(tight) = post_rule.tighten_max_records {
                                if !post_hop
                                    .bounds
                                    .data
                                    .max_records
                                    .is_some_and(|mr| mr <= tight)
                                {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} ({}): post_call failed to tighten data.max_records to <= {} (found {:?})",
                                        ev.seq, tool_name, tight, post_hop.bounds.data.max_records
                                    )));
                                }
                            }
                        }
                        if ev.taint_flags != replayed_taints {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): taint_flags {:?} != replayed {:?}",
                                ev.seq, tool_name, ev.taint_flags, replayed_taints
                            )));
                        }
                    }

                    if let Some(pr) = &ev.pruning {
                        // Verify strict 0-overrun cumulative row budget
                        if let Some(pre_r) = pre_hop.bounds.remaining_cumulative_records {
                            if pr.logical_records_delivered > pre_r {
                                return Err(StateError::ReceiptVerification(format!(
                                    "semantic replay seq {} ({}): cumulative record overrun ({} > {})",
                                    ev.seq, tool_name, pr.logical_records_delivered, pre_r
                                )));
                            }
                            if let Some(post_r) = post_hop.bounds.remaining_cumulative_records {
                                let expected_max_post =
                                    pre_r.saturating_sub(pr.logical_records_delivered);
                                if post_r > expected_max_post {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} ({}): post-call remaining_cumulative_records {} not properly debited (expected <= {})",
                                        ev.seq, tool_name, post_r, expected_max_post
                                    )));
                                }
                            }
                        }
                    }
                    // Verify strict 0-overrun cumulative byte budget across BOTH pruned payload
                    // and outbound wire bytes (NO `.min(pre_b)` clamp!).
                    if let Some(pre_b) = pre_hop.bounds.remaining_cumulative_bytes {
                        if ev.wire_bytes_sent > pre_b {
                            return Err(StateError::ReceiptVerification(format!(
                                "cumulative wire byte overrun: seq {} ({}) sent {} bytes > remaining {}",
                                ev.seq, tool_name, ev.wire_bytes_sent, pre_b
                            )));
                        }
                        if let Some(pr) = &ev.pruning {
                            if pr.delivered_bytes > pre_b {
                                return Err(StateError::ReceiptVerification(format!(
                                    "semantic replay seq {} ({}): cumulative byte overrun ({} > {})",
                                    ev.seq, tool_name, pr.delivered_bytes, pre_b
                                )));
                            }
                        }
                        let required_debit = ev
                            .pruning
                            .as_ref()
                            .map_or(0, |pr| pr.delivered_bytes)
                            .max(ev.wire_bytes_sent);
                        if let Some(post_b) = post_hop.bounds.remaining_cumulative_bytes {
                            let expected_max_post = pre_b - required_debit;
                            if post_b > expected_max_post {
                                return Err(StateError::ReceiptVerification(format!(
                                    "semantic replay seq {} ({}): post-call remaining_cumulative_bytes {} not properly debited (expected <= {})",
                                    ev.seq, tool_name, post_b, expected_max_post
                                )));
                            }
                        }
                    }
                    // Verify strict global & per-tool call budget debits
                    if let Some(pre_calls) = pre_hop.bounds.remaining_global_calls {
                        if pre_calls == 0 {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): allowed call with 0 remaining_global_calls",
                                ev.seq, tool_name
                            )));
                        }
                        if post_hop.bounds.remaining_global_calls != Some(pre_calls - 1) {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): remaining_global_calls not decremented ({:?} -> {:?})",
                                ev.seq,
                                tool_name,
                                pre_hop.bounds.remaining_global_calls,
                                post_hop.bounds.remaining_global_calls
                            )));
                        }
                    }
                    if let Some(&pre_tool_calls) =
                        pre_hop.bounds.remaining_tool_calls.get(tool_name)
                    {
                        if pre_tool_calls == 0 {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} ({}): allowed call with 0 remaining_tool_calls",
                                ev.seq, tool_name
                            )));
                        }
                        match post_hop.bounds.remaining_tool_calls.get(tool_name).copied() {
                            Some(post_tool_calls) if post_tool_calls < pre_tool_calls => {}
                            other => {
                                return Err(StateError::ReceiptVerification(format!(
                                    "semantic replay seq {} ({}): remaining_tool_calls not decremented (Some({}) -> {:?})",
                                    ev.seq, tool_name, pre_tool_calls, other
                                )));
                            }
                        }
                    }
                } else {
                    recount.blocked_calls += 1;
                    for ax in &ev.drift_axes {
                        *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
                    }
                    if ev.fsm_state_after != replayed_fsm {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): blocked call mutated FSM state",
                            ev.seq, tool_name
                        )));
                    }
                    if ev.lease_hop_index != ev.pre_call_lease_hop {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): blocked call mutated lease hop",
                            ev.seq, tool_name
                        )));
                    }
                    if ev.taint_flags != replayed_taints {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): blocked call mutated taint set",
                            ev.seq, tool_name
                        )));
                    }
                }
            }
        } else if ev.event_type == "resources/read" {
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            let post_hop = &receipt.lease_chain[ev.lease_hop_index as usize];
            let method_allowed = pre_hop.bounds.tools.allow_resources_read
                || pre_hop
                    .bounds
                    .tools
                    .allowed_mcp_methods
                    .contains("resources/read");

            if let Some(args) = &ev.tool_args {
                let args_bytes = serde_json::to_vec(args)?;
                let computed_args_hash = blake3::hash(&args_bytes).to_hex().to_string();
                if let Some(recorded_hash) = ev.args_hash.as_deref() {
                    if recorded_hash != computed_args_hash {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: resources/read args_hash mismatch",
                            ev.seq
                        )));
                    }
                }
            }

            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: resources/read mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: resources/read mutated taint set",
                    ev.seq
                )));
            }

            match &ev.decision {
                EventDecision::Allowed => {
                    if !method_allowed {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: resources/read allowed while disabled in lease",
                            ev.seq
                        )));
                    }
                    if ev.timestamp > pre_hop.expires_at {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: resources/read allowed after lease expiration",
                            ev.seq
                        )));
                    }
                    let args = ev.tool_args.as_ref().ok_or_else(|| {
                        StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: allowed resources/read missing tool_args",
                            ev.seq
                        ))
                    })?;
                    let Some(recorded_args_hash) = ev.args_hash.as_deref() else {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: allowed resources/read missing args_hash",
                            ev.seq
                        )));
                    };
                    let args_bytes = serde_json::to_vec(args)?;
                    let computed_args_hash = blake3::hash(&args_bytes).to_hex().to_string();
                    if recorded_args_hash != computed_args_hash {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: resources/read args_hash mismatch against tool_args",
                            ev.seq
                        )));
                    }
                    let uri = args.get("uri").and_then(|v| v.as_str()).ok_or_else(|| {
                        StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: allowed resources/read missing params.uri",
                            ev.seq
                        ))
                    })?;
                    let normalized_path = match check_normalized_resource_prefix(
                        uri,
                        pre_hop.bounds.scope.allowed_prefixes.as_ref(),
                    ) {
                        Ok(p) => p,
                        Err(code) => {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {}: resources/read allowed out-of-scope URI '{}' ({code})",
                                ev.seq, uri
                            )));
                        }
                    };
                    let canonical_uri = if uri
                        .as_bytes()
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b"file://"))
                    {
                        format!("file://{normalized_path}")
                    } else {
                        normalized_path
                    };
                    let Some(recorded_fwd_hash) = ev.forwarded_args_hash.as_deref() else {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: allowed resources/read missing forwarded_args_hash",
                            ev.seq
                        )));
                    };
                    let mut fwd_map = Map::new();
                    fwd_map.insert("uri".into(), Value::String(canonical_uri));
                    let fwd_bytes = serde_json::to_vec(&fwd_map)?;
                    let computed_fwd_hash = blake3::hash(&fwd_bytes).to_hex().to_string();
                    if recorded_fwd_hash != computed_fwd_hash {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: resources/read forwarded_args_hash mismatch",
                            ev.seq
                        )));
                    }
                    if pre_hop.bounds.remaining_cumulative_records == Some(0) {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: resources/read allowed with 0 remaining_cumulative_records",
                            ev.seq
                        )));
                    }
                    if pre_hop
                        .bounds
                        .remaining_cumulative_bytes
                        .is_some_and(|b| b < MIN_WIRE_FRAME_BYTES)
                    {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: resources/read allowed with < {} remaining_cumulative_bytes ({:?})",
                            ev.seq, MIN_WIRE_FRAME_BYTES, pre_hop.bounds.remaining_cumulative_bytes
                        )));
                    }
                    if ev.wire_bytes_sent == 0 || ev.wire_reply_blake3.is_none() {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} (resources/read): allowed resources/read must record wire_bytes_sent > 0 and wire_reply_blake3",
                            ev.seq
                        )));
                    }
                    if (ev.upstream_error_redacted || ev.upstream_tool_error)
                        && ev.pruning.is_some()
                    {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} (resources/read): upstream error cannot carry pruning payload",
                            ev.seq
                        )));
                    }
                    if receipt.response_pruning_enabled
                        && !ev.upstream_error_redacted
                        && !ev.upstream_tool_error
                        && ev.pruning.is_none()
                    {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} (resources/read): allowed non-error resources/read missing pruning report while response_pruning_enabled=true",
                            ev.seq
                        )));
                    }
                    if let Some(pr) = &ev.pruning {
                        for ent in &pr.observed_entities_post_prune {
                            replayed_entities.insert(ent.clone());
                        }
                        if let Some(pre_r) = pre_hop.bounds.remaining_cumulative_records {
                            if pr.logical_records_delivered > pre_r {
                                return Err(StateError::ReceiptVerification(format!(
                                    "semantic replay seq {} (resources/read): cumulative record overrun ({} > {})",
                                    ev.seq, pr.logical_records_delivered, pre_r
                                )));
                            }
                            if let Some(post_r) = post_hop.bounds.remaining_cumulative_records {
                                let expected_max_post =
                                    pre_r.saturating_sub(pr.logical_records_delivered);
                                if post_r > expected_max_post {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} (resources/read): post-call remaining_cumulative_records {} not properly debited (expected <= {})",
                                        ev.seq, post_r, expected_max_post
                                    )));
                                }
                            }
                        }
                    }
                    if let Some(pre_b) = pre_hop.bounds.remaining_cumulative_bytes {
                        if ev.wire_bytes_sent > pre_b {
                            return Err(StateError::ReceiptVerification(format!(
                                "cumulative wire byte overrun: seq {} (resources/read) sent {} bytes > remaining {}",
                                ev.seq, ev.wire_bytes_sent, pre_b
                            )));
                        }
                        if let Some(pr) = &ev.pruning {
                            if pr.delivered_bytes > pre_b {
                                return Err(StateError::ReceiptVerification(format!(
                                    "semantic replay seq {} (resources/read): cumulative byte overrun ({} > {})",
                                    ev.seq, pr.delivered_bytes, pre_b
                                )));
                            }
                        }
                        let required_debit = ev
                            .pruning
                            .as_ref()
                            .map_or(0, |pr| pr.delivered_bytes)
                            .max(ev.wire_bytes_sent);
                        if let Some(post_b) = post_hop.bounds.remaining_cumulative_bytes {
                            let expected_max_post = pre_b - required_debit;
                            if post_b > expected_max_post {
                                return Err(StateError::ReceiptVerification(format!(
                                    "semantic replay seq {} (resources/read): post-call remaining_cumulative_bytes {} not properly debited (expected <= {})",
                                    ev.seq, post_b, expected_max_post
                                )));
                            }
                        }
                    }
                }
                EventDecision::Blocked => {
                    recount.blocked_mcp_methods += 1;
                    for ax in &ev.drift_axes {
                        *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
                    }
                    if ev.lease_hop_index != ev.pre_call_lease_hop {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: blocked resources/read mutated lease hop",
                            ev.seq
                        )));
                    }
                }
                other => {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: invalid decision {:?} for resources/read",
                        ev.seq, other
                    )));
                }
            }
        } else if ev.event_type == "resources/list" || ev.event_type == "resources/templates/list" {
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            let post_hop = &receipt.lease_chain[ev.lease_hop_index as usize];
            let method_allowed = pre_hop.bounds.tools.allow_resources_read
                || pre_hop
                    .bounds
                    .tools
                    .allowed_mcp_methods
                    .contains(ev.event_type.as_str());

            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated FSM state",
                    ev.seq, ev.event_type
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated taint set",
                    ev.seq, ev.event_type
                )));
            }

            match ev.decision {
                EventDecision::Allowed | EventDecision::FilteredManifest => {
                    if !method_allowed {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: {} allowed while disabled in lease",
                            ev.seq, ev.event_type
                        )));
                    }
                    if ev.timestamp > pre_hop.expires_at {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: {} allowed after lease expiration",
                            ev.seq, ev.event_type
                        )));
                    }
                    if ev.wire_bytes_sent == 0 || ev.wire_reply_blake3.is_none() {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): client-bound reply must record wire_bytes_sent > 0 and wire_reply_blake3",
                            ev.seq, ev.event_type
                        )));
                    }
                    if let Some(pre_b) = pre_hop.bounds.remaining_cumulative_bytes {
                        if ev.wire_bytes_sent > pre_b {
                            return Err(StateError::ReceiptVerification(format!(
                                "cumulative wire byte overrun: seq {} ({}) sent {} bytes > remaining {}",
                                ev.seq, ev.event_type, ev.wire_bytes_sent, pre_b
                            )));
                        }
                        if ev.wire_bytes_sent > 0 {
                            if let Some(post_b) = post_hop.bounds.remaining_cumulative_bytes {
                                let expected_max_post = pre_b - ev.wire_bytes_sent;
                                if post_b > expected_max_post {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} ({}): post-call remaining_cumulative_bytes {} not properly debited (expected <= {})",
                                        ev.seq, ev.event_type, post_b, expected_max_post
                                    )));
                                }
                            }
                        }
                    }
                }
                EventDecision::Blocked => {
                    recount.blocked_mcp_methods += 1;
                    for ax in &ev.drift_axes {
                        *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
                    }
                    if ev.lease_hop_index != ev.pre_call_lease_hop {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: blocked {} mutated lease hop",
                            ev.seq, ev.event_type
                        )));
                    }
                }
                EventDecision::Attenuated => {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: invalid decision Attenuated for {}",
                        ev.seq, ev.event_type
                    )));
                }
            }
        } else if ev.event_type == "server/notification_dropped" {
            if ev.decision != EventDecision::Blocked {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_dropped must have Blocked decision",
                    ev.seq
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_dropped mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_dropped mutated taint set",
                    ev.seq
                )));
            }
            if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_dropped mutated lease hop",
                    ev.seq
                )));
            }
            if ev.wire_bytes_sent != 0 {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: dropped server notification must send 0 wire bytes (found {})",
                    ev.seq, ev.wire_bytes_sent
                )));
            }
            recount.server_notifications_dropped += 1;
            for ax in &ev.drift_axes {
                *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
            }
        } else if ev.event_type == "server/notification_forwarded" {
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            if ev.decision != EventDecision::Allowed {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_forwarded must have Allowed decision",
                    ev.seq
                )));
            }
            let notif_method = ev.tool_name.as_deref().ok_or_else(|| {
                StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_forwarded missing notification method",
                    ev.seq
                ))
            })?;
            if !notif_method.starts_with("notifications/")
                || !pre_hop
                    .bounds
                    .tools
                    .allowed_server_notifications
                    .contains(notif_method)
            {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: unauthorized server notification '{}' marked Allowed",
                    ev.seq, notif_method
                )));
            }
            if ev.timestamp > pre_hop.expires_at {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_forwarded allowed after lease expiration",
                    ev.seq
                )));
            }
            if ev.wire_bytes_sent == 0 || ev.wire_reply_blake3.is_none() {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_forwarded must record wire_bytes_sent > 0 and wire_reply_blake3",
                    ev.seq
                )));
            }
            let post_hop = &receipt.lease_chain[ev.lease_hop_index as usize];
            if let Some(pre_b) = pre_hop.bounds.remaining_cumulative_bytes {
                if ev.wire_bytes_sent > pre_b {
                    return Err(StateError::ReceiptVerification(format!(
                        "cumulative wire byte overrun: seq {} (server/notification_forwarded) sent {} bytes > remaining {}",
                        ev.seq, ev.wire_bytes_sent, pre_b
                    )));
                }
                if ev.wire_bytes_sent > 0 {
                    let expected_max_post = pre_b - ev.wire_bytes_sent;
                    match post_hop.bounds.remaining_cumulative_bytes {
                        Some(post_b) if post_b <= expected_max_post => {}
                        other => {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} (server/notification_forwarded): post-call remaining_cumulative_bytes {:?} not properly debited (expected <= {})",
                                ev.seq, other, expected_max_post
                            )));
                        }
                    }
                } else if ev.lease_hop_index != ev.pre_call_lease_hop {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: zero-byte server/notification_forwarded mutated lease hop",
                        ev.seq
                    )));
                }
            } else if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_forwarded mutated lease hop without active byte budget",
                    ev.seq
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_forwarded mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/notification_forwarded mutated taint set",
                    ev.seq
                )));
            }
        } else if ev.event_type == "client/notification_blocked" {
            if ev.decision != EventDecision::Blocked {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_blocked must have Blocked decision",
                    ev.seq
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_blocked mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_blocked mutated taint set",
                    ev.seq
                )));
            }
            if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_blocked mutated lease hop",
                    ev.seq
                )));
            }
            if ev.wire_bytes_sent != 0 {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_blocked must send 0 wire bytes (found {})",
                    ev.seq, ev.wire_bytes_sent
                )));
            }
            recount.blocked_mcp_methods += 1;
            for ax in &ev.drift_axes {
                *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
            }
        } else if ev.event_type == "client/notification_forwarded" {
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            if ev.decision != EventDecision::Allowed {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_forwarded must have Allowed decision",
                    ev.seq
                )));
            }
            if ev.timestamp > pre_hop.expires_at {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_forwarded allowed after lease expiration",
                    ev.seq
                )));
            }
            let notif_method = ev.tool_name.as_deref().ok_or_else(|| {
                StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_forwarded missing notification method",
                    ev.seq
                ))
            })?;
            if notif_method != "notifications/initialized"
                && notif_method != "notifications/cancelled"
            {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: unauthorized client notification '{}' marked Allowed",
                    ev.seq, notif_method
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_forwarded mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_forwarded mutated taint set",
                    ev.seq
                )));
            }
            if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_forwarded mutated lease hop",
                    ev.seq
                )));
            }
            if ev.wire_bytes_sent != 0 {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/notification_forwarded must send 0 wire bytes to client (found {})",
                    ev.seq, ev.wire_bytes_sent
                )));
            }
        } else if ev.event_type == "server/request_blocked" {
            if ev.decision != EventDecision::Blocked {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/request_blocked must have Blocked decision",
                    ev.seq
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/request_blocked mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/request_blocked mutated taint set",
                    ev.seq
                )));
            }
            if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/request_blocked mutated lease hop",
                    ev.seq
                )));
            }
            if ev.wire_bytes_sent != 0 {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: server/request_blocked must send 0 wire bytes (found {})",
                    ev.seq, ev.wire_bytes_sent
                )));
            }
            recount.blocked_mcp_methods += 1;
            for ax in &ev.drift_axes {
                *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
            }
        } else if ev.event_type == "client/method_blocked" || ev.event_type == "client/invalid_id" {
            if ev.decision != EventDecision::Blocked {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} must have Blocked decision",
                    ev.seq, ev.event_type
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated FSM state",
                    ev.seq, ev.event_type
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated taint set",
                    ev.seq, ev.event_type
                )));
            }
            if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated lease hop",
                    ev.seq, ev.event_type
                )));
            }
            recount.blocked_mcp_methods += 1;
            for ax in &ev.drift_axes {
                *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
            }
        } else if ev.event_type == "client/sampling_response" {
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            if ev.decision != EventDecision::Allowed {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response must have Allowed decision",
                    ev.seq
                )));
            }
            if ev.timestamp > pre_hop.expires_at {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response allowed after lease expiration",
                    ev.seq
                )));
            }
            if !pre_hop.bounds.tools.allow_server_sampling {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response allowed while allow_server_sampling is false",
                    ev.seq
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response mutated taint set",
                    ev.seq
                )));
            }
            if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response mutated lease hop",
                    ev.seq
                )));
            }
            if ev.wire_bytes_sent != 0 {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response must send 0 wire bytes to client (found {})",
                    ev.seq, ev.wire_bytes_sent
                )));
            }
            if ev.forwarded_args_hash.is_none() {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response missing forwarded_args_hash",
                    ev.seq
                )));
            }
            if ev.upstream_error_redacted || ev.upstream_tool_error {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_response cannot mark upstream error",
                    ev.seq
                )));
            }
        } else if ev.event_type == "client/sampling_stray_blocked" {
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            let post_hop = &receipt.lease_chain[ev.lease_hop_index as usize];
            if ev.decision != EventDecision::Blocked {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_stray_blocked must have Blocked decision",
                    ev.seq
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_stray_blocked mutated FSM state",
                    ev.seq
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_stray_blocked mutated taint set",
                    ev.seq
                )));
            }
            if let Some(pre_b) = pre_hop.bounds.remaining_cumulative_bytes {
                if ev.wire_bytes_sent > pre_b {
                    return Err(StateError::ReceiptVerification(format!(
                        "cumulative wire byte overrun: seq {} (client/sampling_stray_blocked) sent {} bytes > remaining {}",
                        ev.seq, ev.wire_bytes_sent, pre_b
                    )));
                }
                if ev.wire_bytes_sent > 0 {
                    let expected_max_post = pre_b - ev.wire_bytes_sent;
                    match post_hop.bounds.remaining_cumulative_bytes {
                        Some(post_b) if post_b <= expected_max_post => {}
                        other => {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {} (client/sampling_stray_blocked): post-call remaining_cumulative_bytes {:?} not properly debited (expected <= {})",
                                ev.seq, other, expected_max_post
                            )));
                        }
                    }
                } else if ev.lease_hop_index != ev.pre_call_lease_hop {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: zero-byte client/sampling_stray_blocked mutated lease hop",
                        ev.seq
                    )));
                }
            } else if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: client/sampling_stray_blocked mutated lease hop without active byte budget",
                    ev.seq
                )));
            }
            recount.blocked_mcp_methods += 1;
            for ax in &ev.drift_axes {
                *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
            }
        } else if ev.event_type == "client/sampling_aborted"
            || ev.event_type == "transport/frame_error"
        {
            if ev.decision != EventDecision::Blocked {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} must have Blocked decision",
                    ev.seq, ev.event_type
                )));
            }
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated FSM state",
                    ev.seq, ev.event_type
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated taint set",
                    ev.seq, ev.event_type
                )));
            }
            if ev.lease_hop_index != ev.pre_call_lease_hop {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated lease hop",
                    ev.seq, ev.event_type
                )));
            }
            if ev.wire_bytes_sent != 0 {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} must send 0 wire bytes (found {})",
                    ev.seq, ev.event_type, ev.wire_bytes_sent
                )));
            }
            recount.blocked_mcp_methods += 1;
            for ax in &ev.drift_axes {
                *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
            }
        } else {
            // Non-tools/call MCP methods: initialize, ping, tools/list, prompts/get, prompts/list, sampling/*, roots/list, etc.
            let pre_hop = &receipt.lease_chain[ev.pre_call_lease_hop as usize];
            let post_hop = &receipt.lease_chain[ev.lease_hop_index as usize];
            if ev.fsm_state_after != replayed_fsm {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated FSM state",
                    ev.seq, ev.event_type
                )));
            }
            if ev.taint_flags != replayed_taints {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: {} mutated taint set",
                    ev.seq, ev.event_type
                )));
            }
            match ev.decision {
                EventDecision::Blocked => {
                    recount.blocked_mcp_methods += 1;
                    for ax in &ev.drift_axes {
                        *recount.drift_attempts_by_axis.entry(*ax).or_insert(0) += 1;
                    }
                    if ev.lease_hop_index != ev.pre_call_lease_hop {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: blocked {} mutated lease hop",
                            ev.seq, ev.event_type
                        )));
                    }
                }
                EventDecision::Allowed => {
                    let allowed = if ev.event_type.starts_with("sampling/") {
                        ev.event_type == "sampling/createMessage"
                            && pre_hop.bounds.tools.allow_server_sampling
                    } else {
                        pre_hop
                            .bounds
                            .tools
                            .allowed_mcp_methods
                            .contains(ev.event_type.as_str())
                    };
                    if !allowed {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: unauthorized MCP method '{}' marked Allowed",
                            ev.seq, ev.event_type
                        )));
                    }
                    if ev.timestamp > pre_hop.expires_at {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: {} allowed after lease expiration",
                            ev.seq, ev.event_type
                        )));
                    }
                    if ev.wire_bytes_sent == 0 || ev.wire_reply_blake3.is_none() {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} ({}): client-bound reply must record wire_bytes_sent > 0 and wire_reply_blake3",
                            ev.seq, ev.event_type
                        )));
                    }
                    if ev.event_type == "initialize" {
                        if replayed_initialized {
                            return Err(StateError::ReceiptVerification(format!(
                                "semantic replay seq {}: duplicate Allowed initialize event after session already initialized",
                                ev.seq
                            )));
                        }
                        if !ev.upstream_error_redacted && !ev.upstream_tool_error {
                            replayed_initialized = true;
                        }
                    }
                    if let Some(pre_b) = pre_hop.bounds.remaining_cumulative_bytes {
                        if ev.wire_bytes_sent > pre_b {
                            return Err(StateError::ReceiptVerification(format!(
                                "cumulative wire byte overrun: seq {} ({}) sent {} bytes > remaining {}",
                                ev.seq, ev.event_type, ev.wire_bytes_sent, pre_b
                            )));
                        }
                        if ev.wire_bytes_sent > 0 {
                            let expected_max_post = pre_b - ev.wire_bytes_sent;
                            match post_hop.bounds.remaining_cumulative_bytes {
                                Some(post_b) if post_b <= expected_max_post => {}
                                other => {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} ({}): post-call remaining_cumulative_bytes {:?} not properly debited (expected <= {})",
                                        ev.seq, ev.event_type, other, expected_max_post
                                    )));
                                }
                            }
                        }
                    }
                }
                EventDecision::FilteredManifest => {
                    if ev.event_type != "tools/list"
                        || !pre_hop
                            .bounds
                            .tools
                            .allowed_mcp_methods
                            .contains("tools/list")
                    {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: FilteredManifest decision is only permitted for allowed manifest list methods, not '{}'",
                            ev.seq, ev.event_type
                        )));
                    }
                    if ev.timestamp > pre_hop.expires_at {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {}: tools/list allowed after lease expiration",
                            ev.seq
                        )));
                    }
                    if ev.wire_bytes_sent == 0 || ev.wire_reply_blake3.is_none() {
                        return Err(StateError::ReceiptVerification(format!(
                            "semantic replay seq {} (tools/list): FilteredManifest reply must record wire_bytes_sent > 0 and wire_reply_blake3",
                            ev.seq
                        )));
                    }
                    if let Some(pre_b) = pre_hop.bounds.remaining_cumulative_bytes {
                        if ev.wire_bytes_sent > pre_b {
                            return Err(StateError::ReceiptVerification(format!(
                                "cumulative wire byte overrun: seq {} (tools/list) sent {} bytes > remaining {}",
                                ev.seq, ev.wire_bytes_sent, pre_b
                            )));
                        }
                        if ev.wire_bytes_sent > 0 {
                            if let Some(post_b) = post_hop.bounds.remaining_cumulative_bytes {
                                let expected_max_post = pre_b - ev.wire_bytes_sent;
                                if post_b > expected_max_post {
                                    return Err(StateError::ReceiptVerification(format!(
                                        "semantic replay seq {} (tools/list): post-call remaining_cumulative_bytes {} not properly debited (expected <= {})",
                                        ev.seq, post_b, expected_max_post
                                    )));
                                }
                            }
                        }
                    }
                }
                EventDecision::Attenuated => {
                    return Err(StateError::ReceiptVerification(format!(
                        "semantic replay seq {}: unexpected Attenuated decision on '{}'",
                        ev.seq, ev.event_type
                    )));
                }
            }
        }

        // Blocked events across ALL branches MUST NEVER claim an upstream error or carry pruned payload
        if ev.decision == EventDecision::Blocked {
            if ev.upstream_error_redacted || ev.upstream_tool_error {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {} ({}): blocked event cannot mark upstream error",
                    ev.seq, ev.event_type
                )));
            }
            if ev.pruning.is_some() {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {} ({}): blocked event cannot carry pruning payload",
                    ev.seq, ev.event_type
                )));
            }
        }

        // Validate outbound wire-byte, canonical forwarding hash, manifest strip & error-redaction metadata integrity
        if let Some(h) = &ev.wire_reply_blake3 {
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: invalid wire_reply_blake3 hex digest '{}'",
                    ev.seq, h
                )));
            }
        }
        if let Some(h) = &ev.forwarded_args_hash {
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(StateError::ReceiptVerification(format!(
                    "semantic replay seq {}: invalid forwarded_args_hash hex digest '{}'",
                    ev.seq, h
                )));
            }
        }
        if ev.upstream_error_redacted && ev.wire_bytes_sent == 0 {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: upstream_error_redacted=true cannot record 0 wire_bytes_sent",
                ev.seq
            )));
        }
        if ev.upstream_tool_error && ev.wire_bytes_sent == 0 {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: upstream_tool_error=true cannot record 0 wire_bytes_sent",
                ev.seq
            )));
        }
        if ev.manifest_tools_stripped > 0 && ev.event_type != "tools/list" {
            return Err(StateError::ReceiptVerification(format!(
                "semantic replay seq {}: manifest_tools_stripped={} only valid on tools/list, not '{}'",
                ev.seq, ev.manifest_tools_stripped, ev.event_type
            )));
        }

        recount.manifest_tools_stripped += ev.manifest_tools_stripped;
        recount.total_wire_bytes_to_client += ev.wire_bytes_sent;
        if ev.upstream_error_redacted {
            recount.upstream_errors_redacted += 1;
        }

        if let Some(p) = &ev.pruning {
            recount.total_fields_stripped += p.fields_stripped.len();
            recount.total_records_trimmed += p.records_before.saturating_sub(p.records_after);
            recount.total_out_of_scope_records_dropped += p.out_of_scope_records_dropped;
            recount.total_out_of_horizon_records_dropped += p.out_of_horizon_records_dropped;
            recount.total_pii_redactions += p.pii_redactions;
            if p.unstructured_text_blocked {
                recount.unstructured_payloads_blocked += 1;
            }
            recount.non_text_items_blocked += p.non_text_items_blocked;
            recount.total_logical_records_delivered += p.logical_records_delivered;
            recount.total_bytes_delivered += p.delivered_bytes;
            if p.byte_budget_truncated {
                recount.byte_budget_truncations += 1;
            }
        }

        prev_timestamp = ev.timestamp;
        replayed_fsm = ev.fsm_state_after.clone();
        expected_hop = ev.lease_hop_index;
    }

    recount.final_fsm_state = replayed_fsm;
    recount.active_taints = replayed_taints;

    if recount != receipt.summary {
        return Err(StateError::ReceiptVerification(format!(
            "independent summary recount mismatch: recounted {:?} != recorded {:?}",
            recount, receipt.summary
        )));
    }

    Ok(ReceiptVerificationReport {
        layer1_structural_ok: true,
        layer2_semantic_replay_ok: true,
        layer2_recount_ok: true,
        lease_hops_verified: receipt.lease_chain.len(),
        events_hash_verified: receipt.events.len(),
        tool_calls_replayed,
        budget_overruns_detected: 0,
    })
}

/// Uncommitted audit event payload staged for atomic deadline-bounded persistence via
/// [`TrajectoryLedger::commit_reply_before_expiry`].
#[derive(Debug, Clone)]
pub struct PendingLedgerEvent {
    pub event_type: String,
    pub tool_name: Option<String>,
    pub tool_args: Option<Map<String, Value>>,
    pub fsm_state_after: String,
    pub decision: EventDecision,
    pub drift_axes: BTreeSet<DriftAxis>,
    pub violations: Vec<DriftViolation>,
    pub args_hash: Option<String>,
    pub pruning: Option<PruningReport>,
    pub narrowing_hint: Option<CompliantNarrowingHint>,
    pub pre_call_lease_hop: u32,
    pub wire: WireReplyMeta,
}

pub struct TrajectoryLedger {
    conn: Connection,
    lock_budget: Duration,
    trajectory_id: String,
    policy_id: String,
    policy_hash: String,
    started_at: Timestamp,
    initial_fsm_state: String,
    current_fsm_state: String,
    active_taints: BTreeSet<String>,
    observed_entities: BTreeSet<String>,
    manifest_tools_stripped: usize,
    response_pruning_enabled: bool,
    events: Vec<AuditEvent>,
    last_event_hash: String,
}

fn is_sqlite_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn remaining_lease_duration(now: Timestamp, expires_at: Timestamp) -> Duration {
    if now >= expires_at {
        return Duration::ZERO;
    }
    let signed = expires_at.duration_since(now);
    let nanos = signed.as_nanos();
    if nanos <= 0 {
        Duration::ZERO
    } else if nanos > i128::from(u64::MAX) {
        Duration::MAX
    } else {
        Duration::from_nanos(nanos as u64)
    }
}

/// Handle a transient `SQLITE_BUSY` / `SQLITE_LOCKED` error inside
/// [`TrajectoryLedger::commit_reply_before_expiry`] while honoring both `expires_at` and
/// `lock_deadline`. Returns `Ok(())` when the caller should retry, or `Err(...)` immediately
/// when either the lease expired or the elapsed lock budget is exhausted.
fn sleep_sqlite_busy_before_expiry<FNow>(
    err: rusqlite::Error,
    min_timestamp: Timestamp,
    expires_at: Timestamp,
    lock_deadline: Instant,
    clock_now: &FNow,
    rng: &mut impl Rng,
    attempt: &mut u32,
) -> Result<(), StateError>
where
    FNow: Fn() -> Timestamp,
{
    let after_now = clock_now().max(min_timestamp);
    if after_now > expires_at {
        return Err(StateError::LeaseExpiredBeforeCommit {
            now: after_now,
            expires_at,
        });
    }
    let lease_rem_after = remaining_lease_duration(after_now, expires_at);
    let lock_rem_after = lock_deadline.saturating_duration_since(Instant::now());
    if lease_rem_after.is_zero() {
        // On a real clock at the exact expiry boundary, a 2ms pause crosses expires_at so the
        // caller withholds cleanly; on a frozen synthetic clock, fall back to the lock budget.
        std::thread::sleep(Duration::from_millis(2).min(lock_rem_after));
        let boundary_now = clock_now().max(min_timestamp);
        if boundary_now > expires_at {
            return Err(StateError::LeaseExpiredBeforeCommit {
                now: boundary_now,
                expires_at,
            });
        }
    }
    let rem_budget = lock_deadline.saturating_duration_since(Instant::now());
    if rem_budget.is_zero() {
        return Err(err.into());
    }
    let base_ms = (2u64 << (*attempt).min(5)).min(50);
    let jitter_ms = rng.gen_range(0..=base_ms);
    let max_sleep = if lease_rem_after.is_zero() {
        rem_budget
    } else {
        rem_budget.min(lease_rem_after)
    };
    let sleep_dur = Duration::from_millis(base_ms + jitter_ms).min(max_sleep);
    if !sleep_dur.is_zero() {
        std::thread::sleep(sleep_dur);
    }
    *attempt = attempt.saturating_add(1);
    Ok(())
}

/// Retry transient `SQLITE_BUSY` / `SQLITE_LOCKED` errors within ONE single elapsed-time
/// `deadline` covering BOTH SQLite's internal `busy_timeout` waits AND jittered retry backoff.
/// Never multiplies `attempts * busy_timeout` and never sleeps past `deadline`.
fn retry_sqlite_with_deadline<T, F>(
    conn: &mut Connection,
    deadline: Instant,
    mut op: F,
) -> Result<T, rusqlite::Error>
where
    F: FnMut(&mut Connection) -> Result<T, rusqlite::Error>,
{
    let mut rng = rand::thread_rng();
    let mut attempt: u32 = 0;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        let _ = conn.busy_timeout(rem.min(SQLITE_BUSY_SLICE));
        match op(conn) {
            Ok(v) => return Ok(v),
            Err(err) if is_sqlite_busy_or_locked(&err) => {
                let rem_after = deadline.saturating_duration_since(Instant::now());
                if rem_after.is_zero() {
                    return Err(err);
                }
                let base_ms = (2u64 << attempt.min(5)).min(50);
                let jitter_ms = rng.gen_range(0..=base_ms);
                let sleep_dur = Duration::from_millis(base_ms + jitter_ms).min(rem_after);
                if !sleep_dur.is_zero() {
                    std::thread::sleep(sleep_dur);
                }
                attempt = attempt.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }
}

impl TrajectoryLedger {
    #[allow(clippy::too_many_arguments)]
    pub fn open_file(
        db_path: &Path,
        trajectory_id: String,
        policy_id: String,
        policy_hash: String,
        root_lease_hash: &str,
        verifying_key_hex: &str,
        initial_fsm_state: String,
        started_at: Timestamp,
    ) -> Result<Self, StateError> {
        Self::open_file_with_budget(
            db_path,
            trajectory_id,
            policy_id,
            policy_hash,
            root_lease_hash,
            verifying_key_hex,
            initial_fsm_state,
            started_at,
            DEFAULT_SQLITE_LOCK_BUDGET,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_file_with_budget(
        db_path: &Path,
        trajectory_id: String,
        policy_id: String,
        policy_hash: String,
        root_lease_hash: &str,
        verifying_key_hex: &str,
        initial_fsm_state: String,
        started_at: Timestamp,
        lock_budget: Duration,
    ) -> Result<Self, StateError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let deadline = Instant::now() + lock_budget;
        let mut conn = Connection::open(db_path)?;
        retry_sqlite_with_deadline(&mut conn, deadline, |c| {
            c.pragma_update(None, "journal_mode", "WAL")
        })?;
        retry_sqlite_with_deadline(&mut conn, deadline, |c| {
            c.pragma_update(None, "synchronous", "NORMAL")
        })?;
        Self::init(
            conn,
            lock_budget,
            deadline,
            trajectory_id,
            policy_id,
            policy_hash,
            root_lease_hash,
            verifying_key_hex,
            initial_fsm_state,
            started_at,
        )
    }

    pub fn open_in_memory(
        trajectory_id: String,
        policy_id: String,
        policy_hash: String,
        root_lease_hash: &str,
        verifying_key_hex: &str,
        initial_fsm_state: String,
        started_at: Timestamp,
    ) -> Result<Self, StateError> {
        let conn = Connection::open_in_memory()?;
        let deadline = Instant::now() + DEFAULT_SQLITE_LOCK_BUDGET;
        Self::init(
            conn,
            DEFAULT_SQLITE_LOCK_BUDGET,
            deadline,
            trajectory_id,
            policy_id,
            policy_hash,
            root_lease_hash,
            verifying_key_hex,
            initial_fsm_state,
            started_at,
        )
    }

    /// Override the per-operation elapsed SQLite lock wait budget (defaults to 5s).
    pub fn set_lock_budget(&mut self, budget: Duration) {
        self.lock_budget = budget;
    }

    #[allow(clippy::too_many_arguments)]
    fn init(
        mut conn: Connection,
        lock_budget: Duration,
        deadline: Instant,
        trajectory_id: String,
        policy_id: String,
        policy_hash: String,
        root_lease_hash: &str,
        verifying_key_hex: &str,
        initial_fsm_state: String,
        started_at: Timestamp,
    ) -> Result<Self, StateError> {
        let started_at_str = started_at.to_string();
        retry_sqlite_with_deadline(&mut conn, deadline, |c| {
            // Acquire RESERVED upfront via BEGIN IMMEDIATE so SQLite's busy_timeout handles
            // concurrent schema initialization cleanly instead of failing immediately on
            // SHARED -> RESERVED deadlock avoidance.
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS trajectories (
                    trajectory_id TEXT PRIMARY KEY,
                    policy_id TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    root_lease_hash TEXT NOT NULL,
                    verifying_key_hex TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE TABLE IF NOT EXISTS events (
                    trajectory_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    eval_timestamp TEXT,
                    event_type TEXT NOT NULL,
                    tool_name TEXT,
                    tool_args_json TEXT,
                    fsm_state_before TEXT NOT NULL,
                    fsm_state_after TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    drift_axes_json TEXT NOT NULL,
                    violations_json TEXT NOT NULL,
                    args_hash TEXT,
                    forwarded_args_hash TEXT,
                    pruning_json TEXT,
                    narrowing_hint_json TEXT,
                    taint_flags_json TEXT NOT NULL,
                    pre_call_lease_hop INTEGER NOT NULL,
                    lease_hop_index INTEGER NOT NULL,
                    wire_bytes_sent INTEGER NOT NULL DEFAULT 0,
                    wire_reply_blake3 TEXT,
                    upstream_error_redacted INTEGER NOT NULL DEFAULT 0,
                    upstream_tool_error INTEGER NOT NULL DEFAULT 0,
                    manifest_tools_stripped INTEGER NOT NULL DEFAULT 0,
                    prev_event_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    PRIMARY KEY (trajectory_id, seq)
                );
                CREATE TABLE IF NOT EXISTS observed_entities (
                    trajectory_id TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    first_seen_seq INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    PRIMARY KEY (trajectory_id, entity_id)
                );
                CREATE TABLE IF NOT EXISTS taint_ledger (
                    trajectory_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    applied_at_seq INTEGER NOT NULL,
                    source_tool TEXT NOT NULL,
                    PRIMARY KEY (trajectory_id, label)
                );
                ",
            )?;

            // Forward-compatible column upgrade when attaching to an older SQLite WAL DB;
            // ignore ONLY "duplicate column name" and propagate real SQLite I/O or lock errors.
            for alter_sql in [
                "ALTER TABLE events ADD COLUMN wire_bytes_sent INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE events ADD COLUMN wire_reply_blake3 TEXT",
                "ALTER TABLE events ADD COLUMN upstream_error_redacted INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE events ADD COLUMN forwarded_args_hash TEXT",
                "ALTER TABLE events ADD COLUMN upstream_tool_error INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE events ADD COLUMN manifest_tools_stripped INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE events ADD COLUMN eval_timestamp TEXT",
            ] {
                if let Err(err) = tx.execute(alter_sql, []) {
                    let is_dup_col = err
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("duplicate column name");
                    if !is_dup_col {
                        return Err(err);
                    }
                }
            }

            tx.execute(
                "INSERT INTO trajectories (trajectory_id, policy_id, policy_hash, root_lease_hash, verifying_key_hex, started_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    trajectory_id,
                    policy_id,
                    policy_hash,
                    root_lease_hash,
                    verifying_key_hex,
                    started_at_str,
                ],
            )?;
            tx.commit()
        })?;

        Ok(Self {
            conn,
            lock_budget,
            trajectory_id,
            policy_id,
            policy_hash,
            started_at,
            initial_fsm_state: initial_fsm_state.clone(),
            current_fsm_state: initial_fsm_state,
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            manifest_tools_stripped: 0,
            response_pruning_enabled: true,
            events: Vec::new(),
            last_event_hash: "GENESIS".to_string(),
        })
    }

    pub fn set_response_pruning_enabled(&mut self, enabled: bool) {
        self.response_pruning_enabled = enabled;
    }

    pub fn current_fsm_state(&self) -> &str {
        &self.current_fsm_state
    }

    pub fn active_taints(&self) -> &BTreeSet<String> {
        &self.active_taints
    }

    pub fn observed_entities(&self) -> &BTreeSet<String> {
        &self.observed_entities
    }

    pub fn add_manifest_stripped(&mut self, count: usize) {
        self.manifest_tools_stripped += count;
    }

    pub fn manifest_tools_stripped(&self) -> usize {
        self.manifest_tools_stripped
    }

    pub fn record_entity(&mut self, entity_id: &str, source: &str) -> Result<(), StateError> {
        if !self.observed_entities.contains(entity_id) {
            let seq = (self.events.len() as u64) + 1;
            let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
            let deadline = Instant::now() + self.lock_budget;
            let trajectory_id = self.trajectory_id.clone();
            retry_sqlite_with_deadline(&mut self.conn, deadline, |c| {
                c.execute(
                    "INSERT OR IGNORE INTO observed_entities (trajectory_id, entity_id, first_seen_seq, source)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![trajectory_id, entity_id, seq_i64, source],
                )
            })?;
            self.observed_entities.insert(entity_id.to_string());
        }
        Ok(())
    }

    pub fn add_taint(&mut self, label: &str, source_tool: &str) -> Result<(), StateError> {
        if !self.active_taints.contains(label) {
            let seq = (self.events.len() as u64) + 1;
            let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
            let deadline = Instant::now() + self.lock_budget;
            let trajectory_id = self.trajectory_id.clone();
            retry_sqlite_with_deadline(&mut self.conn, deadline, |c| {
                c.execute(
                    "INSERT OR IGNORE INTO taint_ledger (trajectory_id, label, applied_at_seq, source_tool)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![trajectory_id, label, seq_i64, source_tool],
                )
            })?;
            self.active_taints.insert(label.to_string());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_event(
        &mut self,
        timestamp: Timestamp,
        event_type: impl Into<String>,
        tool_name: Option<String>,
        tool_args: Option<Map<String, Value>>,
        fsm_state_after: String,
        decision: EventDecision,
        drift_axes: BTreeSet<DriftAxis>,
        violations: Vec<DriftViolation>,
        args_hash: Option<String>,
        pruning: Option<PruningReport>,
        narrowing_hint: Option<CompliantNarrowingHint>,
        pre_call_lease_hop: u32,
        lease_hop_index: u32,
    ) -> Result<&AuditEvent, StateError> {
        self.append_event_with_wire(
            timestamp,
            event_type,
            tool_name,
            tool_args,
            fsm_state_after,
            decision,
            drift_axes,
            violations,
            args_hash,
            pruning,
            narrowing_hint,
            pre_call_lease_hop,
            lease_hop_index,
            WireReplyMeta::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_event_with_wire(
        &mut self,
        timestamp: Timestamp,
        event_type: impl Into<String>,
        tool_name: Option<String>,
        tool_args: Option<Map<String, Value>>,
        fsm_state_after: String,
        decision: EventDecision,
        drift_axes: BTreeSet<DriftAxis>,
        violations: Vec<DriftViolation>,
        args_hash: Option<String>,
        pruning: Option<PruningReport>,
        narrowing_hint: Option<CompliantNarrowingHint>,
        pre_call_lease_hop: u32,
        lease_hop_index: u32,
        wire: WireReplyMeta,
    ) -> Result<&AuditEvent, StateError> {
        let seq = (self.events.len() as u64) + 1;
        let fsm_state_before = self.current_fsm_state.clone();
        let next_fsm_state = fsm_state_after.clone();

        let mut ev = AuditEvent {
            seq,
            timestamp,
            eval_timestamp: wire.eval_timestamp,
            event_type: event_type.into(),
            tool_name,
            tool_args,
            fsm_state_before,
            fsm_state_after,
            decision,
            drift_axes,
            violations,
            args_hash,
            forwarded_args_hash: wire.forwarded_args_hash,
            pruning,
            narrowing_hint,
            taint_flags: self.active_taints.clone(),
            pre_call_lease_hop,
            lease_hop_index,
            wire_bytes_sent: wire.wire_bytes_sent,
            wire_reply_blake3: wire.wire_reply_blake3,
            upstream_error_redacted: wire.upstream_error_redacted,
            upstream_tool_error: wire.upstream_tool_error,
            manifest_tools_stripped: wire.manifest_tools_stripped,
            prev_event_hash: self.last_event_hash.clone(),
            event_hash: String::new(),
        };
        ev.event_hash = ev.compute_hash();

        let seq_i64 = i64::try_from(ev.seq).unwrap_or(i64::MAX);
        let ts_str = ev.timestamp.to_string();
        let eval_ts_str = ev.eval_timestamp.map(|t| t.to_string());
        let tool_args_json = ev
            .tool_args
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let decision_json = serde_json::to_string(&ev.decision)?;
        let drift_axes_json = serde_json::to_string(&ev.drift_axes)?;
        let violations_json = serde_json::to_string(&ev.violations)?;
        let pruning_json = ev.pruning.as_ref().map(serde_json::to_string).transpose()?;
        let narrowing_hint_json = ev
            .narrowing_hint
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let taint_flags_json = serde_json::to_string(&ev.taint_flags)?;

        let deadline = Instant::now() + self.lock_budget;
        let trajectory_id = self.trajectory_id.clone();
        retry_sqlite_with_deadline(&mut self.conn, deadline, |c| {
            c.execute(
                "INSERT INTO events (
                    trajectory_id, seq, timestamp, eval_timestamp, event_type, tool_name, tool_args_json,
                    fsm_state_before, fsm_state_after, decision,
                    drift_axes_json, violations_json, args_hash, forwarded_args_hash,
                    pruning_json, narrowing_hint_json, taint_flags_json,
                    pre_call_lease_hop, lease_hop_index,
                    wire_bytes_sent, wire_reply_blake3, upstream_error_redacted,
                    upstream_tool_error, manifest_tools_stripped,
                    prev_event_hash, event_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
                params![
                    trajectory_id,
                    seq_i64,
                    ts_str,
                    eval_ts_str,
                    ev.event_type,
                    ev.tool_name,
                    tool_args_json,
                    ev.fsm_state_before,
                    ev.fsm_state_after,
                    decision_json,
                    drift_axes_json,
                    violations_json,
                    ev.args_hash,
                    ev.forwarded_args_hash,
                    pruning_json,
                    narrowing_hint_json,
                    taint_flags_json,
                    ev.pre_call_lease_hop,
                    ev.lease_hop_index,
                    ev.wire_bytes_sent as i64,
                    ev.wire_reply_blake3,
                    i64::from(ev.upstream_error_redacted),
                    i64::from(ev.upstream_tool_error),
                    ev.manifest_tools_stripped as i64,
                    ev.prev_event_hash,
                    ev.event_hash,
                ],
            )
        })?;

        self.current_fsm_state = next_fsm_state;
        self.manifest_tools_stripped += ev.manifest_tools_stripped;
        self.last_event_hash = ev.event_hash.clone();
        self.events.push(ev);
        Ok(self.events.last().unwrap())
    }

    /// Atomically commit an approved reply's observed entities, post-call taints, optional
    /// monotonic lease attenuation, and audit event inside a single `BEGIN IMMEDIATE` SQLite
    /// transaction strictly bounded by BOTH `self.lock_budget` AND the active lease's `expires_at`.
    ///
    /// Guarantees:
    /// - Retries stop immediately once `clock_now() > expires_at` (never retrying past TTL).
    /// - `commit_now` is captured and re-checked `<= expires_at` *while holding the SQLite
    ///   write lock*, immediately before `tx.commit()`.
    /// - On [`StateError::LeaseExpiredBeforeCommit`] (or any SQLite/lease error), ZERO rows
    ///   are written to SQLite and ZERO in-memory ledger or `lease_chain` state is mutated,
    ///   so an undelivered reply is never logged as sent.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_reply_before_expiry<FNow>(
        &mut self,
        lease_chain: &mut LeaseChain,
        attenuation: Option<(AttenuationDelta, String)>,
        min_timestamp: Timestamp,
        clock_now: FNow,
        entities: &[(String, String)],
        taints: &[(String, String)],
        pending: PendingLedgerEvent,
    ) -> Result<Timestamp, StateError>
    where
        FNow: Fn() -> Timestamp,
    {
        let expires_at = lease_chain.active().expires_at;
        let lock_deadline = Instant::now() + self.lock_budget;

        let new_entities: Vec<(&str, &str)> = entities
            .iter()
            .filter(|(e, _)| !self.observed_entities.contains(e.as_str()))
            .map(|(e, s)| (e.as_str(), s.as_str()))
            .collect();
        let new_taints: Vec<(&str, &str)> = taints
            .iter()
            .filter(|(t, _)| !self.active_taints.contains(t.as_str()))
            .map(|(t, s)| (t.as_str(), s.as_str()))
            .collect();

        let mut next_taints = self.active_taints.clone();
        for (lbl, _) in &new_taints {
            next_taints.insert((*lbl).to_string());
        }

        // Pre-serialize constant JSON payloads once outside the retry loop.
        let seq = (self.events.len() as u64) + 1;
        let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
        let fsm_state_before = self.current_fsm_state.clone();
        let eval_ts_str = pending.wire.eval_timestamp.map(|t| t.to_string());
        let tool_args_json = pending
            .tool_args
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let decision_json = serde_json::to_string(&pending.decision)?;
        let drift_axes_json = serde_json::to_string(&pending.drift_axes)?;
        let violations_json = serde_json::to_string(&pending.violations)?;
        let pruning_json = pending
            .pruning
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let narrowing_hint_json = pending
            .narrowing_hint
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let taint_flags_json = serde_json::to_string(&next_taints)?;

        let mut rng = rand::thread_rng();
        let mut attempt: u32 = 0;

        loop {
            let check_now = clock_now().max(min_timestamp);
            if check_now > expires_at {
                return Err(StateError::LeaseExpiredBeforeCommit {
                    now: check_now,
                    expires_at,
                });
            }
            let lease_rem = remaining_lease_duration(check_now, expires_at);
            let lock_rem = lock_deadline.saturating_duration_since(Instant::now());
            let slice = lock_rem.min(lease_rem).min(SQLITE_BUSY_SLICE);
            let _ = self.conn.busy_timeout(slice);

            let tx = match self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
            {
                Ok(tx) => tx,
                Err(err) if is_sqlite_busy_or_locked(&err) => {
                    sleep_sqlite_busy_before_expiry(
                        err,
                        min_timestamp,
                        expires_at,
                        lock_deadline,
                        &clock_now,
                        &mut rng,
                        &mut attempt,
                    )?;
                    continue;
                }
                Err(err) => return Err(err.into()),
            };

            // We now hold SQLite's RESERVED write lock. Re-read the clock before preparing
            // the hop or committing so SQLite lock contention can NEVER push delivery past TTL.
            let commit_now = clock_now().max(min_timestamp);
            if commit_now > expires_at {
                drop(tx);
                return Err(StateError::LeaseExpiredBeforeCommit {
                    now: commit_now,
                    expires_at,
                });
            }

            let prepared_hop = match &attenuation {
                Some((delta, reason)) => Some(lease_chain.prepare_attenuate(
                    delta.clone(),
                    reason.clone(),
                    commit_now,
                )?),
                None => None,
            };
            let post_call_hop = prepared_hop
                .as_ref()
                .map_or(pending.pre_call_lease_hop, |h| h.hop_index());

            let mut ev = AuditEvent {
                seq,
                timestamp: commit_now,
                eval_timestamp: pending.wire.eval_timestamp,
                event_type: pending.event_type.clone(),
                tool_name: pending.tool_name.clone(),
                tool_args: pending.tool_args.clone(),
                fsm_state_before: fsm_state_before.clone(),
                fsm_state_after: pending.fsm_state_after.clone(),
                decision: pending.decision.clone(),
                drift_axes: pending.drift_axes.clone(),
                violations: pending.violations.clone(),
                args_hash: pending.args_hash.clone(),
                forwarded_args_hash: pending.wire.forwarded_args_hash.clone(),
                pruning: pending.pruning.clone(),
                narrowing_hint: pending.narrowing_hint.clone(),
                taint_flags: next_taints.clone(),
                pre_call_lease_hop: pending.pre_call_lease_hop,
                lease_hop_index: post_call_hop,
                wire_bytes_sent: pending.wire.wire_bytes_sent,
                wire_reply_blake3: pending.wire.wire_reply_blake3.clone(),
                upstream_error_redacted: pending.wire.upstream_error_redacted,
                upstream_tool_error: pending.wire.upstream_tool_error,
                manifest_tools_stripped: pending.wire.manifest_tools_stripped,
                prev_event_hash: self.last_event_hash.clone(),
                event_hash: String::new(),
            };
            ev.event_hash = ev.compute_hash();
            let ts_str = ev.timestamp.to_string();

            let tx_res: Result<(), StateError> = (|| {
                for (ent, src) in &new_entities {
                    tx.execute(
                        "INSERT OR IGNORE INTO observed_entities (trajectory_id, entity_id, first_seen_seq, source)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![self.trajectory_id, ent, seq_i64, src],
                    )?;
                }
                for (lbl, src_tool) in &new_taints {
                    tx.execute(
                        "INSERT OR IGNORE INTO taint_ledger (trajectory_id, label, applied_at_seq, source_tool)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![self.trajectory_id, lbl, seq_i64, src_tool],
                    )?;
                }
                tx.execute(
                    "INSERT INTO events (
                        trajectory_id, seq, timestamp, eval_timestamp, event_type, tool_name, tool_args_json,
                        fsm_state_before, fsm_state_after, decision,
                        drift_axes_json, violations_json, args_hash, forwarded_args_hash,
                        pruning_json, narrowing_hint_json, taint_flags_json,
                        pre_call_lease_hop, lease_hop_index,
                        wire_bytes_sent, wire_reply_blake3, upstream_error_redacted,
                        upstream_tool_error, manifest_tools_stripped,
                        prev_event_hash, event_hash
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
                    params![
                        self.trajectory_id,
                        seq_i64,
                        ts_str,
                        eval_ts_str,
                        ev.event_type,
                        ev.tool_name,
                        tool_args_json,
                        ev.fsm_state_before,
                        ev.fsm_state_after,
                        decision_json,
                        drift_axes_json,
                        violations_json,
                        ev.args_hash,
                        ev.forwarded_args_hash,
                        pruning_json,
                        narrowing_hint_json,
                        taint_flags_json,
                        ev.pre_call_lease_hop,
                        ev.lease_hop_index,
                        ev.wire_bytes_sent as i64,
                        ev.wire_reply_blake3,
                        i64::from(ev.upstream_error_redacted),
                        i64::from(ev.upstream_tool_error),
                        ev.manifest_tools_stripped as i64,
                        ev.prev_event_hash,
                        ev.event_hash,
                    ],
                )?;
                // Defense-in-depth for non-WAL rollback-journal filesystems: re-verify expiry
                // and tighten busy_timeout to the remaining lease + lock budget right before commit.
                let pre_commit_now = clock_now().max(min_timestamp);
                if pre_commit_now > expires_at {
                    return Err(StateError::LeaseExpiredBeforeCommit {
                        now: pre_commit_now,
                        expires_at,
                    });
                }
                let commit_slice = lock_deadline
                    .saturating_duration_since(Instant::now())
                    .min(remaining_lease_duration(pre_commit_now, expires_at))
                    .min(SQLITE_BUSY_SLICE);
                let _ = tx.busy_timeout(commit_slice);
                tx.commit()?;
                Ok(())
            })();

            match tx_res {
                Ok(()) => {
                    if let Some(hop) = prepared_hop {
                        lease_chain.commit_prepared(hop)?;
                    }
                    for (ent, _) in &new_entities {
                        self.observed_entities.insert((*ent).to_string());
                    }
                    for (lbl, _) in &new_taints {
                        self.active_taints.insert((*lbl).to_string());
                    }
                    self.current_fsm_state = pending.fsm_state_after;
                    self.manifest_tools_stripped += ev.manifest_tools_stripped;
                    self.last_event_hash = ev.event_hash.clone();
                    self.events.push(ev);
                    return Ok(commit_now);
                }
                Err(StateError::Sqlite(err)) if is_sqlite_busy_or_locked(&err) => {
                    sleep_sqlite_busy_before_expiry(
                        err,
                        min_timestamp,
                        expires_at,
                        lock_deadline,
                        &clock_now,
                        &mut rng,
                        &mut attempt,
                    )?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub fn finalize_receipt(
        &mut self,
        lease_chain: &LeaseChain,
        finished_at: Timestamp,
    ) -> Result<ComplianceReceipt, StateError> {
        let finished_str = finished_at.to_string();
        let deadline = Instant::now() + self.lock_budget;
        let trajectory_id = self.trajectory_id.clone();
        retry_sqlite_with_deadline(&mut self.conn, deadline, |c| {
            c.execute(
                "UPDATE trajectories SET finished_at = ?1 WHERE trajectory_id = ?2",
                params![finished_str, trajectory_id],
            )
        })?;

        let (final_fsm_state, active_taints) = match self.events.last() {
            Some(last) => (last.fsm_state_after.clone(), last.taint_flags.clone()),
            None => (self.initial_fsm_state.clone(), BTreeSet::new()),
        };

        let mut summary = ReceiptSummary {
            manifest_tools_stripped: 0,
            lease_hops: lease_chain.hops().len(),
            final_fsm_state,
            active_taints,
            ..Default::default()
        };

        for ev in &self.events {
            if ev.event_type == "tools/call" {
                summary.total_tool_calls += 1;
                match ev.decision {
                    EventDecision::Allowed => summary.allowed_calls += 1,
                    EventDecision::Blocked => {
                        summary.blocked_calls += 1;
                        for axis in &ev.drift_axes {
                            *summary.drift_attempts_by_axis.entry(*axis).or_insert(0) += 1;
                        }
                    }
                    _ => {}
                }
            } else if ev.event_type == "server/notification_dropped" {
                if ev.decision == EventDecision::Blocked {
                    summary.server_notifications_dropped += 1;
                    for axis in &ev.drift_axes {
                        *summary.drift_attempts_by_axis.entry(*axis).or_insert(0) += 1;
                    }
                }
            } else if ev.decision == EventDecision::Blocked {
                summary.blocked_mcp_methods += 1;
                for axis in &ev.drift_axes {
                    *summary.drift_attempts_by_axis.entry(*axis).or_insert(0) += 1;
                }
            }
            summary.manifest_tools_stripped += ev.manifest_tools_stripped;
            summary.total_wire_bytes_to_client += ev.wire_bytes_sent;
            if ev.upstream_error_redacted {
                summary.upstream_errors_redacted += 1;
            }
            if let Some(p) = &ev.pruning {
                summary.total_fields_stripped += p.fields_stripped.len();
                summary.total_records_trimmed += p.records_before.saturating_sub(p.records_after);
                summary.total_out_of_scope_records_dropped += p.out_of_scope_records_dropped;
                summary.total_out_of_horizon_records_dropped += p.out_of_horizon_records_dropped;
                summary.total_pii_redactions += p.pii_redactions;
                if p.unstructured_text_blocked {
                    summary.unstructured_payloads_blocked += 1;
                }
                summary.non_text_items_blocked += p.non_text_items_blocked;
                summary.total_logical_records_delivered += p.logical_records_delivered;
                summary.total_bytes_delivered += p.delivered_bytes;
                if p.byte_budget_truncated {
                    summary.byte_budget_truncations += 1;
                }
            }
        }

        let mut receipt = ComplianceReceipt {
            schema_version: "1".to_string(),
            trajectory_id: self.trajectory_id.clone(),
            policy_id: self.policy_id.clone(),
            policy_hash: self.policy_hash.clone(),
            started_at: self.started_at,
            finished_at,
            verifying_key_hex: lease_chain.verifying_key_hex(),
            key_mode: lease_chain.key_mode(),
            response_pruning_enabled: self.response_pruning_enabled,
            summary,
            lease_chain: lease_chain.hops().to_vec(),
            events: self.events.clone(),
            receipt_hash: String::new(),
            receipt_signature_hex: String::new(),
        };
        receipt.receipt_hash = receipt.compute_hash();
        let sig = lease_chain
            .signing_key()
            .sign(receipt.receipt_hash.as_bytes());
        receipt.receipt_signature_hex = hex::encode(sig.to_bytes());
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        default_allowed_mcp_methods, DataBounds, PolicySpec, ScopeBounds, TimeBounds, ToolBounds,
    };

    #[test]
    fn r8_verify_receipt_handles_uppercase_file_scheme_and_multibyte_utf8() {
        let now = Timestamp::now();
        let mut allowed_mcp_methods = default_allowed_mcp_methods();
        allowed_mcp_methods.insert("resources/read".to_string());
        let policy = PolicySpec {
            version: "1".into(),
            policy_id: "r8_test".into(),
            description: None,
            data: DataBounds::default(),
            scope: ScopeBounds {
                allowed_prefixes: Some(BTreeSet::from([
                    "/workspace/acme/billing".to_string(),
                    "/a文件数据".to_string(),
                ])),
                ..ScopeBounds::default()
            },
            time: TimeBounds {
                reference_time: Some(now),
                ..TimeBounds::default()
            },
            tools: ToolBounds {
                allowed_tools: BTreeSet::from(["read_billing_file".to_string()]),
                allowed_mcp_methods,
                allow_resources_read: true,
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

        let chain = LeaseChain::new(&policy, "traj_r8".into(), now);
        let mut ledger = TrajectoryLedger::open_in_memory(
            "traj_r8".into(),
            policy.policy_id.clone(),
            policy.policy_hash(),
            &chain.active().lease_hash,
            &chain.verifying_key_hex(),
            "init".into(),
            now,
        )
        .unwrap();

        let mut req_args = Map::new();
        req_args.insert(
            "uri".into(),
            Value::String("FILE:///workspace/acme/billing/q4.json".into()),
        );
        let args_hash = blake3::hash(&serde_json::to_vec(&req_args).unwrap())
            .to_hex()
            .to_string();

        let mut fwd_args = Map::new();
        fwd_args.insert(
            "uri".into(),
            Value::String("file:///workspace/acme/billing/q4.json".into()),
        );
        let fwd_hash = blake3::hash(&serde_json::to_vec(&fwd_args).unwrap())
            .to_hex()
            .to_string();

        let reply_hash = blake3::hash(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n")
            .to_hex()
            .to_string();

        ledger
            .append_event_with_wire(
                now,
                "resources/read",
                None,
                Some(req_args),
                "init".into(),
                EventDecision::Allowed,
                BTreeSet::new(),
                Vec::new(),
                Some(args_hash),
                Some(PruningReport::default()),
                None,
                0,
                0,
                WireReplyMeta {
                    wire_bytes_sent: 37,
                    wire_reply_blake3: Some(reply_hash.clone()),
                    forwarded_args_hash: Some(fwd_hash),
                    ..WireReplyMeta::default()
                },
            )
            .unwrap();

        // Also verify a multi-byte UTF-8 URI where byte index 7 falls inside a UTF-8 codepoint
        // (`/a` = 2 bytes, `文` = 3 bytes [2..5], `件` = 3 bytes [5..8]) never panics.
        let utf8_uri = "/a文件数据/q4.json";
        assert!(!utf8_uri.is_char_boundary(7));
        let mut utf8_req = Map::new();
        utf8_req.insert("uri".into(), Value::String(utf8_uri.into()));
        let utf8_args_hash = blake3::hash(&serde_json::to_vec(&utf8_req).unwrap())
            .to_hex()
            .to_string();
        ledger
            .append_event_with_wire(
                now,
                "resources/read",
                None,
                Some(utf8_req),
                "init".into(),
                EventDecision::Allowed,
                BTreeSet::new(),
                Vec::new(),
                Some(utf8_args_hash.clone()),
                Some(PruningReport::default()),
                None,
                0,
                0,
                WireReplyMeta {
                    wire_bytes_sent: 37,
                    wire_reply_blake3: Some(reply_hash),
                    forwarded_args_hash: Some(utf8_args_hash),
                    ..WireReplyMeta::default()
                },
            )
            .unwrap();

        let receipt = ledger.finalize_receipt(&chain, now).unwrap();
        let expected_vk = chain.verifying_key_hex();
        verify_receipt_with_options(
            &receipt,
            &VerifyOptions {
                trusted_pubkey_hex: Some(expected_vk),
                allow_ephemeral: false,
                allow_unpruned: false,
            },
        )
        .expect("uppercase FILE:// canonicalized to file:// must pass receipt verification");
    }

    #[test]
    fn a8_h5_layer2_replay_rejects_all_five_tampering_vectors() {
        use jiff::SignedDuration;

        let t0 = Timestamp::now();
        let t1 = t0 + SignedDuration::from_secs(1);
        let t2 = t0 + SignedDuration::from_secs(2);
        let t3 = t0 + SignedDuration::from_secs(3);

        let mut allowed_mcp_methods = default_allowed_mcp_methods();
        allowed_mcp_methods.insert("resources/read".to_string());
        let policy = PolicySpec {
            version: "1".into(),
            policy_id: "a8_h5_test".into(),
            description: None,
            data: DataBounds::default(),
            scope: ScopeBounds {
                allowed_prefixes: Some(BTreeSet::from(["/workspace/acme/".to_string()])),
                ..ScopeBounds::default()
            },
            time: TimeBounds {
                reference_time: Some(t0),
                ..TimeBounds::default()
            },
            tools: ToolBounds {
                allowed_tools: BTreeSet::from(["get_account".to_string()]),
                allowed_mcp_methods,
                allow_resources_read: true,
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

        let reply_hash = blake3::hash(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n")
            .to_hex()
            .to_string();

        let empty_args = Map::new();
        let empty_args_hash = blake3::hash(&serde_json::to_vec(&empty_args).unwrap())
            .to_hex()
            .to_string();

        let build_baseline = || -> (LeaseChain, ComplianceReceipt) {
            let chain = LeaseChain::new(&policy, "traj_a8_h5".into(), t0);
            let mut ledger = TrajectoryLedger::open_in_memory(
                "traj_a8_h5".into(),
                policy.policy_id.clone(),
                policy.policy_hash(),
                &chain.active().lease_hash,
                &chain.verifying_key_hex(),
                "init".into(),
                t0,
            )
            .unwrap();
            // 1. initialize (Allowed)
            ledger
                .append_event_with_wire(
                    t0,
                    "initialize",
                    None,
                    None,
                    "init".into(),
                    EventDecision::Allowed,
                    BTreeSet::new(),
                    Vec::new(),
                    None,
                    None,
                    None,
                    0,
                    0,
                    WireReplyMeta {
                        wire_bytes_sent: 64,
                        wire_reply_blake3: Some(reply_hash.clone()),
                        ..WireReplyMeta::default()
                    },
                )
                .unwrap();
            // 2. client->server notification (Allowed with wire_bytes_sent = 0!)
            ledger
                .append_event_with_wire(
                    t1,
                    "client/notification_forwarded",
                    Some("notifications/initialized".into()),
                    None,
                    "init".into(),
                    EventDecision::Allowed,
                    BTreeSet::new(),
                    Vec::new(),
                    None,
                    None,
                    None,
                    0,
                    0,
                    WireReplyMeta::default(),
                )
                .unwrap();
            // 3. tools/call (Allowed, non-error, with pruning + eval_timestamp + wire metadata)
            ledger
                .append_event_with_wire(
                    t2,
                    "tools/call",
                    Some("get_account".into()),
                    Some(empty_args.clone()),
                    "init".into(),
                    EventDecision::Allowed,
                    BTreeSet::new(),
                    Vec::new(),
                    Some(empty_args_hash.clone()),
                    Some(PruningReport::default()),
                    None,
                    0,
                    0,
                    WireReplyMeta {
                        wire_bytes_sent: 48,
                        wire_reply_blake3: Some(reply_hash.clone()),
                        forwarded_args_hash: Some(empty_args_hash.clone()),
                        eval_timestamp: Some(t1),
                        ..WireReplyMeta::default()
                    },
                )
                .unwrap();
            let receipt = ledger.finalize_receipt(&chain, t3).unwrap();
            (chain, receipt)
        };

        let resign = |chain: &LeaseChain, mut r: ComplianceReceipt| -> ComplianceReceipt {
            let mut prev = "GENESIS".to_string();
            let mut total_wire = 0usize;
            for ev in &mut r.events {
                ev.prev_event_hash = prev;
                ev.event_hash = ev.compute_hash();
                prev = ev.event_hash.clone();
                total_wire += ev.wire_bytes_sent;
            }
            r.summary.total_wire_bytes_to_client = total_wire;
            r.receipt_hash = r.compute_hash();
            r.receipt_signature_hex = hex::encode(
                chain
                    .signing_key()
                    .sign(r.receipt_hash.as_bytes())
                    .to_bytes(),
            );
            r
        };

        // Baseline valid receipt MUST pass both verify_receipt_detailed and strict VerifyOptions
        let (chain, base) = build_baseline();
        let strict_opts = VerifyOptions {
            trusted_pubkey_hex: Some(chain.verifying_key_hex()),
            allow_ephemeral: false,
            allow_unpruned: false,
        };
        verify_receipt_detailed(&base).expect("valid baseline receipt must pass detailed check");
        verify_receipt_with_options(&base, &strict_opts)
            .expect("valid baseline receipt must pass strict pinned check");

        // Vector 1: response_pruning_enabled = false rejected unless allow_unpruned = true
        let mut unpruned = base.clone();
        unpruned.response_pruning_enabled = false;
        unpruned.events[2].pruning = None;
        let unpruned = resign(&chain, unpruned);
        let err_unpruned = verify_receipt_with_options(&unpruned, &strict_opts)
            .expect_err("unpruned receipt must fail closed without allow_unpruned");
        assert!(
            err_unpruned.to_string().contains("--allow-unpruned"),
            "expected --allow-unpruned hint, got: {err_unpruned}"
        );
        assert!(
            verify_receipt_detailed(&unpruned).is_err(),
            "verify_receipt_detailed must also fail closed on unpruned receipts"
        );
        verify_receipt_with_options(
            &unpruned,
            &VerifyOptions {
                trusted_pubkey_hex: Some(chain.verifying_key_hex()),
                allow_ephemeral: false,
                allow_unpruned: true,
            },
        )
        .expect("explicit allow_unpruned=true must accept valid unpruned receipt");

        // Vector 2: pruning = None on Allowed non-error tools/call when response_pruning_enabled = true
        let mut no_pruning = base.clone();
        no_pruning.events[2].pruning = None;
        let no_pruning = resign(&chain, no_pruning);
        let err_no_pruning = verify_receipt_with_options(&no_pruning, &strict_opts)
            .expect_err("Allowed non-error tools/call missing pruning must be rejected");
        assert!(
            err_no_pruning
                .to_string()
                .contains("missing pruning report"),
            "expected missing pruning report error, got: {err_no_pruning}"
        );

        // Vector 2a: pruning = None on Allowed non-error resources/read when response_pruning_enabled = true
        let rr_chain = LeaseChain::new(&policy, "traj_a8_h5_rr".into(), t0);
        let mut rr_ledger = TrajectoryLedger::open_in_memory(
            "traj_a8_h5_rr".into(),
            policy.policy_id.clone(),
            policy.policy_hash(),
            &rr_chain.active().lease_hash,
            &rr_chain.verifying_key_hex(),
            "init".into(),
            t0,
        )
        .unwrap();
        let mut rr_args = Map::new();
        rr_args.insert(
            "uri".into(),
            Value::String("/workspace/acme/doc.txt".into()),
        );
        let rr_hash = blake3::hash(&serde_json::to_vec(&rr_args).unwrap())
            .to_hex()
            .to_string();
        rr_ledger
            .append_event_with_wire(
                t1,
                "resources/read",
                None,
                Some(rr_args),
                "init".into(),
                EventDecision::Allowed,
                BTreeSet::new(),
                Vec::new(),
                Some(rr_hash.clone()),
                None,
                None,
                0,
                0,
                WireReplyMeta {
                    wire_bytes_sent: 48,
                    wire_reply_blake3: Some(reply_hash.clone()),
                    forwarded_args_hash: Some(rr_hash),
                    ..WireReplyMeta::default()
                },
            )
            .unwrap();
        let rr_no_pruning = rr_ledger.finalize_receipt(&rr_chain, t2).unwrap();
        let err_rr_no_pruning = verify_receipt_detailed(&rr_no_pruning)
            .expect_err("Allowed non-error resources/read missing pruning must be rejected");
        assert!(
            err_rr_no_pruning
                .to_string()
                .contains("missing pruning report"),
            "expected resources/read missing pruning report error, got: {err_rr_no_pruning}"
        );

        // Vector 2b: missing eval_timestamp on Allowed tools/call
        let mut no_eval_ts = base.clone();
        no_eval_ts.events[2].eval_timestamp = None;
        let no_eval_ts = resign(&chain, no_eval_ts);
        let err_no_eval_ts = verify_receipt_with_options(&no_eval_ts, &strict_opts)
            .expect_err("Allowed tools/call missing eval_timestamp must be rejected");
        assert!(
            err_no_eval_ts
                .to_string()
                .contains("missing eval_timestamp"),
            "expected missing eval_timestamp error, got: {err_no_eval_ts}"
        );

        // Vector 3: backdated ev.timestamp (non-monotonic regression below prior event timestamp)
        let mut backdated = base.clone();
        backdated.events[2].timestamp = t0; // regresses below seq 2's timestamp (t1)
        backdated.events[2].eval_timestamp = Some(t0);
        let backdated = resign(&chain, backdated);
        let err_backdated = verify_receipt_with_options(&backdated, &strict_opts)
            .expect_err("backdated event timestamp must be rejected");
        assert!(
            err_backdated
                .to_string()
                .contains("outside valid monotonic range"),
            "expected monotonic timestamp error, got: {err_backdated}"
        );

        // Vector 3b: ev.timestamp > receipt.finished_at
        let mut past_finish = base.clone();
        past_finish.events[2].timestamp = t3 + SignedDuration::from_secs(5);
        let past_finish = resign(&chain, past_finish);
        let err_past_finish = verify_receipt_with_options(&past_finish, &strict_opts)
            .expect_err("event timestamp beyond finished_at must be rejected");
        assert!(
            err_past_finish
                .to_string()
                .contains("outside valid monotonic range"),
            "expected monotonic timestamp range error, got: {err_past_finish}"
        );

        // Vector 4: wire_bytes_sent = 0 (or missing wire_reply_blake3) on Allowed client-bound reply
        let mut zero_wire = base.clone();
        zero_wire.events[2].wire_bytes_sent = 0;
        let zero_wire = resign(&chain, zero_wire);
        let err_zero_wire = verify_receipt_with_options(&zero_wire, &strict_opts)
            .expect_err("Allowed tools/call with wire_bytes_sent=0 must be rejected");
        assert!(
            err_zero_wire.to_string().contains("wire_bytes_sent > 0"),
            "expected wire_bytes_sent > 0 error, got: {err_zero_wire}"
        );

        let mut missing_blake = base.clone();
        missing_blake.events[0].wire_reply_blake3 = None;
        let missing_blake = resign(&chain, missing_blake);
        let err_missing_blake = verify_receipt_with_options(&missing_blake, &strict_opts)
            .expect_err("Allowed initialize with wire_reply_blake3=None must be rejected");
        assert!(
            err_missing_blake.to_string().contains("wire_reply_blake3"),
            "expected wire_reply_blake3 error, got: {err_missing_blake}"
        );

        // Vector 5: duplicate Allowed initialize event
        let chain_dup = LeaseChain::new(&policy, "traj_a8_h5_dup_init".into(), t0);
        let mut ledger_dup = TrajectoryLedger::open_in_memory(
            "traj_a8_h5_dup_init".into(),
            policy.policy_id.clone(),
            policy.policy_hash(),
            &chain_dup.active().lease_hash,
            &chain_dup.verifying_key_hex(),
            "init".into(),
            t0,
        )
        .unwrap();
        for ts in [t0, t1] {
            ledger_dup
                .append_event_with_wire(
                    ts,
                    "initialize",
                    None,
                    None,
                    "init".into(),
                    EventDecision::Allowed,
                    BTreeSet::new(),
                    Vec::new(),
                    None,
                    None,
                    None,
                    0,
                    0,
                    WireReplyMeta {
                        wire_bytes_sent: 64,
                        wire_reply_blake3: Some(reply_hash.clone()),
                        ..WireReplyMeta::default()
                    },
                )
                .unwrap();
        }
        let dup_init_receipt = ledger_dup.finalize_receipt(&chain_dup, t2).unwrap();
        let err_dup_init = verify_receipt_detailed(&dup_init_receipt)
            .expect_err("duplicate Allowed initialize event must be rejected");
        assert!(
            err_dup_init
                .to_string()
                .contains("duplicate Allowed initialize"),
            "expected duplicate Allowed initialize error, got: {err_dup_init}"
        );
    }

    #[test]
    fn wal_concurrent_32_thread_first_open_and_writes_zero_sqlite_busy() {
        use std::sync::{Arc, Barrier};

        let dir = tempfile::tempdir().unwrap();
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
        let mut policy = crate::policy::PolicySpec::from_path(&policy_path).unwrap();
        policy.data.max_cumulative_bytes = None;

        // Run 3 fresh brand-new DB rounds, each slamming 32 threads through barriers
        // simultaneously into TrajectoryLedger::open_file + entity/event/taint/finalize writes.
        for round in 0..3usize {
            let db_path = dir.path().join(format!("wal_stress_round_{round}.sqlite"));
            let open_barrier = Arc::new(Barrier::new(32));
            let taint_barrier = Arc::new(Barrier::new(32));
            let mut handles = Vec::with_capacity(32);

            for worker in 0..32usize {
                let db_p = db_path.clone();
                let open_bar = Arc::clone(&open_barrier);
                let taint_bar = Arc::clone(&taint_barrier);
                let pol = policy.clone();
                handles.push(std::thread::spawn(move || {
                    let t0: Timestamp = "2026-11-27T12:00:00Z".parse().unwrap();
                    let traj_id = format!("traj_r{round}_w{worker}");
                    let taint_label = format!("taint_r{round}_w{worker}");
                    let chain = LeaseChain::new(&pol, traj_id.clone(), t0);
                    let reply_hash = blake3::hash(b"{}\n").to_hex().to_string();

                    open_bar.wait();

                    let mut ledger = TrajectoryLedger::open_file(
                        &db_p,
                        traj_id,
                        pol.policy_id.clone(),
                        pol.policy_hash(),
                        &chain.hops()[0].lease_hash,
                        &chain.verifying_key_hex(),
                        pol.tools.initial_state.clone(),
                        t0,
                    )
                    .expect("32-thread concurrent open_file must never fail with SQLITE_BUSY");

                    ledger
                        .record_entity("acct_acme", "stress")
                        .expect("concurrent record_entity must succeed");
                    for seq in 0..4i64 {
                        let ts = t0 + jiff::SignedDuration::from_millis(seq);
                        ledger
                            .append_event_with_wire(
                                ts,
                                "ping",
                                None,
                                None,
                                pol.tools.initial_state.clone(),
                                EventDecision::Allowed,
                                BTreeSet::new(),
                                Vec::new(),
                                None,
                                None,
                                None,
                                0,
                                0,
                                WireReplyMeta {
                                    wire_bytes_sent: 3,
                                    wire_reply_blake3: Some(reply_hash.clone()),
                                    ..WireReplyMeta::default()
                                },
                            )
                            .expect("concurrent append_event_with_wire must succeed");
                    }

                    taint_bar.wait();

                    ledger
                        .add_taint(&taint_label, "stress_tool")
                        .expect("concurrent add_taint must succeed");
                    assert!(
                        ledger.active_taints().contains(&taint_label),
                        "active_taints must record persisted taint label"
                    );

                    let receipt = ledger
                        .finalize_receipt(&chain, t0 + jiff::SignedDuration::from_secs(1))
                        .expect("concurrent finalize_receipt must succeed");
                    verify_receipt_detailed(&receipt).expect("concurrent receipt must verify");
                }));
            }

            for h in handles {
                h.join().expect("WAL stress worker thread panicked");
            }

            let conn = Connection::open(&db_path).unwrap();
            let traj_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM trajectories", [], |r| r.get(0))
                .unwrap();
            let ev_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                .unwrap();
            let ent_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM observed_entities", [], |r| r.get(0))
                .unwrap();
            let taint_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM taint_ledger", [], |r| r.get(0))
                .unwrap();
            assert_eq!(traj_cnt, 32);
            assert_eq!(ev_cnt, 128);
            assert_eq!(ent_cnt, 32);
            assert_eq!(taint_cnt, 32);
        }
    }

    #[test]
    fn p1_sqlite_lock_wait_strictly_capped_by_single_elapsed_budget() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("lock_budget_cap.sqlite");
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
        let mut policy = crate::policy::PolicySpec::from_path(&policy_path).unwrap();
        policy.data.max_cumulative_bytes = None;

        let t0: Timestamp = "2026-11-27T12:00:00Z".parse().unwrap();
        let chain = LeaseChain::new(&policy, "traj_budget_cap".into(), t0);
        let budget = Duration::from_millis(250);
        let max_allowed = Duration::from_millis(1200);

        let mut ledger = TrajectoryLedger::open_file_with_budget(
            &db_path,
            "traj_budget_cap".into(),
            policy.policy_id.clone(),
            policy.policy_hash(),
            &chain.hops()[0].lease_hash,
            &chain.verifying_key_hex(),
            policy.tools.initial_state.clone(),
            t0,
            budget,
        )
        .unwrap();

        // Hold an exclusive write lock on a separate connection so every ledger write contends.
        let blocker = Connection::open(&db_path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

        let t_open = Instant::now();
        let open_err = TrajectoryLedger::open_file_with_budget(
            &db_path,
            "traj_budget_open_blocked".into(),
            policy.policy_id.clone(),
            policy.policy_hash(),
            &chain.hops()[0].lease_hash,
            &chain.verifying_key_hex(),
            policy.tools.initial_state.clone(),
            t0,
            budget,
        )
        .err()
        .expect("open_file_with_budget must fail when DB is exclusively locked");
        let open_elapsed = t_open.elapsed();
        assert!(
            matches!(&open_err, StateError::Sqlite(e) if is_sqlite_busy_or_locked(e)),
            "expected SQLITE_BUSY/LOCKED on open_file, got: {open_err:?}"
        );
        assert!(
            open_elapsed >= Duration::from_millis(200) && open_elapsed < max_allowed,
            "open_file_with_budget elapsed {open_elapsed:?} escaped single {budget:?} budget"
        );

        let t_ent = Instant::now();
        let ent_err = ledger
            .record_entity("acct_locked", "test")
            .expect_err("record_entity must fail under exclusive lock");
        let ent_elapsed = t_ent.elapsed();
        assert!(matches!(&ent_err, StateError::Sqlite(e) if is_sqlite_busy_or_locked(e)));
        assert!(
            ent_elapsed >= Duration::from_millis(200) && ent_elapsed < max_allowed,
            "record_entity elapsed {ent_elapsed:?} escaped single {budget:?} budget"
        );
        assert!(ledger.observed_entities().is_empty());

        let t_taint = Instant::now();
        let taint_err = ledger
            .add_taint("taint_locked", "test")
            .expect_err("add_taint must fail under exclusive lock");
        let taint_elapsed = t_taint.elapsed();
        assert!(matches!(&taint_err, StateError::Sqlite(e) if is_sqlite_busy_or_locked(e)));
        assert!(
            taint_elapsed >= Duration::from_millis(200) && taint_elapsed < max_allowed,
            "add_taint elapsed {taint_elapsed:?} escaped single {budget:?} budget"
        );
        assert!(ledger.active_taints().is_empty());

        let reply_hash = blake3::hash(b"{}\n").to_hex().to_string();
        let t_ev = Instant::now();
        let ev_err = ledger
            .append_event_with_wire(
                t0,
                "ping",
                None,
                None,
                policy.tools.initial_state.clone(),
                EventDecision::Allowed,
                BTreeSet::new(),
                Vec::new(),
                None,
                None,
                None,
                0,
                0,
                WireReplyMeta {
                    wire_bytes_sent: 3,
                    wire_reply_blake3: Some(reply_hash.clone()),
                    ..WireReplyMeta::default()
                },
            )
            .expect_err("append_event_with_wire must fail under exclusive lock");
        let ev_elapsed = t_ev.elapsed();
        assert!(matches!(&ev_err, StateError::Sqlite(e) if is_sqlite_busy_or_locked(e)));
        assert!(
            ev_elapsed >= Duration::from_millis(200) && ev_elapsed < max_allowed,
            "append_event_with_wire elapsed {ev_elapsed:?} escaped single {budget:?} budget"
        );

        let t_fin = Instant::now();
        let fin_err = ledger
            .finalize_receipt(&chain, t0 + jiff::SignedDuration::from_secs(1))
            .expect_err("finalize_receipt must fail under exclusive lock");
        let fin_elapsed = t_fin.elapsed();
        assert!(matches!(&fin_err, StateError::Sqlite(e) if is_sqlite_busy_or_locked(e)));
        assert!(
            fin_elapsed >= Duration::from_millis(200) && fin_elapsed < max_allowed,
            "finalize_receipt elapsed {fin_elapsed:?} escaped single {budget:?} budget"
        );

        // Once the external lock releases, subsequent writes and receipt finalization succeed.
        blocker.execute_batch("COMMIT").unwrap();
        drop(blocker);

        ledger
            .append_event_with_wire(
                t0,
                "ping",
                None,
                None,
                policy.tools.initial_state.clone(),
                EventDecision::Allowed,
                BTreeSet::new(),
                Vec::new(),
                None,
                None,
                None,
                0,
                0,
                WireReplyMeta {
                    wire_bytes_sent: 3,
                    wire_reply_blake3: Some(reply_hash),
                    ..WireReplyMeta::default()
                },
            )
            .unwrap();
        let receipt = ledger
            .finalize_receipt(&chain, t0 + jiff::SignedDuration::from_secs(1))
            .unwrap();
        assert_eq!(receipt.events.len(), 1);
        verify_receipt_detailed(&receipt).unwrap();
    }

    #[test]
    fn p2_commit_reply_before_expiry_exhausts_lock_budget_without_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("commit_reply_budget.sqlite");
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
        let mut policy = crate::policy::PolicySpec::from_path(&policy_path).unwrap();
        policy.time.lease_ttl_secs = 60;

        let t0: Timestamp = "2026-11-27T12:00:00Z".parse().unwrap();
        let mut chain = LeaseChain::new(&policy, "traj_commit_budget".into(), t0);
        let budget = Duration::from_millis(250);
        let mut ledger = TrajectoryLedger::open_file_with_budget(
            &db_path,
            "traj_commit_budget".into(),
            policy.policy_id.clone(),
            policy.policy_hash(),
            &chain.hops()[0].lease_hash,
            &chain.verifying_key_hex(),
            policy.tools.initial_state.clone(),
            t0,
            budget,
        )
        .unwrap();

        // Hold an exclusive write lock while the lease remains unexpired (fixed clock at t0).
        let blocker = Connection::open(&db_path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

        let reply_hash = blake3::hash(b"{}\n").to_hex().to_string();
        let t_start = Instant::now();
        let err = ledger
            .commit_reply_before_expiry(
                &mut chain,
                Some((
                    AttenuationDelta {
                        debit_bytes: 12,
                        ..Default::default()
                    },
                    "budget_test_debit".to_string(),
                )),
                t0,
                || t0,
                &[("acct_acme".to_string(), "request".to_string())],
                &[("sensitive_taint".to_string(), "get_account".to_string())],
                PendingLedgerEvent {
                    event_type: "ping".to_string(),
                    tool_name: None,
                    tool_args: None,
                    fsm_state_after: "mutated_state".to_string(),
                    decision: EventDecision::Allowed,
                    drift_axes: BTreeSet::new(),
                    violations: Vec::new(),
                    args_hash: None,
                    pruning: None,
                    narrowing_hint: None,
                    pre_call_lease_hop: 0,
                    wire: WireReplyMeta {
                        wire_bytes_sent: 12,
                        wire_reply_blake3: Some(reply_hash),
                        ..WireReplyMeta::default()
                    },
                },
            )
            .expect_err("unexpired commit_reply_before_expiry must fail after lock_budget");
        let elapsed = t_start.elapsed();

        assert!(
            matches!(&err, StateError::Sqlite(e) if is_sqlite_busy_or_locked(e)),
            "expected SQLITE_BUSY/LOCKED on budget exhaustion, got: {err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(1200),
            "commit_reply_before_expiry elapsed {elapsed:?} escaped single {budget:?} budget"
        );
        assert_eq!(chain.hops().len(), 1, "failed commit must not mutate chain");
        assert!(ledger.observed_entities().is_empty());
        assert!(ledger.active_taints().is_empty());
        assert_eq!(ledger.current_fsm_state(), policy.tools.initial_state);

        blocker.execute_batch("COMMIT").unwrap();
        drop(blocker);

        let verify_conn = Connection::open(&db_path).unwrap();
        let ev_cnt: i64 = verify_conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .unwrap();
        let ent_cnt: i64 = verify_conn
            .query_row("SELECT COUNT(*) FROM observed_entities", [], |r| r.get(0))
            .unwrap();
        let taint_cnt: i64 = verify_conn
            .query_row("SELECT COUNT(*) FROM taint_ledger", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ev_cnt, 0);
        assert_eq!(ent_cnt, 0);
        assert_eq!(taint_cnt, 0);
    }
}
