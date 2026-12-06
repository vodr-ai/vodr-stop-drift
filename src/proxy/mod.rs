use crate::lease::{AttenuationDelta, KeyMode, LeaseToken};
use crate::policy::{check_normalized_resource_prefix, PolicyError, PolicySpec};
use crate::state::StateError;
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use thiserror::Error;

mod session;
mod stdio;
#[cfg(test)]
mod tests;

pub use session::*;
pub use stdio::*;

const MAX_STEP_UP_FILE_BYTES: u64 = 64 * 1024;

/// Sanitized confirmation receipt returned when an operator-signed [`crate::lease::StepUpApproval`]
/// is applied live to an active [`ProxySession`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StepUpAppliedReceipt {
    pub approval_id: String,
    pub trajectory_id: String,
    pub lease_hash: String,
    pub hop_index: u32,
    pub expires_at: String,
    pub remaining_global_calls: Option<u32>,
    pub cleared_taints: Vec<String>,
}

/// Scrubbed, secret-free alert emitted when a tool call is blocked on a step-up-eligible
/// condition (taint, call budget exhaustion, or lease expiry).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StepUpAlertEvent {
    pub event: String,
    pub timestamp: String,
    pub trajectory_id: String,
    pub parent_lease_hash: String,
    pub policy_id: String,
    pub tool: String,
    pub reason_codes: Vec<String>,
    pub active_taints: Vec<String>,
    pub remaining_global_calls: Option<u32>,
}

/// Atomic state values for [`LiveStepUpRequest::state`].
pub const LIVE_STEP_UP_PENDING: u8 = 0;
pub const LIVE_STEP_UP_CLAIMED: u8 = 1;
pub const LIVE_STEP_UP_CANCELLED: u8 = 2;

/// Live in-process channel request delivering an operator-signed [`crate::lease::StepUpApproval`],
/// its reply sender, an atomic 3-state claim machine (`PENDING` -> `CLAIMED` | `CANCELLED`), and
/// an optional applied-count metric to a running [`ProxySession`].
#[derive(Debug)]
pub struct LiveStepUpRequest {
    pub approval: crate::lease::StepUpApproval,
    pub reply_tx: std::sync::mpsc::SyncSender<Result<StepUpAppliedReceipt, String>>,
    pub state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    pub applied_counter: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("state error: {0}")]
    State(#[from] StateError),
    #[error("lease error: {0}")]
    Lease(#[from] crate::lease::LeaseError),
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
    #[error("child command missing")]
    MissingCommand,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub include_narrowing_hints: bool,
    pub enable_response_pruning: bool,
    pub enable_manifest_filtering: bool,
    pub db_path: Option<PathBuf>,
    pub receipt_path: Option<PathBuf>,
    pub fixed_clock: Option<Timestamp>,
    pub signing_key: Option<SigningKey>,
    pub key_mode: KeyMode,
    pub lease_token: Option<LeaseToken>,
    pub trusted_pubkey_hex: Option<String>,
    pub event_log_path: Option<PathBuf>,
    pub event_log_stderr: bool,
    pub step_up_dir: Option<PathBuf>,
    pub runtime_overrides: Option<RuntimeScopeOverrides>,
    pub jwt_attenuation: Option<AttenuationDelta>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            include_narrowing_hints: true,
            enable_response_pruning: true,
            enable_manifest_filtering: true,
            db_path: None,
            receipt_path: None,
            fixed_clock: None,
            signing_key: None,
            key_mode: KeyMode::Ephemeral,
            lease_token: None,
            trusted_pubkey_hex: None,
            event_log_path: None,
            event_log_stderr: false,
            step_up_dir: None,
            runtime_overrides: None,
            jwt_attenuation: None,
        }
    }
}

/// Deterministic Step-0 runtime scope, time, and budget overrides passed on the CLI or API.
/// Strictly binds unset template bounds or narrows existing policy ceilings; rejects ANY widening.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeScopeOverrides {
    pub entities: Vec<String>,
    pub tenants: Vec<String>,
    pub prefixes: Vec<String>,
    pub max_lookback_days: Option<i64>,
    pub max_records: Option<usize>,
    pub max_cumulative_records: Option<usize>,
    pub max_cumulative_bytes: Option<usize>,
}

impl RuntimeScopeOverrides {
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
            && self.tenants.is_empty()
            && self.prefixes.is_empty()
            && self.max_lookback_days.is_none()
            && self.max_records.is_none()
            && self.max_cumulative_records.is_none()
            && self.max_cumulative_bytes.is_none()
    }
    pub fn apply_to_policy(&self, policy: &mut PolicySpec) -> Result<(), PolicyError> {
        // Scope: entities (bind if template None; strict subset if Some)
        if !self.entities.is_empty() {
            let mut req = BTreeSet::new();
            for raw in &self.entities {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(PolicyError::Validation(
                        "--entity override must be non-empty".into(),
                    ));
                }
                req.insert(trimmed.to_string());
            }
            if let Some(existing) = &policy.scope.allowed_entities {
                if !req.is_subset(existing) {
                    let extras: Vec<_> = req.difference(existing).cloned().collect();
                    return Err(PolicyError::Validation(format!(
                        "--entity override cannot widen policy scope.allowed_entities: {extras:?} not in {existing:?}"
                    )));
                }
            }
            policy.scope.allowed_entities = Some(req);
        }

        // Scope: tenants (bind if template None; strict subset if Some)
        if !self.tenants.is_empty() {
            let mut req = BTreeSet::new();
            for raw in &self.tenants {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(PolicyError::Validation(
                        "--tenant override must be non-empty".into(),
                    ));
                }
                req.insert(trimmed.to_string());
            }
            if let Some(existing) = &policy.scope.allowed_tenants {
                if !req.is_subset(existing) {
                    let extras: Vec<_> = req.difference(existing).cloned().collect();
                    return Err(PolicyError::Validation(format!(
                        "--tenant override cannot widen policy scope.allowed_tenants: {extras:?} not in {existing:?}"
                    )));
                }
            }
            policy.scope.allowed_tenants = Some(req);
        }

        // Scope: prefixes (normalized containment check against existing prefixes if Some)
        if !self.prefixes.is_empty() {
            let mut req = BTreeSet::new();
            for raw in &self.prefixes {
                let trimmed = raw.trim();
                let normalized = check_normalized_resource_prefix(
                    trimmed,
                    policy.scope.allowed_prefixes.as_ref(),
                )
                .map_err(|code| {
                    PolicyError::Validation(format!(
                        "--prefix override '{trimmed}' rejected ({code}): cannot widen or traverse outside policy scope.allowed_prefixes"
                    ))
                })?;
                req.insert(normalized);
            }
            policy.scope.allowed_prefixes = Some(req);
        }

        // Time: max_lookback_days (0..=MAX_LOOKBACK_DAYS, <= existing if Some)
        if let Some(days) = self.max_lookback_days {
            if !(0..=crate::policy::MAX_LOOKBACK_DAYS).contains(&days) {
                return Err(PolicyError::Validation(format!(
                    "--days override ({days}) must be between 0 and {}",
                    crate::policy::MAX_LOOKBACK_DAYS
                )));
            }
            if let Some(existing) = policy.time.max_lookback_days {
                if days > existing {
                    return Err(PolicyError::Validation(format!(
                        "--days override ({days}) cannot widen policy time.max_lookback_days ({existing})"
                    )));
                }
            }
            policy.time.max_lookback_days = Some(days);
        }

        // Data: max_records (<= existing if Some)
        if let Some(max_rec) = self.max_records {
            if let Some(existing) = policy.data.max_records {
                if max_rec > existing {
                    return Err(PolicyError::Validation(format!(
                        "--max-records override ({max_rec}) cannot widen policy data.max_records ({existing})"
                    )));
                }
            }
            policy.data.max_records = Some(max_rec);
        }

        // Data: max_cumulative_records (<= existing if Some)
        if let Some(max_cum_rec) = self.max_cumulative_records {
            if let Some(existing) = policy.data.max_cumulative_records {
                if max_cum_rec > existing {
                    return Err(PolicyError::Validation(format!(
                        "--max-cumulative-records override ({max_cum_rec}) cannot widen policy data.max_cumulative_records ({existing})"
                    )));
                }
            }
            policy.data.max_cumulative_records = Some(max_cum_rec);
        }

        // Data: max_cumulative_bytes (<= existing if Some)
        if let Some(max_cum_bytes) = self.max_cumulative_bytes {
            if let Some(existing) = policy.data.max_cumulative_bytes {
                if max_cum_bytes > existing {
                    return Err(PolicyError::Validation(format!(
                        "--max-cumulative-bytes override ({max_cum_bytes}) cannot widen policy data.max_cumulative_bytes ({existing})"
                    )));
                }
            }
            policy.data.max_cumulative_bytes = Some(max_cum_bytes);
        }

        policy.validate()?;
        Ok(())
    }

    /// Convert runtime scope/time/data overrides into a strictly narrowing [`AttenuationDelta`]
    /// so they can be applied as Hop 1 on top of a verified [`LeaseToken`] Hop 0 without losing
    /// Hop-0 provenance or mutating `base_policy.policy_hash()`.
    pub fn to_attenuation_delta(&self) -> Result<AttenuationDelta, PolicyError> {
        let mut delta = AttenuationDelta::default();
        if !self.entities.is_empty() {
            let mut req = BTreeSet::new();
            for raw in &self.entities {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(PolicyError::Validation(
                        "--entity override must be non-empty".into(),
                    ));
                }
                req.insert(trimmed.to_string());
            }
            delta.allowed_entities = Some(req);
        }
        if !self.tenants.is_empty() {
            let mut req = BTreeSet::new();
            for raw in &self.tenants {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(PolicyError::Validation(
                        "--tenant override must be non-empty".into(),
                    ));
                }
                req.insert(trimmed.to_string());
            }
            delta.allowed_tenants = Some(req);
        }
        if !self.prefixes.is_empty() {
            let mut req = BTreeSet::new();
            for raw in &self.prefixes {
                let trimmed = raw.trim();
                let normalized =
                    check_normalized_resource_prefix(trimmed, None).map_err(|code| {
                        PolicyError::Validation(format!(
                            "--prefix override '{trimmed}' rejected ({code}): invalid resource prefix"
                        ))
                    })?;
                req.insert(normalized);
            }
            delta.allowed_prefixes = Some(req);
        }
        if let Some(days) = self.max_lookback_days {
            if !(0..=crate::policy::MAX_LOOKBACK_DAYS).contains(&days) {
                return Err(PolicyError::Validation(format!(
                    "--days override ({days}) must be between 0 and {}",
                    crate::policy::MAX_LOOKBACK_DAYS
                )));
            }
            delta.max_lookback_days = Some(days);
        }
        delta.max_records = self.max_records;
        delta.max_cumulative_records = self.max_cumulative_records;
        delta.max_cumulative_bytes = self.max_cumulative_bytes;
        Ok(delta)
    }
}
