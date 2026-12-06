use super::{
    clone_signing_key, parse_verifying_key_hex, verify_lease_chain, verify_monotonic_step,
    ActiveBounds, AttenuationDelta, CapabilityLease, KeyMode, LeaseChain, LeaseError,
};
use crate::policy::{PolicySpec, MAX_LEASE_TTL_SECS};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

pub const LEASE_TOKEN_DOMAIN_PREFIX: &str = "lease-proxy:lease-token:v1:";
pub const LEASE_TOKEN_WIRE_PREFIX: &str = "vlp1.";
pub const MAX_LEASE_TOKEN_BYTES: usize = 256 * 1024;

pub const STEP_UP_DOMAIN_PREFIX: &str = "lease-proxy:step-up:v1:";
pub const MAX_STEP_UP_CALLS_GRANT: u32 = 1000;

#[derive(Debug, Clone, Serialize)]
struct LeaseTokenCanonicalBody<'a> {
    schema_version: &'a str,
    token_id: &'a str,
    policy_hash: &'a str,
    verifying_key_hex: &'a str,
    issued_at: Timestamp,
    expires_at: Timestamp,
    root_lease: &'a CapabilityLease,
}

/// Operator-signed portable dynamic lease token carrying strictly attenuated root bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseToken {
    pub schema_version: String,
    pub token_id: String,
    pub policy_hash: String,
    pub verifying_key_hex: String,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub root_lease: CapabilityLease,
    pub token_hash: String,
    pub signature_hex: String,
}

impl LeaseToken {
    pub fn compute_hash(&self) -> String {
        let body = LeaseTokenCanonicalBody {
            schema_version: &self.schema_version,
            token_id: &self.token_id,
            policy_hash: &self.policy_hash,
            verifying_key_hex: &self.verifying_key_hex,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            root_lease: &self.root_lease,
        };
        let bytes =
            serde_json::to_vec(&body).expect("canonical lease token serialization infallible");
        let mut hasher = blake3::Hasher::new();
        hasher.update(LEASE_TOKEN_DOMAIN_PREFIX.as_bytes());
        hasher.update(&bytes);
        hasher.finalize().to_hex().to_string()
    }
}

/// Strictly bounded operator-signed step-up grant (only call budget, TTL extension, or taint clearing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StepUpGrant {
    #[serde(default)]
    pub add_global_calls: u32,
    #[serde(default)]
    pub extend_ttl_secs: u64,
    #[serde(default)]
    pub clear_taint_labels: BTreeSet<String>,
}

impl StepUpGrant {
    pub fn is_empty(&self) -> bool {
        self.add_global_calls == 0
            && self.extend_ttl_secs == 0
            && self.clear_taint_labels.is_empty()
    }
}

#[derive(Debug, Clone, Serialize)]
struct StepUpApprovalCanonicalBody<'a> {
    schema_version: &'a str,
    approval_id: &'a str,
    trajectory_id: &'a str,
    parent_lease_hash: &'a str,
    operator_verifying_key_hex: &'a str,
    approved_at: Timestamp,
    valid_until: Timestamp,
    reason: &'a str,
    grant: &'a StepUpGrant,
}

/// Operator-signed step-up approval bound cryptographically to a trajectory and exact parent lease hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpApproval {
    pub schema_version: String,
    pub approval_id: String,
    pub trajectory_id: String,
    pub parent_lease_hash: String,
    pub operator_verifying_key_hex: String,
    pub approved_at: Timestamp,
    pub valid_until: Timestamp,
    pub reason: String,
    pub grant: StepUpGrant,
    pub approval_hash: String,
    pub signature_hex: String,
}

impl StepUpApproval {
    pub fn compute_hash(&self) -> String {
        let body = StepUpApprovalCanonicalBody {
            schema_version: &self.schema_version,
            approval_id: &self.approval_id,
            trajectory_id: &self.trajectory_id,
            parent_lease_hash: &self.parent_lease_hash,
            operator_verifying_key_hex: &self.operator_verifying_key_hex,
            approved_at: self.approved_at,
            valid_until: self.valid_until,
            reason: &self.reason,
            grant: &self.grant,
        };
        let bytes =
            serde_json::to_vec(&body).expect("canonical step-up approval serialization infallible");
        let mut hasher = blake3::Hasher::new();
        hasher.update(STEP_UP_DOMAIN_PREFIX.as_bytes());
        hasher.update(&bytes);
        hasher.finalize().to_hex().to_string()
    }
}

/// Mint an operator-signed portable dynamic lease token strictly narrowed under `base_policy`.
pub fn mint_lease_token(
    base_policy: &PolicySpec,
    signing_key: &SigningKey,
    delta: AttenuationDelta,
    reason: impl Into<String>,
    now: Timestamp,
) -> Result<LeaseToken, LeaseError> {
    base_policy
        .validate()
        .map_err(|e| LeaseError::InvalidToken(format!("invalid base policy: {e}")))?;

    let reason_str = reason.into();
    let token_id = format!("ltok_{}", Uuid::new_v4().simple());
    let policy_hash = base_policy.policy_hash();
    let verifying_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let mut chain = LeaseChain::new_with_signing_key(
        base_policy,
        token_id.clone(),
        now,
        clone_signing_key(signing_key),
        KeyMode::OperatorPinned,
    );

    let root_lease = if delta.is_empty() {
        chain.active().clone()
    } else {
        let att_reason = if reason_str.trim().is_empty() {
            "lease_token_attenuate".to_string()
        } else {
            reason_str.clone()
        };
        let narrowed = chain.attenuate(delta, att_reason.clone(), now)?.clone();
        let mut compiled = CapabilityLease {
            lease_id: format!("lease_{}", Uuid::new_v4().simple()),
            trajectory_id: token_id.clone(),
            policy_hash: policy_hash.clone(),
            hop_index: 0,
            parent_hash: "GENESIS".to_string(),
            issued_at: now,
            expires_at: narrowed.expires_at,
            reason: att_reason,
            bounds: narrowed.bounds,
            lease_hash: String::new(),
            signature_hex: String::new(),
        };
        compiled.lease_hash = compiled.compute_hash();
        let root_sig = signing_key.sign(compiled.lease_hash.as_bytes());
        compiled.signature_hex = hex::encode(root_sig.to_bytes());
        compiled
    };

    let mut token = LeaseToken {
        schema_version: "1".to_string(),
        token_id,
        policy_hash,
        verifying_key_hex,
        issued_at: root_lease.issued_at,
        expires_at: root_lease.expires_at,
        root_lease,
        token_hash: String::new(),
        signature_hex: String::new(),
    };
    token.token_hash = token.compute_hash();
    let sig_payload = format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", token.token_hash);
    let sig = signing_key.sign(sig_payload.as_bytes());
    token.signature_hex = hex::encode(sig.to_bytes());
    Ok(token)
}

/// Encode a [`LeaseToken`] into its portable `"vlp1.<base64url>"` wire representation.
pub fn encode_lease_token(token: &LeaseToken) -> Result<String, LeaseError> {
    let json_bytes = serde_json::to_vec(token)
        .map_err(|e| LeaseError::InvalidToken(format!("failed to serialize lease token: {e}")))?;
    if json_bytes.len() > MAX_LEASE_TOKEN_BYTES {
        return Err(LeaseError::InvalidToken(format!(
            "serialized lease token exceeds {MAX_LEASE_TOKEN_BYTES} bytes ({} bytes)",
            json_bytes.len()
        )));
    }
    let encoded = format!(
        "{LEASE_TOKEN_WIRE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(&json_bytes)
    );
    if encoded.len() > MAX_LEASE_TOKEN_BYTES {
        return Err(LeaseError::InvalidToken(format!(
            "encoded lease token exceeds {MAX_LEASE_TOKEN_BYTES} bytes ({} bytes)",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Decode a [`LeaseToken`] from either `"vlp1.<base64url>"` or raw JSON object syntax.
pub fn decode_lease_token(raw: &str) -> Result<LeaseToken, LeaseError> {
    if raw.len() > MAX_LEASE_TOKEN_BYTES {
        return Err(LeaseError::InvalidToken(format!(
            "lease token input exceeds maximum allowed size of {MAX_LEASE_TOKEN_BYTES} bytes ({} bytes)",
            raw.len()
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LeaseError::InvalidToken(
            "lease token input is empty".into(),
        ));
    }
    if let Some(b64) = trimmed.strip_prefix(LEASE_TOKEN_WIRE_PREFIX) {
        if b64.is_empty() {
            return Err(LeaseError::InvalidToken(
                "lease token wire payload after prefix is empty".into(),
            ));
        }
        let decoded = URL_SAFE_NO_PAD.decode(b64).map_err(|e| {
            LeaseError::InvalidToken(format!("invalid base64url lease token payload: {e}"))
        })?;
        if decoded.len() > MAX_LEASE_TOKEN_BYTES {
            return Err(LeaseError::InvalidToken(format!(
                "decoded lease token exceeds {MAX_LEASE_TOKEN_BYTES} bytes ({} bytes)",
                decoded.len()
            )));
        }
        serde_json::from_slice(&decoded)
            .map_err(|e| LeaseError::InvalidToken(format!("invalid lease token JSON: {e}")))
    } else if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)
            .map_err(|e| LeaseError::InvalidToken(format!("invalid raw lease token JSON: {e}")))
    } else {
        Err(LeaseError::InvalidToken(format!(
            "lease token must start with '{LEASE_TOKEN_WIRE_PREFIX}' or raw JSON object '{{'"
        )))
    }
}

/// Verify a signed [`LeaseToken`] against `base_policy`, `trusted_pubkey_hex`, and `now`,
/// guaranteeing signature authenticity, expiry bounds, policy hash binding, and strict monotonic
/// narrowing across every policy axis relative to `base_policy`.
pub fn verify_lease_token(
    token: &LeaseToken,
    base_policy: &PolicySpec,
    trusted_pubkey_hex: &str,
    now: Timestamp,
) -> Result<CapabilityLease, LeaseError> {
    base_policy
        .validate()
        .map_err(|e| LeaseError::InvalidToken(format!("invalid base policy: {e}")))?;

    if token.schema_version != "1" {
        return Err(LeaseError::InvalidToken(format!(
            "unsupported lease token schema_version '{}'",
            token.schema_version
        )));
    }
    if token.token_id.trim().is_empty() {
        return Err(LeaseError::InvalidToken(
            "lease token token_id must be non-empty".into(),
        ));
    }

    let (vk, expected_vk_hex) = parse_verifying_key_hex(trusted_pubkey_hex)?;
    if !token
        .verifying_key_hex
        .trim()
        .eq_ignore_ascii_case(&expected_vk_hex)
    {
        return Err(LeaseError::InvalidToken(format!(
            "untrusted lease token verifying key: expected {expected_vk_hex}, found {}",
            token.verifying_key_hex
        )));
    }

    let expected_policy_hash = base_policy.policy_hash();
    if token.policy_hash != expected_policy_hash {
        return Err(LeaseError::InvalidToken(format!(
            "lease token policy_hash mismatch: expected {expected_policy_hash}, found {}",
            token.policy_hash
        )));
    }

    let computed_token_hash = token.compute_hash();
    if computed_token_hash != token.token_hash {
        return Err(LeaseError::InvalidToken(format!(
            "lease token hash mismatch: expected {}, computed {computed_token_hash}",
            token.token_hash
        )));
    }

    let sig_bytes = hex::decode(&token.signature_hex)
        .map_err(|e| LeaseError::InvalidToken(format!("invalid lease token signature hex: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LeaseError::InvalidToken("lease token signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let sig_payload = format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", token.token_hash);
    vk.verify(sig_payload.as_bytes(), &sig).map_err(|e| {
        LeaseError::InvalidToken(format!(
            "lease token Ed25519 signature verification failed: {e}"
        ))
    })?;

    if token.issued_at > token.expires_at {
        return Err(LeaseError::InvalidToken(format!(
            "lease token issued_at {} > expires_at {}",
            token.issued_at, token.expires_at
        )));
    }
    if now < token.issued_at {
        return Err(LeaseError::InvalidToken(format!(
            "lease token '{}' is not yet valid (issued_at={} > now={now})",
            token.token_id, token.issued_at
        )));
    }
    if now < token.root_lease.issued_at {
        return Err(LeaseError::InvalidToken(format!(
            "lease token '{}' root_lease is not yet valid (issued_at={} > now={now})",
            token.token_id, token.root_lease.issued_at
        )));
    }
    if token.root_lease.issued_at != token.issued_at {
        return Err(LeaseError::InvalidToken(format!(
            "lease token '{}' root_lease.issued_at {} != token.issued_at {}",
            token.token_id, token.root_lease.issued_at, token.issued_at
        )));
    }
    if token.root_lease.expires_at > token.expires_at {
        return Err(LeaseError::InvalidToken(format!(
            "lease token '{}' root_lease.expires_at {} exceeds token.expires_at {}",
            token.token_id, token.root_lease.expires_at, token.expires_at
        )));
    }
    if token.root_lease.trajectory_id != token.token_id {
        return Err(LeaseError::InvalidToken(format!(
            "lease token '{}' root_lease.trajectory_id '{}' != token.token_id",
            token.token_id, token.root_lease.trajectory_id
        )));
    }
    if now > token.expires_at {
        return Err(LeaseError::InvalidToken(format!(
            "lease token '{}' expired at {} (now={now})",
            token.token_id, token.expires_at
        )));
    }
    if now > token.root_lease.expires_at {
        return Err(LeaseError::InvalidToken(format!(
            "lease token '{}' root_lease expired at {} (now={now})",
            token.token_id, token.root_lease.expires_at
        )));
    }
    if token.root_lease.policy_hash != expected_policy_hash {
        return Err(LeaseError::InvalidToken(format!(
            "lease token root_lease policy_hash '{}' != base policy hash '{expected_policy_hash}'",
            token.root_lease.policy_hash
        )));
    }

    // Verify root_lease hash, Hop-0 invariants, and Ed25519 signature under the trusted key.
    verify_lease_chain(std::slice::from_ref(&token.root_lease), &vk)?;

    // Enforce strict monotonic narrowing relative to base_policy across ALL axes and TTL ceiling.
    let base_bounds = ActiveBounds::from_policy(base_policy);
    let effective_ttl = base_policy
        .time
        .lease_ttl_secs
        .min(token.root_lease.bounds.time.lease_ttl_secs)
        .min(MAX_LEASE_TTL_SECS) as i64;
    let base_root_ttl_ceiling = token
        .root_lease
        .issued_at
        .checked_add(SignedDuration::from_secs(effective_ttl))
        .unwrap_or(token.root_lease.issued_at);
    let base_token_ttl_ceiling = token
        .issued_at
        .checked_add(SignedDuration::from_secs(effective_ttl))
        .unwrap_or(token.issued_at);
    if token.expires_at > base_token_ttl_ceiling {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.expires_at",
            detail: format!(
                "lease token expires_at {} exceeds effective TTL ceiling {base_token_ttl_ceiling}",
                token.expires_at
            ),
        });
    }
    verify_monotonic_step(
        &base_bounds,
        base_root_ttl_ceiling,
        &token.root_lease.bounds,
        token.root_lease.expires_at,
    )?;

    Ok(token.root_lease.clone())
}

/// Mint an operator-signed [`StepUpApproval`] bound to a specific trajectory and parent lease hash.
pub fn mint_step_up_approval(
    signing_key: &SigningKey,
    trajectory_id: String,
    parent_lease_hash: String,
    grant: StepUpGrant,
    reason: impl Into<String>,
    approved_at: Timestamp,
    validity_secs: u64,
) -> Result<StepUpApproval, LeaseError> {
    if trajectory_id.trim().is_empty() {
        return Err(LeaseError::InvalidStepUp(
            "trajectory_id must be non-empty".into(),
        ));
    }
    if parent_lease_hash.trim().is_empty() {
        return Err(LeaseError::InvalidStepUp(
            "parent_lease_hash must be non-empty".into(),
        ));
    }
    let reason_str = reason.into();
    if reason_str.trim().is_empty() {
        return Err(LeaseError::InvalidStepUp(
            "step-up reason must be non-empty".into(),
        ));
    }
    if grant.is_empty() {
        return Err(LeaseError::InvalidStepUp(
            "step-up grant must specify at least one non-zero call, TTL, or taint-clear clause"
                .into(),
        ));
    }
    if grant.add_global_calls > MAX_STEP_UP_CALLS_GRANT {
        return Err(LeaseError::InvalidStepUp(format!(
            "add_global_calls ({}) exceeds MAX_STEP_UP_CALLS_GRANT ({MAX_STEP_UP_CALLS_GRANT})",
            grant.add_global_calls
        )));
    }
    if grant.extend_ttl_secs > MAX_LEASE_TTL_SECS {
        return Err(LeaseError::InvalidStepUp(format!(
            "extend_ttl_secs ({}) exceeds MAX_LEASE_TTL_SECS ({MAX_LEASE_TTL_SECS})",
            grant.extend_ttl_secs
        )));
    }
    if grant
        .clear_taint_labels
        .iter()
        .any(|lbl| lbl.trim().is_empty())
    {
        return Err(LeaseError::InvalidStepUp(
            "clear_taint_labels must not contain empty labels".into(),
        ));
    }
    if validity_secs == 0 || validity_secs > MAX_LEASE_TTL_SECS {
        return Err(LeaseError::InvalidStepUp(format!(
            "validity_secs ({validity_secs}) must be in 1..={MAX_LEASE_TTL_SECS}"
        )));
    }
    let valid_until = approved_at
        .checked_add(SignedDuration::from_secs(validity_secs as i64))
        .map_err(|_| {
            LeaseError::InvalidStepUp("step-up validity_secs overflows Timestamp range".into())
        })?;

    let mut approval = StepUpApproval {
        schema_version: "1".to_string(),
        approval_id: format!("stepup_{}", Uuid::new_v4().simple()),
        trajectory_id,
        parent_lease_hash,
        operator_verifying_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        approved_at,
        valid_until,
        reason: reason_str,
        grant,
        approval_hash: String::new(),
        signature_hex: String::new(),
    };
    approval.approval_hash = approval.compute_hash();
    let sig_payload = format!("{STEP_UP_DOMAIN_PREFIX}{}", approval.approval_hash);
    let sig = signing_key.sign(sig_payload.as_bytes());
    approval.signature_hex = hex::encode(sig.to_bytes());
    Ok(approval)
}

/// Verify an operator-signed [`StepUpApproval`] against expected trajectory, parent lease hash,
/// trusted operator public key, and wall-clock timestamp `now`.
pub fn verify_step_up_approval(
    approval: &StepUpApproval,
    expected_trajectory_id: &str,
    expected_parent_hash: &str,
    trusted_pubkey_hex: &str,
    now: Timestamp,
) -> Result<(), LeaseError> {
    if approval.schema_version != "1" {
        return Err(LeaseError::InvalidStepUp(format!(
            "unsupported step-up approval schema_version '{}'",
            approval.schema_version
        )));
    }
    if approval.approval_id.trim().is_empty() {
        return Err(LeaseError::InvalidStepUp(
            "step-up approval_id must be non-empty".into(),
        ));
    }
    if approval.reason.trim().is_empty() {
        return Err(LeaseError::InvalidStepUp(
            "step-up reason must be non-empty".into(),
        ));
    }
    if approval.grant.is_empty() {
        return Err(LeaseError::InvalidStepUp(
            "step-up grant must be non-empty".into(),
        ));
    }
    if approval.grant.add_global_calls > MAX_STEP_UP_CALLS_GRANT {
        return Err(LeaseError::InvalidStepUp(format!(
            "step-up add_global_calls ({}) exceeds MAX_STEP_UP_CALLS_GRANT ({MAX_STEP_UP_CALLS_GRANT})",
            approval.grant.add_global_calls
        )));
    }
    if approval.grant.extend_ttl_secs > MAX_LEASE_TTL_SECS {
        return Err(LeaseError::InvalidStepUp(format!(
            "step-up extend_ttl_secs ({}) exceeds MAX_LEASE_TTL_SECS ({MAX_LEASE_TTL_SECS})",
            approval.grant.extend_ttl_secs
        )));
    }
    if approval
        .grant
        .clear_taint_labels
        .iter()
        .any(|lbl| lbl.trim().is_empty())
    {
        return Err(LeaseError::InvalidStepUp(
            "step-up clear_taint_labels contains empty label".into(),
        ));
    }
    if approval.trajectory_id != expected_trajectory_id {
        return Err(LeaseError::InvalidStepUp(format!(
            "step-up trajectory_id mismatch: expected '{expected_trajectory_id}', found '{}'",
            approval.trajectory_id
        )));
    }
    if approval.parent_lease_hash != expected_parent_hash {
        return Err(LeaseError::InvalidStepUp(format!(
            "step-up parent_lease_hash mismatch: expected '{expected_parent_hash}', found '{}'",
            approval.parent_lease_hash
        )));
    }

    let (vk, expected_vk_hex) = parse_verifying_key_hex(trusted_pubkey_hex)?;
    if !approval
        .operator_verifying_key_hex
        .trim()
        .eq_ignore_ascii_case(&expected_vk_hex)
    {
        return Err(LeaseError::InvalidStepUp(format!(
            "untrusted step-up operator key: expected {expected_vk_hex}, found {}",
            approval.operator_verifying_key_hex
        )));
    }

    let computed_hash = approval.compute_hash();
    if computed_hash != approval.approval_hash {
        return Err(LeaseError::InvalidStepUp(format!(
            "step-up approval_hash mismatch: expected {}, computed {computed_hash}",
            approval.approval_hash
        )));
    }

    let sig_bytes = hex::decode(&approval.signature_hex)
        .map_err(|e| LeaseError::InvalidStepUp(format!("invalid step-up signature hex: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LeaseError::InvalidStepUp("step-up signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let sig_payload = format!("{STEP_UP_DOMAIN_PREFIX}{}", approval.approval_hash);
    vk.verify(sig_payload.as_bytes(), &sig).map_err(|e| {
        LeaseError::InvalidStepUp(format!(
            "step-up Ed25519 signature verification failed: {e}"
        ))
    })?;

    if approval.approved_at > approval.valid_until {
        return Err(LeaseError::InvalidStepUp(format!(
            "step-up approved_at {} > valid_until {}",
            approval.approved_at, approval.valid_until
        )));
    }
    if now < approval.approved_at || now > approval.valid_until {
        return Err(LeaseError::InvalidStepUp(format!(
            "step-up approval '{}' not valid at {now} (window [{}, {}])",
            approval.approval_id, approval.approved_at, approval.valid_until
        )));
    }

    Ok(())
}
