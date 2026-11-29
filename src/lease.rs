use crate::policy::{
    check_normalized_resource_prefix, ArgBindings, DataBounds, PolicySpec, ResponseMode,
    ScopeBounds, TimeBounds, ToolBounds, ToolKind, MAX_LEASE_TTL_SECS, MAX_LOOKBACK_DAYS,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KeyMode {
    #[default]
    Ephemeral,
    OperatorPinned,
}

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("non-monotonic widening rejected on {axis}: {detail}")]
    NonMonotonicWidening { axis: &'static str, detail: String },
    #[error("lease hash mismatch at hop {hop}: expected {expected}, computed {computed}")]
    HashMismatch {
        hop: u32,
        expected: String,
        computed: String,
    },
    #[error("parent hash discontinuity at hop {hop}: expected {expected}, found {found}")]
    ParentHashMismatch {
        hop: u32,
        expected: String,
        found: String,
    },
    #[error("invalid Ed25519 signature at hop {hop}: {detail}")]
    InvalidSignature { hop: u32, detail: String },
    #[error("lease chain is empty")]
    EmptyChain,
    #[error("key I/O error: {0}")]
    Io(String),
    #[error("invalid key format: {0}")]
    KeyFormat(String),
}

fn resolve_path_for_equality(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Some(canon);
    }
    let file_name = path.file_name()?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::canonicalize(parent).ok().map(|p| p.join(file_name))
}

/// Generate a new operator-pinned Ed25519 keypair and write the 64-char hex secret seed
/// (with `0o600` Unix permissions) and `.pub` verifying key hex file.
/// Returns `(verifying_key_hex, public_key_path)`.
pub fn generate_keypair_files(
    private_path: &Path,
    public_path: Option<&Path>,
) -> Result<(String, PathBuf), LeaseError> {
    let pub_path = match public_path {
        Some(p) => p.to_path_buf(),
        None => {
            let mut os = private_path.as_os_str().to_os_string();
            os.push(".pub");
            PathBuf::from(os)
        }
    };

    if private_path == pub_path {
        return Err(LeaseError::Io(format!(
            "private key path ({}) and public key path ({}) must be distinct",
            private_path.display(),
            pub_path.display()
        )));
    }

    if let Some(parent) = private_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                LeaseError::Io(format!(
                    "failed to create parent directory for {}: {e}",
                    private_path.display()
                ))
            })?;
        }
    }
    if let Some(parent) = pub_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                LeaseError::Io(format!(
                    "failed to create parent directory for {}: {e}",
                    pub_path.display()
                ))
            })?;
        }
    }

    if let (Some(priv_resolved), Some(pub_resolved)) = (
        resolve_path_for_equality(private_path),
        resolve_path_for_equality(&pub_path),
    ) {
        if priv_resolved == pub_resolved {
            return Err(LeaseError::Io(format!(
                "private key path ({}) and public key path ({}) resolve to the same file ({})",
                private_path.display(),
                pub_path.display(),
                priv_resolved.display()
            )));
        }
    }

    // Refuse to overwrite existing files or follow symlinks (including dangling symlinks)
    // before writing either output so keygen never clobbers targets or leaves partial keypairs.
    for (label, path) in [
        ("private key", private_path),
        ("public key", pub_path.as_path()),
    ] {
        if fs::symlink_metadata(path).is_ok() {
            return Err(LeaseError::Io(format!(
                "refusing to overwrite existing {label} path or symlink: {}",
                path.display()
            )));
        }
    }

    let signing_key = SigningKey::generate(&mut OsRng);
    let secret_hex = hex::encode(signing_key.to_bytes());
    let verifying_hex = hex::encode(signing_key.verifying_key().to_bytes());

    {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut priv_opts = fs::OpenOptions::new();
        priv_opts.write(true).create_new(true);
        #[cfg(unix)]
        priv_opts.mode(0o600);

        let mut priv_file = priv_opts.open(private_path).map_err(|e| {
            LeaseError::Io(format!(
                "failed to create new private key {}: {e}",
                private_path.display()
            ))
        })?;
        #[cfg(unix)]
        priv_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(private_path);
                LeaseError::Io(format!(
                    "failed to set 0600 permissions on {}: {e}",
                    private_path.display()
                ))
            })?;
        if let Err(e) = priv_file.write_all(secret_hex.as_bytes()) {
            let _ = fs::remove_file(private_path);
            return Err(LeaseError::Io(format!(
                "failed to write private key {}: {e}",
                private_path.display()
            )));
        }

        let mut pub_file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pub_path)
        {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_file(private_path);
                return Err(LeaseError::Io(format!(
                    "failed to create new public key {}: {e}",
                    pub_path.display()
                )));
            }
        };
        if let Err(e) = pub_file.write_all(verifying_hex.as_bytes()) {
            let _ = fs::remove_file(private_path);
            let _ = fs::remove_file(&pub_path);
            return Err(LeaseError::Io(format!(
                "failed to write public key {}: {e}",
                pub_path.display()
            )));
        }
    }

    Ok((verifying_hex, pub_path))
}

/// Load an operator-pinned Ed25519 signing key from a 64-char hex seed file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, LeaseError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        LeaseError::Io(format!(
            "failed to read signing key file {}: {e}",
            path.display()
        ))
    })?;
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|e| LeaseError::KeyFormat(format!("invalid Ed25519 signing key hex: {e}")))?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| {
        LeaseError::KeyFormat("Ed25519 signing key must be exactly 32 bytes (64 hex chars)".into())
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Load and validate a 64-char Ed25519 verifying key hex string from either a raw hex literal
/// or a filesystem path containing the 64-char hex key.
pub fn load_verifying_key_hex(hex_or_path: &str) -> Result<String, LeaseError> {
    let trimmed = hex_or_path.trim();
    if trimmed.is_empty() {
        return Err(LeaseError::KeyFormat(
            "verifying key hex or path must be non-empty".into(),
        ));
    }

    let candidate = if trimmed.len() == 64
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && !Path::new(trimmed).is_file()
    {
        trimmed.to_string()
    } else {
        let path = Path::new(trimmed);
        let raw = fs::read_to_string(path).map_err(|e| {
            LeaseError::Io(format!(
                "failed to read verifying key from '{}' (not a 64-char hex key and could not open file): {e}",
                trimmed
            ))
        })?;
        raw.trim().to_string()
    };

    let bytes = hex::decode(&candidate)
        .map_err(|e| LeaseError::KeyFormat(format!("invalid Ed25519 verifying key hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        LeaseError::KeyFormat(
            "Ed25519 verifying key must be exactly 32 bytes (64 hex chars)".into(),
        )
    })?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| LeaseError::KeyFormat(format!("invalid Ed25519 verifying key point: {e}")))?;
    Ok(hex::encode(arr))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBounds {
    pub data: DataBounds,
    pub scope: ScopeBounds,
    pub time: TimeBounds,
    pub tools: ToolBounds,
    pub remaining_global_calls: Option<u32>,
    pub remaining_tool_calls: BTreeMap<String, u32>,
    pub remaining_cumulative_records: Option<usize>,
    pub remaining_cumulative_bytes: Option<usize>,
}

impl ActiveBounds {
    pub fn from_policy(policy: &PolicySpec) -> Self {
        let mut remaining_tool_calls = BTreeMap::new();
        for (tool, rule) in &policy.tools.tool_rules {
            if let Some(max) = rule.max_calls {
                remaining_tool_calls.insert(tool.clone(), max);
            }
        }
        Self {
            data: policy.data.clone(),
            scope: policy.scope.clone(),
            time: policy.time.clone(),
            tools: policy.tools.clone(),
            remaining_global_calls: policy.tools.max_calls,
            remaining_tool_calls,
            remaining_cumulative_records: policy.data.max_cumulative_records,
            remaining_cumulative_bytes: policy.data.max_cumulative_bytes,
        }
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
}

/// Strictly narrowing modification to an active capability lease.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttenuationDelta {
    pub allowed_fields: Option<BTreeSet<String>>,
    pub add_denied_fields: BTreeSet<String>,
    #[serde(default)]
    pub allowed_tables: Option<BTreeSet<String>>,
    pub max_records: Option<usize>,
    pub allowed_tools: Option<BTreeSet<String>>,
    pub revoke_tools: BTreeSet<String>,
    pub allowed_tenants: Option<BTreeSet<String>>,
    pub allowed_entities: Option<BTreeSet<String>>,
    pub allowed_prefixes: Option<BTreeSet<String>>,
    pub max_lookback_days: Option<i64>,
    pub min_date: Option<Date>,
    pub max_date: Option<Date>,
    pub expires_at: Option<Timestamp>,
    pub decrement_tool_call: Option<String>,
    pub debit_records: usize,
    pub debit_bytes: usize,
}

/// Result of intersecting an untrusted (e.g., LLM-proposed) sub-lease with the deterministic ceiling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubleaseMergeReport {
    pub applied: bool,
    pub rejected_widening_clauses: Vec<String>,
    pub new_hop_index: u32,
}

#[derive(Debug, Clone, Serialize)]
struct LeaseCanonicalBody<'a> {
    lease_id: &'a str,
    trajectory_id: &'a str,
    policy_hash: &'a str,
    hop_index: u32,
    parent_hash: &'a str,
    issued_at: Timestamp,
    expires_at: Timestamp,
    reason: &'a str,
    bounds: &'a ActiveBounds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityLease {
    pub lease_id: String,
    pub trajectory_id: String,
    pub policy_hash: String,
    pub hop_index: u32,
    pub parent_hash: String,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub reason: String,
    pub bounds: ActiveBounds,
    pub lease_hash: String,
    pub signature_hex: String,
}

impl CapabilityLease {
    pub fn compute_hash(&self) -> String {
        let body = LeaseCanonicalBody {
            lease_id: &self.lease_id,
            trajectory_id: &self.trajectory_id,
            policy_hash: &self.policy_hash,
            hop_index: self.hop_index,
            parent_hash: &self.parent_hash,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            reason: &self.reason,
            bounds: &self.bounds,
        };
        let bytes = serde_json::to_vec(&body).expect("canonical lease serialization infallible");
        blake3::hash(&bytes).to_hex().to_string()
    }
}

/// Opaque monotonic child lease minted by [`LeaseChain::prepare_attenuate`] and committed via
/// [`LeaseChain::commit_prepared`]. Keeping the inner [`CapabilityLease`] private prevents
/// external callers from constructing forged, widened, or unlinked hops.
#[derive(Debug, Clone)]
pub struct PreparedLease {
    lease: CapabilityLease,
    signer_verifying_key: [u8; 32],
}

impl PreparedLease {
    pub fn hop_index(&self) -> u32 {
        self.lease.hop_index
    }

    pub fn lease(&self) -> &CapabilityLease {
        &self.lease
    }
}

pub struct LeaseChain {
    signing_key: SigningKey,
    key_mode: KeyMode,
    hops: Vec<CapabilityLease>,
}

impl LeaseChain {
    pub fn new(policy: &PolicySpec, trajectory_id: String, now: Timestamp) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::new_with_signing_key(policy, trajectory_id, now, signing_key, KeyMode::Ephemeral)
    }

    pub fn new_deterministic(
        policy: &PolicySpec,
        trajectory_id: String,
        now: Timestamp,
        seed: [u8; 32],
    ) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        Self::new_with_signing_key(policy, trajectory_id, now, signing_key, KeyMode::Ephemeral)
    }

    pub fn new_with_signing_key(
        policy: &PolicySpec,
        trajectory_id: String,
        now: Timestamp,
        signing_key: SigningKey,
        key_mode: KeyMode,
    ) -> Self {
        let clamped_ttl_secs = policy.time.lease_ttl_secs.min(MAX_LEASE_TTL_SECS) as i64;
        let expires_at = now
            .checked_add(SignedDuration::from_secs(clamped_ttl_secs))
            .unwrap_or(now);
        let bounds = ActiveBounds::from_policy(policy);
        let mut root = CapabilityLease {
            lease_id: format!("lease_{}", Uuid::new_v4().simple()),
            trajectory_id,
            policy_hash: policy.policy_hash(),
            hop_index: 0,
            parent_hash: "GENESIS".to_string(),
            issued_at: now,
            expires_at,
            reason: "root_policy_compile".to_string(),
            bounds,
            lease_hash: String::new(),
            signature_hex: String::new(),
        };
        root.lease_hash = root.compute_hash();
        let sig = signing_key.sign(root.lease_hash.as_bytes());
        root.signature_hex = hex::encode(sig.to_bytes());
        Self {
            signing_key,
            key_mode,
            hops: vec![root],
        }
    }

    pub fn key_mode(&self) -> KeyMode {
        self.key_mode
    }

    pub fn active(&self) -> &CapabilityLease {
        self.hops.last().expect("LeaseChain always has hop 0")
    }

    pub fn hops(&self) -> &[CapabilityLease] {
        &self.hops
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key().to_bytes())
    }

    /// Strict monotonic attenuation: rejects ANY attempt to expand bounds.
    pub fn attenuate(
        &mut self,
        delta: AttenuationDelta,
        reason: impl Into<String>,
        now: Timestamp,
    ) -> Result<&CapabilityLease, LeaseError> {
        let next = self.prepare_attenuate(delta, reason, now)?;
        self.commit_prepared(next)
    }

    /// Commit a child hop previously signed via [`Self::prepare_attenuate`], enforcing strict
    /// chain-tip linkage, hop continuity, trajectory identity, monotonicity, and key match.
    pub fn commit_prepared(&mut self, next: PreparedLease) -> Result<&CapabilityLease, LeaseError> {
        let active = self.active();
        let expected_hop = active.hop_index.checked_add(1);
        if next.lease.parent_hash != active.lease_hash
            || expected_hop != Some(next.lease.hop_index)
            || next.lease.trajectory_id != active.trajectory_id
            || next.lease.issued_at < active.issued_at
            || next.signer_verifying_key != self.verifying_key().to_bytes()
        {
            return Err(LeaseError::ParentHashMismatch {
                hop: next.lease.hop_index,
                expected: active.lease_hash.clone(),
                found: next.lease.parent_hash,
            });
        }
        self.hops.push(next.lease);
        Ok(self.active())
    }

    /// Compute and sign the next monotonic child hop WITHOUT mutating `self.hops` yet.
    pub fn prepare_attenuate(
        &self,
        delta: AttenuationDelta,
        reason: impl Into<String>,
        now: Timestamp,
    ) -> Result<PreparedLease, LeaseError> {
        let prev = self.active().clone();
        let mut next_bounds = prev.bounds.clone();
        let mut next_expires_at = prev.expires_at;

        // Data: allowed_fields (subset only)
        if let Some(req_fields) = delta.allowed_fields {
            if let Some(prev_fields) = &next_bounds.data.allowed_fields {
                if !req_fields.is_subset(prev_fields) {
                    let extras: Vec<_> = req_fields.difference(prev_fields).cloned().collect();
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_fields",
                        detail: format!("cannot add fields outside active lease: {extras:?}"),
                    });
                }
            }
            next_bounds.data.allowed_fields = Some(req_fields);
        }

        // Data: denied_fields (union only)
        next_bounds
            .data
            .denied_fields
            .extend(delta.add_denied_fields);

        // Data: allowed_tables (subset only, case-insensitive)
        if let Some(req_tables) = delta.allowed_tables {
            if let Some(prev_tables) = &next_bounds.data.allowed_tables {
                let prev_lower: BTreeSet<String> =
                    prev_tables.iter().map(|t| t.to_ascii_lowercase()).collect();
                let extras: Vec<_> = req_tables
                    .iter()
                    .filter(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                    .cloned()
                    .collect();
                if !extras.is_empty() {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_tables",
                        detail: format!("cannot add tables outside active lease: {extras:?}"),
                    });
                }
            }
            next_bounds.data.allowed_tables = Some(req_tables);
        }

        // Data: max_records (<= only)
        if let Some(req_max) = delta.max_records {
            if let Some(prev_max) = next_bounds.data.max_records {
                if req_max > prev_max {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.max_records",
                        detail: format!("cannot raise max_records from {prev_max} to {req_max}"),
                    });
                }
            }
            next_bounds.data.max_records = Some(req_max);
        }

        // Tools: allowed_tools (subset only)
        if let Some(req_tools) = delta.allowed_tools {
            if !req_tools.is_subset(&next_bounds.tools.allowed_tools) {
                let extras: Vec<_> = req_tools
                    .difference(&next_bounds.tools.allowed_tools)
                    .cloned()
                    .collect();
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.allowed_tools",
                    detail: format!("cannot grant new tools: {extras:?}"),
                });
            }
            next_bounds.tools.allowed_tools = req_tools;
        }
        for revoked in &delta.revoke_tools {
            next_bounds.tools.allowed_tools.remove(revoked);
        }

        // Scope: allowed_tenants (subset only)
        if let Some(req_tenants) = delta.allowed_tenants {
            if let Some(prev_tenants) = &next_bounds.scope.allowed_tenants {
                if !req_tenants.is_subset(prev_tenants) {
                    let extras: Vec<_> = req_tenants.difference(prev_tenants).cloned().collect();
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "scope.allowed_tenants",
                        detail: format!("cannot add tenants: {extras:?}"),
                    });
                }
            }
            next_bounds.scope.allowed_tenants = Some(req_tenants);
        }

        // Scope: allowed_entities (subset only)
        if let Some(req_entities) = delta.allowed_entities {
            if let Some(prev_entities) = &next_bounds.scope.allowed_entities {
                if !req_entities.is_subset(prev_entities) {
                    let extras: Vec<_> = req_entities.difference(prev_entities).cloned().collect();
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "scope.allowed_entities",
                        detail: format!("cannot add entities: {extras:?}"),
                    });
                }
            }
            next_bounds.scope.allowed_entities = Some(req_entities);
        }

        // Scope: allowed_prefixes (each new prefix must refine an existing prefix at segment boundaries;
        // store canonical normalized prefixes so percent-encoded inputs cannot break subsequent matches)
        if let Some(req_prefixes) = delta.allowed_prefixes {
            let mut normalized_prefixes = BTreeSet::new();
            if let Some(prev_prefixes) = &next_bounds.scope.allowed_prefixes {
                for rp in &req_prefixes {
                    match check_normalized_resource_prefix(rp, Some(prev_prefixes)) {
                        Ok(norm) if !norm.is_empty() => {
                            normalized_prefixes.insert(norm);
                        }
                        _ => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "scope.allowed_prefixes",
                                detail: format!(
                                    "prefix '{rp}' is not contained under any active prefix {prev_prefixes:?}"
                                ),
                            });
                        }
                    }
                }
            } else {
                for rp in &req_prefixes {
                    match check_normalized_resource_prefix(rp, None) {
                        Ok(norm) if !norm.is_empty() => {
                            normalized_prefixes.insert(norm);
                        }
                        _ => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "scope.allowed_prefixes",
                                detail: format!("invalid resource prefix '{rp}'"),
                            });
                        }
                    }
                }
            }
            next_bounds.scope.allowed_prefixes = Some(normalized_prefixes);
        }

        // Time: max_lookback_days (<= only, bounded to 0..=MAX_LOOKBACK_DAYS)
        if let Some(req_days) = delta.max_lookback_days {
            if !(0..=MAX_LOOKBACK_DAYS).contains(&req_days) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_lookback_days",
                    detail: format!(
                        "max_lookback_days must be in 0..={MAX_LOOKBACK_DAYS} (got {req_days})"
                    ),
                });
            }
            if let Some(prev_days) = next_bounds.time.max_lookback_days {
                if req_days > prev_days {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "time.max_lookback_days",
                        detail: format!(
                            "cannot expand max_lookback_days from {prev_days} to {req_days}"
                        ),
                    });
                }
            }
            next_bounds.time.max_lookback_days = Some(req_days);
        }

        // Time: min_date (>= only)
        if let Some(req_min) = delta.min_date {
            if let Some(prev_min) = next_bounds.time.min_date {
                if req_min < prev_min {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "time.min_date",
                        detail: format!(
                            "cannot move min_date earlier from {prev_min} to {req_min}"
                        ),
                    });
                }
            }
            next_bounds.time.min_date = Some(req_min);
        }

        // Time: max_date (<= only)
        if let Some(req_max) = delta.max_date {
            if let Some(prev_max) = next_bounds.time.max_date {
                if req_max > prev_max {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "time.max_date",
                        detail: format!("cannot move max_date later from {prev_max} to {req_max}"),
                    });
                }
            }
            next_bounds.time.max_date = Some(req_max);
        }

        // Time: expires_at (<= only)
        if let Some(req_exp) = delta.expires_at {
            if req_exp > next_expires_at {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.expires_at",
                    detail: format!(
                        "cannot extend lease expiry from {next_expires_at} to {req_exp}"
                    ),
                });
            }
            next_expires_at = req_exp;
        }

        // Call & cumulative data budget decrements (strictly non-increasing)
        if let Some(tool) = &delta.decrement_tool_call {
            if let Some(global_rem) = next_bounds.remaining_global_calls.as_mut() {
                *global_rem = global_rem.saturating_sub(1);
            }
            if let Some(tool_rem) = next_bounds.remaining_tool_calls.get_mut(tool) {
                *tool_rem = tool_rem.saturating_sub(1);
            }
        }
        if delta.debit_records > 0 {
            if let Some(rem_rec) = next_bounds.remaining_cumulative_records.as_mut() {
                *rem_rec = rem_rec.saturating_sub(delta.debit_records);
            }
        }
        if delta.debit_bytes > 0 {
            if let Some(rem_bytes) = next_bounds.remaining_cumulative_bytes.as_mut() {
                *rem_bytes = rem_bytes.saturating_sub(delta.debit_bytes);
            }
        }

        // Keep FSM transitions synchronized with narrowed tool set
        let had_transitions = !next_bounds.tools.transitions.is_empty();
        let active_tools = &next_bounds.tools.allowed_tools;
        next_bounds
            .tools
            .transitions
            .retain(|t| active_tools.contains(&t.tool));
        if had_transitions && next_bounds.tools.transitions.is_empty() {
            // No FSM edge remains reachable; revoke stranded tools so emptying
            // `transitions` can never lift the FSM guard.
            next_bounds.tools.allowed_tools.clear();
        }

        // Double-check monotonic invariant structurally before signing
        verify_monotonic_step(&prev.bounds, prev.expires_at, &next_bounds, next_expires_at)?;

        // Clamp issued_at against backward NTP wall-clock steps and reject post-expiry attenuation
        let issued_at = now.max(prev.issued_at);
        if issued_at > next_expires_at {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "lease.issued_at",
                detail: format!(
                    "cannot attenuate lease after expiry: issued_at {issued_at} > expires_at {next_expires_at}"
                ),
            });
        }

        let mut next = CapabilityLease {
            lease_id: format!("lease_{}", Uuid::new_v4().simple()),
            trajectory_id: prev.trajectory_id.clone(),
            policy_hash: prev.policy_hash.clone(),
            hop_index: prev.hop_index + 1,
            parent_hash: prev.lease_hash.clone(),
            issued_at,
            expires_at: next_expires_at,
            reason: reason.into(),
            bounds: next_bounds,
            lease_hash: String::new(),
            signature_hex: String::new(),
        };
        next.lease_hash = next.compute_hash();
        let sig = self.signing_key.sign(next.lease_hash.as_bytes());
        next.signature_hex = hex::encode(sig.to_bytes());
        Ok(PreparedLease {
            lease: next,
            signer_verifying_key: self.verifying_key().to_bytes(),
        })
    }

    /// Safely accepts an untrusted sub-lease proposal (e.g., from an LLM or planner):
    /// intersects every proposed bound strictly DOWNWARD inside the active deterministic ceiling,
    /// recording any ignored widening clauses without ever failing open.
    pub fn apply_untrusted_sublease_proposal(
        &mut self,
        proposal: AttenuationDelta,
        now: Timestamp,
    ) -> Result<SubleaseMergeReport, LeaseError> {
        let cur = &self.active().bounds;
        let cur_exp = self.active().expires_at;
        let mut safe = AttenuationDelta::default();
        let mut rejected = Vec::new();

        if let Some(fields) = proposal.allowed_fields {
            if let Some(prev) = &cur.data.allowed_fields {
                let extras: Vec<_> = fields.difference(prev).cloned().collect();
                if !extras.is_empty() {
                    rejected.push(format!("data.allowed_fields widening ignored: {extras:?}"));
                }
                let inter: BTreeSet<_> = fields.intersection(prev).cloned().collect();
                if fields.is_empty() || !inter.is_empty() {
                    safe.allowed_fields = Some(inter);
                }
            } else {
                safe.allowed_fields = Some(fields);
            }
        }
        safe.add_denied_fields = proposal.add_denied_fields;

        if let Some(tables) = proposal.allowed_tables {
            if let Some(prev) = &cur.data.allowed_tables {
                let prev_lower: BTreeSet<String> =
                    prev.iter().map(|t| t.to_ascii_lowercase()).collect();
                let extras: Vec<_> = tables
                    .iter()
                    .filter(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                    .cloned()
                    .collect();
                if !extras.is_empty() {
                    rejected.push(format!("data.allowed_tables widening ignored: {extras:?}"));
                }
                let inter: BTreeSet<_> = tables
                    .iter()
                    .filter(|t| prev_lower.contains(&t.to_ascii_lowercase()))
                    .cloned()
                    .collect();
                if tables.is_empty() || !inter.is_empty() {
                    safe.allowed_tables = Some(inter);
                }
            } else {
                safe.allowed_tables = Some(tables);
            }
        }

        if let Some(max_rec) = proposal.max_records {
            match cur.data.max_records {
                Some(prev) if max_rec > prev => rejected.push(format!(
                    "data.max_records widening ignored: {max_rec} > {prev}"
                )),
                _ => safe.max_records = Some(max_rec),
            }
        }

        if let Some(tools) = proposal.allowed_tools {
            let extras: Vec<_> = tools
                .difference(&cur.tools.allowed_tools)
                .cloned()
                .collect();
            if !extras.is_empty() {
                rejected.push(format!("tools.allowed_tools widening ignored: {extras:?}"));
            }
            let inter: BTreeSet<_> = tools
                .intersection(&cur.tools.allowed_tools)
                .cloned()
                .collect();
            if tools.is_empty() || !inter.is_empty() {
                safe.allowed_tools = Some(inter);
            }
        }
        safe.revoke_tools = proposal.revoke_tools;

        if let Some(tenants) = proposal.allowed_tenants {
            if let Some(prev) = &cur.scope.allowed_tenants {
                let extras: Vec<_> = tenants.difference(prev).cloned().collect();
                if !extras.is_empty() {
                    rejected.push(format!(
                        "scope.allowed_tenants widening ignored: {extras:?}"
                    ));
                }
                let inter: BTreeSet<_> = tenants.intersection(prev).cloned().collect();
                if tenants.is_empty() || !inter.is_empty() {
                    safe.allowed_tenants = Some(inter);
                }
            } else {
                safe.allowed_tenants = Some(tenants);
            }
        }

        if let Some(entities) = proposal.allowed_entities {
            if let Some(prev) = &cur.scope.allowed_entities {
                let extras: Vec<_> = entities.difference(prev).cloned().collect();
                if !extras.is_empty() {
                    rejected.push(format!(
                        "scope.allowed_entities widening ignored: {extras:?}"
                    ));
                }
                let inter: BTreeSet<_> = entities.intersection(prev).cloned().collect();
                if entities.is_empty() || !inter.is_empty() {
                    safe.allowed_entities = Some(inter);
                }
            } else {
                safe.allowed_entities = Some(entities);
            }
        }

        if let Some(prefixes) = proposal.allowed_prefixes {
            let mut valid_prefixes = BTreeSet::new();
            let mut bad_prefixes = Vec::new();
            for p in &prefixes {
                match check_normalized_resource_prefix(p, cur.scope.allowed_prefixes.as_ref()) {
                    Ok(norm) if !norm.is_empty() => {
                        valid_prefixes.insert(norm);
                    }
                    _ => {
                        bad_prefixes.push(p.clone());
                    }
                }
            }
            if !bad_prefixes.is_empty() {
                rejected.push(format!(
                    "scope.allowed_prefixes widening or invalid prefix ignored: {bad_prefixes:?}"
                ));
            }
            if prefixes.is_empty() || !valid_prefixes.is_empty() {
                safe.allowed_prefixes = Some(valid_prefixes);
            }
        }

        if let Some(days) = proposal.max_lookback_days {
            if !(0..=MAX_LOOKBACK_DAYS).contains(&days) {
                rejected.push(format!(
                    "time.max_lookback_days invalid range ignored: {days} (must be in 0..={MAX_LOOKBACK_DAYS})"
                ));
            } else {
                match cur.time.max_lookback_days {
                    Some(prev) if days > prev => rejected.push(format!(
                        "time.max_lookback_days widening ignored: {days} > {prev}"
                    )),
                    _ => safe.max_lookback_days = Some(days),
                }
            }
        }

        if let Some(req_min) = proposal.min_date {
            match cur.time.min_date {
                Some(prev) if req_min < prev => rejected.push(format!(
                    "time.min_date widening ignored: {req_min} < {prev}"
                )),
                _ => safe.min_date = Some(req_min),
            }
        }

        if let Some(req_max) = proposal.max_date {
            match cur.time.max_date {
                Some(prev) if req_max > prev => rejected.push(format!(
                    "time.max_date widening ignored: {req_max} > {prev}"
                )),
                _ => safe.max_date = Some(req_max),
            }
        }

        if let Some(exp) = proposal.expires_at {
            if exp > cur_exp {
                rejected.push(format!(
                    "time.expires_at extension ignored: {exp} > {cur_exp}"
                ));
            } else {
                safe.expires_at = Some(exp);
            }
        }

        let lease = self.attenuate(safe, "untrusted_sublease_intersect", now)?;
        Ok(SubleaseMergeReport {
            applied: true,
            rejected_widening_clauses: rejected,
            new_hop_index: lease.hop_index,
        })
    }
}

pub fn verify_lease_chain(
    hops: &[CapabilityLease],
    verifying_key: &VerifyingKey,
) -> Result<(), LeaseError> {
    if hops.is_empty() {
        return Err(LeaseError::EmptyChain);
    }

    let root = &hops[0];
    for (idx, hop) in hops.iter().enumerate() {
        let computed = hop.compute_hash();
        if computed != hop.lease_hash {
            return Err(LeaseError::HashMismatch {
                hop: hop.hop_index,
                expected: hop.lease_hash.clone(),
                computed,
            });
        }
        if hop.hop_index as usize != idx {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "lease.hop_index",
                detail: format!(
                    "hop at index {idx} has mismatched hop_index {}",
                    hop.hop_index
                ),
            });
        }
        if hop.issued_at > hop.expires_at {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "lease.issued_at",
                detail: format!(
                    "hop {} issued_at {} > expires_at {}",
                    hop.hop_index, hop.issued_at, hop.expires_at
                ),
            });
        }
        if hop.bounds.time.lease_ttl_secs == 0
            || hop.bounds.time.lease_ttl_secs > MAX_LEASE_TTL_SECS
        {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "time.lease_ttl_secs",
                detail: format!(
                    "hop {} lease_ttl_secs {} outside valid range 1..={MAX_LEASE_TTL_SECS}",
                    hop.hop_index, hop.bounds.time.lease_ttl_secs
                ),
            });
        }
        if let Some(days) = hop.bounds.time.max_lookback_days {
            if !(0..=MAX_LOOKBACK_DAYS).contains(&days) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_lookback_days",
                    detail: format!(
                        "hop {} max_lookback_days {days} outside valid range 0..={MAX_LOOKBACK_DAYS}",
                        hop.hop_index
                    ),
                });
            }
        }
        for (tool, rule) in &hop.bounds.tools.tool_rules {
            if let Some(days) = rule.max_lookback_days {
                if !(0..=MAX_LOOKBACK_DAYS).contains(&days) {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.max_lookback_days",
                        detail: format!(
                            "hop {} tool '{tool}' max_lookback_days {days} outside valid range 0..={MAX_LOOKBACK_DAYS}",
                            hop.hop_index
                        ),
                    });
                }
            }
        }
        if idx == 0 {
            if hop.parent_hash != "GENESIS" {
                return Err(LeaseError::ParentHashMismatch {
                    hop: hop.hop_index,
                    expected: "GENESIS".into(),
                    found: hop.parent_hash.clone(),
                });
            }
        } else {
            let prev = &hops[idx - 1];
            if hop.parent_hash != prev.lease_hash {
                return Err(LeaseError::ParentHashMismatch {
                    hop: hop.hop_index,
                    expected: prev.lease_hash.clone(),
                    found: hop.parent_hash.clone(),
                });
            }
            if hop.trajectory_id != root.trajectory_id {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "lease.trajectory_id",
                    detail: format!(
                        "hop {} trajectory_id '{}' != root '{}'",
                        hop.hop_index, hop.trajectory_id, root.trajectory_id
                    ),
                });
            }
            if hop.policy_hash != root.policy_hash {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "lease.policy_hash",
                    detail: format!(
                        "hop {} policy_hash '{}' != root '{}'",
                        hop.hop_index, hop.policy_hash, root.policy_hash
                    ),
                });
            }
            if hop.issued_at < prev.issued_at {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "lease.issued_at",
                    detail: format!(
                        "hop {} issued_at {} < prev hop {} issued_at {}",
                        hop.hop_index, hop.issued_at, prev.hop_index, prev.issued_at
                    ),
                });
            }
            verify_monotonic_step(&prev.bounds, prev.expires_at, &hop.bounds, hop.expires_at)?;
        }

        let sig_bytes =
            hex::decode(&hop.signature_hex).map_err(|e| LeaseError::InvalidSignature {
                hop: hop.hop_index,
                detail: e.to_string(),
            })?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| LeaseError::InvalidSignature {
                hop: hop.hop_index,
                detail: "signature length != 64 bytes".into(),
            })?;
        let sig = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify(hop.lease_hash.as_bytes(), &sig)
            .map_err(|e| LeaseError::InvalidSignature {
                hop: hop.hop_index,
                detail: e.to_string(),
            })?;
    }

    Ok(())
}

fn response_mode_strictness(mode: ResponseMode) -> u8 {
    match mode {
        ResponseMode::RedactPiiOnly => 0,
        ResponseMode::FailClosedText => 1,
        ResponseMode::StrictStructured => 2,
    }
}

const PRUNE_ENTITY_ID_KEYS_NORM: &[&str] =
    &["entityid", "accountid", "customerid", "userid", "patientid"];
const PRUNE_TENANT_ID_KEYS_NORM: &[&str] = &["tenantid", "orgid", "workspaceid"];
const PRUNE_RESOURCE_PATH_KEYS_NORM: &[&str] = &["path", "filepath", "uri"];

fn normalize_key_id(k: &str) -> String {
    k.to_ascii_lowercase().replace(['_', '-'], "")
}

fn is_policy_sql_tool(bounds: &ActiveBounds, tool: &str) -> bool {
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.sql_arg.is_some() || r.allowed_tables.is_some())
        || tool.to_ascii_lowercase().contains("sql")
}

fn enforce_expects_entity(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_entities.is_none() && !bounds.scope.closed_world_entities {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.entity_arg.is_some())
        || (!is_policy_sql_tool(bounds, tool)
            && bounds.effective_allowed_fields(tool).is_some_and(|af| {
                af.contains("account_id") || af.contains("entity_id") || af.contains("customer_id")
            }))
}

fn enforce_expects_resource(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_prefixes.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.resource_arg.is_some())
        || (!is_policy_sql_tool(bounds, tool)
            && bounds
                .effective_allowed_fields(tool)
                .is_some_and(|af| af.contains("path")))
}

fn prune_expects_entity(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_entities.is_none() && !bounds.scope.closed_world_entities {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.entity_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter()
                .any(|f| PRUNE_ENTITY_ID_KEYS_NORM.contains(&normalize_key_id(f).as_str()))
        })
}

fn prune_expects_tenant(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_tenants.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.tenant_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter()
                .any(|f| PRUNE_TENANT_ID_KEYS_NORM.contains(&normalize_key_id(f).as_str()))
        })
}

fn prune_expects_resource(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_prefixes.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.resource_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter()
                .any(|f| PRUNE_RESOURCE_PATH_KEYS_NORM.contains(&normalize_key_id(f).as_str()))
        })
}

pub fn verify_monotonic_step(
    prev: &ActiveBounds,
    prev_exp: Timestamp,
    next: &ActiveBounds,
    next_exp: Timestamp,
) -> Result<(), LeaseError> {
    if next_exp > prev_exp {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.expires_at",
            detail: format!("{next_exp} > {prev_exp}"),
        });
    }
    if let Some(pf) = &prev.data.allowed_fields {
        match &next.data.allowed_fields {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.allowed_fields",
                    detail: "cannot remove allowed_fields allowlist".into(),
                })
            }
            Some(nf) if !nf.is_subset(pf) => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.allowed_fields",
                    detail: "next.allowed_fields is not a subset of prev.allowed_fields".into(),
                })
            }
            _ => {}
        }
    }
    if !prev.data.denied_fields.is_subset(&next.data.denied_fields) {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.denied_fields",
            detail: "cannot remove denied fields".into(),
        });
    }
    if !prev
        .data
        .pii_classes_blocked
        .is_subset(&next.data.pii_classes_blocked)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.pii_classes_blocked",
            detail: "cannot remove blocked PII classes".into(),
        });
    }
    if let Some(pt) = &prev.data.allowed_tables {
        match &next.data.allowed_tables {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.allowed_tables",
                    detail: "cannot remove allowed_tables allowlist".into(),
                })
            }
            Some(nt) => {
                let prev_lower: BTreeSet<String> =
                    pt.iter().map(|t| t.to_ascii_lowercase()).collect();
                if nt
                    .iter()
                    .any(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_tables",
                        detail: "next.allowed_tables is not a subset of prev.allowed_tables".into(),
                    });
                }
            }
        }
    }
    for tool in &next.tools.allowed_tools {
        if let Some(prev_tables) = prev.effective_allowed_tables(tool) {
            match next.effective_allowed_tables(tool) {
                None => {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_tables",
                        detail: format!("cannot remove allowed_tables allowlist for tool '{tool}'"),
                    })
                }
                Some(next_tables) => {
                    let prev_lower: BTreeSet<String> =
                        prev_tables.iter().map(|t| t.to_ascii_lowercase()).collect();
                    if next_tables
                        .iter()
                        .any(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                    {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "data.allowed_tables",
                            detail: format!(
                                "next.allowed_tables for tool '{tool}' is not a subset of prev"
                            ),
                        });
                    }
                }
            }
        }
    }
    if let Some(pm) = prev.data.max_records {
        match next.data.max_records {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_records",
                    detail: "cannot lift max_records ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_records",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pm) = prev.data.max_cumulative_records {
        match next.data.max_cumulative_records {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_records",
                    detail: "cannot lift max_cumulative_records ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_records",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pm) = prev.data.max_cumulative_bytes {
        match next.data.max_cumulative_bytes {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_bytes",
                    detail: "cannot lift max_cumulative_bytes ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_bytes",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if prev.data.disallow_wildcards && !next.data.disallow_wildcards {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.disallow_wildcards",
            detail: "cannot disable disallow_wildcards after lease issuance".into(),
        });
    }
    if response_mode_strictness(next.data.response_mode)
        < response_mode_strictness(prev.data.response_mode)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.response_mode",
            detail: format!(
                "cannot weaken response_mode from {:?} to {:?}",
                prev.data.response_mode, next.data.response_mode
            ),
        });
    }
    if next.data.max_text_bytes > prev.data.max_text_bytes {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.max_text_bytes",
            detail: format!(
                "{} > {}",
                next.data.max_text_bytes, prev.data.max_text_bytes
            ),
        });
    }
    if prev.data.block_non_text_content && !next.data.block_non_text_content {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.block_non_text_content",
            detail: "cannot disable block_non_text_content after lease issuance".into(),
        });
    }
    if prev.data.disallow_non_object_rows && !next.data.disallow_non_object_rows {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.disallow_non_object_rows",
            detail: "cannot disable disallow_non_object_rows after lease issuance".into(),
        });
    }
    if prev.data.sql_dialect != next.data.sql_dialect {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.sql_dialect",
            detail: format!(
                "cannot change sql_dialect from {:?} to {:?}",
                prev.data.sql_dialect, next.data.sql_dialect
            ),
        });
    }
    if next.data.max_frame_bytes > prev.data.max_frame_bytes {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.max_frame_bytes",
            detail: format!(
                "{} > {}",
                next.data.max_frame_bytes, prev.data.max_frame_bytes
            ),
        });
    }
    if !next
        .tools
        .allowed_tools
        .is_subset(&prev.tools.allowed_tools)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allowed_tools",
            detail: "next.allowed_tools is not a subset of prev.allowed_tools".into(),
        });
    }
    if let Some(pm) = prev.tools.max_calls {
        match next.tools.max_calls {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.max_calls",
                    detail: "cannot lift tools.max_calls ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.max_calls",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if prev.tools.writes_require_untainted && !next.tools.writes_require_untainted {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.writes_require_untainted",
            detail: "cannot disable writes_require_untainted after lease issuance".into(),
        });
    }
    if prev.tools.filter_manifest && !next.tools.filter_manifest {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.filter_manifest",
            detail: "cannot disable filter_manifest after lease issuance".into(),
        });
    }
    if !prev.tools.transitions.is_empty() {
        if next.tools.transitions.is_empty() && !next.tools.allowed_tools.is_empty() {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.transitions",
                detail: "cannot clear FSM transitions while tools remain allowed".into(),
            });
        }
        for t in &next.tools.transitions {
            if !prev.tools.transitions.contains(t) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.transitions",
                    detail: format!(
                        "cannot add new FSM transition {} --({})--> {}",
                        t.from, t.tool, t.to
                    ),
                });
            }
        }
    }
    if prev.tools.initial_state != next.tools.initial_state {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.initial_state",
            detail: format!(
                "cannot change initial_state from '{}' to '{}'",
                prev.tools.initial_state, next.tools.initial_state
            ),
        });
    }
    let mut checked_rule_keys: BTreeSet<&str> = next
        .tools
        .allowed_tools
        .iter()
        .map(String::as_str)
        .collect();
    if next.tools.allow_resources_read || next.tools.allowed_mcp_methods.contains("resources/read")
    {
        checked_rule_keys.insert("resources/read");
    }
    for &tool in &checked_rule_keys {
        let prev_dialect = prev.tools.tool_rules.get(tool).and_then(|r| r.sql_dialect);
        let next_dialect = next.tools.tool_rules.get(tool).and_then(|r| r.sql_dialect);
        if prev_dialect != next_dialect {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.sql_dialect",
                detail: format!(
                    "cannot change sql_dialect for tool '{tool}' from {:?} to {:?}",
                    prev_dialect, next_dialect
                ),
            });
        }
        let prev_date_col = prev
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.date_column.as_deref());
        let next_date_col = next
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.date_column.as_deref());
        if prev_date_col != next_date_col {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.date_column",
                detail: format!(
                    "cannot change or add date_column for tool '{tool}' from {:?} to {:?}",
                    prev_date_col, next_date_col
                ),
            });
        }
        let prev_has_tables = prev
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.allowed_tables.is_some());
        let next_has_tables = next
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.allowed_tables.is_some());
        if prev_has_tables != next_has_tables {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.allowed_tables",
                detail: format!(
                    "cannot toggle allowed_tables presence for tool '{tool}' ({prev_has_tables} -> {next_has_tables})"
                ),
            });
        }
        let prev_ignore_created = prev
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.ignore_created_at_horizon);
        let next_ignore_created = next
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.ignore_created_at_horizon);
        if !prev_ignore_created && next_ignore_created {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.ignore_created_at_horizon",
                detail: format!(
                    "cannot enable ignore_created_at_horizon for tool '{tool}' after lease issuance"
                ),
            });
        }

        if let Some(prev_rule) = prev.tools.tool_rules.get(tool) {
            let Some(next_rule) = next.tools.tool_rules.get(tool) else {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules",
                    detail: format!("cannot remove ToolRule for active tool '{tool}'"),
                });
            };
            if prev_rule.kind != next_rule.kind {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.kind",
                    detail: format!(
                        "cannot change kind for tool '{tool}' from {:?} to {:?}",
                        prev_rule.kind, next_rule.kind
                    ),
                });
            }
            if let Some(pm) = prev_rule.max_calls {
                match next_rule.max_calls {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_calls",
                            detail: format!("cannot lift max_calls ceiling for tool '{tool}'"),
                        })
                    }
                    Some(nm) if nm > pm => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_calls",
                            detail: format!("for tool '{tool}': {nm} > {pm}"),
                        })
                    }
                    _ => {}
                }
            }
            if let (Some(pt), Some(nt)) = (&prev_rule.allowed_tables, &next_rule.allowed_tables) {
                let prev_lower: BTreeSet<String> =
                    pt.iter().map(|t| t.to_ascii_lowercase()).collect();
                if nt
                    .iter()
                    .any(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.allowed_tables",
                        detail: format!(
                            "next.allowed_tables for tool '{tool}' is not a subset of prev"
                        ),
                    });
                }
            }
            if let Some(pf) = &prev_rule.allowed_fields {
                match &next_rule.allowed_fields {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_fields",
                            detail: format!(
                                "cannot remove allowed_fields allowlist for tool '{tool}'"
                            ),
                        })
                    }
                    Some(nf) if !nf.is_subset(pf) => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_fields",
                            detail: format!(
                                "next.allowed_fields for tool '{tool}' is not a subset of prev"
                            ),
                        })
                    }
                    _ => {}
                }
            }
            if !prev_rule.denied_fields.is_subset(&next_rule.denied_fields) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.denied_fields",
                    detail: format!("cannot remove denied_fields for tool '{tool}'"),
                });
            }
            if let Some(pa) = &prev_rule.allowed_args {
                match &next_rule.allowed_args {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_args",
                            detail: format!(
                                "cannot remove allowed_args allowlist for tool '{tool}'"
                            ),
                        })
                    }
                    Some(na) if !na.is_subset(pa) => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_args",
                            detail: format!(
                                "next.allowed_args for tool '{tool}' is not a subset of prev"
                            ),
                        })
                    }
                    _ => {}
                }
            }
            if !prev_rule.required_args.is_subset(&next_rule.required_args) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.required_args",
                    detail: format!("cannot remove required_args for tool '{tool}'"),
                });
            }
            if let Some(pm) = prev_rule.max_records {
                match next_rule.max_records {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_records",
                            detail: format!("cannot lift max_records ceiling for tool '{tool}'"),
                        })
                    }
                    Some(nm) if nm > pm => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_records",
                            detail: format!("for tool '{tool}': {nm} > {pm}"),
                        })
                    }
                    _ => {}
                }
            }
            if let Some(pd) = prev_rule.max_lookback_days {
                match next_rule.max_lookback_days {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_lookback_days",
                            detail: format!(
                                "cannot lift max_lookback_days ceiling for tool '{tool}'"
                            ),
                        })
                    }
                    Some(nd) if nd > pd => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_lookback_days",
                            detail: format!("for tool '{tool}': {nd} > {pd}"),
                        })
                    }
                    _ => {}
                }
            }
            let prev_eff_rm = prev_rule.response_mode.unwrap_or(prev.data.response_mode);
            let next_eff_rm = next_rule.response_mode.unwrap_or(next.data.response_mode);
            if response_mode_strictness(next_eff_rm) < response_mode_strictness(prev_eff_rm) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.response_mode",
                    detail: format!(
                        "cannot weaken response_mode for tool '{tool}' from {:?} to {:?}",
                        prev_eff_rm, next_eff_rm
                    ),
                });
            }
            if prev_rule.arg_bindings != next_rule.arg_bindings {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.arg_bindings",
                    detail: format!("cannot mutate arg_bindings for tool '{tool}'"),
                });
            }
            for (arg_name, prev_avr) in &prev_rule.arg_value_rules {
                let Some(next_avr) = next_rule.arg_value_rules.get(arg_name) else {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.arg_value_rules",
                        detail: format!(
                            "cannot remove arg_value_rule '{arg_name}' for tool '{tool}'"
                        ),
                    });
                };
                if let Some(pv) = &prev_avr.allowed_values {
                    match &next_avr.allowed_values {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_values",
                                detail: format!(
                                    "cannot remove allowed_values on '{tool}.{arg_name}'"
                                ),
                            })
                        }
                        Some(nv) if !nv.is_subset(pv) => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_values",
                                detail: format!(
                                    "next.allowed_values on '{tool}.{arg_name}' is not a subset of prev"
                                ),
                            })
                        }
                        _ => {}
                    }
                }
                if let Some(pp) = &prev_avr.allowed_prefixes {
                    match &next_avr.allowed_prefixes {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_prefixes",
                                detail: format!(
                                    "cannot remove allowed_prefixes on '{tool}.{arg_name}'"
                                ),
                            })
                        }
                        Some(np)
                            if np
                                .iter()
                                .any(|n| !pp.iter().any(|p| n.starts_with(p.as_str()))) =>
                        {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_prefixes",
                                detail: format!(
                                    "next.allowed_prefixes on '{tool}.{arg_name}' is not contained in prev"
                                ),
                            })
                        }
                        _ => {}
                    }
                }
                if let Some(pl) = prev_avr.max_length {
                    match next_avr.max_length {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.max_length",
                                detail: format!("cannot lift max_length on '{tool}.{arg_name}'"),
                            })
                        }
                        Some(nl) if nl > pl => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.max_length",
                                detail: format!("on '{tool}.{arg_name}': {nl} > {pl}"),
                            })
                        }
                        _ => {}
                    }
                }
                if prev_avr.disallow_urls && !next_avr.disallow_urls {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.arg_value_rules.disallow_urls",
                        detail: format!("cannot disable disallow_urls on '{tool}.{arg_name}'"),
                    });
                }
            }
            if let Some(prev_pc) = &prev_rule.post_call {
                let Some(next_pc) = &next_rule.post_call else {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.post_call",
                        detail: format!("cannot remove post_call rule for tool '{tool}'"),
                    });
                };
                if !prev_pc.revoke_tools.is_subset(&next_pc.revoke_tools) {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.post_call.revoke_tools",
                        detail: format!("cannot remove revoke_tools for tool '{tool}'"),
                    });
                }
                if !prev_pc
                    .add_taint_labels
                    .is_subset(&next_pc.add_taint_labels)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.post_call.add_taint_labels",
                        detail: format!("cannot remove add_taint_labels for tool '{tool}'"),
                    });
                }
                if let Some(pt) = prev_pc.tighten_max_records {
                    match next_pc.tighten_max_records {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.post_call.tighten_max_records",
                                detail: format!(
                                    "cannot lift tighten_max_records for tool '{tool}'"
                                ),
                            })
                        }
                        Some(nt) if nt > pt => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.post_call.tighten_max_records",
                                detail: format!("for tool '{tool}': {nt} > {pt}"),
                            })
                        }
                        _ => {}
                    }
                }
            }
        } else if let Some(next_rule) = next.tools.tool_rules.get(tool) {
            // An unruled tool defaults to `ToolKind::Read`, `prev.data.response_mode`, and
            // `ArgBindings::default()`. Inserting a new `ToolRule` in a later hop may only
            // narrow bounds — never change tool kind, weaken response_mode, or alter arg_bindings.
            if next_rule.kind != ToolKind::Read {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.kind",
                    detail: format!(
                        "cannot insert ToolRule for unruled tool '{tool}' with non-Read kind {:?}",
                        next_rule.kind
                    ),
                });
            }
            let next_eff_rm = next_rule.response_mode.unwrap_or(next.data.response_mode);
            if response_mode_strictness(next_eff_rm)
                < response_mode_strictness(prev.data.response_mode)
            {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.response_mode",
                    detail: format!(
                        "cannot insert ToolRule for unruled tool '{tool}' weakening response_mode from {:?} to {:?}",
                        prev.data.response_mode, next_eff_rm
                    ),
                });
            }
            if next_rule.arg_bindings != ArgBindings::default() {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.arg_bindings",
                    detail: format!("cannot insert custom arg_bindings for unruled tool '{tool}'"),
                });
            }
        }
    }
    if !next
        .tools
        .allowed_mcp_methods
        .is_subset(&prev.tools.allowed_mcp_methods)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allowed_mcp_methods",
            detail: "next.allowed_mcp_methods is not a subset of prev.allowed_mcp_methods".into(),
        });
    }
    if !prev.tools.allow_resources_read && next.tools.allow_resources_read {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allow_resources_read",
            detail: "cannot enable allow_resources_read after lease issuance".into(),
        });
    }
    if !prev.tools.allow_server_sampling && next.tools.allow_server_sampling {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allow_server_sampling",
            detail: "cannot enable allow_server_sampling after lease issuance".into(),
        });
    }
    if !next
        .tools
        .allowed_server_notifications
        .is_subset(&prev.tools.allowed_server_notifications)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allowed_server_notifications",
            detail: "next.allowed_server_notifications is not a subset of prev.allowed_server_notifications".into(),
        });
    }
    if let Some(pp) = &prev.scope.allowed_prefixes {
        match &next.scope.allowed_prefixes {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_prefixes",
                    detail: "cannot lift allowed_prefixes ceiling".into(),
                })
            }
            Some(np) => {
                for p in np {
                    if check_normalized_resource_prefix(p, Some(pp)).is_err() {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "scope.allowed_prefixes",
                            detail: format!("prefix '{p}' is not contained under prev prefixes"),
                        });
                    }
                }
            }
        }
    }
    if let Some(pe) = &prev.scope.allowed_entities {
        match &next.scope.allowed_entities {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_entities",
                    detail: "cannot lift allowed_entities ceiling".into(),
                })
            }
            Some(ne) if !ne.is_subset(pe) => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_entities",
                    detail: "next.allowed_entities is not a subset of prev".into(),
                })
            }
            _ => {}
        }
    }
    if let Some(pt) = &prev.scope.allowed_tenants {
        match &next.scope.allowed_tenants {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_tenants",
                    detail: "cannot lift allowed_tenants ceiling".into(),
                })
            }
            Some(nt) if !nt.is_subset(pt) => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_tenants",
                    detail: "next.allowed_tenants is not a subset of prev".into(),
                })
            }
            _ => {}
        }
    }
    if prev.scope.closed_world_entities && !next.scope.closed_world_entities {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.closed_world_entities",
            detail: "cannot disable closed_world_entities after lease issuance".into(),
        });
    }
    if prev.scope.lock_entity_on_first_read && !next.scope.lock_entity_on_first_read {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.lock_entity_on_first_read",
            detail: "cannot disable lock_entity_on_first_read after lease issuance".into(),
        });
    }
    if prev.scope.require_explicit_scope_args && !next.scope.require_explicit_scope_args {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_explicit_scope_args",
            detail: "cannot disable require_explicit_scope_args after lease issuance".into(),
        });
    }
    if prev.scope.require_record_scope_keys && !next.scope.require_record_scope_keys {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_record_scope_keys",
            detail: "cannot disable require_record_scope_keys after lease issuance".into(),
        });
    }
    for &tool in &checked_rule_keys {
        if prev.scope.require_explicit_scope_args {
            if enforce_expects_entity(prev, tool) && !enforce_expects_entity(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_explicit_scope_args",
                    detail: format!(
                        "cannot drop explicit entity scope-key expectation for tool '{tool}'"
                    ),
                });
            }
            if enforce_expects_resource(prev, tool) && !enforce_expects_resource(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_explicit_scope_args",
                    detail: format!(
                        "cannot drop explicit resource scope-key expectation for tool '{tool}'"
                    ),
                });
            }
        }
        if prev.scope.require_record_scope_keys {
            if prune_expects_entity(prev, tool) && !prune_expects_entity(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    detail: format!(
                        "cannot drop record entity scope-key expectation for tool '{tool}'"
                    ),
                });
            }
            if prune_expects_tenant(prev, tool) && !prune_expects_tenant(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    detail: format!(
                        "cannot drop record tenant scope-key expectation for tool '{tool}'"
                    ),
                });
            }
            if prune_expects_resource(prev, tool) && !prune_expects_resource(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    detail: format!(
                        "cannot drop record resource scope-key expectation for tool '{tool}'"
                    ),
                });
            }
        }
    }
    if prev.scope.require_tenant_in_sql && !next.scope.require_tenant_in_sql {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_tenant_in_sql",
            detail: "cannot disable require_tenant_in_sql after lease issuance".into(),
        });
    }
    if prev.time.reference_time != next.time.reference_time {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.reference_time",
            detail: format!(
                "cannot mutate time.reference_time from {:?} to {:?}",
                prev.time.reference_time, next.time.reference_time
            ),
        });
    }
    if next.time.lease_ttl_secs > prev.time.lease_ttl_secs {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.lease_ttl_secs",
            detail: format!(
                "{} > {}",
                next.time.lease_ttl_secs, prev.time.lease_ttl_secs
            ),
        });
    }
    if let Some(pd) = prev.time.max_lookback_days {
        match next.time.max_lookback_days {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_lookback_days",
                    detail: "cannot lift max_lookback_days ceiling".into(),
                })
            }
            Some(nd) if nd > pd => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_lookback_days",
                    detail: format!("{nd} > {pd}"),
                })
            }
            _ => {}
        }
    }
    if let Some(prev_min) = prev.time.min_date {
        match next.time.min_date {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.min_date",
                    detail: "cannot remove min_date lower bound".into(),
                })
            }
            Some(next_min) if next_min < prev_min => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.min_date",
                    detail: format!("{next_min} < {prev_min}"),
                })
            }
            _ => {}
        }
    }
    if let Some(prev_max) = prev.time.max_date {
        match next.time.max_date {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_date",
                    detail: "cannot remove max_date upper bound".into(),
                })
            }
            Some(next_max) if next_max > prev_max => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_date",
                    detail: format!("{next_max} > {prev_max}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pg) = prev.remaining_global_calls {
        match next.remaining_global_calls {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.remaining_global_calls",
                    detail: "cannot lift remaining_global_calls budget".into(),
                })
            }
            Some(ng) if ng > pg => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.remaining_global_calls",
                    detail: format!("{ng} > {pg}"),
                })
            }
            _ => {}
        }
    }
    for (tool, &prev_rem) in &prev.remaining_tool_calls {
        match next.remaining_tool_calls.get(tool) {
            None => {
                if next.tools.allowed_tools.contains(tool) {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.remaining_tool_calls",
                        detail: format!("cannot lift remaining_tool_calls budget for '{tool}'"),
                    });
                }
            }
            Some(&next_rem) if next_rem > prev_rem => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.remaining_tool_calls",
                    detail: format!("for '{tool}': {next_rem} > {prev_rem}"),
                });
            }
            _ => {}
        }
    }
    if let Some(pr) = prev.remaining_cumulative_records {
        match next.remaining_cumulative_records {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_records",
                    detail: "cannot lift remaining_cumulative_records budget".into(),
                })
            }
            Some(nr) if nr > pr => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_records",
                    detail: format!("{nr} > {pr}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pb) = prev.remaining_cumulative_bytes {
        match next.remaining_cumulative_bytes {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_bytes",
                    detail: "cannot lift remaining_cumulative_bytes budget".into(),
                })
            }
            Some(nb) if nb > pb => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_bytes",
                    detail: format!("{nb} > {pb}"),
                })
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ScopeBounds, TimeBounds, ToolBounds};

    fn test_policy_with_fields(fields: &[&str]) -> PolicySpec {
        PolicySpec {
            version: "1".into(),
            policy_id: "r11_test".into(),
            description: None,
            data: DataBounds {
                allowed_fields: Some(fields.iter().map(|s| (*s).to_string()).collect()),
                ..DataBounds::default()
            },
            scope: ScopeBounds {
                allowed_tenants: Some(BTreeSet::from(["tenant_acme".to_string()])),
                allowed_entities: Some(BTreeSet::from(["acct_acme".to_string()])),
                allowed_prefixes: Some(BTreeSet::from(["/workspace/acme/billing".to_string()])),
                require_record_scope_keys: true,
                require_explicit_scope_args: false,
                ..ScopeBounds::default()
            },
            time: TimeBounds::default(),
            tools: ToolBounds {
                allowed_tools: BTreeSet::from(["fetch_records".to_string()]),
                allowed_mcp_methods: crate::policy::default_allowed_mcp_methods(),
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
        }
    }

    #[test]
    fn r11_cannot_drop_camelcase_or_kebab_record_scope_keys_via_allowed_fields() {
        let now = Timestamp::now();
        let exp = now + SignedDuration::from_secs(300);

        for (initial_fields, narrowed_fields, label) in [
            (
                &["id", "accountId"][..],
                &["id"][..],
                "camelCase entity key",
            ),
            (
                &["id", "customer-id"][..],
                &["id"][..],
                "kebab-case entity key",
            ),
            (&["id", "tenantId"][..], &["id"][..], "camelCase tenant key"),
            (&["id", "org-id"][..], &["id"][..], "kebab-case tenant key"),
            (
                &["id", "filePath"][..],
                &["id"][..],
                "camelCase resource key",
            ),
            (
                &["id", "file-path"][..],
                &["id"][..],
                "kebab-case resource key",
            ),
        ] {
            let prev = ActiveBounds::from_policy(&test_policy_with_fields(initial_fields));
            let next = ActiveBounds::from_policy(&test_policy_with_fields(narrowed_fields));
            let res = verify_monotonic_step(&prev, exp, &next, exp);
            assert!(
                matches!(
                    res,
                    Err(LeaseError::NonMonotonicWidening {
                        axis: "scope.require_record_scope_keys",
                        ..
                    })
                ),
                "dropping {label} must be rejected: got {res:?}"
            );
        }

        // Positive control: retaining an equivalent entity key while dropping another succeeds
        let prev_ok =
            ActiveBounds::from_policy(&test_policy_with_fields(&["id", "accountId", "account_id"]));
        let next_ok = ActiveBounds::from_policy(&test_policy_with_fields(&["id", "account_id"]));
        assert!(verify_monotonic_step(&prev_ok, exp, &next_ok, exp).is_ok());
    }

    #[test]
    fn a8_h3_closed_world_entities_cannot_drop_entity_fields_from_allowed_fields() {
        use crate::policy::ToolRule;

        let now = Timestamp::now();
        let exp = now + SignedDuration::from_secs(300);

        // 1. Global data.allowed_fields: allowed_entities = None, closed_world_entities = true
        //    must reject dropping entity keys under BOTH require_explicit_scope_args and
        //    require_record_scope_keys (and via LeaseChain::attenuate).
        for (req_explicit, req_record, expected_axis) in [
            (true, false, "scope.require_explicit_scope_args"),
            (false, true, "scope.require_record_scope_keys"),
            (true, true, "scope.require_explicit_scope_args"),
        ] {
            for entity_key in ["account_id", "entity_id", "customer_id"] {
                let mut prev_pol = test_policy_with_fields(&["id", entity_key]);
                prev_pol.scope.allowed_entities = None;
                prev_pol.scope.closed_world_entities = true;
                prev_pol.scope.require_explicit_scope_args = req_explicit;
                prev_pol.scope.require_record_scope_keys = req_record;

                let mut next_pol = prev_pol.clone();
                next_pol.data.allowed_fields = Some(BTreeSet::from(["id".to_string()]));

                let prev = ActiveBounds::from_policy(&prev_pol);
                let next = ActiveBounds::from_policy(&next_pol);
                let res = verify_monotonic_step(&prev, exp, &next, exp);
                assert!(
                    matches!(
                        res,
                        Err(LeaseError::NonMonotonicWidening { axis, .. }) if axis == expected_axis
                    ),
                    "closed_world_entities=true must reject dropping global '{entity_key}' (req_explicit={req_explicit}, req_record={req_record}): got {res:?}"
                );

                // Also verify LeaseChain::attenuate rejects dropping the entity field
                let mut chain = LeaseChain::new(&prev_pol, "traj_a8_h3_global".into(), now);
                let att_res = chain.attenuate(
                    AttenuationDelta {
                        allowed_fields: Some(BTreeSet::from(["id".to_string()])),
                        ..Default::default()
                    },
                    "drop_entity_field",
                    now,
                );
                assert!(
                    matches!(
                        att_res,
                        Err(LeaseError::NonMonotonicWidening { axis, .. }) if axis == expected_axis
                    ),
                    "LeaseChain::attenuate must reject dropping '{entity_key}' under closed_world_entities=true: got {att_res:?}"
                );
            }
        }

        // 2. Per-tool tool_rules[*].allowed_fields: allowed_entities = None, closed_world_entities = true
        //    must reject dropping entity fields via tool_rules[tool].allowed_fields (both when global
        //    allowed_fields is None and when inserting a narrowing ToolRule over global allowed_fields).
        let mut prev_tool_pol = test_policy_with_fields(&["id"]);
        prev_tool_pol.data.allowed_fields = None;
        prev_tool_pol.scope.allowed_entities = None;
        prev_tool_pol.scope.closed_world_entities = true;
        prev_tool_pol.scope.require_explicit_scope_args = true;
        prev_tool_pol.scope.require_record_scope_keys = true;
        prev_tool_pol.tools.tool_rules.insert(
            "fetch_records".into(),
            ToolRule {
                allowed_fields: Some(BTreeSet::from(["id".to_string(), "account_id".to_string()])),
                ..Default::default()
            },
        );

        let mut next_tool_pol = prev_tool_pol.clone();
        next_tool_pol
            .tools
            .tool_rules
            .get_mut("fetch_records")
            .unwrap()
            .allowed_fields = Some(BTreeSet::from(["id".to_string()]));
        let res_tool = verify_monotonic_step(
            &ActiveBounds::from_policy(&prev_tool_pol),
            exp,
            &ActiveBounds::from_policy(&next_tool_pol),
            exp,
        );
        assert!(
            matches!(
                res_tool,
                Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_explicit_scope_args",
                    ..
                })
            ),
            "dropping account_id via tool_rules[*].allowed_fields must be rejected: got {res_tool:?}"
        );

        // Also test camelCase entity key in tool_rules[*].allowed_fields (checked by prune_expects_entity)
        let mut prev_camel_pol = prev_tool_pol.clone();
        prev_camel_pol.scope.require_explicit_scope_args = false;
        prev_camel_pol
            .tools
            .tool_rules
            .get_mut("fetch_records")
            .unwrap()
            .allowed_fields = Some(BTreeSet::from(["id".to_string(), "accountId".to_string()]));
        let mut next_camel_pol = prev_camel_pol.clone();
        next_camel_pol
            .tools
            .tool_rules
            .get_mut("fetch_records")
            .unwrap()
            .allowed_fields = Some(BTreeSet::from(["id".to_string()]));
        let res_camel = verify_monotonic_step(
            &ActiveBounds::from_policy(&prev_camel_pol),
            exp,
            &ActiveBounds::from_policy(&next_camel_pol),
            exp,
        );
        assert!(
            matches!(
                res_camel,
                Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    ..
                })
            ),
            "dropping camelCase accountId via tool_rules[*].allowed_fields must be rejected: got {res_camel:?}"
        );

        // Inserting a ToolRule whose allowed_fields drops a globally allowed entity field must also fail
        let mut prev_unruled = test_policy_with_fields(&["id", "account_id"]);
        prev_unruled.scope.allowed_entities = None;
        prev_unruled.scope.closed_world_entities = true;
        prev_unruled.scope.require_explicit_scope_args = true;
        prev_unruled.scope.require_record_scope_keys = true;
        let mut next_inserted_rule = prev_unruled.clone();
        next_inserted_rule.tools.tool_rules.insert(
            "fetch_records".into(),
            ToolRule {
                allowed_fields: Some(BTreeSet::from(["id".to_string()])),
                ..Default::default()
            },
        );
        let res_inserted = verify_monotonic_step(
            &ActiveBounds::from_policy(&prev_unruled),
            exp,
            &ActiveBounds::from_policy(&next_inserted_rule),
            exp,
        );
        assert!(
            matches!(
                res_inserted,
                Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_explicit_scope_args",
                    ..
                })
            ),
            "inserting ToolRule dropping global account_id under closed_world_entities=true must be rejected: got {res_inserted:?}"
        );

        // 3. Positive controls:
        //    (a) retaining account_id while dropping a non-entity field succeeds
        let mut prev_retain = prev_unruled.clone();
        prev_retain.data.allowed_fields = Some(BTreeSet::from([
            "id".to_string(),
            "account_id".to_string(),
            "total".to_string(),
        ]));
        let mut next_retain = prev_retain.clone();
        next_retain.data.allowed_fields =
            Some(BTreeSet::from(["id".to_string(), "account_id".to_string()]));
        assert!(verify_monotonic_step(
            &ActiveBounds::from_policy(&prev_retain),
            exp,
            &ActiveBounds::from_policy(&next_retain),
            exp,
        )
        .is_ok());

        //    (b) when BOTH allowed_entities = None AND closed_world_entities = false, dropping account_id succeeds
        let mut prev_open = prev_unruled;
        prev_open.scope.closed_world_entities = false;
        let mut next_open = prev_open.clone();
        next_open.data.allowed_fields = Some(BTreeSet::from(["id".to_string()]));
        assert!(verify_monotonic_step(
            &ActiveBounds::from_policy(&prev_open),
            exp,
            &ActiveBounds::from_policy(&next_open),
            exp,
        )
        .is_ok());
    }

    #[test]
    fn p0_keygen_refuses_symlinks_and_existing_files() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Existing regular private key file must not be clobbered
        let existing_priv = dir.path().join("existing.key");
        let fresh_pub = dir.path().join("existing.pub");
        fs::write(&existing_priv, b"ORIGINAL_PRIV_SENTINEL").unwrap();
        let err_priv = generate_keypair_files(&existing_priv, Some(&fresh_pub))
            .expect_err("keygen must refuse to overwrite an existing private key file");
        assert!(
            err_priv.to_string().contains("refusing to overwrite")
                || err_priv.to_string().contains("failed to create"),
            "unexpected error: {err_priv}"
        );
        assert_eq!(fs::read(&existing_priv).unwrap(), b"ORIGINAL_PRIV_SENTINEL");
        assert!(!fresh_pub.exists(), "must not create pub key on failure");

        // 2. Existing regular public key file must not be clobbered or leave an orphan private key
        let fresh_priv = dir.path().join("orphan.key");
        let existing_pub = dir.path().join("existing_only.pub");
        fs::write(&existing_pub, b"ORIGINAL_PUB_SENTINEL").unwrap();
        assert!(generate_keypair_files(&fresh_priv, Some(&existing_pub)).is_err());
        assert_eq!(fs::read(&existing_pub).unwrap(), b"ORIGINAL_PUB_SENTINEL");
        assert!(
            !fresh_priv.exists(),
            "must not leave orphan private key when pub_path already exists"
        );

        // 3. Unix symlinks (live target + dangling) at either path must be refused without touching targets
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let victim = dir.path().join("victim.txt");
            fs::write(&victim, b"DO_NOT_CLOBBER").unwrap();

            let priv_link = dir.path().join("priv_link.key");
            let priv_link_pub = dir.path().join("priv_link.pub");
            symlink(&victim, &priv_link).unwrap();
            assert!(
                generate_keypair_files(&priv_link, Some(&priv_link_pub)).is_err(),
                "keygen must refuse symlink at private_path"
            );
            assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_CLOBBER");
            assert!(!priv_link_pub.exists());

            let pub_link_priv = dir.path().join("pub_link.key");
            let pub_link = dir.path().join("pub_link.pub");
            symlink(&victim, &pub_link).unwrap();
            assert!(
                generate_keypair_files(&pub_link_priv, Some(&pub_link)).is_err(),
                "keygen must refuse symlink at pub_path"
            );
            assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_CLOBBER");
            assert!(!pub_link_priv.exists());

            // Dangling symlink must also be refused
            let missing_target = dir.path().join("never_created.txt");
            let dangling_priv = dir.path().join("dangling.key");
            symlink(&missing_target, &dangling_priv).unwrap();
            assert!(
                generate_keypair_files(&dangling_priv, None).is_err(),
                "keygen must refuse dangling symlink"
            );
            assert!(!missing_target.exists());
        }
    }

    #[test]
    fn p2_prepared_lease_rejects_stale_and_cross_chain_commits() {
        let now: Timestamp = "2026-11-27T12:00:00Z".parse().unwrap();
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
        let policy = PolicySpec::from_path(&policy_path).unwrap();

        let mut chain_a = LeaseChain::new(&policy, "traj_prepared_a".into(), now);
        let mut chain_b = LeaseChain::new(&policy, "traj_prepared_b".into(), now);

        // 1. Stale prepared hop: prepare -> attenuate -> commit_prepared(stale) must fail
        let stale_hop = chain_a
            .prepare_attenuate(
                AttenuationDelta {
                    debit_bytes: 16,
                    ..Default::default()
                },
                "stale_debit",
                now,
            )
            .unwrap();
        assert_eq!(stale_hop.hop_index(), 1);
        assert_eq!(chain_a.hops().len(), 1);

        chain_a
            .attenuate(
                AttenuationDelta {
                    debit_bytes: 32,
                    ..Default::default()
                },
                "intervening_debit",
                now,
            )
            .unwrap();
        assert_eq!(chain_a.hops().len(), 2);

        let stale_err = chain_a
            .commit_prepared(stale_hop.clone())
            .expect_err("stale PreparedLease must be rejected");
        assert!(
            matches!(stale_err, LeaseError::ParentHashMismatch { .. }),
            "expected ParentHashMismatch for stale hop, got: {stale_err:?}"
        );
        assert_eq!(chain_a.hops().len(), 2);

        // 2. Cross-chain prepared hop: prepared on chain_a cannot commit onto chain_b
        let fresh_a = chain_a
            .prepare_attenuate(
                AttenuationDelta {
                    debit_bytes: 8,
                    ..Default::default()
                },
                "cross_chain_debit",
                now,
            )
            .unwrap();
        let cross_err = chain_b
            .commit_prepared(fresh_a)
            .expect_err("PreparedLease from chain_a must be rejected on chain_b");
        assert!(
            matches!(cross_err, LeaseError::ParentHashMismatch { .. }),
            "expected ParentHashMismatch for cross-chain hop, got: {cross_err:?}"
        );
        assert_eq!(chain_b.hops().len(), 1);

        // 3. Valid prepared hop commits cleanly and preserves full chain verification
        let valid_b = chain_b
            .prepare_attenuate(
                AttenuationDelta {
                    debit_bytes: 24,
                    ..Default::default()
                },
                "valid_prepared_debit",
                now,
            )
            .unwrap();
        chain_b.commit_prepared(valid_b).unwrap();
        assert_eq!(chain_b.hops().len(), 2);
        verify_lease_chain(chain_b.hops(), &chain_b.verifying_key())
            .expect("committed PreparedLease chain must verify");
    }
}
