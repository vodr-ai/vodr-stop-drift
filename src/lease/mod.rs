#[cfg(test)]
mod tests;
mod token;
mod verify;

pub use token::*;
pub use verify::*;

use crate::policy::{
    check_normalized_resource_prefix, AllowedJoin, DataBounds, PolicySpec, ScopeBounds,
    SqlJoinType, TimeBounds, ToolBounds, MAX_LEASE_TTL_SECS, MAX_LOOKBACK_DAYS,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;
use verify::{
    assert_allowed_joins_subset, is_valid_join_column_name, is_valid_join_table_name,
    normalize_join_key,
};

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
    #[error("invalid lease token: {0}")]
    InvalidToken(String),
    #[error("invalid operator step-up approval: {0}")]
    InvalidStepUp(String),
}

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn parse_verifying_key_hex(raw: &str) -> Result<(VerifyingKey, String), LeaseError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LeaseError::KeyFormat(
            "Ed25519 verifying key must be exactly 32 bytes (64 hex chars)".into(),
        ));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| LeaseError::KeyFormat(format!("invalid Ed25519 verifying key hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        LeaseError::KeyFormat(
            "Ed25519 verifying key must be exactly 32 bytes (64 hex chars)".into(),
        )
    })?;
    let vk = VerifyingKey::from_bytes(&arr)
        .map_err(|e| LeaseError::KeyFormat(format!("invalid Ed25519 verifying key point: {e}")))?;
    Ok((vk, hex::encode(arr)))
}

fn clone_signing_key(signing_key: &SigningKey) -> SigningKey {
    let mut bytes = signing_key.to_bytes();
    let cloned = SigningKey::from_bytes(&bytes);
    zeroize_bytes(&mut bytes);
    cloned
}

#[cfg(any(windows, test))]
fn is_valid_windows_sid(sid: &str) -> bool {
    if sid == "S-1-3-4" {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    if rest.is_empty() || sid.len() > 128 {
        return false;
    }
    let mut parts = rest.split('-');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

#[cfg(any(windows, test))]
fn parse_whoami_csv_sid(stdout: &str) -> Option<String> {
    let line = stdout.lines().find(|l| !l.trim().is_empty())?.trim();
    // `whoami /user /fo csv /nh` emits `"DOMAIN\User","S-1-5-21-..."` (comma-separated quoted fields).
    let (_, raw_sid) = line.rsplit_once(',')?;
    let trimmed = raw_sid.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    if is_valid_windows_sid(unquoted) {
        Some(unquoted.to_string())
    } else {
        None
    }
}

#[cfg(any(windows, test))]
fn normalize_windows_icacls_path(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('/', "\\");
    if normalized.starts_with('-') {
        format!(".\\{normalized}")
    } else {
        normalized
    }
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

    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    zeroize_bytes(&mut seed);
    let mut secret_bytes = signing_key.to_bytes();
    let mut secret_hex = hex::encode(secret_bytes);
    zeroize_bytes(&mut secret_bytes);
    let verifying_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let write_res: Result<(), LeaseError> = (|| {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut priv_opts = fs::OpenOptions::new();
        priv_opts.write(true).create_new(true);
        #[cfg(unix)]
        priv_opts.mode(0o600);

        let priv_res: Result<(), LeaseError> = (|| {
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
                    LeaseError::Io(format!(
                        "failed to set 0600 permissions on {}: {e}",
                        private_path.display()
                    ))
                })?;
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                let link_meta = fs::symlink_metadata(private_path).map_err(|e| {
                    LeaseError::Io(format!(
                        "failed to inspect private key metadata {}: {e}",
                        private_path.display()
                    ))
                })?;
                let handle_meta = priv_file.metadata().map_err(|e| {
                    LeaseError::Io(format!(
                        "failed to inspect private key handle metadata {}: {e}",
                        private_path.display()
                    ))
                })?;
                if link_meta.file_type().is_symlink()
                    || (link_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || (handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(LeaseError::Io(format!(
                        "refusing to tighten ACL on symlink or reparse point: {}",
                        private_path.display()
                    )));
                }
                let system_root = std::env::var_os("SystemRoot").ok_or_else(|| {
                    LeaseError::Io(
                        "SystemRoot environment variable is unset; refusing to execute unqualified icacls/whoami"
                            .into(),
                    )
                })?;
                let system_root_path = PathBuf::from(&system_root);
                if system_root.is_empty() || !system_root_path.is_absolute() {
                    return Err(LeaseError::Io(format!(
                        "SystemRoot '{}' is empty or non-absolute; refusing to execute icacls/whoami",
                        system_root_path.display()
                    )));
                }
                let system32 = system_root_path.join("System32");
                let whoami_exe = system32.join("whoami.exe");
                let icacls_exe = system32.join("icacls.exe");

                let whoami_out = std::process::Command::new(&whoami_exe)
                    .args(["/user", "/fo", "csv", "/nh"])
                    .output()
                    .map_err(|e| {
                        LeaseError::Io(format!(
                            "failed to execute {} to resolve current user SID: {e}",
                            whoami_exe.display()
                        ))
                    })?;
                if !whoami_out.status.success() {
                    return Err(LeaseError::Io(format!(
                        "{} failed to resolve current user SID (exit status: {})",
                        whoami_exe.display(),
                        whoami_out.status
                    )));
                }
                let whoami_stdout = String::from_utf8_lossy(&whoami_out.stdout);
                let sid = parse_whoami_csv_sid(&whoami_stdout).ok_or_else(|| {
                    LeaseError::Io(
                        "failed to parse a valid Windows user SID (S-1-...) from whoami.exe output"
                            .into(),
                    )
                })?;
                let grant_arg = format!("*{sid}:(F)");
                let icacls_target = normalize_windows_icacls_path(private_path);
                let icacls_out = std::process::Command::new(&icacls_exe)
                    .arg(&icacls_target)
                    .arg("/inheritance:r")
                    .arg("/grant:r")
                    .arg(&grant_arg)
                    .output()
                    .map_err(|e| {
                        LeaseError::Io(format!(
                            "failed to execute {} to harden private key {}: {e}",
                            icacls_exe.display(),
                            private_path.display()
                        ))
                    })?;
                if !icacls_out.status.success() {
                    return Err(LeaseError::Io(format!(
                        "{} failed to harden private key {} (exit status: {})",
                        icacls_exe.display(),
                        private_path.display(),
                        icacls_out.status
                    )));
                }
            }
            priv_file.write_all(secret_hex.as_bytes()).map_err(|e| {
                LeaseError::Io(format!(
                    "failed to write private key {}: {e}",
                    private_path.display()
                ))
            })?;
            Ok(())
        })();
        if let Err(err) = priv_res {
            // `priv_file` is already dropped before unlinking so Windows never fails cleanup on open handles.
            let _ = fs::remove_file(private_path);
            return Err(err);
        }

        let pub_res: Result<(), LeaseError> = (|| {
            let mut pub_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&pub_path)
                .map_err(|e| {
                    LeaseError::Io(format!(
                        "failed to create new public key {}: {e}",
                        pub_path.display()
                    ))
                })?;
            pub_file.write_all(verifying_hex.as_bytes()).map_err(|e| {
                LeaseError::Io(format!(
                    "failed to write public key {}: {e}",
                    pub_path.display()
                ))
            })?;
            Ok(())
        })();
        if let Err(err) = pub_res {
            // Both `priv_file` and `pub_file` are dropped before cleanup.
            let _ = fs::remove_file(private_path);
            let _ = fs::remove_file(&pub_path);
            return Err(err);
        }
        Ok(())
    })();

    // SAFETY: `secret_hex` contains ASCII hex bytes and is dropped immediately after wiping.
    unsafe {
        zeroize_bytes(secret_hex.as_bytes_mut());
    }
    write_res?;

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
    let mut seed: [u8; 32] = bytes.try_into().map_err(|_| {
        LeaseError::KeyFormat("Ed25519 signing key must be exactly 32 bytes (64 hex chars)".into())
    })?;
    let sk = SigningKey::from_bytes(&seed);
    zeroize_bytes(&mut seed);
    Ok(sk)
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

fn is_false(b: &bool) -> bool {
    !*b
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
    /// Monotonic SQL aggregate/window lock: set to `true` when root lease has
    /// `allowed_tenants = Some`, `require_tenant_in_sql = false`, and `allowed_entities = None`.
    /// Remains `true` forever across attenuation/step-up hops so populating `allowed_entities`
    /// (e.g. via `lock_entity_on_first_read` or a sublease proposal) can never unlock
    /// cross-tenant SQL aggregates or non-bare entity expressions that were blocked at root.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unscoped_tenant_sql_locked: bool,
}

impl ActiveBounds {
    pub fn from_policy(policy: &PolicySpec) -> Self {
        let mut remaining_tool_calls = BTreeMap::new();
        for (tool, rule) in &policy.tools.tool_rules {
            if let Some(max) = rule.max_calls {
                remaining_tool_calls.insert(tool.clone(), max);
            }
        }
        let unscoped_tenant_sql_locked = policy.scope.allowed_tenants.is_some()
            && !policy.scope.require_tenant_in_sql
            && policy.scope.allowed_entities.is_none();
        Self {
            data: policy.data.clone(),
            scope: policy.scope.clone(),
            time: policy.time.clone(),
            tools: policy.tools.clone(),
            remaining_global_calls: policy.tools.max_calls,
            remaining_tool_calls,
            remaining_cumulative_records: policy.data.max_cumulative_records,
            remaining_cumulative_bytes: policy.data.max_cumulative_bytes,
            unscoped_tenant_sql_locked,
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
                let mut out = Vec::new();
                for l in local {
                    if !tables_ok(l) {
                        continue;
                    }
                    let (l_lt, l_lc, l_rt, l_rc) = normalize_join_key(l);
                    let mut allowed_types = BTreeSet::new();
                    for g in global {
                        let (g_lt, g_lc, g_rt, g_rc) = normalize_join_key(g);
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
}

/// Strictly narrowing modification to an active capability lease.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttenuationDelta {
    pub allowed_fields: Option<BTreeSet<String>>,
    pub add_denied_fields: BTreeSet<String>,
    #[serde(default)]
    pub allowed_tables: Option<BTreeSet<String>>,
    #[serde(default)]
    pub allowed_joins: Option<Vec<AllowedJoin>>,
    pub max_records: Option<usize>,
    #[serde(default)]
    pub max_cumulative_records: Option<usize>,
    #[serde(default)]
    pub max_cumulative_bytes: Option<usize>,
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

impl AttenuationDelta {
    pub fn is_empty(&self) -> bool {
        self.allowed_fields.is_none()
            && self.add_denied_fields.is_empty()
            && self.allowed_tables.is_none()
            && self.allowed_joins.is_none()
            && self.max_records.is_none()
            && self.max_cumulative_records.is_none()
            && self.max_cumulative_bytes.is_none()
            && self.allowed_tools.is_none()
            && self.revoke_tools.is_empty()
            && self.allowed_tenants.is_none()
            && self.allowed_entities.is_none()
            && self.allowed_prefixes.is_none()
            && self.max_lookback_days.is_none()
            && self.min_date.is_none()
            && self.max_date.is_none()
            && self.expires_at.is_none()
            && self.decrement_tool_call.is_none()
            && self.debit_records == 0
            && self.debit_bytes == 0
    }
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

/// Validate and compute the strictly narrowed `(ActiveBounds, Timestamp)` resulting from
/// applying `delta` onto `(prev_bounds, prev_expires_at)` at `now`, preserving monotonic
/// invariants (`unscoped_tenant_sql_locked`, FSM transition closure, and `verify_monotonic_step`).
pub(crate) fn validate_attenuation_on_bounds(
    prev_bounds: &ActiveBounds,
    prev_expires_at: Timestamp,
    delta: &AttenuationDelta,
    now: Timestamp,
) -> Result<(ActiveBounds, Timestamp), LeaseError> {
    let mut next_bounds = prev_bounds.clone();
    let mut next_expires_at = prev_expires_at;

    // Data: allowed_fields (subset only)
    if let Some(req_fields) = &delta.allowed_fields {
        if let Some(prev_fields) = &next_bounds.data.allowed_fields {
            if !req_fields.is_subset(prev_fields) {
                let extras: Vec<_> = req_fields.difference(prev_fields).cloned().collect();
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.allowed_fields",
                    detail: format!("cannot add fields outside active lease: {extras:?}"),
                });
            }
        }
        next_bounds.data.allowed_fields = Some(req_fields.clone());
    }

    // Data: denied_fields (union only)
    next_bounds
        .data
        .denied_fields
        .extend(delta.add_denied_fields.iter().cloned());

    // Data: allowed_tables (subset only, case-insensitive)
    if let Some(req_tables) = &delta.allowed_tables {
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
        next_bounds.data.allowed_tables = Some(req_tables.clone());
    }

    // Data: allowed_joins (strict subset of normalized edges & join_types)
    if let Some(req_joins) = &delta.allowed_joins {
        assert_allowed_joins_subset(
            &next_bounds.data.allowed_joins,
            req_joins,
            "data.allowed_joins",
        )?;
        for rule in next_bounds.tools.tool_rules.values_mut() {
            if let Some(local_joins) = rule.allowed_joins.as_mut() {
                if req_joins.is_empty() {
                    // Preserve `Some(vec![])` so the tool explicitly forbids all joins
                    // rather than falling back to `None` inheritance.
                    local_joins.clear();
                } else if !local_joins.is_empty() {
                    let mut narrowed_rule_joins = Vec::new();
                    for edge in local_joins.iter() {
                        let (e_lt, e_lc, e_rt, e_rc) = normalize_join_key(edge);
                        let mut intersected_types = BTreeSet::new();
                        for parent in req_joins {
                            let (p_lt, p_lc, p_rt, p_rc) = normalize_join_key(parent);
                            if e_lt == p_lt && e_lc == p_lc && e_rt == p_rt && e_rc == p_rc {
                                intersected_types.extend(
                                    edge.join_types.intersection(&parent.join_types).copied(),
                                );
                            } else if e_lt == p_rt
                                && e_lc == p_rc
                                && e_rt == p_lt
                                && e_rc == p_lc
                                && edge.join_types.contains(&SqlJoinType::Inner)
                                && parent.join_types.contains(&SqlJoinType::Inner)
                            {
                                intersected_types.insert(SqlJoinType::Inner);
                            }
                        }
                        if !intersected_types.is_empty() {
                            narrowed_rule_joins.push(AllowedJoin {
                                left_table: edge.left_table.clone(),
                                left_column: edge.left_column.clone(),
                                right_table: edge.right_table.clone(),
                                right_column: edge.right_column.clone(),
                                join_types: intersected_types,
                            });
                        }
                    }
                    *local_joins = narrowed_rule_joins;
                }
            }
        }
        next_bounds.data.allowed_joins = req_joins.clone();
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

    // Data: max_cumulative_records (<= only; clamps remaining_cumulative_records downward too)
    if let Some(req_cum_rec) = delta.max_cumulative_records {
        if let Some(prev_cum_rec) = next_bounds.data.max_cumulative_records {
            if req_cum_rec > prev_cum_rec {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_records",
                    detail: format!(
                        "cannot raise max_cumulative_records from {prev_cum_rec} to {req_cum_rec}"
                    ),
                });
            }
        }
        next_bounds.data.max_cumulative_records = Some(req_cum_rec);
        next_bounds.remaining_cumulative_records = Some(
            next_bounds
                .remaining_cumulative_records
                .map_or(req_cum_rec, |rem| rem.min(req_cum_rec)),
        );
    }

    // Data: max_cumulative_bytes (<= only; clamps remaining_cumulative_bytes downward too)
    if let Some(req_cum_bytes) = delta.max_cumulative_bytes {
        if let Some(prev_cum_bytes) = next_bounds.data.max_cumulative_bytes {
            if req_cum_bytes > prev_cum_bytes {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_bytes",
                    detail: format!(
                        "cannot raise max_cumulative_bytes from {prev_cum_bytes} to {req_cum_bytes}"
                    ),
                });
            }
        }
        next_bounds.data.max_cumulative_bytes = Some(req_cum_bytes);
        next_bounds.remaining_cumulative_bytes = Some(
            next_bounds
                .remaining_cumulative_bytes
                .map_or(req_cum_bytes, |rem| rem.min(req_cum_bytes)),
        );
    }

    // Tools: allowed_tools (subset only)
    if let Some(req_tools) = &delta.allowed_tools {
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
        next_bounds.tools.allowed_tools = req_tools.clone();
    }
    for revoked in &delta.revoke_tools {
        next_bounds.tools.allowed_tools.remove(revoked);
    }

    // Scope: allowed_tenants (subset only)
    if let Some(req_tenants) = &delta.allowed_tenants {
        if let Some(prev_tenants) = &next_bounds.scope.allowed_tenants {
            if !req_tenants.is_subset(prev_tenants) {
                let extras: Vec<_> = req_tenants.difference(prev_tenants).cloned().collect();
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_tenants",
                    detail: format!("cannot add tenants: {extras:?}"),
                });
            }
        }
        next_bounds.scope.allowed_tenants = Some(req_tenants.clone());
    }

    // Scope: allowed_entities (subset only)
    if let Some(req_entities) = &delta.allowed_entities {
        if let Some(prev_entities) = &next_bounds.scope.allowed_entities {
            if !req_entities.is_subset(prev_entities) {
                let extras: Vec<_> = req_entities.difference(prev_entities).cloned().collect();
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_entities",
                    detail: format!("cannot add entities: {extras:?}"),
                });
            }
        }
        next_bounds.scope.allowed_entities = Some(req_entities.clone());
    }

    // Scope: allowed_prefixes (each new prefix must refine an existing prefix at segment boundaries;
    // store canonical normalized prefixes so percent-encoded inputs cannot break subsequent matches)
    if let Some(req_prefixes) = &delta.allowed_prefixes {
        let mut normalized_prefixes = BTreeSet::new();
        if let Some(prev_prefixes) = &next_bounds.scope.allowed_prefixes {
            for rp in req_prefixes {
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
            for rp in req_prefixes {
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
                    detail: format!("cannot move min_date earlier from {prev_min} to {req_min}"),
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
                detail: format!("cannot extend lease expiry from {next_expires_at} to {req_exp}"),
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

    // Preserve monotonic unscoped-tenant SQL aggregate/window lock across hops
    if prev_bounds.unscoped_tenant_sql_locked
        || (prev_bounds.scope.allowed_tenants.is_some()
            && !prev_bounds.scope.require_tenant_in_sql
            && prev_bounds.scope.allowed_entities.is_none())
        || (next_bounds.scope.allowed_tenants.is_some()
            && !next_bounds.scope.require_tenant_in_sql
            && next_bounds.scope.allowed_entities.is_none())
    {
        next_bounds.unscoped_tenant_sql_locked = true;
    }

    // Double-check monotonic invariant structurally before accepting narrowed bounds
    verify_monotonic_step(prev_bounds, prev_expires_at, &next_bounds, next_expires_at)?;

    if now > next_expires_at {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "lease.issued_at",
            detail: format!(
                "cannot attenuate lease after expiry: issued_at {now} > expires_at {next_expires_at}"
            ),
        });
    }

    Ok((next_bounds, next_expires_at))
}

pub struct LeaseChain {
    signing_key: SigningKey,
    key_mode: KeyMode,
    hops: Vec<CapabilityLease>,
}

impl LeaseChain {
    pub fn new(policy: &PolicySpec, trajectory_id: String, now: Timestamp) -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let signing_key = SigningKey::from_bytes(&seed);
        zeroize_bytes(&mut seed);
        Self::new_with_signing_key(policy, trajectory_id, now, signing_key, KeyMode::Ephemeral)
    }

    pub fn new_from_verified_token(
        base_policy: &PolicySpec,
        token: &LeaseToken,
        trusted_pubkey_hex: &str,
        signing_key: SigningKey,
        key_mode: KeyMode,
        trajectory_id: String,
        now: Timestamp,
    ) -> Result<Self, LeaseError> {
        let verified_root = verify_lease_token(token, base_policy, trusted_pubkey_hex, now)?;
        let effective_ttl_secs = base_policy
            .time
            .lease_ttl_secs
            .min(verified_root.bounds.time.lease_ttl_secs)
            .min(MAX_LEASE_TTL_SECS) as i64;
        let base_ttl_expires_at = now
            .checked_add(SignedDuration::from_secs(effective_ttl_secs))
            .unwrap_or(now);
        let expires_at = verified_root
            .expires_at
            .min(token.expires_at)
            .min(base_ttl_expires_at);
        if now > expires_at {
            return Err(LeaseError::InvalidToken(format!(
                "lease token '{}' expired at {expires_at} (now={now})",
                token.token_id
            )));
        }
        let mut root = CapabilityLease {
            lease_id: format!("lease_{}", Uuid::new_v4().simple()),
            trajectory_id,
            policy_hash: base_policy.policy_hash(),
            hop_index: 0,
            parent_hash: "GENESIS".to_string(),
            issued_at: now,
            expires_at,
            reason: format!("verified_lease_token:{}", token.token_id),
            bounds: verified_root.bounds,
            lease_hash: String::new(),
            signature_hex: String::new(),
        };
        root.lease_hash = root.compute_hash();
        let sig = signing_key.sign(root.lease_hash.as_bytes());
        root.signature_hex = hex::encode(sig.to_bytes());
        Ok(Self {
            signing_key,
            key_mode,
            hops: vec![root],
        })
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
        let reason_str = reason.into();
        if reason_str.starts_with("operator_step_up:") {
            return Err(LeaseError::InvalidStepUp(
                "reason prefix 'operator_step_up:' is reserved for operator-signed step-up hops"
                    .into(),
            ));
        }
        // Clamp issued_at against backward NTP wall-clock steps and reject post-expiry attenuation
        let issued_at = now.max(prev.issued_at);
        let (next_bounds, next_expires_at) =
            validate_attenuation_on_bounds(&prev.bounds, prev.expires_at, &delta, issued_at)?;

        let mut next = CapabilityLease {
            lease_id: format!("lease_{}", Uuid::new_v4().simple()),
            trajectory_id: prev.trajectory_id.clone(),
            policy_hash: prev.policy_hash.clone(),
            hop_index: prev.hop_index + 1,
            parent_hash: prev.lease_hash.clone(),
            issued_at,
            expires_at: next_expires_at,
            reason: reason_str,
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

    /// Compute and sign an operator-authorized step-up child hop WITHOUT mutating `self.hops` yet.
    ///
    /// Strictly requires `KeyMode::OperatorPinned`, a matching `trusted_pubkey_hex`, and a valid
    /// Ed25519-signed [`StepUpApproval`] bound to the active trajectory and parent lease hash.
    /// Applies ONLY `grant.add_global_calls` and `grant.extend_ttl_secs` (capped at
    /// `root.issued_at + MAX_LEASE_TTL_SECS`); all other bounds remain strictly identical.
    pub fn prepare_operator_step_up(
        &self,
        approval: &StepUpApproval,
        trusted_pubkey_hex: &str,
        now: Timestamp,
    ) -> Result<PreparedLease, LeaseError> {
        if self.key_mode != KeyMode::OperatorPinned {
            return Err(LeaseError::InvalidStepUp(format!(
                "operator step-up requires KeyMode::OperatorPinned (found {:?})",
                self.key_mode
            )));
        }
        let (_, normalized_trusted_hex) = parse_verifying_key_hex(trusted_pubkey_hex)?;
        let chain_vk_hex = self.verifying_key_hex();
        if !chain_vk_hex.eq_ignore_ascii_case(&normalized_trusted_hex) {
            return Err(LeaseError::InvalidStepUp(format!(
                "trusted operator key '{}' does not match lease chain verifying key '{}'",
                normalized_trusted_hex, chain_vk_hex
            )));
        }

        let active = self.active();
        let root = &self.hops[0];
        verify_step_up_approval(
            approval,
            &active.trajectory_id,
            &active.lease_hash,
            &normalized_trusted_hex,
            now,
        )?;

        let issued_at = now.max(active.issued_at);
        if issued_at > approval.valid_until {
            return Err(LeaseError::InvalidStepUp(format!(
                "step-up approval '{}' expired before monotonic hop timestamp ({issued_at} > {})",
                approval.approval_id, approval.valid_until
            )));
        }

        let mut next_bounds = active.bounds.clone();
        if approval.grant.add_global_calls > 0 {
            if let Some(rem) = next_bounds.remaining_global_calls.as_mut() {
                *rem = rem.saturating_add(approval.grant.add_global_calls);
            }
        }

        let max_allowed_expiry = root
            .issued_at
            .checked_add(SignedDuration::from_secs(MAX_LEASE_TTL_SECS as i64))
            .unwrap_or(root.issued_at);
        let next_expires_at = if approval.grant.extend_ttl_secs > 0 {
            active
                .expires_at
                .checked_add(SignedDuration::from_secs(
                    approval.grant.extend_ttl_secs as i64,
                ))
                .unwrap_or(max_allowed_expiry)
                .min(max_allowed_expiry)
        } else {
            active.expires_at
        };

        if issued_at > next_expires_at {
            return Err(LeaseError::InvalidStepUp(format!(
                "step-up hop issued_at {issued_at} exceeds resulting expires_at {next_expires_at}"
            )));
        }

        let mut next = CapabilityLease {
            lease_id: format!("lease_{}", Uuid::new_v4().simple()),
            trajectory_id: active.trajectory_id.clone(),
            policy_hash: active.policy_hash.clone(),
            hop_index: active.hop_index + 1,
            parent_hash: active.lease_hash.clone(),
            issued_at,
            expires_at: next_expires_at,
            reason: format!("operator_step_up:{}", approval.approval_id),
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

        if let Some(proposed_joins) = proposal.allowed_joins {
            let mut valid_joins = Vec::new();
            let mut rejected_edges = Vec::new();
            for edge in &proposed_joins {
                let mut matched_types = BTreeSet::new();
                if is_valid_join_table_name(&edge.left_table)
                    && is_valid_join_column_name(&edge.left_column)
                    && is_valid_join_table_name(&edge.right_table)
                    && is_valid_join_column_name(&edge.right_column)
                {
                    let (e_lt, e_lc, e_rt, e_rc) = normalize_join_key(edge);
                    for parent in &cur.data.allowed_joins {
                        let (p_lt, p_lc, p_rt, p_rc) = normalize_join_key(parent);
                        if e_lt == p_lt && e_lc == p_lc && e_rt == p_rt && e_rc == p_rc {
                            matched_types
                                .extend(edge.join_types.intersection(&parent.join_types).copied());
                        } else if e_lt == p_rt
                            && e_lc == p_rc
                            && e_rt == p_lt
                            && e_rc == p_lc
                            && edge.join_types.contains(&SqlJoinType::Inner)
                            && parent.join_types.contains(&SqlJoinType::Inner)
                        {
                            matched_types.insert(SqlJoinType::Inner);
                        }
                    }
                }
                if matched_types != edge.join_types || edge.join_types.is_empty() {
                    rejected_edges.push(format!(
                        "{}.{} = {}.{} ({:?})",
                        edge.left_table,
                        edge.left_column,
                        edge.right_table,
                        edge.right_column,
                        edge.join_types
                    ));
                }
                if !matched_types.is_empty() {
                    valid_joins.push(AllowedJoin {
                        left_table: edge.left_table.clone(),
                        left_column: edge.left_column.clone(),
                        right_table: edge.right_table.clone(),
                        right_column: edge.right_column.clone(),
                        join_types: matched_types,
                    });
                }
            }
            if !rejected_edges.is_empty() {
                rejected.push(format!(
                    "data.allowed_joins widening ignored: {rejected_edges:?}"
                ));
            }
            if proposed_joins.is_empty() || !valid_joins.is_empty() {
                safe.allowed_joins = Some(valid_joins);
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

        if let Some(max_cum_rec) = proposal.max_cumulative_records {
            match cur.data.max_cumulative_records {
                Some(prev) if max_cum_rec > prev => rejected.push(format!(
                    "data.max_cumulative_records widening ignored: {max_cum_rec} > {prev}"
                )),
                _ => safe.max_cumulative_records = Some(max_cum_rec),
            }
        }

        if let Some(max_cum_bytes) = proposal.max_cumulative_bytes {
            match cur.data.max_cumulative_bytes {
                Some(prev) if max_cum_bytes > prev => rejected.push(format!(
                    "data.max_cumulative_bytes widening ignored: {max_cum_bytes} > {prev}"
                )),
                _ => safe.max_cumulative_bytes = Some(max_cum_bytes),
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
