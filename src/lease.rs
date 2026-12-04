use crate::policy::{
    check_normalized_resource_prefix, AllowedJoin, ArgBindings, DataBounds, PolicySpec,
    ResponseMode, ScopeBounds, SqlDialect, SqlJoinType, TimeBounds, ToolBounds, ToolKind,
    MAX_LEASE_TTL_SECS, MAX_LOOKBACK_DAYS,
};
use crate::sql_ast::{table_has_any_col_in_allowed, DATE_COLS, ENTITY_COLS, TENANT_COLS};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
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

pub const LEASE_TOKEN_DOMAIN_PREFIX: &str = "lease-proxy:lease-token:v1:";
pub const LEASE_TOKEN_WIRE_PREFIX: &str = "vlp1.";
pub const MAX_LEASE_TOKEN_BYTES: usize = 256 * 1024;

pub const STEP_UP_DOMAIN_PREFIX: &str = "lease-proxy:step-up:v1:";
pub const MAX_STEP_UP_CALLS_GRANT: u32 = 1000;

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

fn normalize_join_key(edge: &AllowedJoin) -> (String, String, String, String) {
    (
        edge.left_table.to_ascii_lowercase(),
        edge.left_column.to_ascii_lowercase(),
        edge.right_table.to_ascii_lowercase(),
        edge.right_column.to_ascii_lowercase(),
    )
}

fn is_valid_join_table_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && raw.split('.').all(|seg| !seg.is_empty())
}

fn is_valid_join_column_name(raw: &str) -> bool {
    !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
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

fn assert_allowed_joins_subset(
    parent_joins: &[AllowedJoin],
    child_joins: &[AllowedJoin],
    axis: &'static str,
) -> Result<(), LeaseError> {
    for child in child_joins {
        if !is_valid_join_table_name(&child.left_table)
            || !is_valid_join_column_name(&child.left_column)
            || !is_valid_join_table_name(&child.right_table)
            || !is_valid_join_column_name(&child.right_column)
            || child.join_types.is_empty()
        {
            return Err(LeaseError::NonMonotonicWidening {
                axis,
                detail: format!(
                    "malformed allowed_joins edge '{}.{} = {}.{}' ({:?})",
                    child.left_table,
                    child.left_column,
                    child.right_table,
                    child.right_column,
                    child.join_types
                ),
            });
        }
        let (c_lt, c_lc, c_rt, c_rc) = normalize_join_key(child);
        for &jt in &child.join_types {
            let covered = parent_joins.iter().any(|parent| {
                if !parent.join_types.contains(&jt) {
                    return false;
                }
                let (p_lt, p_lc, p_rt, p_rc) = normalize_join_key(parent);
                let forward = p_lt == c_lt && p_lc == c_lc && p_rt == c_rt && p_rc == c_rc;
                let reverse = jt == SqlJoinType::Inner
                    && p_lt == c_rt
                    && p_lc == c_rc
                    && p_rt == c_lt
                    && p_rc == c_lc;
                forward || reverse
            });
            if !covered {
                return Err(LeaseError::NonMonotonicWidening {
                    axis,
                    detail: format!(
                        "join edge '{}.{} = {}.{}' ({:?}) is not permitted by parent allowed_joins",
                        child.left_table,
                        child.left_column,
                        child.right_table,
                        child.right_column,
                        child.join_types
                    ),
                });
            }
        }
    }
    Ok(())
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

        // Data: allowed_joins (strict subset of normalized edges & join_types)
        if let Some(req_joins) = delta.allowed_joins {
            assert_allowed_joins_subset(
                &next_bounds.data.allowed_joins,
                &req_joins,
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
                            for parent in &req_joins {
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
            next_bounds.data.allowed_joins = req_joins;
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

        // Preserve monotonic unscoped-tenant SQL aggregate/window lock across hops
        if prev.bounds.unscoped_tenant_sql_locked
            || (prev.bounds.scope.allowed_tenants.is_some()
                && !prev.bounds.scope.require_tenant_in_sql
                && prev.bounds.scope.allowed_entities.is_none())
            || (next_bounds.scope.allowed_tenants.is_some()
                && !next_bounds.scope.require_tenant_in_sql
                && next_bounds.scope.allowed_entities.is_none())
        {
            next_bounds.unscoped_tenant_sql_locked = true;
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

pub fn verify_lease_chain(
    hops: &[CapabilityLease],
    verifying_key: &VerifyingKey,
) -> Result<(), LeaseError> {
    verify_lease_chain_with_step_ups(hops, verifying_key, &[], None).map(|_| ())
}

pub fn verify_lease_chain_with_step_ups(
    hops: &[CapabilityLease],
    verifying_key: &VerifyingKey,
    step_up_approvals: &[StepUpApproval],
    trusted_pubkey_hex: Option<&str>,
) -> Result<usize, LeaseError> {
    if hops.is_empty() {
        return Err(LeaseError::EmptyChain);
    }

    let root = &hops[0];
    let max_allowed_expiry = root
        .issued_at
        .checked_add(SignedDuration::from_secs(MAX_LEASE_TTL_SECS as i64))
        .unwrap_or(root.issued_at);
    if root.expires_at > max_allowed_expiry {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.expires_at",
            detail: format!(
                "root lease expires_at {} exceeds MAX_LEASE_TTL_SECS ceiling {max_allowed_expiry}",
                root.expires_at
            ),
        });
    }
    let mut used_approvals = vec![false; step_up_approvals.len()];
    let mut step_ups_verified: usize = 0;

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

            if let Some(approval_id) = hop.reason.strip_prefix("operator_step_up:") {
                let Some(trusted_pk) = trusted_pubkey_hex else {
                    return Err(LeaseError::InvalidStepUp(format!(
                        "hop {} claims operator_step_up '{}' without a trusted operator verifying key",
                        hop.hop_index, approval_id
                    )));
                };
                let (_, normalized_trusted_hex) = parse_verifying_key_hex(trusted_pk)?;
                let chain_vk_hex = hex::encode(verifying_key.to_bytes());
                if !chain_vk_hex.eq_ignore_ascii_case(&normalized_trusted_hex) {
                    return Err(LeaseError::InvalidStepUp(format!(
                        "hop {} lease chain key '{chain_vk_hex}' does not match trusted operator key '{normalized_trusted_hex}'",
                        hop.hop_index
                    )));
                }
                let Some(a_idx) = step_up_approvals.iter().enumerate().position(|(i, a)| {
                    !used_approvals[i]
                        && a.approval_id == approval_id
                        && a.parent_lease_hash == prev.lease_hash
                }) else {
                    return Err(LeaseError::InvalidStepUp(format!(
                        "hop {} references operator_step_up '{}' with no matching unused StepUpApproval for parent {}",
                        hop.hop_index, approval_id, prev.lease_hash
                    )));
                };
                let approval = &step_up_approvals[a_idx];
                verify_step_up_approval(
                    approval,
                    &root.trajectory_id,
                    &prev.lease_hash,
                    &normalized_trusted_hex,
                    hop.issued_at,
                )?;

                let mut expected_bounds = prev.bounds.clone();
                if approval.grant.add_global_calls > 0 {
                    if let Some(rem) = expected_bounds.remaining_global_calls.as_mut() {
                        *rem = rem.saturating_add(approval.grant.add_global_calls);
                    }
                }
                if hop.bounds != expected_bounds {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "operator_step_up.bounds",
                        detail: format!(
                            "hop {} bounds diverge from approved step-up grant '{}'",
                            hop.hop_index, approval.approval_id
                        ),
                    });
                }

                let max_step_exp = prev
                    .expires_at
                    .checked_add(SignedDuration::from_secs(
                        approval.grant.extend_ttl_secs as i64,
                    ))
                    .unwrap_or(max_allowed_expiry)
                    .min(max_allowed_expiry);
                if hop.expires_at < prev.expires_at || hop.expires_at > max_step_exp {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "operator_step_up.expires_at",
                        detail: format!(
                            "hop {} expires_at {} outside approved step-up range [{}, {}]",
                            hop.hop_index, hop.expires_at, prev.expires_at, max_step_exp
                        ),
                    });
                }

                used_approvals[a_idx] = true;
                step_ups_verified += 1;
            } else {
                assert_monotonic_narrowing(
                    &prev.bounds,
                    prev.expires_at,
                    &hop.bounds,
                    hop.expires_at,
                )?;
            }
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

    if let Some((idx, orphan)) = step_up_approvals
        .iter()
        .enumerate()
        .find(|(i, _)| !used_approvals[*i])
    {
        return Err(LeaseError::InvalidStepUp(format!(
            "unused/orphan StepUpApproval[{idx}] '{}' has no matching step-up hop in lease chain",
            orphan.approval_id
        )));
    }

    Ok(step_ups_verified)
}

/// Alias for [`verify_monotonic_step`] asserting strict monotonic narrowing across all axes.
pub fn assert_monotonic_narrowing(
    prev: &ActiveBounds,
    prev_exp: Timestamp,
    next: &ActiveBounds,
    next_exp: Timestamp,
) -> Result<(), LeaseError> {
    verify_monotonic_step(prev, prev_exp, next, next_exp)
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
    rule.is_some_and(|r| {
        r.arg_bindings.sql_arg.is_some() || r.allowed_tables.is_some() || r.allowed_joins.is_some()
    }) || tool.to_ascii_lowercase().contains("sql")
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
            af.iter().any(|f| {
                let bare = f.rsplit('.').next().unwrap_or(f);
                PRUNE_ENTITY_ID_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
            })
        })
}

fn prune_expects_tenant(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_tenants.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.tenant_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter().any(|f| {
                let bare = f.rsplit('.').next().unwrap_or(f);
                PRUNE_TENANT_ID_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
            })
        })
}

fn prune_expects_resource(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_prefixes.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.resource_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter().any(|f| {
                let bare = f.rsplit('.').next().unwrap_or(f);
                PRUNE_RESOURCE_PATH_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
            })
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
    assert_allowed_joins_subset(
        &prev.data.allowed_joins,
        &next.data.allowed_joins,
        "data.allowed_joins",
    )?;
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
            match (&prev_rule.allowed_joins, &next_rule.allowed_joins) {
                (Some(_), None) => {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.allowed_joins",
                        detail: format!(
                            "cannot remove explicit allowed_joins allowlist for tool '{tool}'"
                        ),
                    });
                }
                (Some(prev_local), Some(next_local)) => {
                    assert_allowed_joins_subset(
                        prev_local,
                        next_local,
                        "tools.tool_rules.allowed_joins",
                    )?;
                }
                (None, Some(next_local)) => {
                    assert_allowed_joins_subset(
                        &prev.effective_allowed_joins(tool),
                        next_local,
                        "tools.tool_rules.allowed_joins",
                    )?;
                }
                (None, None) => {}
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
            if let Some(ref next_local) = next_rule.allowed_joins {
                assert_allowed_joins_subset(
                    &prev.effective_allowed_joins(tool),
                    next_local,
                    "tools.tool_rules.allowed_joins",
                )?;
            }
        }
        assert_allowed_joins_subset(
            &prev.effective_allowed_joins(tool),
            &next.effective_allowed_joins(tool),
            "data.allowed_joins",
        )?;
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
        let prev_is_sql = is_policy_sql_tool(prev, tool);
        let next_is_sql = is_policy_sql_tool(next, tool);
        if prev_is_sql != next_is_sql {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules",
                detail: format!(
                    "cannot reclassify SQL status for tool '{tool}' ({prev_is_sql} -> {next_is_sql})"
                ),
            });
        }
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

        // [R4 P0-2] Postgres/Generic multi-table JOINs fail closed when `allowed_fields = None`
        // (`sql_join_requires_allowed_fields`). Introducing `allowed_fields: None -> Some(...)`
        // while `allowed_joins` remain non-empty would unlock JOINs that were blocked at parent!
        let effective_dialect = prev
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.sql_dialect)
            .unwrap_or(prev.data.sql_dialect);
        let prev_eff_af = prev.effective_allowed_fields(tool);
        let next_eff_af = next.effective_allowed_fields(tool);
        if matches!(
            effective_dialect,
            SqlDialect::Postgres | SqlDialect::Generic
        ) && !prev.effective_allowed_joins(tool).is_empty()
            && prev_eff_af.is_none()
            && next_eff_af.is_some()
            && !next.effective_allowed_joins(tool).is_empty()
        {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "data.allowed_fields",
                detail: format!(
                    "cannot unlock Postgres/Generic JOINs for tool '{tool}' by introducing allowed_fields while allowed_joins remain non-empty"
                ),
            });
        }

        // [R4 P0-1 & P1-4, R5 P0/P1] Prevent non-monotonic activation of SQL WHERE/ON fallback
        // column exemptions (`!table_has_any_col_in_allowed(...)`) via allowed_fields narrowing,
        // denied_fields growth (including table-qualified denies & quoted allowed_tables), or
        // 1-hop bound introduction (`None -> Some`) for DATE_COLS, ENTITY_COLS, and TENANT_COLS.
        if let (Some(pf), Some(nf)) = (&prev_eff_af, &next_eff_af) {
            let normalize_table_scope = |raw: &str| -> String {
                raw.split('.')
                    .map(|p| {
                        p.trim()
                            .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                            .to_ascii_lowercase()
                    })
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join(".")
            };
            let insert_table_and_bare = |scopes: &mut BTreeSet<String>, raw: &str| {
                let norm = normalize_table_scope(raw);
                if !norm.is_empty() {
                    if let Some((_, bare)) = norm.rsplit_once('.') {
                        if !bare.is_empty() {
                            scopes.insert(bare.to_string());
                        }
                    }
                    scopes.insert(norm);
                }
            };

            let prev_denied = prev.effective_denied_fields(tool);
            let next_denied = next.effective_denied_fields(tool);
            let next_allowed_tables = next.effective_allowed_tables(tool);
            let mut table_scopes: BTreeSet<String> = BTreeSet::new();
            if let Some(ref next_tables) = next_allowed_tables {
                // Only tables still queryable under `next` can ever enter SQL AST evaluation,
                // and `field_denied_for_table` already matches bare-table denies against
                // schema-qualified names. Do NOT synthesize `""` or bare suffixes here so
                // valid table- or schema-qualified policies can cleanly attenuate scope/time.
                let mut bare_next_tables: BTreeSet<String> = BTreeSet::new();
                for t in next_tables {
                    let norm = normalize_table_scope(t);
                    if !norm.is_empty() {
                        if !norm.contains('.') {
                            bare_next_tables.insert(norm.clone());
                        }
                        table_scopes.insert(norm);
                    }
                }
                // Also include any schema-qualified prefix from `pf`/`prev_denied`/`next_denied`
                // whose bare table name matches a bare entry in `next_tables`.
                if !bare_next_tables.is_empty() {
                    for f in pf
                        .iter()
                        .chain(prev_denied.iter())
                        .chain(next_denied.iter())
                    {
                        if let Some((tbl, _)) = f.rsplit_once('.') {
                            let norm = normalize_table_scope(tbl);
                            if let Some((_, bare)) = norm.rsplit_once('.') {
                                if bare_next_tables.contains(bare) {
                                    table_scopes.insert(norm);
                                }
                            }
                        }
                    }
                }
            } else {
                table_scopes.insert(String::new());
                for edge in prev.effective_allowed_joins(tool) {
                    insert_table_and_bare(&mut table_scopes, &edge.left_table);
                    insert_table_and_bare(&mut table_scopes, &edge.right_table);
                }
                for f in pf
                    .iter()
                    .chain(prev_denied.iter())
                    .chain(next_denied.iter())
                {
                    if let Some((tbl, _)) = f.rsplit_once('.') {
                        insert_table_and_bare(&mut table_scopes, tbl);
                    }
                }
            }

            let prev_has_time_bounds = prev.effective_max_lookback_days(tool).is_some()
                || prev.time.min_date.is_some()
                || prev.time.max_date.is_some();
            let next_has_time_bounds = next.effective_max_lookback_days(tool).is_some()
                || next.time.min_date.is_some()
                || next.time.max_date.is_some();
            let prev_date_col = prev
                .tools
                .tool_rules
                .get(tool)
                .and_then(|r| r.date_column.as_deref());
            let prev_date_col_none = prev_date_col.is_none();
            let check_date = (prev_has_time_bounds || next_has_time_bounds) && prev_date_col_none;
            let check_entity = prev.scope.allowed_entities.is_some()
                || next.scope.allowed_entities.is_some()
                || prev.scope.closed_world_entities
                || next.scope.closed_world_entities;
            let check_tenant =
                prev.scope.allowed_tenants.is_some() || next.scope.allowed_tenants.is_some();

            let time_newly_activated = !prev_has_time_bounds && next_has_time_bounds;
            let entity_newly_activated = prev.scope.allowed_entities.is_none()
                && (next.scope.allowed_entities.is_some()
                    || (!prev.scope.closed_world_entities && next.scope.closed_world_entities));
            let tenant_where_newly_activated = prev.scope.allowed_tenants.is_none()
                && next.scope.allowed_tenants.is_some()
                && (next.scope.require_tenant_in_sql
                    || !next.effective_allowed_joins(tool).is_empty());

            // [R5 P1-1] Check table-qualified `date_column = "table.col"` directly outside
            // `table_scopes` so it is enforced even when `allowed_tables = None`, when its
            // table prefix never appeared in `allowed_fields`/`denied_fields`, or when
            // `prev_date_col` and `next_allowed_tables` differ by schema qualification.
            let prev_date_col_qualified = prev_date_col.and_then(|dc| {
                let (req_tbl, col) = dc.rsplit_once('.')?;
                let req_tbl_norm = normalize_table_scope(req_tbl);
                (!req_tbl_norm.is_empty() && !col.is_empty()).then_some((req_tbl_norm, col))
            });
            if time_newly_activated {
                if let Some((ref req_tbl_norm, col)) = prev_date_col_qualified {
                    let req_bare = req_tbl_norm
                        .rsplit_once('.')
                        .map_or(req_tbl_norm.as_str(), |(_, b)| b);
                    let mut target_tables: Vec<String> = Vec::new();
                    if let Some(ref next_tables) = next_allowed_tables {
                        for t in next_tables {
                            let t_norm = normalize_table_scope(t);
                            if t_norm.is_empty() {
                                continue;
                            }
                            let t_bare =
                                t_norm.rsplit_once('.').map_or(t_norm.as_str(), |(_, b)| b);
                            if t_norm == *req_tbl_norm
                                || t_bare == req_tbl_norm.as_str()
                                || t_norm.as_str() == req_bare
                            {
                                target_tables.push(t_norm);
                            }
                        }
                    } else {
                        target_tables.push(req_tbl_norm.clone());
                    }
                    for target_t in &target_tables {
                        if !table_has_any_col_in_allowed(
                            Some(target_t.as_str()),
                            &[col],
                            pf,
                            &prev_denied,
                        ) {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "time.max_lookback_days",
                                detail: format!(
                                    "cannot introduce time bounds for tool '{tool}' (qualified date_column '{target_t}.{col}') when that column was not allowed at parent (would activate hidden-column WHERE oracle)"
                                ),
                            });
                        }
                    }
                }
            }

            let prev_date_col_is_qualified = prev_date_col_qualified.is_some();
            for t in &table_scopes {
                let t_opt = if t.is_empty() { None } else { Some(t.as_str()) };
                let scope_label = if t.is_empty() { "<flat>" } else { t.as_str() };
                if check_date
                    && table_has_any_col_in_allowed(t_opt, DATE_COLS, pf, &prev_denied)
                    && !table_has_any_col_in_allowed(t_opt, DATE_COLS, nf, &next_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_fields",
                        detail: format!(
                            "cannot remove/deny all allowed DATE_COLS for tool '{tool}' (table scope '{scope_label}') when date_column is None and time bounds are active"
                        ),
                    });
                }
                if time_newly_activated && !prev_date_col_is_qualified {
                    let prev_permits_date = match prev_date_col {
                        Some(dc) => table_has_any_col_in_allowed(t_opt, &[dc], pf, &prev_denied),
                        None => table_has_any_col_in_allowed(t_opt, DATE_COLS, pf, &prev_denied),
                    };
                    if !prev_permits_date {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "time.max_lookback_days",
                            detail: format!(
                                "cannot introduce time bounds for tool '{tool}' (table scope '{scope_label}') when no non-denied date column was allowed at parent (would activate hidden-column WHERE oracle)"
                            ),
                        });
                    }
                }
                if check_entity
                    && table_has_any_col_in_allowed(t_opt, ENTITY_COLS, pf, &prev_denied)
                    && !table_has_any_col_in_allowed(t_opt, ENTITY_COLS, nf, &next_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_fields",
                        detail: format!(
                            "cannot remove/deny all allowed ENTITY_COLS for tool '{tool}' (table scope '{scope_label}') while entity scoping is active"
                        ),
                    });
                }
                if entity_newly_activated
                    && !table_has_any_col_in_allowed(t_opt, ENTITY_COLS, pf, &prev_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "scope.allowed_entities",
                        detail: format!(
                            "cannot introduce allowed_entities for tool '{tool}' (table scope '{scope_label}') when no non-denied ENTITY_COLS column was allowed at parent (would activate hidden-column WHERE oracle)"
                        ),
                    });
                }
                if check_tenant
                    && table_has_any_col_in_allowed(t_opt, TENANT_COLS, pf, &prev_denied)
                    && !table_has_any_col_in_allowed(t_opt, TENANT_COLS, nf, &next_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_fields",
                        detail: format!(
                            "cannot remove/deny all allowed TENANT_COLS for tool '{tool}' (table scope '{scope_label}') while tenant scoping is active"
                        ),
                    });
                }
                if tenant_where_newly_activated
                    && !table_has_any_col_in_allowed(t_opt, TENANT_COLS, pf, &prev_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "scope.allowed_tenants",
                        detail: format!(
                            "cannot introduce allowed_tenants for tool '{tool}' (table scope '{scope_label}') when no non-denied TENANT_COLS column was allowed at parent (would activate hidden-column WHERE oracle)"
                        ),
                    });
                }
            }
        }
    }
    if prev.scope.require_tenant_in_sql && !next.scope.require_tenant_in_sql {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_tenant_in_sql",
            detail: "cannot disable require_tenant_in_sql after lease issuance".into(),
        });
    }
    if prev.scope.allowed_tenants.is_some()
        && !prev.scope.require_tenant_in_sql
        && next.scope.require_tenant_in_sql
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_tenant_in_sql",
            detail: "cannot flip require_tenant_in_sql false -> true after lease issuance when allowed_tenants is active (would lift cross-tenant SQL window/aggregate blocks)".into(),
        });
    }
    let must_lock_unscoped_tenant_sql = prev.unscoped_tenant_sql_locked
        || (prev.scope.allowed_tenants.is_some()
            && !prev.scope.require_tenant_in_sql
            && prev.scope.allowed_entities.is_none())
        || (next.scope.allowed_tenants.is_some()
            && !next.scope.require_tenant_in_sql
            && next.scope.allowed_entities.is_none());
    if must_lock_unscoped_tenant_sql && !next.unscoped_tenant_sql_locked {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.unscoped_tenant_sql_locked",
            detail: "cannot clear or omit unscoped_tenant_sql_locked when allowed_tenants is active without entity/SQL-tenant scoping".into(),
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

    #[test]
    fn wave2_allowed_joins_monotonic_narrowing_and_widening_rejection() {
        use crate::policy::ToolRule;

        let now: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
        let exp = now + SignedDuration::from_secs(300);

        let edge_inv_acct_both = AllowedJoin {
            left_table: "invoices".into(),
            left_column: "account_id".into(),
            right_table: "accounts".into(),
            right_column: "id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
        };
        let edge_inv_acct_inner = AllowedJoin {
            left_table: "INVOICES".into(),
            left_column: "ACCOUNT_ID".into(),
            right_table: "ACCOUNTS".into(),
            right_column: "ID".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };
        let edge_inv_line_inner = AllowedJoin {
            left_table: "invoices".into(),
            left_column: "id".into(),
            right_table: "line_items".into(),
            right_column: "invoice_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };
        let edge_unapproved = AllowedJoin {
            left_table: "invoices".into(),
            left_column: "created_by".into(),
            right_table: "users".into(),
            right_column: "id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };

        let mut policy = test_policy_with_fields(&["id", "account_id"]);
        policy.data.allowed_tables = Some(BTreeSet::from([
            "invoices".into(),
            "accounts".into(),
            "line_items".into(),
            "users".into(),
        ]));
        policy.data.allowed_joins = vec![edge_inv_acct_both.clone(), edge_inv_line_inner.clone()];
        policy.tools.allowed_tools.insert("query_sql".into());
        policy.tools.tool_rules.insert(
            "query_sql".into(),
            ToolRule {
                allowed_joins: Some(vec![edge_inv_acct_both.clone()]),
                ..Default::default()
            },
        );
        policy.tools.allowed_tools.insert("forbid_joins_sql".into());
        policy.tools.tool_rules.insert(
            "forbid_joins_sql".into(),
            ToolRule {
                allowed_joins: Some(Vec::new()),
                ..Default::default()
            },
        );
        policy
            .validate()
            .expect("base policy with joins must validate");

        // ActiveBounds::from_policy copies global and tool_rules allowed_joins cleanly.
        let mut chain = LeaseChain::new_deterministic(&policy, "traj_joins".into(), now, [3u8; 32]);
        assert_eq!(chain.active().bounds.data.allowed_joins.len(), 2);
        assert_eq!(
            chain
                .active()
                .bounds
                .effective_allowed_joins("query_sql")
                .len(),
            1
        );
        // Explicit `Some(vec![])` MUST forbid ALL joins and never inherit global `data.allowed_joins`!
        assert!(
            chain
                .active()
                .bounds
                .effective_allowed_joins("forbid_joins_sql")
                .is_empty(),
            "Some(vec![]) must explicitly forbid all joins instead of inheriting global joins"
        );

        // 1. Valid narrowing: drop second edge and restrict {Inner, Left} -> {Inner} (case-insensitive)
        chain
            .attenuate(
                AttenuationDelta {
                    allowed_joins: Some(vec![edge_inv_acct_inner.clone()]),
                    ..Default::default()
                },
                "narrow_joins_to_inner",
                now,
            )
            .expect("strictly narrowing allowed_joins must succeed");
        assert_eq!(chain.active().bounds.data.allowed_joins.len(), 1);
        assert_eq!(
            chain.active().bounds.tools.tool_rules["query_sql"]
                .allowed_joins
                .as_ref()
                .unwrap()[0]
                .join_types,
            BTreeSet::from([SqlJoinType::Inner])
        );
        assert_eq!(
            chain.active().bounds.tools.tool_rules["forbid_joins_sql"].allowed_joins,
            Some(Vec::new()),
            "Some(vec![]) must remain Some(vec![]) across global narrowing"
        );

        // 1b. Leading/trailing whitespace in allowed_joins identifiers MUST be rejected fail-closed!
        let ws_edge = AllowedJoin {
            left_table: " invoices ".into(),
            left_column: "account_id".into(),
            right_table: "accounts".into(),
            right_column: "id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };
        let err_ws = chain
            .attenuate(
                AttenuationDelta {
                    allowed_joins: Some(vec![ws_edge]),
                    ..Default::default()
                },
                "whitespace_join_edge",
                now,
            )
            .expect_err("whitespace-padded join table/column names must be rejected");
        assert!(matches!(
            err_ws,
            LeaseError::NonMonotonicWidening {
                axis: "data.allowed_joins",
                ..
            }
        ));

        // 2. Widening join_types back to {Inner, Left} MUST FAIL
        let err_type = chain
            .attenuate(
                AttenuationDelta {
                    allowed_joins: Some(vec![edge_inv_acct_both.clone()]),
                    ..Default::default()
                },
                "widen_join_types",
                now,
            )
            .expect_err("re-enabling LEFT join must be rejected");
        assert!(matches!(
            err_type,
            LeaseError::NonMonotonicWidening {
                axis: "data.allowed_joins",
                ..
            }
        ));

        // 3. Adding an unapproved edge MUST FAIL
        let err_edge = chain
            .attenuate(
                AttenuationDelta {
                    allowed_joins: Some(vec![edge_inv_acct_inner.clone(), edge_unapproved.clone()]),
                    ..Default::default()
                },
                "widen_join_edge",
                now,
            )
            .expect_err("adding unapproved join edge must be rejected");
        assert!(matches!(
            err_edge,
            LeaseError::NonMonotonicWidening {
                axis: "data.allowed_joins",
                ..
            }
        ));

        // 4. Untrusted sublease proposal intersects allowed_joins downward and logs rejected widenings
        let report = chain
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    allowed_joins: Some(vec![edge_inv_acct_both.clone(), edge_unapproved.clone()]),
                    ..Default::default()
                },
                now,
            )
            .expect("untrusted sublease proposal must intersect safely");
        assert!(report.applied);
        assert!(!report.rejected_widening_clauses.is_empty());
        assert_eq!(chain.active().bounds.data.allowed_joins.len(), 1);
        assert_eq!(
            chain.active().bounds.data.allowed_joins[0].join_types,
            BTreeSet::from([SqlJoinType::Inner])
        );

        // 5. Direct assert_monotonic_narrowing rejects widening tool_rules[*].allowed_joins
        let prev_bounds = ActiveBounds::from_policy(&policy);
        let mut widened_tool_bounds = prev_bounds.clone();
        widened_tool_bounds
            .tools
            .tool_rules
            .get_mut("query_sql")
            .unwrap()
            .allowed_joins
            .as_mut()
            .unwrap()
            .push(edge_inv_line_inner.clone());
        let err_tool_widen =
            assert_monotonic_narrowing(&prev_bounds, exp, &widened_tool_bounds, exp)
                .expect_err("widening tool_rules.allowed_joins must be rejected");
        assert!(matches!(
            err_tool_widen,
            LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.allowed_joins",
                ..
            }
        ));

        // 6a. Removing explicit `Some(...)` -> `None` on tool_rules[*].allowed_joins MUST FAIL
        let mut removed_tool_bounds = prev_bounds.clone();
        removed_tool_bounds
            .tools
            .tool_rules
            .get_mut("query_sql")
            .unwrap()
            .allowed_joins = None;
        let err_remove_explicit =
            assert_monotonic_narrowing(&prev_bounds, exp, &removed_tool_bounds, exp).expect_err(
                "removing explicit Some(...) -> None on tool_rules.allowed_joins must fail",
            );
        assert!(matches!(
            err_remove_explicit,
            LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.allowed_joins",
                ..
            }
        ));

        // 6b. Removing explicit `Some(vec![])` -> `None` (inheriting wider global joins) MUST FAIL
        let mut removed_forbid_bounds = prev_bounds.clone();
        removed_forbid_bounds
            .tools
            .tool_rules
            .get_mut("forbid_joins_sql")
            .unwrap()
            .allowed_joins = None;
        let err_forbid_to_none =
            assert_monotonic_narrowing(&prev_bounds, exp, &removed_forbid_bounds, exp)
                .expect_err("changing explicit Some(vec![]) -> None must be rejected as widening");
        assert!(matches!(
            err_forbid_to_none,
            LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.allowed_joins",
                ..
            }
        ));

        // 6c. Narrowing explicit `Some(non_empty)` -> `Some(vec![])` (forbid all joins) SUCCEEDS
        let mut narrowed_to_empty = prev_bounds.clone();
        narrowed_to_empty
            .tools
            .tool_rules
            .get_mut("query_sql")
            .unwrap()
            .allowed_joins = Some(Vec::new());
        assert_monotonic_narrowing(&prev_bounds, exp, &narrowed_to_empty, exp)
            .expect("narrowing Some(joins) -> Some(vec![]) to forbid all joins must succeed");
        assert!(narrowed_to_empty
            .effective_allowed_joins("query_sql")
            .is_empty());

        // 6d. Inserting a brand-new ToolRule with `Some(subset)` narrowing inherited global joins SUCCEEDS
        let mut prev_unruled = prev_bounds.clone();
        prev_unruled.tools.allowed_tools.insert("ad_hoc_sql".into());
        let mut next_ruled_narrow = prev_unruled.clone();
        next_ruled_narrow.tools.tool_rules.insert(
            "ad_hoc_sql".into(),
            ToolRule {
                allowed_joins: Some(vec![edge_inv_acct_inner.clone()]),
                ..Default::default()
            },
        );
        assert_monotonic_narrowing(&prev_unruled, exp, &next_ruled_narrow, exp)
            .expect("inserting new ToolRule with subset of inherited global joins must succeed");

        // 6e. Inserting a brand-new ToolRule with an edge NOT in inherited global joins MUST FAIL
        let mut next_ruled_wide = prev_unruled.clone();
        next_ruled_wide.tools.tool_rules.insert(
            "ad_hoc_sql".into(),
            ToolRule {
                allowed_joins: Some(vec![edge_unapproved.clone()]),
                ..Default::default()
            },
        );
        assert!(assert_monotonic_narrowing(&prev_unruled, exp, &next_ruled_wide, exp).is_err());

        // 7. Narrowing all joins to empty preserves `Some(vec![])` on ruled tools and verifies cleanly
        chain
            .attenuate(
                AttenuationDelta {
                    allowed_joins: Some(Vec::new()),
                    ..Default::default()
                },
                "block_all_joins",
                now,
            )
            .expect("narrowing allowed_joins to empty must succeed");
        assert!(chain.active().bounds.data.allowed_joins.is_empty());
        assert_eq!(
            chain.active().bounds.tools.tool_rules["query_sql"].allowed_joins,
            Some(Vec::new()),
            "narrowing a tool rule's joins to empty must preserve Some(vec![]) rather than None"
        );
        assert!(chain
            .active()
            .bounds
            .effective_allowed_joins("query_sql")
            .is_empty());
        verify_lease_chain(chain.hops(), &chain.verifying_key())
            .expect("valid join-narrowed chain must verify");
    }

    #[test]
    fn wave_b_cumulative_ceilings_future_tokens_root_ttl_and_windows_sid_parser() {
        let now: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
        let base_policy = PolicySpec::from_path(&policy_path).unwrap();
        let operator_sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let operator_pk_hex = hex::encode(operator_sk.verifying_key().to_bytes());

        // 1. Cumulative ceiling attenuation: bind None -> Some, narrow downward, debit, clamp remaining, reject widening
        let mut policy_no_cum = base_policy.clone();
        policy_no_cum.data.max_cumulative_records = None;
        policy_no_cum.data.max_cumulative_bytes = None;
        let mut chain =
            LeaseChain::new_deterministic(&policy_no_cum, "traj_cum".into(), now, [9u8; 32]);
        assert_eq!(chain.active().bounds.data.max_cumulative_records, None);
        assert_eq!(chain.active().bounds.remaining_cumulative_records, None);

        chain
            .attenuate(
                AttenuationDelta {
                    max_cumulative_records: Some(100),
                    max_cumulative_bytes: Some(8192),
                    ..Default::default()
                },
                "bind_cumulative_ceilings",
                now,
            )
            .expect("binding cumulative ceilings from None -> Some must succeed");
        assert_eq!(chain.active().bounds.data.max_cumulative_records, Some(100));
        assert_eq!(
            chain.active().bounds.remaining_cumulative_records,
            Some(100)
        );
        assert_eq!(chain.active().bounds.data.max_cumulative_bytes, Some(8192));
        assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(8192));

        // Debit 30 records and 2000 bytes -> remaining 70 records, 6192 bytes
        chain
            .attenuate(
                AttenuationDelta {
                    debit_records: 30,
                    debit_bytes: 2000,
                    ..Default::default()
                },
                "debit_usage",
                now,
            )
            .unwrap();
        assert_eq!(chain.active().bounds.remaining_cumulative_records, Some(70));
        assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(6192));

        // Narrow ceiling to 80 records (remaining stays 70 = min(70, 80)) and 4096 bytes (remaining clamps to 4096)
        chain
            .attenuate(
                AttenuationDelta {
                    max_cumulative_records: Some(80),
                    max_cumulative_bytes: Some(4096),
                    ..Default::default()
                },
                "narrow_cumulative_ceilings",
                now,
            )
            .expect("narrowing cumulative ceilings must succeed");
        assert_eq!(chain.active().bounds.data.max_cumulative_records, Some(80));
        assert_eq!(chain.active().bounds.remaining_cumulative_records, Some(70));
        assert_eq!(chain.active().bounds.data.max_cumulative_bytes, Some(4096));
        assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(4096));

        // Raising cumulative ceilings MUST fail with NonMonotonicWidening
        let err_rec = chain
            .attenuate(
                AttenuationDelta {
                    max_cumulative_records: Some(81),
                    ..Default::default()
                },
                "widen_cum_rec",
                now,
            )
            .expect_err("raising max_cumulative_records must fail");
        assert!(matches!(
            err_rec,
            LeaseError::NonMonotonicWidening {
                axis: "data.max_cumulative_records",
                ..
            }
        ));
        let err_bytes = chain
            .attenuate(
                AttenuationDelta {
                    max_cumulative_bytes: Some(4097),
                    ..Default::default()
                },
                "widen_cum_bytes",
                now,
            )
            .expect_err("raising max_cumulative_bytes must fail");
        assert!(matches!(
            err_bytes,
            LeaseError::NonMonotonicWidening {
                axis: "data.max_cumulative_bytes",
                ..
            }
        ));

        // Untrusted sublease proposal intersects cumulative ceilings safely
        let report = chain
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    max_cumulative_records: Some(500),
                    max_cumulative_bytes: Some(2048),
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        assert!(report
            .rejected_widening_clauses
            .iter()
            .any(|c| c.contains("max_cumulative_records")));
        assert_eq!(chain.active().bounds.data.max_cumulative_records, Some(80));
        assert_eq!(chain.active().bounds.data.max_cumulative_bytes, Some(2048));
        assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(2048));
        verify_lease_chain(chain.hops(), &chain.verifying_key()).unwrap();

        // 2. Future-dated LeaseToken & mismatched root_lease fields MUST fail verify_lease_token
        let future_issued = now + SignedDuration::from_secs(600);
        let future_token = mint_lease_token(
            &base_policy,
            &operator_sk,
            AttenuationDelta::default(),
            "future_dated",
            future_issued,
        )
        .unwrap();
        let err_future = verify_lease_token(&future_token, &base_policy, &operator_pk_hex, now)
            .expect_err("future-dated lease token (now < issued_at) must be rejected");
        assert!(matches!(err_future, LeaseError::InvalidToken(_)));

        // Re-sign a token with mismatched root_lease.trajectory_id != token.token_id
        let mut bad_traj = mint_lease_token(
            &base_policy,
            &operator_sk,
            AttenuationDelta::default(),
            "ok",
            now,
        )
        .unwrap();
        bad_traj.root_lease.trajectory_id = "other_traj".into();
        bad_traj.root_lease.lease_hash = bad_traj.root_lease.compute_hash();
        bad_traj.root_lease.signature_hex = hex::encode(
            operator_sk
                .sign(bad_traj.root_lease.lease_hash.as_bytes())
                .to_bytes(),
        );
        bad_traj.token_hash = bad_traj.compute_hash();
        bad_traj.signature_hex = hex::encode(
            operator_sk
                .sign(format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", bad_traj.token_hash).as_bytes())
                .to_bytes(),
        );
        assert!(matches!(
            verify_lease_token(&bad_traj, &base_policy, &operator_pk_hex, now),
            Err(LeaseError::InvalidToken(_))
        ));

        // Narrowed root_lease.bounds.time.lease_ttl_secs must cap verify_lease_token & new_from_verified_token
        let mut narrow_ttl_tok = mint_lease_token(
            &base_policy,
            &operator_sk,
            AttenuationDelta::default(),
            "narrow_ttl",
            now,
        )
        .unwrap();
        narrow_ttl_tok.root_lease.bounds.time.lease_ttl_secs = 30;
        narrow_ttl_tok.root_lease.lease_hash = narrow_ttl_tok.root_lease.compute_hash();
        narrow_ttl_tok.root_lease.signature_hex = hex::encode(
            operator_sk
                .sign(narrow_ttl_tok.root_lease.lease_hash.as_bytes())
                .to_bytes(),
        );
        narrow_ttl_tok.token_hash = narrow_ttl_tok.compute_hash();
        narrow_ttl_tok.signature_hex = hex::encode(
            operator_sk
                .sign(
                    format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", narrow_ttl_tok.token_hash).as_bytes(),
                )
                .to_bytes(),
        );
        assert!(
            verify_lease_token(&narrow_ttl_tok, &base_policy, &operator_pk_hex, now).is_err(),
            "token expires_at exceeding narrowed root_lease.bounds.time.lease_ttl_secs must fail"
        );

        // 3. Root lease exceeding MAX_LEASE_TTL_SECS MUST be rejected by verify_lease_chain_with_step_ups
        let bad_root_chain = LeaseChain::new_with_signing_key(
            &base_policy,
            "traj_bad_ttl".into(),
            now,
            clone_signing_key(&operator_sk),
            KeyMode::OperatorPinned,
        );
        let mut forged_root = bad_root_chain.hops()[0].clone();
        forged_root.expires_at =
            forged_root.issued_at + SignedDuration::from_secs((MAX_LEASE_TTL_SECS + 1) as i64);
        forged_root.lease_hash = forged_root.compute_hash();
        forged_root.signature_hex = hex::encode(
            operator_sk
                .sign(forged_root.lease_hash.as_bytes())
                .to_bytes(),
        );
        let ttl_err = verify_lease_chain(&[forged_root], &operator_sk.verifying_key())
            .expect_err("root lease exceeding MAX_LEASE_TTL_SECS must be rejected");
        assert!(matches!(
            ttl_err,
            LeaseError::NonMonotonicWidening {
                axis: "time.expires_at",
                ..
            }
        ));
        let _ = bad_root_chain.active();

        // 4. Windows whoami CSV SID parser strictness
        assert_eq!(
            parse_whoami_csv_sid(
                "\"CORP\\alice\",\"S-1-5-21-3623811015-3361044348-30300820-1013\"\r\n"
            ),
            Some("S-1-5-21-3623811015-3361044348-30300820-1013".to_string())
        );
        assert_eq!(
            parse_whoami_csv_sid("\"CORP\\alice\",\"S-1-5-21;calc\""),
            None
        );
        assert_eq!(parse_whoami_csv_sid("\"CORP\\alice\",\"S-1-3-4\""), None);
        assert_eq!(
            parse_whoami_csv_sid("\"AzureAD\\alice\",\"S-1-12-1-123456789-987654321-111-222\"\r\n"),
            Some("S-1-12-1-123456789-987654321-111-222".to_string())
        );
        assert_eq!(parse_whoami_csv_sid("\"CORP\\alice\",\"Everyone\""), None);
        assert_eq!(parse_whoami_csv_sid(""), None);
    }

    #[test]
    fn wave2_lease_token_mint_encode_decode_verify_and_attack_rejections() {
        let now: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
        let base_policy = PolicySpec::from_path(&policy_path).unwrap();

        let operator_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let operator_pk_hex = hex::encode(operator_sk.verifying_key().to_bytes());
        let wrong_sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let wrong_pk_hex = hex::encode(wrong_sk.verifying_key().to_bytes());

        // 1. Mint narrowed token + encode (`vlp1.`) + decode + verify
        let narrowed_exp = now + SignedDuration::from_secs(120);
        let delta = AttenuationDelta {
            max_records: Some(5),
            expires_at: Some(narrowed_exp),
            revoke_tools: BTreeSet::from(["export_report".to_string()]),
            ..Default::default()
        };
        let token = mint_lease_token(&base_policy, &operator_sk, delta, "ci_scoped_run", now)
            .expect("minting strictly narrowed lease token must succeed");
        assert_eq!(token.schema_version, "1");
        assert_eq!(token.policy_hash, base_policy.policy_hash());
        assert_eq!(token.root_lease.hop_index, 0);
        assert_eq!(token.root_lease.bounds.data.max_records, Some(5));
        assert!(!token
            .root_lease
            .bounds
            .tools
            .allowed_tools
            .contains("export_report"));

        let wire = encode_lease_token(&token).expect("encode_lease_token must succeed");
        assert!(wire.starts_with(LEASE_TOKEN_WIRE_PREFIX));
        let decoded_wire = decode_lease_token(&format!("  {wire}\n"))
            .expect("decode_lease_token must accept vlp1. wire format with whitespace");
        assert_eq!(decoded_wire, token);

        let raw_json = serde_json::to_string(&token).unwrap();
        let decoded_json = decode_lease_token(&raw_json)
            .expect("decode_lease_token must also accept raw JSON object");
        assert_eq!(decoded_json, token);

        let oversized = format!(
            "{LEASE_TOKEN_WIRE_PREFIX}{}",
            "A".repeat(MAX_LEASE_TOKEN_BYTES + 1)
        );
        assert!(decode_lease_token(&oversized).is_err());

        let verified = verify_lease_token(&decoded_wire, &base_policy, &operator_pk_hex, now)
            .expect("valid narrowed lease token must verify");
        assert_eq!(verified.bounds.data.max_records, Some(5));

        // 2. Empty delta mints Hop-0 directly and verifies
        let full_token = mint_lease_token(
            &base_policy,
            &operator_sk,
            AttenuationDelta::default(),
            "",
            now,
        )
        .expect("empty delta lease token must succeed");
        verify_lease_token(&full_token, &base_policy, &operator_pk_hex, now)
            .expect("empty delta lease token must verify");

        // 3. LeaseChain::new_from_verified_token constructs Hop 0 with narrowed bounds & capped TTL
        let runtime_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let chain = LeaseChain::new_from_verified_token(
            &base_policy,
            &decoded_wire,
            &operator_pk_hex,
            runtime_sk,
            KeyMode::OperatorPinned,
            "traj_from_token".into(),
            now + SignedDuration::from_secs(10),
        )
        .expect("new_from_verified_token must succeed");
        assert_eq!(chain.hops().len(), 1);
        assert_eq!(chain.active().bounds.data.max_records, Some(5));
        assert_eq!(chain.active().expires_at, narrowed_exp);
        verify_lease_chain(chain.hops(), &chain.verifying_key())
            .expect("chain from verified token must verify");

        // 4. Wrong trusted pubkey rejected
        assert!(verify_lease_token(&token, &base_policy, &wrong_pk_hex, now).is_err());

        // 5. Wrong policy_hash rejected
        let mut other_policy = base_policy.clone();
        other_policy.policy_id = "different_policy".into();
        assert!(verify_lease_token(&token, &other_policy, &operator_pk_hex, now).is_err());

        // 6. Expired token rejected
        assert!(verify_lease_token(
            &token,
            &base_policy,
            &operator_pk_hex,
            narrowed_exp + SignedDuration::from_secs(1),
        )
        .is_err());

        // 7. Tampered token rejected
        let mut tampered = token.clone();
        tampered.root_lease.bounds.data.max_records = Some(10);
        assert!(verify_lease_token(&tampered, &base_policy, &operator_pk_hex, now).is_err());

        // 8. Even an operator-re-signed token that widens beyond base_policy MUST BE REJECTED!
        let mut widened = token.clone();
        widened.root_lease.bounds.data.max_records = Some(999);
        widened.root_lease.lease_hash = widened.root_lease.compute_hash();
        widened.root_lease.signature_hex = hex::encode(
            operator_sk
                .sign(widened.root_lease.lease_hash.as_bytes())
                .to_bytes(),
        );
        widened.token_hash = widened.compute_hash();
        widened.signature_hex = hex::encode(
            operator_sk
                .sign(format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", widened.token_hash).as_bytes())
                .to_bytes(),
        );
        let widen_err = verify_lease_token(&widened, &base_policy, &operator_pk_hex, now)
            .expect_err("widened lease token must fail monotonic check against base_policy");
        assert!(matches!(
            widen_err,
            LeaseError::NonMonotonicWidening {
                axis: "data.max_records",
                ..
            }
        ));
    }

    #[test]
    fn wave2_step_up_approval_mint_verify_and_chain_enforcement() {
        let t0: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
        let t1 = t0 + SignedDuration::from_secs(10);
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
        let mut policy = PolicySpec::from_path(&policy_path).unwrap();
        policy.tools.max_calls = Some(2);
        policy.time.lease_ttl_secs = 60;

        let op_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
        let other_sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let other_pk_hex = hex::encode(other_sk.verifying_key().to_bytes());

        // Mint validation checks
        assert!(mint_step_up_approval(
            &op_sk,
            "traj_su".into(),
            "parent".into(),
            StepUpGrant::default(),
            "empty grant",
            t0,
            60,
        )
        .is_err());
        assert!(mint_step_up_approval(
            &op_sk,
            "traj_su".into(),
            "parent".into(),
            StepUpGrant {
                add_global_calls: MAX_STEP_UP_CALLS_GRANT + 1,
                ..Default::default()
            },
            "too many calls",
            t0,
            60,
        )
        .is_err());
        assert!(mint_step_up_approval(
            &op_sk,
            "traj_su".into(),
            "parent".into(),
            StepUpGrant {
                extend_ttl_secs: MAX_LEASE_TTL_SECS + 1,
                ..Default::default()
            },
            "too long ttl",
            t0,
            60,
        )
        .is_err());
        assert!(mint_step_up_approval(
            &op_sk,
            "traj_su".into(),
            "parent".into(),
            StepUpGrant {
                add_global_calls: 1,
                ..Default::default()
            },
            "   ",
            t0,
            60,
        )
        .is_err());
        assert!(mint_step_up_approval(
            &op_sk,
            "traj_su".into(),
            "parent".into(),
            StepUpGrant {
                add_global_calls: 1,
                ..Default::default()
            },
            "zero validity",
            t0,
            0,
        )
        .is_err());

        // Ephemeral chain strictly rejects step-up
        let eph_chain = LeaseChain::new(&policy, "traj_eph".into(), t0);
        let eph_approval = mint_step_up_approval(
            &op_sk,
            "traj_eph".into(),
            eph_chain.active().lease_hash.clone(),
            StepUpGrant {
                add_global_calls: 3,
                ..Default::default()
            },
            "attempt on ephemeral",
            t0,
            60,
        )
        .unwrap();
        assert!(eph_chain
            .prepare_operator_step_up(&eph_approval, &op_pk_hex, t1)
            .is_err());

        // Operator-pinned chain accepts valid step-up
        let mut chain = LeaseChain::new_with_signing_key(
            &policy,
            "traj_pinned".into(),
            t0,
            clone_signing_key(&op_sk),
            KeyMode::OperatorPinned,
        );
        let parent_hash = chain.active().lease_hash.clone();
        let orig_exp = chain.active().expires_at;
        let approval = mint_step_up_approval(
            &op_sk,
            "traj_pinned".into(),
            parent_hash.clone(),
            StepUpGrant {
                add_global_calls: 5,
                extend_ttl_secs: 120,
                clear_taint_labels: BTreeSet::from(["broad_read".to_string()]),
            },
            "operator approved extra calls and taint clear",
            t0,
            30,
        )
        .unwrap();

        // Negative verification controls
        assert!(
            verify_step_up_approval(&approval, "wrong_traj", &parent_hash, &op_pk_hex, t1).is_err()
        );
        assert!(
            verify_step_up_approval(&approval, "traj_pinned", "wrong_parent", &op_pk_hex, t1)
                .is_err()
        );
        assert!(
            verify_step_up_approval(&approval, "traj_pinned", &parent_hash, &other_pk_hex, t1)
                .is_err()
        );
        assert!(verify_step_up_approval(
            &approval,
            "traj_pinned",
            &parent_hash,
            &op_pk_hex,
            t0 + SignedDuration::from_secs(31),
        )
        .is_err());
        assert!(verify_step_up_approval(
            &approval,
            "traj_pinned",
            &parent_hash,
            &op_pk_hex,
            t0 - SignedDuration::from_secs(1),
        )
        .is_err());

        // Prepare and commit valid step-up hop
        let prepared = chain
            .prepare_operator_step_up(&approval, &op_pk_hex, t1)
            .expect("valid step-up on OperatorPinned chain must prepare");
        chain.commit_prepared(prepared).unwrap();
        assert_eq!(chain.active().bounds.remaining_global_calls, Some(7));
        assert_eq!(
            chain.active().expires_at,
            orig_exp + SignedDuration::from_secs(120)
        );
        assert_eq!(
            chain.active().reason,
            format!("operator_step_up:{}", approval.approval_id)
        );

        // Plain verify_lease_chain MUST reject step-up hops (no approval / no trusted key)
        assert!(verify_lease_chain(chain.hops(), &chain.verifying_key()).is_err());

        // verify_lease_chain_with_step_ups verifies cleanly and returns 1
        let count = verify_lease_chain_with_step_ups(
            chain.hops(),
            &chain.verifying_key(),
            std::slice::from_ref(&approval),
            Some(&op_pk_hex),
        )
        .expect("step-up chain with matching approval and trusted key must verify");
        assert_eq!(count, 1);

        // Orphan unused approval MUST be rejected
        let orphan = mint_step_up_approval(
            &op_sk,
            "traj_pinned".into(),
            chain.active().lease_hash.clone(),
            StepUpGrant {
                add_global_calls: 1,
                ..Default::default()
            },
            "unused orphan",
            t1,
            30,
        )
        .unwrap();
        assert!(verify_lease_chain_with_step_ups(
            chain.hops(),
            &chain.verifying_key(),
            &[approval.clone(), orphan],
            Some(&op_pk_hex),
        )
        .is_err());

        // Forged widening of unrelated axis (max_records) on a step-up hop MUST be rejected
        let mut forged_hops = chain.hops().to_vec();
        forged_hops[1].bounds.data.max_records = Some(999);
        forged_hops[1].lease_hash = forged_hops[1].compute_hash();
        forged_hops[1].signature_hex =
            hex::encode(op_sk.sign(forged_hops[1].lease_hash.as_bytes()).to_bytes());
        assert!(verify_lease_chain_with_step_ups(
            &forged_hops,
            &chain.verifying_key(),
            std::slice::from_ref(&approval),
            Some(&op_pk_hex),
        )
        .is_err());
    }

    #[test]
    fn round2_audit_remediation_p0b_qualified_scope_keys_p1a_sql_tool_and_p3_icacls() {
        let now = Timestamp::now();
        let exp = now + SignedDuration::from_secs(600);

        // [P0-B] Dropping table-qualified scope keys ("invoices.tenant_id", "invoices.customer_id",
        // "docs.file_path") from allowed_fields MUST be rejected by verify_monotonic_step AND
        // apply_untrusted_sublease_proposal!
        let mut policy = test_policy_with_fields(&[
            "invoices.id",
            "invoices.tenant_id",
            "invoices.customer_id",
            "docs.file_path",
            "invoices.total",
        ]);
        policy.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);

        let prev = ActiveBounds::from_policy(&policy);
        assert!(prune_expects_tenant(&prev, "query_sql"));
        assert!(prune_expects_entity(&prev, "query_sql"));
        assert!(prune_expects_resource(&prev, "query_sql"));

        // Drop invoices.tenant_id
        let mut drop_tenant = prev.clone();
        drop_tenant
            .data
            .allowed_fields
            .as_mut()
            .unwrap()
            .remove("invoices.tenant_id");
        let err_t = verify_monotonic_step(&prev, exp, &drop_tenant, exp)
            .expect_err("dropping qualified invoices.tenant_id must be rejected");
        assert!(
            matches!(
                err_t,
                LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    ..
                }
            ),
            "unexpected error: {err_t:?}"
        );

        // Drop invoices.customer_id
        let mut drop_entity = prev.clone();
        drop_entity
            .data
            .allowed_fields
            .as_mut()
            .unwrap()
            .remove("invoices.customer_id");
        let err_e = verify_monotonic_step(&prev, exp, &drop_entity, exp)
            .expect_err("dropping qualified invoices.customer_id must be rejected");
        assert!(
            matches!(
                err_e,
                LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    ..
                }
            ),
            "unexpected error: {err_e:?}"
        );

        // Drop docs.file_path
        let mut drop_res = prev.clone();
        drop_res
            .data
            .allowed_fields
            .as_mut()
            .unwrap()
            .remove("docs.file_path");
        let err_r = verify_monotonic_step(&prev, exp, &drop_res, exp)
            .expect_err("dropping qualified docs.file_path must be rejected");
        assert!(
            matches!(
                err_r,
                LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    ..
                }
            ),
            "unexpected error: {err_r:?}"
        );

        // Untrusted sublease proposal trying to drop invoices.tenant_id MUST fail closed
        let mut chain = LeaseChain::new_deterministic(&policy, "traj_p0b".into(), now, [7u8; 32]);
        let untrusted_res = chain.apply_untrusted_sublease_proposal(
            AttenuationDelta {
                allowed_fields: Some(BTreeSet::from([
                    "invoices.id".to_string(),
                    "invoices.customer_id".to_string(),
                    "docs.file_path".to_string(),
                ])),
                ..Default::default()
            },
            now,
        );
        assert!(
            untrusted_res.is_err(),
            "untrusted sublease dropping invoices.tenant_id must be rejected"
        );

        // [P1-A] Custom non-"sql" tool (`billing_fetch`) with `allowed_joins = Some([edge])`
        // remains a SQL tool when narrowed to `Some(vec![])`, and cannot be downgraded to non-SQL!
        let edge = AllowedJoin {
            left_table: "invoices".into(),
            left_column: "account_id".into(),
            right_table: "accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };
        let mut sql_pol = test_policy_with_fields(&["id"]);
        sql_pol.data.allowed_fields = None;
        sql_pol.tools.allowed_tools = BTreeSet::from(["billing_fetch".to_string()]);
        sql_pol.data.allowed_joins = vec![edge.clone()];
        sql_pol.tools.tool_rules.insert(
            "billing_fetch".into(),
            crate::policy::ToolRule {
                allowed_joins: Some(vec![edge]),
                ..Default::default()
            },
        );
        let prev_sql = ActiveBounds::from_policy(&sql_pol);
        assert!(
            is_policy_sql_tool(&prev_sql, "billing_fetch"),
            "tool with allowed_joins=Some([edge]) must be recognized as SQL tool"
        );

        // Narrowing allowed_joins to Some(vec![]) keeps is_policy_sql_tool == true and passes monotonic check!
        let mut next_empty_joins = prev_sql.clone();
        next_empty_joins
            .tools
            .tool_rules
            .get_mut("billing_fetch")
            .unwrap()
            .allowed_joins = Some(Vec::new());
        next_empty_joins.data.allowed_joins.clear();
        assert!(
            is_policy_sql_tool(&next_empty_joins, "billing_fetch"),
            "[P1-A] narrowing allowed_joins Some([edge]) -> Some(vec![]) MUST keep is_policy_sql_tool == true"
        );
        assert!(
            verify_monotonic_step(&prev_sql, exp, &next_empty_joins, exp).is_ok(),
            "legitimate narrowing of allowed_joins to Some(vec![]) must succeed"
        );

        // Downgrading SQL tool to non-SQL (removing rule / allowed_joins) MUST be rejected!
        let mut downgraded = prev_sql.clone();
        downgraded.tools.tool_rules.remove("billing_fetch");
        assert!(!is_policy_sql_tool(&downgraded, "billing_fetch"));
        assert!(
            verify_monotonic_step(&prev_sql, exp, &downgraded, exp).is_err(),
            "[P1-A] downgrading SQL tool to non-SQL must be rejected"
        );

        // [P3-2] Windows icacls path normalization converts `/` -> `\` and shields leading `-`
        assert_eq!(
            normalize_windows_icacls_path(Path::new("C:/Users/vodr/keys/lease.key")),
            r"C:\Users\vodr\keys\lease.key"
        );
        assert_eq!(
            normalize_windows_icacls_path(Path::new("/relative/lease.key")),
            r"\relative\lease.key"
        );
        assert_eq!(
            normalize_windows_icacls_path(Path::new("-flag-like.key")),
            r".\-flag-like.key"
        );
    }

    #[test]
    fn round3_audit_remediation_p1_2_forbids_non_sql_to_sql_reclassification() {
        let exp = Timestamp::from_second(1_760_000_000).unwrap() + SignedDuration::from_secs(300);

        // 1. Existing non-SQL ToolRule with `allowed_joins: None` flipping to `Some(vec![])`
        //    (which flips `is_policy_sql_tool` from `false -> true`) MUST be rejected!
        let mut pol = test_policy_with_fields(&["id", "account_id"]);
        pol.tools.allowed_tools = BTreeSet::from(["billing_fetch".to_string()]);
        pol.tools.tool_rules.insert(
            "billing_fetch".into(),
            crate::policy::ToolRule {
                allowed_joins: None,
                ..Default::default()
            },
        );
        let prev = ActiveBounds::from_policy(&pol);
        assert!(!is_policy_sql_tool(&prev, "billing_fetch"));

        let mut next_upgraded = prev.clone();
        next_upgraded
            .tools
            .tool_rules
            .get_mut("billing_fetch")
            .unwrap()
            .allowed_joins = Some(Vec::new());
        assert!(is_policy_sql_tool(&next_upgraded, "billing_fetch"));
        let err = verify_monotonic_step(&prev, exp, &next_upgraded, exp)
            .expect_err("[P1-2] flipping is_policy_sql_tool false -> true via allowed_joins: None -> Some(vec![]) must be rejected");
        assert!(
            matches!(
                err,
                LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules",
                    ..
                }
            ),
            "expected tools.tool_rules NonMonotonicWidening, got: {err:?}"
        );

        // 2. Unruled non-SQL tool gaining a new ToolRule with `allowed_joins: Some(vec![])`
        //    MUST ALSO be rejected!
        let mut pol_unruled = test_policy_with_fields(&["id", "account_id"]);
        pol_unruled.tools.allowed_tools = BTreeSet::from(["billing_fetch".to_string()]);
        let prev_unruled = ActiveBounds::from_policy(&pol_unruled);
        assert!(!is_policy_sql_tool(&prev_unruled, "billing_fetch"));

        let mut next_unruled_upgraded = prev_unruled.clone();
        next_unruled_upgraded.tools.tool_rules.insert(
            "billing_fetch".into(),
            crate::policy::ToolRule {
                allowed_joins: Some(Vec::new()),
                ..Default::default()
            },
        );
        assert!(is_policy_sql_tool(&next_unruled_upgraded, "billing_fetch"));
        assert!(
            verify_monotonic_step(&prev_unruled, exp, &next_unruled_upgraded, exp).is_err(),
            "[P1-2] inserting ToolRule with allowed_joins=Some(vec![]) on non-SQL tool must be rejected"
        );
    }

    #[test]
    fn round4_audit_remediation_monotonicity_invariants() {
        let now = Timestamp::from_second(1_760_000_000).unwrap();
        let exp = now + SignedDuration::from_secs(300);

        // 1. [R4 P0-1] Under date_column = None + time bounds, denying all allowed DATE_COLS
        //    or dropping created_at MUST be rejected by verify_monotonic_step & sublease proposal.
        let mut pol_date = test_policy_with_fields(&["id", "account_id", "invoice_date", "total"]);
        pol_date.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        pol_date.time.max_lookback_days = Some(30);
        let mut chain_date =
            LeaseChain::new_deterministic(&pol_date, "traj_r4_p0_1".into(), now, [21u8; 32]);
        assert!(
            chain_date
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        add_denied_fields: BTreeSet::from([
                            "invoice_date".to_string(),
                            "date".to_string(),
                            "created_at".to_string(),
                        ]),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R4 P0-1] denying all allowed DATE_COLS must be rejected"
        );

        let mut pol_created = test_policy_with_fields(&["id", "account_id", "created_at", "total"]);
        pol_created.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        pol_created.time.max_lookback_days = Some(30);
        let mut chain_created =
            LeaseChain::new_deterministic(&pol_created, "traj_r4_p0_1b".into(), now, [22u8; 32]);
        assert!(
            chain_created
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        allowed_fields: Some(BTreeSet::from([
                            "id".to_string(),
                            "account_id".to_string(),
                            "total".to_string(),
                        ])),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R4 P0-1] dropping created_at under date_column=None must be rejected"
        );

        // 2. [R4 P0-2] Postgres/Generic JOIN policy with allowed_fields = None MUST reject
        //    introducing allowed_fields = Some(...) while allowed_joins remain non-empty,
        //    but allow it if allowed_joins are simultaneously emptied.
        let edge = AllowedJoin {
            left_table: "tenant_invoices".into(),
            left_column: "account_id".into(),
            right_table: "tenant_accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };
        let mut pol_pg_join = test_policy_with_fields(&["id"]);
        pol_pg_join.data.allowed_fields = None;
        pol_pg_join.data.sql_dialect = SqlDialect::Postgres;
        pol_pg_join.data.allowed_joins = vec![edge];
        pol_pg_join.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_pg =
            LeaseChain::new_deterministic(&pol_pg_join, "traj_r4_p0_2".into(), now, [23u8; 32]);
        assert!(
            chain_pg
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        allowed_fields: Some(BTreeSet::from([
                            "tenant_invoices.id".to_string(),
                            "tenant_accounts.hstore".to_string(),
                        ])),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R4 P0-2] introducing allowed_fields on Postgres JOIN lease without emptying allowed_joins must be rejected"
        );
        assert!(
            chain_pg
                .attenuate(
                    AttenuationDelta {
                        allowed_fields: Some(BTreeSet::from(["tenant_invoices.id".to_string()])),
                        allowed_joins: Some(Vec::new()),
                        ..Default::default()
                    },
                    "empty joins while narrowing fields",
                    now,
                )
                .is_ok(),
            "[R4 P0-2] introducing allowed_fields while emptying allowed_joins must succeed"
        );

        // 3. [R4 P1-3] unscoped_tenant_sql_locked set at root and preserved across allowed_entities
        //    attenuation; clearing lock or flipping require_tenant_in_sql false -> true rejected.
        let mut pol_unscoped =
            test_policy_with_fields(&["id", "account_id", "invoice_date", "total"]);
        pol_unscoped.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
        pol_unscoped.scope.allowed_entities = None;
        pol_unscoped.scope.require_tenant_in_sql = false;
        pol_unscoped.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_unscoped =
            LeaseChain::new_deterministic(&pol_unscoped, "traj_r4_p1_3".into(), now, [24u8; 32]);
        assert!(chain_unscoped.active().bounds.unscoped_tenant_sql_locked);
        chain_unscoped
            .attenuate(
                AttenuationDelta {
                    allowed_entities: Some(BTreeSet::from(["acct_globex".to_string()])),
                    ..Default::default()
                },
                "lock entity",
                now,
            )
            .expect("entity attenuation preserves unscoped_tenant_sql_locked");
        assert!(
            chain_unscoped.active().bounds.unscoped_tenant_sql_locked,
            "[R4 P1-3] unscoped_tenant_sql_locked must remain true after allowed_entities attenuation"
        );
        let ctx = crate::enforce::EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now,
        };
        let agg_args = serde_json::json!({
            "sql": "SELECT account_id, SUM(total) AS total FROM invoices WHERE account_id = 'acct_globex' GROUP BY account_id LIMIT 10"
        })
        .as_object()
        .unwrap()
        .clone();
        let agg_eval = crate::enforce::evaluate_tool_call(
            chain_unscoped.active(),
            "query_sql",
            &agg_args,
            &ctx,
        );
        assert!(
            !agg_eval.allowed
                && agg_eval
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_cross_tenant_aggregate_blocked"),
            "[R4 P1-3] cross-tenant SQL aggregate MUST remain blocked after allowed_entities attenuation: {:?}",
            agg_eval.violations
        );
        let prev_u = chain_unscoped.active().bounds.clone();
        let mut cleared_u = prev_u.clone();
        cleared_u.unscoped_tenant_sql_locked = false;
        assert!(
            verify_monotonic_step(&prev_u, exp, &cleared_u, exp).is_err(),
            "[R4 P1-3] clearing unscoped_tenant_sql_locked must be rejected"
        );
        let mut flipped_req = prev_u.clone();
        flipped_req.scope.require_tenant_in_sql = true;
        assert!(
            verify_monotonic_step(&prev_u, exp, &flipped_req, exp).is_err(),
            "[R4 P1-3] flipping require_tenant_in_sql false -> true under active allowed_tenants must be rejected"
        );

        // 4. [R4 P1-4] Denying active scope cols or dropping per-table entity col rejected.
        let mut pol_scope = test_policy_with_fields(&["id", "customer_id", "org_id", "total"]);
        pol_scope.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        pol_scope.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
        pol_scope.scope.require_tenant_in_sql = true;
        pol_scope.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_scope =
            LeaseChain::new_deterministic(&pol_scope, "traj_r4_p1_4a".into(), now, [25u8; 32]);
        assert!(
            chain_scope
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        add_denied_fields: BTreeSet::from([
                            "customer_id".to_string(),
                            "org_id".to_string(),
                        ]),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R4 P1-4] denying all allowed ENTITY_COLS/TENANT_COLS must be rejected"
        );

        let mut pol_mt_scope = test_policy_with_fields(&[
            "invoices.id",
            "invoices.customer_id",
            "accounts.account_id",
            "accounts.company_name",
        ]);
        pol_mt_scope.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        pol_mt_scope.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_mt =
            LeaseChain::new_deterministic(&pol_mt_scope, "traj_r4_p1_4b".into(), now, [26u8; 32]);
        assert!(
            chain_mt
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        allowed_fields: Some(BTreeSet::from([
                            "invoices.id".to_string(),
                            "accounts.account_id".to_string(),
                            "accounts.company_name".to_string(),
                        ])),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R4 P1-4] dropping invoices.customer_id while keeping accounts.account_id must be rejected"
        );

        // 5. [R5 P0] Table-qualified denied_fields on allowed_tables = None & quoted allowed_tables
        let mut pol_qual_deny =
            test_policy_with_fields(&["id", "created_at", "customer_id", "org_id", "total"]);
        pol_qual_deny.data.allowed_tables = None;
        pol_qual_deny.time.max_lookback_days = Some(30);
        pol_qual_deny.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        pol_qual_deny.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
        pol_qual_deny.scope.require_tenant_in_sql = true;
        pol_qual_deny.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_qd =
            LeaseChain::new_deterministic(&pol_qual_deny, "traj_r5_p0a".into(), now, [27u8; 32]);
        assert!(
            chain_qd
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        add_denied_fields: BTreeSet::from(["invoices.created_at".to_string()]),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R5 P0] table-qualified invoices.created_at deny on allowed_tables=None must be rejected"
        );
        assert!(
            chain_qd
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        add_denied_fields: BTreeSet::from([
                            "public.invoices.customer_id".to_string()
                        ]),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R5 P0] schema-qualified public.invoices.customer_id deny must be rejected"
        );

        // 6. [R5 P1-2] allowed_tenants None -> Some(...) sets unscoped_tenant_sql_locked = true
        //    and keeps closed_world_entities + observed_entities from unlocking SQL aggregates.
        let mut pol_cw = test_policy_with_fields(&["id", "account_id", "invoice_date", "total"]);
        pol_cw.scope.allowed_tenants = None;
        pol_cw.scope.allowed_entities = None;
        pol_cw.scope.require_tenant_in_sql = false;
        pol_cw.scope.closed_world_entities = true;
        pol_cw.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_cw =
            LeaseChain::new_deterministic(&pol_cw, "traj_r5_p1_2".into(), now, [28u8; 32]);
        assert!(!chain_cw.active().bounds.unscoped_tenant_sql_locked);
        chain_cw
            .attenuate(
                AttenuationDelta {
                    allowed_tenants: Some(BTreeSet::from(["tenant_acme".to_string()])),
                    ..Default::default()
                },
                "introduce tenant ceiling",
                now,
            )
            .expect("introducing allowed_tenants with account_id allowed succeeds");
        assert!(
            chain_cw.active().bounds.unscoped_tenant_sql_locked,
            "[R5 P1-2] introducing allowed_tenants while allowed_entities=None must set unscoped_tenant_sql_locked"
        );
        let cw_ctx = crate::enforce::EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::from(["acct_acme".to_string()]),
            now,
        };
        let cw_agg_args = serde_json::json!({
            "sql": "SELECT account_id, SUM(total) AS total FROM invoices WHERE account_id = 'acct_acme' GROUP BY account_id LIMIT 10"
        })
        .as_object()
        .unwrap()
        .clone();
        let cw_eval = crate::enforce::evaluate_tool_call(
            chain_cw.active(),
            "query_sql",
            &cw_agg_args,
            &cw_ctx,
        );
        assert!(
            !cw_eval.allowed
                && cw_eval
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_cross_tenant_aggregate_blocked"),
            "[R5 P1-2] observed_entities must NOT unlock cross-tenant SQL aggregates: {:?}",
            cw_eval.violations
        );

        // 7. [R5 P1-3] 1-hop simultaneous drop + bound introduction AND hidden-column WHERE oracle rejected
        let mut pol_1hop = test_policy_with_fields(&["id", "created_at", "total"]);
        pol_1hop.time.max_lookback_days = None;
        pol_1hop.scope.allowed_entities = None;
        pol_1hop.scope.closed_world_entities = false;
        pol_1hop.scope.allowed_tenants = None;
        pol_1hop.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_1hop =
            LeaseChain::new_deterministic(&pol_1hop, "traj_r5_p1_3a".into(), now, [29u8; 32]);
        assert!(
            chain_1hop
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        allowed_fields: Some(BTreeSet::from([
                            "id".to_string(),
                            "total".to_string(),
                        ])),
                        min_date: Some(Date::new(1970, 1, 1).unwrap()),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R5 P1-3] 1-hop simultaneous drop of created_at + min_date introduction must be rejected"
        );
        let mut pol_hidden = test_policy_with_fields(&["id", "total"]);
        pol_hidden.time.max_lookback_days = None;
        pol_hidden.scope.allowed_entities = None;
        pol_hidden.scope.closed_world_entities = false;
        pol_hidden.scope.allowed_tenants = None;
        pol_hidden.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_hidden =
            LeaseChain::new_deterministic(&pol_hidden, "traj_r5_p1_3b".into(), now, [30u8; 32]);
        assert!(
            chain_hidden
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        min_date: Some(Date::new(1970, 1, 1).unwrap()),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R5 P1-3] introducing min_date when allowed_fields omits all DATE_COLS must be rejected"
        );
        assert!(
            chain_hidden
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        allowed_entities: Some(BTreeSet::from(["acct_victim".to_string()])),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R5 P1-3] introducing allowed_entities when allowed_fields omits all ENTITY_COLS must be rejected"
        );

        // 8. [R5 P1-1, P1-2, P2-1] Qualified date_column under allowed_tables=None rejected on
        //    time introduction; valid schema-qualified policy cleanly accepts lock_entity_on_first_read;
        //    closed_world_entities false -> true rejected when ENTITY_COLS absent.
        let mut pol_qdc = test_policy_with_fields(&["id", "total"]);
        pol_qdc.data.allowed_tables = None;
        pol_qdc.time.max_lookback_days = None;
        pol_qdc.scope.allowed_entities = None;
        pol_qdc.scope.closed_world_entities = false;
        pol_qdc.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        pol_qdc.tools.tool_rules.insert(
            "query_sql".into(),
            crate::policy::ToolRule {
                date_column: Some("invoices.bill_date".into()),
                ..Default::default()
            },
        );
        let mut chain_qdc =
            LeaseChain::new_deterministic(&pol_qdc, "traj_r5_p1_1".into(), now, [31u8; 32]);
        assert!(
            chain_qdc
                .apply_untrusted_sublease_proposal(
                    AttenuationDelta {
                        min_date: Some(Date::new(1970, 1, 1).unwrap()),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
            "[R5 P1-1] introducing time bounds for unpermitted qualified date_column under allowed_tables=None must be rejected"
        );
        let prev_cw_off = chain_qdc.active().bounds.clone();
        let mut next_cw_on = prev_cw_off.clone();
        next_cw_on.scope.closed_world_entities = true;
        assert!(
            verify_monotonic_step(&prev_cw_off, exp, &next_cw_on, exp).is_err(),
            "[R5 P2-1] flipping closed_world_entities false -> true without ENTITY_COLS must be rejected"
        );

        // Schema-qualified policy MUST allow legitimate lock_entity_on_first_read attenuation!
        let mut pol_schema = test_policy_with_fields(&[
            "public.invoices.id",
            "public.invoices.account_id",
            "public.invoices.invoice_date",
        ]);
        pol_schema.data.allowed_tables = Some(BTreeSet::from(["public.invoices".to_string()]));
        pol_schema.scope.allowed_entities = None;
        pol_schema.scope.lock_entity_on_first_read = true;
        pol_schema.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        let mut chain_schema =
            LeaseChain::new_deterministic(&pol_schema, "traj_r5_p1_2_ok".into(), now, [32u8; 32]);
        assert!(
            chain_schema
                .attenuate(
                    AttenuationDelta {
                        allowed_entities: Some(BTreeSet::from(["acct_acme".to_string()])),
                        ..Default::default()
                    },
                    "lock_entity_on_first_read",
                    now,
                )
                .is_ok(),
            "[R5 P1-2] valid schema-qualified allowed_fields must allow lock_entity_on_first_read attenuation"
        );
    }
}
