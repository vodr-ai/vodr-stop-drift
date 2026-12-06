//! OIDC / JWT caller authentication, per-caller lease narrowing, and RFC 9728
//! OAuth 2.0 Protected Resource Metadata.
//!
//! Security invariants:
//! - Hard wire cap (`MAX_JWT_BYTES = 16 KiB`) enforced before any Base64 decoding.
//! - Strict asymmetric algorithm allowlist (`RS256`, `ES256`, `EdDSA`) verified via `ring`;
//!   unconditionally rejects `alg: "none"`, `HS256`/`HS384`/`HS512`, unknown algorithms,
//!   critical JWS header extensions (`crit`), duplicate JSON keys, and mismatched JWK metadata.
//! - Strict RFC 7519 claims validation (`exp` required, `iss` required, `aud` required,
//!   non-empty `sub` required, bounded `nbf`/`iat` with `nbf <= exp`, bounded clock skew `<= 300s`).
//! - Safe JWKS loading: `StaticFile` refuses symlinks, Windows reparse points (using
//!   `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata` check), non-regular
//!   files, and payloads `> 256 KiB` (using `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` checks on
//!   Unix); `HttpsUrl` enforces `https://` unless `allow_insecure_loopback` is explicitly set
//!   for a loopback host (`127.0.0.1`, `[::1]`, `localhost`).
//! - Unknown-`kid` key rotation on `HttpsUrl` performs at most one single-flight rate-limited
//!   refresh per cooldown (`>= 10s`) with failure backoff and zero network I/O under cache read locks.
//! - Strictly monotonic per-caller lease narrowing (`build_caller_attenuation_plan` and
//!   `narrow_policy_for_caller`): never widens `allowed_tenants`, `allowed_entities`,
//!   `allowed_prefixes`, or expiry, preserves `unscoped_tenant_sql_locked`, and enforces full
//!   lease-chain monotonicity before session spawn.

use crate::http_transport::{http_request_with_options, parse_http_url};
use crate::lease::{
    validate_attenuation_on_bounds, verify_monotonic_step, ActiveBounds, AttenuationDelta,
    LeaseError,
};
use crate::policy::{
    check_normalized_resource_prefix, normalize_prefix_pattern, PolicyError, PolicySpec,
    ScopeBounds, MAX_LEASE_TTL_SECS,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Number, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Maximum permitted compact JWS/JWT wire length in bytes (16 KiB), checked prior to Base64 decode.
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Maximum permitted JWKS payload size in bytes (256 KiB) for both static files and HTTPS fetches.
pub const MAX_JWKS_BYTES: usize = 256 * 1024;

/// Maximum number of JWK entries accepted in a single JWKS document.
pub const MAX_JWKS_KEYS: usize = 64;

/// Default permitted clock skew in seconds for `exp`/`nbf`/`iat` validation.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;

/// Hard upper bound on permitted clock skew in seconds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Maximum extra grace window (seconds) beyond `now + clock_skew_secs` allowed for `iat`.
pub const MAX_FUTURE_IAT_GRACE_SECS: i64 = 300;

/// Default JWKS cache TTL in seconds.
pub const DEFAULT_JWKS_CACHE_TTL_SECS: u64 = 300;

/// Minimum permitted JWKS cache TTL in seconds.
pub const MIN_JWKS_CACHE_TTL_SECS: u64 = 10;

/// Maximum permitted JWKS cache TTL in seconds.
pub const MAX_JWKS_CACHE_TTL_SECS: u64 = 3600;

/// Default (and minimum) cooldown in seconds between unknown-`kid` JWKS refreshes.
pub const DEFAULT_JWKS_REFRESH_COOLDOWN_SECS: u64 = 10;

/// Default HTTP I/O timeout in seconds for remote JWKS fetches.
pub const DEFAULT_JWKS_HTTP_TIMEOUT_SECS: u64 = 10;

/// Hard upper bound on remote JWKS HTTP fetch timeout in seconds.
pub const MAX_JWKS_HTTP_TIMEOUT_SECS: u64 = 60;

/// Maximum number of matching-algorithm keys tried when a JWT header omits `kid` (or multiple keys share `kid`).
pub const MAX_KEY_VERIFY_ATTEMPTS: usize = 8;

/// Maximum character count allowed for `sub` and `jti` claims.
pub const MAX_SUBJECT_CHARS: usize = 256;

/// Maximum dot-separated nesting depth allowed in [`JwtClaimMapping`] claim paths.
pub const MAX_CLAIM_PATH_DEPTH: usize = 4;

/// Maximum number of string values extracted from a mapped JWT claim array.
pub const MAX_CLAIM_VALUES: usize = 32;

/// Maximum UTF-8 byte length of a single extracted mapped claim value.
pub const MAX_CLAIM_VALUE_BYTES: usize = 256;

const MIN_RSA_MODULUS_BITS: usize = 2048;
const MAX_RSA_MODULUS_BITS: usize = 8192;
/// Maximum public exponent supported by `ring` (33-bit odd integer).
const MAX_RSA_EXPONENT: u64 = (1u64 << 33) - 1;
const ED25519_SIG_BYTES: usize = 64;
const ES256_SIG_BYTES: usize = 64;

/// Explicit asymmetric JWS verification algorithm allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    RS256,
    ES256,
    EdDSA,
}

impl JwtAlgorithm {
    /// Parse an exact RFC 7518 JWS `alg` header string against the asymmetric allowlist.
    pub fn from_jws_alg(raw: &str) -> Result<Self, AuthError> {
        match raw {
            "RS256" => Ok(Self::RS256),
            "ES256" => Ok(Self::ES256),
            "EdDSA" => Ok(Self::EdDSA),
            other => Err(AuthError::DisallowedAlgorithm(sanitize_error_token(
                other, 32,
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::ES256 => "ES256",
            Self::EdDSA => "EdDSA",
        }
    }
}

impl fmt::Display for JwtAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authentication, JWKS, and claim-narrowing error types.
///
/// Error messages intentionally never echo raw JWTs or bearer secrets.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid JWT auth configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid JWT format: {0}")]
    InvalidTokenFormat(String),
    #[error("unsupported or disallowed JWT algorithm '{0}'")]
    DisallowedAlgorithm(String),
    #[error("JWT signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("JWT claim validation failed: {0}")]
    InvalidClaim(String),
    #[error("JWT expired")]
    TokenExpired,
    #[error("JWT not yet valid")]
    TokenNotYetValid,
    #[error("JWKS load or parse error: {0}")]
    JwksError(String),
    #[error("missing required mapped JWT claim '{claim}'")]
    MissingRequiredClaim { claim: String },
    #[error("invalid mapped JWT claim '{claim}': {reason}")]
    InvalidMappedClaim { claim: String, reason: String },
    #[error("caller scope denied: {0}")]
    ScopeDenied(String),
    #[error("narrowed policy validation failed: {0}")]
    PolicyValidation(#[from] PolicyError),
}

impl AuthError {
    /// Recommended HTTP status code for this authentication/authorization failure.
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::InvalidTokenFormat(_)
            | Self::DisallowedAlgorithm(_)
            | Self::InvalidSignature(_)
            | Self::InvalidClaim(_)
            | Self::TokenExpired
            | Self::TokenNotYetValid => 401,
            Self::MissingRequiredClaim { .. }
            | Self::InvalidMappedClaim { .. }
            | Self::ScopeDenied(_)
            | Self::PolicyValidation(_) => 403,
            Self::JwksError(_) => 503,
            Self::InvalidConfig(_) => 500,
        }
    }

    /// RFC 6750 §3.1 `error` token suitable for `WWW-Authenticate: Bearer ...`.
    pub fn oauth_error_code(&self) -> Option<&'static str> {
        match self {
            Self::InvalidTokenFormat(_)
            | Self::DisallowedAlgorithm(_)
            | Self::InvalidSignature(_)
            | Self::InvalidClaim(_)
            | Self::TokenExpired
            | Self::TokenNotYetValid => Some("invalid_token"),
            Self::MissingRequiredClaim { .. }
            | Self::InvalidMappedClaim { .. }
            | Self::ScopeDenied(_) => Some("insufficient_scope"),
            Self::JwksError(_) | Self::InvalidConfig(_) | Self::PolicyValidation(_) => None,
        }
    }
}

/// Source of trusted JWK Set verification keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JwksSource {
    /// Load JWKS JSON from a local regular file (refuses symlinks/reparse points and > 256 KiB).
    StaticFile(PathBuf),
    /// Fetch JWKS JSON from a remote HTTPS endpoint (or loopback HTTP only when explicitly enabled).
    HttpsUrl {
        url: String,
        #[serde(default)]
        allow_insecure_loopback: bool,
    },
}

fn default_true() -> bool {
    true
}

fn default_clock_skew_secs() -> u64 {
    DEFAULT_CLOCK_SKEW_SECS
}

fn default_jwks_cache_ttl_secs() -> u64 {
    DEFAULT_JWKS_CACHE_TTL_SECS
}

fn default_jwks_refresh_cooldown_secs() -> u64 {
    DEFAULT_JWKS_REFRESH_COOLDOWN_SECS
}

fn default_jwks_http_timeout_secs() -> u64 {
    DEFAULT_JWKS_HTTP_TIMEOUT_SECS
}

fn default_allowed_algorithms() -> BTreeSet<JwtAlgorithm> {
    BTreeSet::from([
        JwtAlgorithm::RS256,
        JwtAlgorithm::ES256,
        JwtAlgorithm::EdDSA,
    ])
}

/// Mapping from verified JWT claims to strictly monotonic [`PolicySpec`] scope bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaimMapping {
    /// Optional dot-separated claim path mapped to `scope.allowed_tenants` (e.g. `"org_id"`).
    #[serde(default)]
    pub tenant_claim: Option<String>,
    /// Optional dot-separated claim path mapped to `scope.allowed_entities` (e.g. `"sub"`).
    #[serde(default)]
    pub entity_claim: Option<String>,
    /// Optional dot-separated claim path mapped to `scope.allowed_prefixes` (e.g. `"workspace_prefix"`).
    #[serde(default)]
    pub prefix_claim: Option<String>,
    /// When `true` (default), missing/empty configured claim paths fail closed with `403`
    /// (`AuthError::MissingRequiredClaim`).
    #[serde(default = "default_true")]
    pub require_mapped_claims: bool,
}

impl Default for JwtClaimMapping {
    fn default() -> Self {
        Self {
            tenant_claim: None,
            entity_claim: None,
            prefix_claim: None,
            require_mapped_claims: true,
        }
    }
}

impl JwtClaimMapping {
    /// Validate any configured claim paths for syntax and bounded nesting depth.
    pub fn validate(&self) -> Result<(), AuthError> {
        for (label, opt) in [
            ("tenant_claim", &self.tenant_claim),
            ("entity_claim", &self.entity_claim),
            ("prefix_claim", &self.prefix_claim),
        ] {
            if let Some(ref path) = opt {
                validate_claim_path(path).map_err(|reason| {
                    AuthError::InvalidConfig(format!("invalid {label} path: {reason}"))
                })?;
            }
        }
        Ok(())
    }
}

/// Hardened configuration for [`JwtVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtAuthConfig {
    /// Exact required RFC 7519 `iss` value.
    pub issuer: String,
    /// Exact required RFC 7519 `aud` value.
    pub audience: String,
    /// Trusted JWKS source (`StaticFile` or `HttpsUrl`).
    pub jwks: JwksSource,
    /// Permitted clock skew in seconds (default `30s`, capped `<= 300s`).
    #[serde(default = "default_clock_skew_secs")]
    pub clock_skew_secs: u64,
    /// Cached JWKS TTL in seconds (default `300s`, bounded `10s..=3600s`).
    #[serde(default = "default_jwks_cache_ttl_secs")]
    pub jwks_cache_ttl_secs: u64,
    /// Cooldown in seconds between unknown-`kid` refreshes against `HttpsUrl` (default/min `10s`).
    #[serde(default = "default_jwks_refresh_cooldown_secs")]
    pub jwks_refresh_cooldown_secs: u64,
    /// HTTP I/O timeout in seconds for remote JWKS fetches (default `10s`, bounded `1s..=60s`).
    #[serde(default = "default_jwks_http_timeout_secs")]
    pub jwks_http_timeout_secs: u64,
    /// Allowed asymmetric verification algorithms (default `RS256`, `ES256`, `EdDSA`).
    #[serde(default = "default_allowed_algorithms")]
    pub allowed_algorithms: BTreeSet<JwtAlgorithm>,
    /// Per-caller claim-to-lease narrowing configuration.
    #[serde(default)]
    pub claim_mapping: JwtClaimMapping,
}

impl JwtAuthConfig {
    /// Construct a [`JwtAuthConfig`] with secure defaults.
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>, jwks: JwksSource) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            jwks,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            jwks_cache_ttl_secs: DEFAULT_JWKS_CACHE_TTL_SECS,
            jwks_refresh_cooldown_secs: DEFAULT_JWKS_REFRESH_COOLDOWN_SECS,
            jwks_http_timeout_secs: DEFAULT_JWKS_HTTP_TIMEOUT_SECS,
            allowed_algorithms: default_allowed_algorithms(),
            claim_mapping: JwtClaimMapping::default(),
        }
    }

    /// Validate all configuration bounds, URL TLS/loopback rules, and claim-mapping paths.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.issuer.is_empty()
            || self.issuer.len() > 1024
            || self
                .issuer
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_disallowed_claim_char(c))
        {
            return Err(AuthError::InvalidConfig(
                "issuer must be a non-empty bounded string without whitespace or control chars"
                    .into(),
            ));
        }
        if self.audience.is_empty()
            || self.audience.len() > 1024
            || self
                .audience
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_disallowed_claim_char(c))
        {
            return Err(AuthError::InvalidConfig(
                "audience must be a non-empty bounded string without whitespace or control chars"
                    .into(),
            ));
        }
        if self.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(AuthError::InvalidConfig(format!(
                "clock_skew_secs ({}) must be <= {MAX_CLOCK_SKEW_SECS}",
                self.clock_skew_secs
            )));
        }
        if !(MIN_JWKS_CACHE_TTL_SECS..=MAX_JWKS_CACHE_TTL_SECS).contains(&self.jwks_cache_ttl_secs)
        {
            return Err(AuthError::InvalidConfig(format!(
                "jwks_cache_ttl_secs ({}) must be in {MIN_JWKS_CACHE_TTL_SECS}..={MAX_JWKS_CACHE_TTL_SECS}",
                self.jwks_cache_ttl_secs
            )));
        }
        if !(DEFAULT_JWKS_REFRESH_COOLDOWN_SECS..=MAX_JWKS_CACHE_TTL_SECS)
            .contains(&self.jwks_refresh_cooldown_secs)
        {
            return Err(AuthError::InvalidConfig(format!(
                "jwks_refresh_cooldown_secs ({}) must be in {DEFAULT_JWKS_REFRESH_COOLDOWN_SECS}..={MAX_JWKS_CACHE_TTL_SECS}",
                self.jwks_refresh_cooldown_secs
            )));
        }
        if !(1..=MAX_JWKS_HTTP_TIMEOUT_SECS).contains(&self.jwks_http_timeout_secs) {
            return Err(AuthError::InvalidConfig(format!(
                "jwks_http_timeout_secs ({}) must be in 1..={MAX_JWKS_HTTP_TIMEOUT_SECS}",
                self.jwks_http_timeout_secs
            )));
        }
        if self.allowed_algorithms.is_empty() {
            return Err(AuthError::InvalidConfig(
                "allowed_algorithms must contain at least one asymmetric algorithm".into(),
            ));
        }
        validate_jwks_source(&self.jwks)?;
        self.claim_mapping.validate()?;
        Ok(())
    }
}

/// Cryptographically verified JWT caller identity and claims.
///
/// Intentionally omits the raw JWT string so debug/audit logs can never leak bearer credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedJwtCaller {
    pub issuer: String,
    pub subject: Option<String>,
    pub audience: Vec<String>,
    pub expires_at: i64,
    pub not_before: Option<i64>,
    pub issued_at: Option<i64>,
    pub jti: Option<String>,
    pub key_id: Option<String>,
    pub algorithm: JwtAlgorithm,
    /// Scrubbed deterministic BLAKE3 digest of `"{iss}\0{sub}"` for telemetry and audit receipts.
    pub principal_hash: String,
    /// Verified decoded JSON payload claims.
    pub claims: Value,
}

/// Cryptographic Hop-1 attenuation plan derived from a verified JWT caller and
/// [`JwtClaimMapping`], paired with a scope-bound session owner hash that remains stable
/// across token `exp` refreshes while changing whenever `(iss, sub)` or mapped scope changes.
#[derive(Debug, Clone)]
pub struct CallerAttenuationPlan {
    pub delta: AttenuationDelta,
    pub owner_binding_hash: String,
    pub jwt_expires_at: Timestamp,
}

#[derive(Debug, Clone)]
enum JwkKeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { uncompressed_point: [u8; 65] },
    Ed25519 { public_key: [u8; 32] },
}

#[derive(Debug, Clone)]
struct ParsedJwk {
    kid: Option<String>,
    alg: Option<JwtAlgorithm>,
    material: JwkKeyMaterial,
}

impl ParsedJwk {
    fn supports_algorithm(&self, alg: JwtAlgorithm) -> bool {
        if self.alg.is_some_and(|jwk_alg| jwk_alg != alg) {
            return false;
        }
        matches!(
            (alg, &self.material),
            (JwtAlgorithm::RS256, JwkKeyMaterial::Rsa { .. })
                | (JwtAlgorithm::ES256, JwkKeyMaterial::EcP256 { .. })
                | (JwtAlgorithm::EdDSA, JwkKeyMaterial::Ed25519 { .. })
        )
    }

    fn verify(&self, alg: JwtAlgorithm, signing_input: &[u8], signature: &[u8]) -> bool {
        if !self.supports_algorithm(alg) {
            return false;
        }
        match (&self.material, alg) {
            (JwkKeyMaterial::Rsa { n, e }, JwtAlgorithm::RS256) => {
                let comps = RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                };
                comps
                    .verify(
                        &signature::RSA_PKCS1_2048_8192_SHA256,
                        signing_input,
                        signature,
                    )
                    .is_ok()
            }
            (JwkKeyMaterial::EcP256 { uncompressed_point }, JwtAlgorithm::ES256) => {
                if signature.len() != ES256_SIG_BYTES {
                    return false;
                }
                let pk = UnparsedPublicKey::new(
                    &signature::ECDSA_P256_SHA256_FIXED,
                    uncompressed_point.as_slice(),
                );
                pk.verify(signing_input, signature).is_ok()
            }
            (JwkKeyMaterial::Ed25519 { public_key }, JwtAlgorithm::EdDSA) => {
                if signature.len() != ED25519_SIG_BYTES {
                    return false;
                }
                let pk = UnparsedPublicKey::new(&signature::ED25519, public_key.as_slice());
                pk.verify(signing_input, signature).is_ok()
            }
            _ => false,
        }
    }
}

struct JwksCache {
    keys: Vec<ParsedJwk>,
    loaded_at: Option<Instant>,
    last_unknown_kid_refresh_at: Option<Instant>,
    last_failed_refresh_at: Option<Instant>,
}

impl JwksCache {
    fn empty() -> Self {
        Self {
            keys: Vec::new(),
            loaded_at: None,
            last_unknown_kid_refresh_at: None,
            last_failed_refresh_at: None,
        }
    }
}

/// Thread-safe OIDC / JWT verifier backed by a cached [`JwksSource`].
pub struct JwtVerifier {
    config: JwtAuthConfig,
    cache: RwLock<JwksCache>,
    refresh_lock: Mutex<()>,
    shutdown: Option<Arc<AtomicBool>>,
}

impl fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("issuer", &self.config.issuer)
            .field("audience", &self.config.audience)
            .field("allowed_algorithms", &self.config.allowed_algorithms)
            .finish()
    }
}

impl JwtVerifier {
    /// Validate `config` and construct a new [`JwtVerifier`] with an empty JWKS cache.
    pub fn new(config: JwtAuthConfig) -> Result<Self, AuthError> {
        config.validate()?;
        Ok(Self {
            config,
            cache: RwLock::new(JwksCache::empty()),
            refresh_lock: Mutex::new(()),
            shutdown: None,
        })
    }

    /// Attach a cooperative shutdown flag observed by remote JWKS HTTP refreshes.
    pub fn with_shutdown(mut self, shutdown: Arc<AtomicBool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    /// Access the validated [`JwtAuthConfig`].
    pub fn config(&self) -> &JwtAuthConfig {
        &self.config
    }

    /// Eagerly load and cache the configured JWKS, returning the number of usable verification keys.
    pub fn prefetch_jwks(&self) -> Result<usize, AuthError> {
        let _refresh_guard = self
            .refresh_lock
            .lock()
            .map_err(|_| AuthError::JwksError("JWKS refresh lock poisoned".into()))?;
        let http_timeout = Duration::from_secs(self.config.jwks_http_timeout_secs);
        match load_jwks_from_source(&self.config.jwks, http_timeout, self.shutdown.as_ref()) {
            Ok(keys) => {
                let count = keys.len();
                let mut cache = self
                    .cache
                    .write()
                    .map_err(|_| AuthError::JwksError("JWKS cache lock poisoned".into()))?;
                cache.keys = keys;
                cache.loaded_at = Some(Instant::now());
                cache.last_failed_refresh_at = None;
                Ok(count)
            }
            Err(err) => {
                if let Ok(mut cache) = self.cache.write() {
                    cache.last_failed_refresh_at = Some(Instant::now());
                }
                Err(err)
            }
        }
    }

    /// Verify a compact JWS/JWT bearer token against the current wall clock (`Timestamp::now()`).
    pub fn verify_token(&self, token: &str) -> Result<VerifiedJwtCaller, AuthError> {
        self.verify_token_at(token, Timestamp::now().as_second())
    }

    /// Verify a compact JWS/JWT bearer token against an explicit UNIX timestamp (`now_epoch_secs`).
    pub fn verify_token_at(
        &self,
        token: &str,
        now_epoch_secs: i64,
    ) -> Result<VerifiedJwtCaller, AuthError> {
        // 1. Wire-size and compact JWS framing validation before any Base64 decoding.
        if token.is_empty() {
            return Err(AuthError::InvalidTokenFormat("JWT is empty".into()));
        }
        if token.len() > MAX_JWT_BYTES {
            return Err(AuthError::InvalidTokenFormat(format!(
                "JWT exceeds maximum wire size of {MAX_JWT_BYTES} bytes"
            )));
        }
        if !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(AuthError::InvalidTokenFormat(
                "JWT contains invalid characters, padding, or whitespace".into(),
            ));
        }

        let mut parts = token.split('.');
        let header_b64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::InvalidTokenFormat("missing JWS header segment".into()))?;
        let payload_b64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::InvalidTokenFormat("missing JWS payload segment".into()))?;
        let sig_b64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::InvalidTokenFormat("missing JWS signature segment".into()))?;
        if parts.next().is_some() {
            return Err(AuthError::InvalidTokenFormat(
                "JWT must contain exactly 3 dot-separated segments".into(),
            ));
        }
        let signing_input = &token.as_bytes()[..header_b64.len() + 1 + payload_b64.len()];

        // 2. Decode and strictly validate JWS protected header.
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| AuthError::InvalidTokenFormat("invalid Base64url JWS header".into()))?;
        let header_map = parse_json_object_no_duplicate_keys(&header_bytes, "JWS header")?;

        if header_map.contains_key("crit") {
            return Err(AuthError::InvalidTokenFormat(
                "unsupported JWS critical ('crit') header parameter".into(),
            ));
        }

        let alg_raw = header_map
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AuthError::InvalidTokenFormat("JWS header missing string 'alg' parameter".into())
            })?;
        let alg = JwtAlgorithm::from_jws_alg(alg_raw)?;
        if !self.config.allowed_algorithms.contains(&alg) {
            return Err(AuthError::DisallowedAlgorithm(alg.to_string()));
        }

        let kid = match header_map.get("kid") {
            None => None,
            Some(Value::String(s)) => {
                validate_header_token(s, 256, "kid")?;
                Some(s.clone())
            }
            Some(_) => {
                return Err(AuthError::InvalidTokenFormat(
                    "JWS header 'kid' must be a non-empty string".into(),
                ));
            }
        };

        if let Some(typ_val) = header_map.get("typ") {
            let typ = typ_val.as_str().ok_or_else(|| {
                AuthError::InvalidTokenFormat("JWS header 'typ' must be a string".into())
            })?;
            validate_header_token(typ, 64, "typ")?;
        }

        // 3. Decode signature bytes and check algorithm-specific length bounds before crypto.
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| AuthError::InvalidTokenFormat("invalid Base64url JWS signature".into()))?;
        validate_signature_byte_len(alg, sig_bytes.len())?;

        // 4. Cryptographically verify signature against cached JWKS (with rate-limited rotation on unknown `kid`).
        self.verify_signature_with_cache(alg, kid.as_deref(), signing_input, &sig_bytes)?;

        // 5. Decode payload and strictly validate RFC 7519 claims ONLY after signature passes.
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| AuthError::InvalidTokenFormat("invalid Base64url JWT payload".into()))?;
        let payload_map = parse_json_object_no_duplicate_keys(&payload_bytes, "JWT payload")?;
        validate_rfc7519_claims(&self.config, payload_map, alg, kid, now_epoch_secs)
    }

    /// Verify `token` and immediately produce a strictly narrowed per-caller [`PolicySpec`]
    /// using [`JwtAuthConfig::claim_mapping`] against the current wall clock.
    pub fn verify_and_narrow_policy(
        &self,
        token: &str,
        base_policy: &PolicySpec,
    ) -> Result<(VerifiedJwtCaller, PolicySpec), AuthError> {
        let now = Timestamp::now().as_second();
        self.verify_and_narrow_policy_at(token, base_policy, now)
    }

    /// Deterministic-clock variant of [`Self::verify_and_narrow_policy`].
    pub fn verify_and_narrow_policy_at(
        &self,
        token: &str,
        base_policy: &PolicySpec,
        now_epoch_secs: i64,
    ) -> Result<(VerifiedJwtCaller, PolicySpec), AuthError> {
        let verified = self.verify_token_at(token, now_epoch_secs)?;
        let narrowed = narrow_policy_for_caller_at(
            base_policy,
            &verified,
            &self.config.claim_mapping,
            now_epoch_secs,
        )?;
        Ok((verified, narrowed))
    }

    fn verify_signature_with_cache(
        &self,
        alg: JwtAlgorithm,
        kid: Option<&str>,
        signing_input: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), AuthError> {
        let cache_ttl = Duration::from_secs(self.config.jwks_cache_ttl_secs);
        let refresh_cooldown = Duration::from_secs(self.config.jwks_refresh_cooldown_secs);
        let failure_backoff = refresh_cooldown.min(Duration::from_secs(5));
        let http_timeout = Duration::from_secs(self.config.jwks_http_timeout_secs);

        // Fast path: acquire read lock ONLY — zero network/file I/O under read lock.
        let (mut candidates, needs_ttl_load) = {
            let cache = self
                .cache
                .read()
                .map_err(|_| AuthError::JwksError("JWKS cache lock poisoned".into()))?;
            if cache.loaded_at.is_some_and(|ts| ts.elapsed() < cache_ttl) {
                (select_candidate_keys(&cache.keys, alg, kid), false)
            } else {
                (Vec::new(), true)
            }
        };

        // Cold-cache / TTL-expiry refresh path: single-flight under `refresh_lock` with zero
        // cache lock held during I/O, plus failure backoff to prevent IdP stampedes.
        let mut refreshed_now = false;
        if needs_ttl_load {
            let _refresh_guard = self
                .refresh_lock
                .lock()
                .map_err(|_| AuthError::JwksError("JWKS refresh lock poisoned".into()))?;

            let cached_after_wait = {
                let cache = self
                    .cache
                    .read()
                    .map_err(|_| AuthError::JwksError("JWKS cache lock poisoned".into()))?;
                if cache.loaded_at.is_some_and(|ts| ts.elapsed() < cache_ttl) {
                    Ok(Some(select_candidate_keys(&cache.keys, alg, kid)))
                } else if self
                    .shutdown
                    .as_ref()
                    .is_some_and(|s| s.load(Ordering::Acquire))
                {
                    Err(AuthError::JwksError(
                        "JWKS refresh aborted by shutdown".into(),
                    ))
                } else if cache
                    .last_failed_refresh_at
                    .is_some_and(|ts| ts.elapsed() < failure_backoff)
                {
                    Err(AuthError::JwksError(
                        "JWKS refresh in failure backoff".into(),
                    ))
                } else {
                    Ok(None)
                }
            }?;

            if let Some(found) = cached_after_wait {
                candidates = found;
                refreshed_now = true;
            } else {
                match load_jwks_from_source(&self.config.jwks, http_timeout, self.shutdown.as_ref())
                {
                    Ok(keys) => {
                        let selected = select_candidate_keys(&keys, alg, kid);
                        let mut cache = self
                            .cache
                            .write()
                            .map_err(|_| AuthError::JwksError("JWKS cache lock poisoned".into()))?;
                        cache.keys = keys;
                        cache.loaded_at = Some(Instant::now());
                        cache.last_failed_refresh_at = None;
                        candidates = selected;
                        refreshed_now = true;
                    }
                    Err(err) => {
                        if let Ok(mut cache) = self.cache.write() {
                            cache.last_failed_refresh_at = Some(Instant::now());
                        }
                        return Err(err);
                    }
                }
            }
        }

        // Unknown-`kid` rotation path on `HttpsUrl`: single-flight under `refresh_lock` while
        // concurrent readers keep serving cached keys from `self.cache.read()` unblocked.
        if candidates.is_empty()
            && kid.is_some()
            && !refreshed_now
            && matches!(self.config.jwks, JwksSource::HttpsUrl { .. })
        {
            let _refresh_guard = self
                .refresh_lock
                .lock()
                .map_err(|_| AuthError::JwksError("JWKS refresh lock poisoned".into()))?;

            enum UnknownKidAction {
                UseCached(Vec<ParsedJwk>),
                Fetch,
                Skip,
            }

            let action = {
                let cache = self
                    .cache
                    .read()
                    .map_err(|_| AuthError::JwksError("JWKS cache lock poisoned".into()))?;
                let current = select_candidate_keys(&cache.keys, alg, kid);
                if !current.is_empty() {
                    Ok(UnknownKidAction::UseCached(current))
                } else {
                    let cooldown_elapsed = cache
                        .last_unknown_kid_refresh_at
                        .is_none_or(|ts| ts.elapsed() >= refresh_cooldown);
                    if !cooldown_elapsed {
                        Ok(UnknownKidAction::Skip)
                    } else if self
                        .shutdown
                        .as_ref()
                        .is_some_and(|s| s.load(Ordering::Acquire))
                    {
                        Err(AuthError::JwksError(
                            "JWKS refresh aborted by shutdown".into(),
                        ))
                    } else if cache
                        .last_failed_refresh_at
                        .is_some_and(|ts| ts.elapsed() < failure_backoff)
                    {
                        Err(AuthError::JwksError(
                            "JWKS refresh in failure backoff".into(),
                        ))
                    } else {
                        Ok(UnknownKidAction::Fetch)
                    }
                }
            }?;

            match action {
                UnknownKidAction::UseCached(found) => {
                    candidates = found;
                }
                UnknownKidAction::Skip => {}
                UnknownKidAction::Fetch => {
                    match load_jwks_from_source(
                        &self.config.jwks,
                        http_timeout,
                        self.shutdown.as_ref(),
                    ) {
                        Ok(keys) => {
                            let selected = select_candidate_keys(&keys, alg, kid);
                            let now = Instant::now();
                            let mut cache = self.cache.write().map_err(|_| {
                                AuthError::JwksError("JWKS cache lock poisoned".into())
                            })?;
                            cache.keys = keys;
                            cache.loaded_at = Some(now);
                            cache.last_failed_refresh_at = None;
                            cache.last_unknown_kid_refresh_at = Some(now);
                            candidates = selected;
                        }
                        Err(err) => {
                            let now = Instant::now();
                            if let Ok(mut cache) = self.cache.write() {
                                cache.last_failed_refresh_at = Some(now);
                                cache.last_unknown_kid_refresh_at = Some(now);
                            }
                            return Err(err);
                        }
                    }
                }
            }
        }

        if candidates.is_empty() {
            return Err(AuthError::InvalidSignature(
                "no matching JWKS verification key for token algorithm/kid".into(),
            ));
        }

        for key in candidates.iter().take(MAX_KEY_VERIFY_ATTEMPTS) {
            if key.verify(alg, signing_input, sig_bytes) {
                return Ok(());
            }
        }

        Err(AuthError::InvalidSignature(
            "cryptographic signature verification failed".into(),
        ))
    }
}

fn select_candidate_keys(
    keys: &[ParsedJwk],
    alg: JwtAlgorithm,
    kid: Option<&str>,
) -> Vec<ParsedJwk> {
    match kid {
        Some(target_kid) => keys
            .iter()
            .filter(|k| k.kid.as_deref() == Some(target_kid) && k.supports_algorithm(alg))
            .take(MAX_KEY_VERIFY_ATTEMPTS)
            .cloned()
            .collect(),
        None => keys
            .iter()
            .filter(|k| k.supports_algorithm(alg))
            .take(MAX_KEY_VERIFY_ATTEMPTS)
            .cloned()
            .collect(),
    }
}

fn validate_signature_byte_len(alg: JwtAlgorithm, len: usize) -> Result<(), AuthError> {
    match alg {
        JwtAlgorithm::ES256 => {
            if len != ES256_SIG_BYTES {
                return Err(AuthError::InvalidSignature(format!(
                    "ES256 signature must be exact {ES256_SIG_BYTES} bytes (r||s)"
                )));
            }
        }
        JwtAlgorithm::EdDSA => {
            if len != ED25519_SIG_BYTES {
                return Err(AuthError::InvalidSignature(format!(
                    "EdDSA signature must be exact {ED25519_SIG_BYTES} bytes"
                )));
            }
        }
        JwtAlgorithm::RS256 => {
            let min_bytes = MIN_RSA_MODULUS_BITS / 8;
            let max_bytes = MAX_RSA_MODULUS_BITS / 8;
            if !(min_bytes..=max_bytes).contains(&len) {
                return Err(AuthError::InvalidSignature(format!(
                    "RS256 signature length must be in {min_bytes}..={max_bytes} bytes"
                )));
            }
        }
    }
    Ok(())
}

fn validate_rfc7519_claims(
    config: &JwtAuthConfig,
    payload_map: Map<String, Value>,
    algorithm: JwtAlgorithm,
    key_id: Option<String>,
    now_epoch_secs: i64,
) -> Result<VerifiedJwtCaller, AuthError> {
    let skew = i64::try_from(config.clock_skew_secs).unwrap_or(MAX_CLOCK_SKEW_SECS as i64);

    // `exp` is REQUIRED and must be an exact positive JSON integer (UNIX seconds).
    let exp = extract_exact_i64_claim(&payload_map, "exp")?
        .ok_or_else(|| AuthError::InvalidClaim("missing required 'exp' claim".into()))?;
    if exp <= 0 {
        return Err(AuthError::InvalidClaim("'exp' must be positive".into()));
    }
    if now_epoch_secs.saturating_sub(skew) >= exp {
        return Err(AuthError::TokenExpired);
    }

    // `nbf` (if present): must be an exact integer, <= `exp`, and not in the future beyond clock skew.
    let nbf = extract_exact_i64_claim(&payload_map, "nbf")?;
    if let Some(nbf_secs) = nbf {
        if nbf_secs > exp {
            return Err(AuthError::InvalidClaim("JWT nbf exceeds exp".into()));
        }
        if now_epoch_secs.saturating_add(skew) < nbf_secs {
            return Err(AuthError::TokenNotYetValid);
        }
    }

    // `iat` (if present): must be an exact integer and not future-dated past `now + skew + 300`.
    let iat = extract_exact_i64_claim(&payload_map, "iat")?;
    if let Some(iat_secs) = iat {
        let max_iat = now_epoch_secs
            .saturating_add(skew)
            .saturating_add(MAX_FUTURE_IAT_GRACE_SECS);
        if iat_secs > max_iat {
            return Err(AuthError::InvalidClaim(
                "'iat' claim is too far in the future".into(),
            ));
        }
    }

    // `iss` is REQUIRED and must exactly match configured `issuer`.
    let iss = payload_map
        .get("iss")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::InvalidClaim("missing required string 'iss' claim".into()))?;
    if iss != config.issuer {
        return Err(AuthError::InvalidClaim(
            "'iss' claim does not match configured issuer".into(),
        ));
    }

    // `aud` is REQUIRED and accepts either a JSON string or an array of JSON strings.
    let aud_val = payload_map
        .get("aud")
        .ok_or_else(|| AuthError::InvalidClaim("missing required 'aud' claim".into()))?;
    let audience = match aud_val {
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        Value::Array(items) if !items.is_empty() && items.len() <= MAX_CLAIM_VALUES => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                    AuthError::InvalidClaim(
                        "'aud' array must contain only non-empty strings".into(),
                    )
                })?;
                out.push(s.to_string());
            }
            out
        }
        _ => {
            return Err(AuthError::InvalidClaim(
                "'aud' must be a non-empty string or bounded array of non-empty strings".into(),
            ));
        }
    };
    if !audience.iter().any(|a| a == &config.audience) {
        return Err(AuthError::InvalidClaim(
            "'aud' claim does not match configured audience".into(),
        ));
    }

    // `sub` is REQUIRED and must be a non-empty bounded string (<= 256 chars, no control/BiDi chars).
    let subject_str = match payload_map.get("sub") {
        None => {
            return Err(AuthError::InvalidClaim(
                "missing required 'sub' claim".into(),
            ));
        }
        Some(Value::String(s)) => {
            validate_bounded_claim_identifier(s, MAX_SUBJECT_CHARS, "sub")?;
            s.clone()
        }
        Some(_) => {
            return Err(AuthError::InvalidClaim(
                "'sub' claim must be a non-empty string".into(),
            ));
        }
    };

    // `jti` (if present): non-empty bounded string without control/BiDi chars.
    let jti = match payload_map.get("jti") {
        None => None,
        Some(Value::String(s)) => {
            validate_bounded_claim_identifier(s, MAX_SUBJECT_CHARS, "jti")?;
            Some(s.clone())
        }
        Some(_) => {
            return Err(AuthError::InvalidClaim(
                "'jti' claim must be a non-empty string".into(),
            ));
        }
    };

    let principal_hash = blake3::hash(format!("{iss}\0{subject_str}").as_bytes())
        .to_hex()
        .to_string();

    Ok(VerifiedJwtCaller {
        issuer: iss.to_string(),
        subject: Some(subject_str),
        audience,
        expires_at: exp,
        not_before: nbf,
        issued_at: iat,
        jti,
        key_id,
        algorithm,
        principal_hash,
        claims: Value::Object(payload_map),
    })
}

fn extract_exact_i64_claim(map: &Map<String, Value>, name: &str) -> Result<Option<i64>, AuthError> {
    match map.get(name) {
        None => Ok(None),
        Some(Value::Number(n)) => {
            // Reject floating-point numeric claims (e.g. `1700000000.5`) — RFC 7519 NumericDate
            // must be an integer UNIX timestamp in strict mode.
            if let Some(i) = n.as_i64() {
                Ok(Some(i))
            } else {
                Err(AuthError::InvalidClaim(format!(
                    "'{name}' claim must be an integer UNIX timestamp"
                )))
            }
        }
        Some(_) => Err(AuthError::InvalidClaim(format!(
            "'{name}' claim must be an integer UNIX timestamp"
        ))),
    }
}

fn validate_bounded_claim_identifier(
    s: &str,
    max_chars: usize,
    name: &str,
) -> Result<(), AuthError> {
    if s.is_empty() {
        return Err(AuthError::InvalidClaim(format!(
            "'{name}' claim must not be empty"
        )));
    }
    if s.chars().count() > max_chars {
        return Err(AuthError::InvalidClaim(format!(
            "'{name}' claim exceeds maximum length of {max_chars} characters"
        )));
    }
    if s.chars().any(is_disallowed_claim_char) {
        return Err(AuthError::InvalidClaim(format!(
            "'{name}' claim contains disallowed control or BiDi characters"
        )));
    }
    Ok(())
}

fn validate_header_token(s: &str, max_bytes: usize, name: &str) -> Result<(), AuthError> {
    if s.is_empty() || s.len() > max_bytes || s.chars().any(is_disallowed_claim_char) {
        return Err(AuthError::InvalidTokenFormat(format!(
            "JWS header '{name}' is empty, oversized, or contains disallowed characters"
        )));
    }
    Ok(())
}

// ============================================================================
// JWKS Source Validation, Safe File/HTTPS Loading, and JWK Parsing
// ============================================================================

fn validate_jwks_source(source: &JwksSource) -> Result<(), AuthError> {
    match source {
        JwksSource::StaticFile(path) => {
            if path.as_os_str().is_empty() {
                return Err(AuthError::InvalidConfig(
                    "JWKS static file path must be non-empty".into(),
                ));
            }
            Ok(())
        }
        JwksSource::HttpsUrl {
            url,
            allow_insecure_loopback,
        } => {
            let parsed = parse_http_url(url)
                .map_err(|e| AuthError::InvalidConfig(format!("invalid JWKS URL: {e}")))?;
            if !parsed.is_https
                && (!*allow_insecure_loopback || !is_loopback_url_host(&parsed.host))
            {
                return Err(AuthError::InvalidConfig(
                    "JWKS URL must use https:// (plain http:// is permitted only for loopback hosts with allow_insecure_loopback=true)".into(),
                ));
            }
            Ok(())
        }
    }
}

fn is_loopback_url_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    IpAddr::from_str(stripped).is_ok_and(|ip| ip.is_loopback())
}

fn load_jwks_from_source(
    source: &JwksSource,
    http_timeout: Duration,
    shutdown: Option<&Arc<AtomicBool>>,
) -> Result<Vec<ParsedJwk>, AuthError> {
    if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
        return Err(AuthError::JwksError(
            "JWKS refresh aborted by shutdown".into(),
        ));
    }
    let raw_bytes = match source {
        JwksSource::StaticFile(path) => read_static_jwks_file(path)?,
        JwksSource::HttpsUrl {
            url,
            allow_insecure_loopback,
        } => {
            // Re-validate TLS/loopback invariant before every outbound network fetch.
            validate_jwks_source(&JwksSource::HttpsUrl {
                url: url.clone(),
                allow_insecure_loopback: *allow_insecure_loopback,
            })?;
            let headers = vec![("Accept".to_string(), "application/json".to_string())];
            let (status, _resp_headers, body) = http_request_with_options(
                "GET",
                url,
                &headers,
                None,
                MAX_JWKS_BYTES,
                http_timeout,
                shutdown.cloned(),
                None,
                true,
            )
            .map_err(|e| AuthError::JwksError(format!("JWKS HTTP fetch failed: {e}")))?;
            if status != 200 {
                return Err(AuthError::JwksError(format!(
                    "JWKS endpoint returned unexpected HTTP status {status} (expected 200; redirects are not followed)"
                )));
            }
            if body.is_empty() || body.len() > MAX_JWKS_BYTES {
                return Err(AuthError::JwksError(format!(
                    "JWKS HTTP response body is empty or exceeds {MAX_JWKS_BYTES} bytes"
                )));
            }
            body
        }
    };
    parse_jwks_json(&raw_bytes)
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "ios"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        0o400000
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
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "ios",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k"
            )
        )
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        0x0004
    } else if cfg!(all(
        target_os = "linux",
        any(target_arch = "mips", target_arch = "mips64")
    )) {
        0x0080
    } else if cfg!(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    )) {
        0x4000
    } else if cfg!(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    )) {
        0o4000
    } else {
        0
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    let is_reparse = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    };
    #[cfg(not(windows))]
    let is_reparse = false;
    meta.file_type().is_symlink() || is_reparse
}

fn read_static_jwks_file(path: &Path) -> Result<Vec<u8>, AuthError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        AuthError::JwksError(format!(
            "failed to inspect JWKS file {}: {e}",
            path.display()
        ))
    })?;
    if is_symlink_or_reparse(&lmeta) {
        return Err(AuthError::JwksError(format!(
            "refusing to read JWKS from symlink or reparse point: {}",
            path.display()
        )));
    }
    if !lmeta.file_type().is_file() {
        return Err(AuthError::JwksError(format!(
            "refusing to read JWKS from non-regular file: {}",
            path.display()
        )));
    }
    if lmeta.len() > MAX_JWKS_BYTES as u64 {
        return Err(AuthError::JwksError(format!(
            "JWKS file {} exceeds maximum size of {MAX_JWKS_BYTES} bytes",
            path.display()
        )));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT prevents CreateFileW from silently traversing a
        // symlink/junction swapped in between `symlink_metadata` and `open`.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = open_opts.open(path).map_err(|e| {
        AuthError::JwksError(format!("failed to open JWKS file {}: {e}", path.display()))
    })?;

    let fmeta = file.metadata().map_err(|e| {
        AuthError::JwksError(format!(
            "failed to inspect opened JWKS handle {}: {e}",
            path.display()
        ))
    })?;
    if is_symlink_or_reparse(&fmeta) || !fmeta.file_type().is_file() {
        return Err(AuthError::JwksError(format!(
            "opened JWKS handle is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        let post_lmeta = fs::symlink_metadata(path).map_err(|e| {
            AuthError::JwksError(format!(
                "failed to re-inspect JWKS file {} post-open: {e}",
                path.display()
            ))
        })?;
        if is_symlink_or_reparse(&post_lmeta) || !post_lmeta.file_type().is_file() {
            return Err(AuthError::JwksError(format!(
                "JWKS file {} changed to symlink/reparse point or non-regular file during open",
                path.display()
            )));
        }
    }
    if fmeta.len() > MAX_JWKS_BYTES as u64 {
        return Err(AuthError::JwksError(format!(
            "JWKS file {} exceeds maximum size of {MAX_JWKS_BYTES} bytes",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(AuthError::JwksError(format!(
                "JWKS file {} changed during open (TOCTOU detected)",
                path.display()
            )));
        }
    }

    let mut buf = Vec::new();
    file.take((MAX_JWKS_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            AuthError::JwksError(format!("failed to read JWKS file {}: {e}", path.display()))
        })?;
    if buf.is_empty() || buf.len() > MAX_JWKS_BYTES {
        return Err(AuthError::JwksError(format!(
            "JWKS file {} is empty or exceeds {MAX_JWKS_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

fn parse_jwks_json(bytes: &[u8]) -> Result<Vec<ParsedJwk>, AuthError> {
    if bytes.is_empty() || bytes.len() > MAX_JWKS_BYTES {
        return Err(AuthError::JwksError(format!(
            "JWKS JSON size out of bounds (1..={MAX_JWKS_BYTES} bytes)"
        )));
    }
    let root = parse_json_object_no_duplicate_keys(bytes, "JWKS")
        .map_err(|e| AuthError::JwksError(e.to_string()))?;
    let keys_arr = root
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| AuthError::JwksError("JWKS document missing 'keys' array".into()))?;
    if keys_arr.len() > MAX_JWKS_KEYS {
        return Err(AuthError::JwksError(format!(
            "JWKS contains {} keys, exceeding maximum of {MAX_JWKS_KEYS}",
            keys_arr.len()
        )));
    }

    let mut usable = Vec::new();
    let mut last_rejection: Option<String> = None;
    for raw_jwk in keys_arr {
        match parse_single_jwk(raw_jwk) {
            Ok(Some(parsed)) => usable.push(parsed),
            Ok(None) => {}
            Err(reason) => last_rejection = Some(reason),
        }
    }

    if usable.is_empty() {
        let detail = last_rejection.unwrap_or_else(|| "keys array had no usable keys".into());
        return Err(AuthError::JwksError(format!(
            "JWKS contains no valid RS256/ES256/EdDSA signature verification keys ({detail})"
        )));
    }
    Ok(usable)
}

/// Parse one JWK entry.
/// - Returns `Ok(Some(ParsedJwk))` for valid asymmetric verification keys (`RS256`/`ES256`/`EdDSA`).
/// - Returns `Ok(None)` for standard non-signature encryption keys (`use == "enc"`).
/// - Returns `Err(reason)` for disallowed/malformed keys (never admitted into the verification cache).
fn parse_single_jwk(raw: &Value) -> Result<Option<ParsedJwk>, String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "JWK entry must be a JSON object".to_string())?;

    // If `use` is present, it MUST be `"sig"` for verification keys; skip standard `"enc"` keys.
    if let Some(use_val) = obj.get("use") {
        let use_str = use_val
            .as_str()
            .ok_or_else(|| "JWK 'use' parameter must be a string".to_string())?;
        if use_str == "enc" {
            return Ok(None);
        }
        if use_str != "sig" {
            return Err(format!(
                "JWK 'use' must be 'sig', got '{}'",
                sanitize_error_token(use_str, 32)
            ));
        }
    }

    // If `key_ops` is present, it MUST be a string array containing `"verify"`.
    if let Some(ops_val) = obj.get("key_ops") {
        let ops = ops_val
            .as_array()
            .ok_or_else(|| "JWK 'key_ops' must be an array of strings".to_string())?;
        if ops.is_empty() {
            return Err("JWK 'key_ops' must not be empty".into());
        }
        let mut has_verify = false;
        for op in ops {
            let op_str = op
                .as_str()
                .ok_or_else(|| "JWK 'key_ops' entries must be strings".to_string())?;
            if op_str == "verify" {
                has_verify = true;
            }
        }
        if !has_verify {
            return Err("JWK 'key_ops' does not permit 'verify'".into());
        }
    }

    let kid = match obj.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.is_empty() || s.len() > 256 || s.chars().any(is_disallowed_claim_char) {
                return Err("JWK 'kid' is empty, oversized, or contains disallowed chars".into());
            }
            Some(s.clone())
        }
        Some(_) => return Err("JWK 'kid' must be a string".into()),
    };

    let alg = match obj.get("alg") {
        None => None,
        Some(Value::String(s)) => Some(
            JwtAlgorithm::from_jws_alg(s)
                .map_err(|_| format!("unsupported JWK alg '{}'", sanitize_error_token(s, 32)))?,
        ),
        Some(_) => return Err("JWK 'alg' must be a string".into()),
    };

    let kty = obj
        .get("kty")
        .and_then(Value::as_str)
        .ok_or_else(|| "JWK missing string 'kty'".to_string())?;

    let material = match kty {
        "RSA" => {
            if let Some(a) = alg.filter(|&a| a != JwtAlgorithm::RS256) {
                return Err(format!("RSA JWK cannot declare alg '{a}'"));
            }
            let n_b64 = obj
                .get("n")
                .and_then(Value::as_str)
                .ok_or_else(|| "RSA JWK missing string 'n'".to_string())?;
            let e_b64 = obj
                .get("e")
                .and_then(Value::as_str)
                .ok_or_else(|| "RSA JWK missing string 'e'".to_string())?;
            let n = decode_rsa_modulus(n_b64)?;
            let e = decode_rsa_exponent(e_b64)?;
            JwkKeyMaterial::Rsa { n, e }
        }
        "EC" => {
            if let Some(a) = alg.filter(|&a| a != JwtAlgorithm::ES256) {
                return Err(format!("EC JWK cannot declare alg '{a}'"));
            }
            let crv = obj
                .get("crv")
                .and_then(Value::as_str)
                .ok_or_else(|| "EC JWK missing string 'crv'".to_string())?;
            if crv != "P-256" {
                return Err(format!(
                    "unsupported EC curve '{}'",
                    sanitize_error_token(crv, 32)
                ));
            }
            let x_b64 = obj
                .get("x")
                .and_then(Value::as_str)
                .ok_or_else(|| "EC JWK missing string 'x'".to_string())?;
            let y_b64 = obj
                .get("y")
                .and_then(Value::as_str)
                .ok_or_else(|| "EC JWK missing string 'y'".to_string())?;
            let x = decode_p256_coord(x_b64, "x")?;
            let y = decode_p256_coord(y_b64, "y")?;
            let mut uncompressed_point = [0u8; 65];
            uncompressed_point[0] = 0x04;
            uncompressed_point[1..33].copy_from_slice(&x);
            uncompressed_point[33..65].copy_from_slice(&y);
            JwkKeyMaterial::EcP256 { uncompressed_point }
        }
        "OKP" => {
            if let Some(a) = alg.filter(|&a| a != JwtAlgorithm::EdDSA) {
                return Err(format!("OKP JWK cannot declare alg '{a}'"));
            }
            let crv = obj
                .get("crv")
                .and_then(Value::as_str)
                .ok_or_else(|| "OKP JWK missing string 'crv'".to_string())?;
            if crv != "Ed25519" {
                return Err(format!(
                    "unsupported OKP curve '{}'",
                    sanitize_error_token(crv, 32)
                ));
            }
            let x_b64 = obj
                .get("x")
                .and_then(Value::as_str)
                .ok_or_else(|| "OKP JWK missing string 'x'".to_string())?;
            let public_key = decode_ed25519_public_key(x_b64)?;
            JwkKeyMaterial::Ed25519 { public_key }
        }
        "oct" => return Err("symmetric 'oct' JWKs are unconditionally disallowed".into()),
        other => {
            return Err(format!(
                "unsupported JWK kty '{}'",
                sanitize_error_token(other, 32)
            ))
        }
    };

    Ok(Some(ParsedJwk { kid, alg, material }))
}

fn decode_rsa_modulus(b64: &str) -> Result<Vec<u8>, String> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| "invalid Base64url RSA modulus 'n'".to_string())?;
    if raw.is_empty() || raw.len() > (MAX_RSA_MODULUS_BITS / 8) + 1 {
        return Err("RSA modulus 'n' byte length out of bounds".into());
    }
    let first_nonzero = raw
        .iter()
        .position(|&b| b != 0)
        .ok_or_else(|| "RSA modulus 'n' cannot be zero".to_string())?;
    let trimmed = &raw[first_nonzero..];
    let bit_len = (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize);
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&bit_len) {
        return Err(format!(
            "RSA modulus bit length ({bit_len}) must be in {MIN_RSA_MODULUS_BITS}..={MAX_RSA_MODULUS_BITS}"
        ));
    }
    if (trimmed[trimmed.len() - 1] & 1) == 0 {
        return Err("RSA modulus 'n' must be odd".into());
    }
    Ok(trimmed.to_vec())
}

fn decode_rsa_exponent(b64: &str) -> Result<Vec<u8>, String> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| "invalid Base64url RSA exponent 'e'".to_string())?;
    if raw.is_empty() || raw.len() > 16 {
        return Err("RSA exponent 'e' byte length out of bounds".into());
    }
    let first_nonzero = raw
        .iter()
        .position(|&b| b != 0)
        .ok_or_else(|| "RSA exponent 'e' cannot be zero".to_string())?;
    let trimmed = &raw[first_nonzero..];
    if trimmed.len() > 5 {
        return Err("RSA exponent 'e' exceeds 33-bit maximum".into());
    }
    let mut e_val = 0u64;
    for &b in trimmed {
        e_val = (e_val << 8) | u64::from(b);
    }
    if e_val < 3 || (e_val & 1) == 0 || e_val > MAX_RSA_EXPONENT {
        return Err(format!(
            "RSA exponent 'e' ({e_val}) must be an odd integer in 3..={MAX_RSA_EXPONENT}"
        ));
    }
    Ok(trimmed.to_vec())
}

fn decode_p256_coord(b64: &str, name: &str) -> Result<[u8; 32], String> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| format!("invalid Base64url EC P-256 coordinate '{name}'"))?;
    if raw.is_empty() || raw.len() > 33 {
        return Err(format!("EC P-256 coordinate '{name}' has invalid length"));
    }
    let mut out = [0u8; 32];
    if raw.len() == 33 {
        if raw[0] != 0x00 {
            return Err(format!(
                "EC P-256 33-byte coordinate '{name}' must have a 0x00 leading byte"
            ));
        }
        out.copy_from_slice(&raw[1..33]);
    } else {
        out[32 - raw.len()..].copy_from_slice(&raw);
    }
    if out.iter().all(|&b| b == 0) {
        return Err(format!("EC P-256 coordinate '{name}' cannot be zero"));
    }
    Ok(out)
}

fn decode_ed25519_public_key(b64: &str) -> Result<[u8; 32], String> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| "invalid Base64url Ed25519 public key 'x'".to_string())?;
    if raw.len() != signature::ED25519_PUBLIC_KEY_LEN {
        return Err(format!(
            "Ed25519 public key 'x' must be exact {} bytes",
            signature::ED25519_PUBLIC_KEY_LEN
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    if out.iter().all(|&b| b == 0) {
        return Err("Ed25519 public key 'x' cannot be all zeros".into());
    }
    Ok(out)
}

// ============================================================================
// Per-Caller Claim Extraction & Strictly Monotonic Lease Narrowing
// ============================================================================

fn validate_claim_path(path: &str) -> Result<Vec<&str>, String> {
    if path.is_empty() || path.len() > 256 {
        return Err("claim path must be 1..=256 bytes".into());
    }
    let segments: Vec<&str> = path.split('.').collect();
    if segments.is_empty() || segments.len() > MAX_CLAIM_PATH_DEPTH {
        return Err(format!(
            "claim path nesting depth must be 1..={MAX_CLAIM_PATH_DEPTH}"
        ));
    }
    for seg in &segments {
        if seg.is_empty() || seg.chars().any(is_disallowed_claim_char) {
            return Err("claim path contains empty segment or disallowed characters".into());
        }
    }
    Ok(segments)
}

/// Extract a non-empty bounded set of claim strings from a dot-separated JSON path (max depth 4).
///
/// Accepts either a non-empty JSON string or a non-empty JSON array of up to 32 non-empty strings
/// (each `<= 256` bytes, rejecting control and Unicode BiDi/invisible characters).
pub fn extract_claim_strings(claims: &Value, path: &str) -> Result<BTreeSet<String>, AuthError> {
    let segments = validate_claim_path(path).map_err(|reason| AuthError::InvalidMappedClaim {
        claim: path.to_string(),
        reason,
    })?;

    let mut current = claims;
    for seg in segments {
        match current {
            Value::Object(map) => match map.get(seg) {
                Some(next) => current = next,
                None => {
                    return Err(AuthError::MissingRequiredClaim {
                        claim: path.to_string(),
                    });
                }
            },
            Value::Null => {
                return Err(AuthError::MissingRequiredClaim {
                    claim: path.to_string(),
                });
            }
            _ => {
                return Err(AuthError::InvalidMappedClaim {
                    claim: path.to_string(),
                    reason: "intermediate claim path node is not a JSON object".into(),
                });
            }
        }
    }

    match current {
        Value::Null => Err(AuthError::MissingRequiredClaim {
            claim: path.to_string(),
        }),
        Value::String(s) => {
            if s.is_empty() {
                return Err(AuthError::MissingRequiredClaim {
                    claim: path.to_string(),
                });
            }
            validate_claim_value_str(s, path)?;
            let mut out = BTreeSet::new();
            out.insert(s.clone());
            Ok(out)
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(AuthError::MissingRequiredClaim {
                    claim: path.to_string(),
                });
            }
            if items.len() > MAX_CLAIM_VALUES {
                return Err(AuthError::InvalidMappedClaim {
                    claim: path.to_string(),
                    reason: format!("claim array exceeds maximum of {MAX_CLAIM_VALUES} values"),
                });
            }
            let mut out = BTreeSet::new();
            for item in items {
                let s = item.as_str().ok_or_else(|| AuthError::InvalidMappedClaim {
                    claim: path.to_string(),
                    reason: "claim array elements must all be strings".into(),
                })?;
                if s.is_empty() {
                    return Err(AuthError::InvalidMappedClaim {
                        claim: path.to_string(),
                        reason: "claim array contains empty string".into(),
                    });
                }
                validate_claim_value_str(s, path)?;
                out.insert(s.to_string());
            }
            Ok(out)
        }
        _ => Err(AuthError::InvalidMappedClaim {
            claim: path.to_string(),
            reason: "claim must be a string or array of strings".into(),
        }),
    }
}

fn validate_claim_value_str(val: &str, path: &str) -> Result<(), AuthError> {
    if val.len() > MAX_CLAIM_VALUE_BYTES {
        return Err(AuthError::InvalidMappedClaim {
            claim: path.to_string(),
            reason: format!("claim value exceeds maximum of {MAX_CLAIM_VALUE_BYTES} bytes"),
        });
    }
    if val.chars().any(is_disallowed_claim_char) {
        return Err(AuthError::InvalidMappedClaim {
            claim: path.to_string(),
            reason: "claim value contains disallowed control or BiDi characters".into(),
        });
    }
    Ok(())
}

fn extract_optional_mapped_claim(
    claims: &Value,
    path: &str,
    require_mapped_claims: bool,
) -> Result<Option<BTreeSet<String>>, AuthError> {
    match extract_claim_strings(claims, path) {
        Ok(vals) => Ok(Some(vals)),
        Err(AuthError::MissingRequiredClaim { .. }) if !require_mapped_claims => Ok(None),
        Err(e) => Err(e),
    }
}

fn compute_owner_binding_hash(
    issuer: &str,
    subject: &str,
    allowed_tenants: &Option<BTreeSet<String>>,
    allowed_entities: &Option<BTreeSet<String>>,
    allowed_prefixes: &Option<BTreeSet<String>>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"vodr-stop-drift:http-session-owner:v2\0");
    let iss_bytes = issuer.as_bytes();
    hasher.update(&(iss_bytes.len() as u64).to_be_bytes());
    hasher.update(iss_bytes);
    let sub_bytes = subject.as_bytes();
    hasher.update(&(sub_bytes.len() as u64).to_be_bytes());
    hasher.update(sub_bytes);
    let scope_json = serde_json::to_vec(&(allowed_tenants, allowed_entities, allowed_prefixes))
        .expect("canonical scope tuple serialization infallible");
    hasher.update(&(scope_json.len() as u64).to_be_bytes());
    hasher.update(&scope_json);
    hasher.finalize().to_hex().to_string()
}

type NarrowedScopeClaims = (
    Option<BTreeSet<String>>,
    Option<BTreeSet<String>>,
    Option<BTreeSet<String>>,
);

fn compute_narrowed_scope_claims(
    base_scope: &ScopeBounds,
    verified: &VerifiedJwtCaller,
    mapping: &JwtClaimMapping,
) -> Result<NarrowedScopeClaims, AuthError> {
    let mut allowed_tenants = None;
    if let Some(ref tenant_path) = mapping.tenant_claim {
        if let Some(claim_tenants) = extract_optional_mapped_claim(
            &verified.claims,
            tenant_path,
            mapping.require_mapped_claims,
        )? {
            match &base_scope.allowed_tenants {
                Some(base_tenants) => {
                    let intersection: BTreeSet<String> =
                        claim_tenants.intersection(base_tenants).cloned().collect();
                    if intersection.is_empty() {
                        return Err(AuthError::ScopeDenied(
                            "JWT tenant claim outside policy allowed_tenants".into(),
                        ));
                    }
                    allowed_tenants = Some(intersection);
                }
                None => {
                    allowed_tenants = Some(claim_tenants);
                }
            }
        }
    }

    let mut allowed_entities = None;
    if let Some(ref entity_path) = mapping.entity_claim {
        if let Some(claim_entities) = extract_optional_mapped_claim(
            &verified.claims,
            entity_path,
            mapping.require_mapped_claims,
        )? {
            match &base_scope.allowed_entities {
                Some(base_entities) => {
                    let intersection: BTreeSet<String> = claim_entities
                        .intersection(base_entities)
                        .cloned()
                        .collect();
                    if intersection.is_empty() {
                        return Err(AuthError::ScopeDenied(
                            "JWT entity claim outside policy allowed_entities".into(),
                        ));
                    }
                    allowed_entities = Some(intersection);
                }
                None => {
                    allowed_entities = Some(claim_entities);
                }
            }
        }
    }

    let mut allowed_prefixes = None;
    if let Some(ref prefix_path) = mapping.prefix_claim {
        if let Some(claim_prefixes) = extract_optional_mapped_claim(
            &verified.claims,
            prefix_path,
            mapping.require_mapped_claims,
        )? {
            let mut validated_prefixes = BTreeSet::new();
            for raw_prefix in &claim_prefixes {
                let norm = check_normalized_resource_prefix(
                    raw_prefix,
                    base_scope.allowed_prefixes.as_ref(),
                )
                .map_err(|code| {
                    AuthError::ScopeDenied(format!(
                        "JWT prefix claim outside policy allowed_prefixes or invalid ({code})"
                    ))
                })?;
                if norm.is_empty() || norm != normalize_prefix_pattern(raw_prefix) {
                    return Err(AuthError::ScopeDenied(
                        "JWT prefix claim must be canonical and non-percent-encoded".into(),
                    ));
                }
                validated_prefixes.insert(norm);
            }
            if validated_prefixes.is_empty() {
                return Err(AuthError::ScopeDenied(
                    "JWT prefix claim yielded no valid prefixes".into(),
                ));
            }
            allowed_prefixes = Some(validated_prefixes);
        }
    }

    Ok((allowed_tenants, allowed_entities, allowed_prefixes))
}

/// Build a cryptographically validated Hop-1 [`CallerAttenuationPlan`] for a verified JWT caller
/// against `base` at the current wall clock (`Timestamp::now()`).
pub fn build_caller_attenuation_plan(
    base: &PolicySpec,
    verified: &VerifiedJwtCaller,
    mapping: &JwtClaimMapping,
) -> Result<CallerAttenuationPlan, AuthError> {
    build_caller_attenuation_plan_at(base, verified, mapping, Timestamp::now())
}

/// Deterministic-clock variant of [`build_caller_attenuation_plan`].
pub fn build_caller_attenuation_plan_at(
    base: &PolicySpec,
    verified: &VerifiedJwtCaller,
    mapping: &JwtClaimMapping,
    now: Timestamp,
) -> Result<CallerAttenuationPlan, AuthError> {
    base.validate()?;
    let base_bounds = ActiveBounds::from_policy(base);
    let clamped_ttl_secs = base.time.lease_ttl_secs.min(MAX_LEASE_TTL_SECS) as i64;
    let base_expires_at = now
        .checked_add(SignedDuration::from_secs(clamped_ttl_secs))
        .unwrap_or(now);
    build_caller_attenuation_plan_for_bounds(&base_bounds, base_expires_at, verified, mapping, now)
}

/// Build and pre-validate a Hop-1 [`CallerAttenuationPlan`] directly against active lease bounds
/// (supporting both root compiled policies and verified `LeaseToken` + `runtime_scope_overrides`
/// startup bounds).
///
/// Validates monotonicity via [`validate_attenuation_on_bounds`] so `unscoped_tenant_sql_locked`
/// is preserved and hidden-column SQL WHERE oracles fail closed with `403 ScopeDenied` before
/// spawning an upstream session.
pub fn build_caller_attenuation_plan_for_bounds(
    base_bounds: &ActiveBounds,
    base_expires_at: Timestamp,
    verified: &VerifiedJwtCaller,
    mapping: &JwtClaimMapping,
    now: Timestamp,
) -> Result<CallerAttenuationPlan, AuthError> {
    mapping.validate()?;

    if verified.issuer.is_empty() {
        return Err(AuthError::InvalidClaim(
            "missing required string 'iss' claim".into(),
        ));
    }
    let sub = verified
        .subject
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::InvalidClaim("missing required 'sub' claim".into()))?;
    validate_bounded_claim_identifier(sub, MAX_SUBJECT_CHARS, "sub")?;

    let jwt_expires_at = Timestamp::from_second(verified.expires_at).map_err(|_| {
        AuthError::InvalidClaim("'exp' claim is outside valid timestamp range".into())
    })?;
    if now >= jwt_expires_at || verified.expires_at <= now.as_second() {
        return Err(AuthError::TokenExpired);
    }

    let (allowed_tenants, allowed_entities, allowed_prefixes) =
        compute_narrowed_scope_claims(&base_bounds.scope, verified, mapping)?;

    let delta = AttenuationDelta {
        allowed_tenants,
        allowed_entities,
        allowed_prefixes,
        expires_at: Some(jwt_expires_at.min(base_expires_at)),
        ..AttenuationDelta::default()
    };

    validate_attenuation_on_bounds(base_bounds, base_expires_at, &delta, now).map_err(|err| {
        match err {
            LeaseError::NonMonotonicWidening { axis, detail } => AuthError::ScopeDenied(format!(
                "JWT claim narrowing violates lease monotonicity ({axis}): {detail}"
            )),
            other => AuthError::ScopeDenied(format!(
                "JWT claim narrowing violates lease monotonicity: {other}"
            )),
        }
    })?;

    let owner_binding_hash = compute_owner_binding_hash(
        &verified.issuer,
        sub,
        &delta.allowed_tenants,
        &delta.allowed_entities,
        &delta.allowed_prefixes,
    );

    Ok(CallerAttenuationPlan {
        delta,
        owner_binding_hash,
        jwt_expires_at,
    })
}

/// Narrow a base [`PolicySpec`] monotonically for a verified JWT caller using the current wall clock.
///
/// Guarantees:
/// - Never widens `allowed_tenants`, `allowed_entities`, `allowed_prefixes`, or `lease_ttl_secs`.
/// - Caps `time.lease_ttl_secs` to `min(base.time.lease_ttl_secs, remaining_jwt_lifetime_secs)`
///   and fails closed if the JWT has less than 1 second remaining.
/// - Enforces full lease-chain monotonicity via [`verify_monotonic_step`] (preventing
///   `unscoped_tenant_sql_locked` clearing or hidden-column SQL WHERE oracle activation).
/// - Validates the resulting [`PolicySpec`] via [`PolicySpec::validate`].
pub fn narrow_policy_for_caller(
    base: &PolicySpec,
    verified: &VerifiedJwtCaller,
    mapping: &JwtClaimMapping,
) -> Result<PolicySpec, AuthError> {
    narrow_policy_for_caller_at(base, verified, mapping, Timestamp::now().as_second())
}

/// Deterministic-clock variant of [`narrow_policy_for_caller`].
pub fn narrow_policy_for_caller_at(
    base: &PolicySpec,
    verified: &VerifiedJwtCaller,
    mapping: &JwtClaimMapping,
    now_epoch_secs: i64,
) -> Result<PolicySpec, AuthError> {
    base.validate()?;
    mapping.validate()?;

    let mut narrowed = base.clone();
    let (allowed_tenants, allowed_entities, allowed_prefixes) =
        compute_narrowed_scope_claims(&base.scope, verified, mapping)?;

    if let Some(tenants) = allowed_tenants {
        narrowed.scope.allowed_tenants = Some(tenants);
    }
    if let Some(entities) = allowed_entities {
        narrowed.scope.allowed_entities = Some(entities);
    }
    if let Some(prefixes) = allowed_prefixes {
        narrowed.scope.allowed_prefixes = Some(prefixes);
    }

    // Cap lease TTL so a caller's session lease can NEVER outlive the JWT `exp`.
    let remaining_jwt_secs = verified.expires_at.saturating_sub(now_epoch_secs);
    if remaining_jwt_secs < 1 {
        return Err(AuthError::TokenExpired);
    }
    let remaining_u64 = u64::try_from(remaining_jwt_secs).unwrap_or(0);
    narrowed.time.lease_ttl_secs = narrowed.time.lease_ttl_secs.min(remaining_u64);

    narrowed.validate()?;

    // Enforce full lease monotonicity even for direct `PolicySpec`-narrowing callers so neither
    // `unscoped_tenant_sql_locked` nor hidden-column SQL WHERE oracle guards can be bypassed.
    let now_ts = Timestamp::from_second(now_epoch_secs).map_err(|_| {
        AuthError::InvalidClaim("evaluation timestamp is outside valid range".into())
    })?;
    let base_ttl = base.time.lease_ttl_secs.min(MAX_LEASE_TTL_SECS) as i64;
    let narrowed_ttl = narrowed.time.lease_ttl_secs.min(MAX_LEASE_TTL_SECS) as i64;
    let base_exp = now_ts
        .checked_add(SignedDuration::from_secs(base_ttl))
        .unwrap_or(now_ts);
    let narrowed_exp = now_ts
        .checked_add(SignedDuration::from_secs(narrowed_ttl))
        .unwrap_or(now_ts);
    verify_monotonic_step(
        &ActiveBounds::from_policy(base),
        base_exp,
        &ActiveBounds::from_policy(&narrowed),
        narrowed_exp,
    )
    .map_err(|err| match err {
        LeaseError::NonMonotonicWidening { axis, detail } => AuthError::ScopeDenied(format!(
            "JWT claim narrowing violates lease monotonicity ({axis}): {detail}"
        )),
        other => AuthError::ScopeDenied(format!(
            "JWT claim narrowing violates lease monotonicity: {other}"
        )),
    })?;

    Ok(narrowed)
}

// ============================================================================
// RFC 9728 OAuth 2.0 Protected Resource Metadata & WWW-Authenticate
// ============================================================================

fn default_bearer_methods_supported() -> Vec<String> {
    vec!["header".to_string()]
}

/// Configuration for RFC 9728 OAuth 2.0 Protected Resource Metadata
/// (`GET /.well-known/oauth-protected-resource`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthResourceMetadataConfig {
    /// Protected resource identifier URI (RFC 9728 §2 `resource`).
    pub resource: String,
    /// List of OAuth 2.0 / OIDC authorization server issuer URIs.
    pub authorization_servers: Vec<String>,
    /// Optional OAuth scopes supported by this protected resource.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// Bearer token presentation methods supported (defaults to `["header"]`).
    #[serde(default = "default_bearer_methods_supported")]
    pub bearer_methods_supported: Vec<String>,
    /// Optional metadata URL advertised via `WWW-Authenticate: Bearer ..., resource_metadata="..."`.
    #[serde(default)]
    pub resource_metadata_url: Option<String>,
}

impl OAuthResourceMetadataConfig {
    /// Validate basic RFC 9728 metadata fields (rejects empty `resource`/servers or control chars).
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.resource.is_empty()
            || self.resource.len() > 1024
            || self
                .resource
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_disallowed_claim_char(c))
        {
            return Err(AuthError::InvalidConfig(
                "OAuth resource identifier must be a non-empty URI without whitespace/controls"
                    .into(),
            ));
        }
        if self.authorization_servers.is_empty() {
            return Err(AuthError::InvalidConfig(
                "OAuth authorization_servers must contain at least one issuer URI".into(),
            ));
        }
        for srv in &self.authorization_servers {
            if srv.is_empty()
                || srv.len() > 1024
                || srv
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || is_disallowed_claim_char(c))
            {
                return Err(AuthError::InvalidConfig(
                    "authorization_servers entry is empty or contains invalid characters".into(),
                ));
            }
        }
        for scope in &self.scopes_supported {
            if scope.is_empty()
                || scope.len() > 256
                || scope
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || is_disallowed_claim_char(c))
            {
                return Err(AuthError::InvalidConfig(
                    "scopes_supported entry must be 1..=256 bytes without whitespace, control, or disallowed characters".into(),
                ));
            }
        }
        if let Some(ref url) = self.resource_metadata_url {
            let _ = parse_http_url(url).map_err(|e| {
                AuthError::InvalidConfig(format!("invalid resource_metadata_url: {e}"))
            })?;
        }
        Ok(())
    }
}

/// Render an RFC 9728 OAuth 2.0 Protected Resource Metadata JSON document for
/// `GET /.well-known/oauth-protected-resource`.
pub fn render_oauth_protected_resource_json(cfg: &OAuthResourceMetadataConfig) -> Value {
    let bearer_methods = if cfg.bearer_methods_supported.is_empty() {
        default_bearer_methods_supported()
    } else {
        cfg.bearer_methods_supported.clone()
    };

    let mut obj = Map::new();
    obj.insert("resource".to_string(), json!(cfg.resource));
    obj.insert(
        "authorization_servers".to_string(),
        json!(cfg.authorization_servers),
    );
    obj.insert(
        "bearer_methods_supported".to_string(),
        json!(bearer_methods),
    );
    if !cfg.scopes_supported.is_empty() {
        obj.insert("scopes_supported".to_string(), json!(cfg.scopes_supported));
    }
    Value::Object(obj)
}

/// Format an RFC 6750 / RFC 9728 `WWW-Authenticate` Bearer challenge header value,
/// strictly sanitizing quotes, backslashes, CR/LF, and control characters so HTTP header
/// injection is impossible.
pub fn format_www_authenticate_header(
    realm: &str,
    resource_metadata_url: Option<&str>,
    error: Option<&str>,
) -> String {
    let clean_realm = sanitize_quoted_header_param(realm, 128, false);
    let safe_realm = if clean_realm.is_empty() {
        "lease-proxy"
    } else {
        clean_realm.as_str()
    };

    let mut out = format!("Bearer realm=\"{safe_realm}\"");

    if let Some(meta_url) = resource_metadata_url {
        let clean_url = sanitize_quoted_header_param(meta_url, 1024, true);
        if !clean_url.is_empty() {
            out.push_str(", resource_metadata=\"");
            out.push_str(&clean_url);
            out.push('"');
        }
    }

    if let Some(err_code) = error {
        let clean_err: String = err_code
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .take(64)
            .map(char::from)
            .collect();
        if !clean_err.is_empty() {
            out.push_str(", error=\"");
            out.push_str(&clean_err);
            out.push('"');
        }
    }

    out
}

fn sanitize_quoted_header_param(raw: &str, max_len: usize, disallow_spaces: bool) -> String {
    raw.bytes()
        .filter(|&b| {
            let min_b = if disallow_spaces { 0x21 } else { 0x20 };
            (min_b..=0x7e).contains(&b) && b != b'"' && b != b'\\'
        })
        .take(max_len)
        .map(char::from)
        .collect()
}

fn sanitize_error_token(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(max_len)
        .collect()
}

fn is_disallowed_claim_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202F}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFFD}'
        )
}

// ============================================================================
// Duplicate-Key-Rejecting JSON Parser (prevents JWS/JWT key-smuggling differentials)
// ============================================================================

struct UniqueJsonValue(Value);

impl<'de> serde::Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueJsonVisitor;

        impl<'de> Visitor<'de> for UniqueJsonVisitor {
            type Value = UniqueJsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Number(Number::from(v))))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Number(Number::from(v))))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                let n = Number::from_f64(v)
                    .ok_or_else(|| de::Error::custom("non-finite JSON number"))?;
                Ok(UniqueJsonValue(Value::Number(n)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<UniqueJsonValue>()? {
                    vec.push(elem.0);
                }
                Ok(UniqueJsonValue(Value::Array(vec)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = Map::new();
                while let Some((k, v)) = map.next_entry::<String, UniqueJsonValue>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom("duplicate JSON object key"));
                    }
                    out.insert(k, v.0);
                }
                Ok(UniqueJsonValue(Value::Object(out)))
            }
        }

        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

fn parse_json_object_no_duplicate_keys(
    bytes: &[u8],
    label: &str,
) -> Result<Map<String, Value>, AuthError> {
    let parsed: UniqueJsonValue = serde_json::from_slice(bytes)
        .map_err(|e| AuthError::InvalidTokenFormat(format!("invalid {label} JSON ({e})")))?;
    match parsed.0 {
        Value::Object(map) => Ok(map),
        _ => Err(AuthError::InvalidTokenFormat(format!(
            "{label} must be a JSON object"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DataBounds, ScopeBounds, TimeBounds, ToolBounds};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use tempfile::tempdir;

    const TEST_ISSUER: &str = "https://idp.example.test";
    const TEST_AUDIENCE: &str = "https://mcp.example.test";
    const TEST_NOW: i64 = 1_800_000_100;

    // Mathematically verified 2048-bit RSA public key & RS256-signed JWT test vector
    // (payload: iss=https://idp.example.test, aud=https://mcp.example.test, sub=user-rsa-42,
    // exp=1800000300, nbf=1800000000, iat=1800000000, org_id=acme, workspace_prefix=/workspace/acme/billing).
    const RSA_TEST_N_B64: &str = "2z5z61ZKL7l2bpWPRSyeKcnF2h5BCbbgZYloKzwqlqtyhbVm7qCT2MVtoffw5spjftP5kRYSZ0b_AHxOx8Gz_vxxkopSyqdQOeSpUnO7eBKthdPT56PDl08GB5UcGMp-JZR-ceTXc-yoSB9QkFjS5tlY4oh6R05-6z20NhRrDJGbTw8EtSxeAupo-iHIWwwPKURV6hP-NVbaoVmN81iTc5QrEWoiZFRi_S6rsVivBktrlC95je0Nl9yfymLI_hOpyNCR0UhsvHnMq0SiXwjGbuWOM91_BEwQPisoP3UGXWhBpd2j8E_MQM3PStEeOn4_ZCba1cf5t-3tHa9l2fvjHQ";
    const RSA_TEST_E_B64: &str = "AQAB";
    const RSA_TEST_JWT: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL21jcC5leGFtcGxlLnRlc3QiLCJzdWIiOiJ1c2VyLXJzYS00MiIsImV4cCI6MTgwMDAwMDMwMCwibmJmIjoxODAwMDAwMDAwLCJpYXQiOjE4MDAwMDAwMDAsIm9yZ19pZCI6ImFjbWUiLCJ3b3Jrc3BhY2VfcHJlZml4IjoiL3dvcmtzcGFjZS9hY21lL2JpbGxpbmcifQ.EMeFFYkEN8T_YXFBeNJ3wgsWBfW0o2jZSmgzhNsDAIcoyOnqJWFE7uelgxThHSFBZ1Z7jrtxfy1k9b8LUK29oF56wYTaQLJ2fUVYDhfXHCkIpzD_O0NSg9843JVkhu0CS8ND5La7oZPl_0YLDEJ_O6jXfzvvkLBiwIABMIMYeHI9siUsyRuATmdUTj6SihtwHlIkrl02stsOqYMBAlHPenrMrh6qG3t5NkV9g7ITjFHgOF8JO8XmmR7haSV9dJ91ruJ-Oh8zJNoIHL7DmsccC4zKgUv6867Oj8EM17I4bH4BxvEtPt9sXX1i1BZ6UW-KxU9ZgiN4SOpZcO3BDrHFBw";

    fn generate_ed25519_key(kid: &str) -> (Ed25519KeyPair, Value) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 keygen");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 parse");
        let x_b64 = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
        let jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": x_b64
        });
        (kp, jwk)
    }

    fn generate_es256_key(kid: &str) -> (EcdsaKeyPair, Value) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("es256 keygen");
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("es256 parse");
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let x_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": x_b64,
            "y": y_b64
        });
        (kp, jwk)
    }

    fn sign_eddsa_jwt(kp: &Ed25519KeyPair, header: &Value, payload: &Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = kp.sign(signing_input.as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{signing_input}.{s}")
    }

    fn sign_es256_jwt(kp: &EcdsaKeyPair, header: &Value, payload: &Value) -> String {
        let rng = SystemRandom::new();
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = kp.sign(&rng, signing_input.as_bytes()).expect("es256 sign");
        let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{signing_input}.{s}")
    }

    fn write_jwks_file(dir: &Path, name: &str, keys: Vec<Value>) -> PathBuf {
        let path = dir.join(name);
        let doc = json!({ "keys": keys });
        fs::write(&path, serde_json::to_vec(&doc).unwrap()).expect("write jwks");
        path
    }

    fn base_test_policy() -> PolicySpec {
        PolicySpec {
            version: "1".into(),
            policy_id: "jwt-narrow-test".into(),
            description: Some("test base policy".into()),
            data: DataBounds::default(),
            scope: ScopeBounds {
                allowed_tenants: Some(BTreeSet::from(["acme".into(), "beta".into()])),
                allowed_entities: Some(BTreeSet::from(["user-1".into(), "user-2".into()])),
                allowed_prefixes: Some(BTreeSet::from(["/workspace/acme".into()])),
                ..ScopeBounds::default()
            },
            time: TimeBounds {
                lease_ttl_secs: 600,
                ..TimeBounds::default()
            },
            tools: ToolBounds {
                allowed_tools: BTreeSet::from(["read_doc".into()]),
                allowed_mcp_methods: crate::policy::default_allowed_mcp_methods(),
                allow_resources_read: true,
                allow_server_sampling: false,
                allowed_server_notifications: BTreeSet::new(),
                filter_manifest: true,
                max_calls: Some(20),
                initial_state: "init".into(),
                transitions: Vec::new(),
                writes_require_untainted: true,
                tool_rules: Default::default(),
            },
        }
    }

    #[test]
    fn jwt_verifier_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<JwtVerifier>();
    }

    #[test]
    fn verifies_valid_eddsa_es256_and_rs256_jwts() {
        let dir = tempdir().unwrap();
        let (ed_kp, ed_jwk) = generate_ed25519_key("ed-1");
        let (ec_kp, ec_jwk) = generate_es256_key("ec-1");
        let rsa_jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "rsa-test-1",
            "n": RSA_TEST_N_B64,
            "e": RSA_TEST_E_B64
        });
        let jwks_path = write_jwks_file(dir.path(), "jwks.json", vec![ed_jwk, ec_jwk, rsa_jwk]);
        let cfg = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::StaticFile(jwks_path),
        );
        let verifier = JwtVerifier::new(cfg).unwrap();

        // 1. EdDSA with string `aud`
        let ed_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "typ": "JWT", "kid": "ed-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "sub": "alice",
                "exp": TEST_NOW + 120,
                "nbf": TEST_NOW - 10,
                "iat": TEST_NOW - 10
            }),
        );
        let ed_caller = verifier.verify_token_at(&ed_jwt, TEST_NOW).unwrap();
        assert_eq!(ed_caller.algorithm, JwtAlgorithm::EdDSA);
        assert_eq!(ed_caller.subject.as_deref(), Some("alice"));
        assert_eq!(
            ed_caller.principal_hash,
            blake3::hash(format!("{TEST_ISSUER}\0alice").as_bytes())
                .to_hex()
                .to_string()
        );

        // 2. ES256 with array `aud` and omitted `kid` (falls back across matching-alg keys)
        let ec_jwt = sign_es256_jwt(
            &ec_kp,
            &json!({"alg": "ES256", "typ": "at+jwt"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": ["https://other.example", TEST_AUDIENCE],
                "sub": "bob",
                "exp": TEST_NOW + 60,
                "iat": TEST_NOW
            }),
        );
        let ec_caller = verifier.verify_token_at(&ec_jwt, TEST_NOW).unwrap();
        assert_eq!(ec_caller.algorithm, JwtAlgorithm::ES256);
        assert_eq!(ec_caller.subject.as_deref(), Some("bob"));
        assert_eq!(ec_caller.key_id, None);

        // 3. RS256 real 2048-bit RSA test vector
        let rsa_caller = verifier.verify_token_at(RSA_TEST_JWT, TEST_NOW).unwrap();
        assert_eq!(rsa_caller.algorithm, JwtAlgorithm::RS256);
        assert_eq!(rsa_caller.subject.as_deref(), Some("user-rsa-42"));
        assert_eq!(rsa_caller.key_id.as_deref(), Some("rsa-test-1"));
        assert_eq!(rsa_caller.expires_at, 1_800_000_300);
    }

    #[test]
    fn rejects_alg_none_hs256_confusion_tampered_sig_and_bad_claims() {
        let dir = tempdir().unwrap();
        let (ed_kp, ed_jwk) = generate_ed25519_key("ed-1");
        let jwks_path = write_jwks_file(dir.path(), "jwks.json", vec![ed_jwk]);
        let verifier = JwtVerifier::new(JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::StaticFile(jwks_path),
        ))
        .unwrap();

        let base_payload = json!({
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "sub": "alice",
            "exp": TEST_NOW + 120
        });
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&base_payload).unwrap());

        // alg: "none" must be unconditionally rejected
        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let none_jwt = format!("{none_hdr}.{p_b64}.AAAA");
        assert!(matches!(
            verifier.verify_token_at(&none_jwt, TEST_NOW),
            Err(AuthError::DisallowedAlgorithm(_))
        ));

        // HS256 algorithm confusion against public JWK must be rejected immediately
        let hs_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","kid":"ed-1"}"#);
        let hs_sig = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        let hs_jwt = format!("{hs_hdr}.{p_b64}.{hs_sig}");
        assert!(matches!(
            verifier.verify_token_at(&hs_jwt, TEST_NOW),
            Err(AuthError::DisallowedAlgorithm(_))
        ));

        // Tampered signature must be rejected (flip a non-trailing base64url character so
        // canonical no-pad decoding always succeeds and hits signature verification rather than
        // failing on non-zero trailing padding bits of the 86th char of a 64-byte Ed25519 sig).
        let valid_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &base_payload,
        );
        let mut tampered_bytes = valid_jwt.into_bytes();
        let sig_flip_idx = tampered_bytes.len() - 2;
        tampered_bytes[sig_flip_idx] = if tampered_bytes[sig_flip_idx] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered_jwt = String::from_utf8(tampered_bytes).unwrap();
        assert!(matches!(
            verifier.verify_token_at(&tampered_jwt, TEST_NOW),
            Err(AuthError::InvalidSignature(_))
        ));

        // Expired `exp` beyond default 30s skew
        let expired_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "exp": TEST_NOW - 31
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&expired_jwt, TEST_NOW),
            Err(AuthError::TokenExpired)
        ));

        // Future `nbf` beyond 30s skew
        let future_nbf_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "exp": TEST_NOW + 600,
                "nbf": TEST_NOW + 31
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&future_nbf_jwt, TEST_NOW),
            Err(AuthError::TokenNotYetValid)
        ));

        // Future-dated `iat` abuse (> now + skew + 300)
        let future_iat_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "exp": TEST_NOW + 1200,
                "iat": TEST_NOW + 331
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&future_iat_jwt, TEST_NOW),
            Err(AuthError::InvalidClaim(_))
        ));

        // Wrong `iss`
        let wrong_iss_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &json!({
                "iss": "https://evil.example",
                "aud": TEST_AUDIENCE,
                "exp": TEST_NOW + 120
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&wrong_iss_jwt, TEST_NOW),
            Err(AuthError::InvalidClaim(_))
        ));

        // Wrong `aud`
        let wrong_aud_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": "https://other-api.example",
                "exp": TEST_NOW + 120
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&wrong_aud_jwt, TEST_NOW),
            Err(AuthError::InvalidClaim(_))
        ));

        // Missing `exp`
        let missing_exp_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&missing_exp_jwt, TEST_NOW),
            Err(AuthError::InvalidClaim(_))
        ));

        // Oversized JWT (> 16 KiB) rejected before decode
        let huge_jwt = format!("a.{}.c", "A".repeat(MAX_JWT_BYTES));
        assert!(matches!(
            verifier.verify_token_at(&huge_jwt, TEST_NOW),
            Err(AuthError::InvalidTokenFormat(_))
        ));

        // Trailing whitespace rejected
        let valid_again = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &base_payload,
        );
        assert!(matches!(
            verifier.verify_token_at(&format!("{valid_again} "), TEST_NOW),
            Err(AuthError::InvalidTokenFormat(_))
        ));

        // Duplicate JSON keys in header rejected (anti-parser-differential)
        let dup_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","alg":"EdDSA","kid":"ed-1"}"#);
        let dup_signing = format!("{dup_hdr}.{p_b64}");
        let dup_sig = URL_SAFE_NO_PAD.encode(ed_kp.sign(dup_signing.as_bytes()).as_ref());
        assert!(matches!(
            verifier.verify_token_at(&format!("{dup_signing}.{dup_sig}"), TEST_NOW),
            Err(AuthError::InvalidTokenFormat(_))
        ));

        // Unsupported `crit` JWS header extension rejected fail-closed
        let crit_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1", "crit": ["exp"]}),
            &base_payload,
        );
        assert!(matches!(
            verifier.verify_token_at(&crit_jwt, TEST_NOW),
            Err(AuthError::InvalidTokenFormat(_))
        ));

        // Floating-point `exp` rejected
        let float_exp_jwt = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "exp": 1800000300.5
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&float_exp_jwt, TEST_NOW),
            Err(AuthError::InvalidClaim(_))
        ));
    }

    #[test]
    fn rejects_weak_rsa_and_mismatched_jwk_metadata() {
        // Weak 1024-bit RSA modulus rejected
        let mut weak_mod = vec![0u8; 128];
        weak_mod[0] = 0x80;
        weak_mod[127] = 0x01;
        let weak_rsa = json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "n": URL_SAFE_NO_PAD.encode(&weak_mod),
                "e": "AQAB"
            }]
        });
        assert!(parse_jwks_json(&serde_json::to_vec(&weak_rsa).unwrap()).is_err());

        // Even / 1 / 0 RSA exponents rejected
        for bad_e in [vec![0u8], vec![1u8], vec![2u8], vec![4u8]] {
            let bad_rsa = json!({
                "keys": [{
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "n": RSA_TEST_N_B64,
                    "e": URL_SAFE_NO_PAD.encode(&bad_e)
                }]
            });
            assert!(parse_jwks_json(&serde_json::to_vec(&bad_rsa).unwrap()).is_err());
        }

        // Symmetric `oct` key rejected
        let oct_jwks = json!({
            "keys": [{
                "kty": "oct",
                "alg": "HS256",
                "k": URL_SAFE_NO_PAD.encode(b"supersecretkeymaterial1234567890")
            }]
        });
        assert!(parse_jwks_json(&serde_json::to_vec(&oct_jwks).unwrap()).is_err());

        // key_ops missing "verify" rejected
        let (_, mut ed_jwk) = generate_ed25519_key("no-verify");
        ed_jwk["key_ops"] = json!(["sign"]);
        let jwks = json!({ "keys": [ed_jwk] });
        assert!(parse_jwks_json(&serde_json::to_vec(&jwks).unwrap()).is_err());

        // Mismatched `kty` vs `alg` (EC key declaring RS256) rejected
        let (_, mut ec_jwk) = generate_es256_key("bad-alg");
        ec_jwk["alg"] = json!("RS256");
        let bad_alg_jwks = json!({ "keys": [ec_jwk] });
        assert!(parse_jwks_json(&serde_json::to_vec(&bad_alg_jwks).unwrap()).is_err());

        // `use: "enc"` key skipped and cannot verify signatures
        let (_, mut enc_jwk) = generate_ed25519_key("enc-only");
        enc_jwk["use"] = json!("enc");
        let enc_jwks = json!({ "keys": [enc_jwk] });
        assert!(parse_jwks_json(&serde_json::to_vec(&enc_jwks).unwrap()).is_err());

        // P-256 coordinate left-padding & validation
        let short_coord = URL_SAFE_NO_PAD.encode([0x11u8; 31]);
        let padded = decode_p256_coord(&short_coord, "x").unwrap();
        assert_eq!(padded[0], 0x00);
        assert_eq!(&padded[1..], &[0x11u8; 31]);
        let mut bad_33 = [0x01u8; 33];
        assert!(decode_p256_coord(&URL_SAFE_NO_PAD.encode(bad_33), "x").is_err());
        bad_33[0] = 0x00;
        assert_eq!(
            decode_p256_coord(&URL_SAFE_NO_PAD.encode(bad_33), "x").unwrap(),
            [0x01u8; 32]
        );
    }

    #[test]
    fn rejects_non_https_jwks_url_and_unix_symlink_jwks_file() {
        // Non-HTTPS external URL rejected even if allow_insecure_loopback = true
        let ext_http = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::HttpsUrl {
                url: "http://idp.example.com/.well-known/jwks.json".into(),
                allow_insecure_loopback: true,
            },
        );
        assert!(matches!(
            JwtVerifier::new(ext_http),
            Err(AuthError::InvalidConfig(_))
        ));

        // Loopback HTTP rejected when allow_insecure_loopback = false
        let loopback_disallowed = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::HttpsUrl {
                url: "http://127.0.0.1:8080/jwks.json".into(),
                allow_insecure_loopback: false,
            },
        );
        assert!(matches!(
            JwtVerifier::new(loopback_disallowed),
            Err(AuthError::InvalidConfig(_))
        ));

        // Loopback HTTP accepted ONLY when allow_insecure_loopback = true
        for ok_url in [
            "http://127.0.0.1:8080/jwks.json",
            "http://[::1]:8080/jwks.json",
            "http://localhost:8080/jwks.json",
            "https://idp.example.com/.well-known/jwks.json",
        ] {
            let cfg = JwtAuthConfig::new(
                TEST_ISSUER,
                TEST_AUDIENCE,
                JwksSource::HttpsUrl {
                    url: ok_url.into(),
                    allow_insecure_loopback: true,
                },
            );
            assert!(
                JwtVerifier::new(cfg).is_ok(),
                "expected valid URL: {ok_url}"
            );
        }

        // Directory passed as StaticFile must be rejected
        let dir = tempdir().unwrap();
        let dir_verifier = JwtVerifier::new(JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::StaticFile(dir.path().to_path_buf()),
        ))
        .unwrap();
        assert!(matches!(
            dir_verifier.prefetch_jwks(),
            Err(AuthError::JwksError(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let (_, ed_jwk) = generate_ed25519_key("ed-sym");
            let real_path = write_jwks_file(dir.path(), "real_jwks.json", vec![ed_jwk]);
            let link_path = dir.path().join("link_jwks.json");
            symlink(&real_path, &link_path).expect("create symlink");
            let sym_verifier = JwtVerifier::new(JwtAuthConfig::new(
                TEST_ISSUER,
                TEST_AUDIENCE,
                JwksSource::StaticFile(link_path),
            ))
            .unwrap();
            assert!(matches!(
                sym_verifier.prefetch_jwks(),
                Err(AuthError::JwksError(_))
            ));
        }
    }

    #[test]
    fn narrows_policy_monotonically_and_fails_closed_on_out_of_scope_or_missing_claims() {
        let base = base_test_policy();
        let mapping = JwtClaimMapping {
            tenant_claim: Some("org.id".into()),
            entity_claim: Some("sub".into()),
            prefix_claim: Some("workspace_prefix".into()),
            require_mapped_claims: true,
        };

        // 1. Valid narrowing across nested tenant, entity, subdirectory prefix, and TTL cap
        let caller = VerifiedJwtCaller {
            issuer: TEST_ISSUER.into(),
            subject: Some("user-1".into()),
            audience: vec![TEST_AUDIENCE.into()],
            expires_at: TEST_NOW + 45,
            not_before: None,
            issued_at: Some(TEST_NOW),
            jti: None,
            key_id: Some("ed-1".into()),
            algorithm: JwtAlgorithm::EdDSA,
            principal_hash: "abc".into(),
            claims: json!({
                "org": { "id": "acme" },
                "sub": "user-1",
                "workspace_prefix": "/workspace/acme/billing"
            }),
        };
        let narrowed = narrow_policy_for_caller_at(&base, &caller, &mapping, TEST_NOW).unwrap();
        assert_eq!(
            narrowed.scope.allowed_tenants,
            Some(BTreeSet::from(["acme".into()]))
        );
        assert_eq!(
            narrowed.scope.allowed_entities,
            Some(BTreeSet::from(["user-1".into()]))
        );
        assert_eq!(
            narrowed.scope.allowed_prefixes,
            Some(BTreeSet::from(["/workspace/acme/billing".into()]))
        );
        // Capped from base 600s down to JWT remaining 45s!
        assert_eq!(narrowed.time.lease_ttl_secs, 45);

        // 2. Long-lived JWT never widens base `lease_ttl_secs`
        let mut long_jwt = caller.clone();
        long_jwt.expires_at = TEST_NOW + 7200;
        let narrowed_long =
            narrow_policy_for_caller_at(&base, &long_jwt, &mapping, TEST_NOW).unwrap();
        assert_eq!(narrowed_long.time.lease_ttl_secs, 600);

        // 3. Out-of-policy tenant fails closed (never widens)
        let mut bad_tenant = caller.clone();
        bad_tenant.claims["org"]["id"] = json!("evil-corp");
        assert!(matches!(
            narrow_policy_for_caller_at(&base, &bad_tenant, &mapping, TEST_NOW),
            Err(AuthError::ScopeDenied(_))
        ));

        // 4. Out-of-policy entity fails closed (never widens)
        let mut bad_entity = caller.clone();
        bad_entity.claims["sub"] = json!("admin-999");
        assert!(matches!(
            narrow_policy_for_caller_at(&base, &bad_entity, &mapping, TEST_NOW),
            Err(AuthError::ScopeDenied(_))
        ));

        // 5. Sibling-prefix escape or traversal prefix fails closed
        for bad_prefix in [
            "/workspace/acme_evil",
            "/workspace",
            "/workspace/acme/../secret",
            "/workspace/acme/billing\0evil",
        ] {
            let mut bad_pref_caller = caller.clone();
            bad_pref_caller.claims["workspace_prefix"] = json!(bad_prefix);
            assert!(
                matches!(
                    narrow_policy_for_caller_at(&base, &bad_pref_caller, &mapping, TEST_NOW),
                    Err(AuthError::ScopeDenied(_) | AuthError::InvalidMappedClaim { .. })
                ),
                "expected failure for prefix '{bad_prefix}'"
            );
        }

        // 6. Missing mapped claim fails closed with MissingRequiredClaim (403)
        let mut missing_claim = caller.clone();
        missing_claim.claims = json!({ "sub": "user-1", "workspace_prefix": "/workspace/acme/a" });
        let err = narrow_policy_for_caller_at(&base, &missing_claim, &mapping, TEST_NOW)
            .expect_err("missing tenant claim must fail closed");
        assert!(matches!(err, AuthError::MissingRequiredClaim { .. }));
        assert_eq!(err.http_status_code(), 403);

        // 7. Immediately expiring JWT fails closed
        let mut expiring_now = caller.clone();
        expiring_now.expires_at = TEST_NOW;
        assert!(matches!(
            narrow_policy_for_caller_at(&base, &expiring_now, &mapping, TEST_NOW),
            Err(AuthError::TokenExpired)
        ));

        // 8. When base scope is None, claims narrow from unconstrained to exact claim set;
        //    when claim is a superset array ["acme", "evil"], intersection yields only ["acme"]!
        let mut open_base = base.clone();
        open_base.scope.allowed_tenants = None;
        let narrowed_from_open =
            narrow_policy_for_caller_at(&open_base, &caller, &mapping, TEST_NOW).unwrap();
        assert_eq!(
            narrowed_from_open.scope.allowed_tenants,
            Some(BTreeSet::from(["acme".into()]))
        );

        let mut superset_caller = caller.clone();
        superset_caller.claims["org"]["id"] = json!(["acme", "evil-corp"]);
        let narrowed_intersect =
            narrow_policy_for_caller_at(&base, &superset_caller, &mapping, TEST_NOW).unwrap();
        assert_eq!(
            narrowed_intersect.scope.allowed_tenants,
            Some(BTreeSet::from(["acme".into()]))
        );
    }

    #[test]
    fn jwks_loopback_http_rotation_refreshes_once_with_rate_limit_cooldown() {
        let (kp1, jwk1) = generate_ed25519_key("rot-k1");
        let (kp2, jwk2) = generate_ed25519_key("rot-k2");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let body_slot = Arc::new(Mutex::new(
            serde_json::to_string(&json!({ "keys": [jwk1] })).unwrap(),
        ));
        let req_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let srv_body = Arc::clone(&body_slot);
        let srv_count = Arc::clone(&req_count);
        let srv_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !srv_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(_) if line == "\r\n" || line == "\n" => break,
                                Ok(_) => continue,
                                Err(_) => break,
                            }
                        }
                        srv_count.fetch_add(1, Ordering::AcqRel);
                        let payload = srv_body.lock().unwrap().clone();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::HttpsUrl {
                url: format!("http://{addr}/.well-known/jwks.json"),
                allow_insecure_loopback: true,
            },
        );
        cfg.jwks_refresh_cooldown_secs = 10;
        let verifier = JwtVerifier::new(cfg).unwrap();

        let payload = json!({
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "sub": "rot-user",
            "exp": TEST_NOW + 120
        });

        // 1. Initial verify with k1 triggers first fetch (req_count == 1)
        let jwt1 = sign_eddsa_jwt(&kp1, &json!({"alg": "EdDSA", "kid": "rot-k1"}), &payload);
        assert!(verifier.verify_token_at(&jwt1, TEST_NOW).is_ok());
        assert_eq!(req_count.load(Ordering::Acquire), 1);

        // 2. Rotate IdP JWKS to k2; verifying k2 token triggers ONE refresh (req_count == 2)
        *body_slot.lock().unwrap() = serde_json::to_string(&json!({ "keys": [jwk2] })).unwrap();
        let jwt2 = sign_eddsa_jwt(&kp2, &json!({"alg": "EdDSA", "kid": "rot-k2"}), &payload);
        assert!(verifier.verify_token_at(&jwt2, TEST_NOW).is_ok());
        assert_eq!(req_count.load(Ordering::Acquire), 2);

        // 3. Immediate unknown `kid` within 10s cooldown MUST NOT hit the IdP (anti-DoS)
        let jwt_unknown = sign_eddsa_jwt(
            &kp2,
            &json!({"alg": "EdDSA", "kid": "attacker-unknown-kid"}),
            &payload,
        );
        assert!(matches!(
            verifier.verify_token_at(&jwt_unknown, TEST_NOW),
            Err(AuthError::InvalidSignature(_))
        ));
        assert_eq!(req_count.load(Ordering::Acquire), 2);

        stop.store(true, Ordering::Release);
        let _ = handle.join();
    }

    #[test]
    fn renders_rfc9728_metadata_and_sanitizes_www_authenticate() {
        let cfg = OAuthResourceMetadataConfig {
            resource: "https://mcp.example.test/mcp".into(),
            authorization_servers: vec!["https://idp.example.test".into()],
            scopes_supported: vec!["mcp:read".into(), "mcp:tools".into()],
            bearer_methods_supported: Vec::new(),
            resource_metadata_url: Some(
                "https://mcp.example.test/.well-known/oauth-protected-resource".into(),
            ),
        };
        cfg.validate().unwrap();
        let doc = render_oauth_protected_resource_json(&cfg);
        assert_eq!(doc["resource"], "https://mcp.example.test/mcp");
        assert_eq!(
            doc["authorization_servers"],
            json!(["https://idp.example.test"])
        );
        assert_eq!(doc["bearer_methods_supported"], json!(["header"]));
        assert_eq!(doc["scopes_supported"], json!(["mcp:read", "mcp:tools"]));

        // Injection payloads (CRLF, quotes, backslashes) must be completely stripped
        let header = format_www_authenticate_header(
            "lease-proxy\"\\\r\nX-Injected: evil",
            Some("https://mcp.example.test/.well-known/oauth-protected-resource\"\r\nEvil: 1"),
            Some("invalid_token\"\r\nSet-Cookie: x=1"),
        );
        assert!(!header.contains('\r'));
        assert!(!header.contains('\n'));
        assert!(!header.contains('\\'));
        // Exactly 3 quoted parameters => exactly 6 double quotes (zero quote breakout)
        assert_eq!(header.matches('"').count(), 6);
        assert_eq!(
            header,
            "Bearer realm=\"lease-proxyX-Injected: evil\", resource_metadata=\"https://mcp.example.test/.well-known/oauth-protected-resourceEvil:1\", error=\"invalid_tokenSet-Cookiex1\""
        );

        let clean = format_www_authenticate_header(
            "lease-proxy",
            Some("https://mcp.example.test/.well-known/oauth-protected-resource"),
            Some("invalid_token"),
        );
        assert_eq!(
            clean,
            "Bearer realm=\"lease-proxy\", resource_metadata=\"https://mcp.example.test/.well-known/oauth-protected-resource\", error=\"invalid_token\""
        );

        // Verify serde round-trip on JwtAuthConfig with both StaticFile and HttpsUrl sources
        let cfg_file = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::StaticFile(PathBuf::from("/tmp/jwks.json")),
        );
        let rt_file: JwtAuthConfig =
            serde_json::from_str(&serde_json::to_string(&cfg_file).unwrap()).unwrap();
        assert_eq!(rt_file, cfg_file);

        let cfg_url = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::HttpsUrl {
                url: "https://idp.example.test/jwks.json".into(),
                allow_insecure_loopback: false,
            },
        );
        let rt_url: JwtAuthConfig =
            serde_json::from_str(&serde_json::to_string(&cfg_url).unwrap()).unwrap();
        assert_eq!(rt_url, cfg_url);
    }

    #[test]
    fn rejects_missing_empty_sub_and_contradictory_nbf_gt_exp() {
        let dir = tempdir().unwrap();
        let (ed_kp, ed_jwk) = generate_ed25519_key("ed-sub-1");
        let jwks_path = write_jwks_file(dir.path(), "jwks.json", vec![ed_jwk]);
        let verifier = JwtVerifier::new(JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::StaticFile(jwks_path),
        ))
        .unwrap();

        // 1. Omitted `sub` rejected fail-closed with InvalidClaim
        let missing_sub = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-sub-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "exp": TEST_NOW + 120
            }),
        );
        let err = verifier
            .verify_token_at(&missing_sub, TEST_NOW)
            .expect_err("omitted sub must fail closed");
        assert!(matches!(err, AuthError::InvalidClaim(_)), "{err:?}");
        assert!(err.to_string().contains("sub"), "{err}");

        // 2. Empty `sub` rejected fail-closed
        let empty_sub = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-sub-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "sub": "",
                "exp": TEST_NOW + 120
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&empty_sub, TEST_NOW),
            Err(AuthError::InvalidClaim(_))
        ));

        // 3. Non-string `sub` rejected fail-closed
        let non_string_sub = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-sub-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "sub": 12345,
                "exp": TEST_NOW + 120
            }),
        );
        assert!(matches!(
            verifier.verify_token_at(&non_string_sub, TEST_NOW),
            Err(AuthError::InvalidClaim(_))
        ));

        // 4. Contradictory `nbf > exp` rejected fail-closed even within 30s clock skew
        let nbf_gt_exp = sign_eddsa_jwt(
            &ed_kp,
            &json!({"alg": "EdDSA", "kid": "ed-sub-1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "sub": "alice",
                "exp": TEST_NOW + 10,
                "nbf": TEST_NOW + 20
            }),
        );
        let err = verifier
            .verify_token_at(&nbf_gt_exp, TEST_NOW)
            .expect_err("nbf > exp must fail closed");
        assert!(matches!(err, AuthError::InvalidClaim(_)), "{err:?}");
        assert!(err.to_string().contains("nbf exceeds exp"), "{err}");
    }

    #[test]
    fn build_caller_attenuation_plan_preserves_sql_lock_blocks_oracle_and_binds_scope_hash() {
        use crate::lease::LeaseChain;

        let now_ts = Timestamp::from_second(TEST_NOW).unwrap();

        // A. Base policy with `allowed_tenants = Some`, `require_tenant_in_sql = false`,
        //    and `allowed_entities = None` sets `unscoped_tenant_sql_locked = true`.
        let mut locked_policy = base_test_policy();
        locked_policy.scope.allowed_entities = None;
        locked_policy.scope.require_tenant_in_sql = false;
        locked_policy.tools.allowed_tools.insert("run_sql".into());
        assert!(ActiveBounds::from_policy(&locked_policy).unscoped_tenant_sql_locked);

        let entity_mapping = JwtClaimMapping {
            tenant_claim: Some("org_id".into()),
            entity_claim: Some("sub".into()),
            prefix_claim: None,
            require_mapped_claims: true,
        };
        let caller_lock = VerifiedJwtCaller {
            issuer: TEST_ISSUER.into(),
            subject: Some("user-1".into()),
            audience: vec![TEST_AUDIENCE.into()],
            expires_at: TEST_NOW + 120,
            not_before: None,
            issued_at: Some(TEST_NOW),
            jti: None,
            key_id: Some("ed-1".into()),
            algorithm: JwtAlgorithm::EdDSA,
            principal_hash: "p1".into(),
            claims: json!({
                "org_id": "acme",
                "sub": "user-1"
            }),
        };

        // Direct PolicySpec narrowing must fail closed (cannot preserve unscoped_tenant_sql_locked)
        let direct_err =
            narrow_policy_for_caller_at(&locked_policy, &caller_lock, &entity_mapping, TEST_NOW)
                .expect_err("bare PolicySpec narrowing cannot clear unscoped_tenant_sql_locked");
        assert!(matches!(direct_err, AuthError::ScopeDenied(_)));

        // Cryptographic Hop-1 attenuation plan SUCCEEDS and preserves unscoped_tenant_sql_locked!
        let plan =
            build_caller_attenuation_plan_at(&locked_policy, &caller_lock, &entity_mapping, now_ts)
                .expect("Hop-1 attenuation plan must preserve unscoped_tenant_sql_locked");
        let mut chain = LeaseChain::new(&locked_policy, "traj_lock".into(), now_ts);
        let hop1 = chain
            .attenuate(plan.delta.clone(), "oidc_jwt_caller_attenuation", now_ts)
            .expect("Hop-1 attenuation must succeed");
        assert!(hop1.bounds.unscoped_tenant_sql_locked);
        assert_eq!(
            hop1.bounds.scope.allowed_entities,
            Some(BTreeSet::from(["user-1".into()]))
        );

        // B. Hidden-column SQL WHERE oracle: `allowed_fields` excludes all ENTITY_COLS while
        //    `allowed_entities` transitions None -> Some via JWT claim -> rejected with 403!
        let mut oracle_policy = base_test_policy();
        oracle_policy.scope.allowed_entities = None;
        oracle_policy.scope.allowed_tenants = None;
        oracle_policy.data.allowed_fields = Some(BTreeSet::from(["id".into(), "amount".into()]));
        oracle_policy.tools.allowed_tools.insert("run_sql".into());
        let entity_only_mapping = JwtClaimMapping {
            tenant_claim: None,
            entity_claim: Some("sub".into()),
            prefix_claim: None,
            require_mapped_claims: true,
        };
        let oracle_err = build_caller_attenuation_plan_at(
            &oracle_policy,
            &caller_lock,
            &entity_only_mapping,
            now_ts,
        )
        .expect_err("hidden-column SQL WHERE oracle must fail closed before spawn");
        assert!(matches!(oracle_err, AuthError::ScopeDenied(_)));
        assert_eq!(oracle_err.http_status_code(), 403);
        assert!(matches!(
            narrow_policy_for_caller_at(
                &oracle_policy,
                &caller_lock,
                &entity_only_mapping,
                TEST_NOW
            ),
            Err(AuthError::ScopeDenied(_))
        ));

        // C. Scope-bound `owner_binding_hash`: stable across `exp` refresh, changes on any
        //    `(iss, sub, allowed_tenants, allowed_entities, allowed_prefixes)` change.
        let base = base_test_policy();
        let full_mapping = JwtClaimMapping {
            tenant_claim: Some("org_id".into()),
            entity_claim: Some("entity".into()),
            prefix_claim: Some("workspace_prefix".into()),
            require_mapped_claims: true,
        };
        let c_base = VerifiedJwtCaller {
            issuer: TEST_ISSUER.into(),
            subject: Some("alice".into()),
            audience: vec![TEST_AUDIENCE.into()],
            expires_at: TEST_NOW + 60,
            not_before: None,
            issued_at: Some(TEST_NOW),
            jti: None,
            key_id: Some("ed-1".into()),
            algorithm: JwtAlgorithm::EdDSA,
            principal_hash: "h".into(),
            claims: json!({
                "org_id": "acme",
                "entity": "user-1",
                "workspace_prefix": "/workspace/acme/billing"
            }),
        };
        let plan_base =
            build_caller_attenuation_plan_at(&base, &c_base, &full_mapping, now_ts).unwrap();

        // Refreshed JWT (`exp` extended) -> identical owner_binding_hash
        let mut c_refreshed = c_base.clone();
        c_refreshed.expires_at = TEST_NOW + 300;
        let plan_refreshed =
            build_caller_attenuation_plan_at(&base, &c_refreshed, &full_mapping, now_ts).unwrap();
        assert_eq!(
            plan_base.owner_binding_hash,
            plan_refreshed.owner_binding_hash
        );

        // Changed `sub` -> different owner_binding_hash
        let mut c_sub = c_base.clone();
        c_sub.subject = Some("bob".into());
        let plan_sub =
            build_caller_attenuation_plan_at(&base, &c_sub, &full_mapping, now_ts).unwrap();
        assert_ne!(plan_base.owner_binding_hash, plan_sub.owner_binding_hash);

        // Changed `iss` -> different owner_binding_hash
        let mut c_iss = c_base.clone();
        c_iss.issuer = "https://idp-2.example.test".into();
        let plan_iss =
            build_caller_attenuation_plan_at(&base, &c_iss, &full_mapping, now_ts).unwrap();
        assert_ne!(plan_base.owner_binding_hash, plan_iss.owner_binding_hash);

        // Changed mapped tenant -> different owner_binding_hash
        let mut c_tenant = c_base.clone();
        c_tenant.claims["org_id"] = json!("beta");
        let plan_tenant =
            build_caller_attenuation_plan_at(&base, &c_tenant, &full_mapping, now_ts).unwrap();
        assert_ne!(plan_base.owner_binding_hash, plan_tenant.owner_binding_hash);

        // Changed mapped entity -> different owner_binding_hash
        let mut c_entity = c_base.clone();
        c_entity.claims["entity"] = json!("user-2");
        let plan_entity =
            build_caller_attenuation_plan_at(&base, &c_entity, &full_mapping, now_ts).unwrap();
        assert_ne!(plan_base.owner_binding_hash, plan_entity.owner_binding_hash);

        // Changed mapped prefix -> different owner_binding_hash
        let mut c_prefix = c_base.clone();
        c_prefix.claims["workspace_prefix"] = json!("/workspace/acme/support");
        let plan_prefix =
            build_caller_attenuation_plan_at(&base, &c_prefix, &full_mapping, now_ts).unwrap();
        assert_ne!(plan_base.owner_binding_hash, plan_prefix.owner_binding_hash);
    }

    #[test]
    fn oauth_metadata_validate_rejects_invalid_scopes_supported() {
        let base_cfg = OAuthResourceMetadataConfig {
            resource: "https://mcp.example.test/mcp".into(),
            authorization_servers: vec!["https://idp.example.test".into()],
            scopes_supported: vec!["mcp:read".into()],
            bearer_methods_supported: vec!["header".into()],
            resource_metadata_url: None,
        };
        base_cfg.validate().unwrap();

        for bad_scope in [
            String::new(),
            "mcp:read mcp:write".into(),
            "mcp:read\r\nX-Injected: 1".into(),
            "mcp:\u{202E}read".into(),
            "mcp:\0null".into(),
            "a".repeat(257),
        ] {
            let mut cfg = base_cfg.clone();
            cfg.scopes_supported = vec![bad_scope.clone()];
            assert!(
                matches!(cfg.validate(), Err(AuthError::InvalidConfig(_))),
                "expected InvalidConfig for bad scope {:?}",
                bad_scope
            );
        }
    }

    #[test]
    fn jwt_verifier_with_shutdown_aborts_blocked_refresh_and_backoff_stops_stampede() {
        // 1. Hanging loopback server: `with_shutdown` aborts blocked refresh well before timeout!
        let hang_listener = TcpListener::bind("127.0.0.1:0").expect("bind hanging listener");
        let hang_addr = hang_listener.local_addr().unwrap();
        let hang_release = Arc::new(AtomicBool::new(false));
        let hang_release_srv = Arc::clone(&hang_release);
        let hang_srv = thread::spawn(move || {
            if let Ok((stream, _)) = hang_listener.accept() {
                while !hang_release_srv.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(10));
                }
                drop(stream);
            }
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let mut hang_cfg = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::HttpsUrl {
                url: format!("http://{hang_addr}/jwks.json"),
                allow_insecure_loopback: true,
            },
        );
        hang_cfg.jwks_http_timeout_secs = 10;
        let hang_verifier = JwtVerifier::new(hang_cfg)
            .unwrap()
            .with_shutdown(Arc::clone(&shutdown));

        let shutdown_trigger = Arc::clone(&shutdown);
        let trigger_handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            shutdown_trigger.store(true, Ordering::Release);
        });

        let started = Instant::now();
        let err = hang_verifier
            .prefetch_jwks()
            .expect_err("blocked JWKS refresh must abort on shutdown");
        let elapsed = started.elapsed();
        trigger_handle.join().unwrap();
        hang_release.store(true, Ordering::Release);
        let _ = hang_srv.join();

        assert!(matches!(err, AuthError::JwksError(_)), "{err:?}");
        assert!(
            elapsed < Duration::from_secs(3),
            "shutdown must abort blocked JWKS refresh far below 10s timeout (took {elapsed:?})"
        );

        // 2. Failure backoff: consecutive failed cold-cache refreshes fail fast without stampeding
        let fail_listener = TcpListener::bind("127.0.0.1:0").expect("bind failing listener");
        let fail_addr = fail_listener.local_addr().unwrap();
        fail_listener.set_nonblocking(true).unwrap();
        let fail_hits = Arc::new(AtomicUsize::new(0));
        let fail_stop = Arc::new(AtomicBool::new(false));
        let fail_hits_srv = Arc::clone(&fail_hits);
        let fail_stop_srv = Arc::clone(&fail_stop);
        let fail_srv = thread::spawn(move || {
            while !fail_stop_srv.load(Ordering::Acquire) {
                match fail_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(_) if line == "\r\n" || line == "\n" => break,
                                Ok(_) => continue,
                                Err(_) => break,
                            }
                        }
                        fail_hits_srv.fetch_add(1, Ordering::AcqRel);
                        let _ = stream.write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let (kp, _) = generate_ed25519_key("backoff-k1");
        let jwt = sign_eddsa_jwt(
            &kp,
            &json!({"alg": "EdDSA", "kid": "backoff-k1"}),
            &json!({
                "iss": TEST_ISSUER,
                "aud": TEST_AUDIENCE,
                "sub": "alice",
                "exp": TEST_NOW + 120
            }),
        );
        let fail_cfg = JwtAuthConfig::new(
            TEST_ISSUER,
            TEST_AUDIENCE,
            JwksSource::HttpsUrl {
                url: format!("http://{fail_addr}/jwks.json"),
                allow_insecure_loopback: true,
            },
        );
        let fail_verifier = JwtVerifier::new(fail_cfg).unwrap();

        let err1 = fail_verifier
            .verify_token_at(&jwt, TEST_NOW)
            .expect_err("503 JWKS endpoint must fail");
        assert!(matches!(err1, AuthError::JwksError(_)));
        assert_eq!(fail_hits.load(Ordering::Acquire), 1);

        let err2 = fail_verifier
            .verify_token_at(&jwt, TEST_NOW)
            .expect_err("second refresh within failure backoff must fail fast");
        assert!(matches!(err2, AuthError::JwksError(_)));
        assert!(
            err2.to_string().contains("failure backoff"),
            "unexpected error: {err2}"
        );
        assert_eq!(
            fail_hits.load(Ordering::Acquire),
            1,
            "failure backoff must prevent a second outbound HTTP hit"
        );

        fail_stop.store(true, Ordering::Release);
        let _ = fail_srv.join();
    }
}
