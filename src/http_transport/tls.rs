use super::wire::DeadlineTcpStream;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Maximum permitted PEM file or byte-slice size loaded for inbound TLS certificates or keys.
pub const MAX_TLS_PEM_BYTES: usize = 256 * 1024;

/// Maximum number of PEM blocks accepted in a single certificate chain or key file.
const MAX_PEM_BLOCKS: usize = 64;

/// Configuration for native inbound HTTPS/TLS termination on the Streamable HTTP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundTlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn into_inner_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        0x0100
    } else if cfg!(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    )) {
        0o100000
    } else if cfg!(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    )) {
        0o400000
    } else {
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
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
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

fn is_valid_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && !label.starts_with([' ', '-'])
        && !label.ends_with([' ', '-'])
        && !label.contains("  ")
        && !label.contains("--")
        && label
            .bytes()
            .all(|b| b == b' ' || (0x21..=0x7e).contains(&b))
}

fn parse_pem_blocks_zeroizing(pem_bytes: &[u8]) -> io::Result<Vec<(String, ZeroizingBytes)>> {
    if pem_bytes.len() > MAX_TLS_PEM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "PEM input ({} bytes) exceeds MAX_TLS_PEM_BYTES ({MAX_TLS_PEM_BYTES})",
                pem_bytes.len()
            ),
        ));
    }
    if pem_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PEM input contains forbidden NUL byte",
        ));
    }
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "PEM input is not valid UTF-8"))?;

    let mut blocks: Vec<(String, ZeroizingBytes)> = Vec::new();
    let mut current_label: Option<String> = None;
    // Pre-allocate to `pem_bytes.len()` so base64 accumulation never reallocates private key bytes
    // onto an unzeroized heap allocation.
    let mut b64_buf = ZeroizingBytes(Vec::with_capacity(pem_bytes.len()));

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.contains('\r') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bare CR byte rejected inside PEM input",
            ));
        }
        let trimmed = line.trim();

        if current_label.is_some() {
            if trimmed.starts_with("-----BEGIN") {
                let active_label = current_label.as_deref().unwrap_or("");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unclosed PEM block '{active_label}': encountered nested BEGIN before END"
                    ),
                ));
            }
            if trimmed.starts_with("-----END") {
                let active_label = current_label.take().expect("active label present");
                let end_label = trimmed
                    .strip_prefix("-----END ")
                    .and_then(|rest| rest.strip_suffix("-----"));
                if end_label != Some(active_label.as_str()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("mismatched or malformed PEM END marker for '{active_label}'"),
                    ));
                }
                if b64_buf.0.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("empty base64 payload in PEM block '{active_label}'"),
                    ));
                }
                let der = ZeroizingBytes(STANDARD.decode(&b64_buf.0).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid base64 payload in PEM block '{active_label}': {e}"),
                    )
                })?);
                zeroize_bytes(&mut b64_buf.0);
                b64_buf.0.clear();
                if der.0.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("PEM block '{active_label}' decoded to empty payload"),
                    ));
                }
                blocks.push((active_label, der));
                continue;
            }
            if trimmed.starts_with("-----") {
                let active_label = current_label.as_deref().unwrap_or("");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed PEM boundary inside '{active_label}' block"),
                ));
            }
            let active_label = current_label.as_deref().unwrap_or("");
            for &b in line.as_bytes() {
                if b.is_ascii_whitespace() {
                    continue;
                }
                if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
                    b64_buf.0.push(b);
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "invalid non-base64 byte 0x{b:02x} inside PEM block '{active_label}'"
                        ),
                    ));
                }
            }
        } else {
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with("-----END") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected PEM END marker without matching BEGIN",
                ));
            }
            if trimmed.starts_with("-----BEGIN") {
                let label = trimmed
                    .strip_prefix("-----BEGIN ")
                    .and_then(|rest| rest.strip_suffix("-----"))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed PEM BEGIN encapsulation boundary",
                        )
                    })?;
                if !is_valid_pem_label(label) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid RFC 7468 PEM label '{label}'"),
                    ));
                }
                if blocks.len() >= MAX_PEM_BLOCKS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("PEM input exceeds maximum block count ({MAX_PEM_BLOCKS})"),
                    ));
                }
                zeroize_bytes(&mut b64_buf.0);
                b64_buf.0.clear();
                current_label = Some(label.to_string());
                continue;
            }
            if trimmed.starts_with("-----") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed PEM encapsulation boundary outside block",
                ));
            }
        }
    }

    if let Some(unclosed) = current_label {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("truncated/unclosed PEM block '{unclosed}' (missing END boundary)"),
        ));
    }
    if blocks.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no valid PEM blocks found",
        ));
    }

    Ok(blocks)
}

/// Strictly parse RFC 7468 PEM blocks (`-----BEGIN <LABEL>-----` .. `-----END <LABEL>-----`)
/// with a hard [`MAX_TLS_PEM_BYTES`] ceiling, stripping ASCII whitespace inside base64 bodies,
/// decoding via standard base64, and rejecting malformed boundaries, unclosed blocks, or empty
/// payloads.
#[cfg(test)]
pub(super) fn parse_pem_blocks(pem_bytes: &[u8]) -> io::Result<Vec<(String, Vec<u8>)>> {
    let blocks = parse_pem_blocks_zeroizing(pem_bytes)?;
    Ok(blocks
        .into_iter()
        .map(|(label, der)| (label, der.into_inner_vec()))
        .collect())
}

fn read_pem_file_guarded(path: &Path, warn_broad_perms: bool) -> io::Result<ZeroizingBytes> {
    let lmeta = fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || is_windows_reparse_point(&lmeta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to load TLS PEM from symlink or reparse point: {}",
                path.display()
            ),
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to load TLS PEM from non-regular file (directory, FIFO, or device): {}",
                path.display()
            ),
        ));
    }
    if lmeta.len() > MAX_TLS_PEM_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "TLS PEM file '{}' ({} bytes) exceeds MAX_TLS_PEM_BYTES ({MAX_TLS_PEM_BYTES})",
                path.display(),
                lmeta.len()
            ),
        ));
    }

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = open_opts.open(path)?;
    let fmeta = file.metadata()?;
    if is_windows_reparse_point(&fmeta) || !fmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "opened TLS PEM file descriptor is not a regular file: {}",
                path.display()
            ),
        ));
    }
    #[cfg(windows)]
    {
        let post_lmeta = fs::symlink_metadata(path)?;
        if post_lmeta.file_type().is_symlink()
            || is_windows_reparse_point(&post_lmeta)
            || !post_lmeta.file_type().is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "TLS PEM file '{}' became a symlink, reparse point, or non-regular file during open",
                    path.display()
                ),
            ));
        }
    }
    if fmeta.len() > MAX_TLS_PEM_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "TLS PEM file '{}' ({} bytes) exceeds MAX_TLS_PEM_BYTES ({MAX_TLS_PEM_BYTES})",
                path.display(),
                fmeta.len()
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
                    "TLS PEM file '{}' changed during open (device/inode mismatch)",
                    path.display()
                ),
            ));
        }
        if warn_broad_perms && (fmeta.mode() & 0o077) != 0 {
            let safe_path = crate::inspect::sanitize_terminal_text(&path.to_string_lossy());
            eprintln!(
                "warning: TLS private key '{safe_path}' has broad permissions ({:04o}); restrict to 0600",
                fmeta.mode() & 0o7777
            );
        }
    }
    #[cfg(not(unix))]
    let _ = warn_broad_perms;

    // Pre-allocate `cap + 1` bytes and read directly into the buffer so EOF probing never triggers
    // `Vec::read_to_end` reallocation that would copy private key bytes onto unzeroized heap.
    let cap = usize::try_from(fmeta.len())
        .unwrap_or(0)
        .min(MAX_TLS_PEM_BYTES);
    let mut buf = ZeroizingBytes(vec![0u8; cap.saturating_add(1)]);
    let mut total = 0usize;
    let mut limited = file.take((MAX_TLS_PEM_BYTES as u64) + 1);
    loop {
        if total == buf.0.len() {
            if total > MAX_TLS_PEM_BYTES {
                break;
            }
            let new_len = buf.0.len().saturating_mul(2).min(MAX_TLS_PEM_BYTES + 1);
            let mut grown = ZeroizingBytes(vec![0u8; new_len]);
            grown.0[..total].copy_from_slice(&buf.0[..total]);
            buf = grown;
        }
        match limited.read(&mut buf.0[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.0.truncate(total);
    if buf.0.len() > MAX_TLS_PEM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "TLS PEM file '{}' exceeds MAX_TLS_PEM_BYTES ({MAX_TLS_PEM_BYTES})",
                path.display()
            ),
        ));
    }

    Ok(buf)
}

/// Load one or more X.509 certificates (`CERTIFICATE` PEM blocks) from a regular file on disk,
/// refusing symlinks, reparse points, directories, FIFOs, and empty certificate files.
pub(super) fn load_certs_from_pem_file(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let pem = read_pem_file_guarded(path, false)?;
    let blocks = parse_pem_blocks_zeroizing(&pem.0)?;
    let mut certs = Vec::new();
    for (label, der) in blocks {
        if label == "CERTIFICATE" {
            certs.push(CertificateDer::from(der.into_inner_vec()));
        }
    }
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no CERTIFICATE PEM blocks found in '{}'", path.display()),
        ));
    }
    Ok(certs)
}

/// Load exactly one unencrypted private key (`PRIVATE KEY`, `RSA PRIVATE KEY`, or
/// `EC PRIVATE KEY`) from a regular file on disk, enforcing symlink/reparse/FIFO guards,
/// warning on broad Unix permissions, and zeroizing temporary PEM and DER buffers before returning.
pub(super) fn load_private_key_from_pem_file(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    enum PendingPrivateKey {
        Pkcs8(ZeroizingBytes),
        Pkcs1(ZeroizingBytes),
        Sec1(ZeroizingBytes),
    }

    let pem = read_pem_file_guarded(path, true)?;
    let blocks = parse_pem_blocks_zeroizing(&pem.0)?;

    let mut key: Option<PendingPrivateKey> = None;
    for (label, der) in blocks {
        let parsed = match label.as_str() {
            "PRIVATE KEY" => Some(PendingPrivateKey::Pkcs8(der)),
            "RSA PRIVATE KEY" => Some(PendingPrivateKey::Pkcs1(der)),
            "EC PRIVATE KEY" => Some(PendingPrivateKey::Sec1(der)),
            "ENCRYPTED PRIVATE KEY" => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "encrypted private key in '{}' is not supported (supply an unencrypted PKCS#8, PKCS#1, or SEC1 PEM key)",
                        path.display()
                    ),
                ));
            }
            _ => None,
        };
        if let Some(candidate) = parsed {
            if key.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "TLS private key file '{}' must contain exactly 1 private key block (found multiple)",
                        path.display()
                    ),
                ));
            }
            key = Some(candidate);
        }
    }

    drop(pem);

    match key {
        Some(PendingPrivateKey::Pkcs8(der)) => Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            der.into_inner_vec(),
        ))),
        Some(PendingPrivateKey::Pkcs1(der)) => Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
            der.into_inner_vec(),
        ))),
        Some(PendingPrivateKey::Sec1(der)) => Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            der.into_inner_vec(),
        ))),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "no PRIVATE KEY, RSA PRIVATE KEY, or EC PRIVATE KEY PEM block found in '{}'",
                path.display()
            ),
        )),
    }
}

/// Build a hardened `rustls::ServerConfig` backed by the `ring` crypto provider with safe default
/// TLS 1.2 + TLS 1.3 protocol versions and HTTP/1.1 ALPN.
pub(super) fn build_tls_server_config(
    cfg: &InboundTlsConfig,
) -> io::Result<Arc<rustls::ServerConfig>> {
    let certs = load_certs_from_pem_file(&cfg.cert_path)?;
    let key = load_private_key_from_pem_file(&cfg.key_path)?;
    // Cargo.toml enables `rustls` with the `ring` feature (zero aws-lc CMake dependency).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to build TLS 1.2/1.3 server config: {e}"),
            )
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid TLS certificate chain or private key: {e}"),
            )
        })?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

/// RAII guard restoring `DeadlineTcpStream` shutdown flags unconditionally after a bounded
/// shutdown-bypass write (even on early error or panic).
struct TlsShutdownBypassGuard<'a> {
    tls: &'a mut rustls::StreamOwned<rustls::ServerConnection, DeadlineTcpStream>,
    saved: (Option<Arc<AtomicBool>>, Option<Arc<AtomicBool>>),
}

impl Drop for TlsShutdownBypassGuard<'_> {
    fn drop(&mut self) {
        let saved = (self.saved.0.take(), self.saved.1.take());
        self.tls.sock.restore_shutdowns(saved);
    }
}

/// RAII guard restoring blocking mode on a `TcpStream` unconditionally after a non-blocking
/// peer-disconnect probe (even on early return or panic).
struct NonBlockingStreamGuard<'a>(&'a mut TcpStream);

impl Drop for NonBlockingStreamGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.set_nonblocking(false);
    }
}

/// Unified inbound HTTP/HTTPS server stream wrapping a deadline- and shutdown-enforced
/// [`DeadlineTcpStream`].
pub(super) enum ServerStream {
    Plain(DeadlineTcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, DeadlineTcpStream>>),
}

impl ServerStream {
    pub(super) fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(s) => s.local_addr(),
            Self::Tls(s) => s.sock.local_addr(),
        }
    }

    pub(super) fn set_deadline(&mut self, deadline: Instant) {
        match self {
            Self::Plain(s) => s.set_deadline(deadline),
            Self::Tls(s) => s.sock.set_deadline(deadline),
        }
    }

    pub(super) fn set_session_shutdown(&mut self, shutdown: Arc<AtomicBool>) {
        match self {
            Self::Plain(s) => s.set_session_shutdown(shutdown),
            Self::Tls(s) => s.sock.set_session_shutdown(shutdown),
        }
    }

    pub(super) fn is_shutdown(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_shutdown(),
            Self::Tls(s) => s.sock.is_shutdown(),
        }
    }

    fn is_shutdown_or(&self, shutdown: Option<&AtomicBool>) -> bool {
        self.is_shutdown() || shutdown.is_some_and(|s| s.load(Ordering::Relaxed))
    }

    /// Write all bytes in `buf` and flush while respecting both the stream's inner
    /// [`DeadlineTcpStream`] and an explicit per-response `deadline` + optional `shutdown` flag.
    pub(super) fn write_all_deadline(
        &mut self,
        buf: &[u8],
        deadline: Instant,
        shutdown: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if self.is_shutdown_or(shutdown) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        if deadline
            .checked_duration_since(Instant::now())
            .is_none_or(|d| d.is_zero())
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP write exceeded configured I/O deadline",
            ));
        }
        self.set_deadline(deadline);

        let mut written = 0usize;
        while written < buf.len() {
            if self.is_shutdown_or(shutdown) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "shutdown requested",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP write exceeded configured I/O deadline",
                ));
            }
            match self.write(&buf[written..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write HTTP response to client stream",
                    ));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if self.is_shutdown_or(shutdown) {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "shutdown requested",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        loop {
            if self.is_shutdown_or(shutdown) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "shutdown requested",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP write exceeded configured I/O deadline",
                ));
            }
            match self.flush() {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if self.is_shutdown_or(shutdown) {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "shutdown requested",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Write all bytes in `buf` and flush up to `deadline` EVEN WHEN the stream's server or
    /// session shutdown flag is already set, so graceful shutdown `503` responses flush cleanly
    /// over both plaintext TCP and TLS before closing.
    pub(super) fn write_all_deadline_ignoring_shutdown(
        &mut self,
        buf: &[u8],
        deadline: Instant,
    ) -> io::Result<()> {
        if deadline
            .checked_duration_since(Instant::now())
            .is_none_or(|d| d.is_zero())
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP write exceeded configured I/O deadline",
            ));
        }

        match self {
            Self::Plain(stream) => {
                super::wire::write_all_with_deadline(stream.get_mut(), buf, deadline, None)
            }
            Self::Tls(tls_stream) => {
                let saved = tls_stream.sock.take_shutdowns();
                let guard = TlsShutdownBypassGuard {
                    tls: tls_stream,
                    saved,
                };
                guard.tls.sock.set_deadline(deadline);

                let mut written = 0usize;
                while written < buf.len() {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP write exceeded configured I/O deadline",
                        ));
                    }
                    match guard.tls.write(&buf[written..]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "failed to write HTTP response to client stream",
                            ));
                        }
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }

                loop {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP write exceeded configured I/O deadline",
                        ));
                    }
                    match guard.tls.flush() {
                        Ok(()) => return Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    /// Non-blocking probe returning `true` when the remote peer has closed or reset the stream
    /// (TCP FIN/RST on plaintext, or TLS `close_notify`/EOF/fatal alert/TCP RST on TLS), and
    /// `false` when the peer remains connected and idle. Restores blocking mode unconditionally.
    pub(super) fn is_peer_closed(&mut self) -> bool {
        match self {
            Self::Plain(stream) => {
                let tcp = stream.get_mut();
                if tcp.set_nonblocking(true).is_err() {
                    return false;
                }
                let tcp_guard = NonBlockingStreamGuard(tcp);
                let mut byte = [0u8; 1];
                match tcp_guard.0.peek(&mut byte) {
                    Ok(0) => true,
                    Ok(_) => false,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::Interrupted =>
                    {
                        false
                    }
                    Err(_) => true,
                }
            }
            Self::Tls(tls_stream) => {
                let tls = &mut **tls_stream;
                let conn = &mut tls.conn;
                let tcp = tls.sock.get_mut();
                if tcp.set_nonblocking(true).is_err() {
                    return false;
                }
                let tcp_guard = NonBlockingStreamGuard(tcp);

                match conn.process_new_packets() {
                    Ok(io_state) => {
                        if io_state.peer_has_closed() {
                            return true;
                        }
                        if io_state.plaintext_bytes_to_read() > 0 || !conn.wants_read() {
                            return false;
                        }
                    }
                    Err(_) => return true,
                }

                for _ in 0..8 {
                    match conn.read_tls(tcp_guard.0) {
                        Ok(0) => return true,
                        Ok(_) => match conn.process_new_packets() {
                            Ok(io_state) => {
                                if io_state.peer_has_closed() {
                                    return true;
                                }
                                if io_state.plaintext_bytes_to_read() > 0 || !conn.wants_read() {
                                    return false;
                                }
                            }
                            Err(_) => return true,
                        },
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::Interrupted =>
                        {
                            return false;
                        }
                        Err(_) => return true,
                    }
                }
                false
            }
        }
    }
}

impl Read for ServerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => match s.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted && s.sock.is_shutdown() => {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "shutdown requested",
                    ))
                }
                other => other,
            },
        }
    }
}

impl Write for ServerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => match s.write(buf) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted && s.sock.is_shutdown() => {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "shutdown requested",
                    ))
                }
                other => other,
            },
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => match s.flush() {
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted && s.sock.is_shutdown() => {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "shutdown requested",
                    ))
                }
                other => other,
            },
        }
    }
}

/// Accept an inbound client TCP stream into a plaintext or TLS [`ServerStream`], eagerly
/// completing the rustls server handshake under the absolute wall-clock `deadline` and
/// cooperative `shutdown` flag.
pub(super) fn accept_server_stream(
    tcp: TcpStream,
    tls_cfg: Option<&Arc<rustls::ServerConfig>>,
    deadline: Instant,
    shutdown: Option<Arc<AtomicBool>>,
) -> io::Result<ServerStream> {
    if shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "shutdown requested",
        ));
    }
    if deadline
        .checked_duration_since(Instant::now())
        .is_none_or(|d| d.is_zero())
    {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TLS handshake deadline exceeded",
        ));
    }
    let _ = tcp.set_nodelay(true);

    let Some(cfg) = tls_cfg else {
        return Ok(ServerStream::Plain(DeadlineTcpStream::new(
            tcp, deadline, shutdown,
        )));
    };

    let mut conn = rustls::ServerConnection::new(Arc::clone(cfg))
        .map_err(|e| io::Error::other(format!("TLS server connection init failed: {e}")))?;
    // Use ConnectionAborted inside rustls::StreamOwned so rustls::complete_io/flush never
    // retry on Interrupted; ServerStream translates it back to Interrupted on shutdown.
    let mut dl_tcp = DeadlineTcpStream::new(tcp, deadline, shutdown)
        .with_shutdown_error_kind(io::ErrorKind::ConnectionAborted);

    while conn.is_handshaking() {
        if dl_tcp.is_shutdown() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake deadline exceeded",
            ));
        }
        match conn.complete_io(&mut dl_tcp) {
            Ok((0, 0)) if conn.is_handshaking() => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed connection before completing TLS handshake",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted && dl_tcp.is_shutdown() => {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "shutdown requested",
                ));
            }
            Err(e) => return Err(e),
        }
    }

    Ok(ServerStream::Tls(Box::new(rustls::StreamOwned::new(
        conn, dl_tcp,
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pem_blocks_valid_single_and_multi() {
        let pem = concat!(
            "subject=CN = localhost\r\n",
            "-----BEGIN CERTIFICATE-----\r\n",
            "AQID BA==\r\n",
            "-----END CERTIFICATE-----\r\n",
            "\n",
            "-----BEGIN PRIVATE KEY-----\n",
            "BQYH\n",
            "CA==\n",
            "-----END PRIVATE KEY-----\n",
        );
        let blocks = parse_pem_blocks(pem.as_bytes()).expect("valid PEM must parse");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].0, "CERTIFICATE");
        assert_eq!(blocks[0].1, vec![1, 2, 3, 4]);
        assert_eq!(blocks[1].0, "PRIVATE KEY");
        assert_eq!(blocks[1].1, vec![5, 6, 7, 8]);
    }

    #[test]
    fn parse_pem_blocks_rejects_malformed_unclosed_empty_oversized() {
        // Empty input and whitespace-only input
        assert_eq!(
            parse_pem_blocks(b"").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            parse_pem_blocks(b"   \r\n\t\n").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Empty payload inside block
        let empty_body = b"-----BEGIN CERTIFICATE-----\n   \n-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_pem_blocks(empty_body).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Truncated / unclosed block
        let unclosed = b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n";
        assert_eq!(
            parse_pem_blocks(unclosed).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Mismatched END label
        let mismatch = b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END PRIVATE KEY-----\n";
        assert_eq!(
            parse_pem_blocks(mismatch).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Unexpected END without BEGIN
        let stray_end = b"-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_pem_blocks(stray_end).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Nested BEGIN before END
        let nested = b"-----BEGIN CERTIFICATE-----\nAQID\n-----BEGIN CERTIFICATE-----\nBA==\n-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_pem_blocks(nested).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Malformed encapsulation boundary
        let bad_begin = b"-----BEGIN CERTIFICATE----\nAQIDBA==\n-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_pem_blocks(bad_begin).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Invalid non-base64 payload
        let bad_b64 =
            b"-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_pem_blocks(bad_b64).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Oversized input (> MAX_TLS_PEM_BYTES)
        let oversized = vec![b'A'; MAX_TLS_PEM_BYTES + 1];
        assert_eq!(
            parse_pem_blocks(&oversized).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn load_pem_files_enforce_block_counts_and_reject_directories() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Directory refusal (cross-platform)
        assert_eq!(
            load_certs_from_pem_file(dir.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            load_private_key_from_pem_file(dir.path())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // Cert-only file: succeeds for certs, fails closed for private key
        let cert_path = dir.path().join("cert.pem");
        fs::write(
            &cert_path,
            "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
        )
        .expect("write cert");
        let certs = load_certs_from_pem_file(&cert_path).expect("load cert");
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3, 4]);
        assert_eq!(
            load_private_key_from_pem_file(&cert_path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Multiple private key blocks rejected fail-closed
        let multi_key_path = dir.path().join("multi.key");
        fs::write(
            &multi_key_path,
            concat!(
                "-----BEGIN PRIVATE KEY-----\nAQIDBA==\n-----END PRIVATE KEY-----\n",
                "-----BEGIN RSA PRIVATE KEY-----\nBQYHCA==\n-----END RSA PRIVATE KEY-----\n",
            ),
        )
        .expect("write multi key");
        assert_eq!(
            load_private_key_from_pem_file(&multi_key_path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Valid single PKCS#8, PKCS#1, and SEC1 keys
        let pkcs8_path = dir.path().join("pkcs8.key");
        fs::write(
            &pkcs8_path,
            "-----BEGIN PRIVATE KEY-----\nAQIDBA==\n-----END PRIVATE KEY-----\n",
        )
        .expect("write pkcs8");
        assert!(matches!(
            load_private_key_from_pem_file(&pkcs8_path).expect("load pkcs8"),
            PrivateKeyDer::Pkcs8(_)
        ));

        let pkcs1_path = dir.path().join("pkcs1.key");
        fs::write(
            &pkcs1_path,
            "-----BEGIN RSA PRIVATE KEY-----\nAQIDBA==\n-----END RSA PRIVATE KEY-----\n",
        )
        .expect("write pkcs1");
        assert!(matches!(
            load_private_key_from_pem_file(&pkcs1_path).expect("load pkcs1"),
            PrivateKeyDer::Pkcs1(_)
        ));

        let sec1_path = dir.path().join("sec1.key");
        fs::write(
            &sec1_path,
            "-----BEGIN EC PRIVATE KEY-----\nAQIDBA==\n-----END EC PRIVATE KEY-----\n",
        )
        .expect("write sec1");
        assert!(matches!(
            load_private_key_from_pem_file(&sec1_path).expect("load sec1"),
            PrivateKeyDer::Sec1(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn load_pem_files_refuse_symlinks_on_unix() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let real_cert = dir.path().join("real_cert.pem");
        let real_key = dir.path().join("real_key.pem");
        fs::write(
            &real_cert,
            "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
        )
        .expect("write real cert");
        fs::write(
            &real_key,
            "-----BEGIN PRIVATE KEY-----\nAQIDBA==\n-----END PRIVATE KEY-----\n",
        )
        .expect("write real key");

        let link_cert = dir.path().join("link_cert.pem");
        let link_key = dir.path().join("link_key.pem");
        symlink(&real_cert, &link_cert).expect("symlink cert");
        symlink(&real_key, &link_key).expect("symlink key");

        assert_eq!(
            load_certs_from_pem_file(&link_cert).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            load_private_key_from_pem_file(&link_key)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_ne!(unix_o_nofollow(), 0);
        assert_ne!(unix_o_nonblock(), 0);
    }

    fn test_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 5);
        out.push(tag);
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn test_der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for p in parts {
            inner.extend_from_slice(p);
        }
        test_der_tlv(0x30, &inner)
    }

    fn test_der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for p in parts {
            inner.extend_from_slice(p);
        }
        test_der_tlv(0x31, &inner)
    }

    fn test_der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
        let mut inner = Vec::with_capacity(bytes.len() + 1);
        inner.push(unused_bits);
        inner.extend_from_slice(bytes);
        test_der_tlv(0x03, &inner)
    }

    fn test_der_cn_name(cn: &str) -> Vec<u8> {
        let oid_cn = test_der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = test_der_tlv(0x0c, cn.as_bytes());
        let atv = test_der_seq(&[oid_cn, val]);
        let rdn = test_der_set(&[atv]);
        test_der_seq(&[rdn])
    }

    fn test_der_ed25519_alg_id() -> Vec<u8> {
        test_der_seq(&[test_der_tlv(0x06, &[0x2b, 0x65, 0x70])])
    }

    fn test_der_extension(oid_bytes: &[u8], critical: bool, extn_value: &[u8]) -> Vec<u8> {
        let mut parts = vec![test_der_tlv(0x06, oid_bytes)];
        if critical {
            parts.push(test_der_tlv(0x01, &[0xff]));
        }
        parts.push(test_der_tlv(0x04, extn_value));
        test_der_seq(&parts)
    }

    fn test_sign_x509_ed25519(
        issuer_kp: &ring::signature::Ed25519KeyPair,
        issuer_cn: &str,
        subject_cn: &str,
        subject_pub: &[u8],
        serial: &[u8],
        extensions: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let version = test_der_tlv(0xa0, &test_der_tlv(0x02, &[0x02]));
        let serial_num = test_der_tlv(0x02, serial);
        let sig_alg = test_der_ed25519_alg_id();
        let issuer = test_der_cn_name(issuer_cn);
        let validity = test_der_seq(&[
            test_der_tlv(0x17, b"200101000000Z"),
            test_der_tlv(0x17, b"491231235959Z"),
        ]);
        let subject = test_der_cn_name(subject_cn);
        let spki = test_der_seq(&[
            test_der_ed25519_alg_id(),
            test_der_bit_string(subject_pub, 0),
        ]);
        let exts = test_der_tlv(0xa3, &test_der_seq(&extensions));
        let tbs = test_der_seq(&[
            version, serial_num, sig_alg, issuer, validity, subject, spki, exts,
        ]);
        let sig = issuer_kp.sign(&tbs);
        test_der_seq(&[
            tbs,
            test_der_ed25519_alg_id(),
            test_der_bit_string(sig.as_ref(), 0),
        ])
    }

    fn test_encode_pem(label: &str, der: &[u8]) -> String {
        let b64 = STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    fn build_test_tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair as _};

        let rng = SystemRandom::new();
        let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();
        let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();

        let ca_bc = test_der_seq(&[test_der_tlv(0x01, &[0xff])]);
        let ca_ku = test_der_bit_string(&[0x04], 2);
        let ca_der = test_sign_x509_ed25519(
            &ca_kp,
            "tls-unit-test-ca",
            "tls-unit-test-ca",
            ca_kp.public_key().as_ref(),
            &[0x01],
            vec![
                test_der_extension(&[0x55, 0x1d, 0x13], true, &ca_bc),
                test_der_extension(&[0x55, 0x1d, 0x0f], true, &ca_ku),
            ],
        );

        let leaf_bc = test_der_seq(&[]);
        let eku = test_der_seq(&[test_der_tlv(
            0x06,
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        )]);
        let san = test_der_seq(&[
            test_der_tlv(0x82, b"localhost"),
            test_der_tlv(0x87, &[127, 0, 0, 1]),
        ]);
        let leaf_der = test_sign_x509_ed25519(
            &ca_kp,
            "tls-unit-test-ca",
            "localhost",
            leaf_kp.public_key().as_ref(),
            &[0x02],
            vec![
                test_der_extension(&[0x55, 0x1d, 0x13], true, &leaf_bc),
                test_der_extension(&[0x55, 0x1d, 0x25], false, &eku),
                test_der_extension(&[0x55, 0x1d, 0x11], false, &san),
            ],
        );

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");
        fs::write(
            &cert_path,
            format!(
                "{}{}",
                test_encode_pem("CERTIFICATE", &leaf_der),
                test_encode_pem("CERTIFICATE", &ca_der)
            ),
        )
        .unwrap();
        fs::write(
            &key_path,
            test_encode_pem("PRIVATE KEY", leaf_pkcs8.as_ref()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let server_cfg = build_tls_server_config(&InboundTlsConfig {
            cert_path,
            key_path,
        })
        .expect("build_tls_server_config");

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der)).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        (server_cfg, client_cfg)
    }

    fn open_tls_pair(
        server_cfg: &Arc<rustls::ServerConfig>,
        client_cfg: &Arc<rustls::ClientConfig>,
        shutdown: Arc<AtomicBool>,
    ) -> (
        ServerStream,
        rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    ) {
        use rustls::pki_types::ServerName;
        use std::net::TcpListener;
        use std::thread;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c_cfg = Arc::clone(client_cfg);
        let client_handle = thread::spawn(move || {
            let mut tcp = TcpStream::connect(addr).unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn =
                rustls::ClientConnection::new(c_cfg, ServerName::try_from("localhost").unwrap())
                    .unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            rustls::StreamOwned::new(conn, tcp)
        });
        let (srv_tcp, _) = listener.accept().unwrap();
        let srv_stream = accept_server_stream(
            srv_tcp,
            Some(server_cfg),
            Instant::now() + Duration::from_secs(5),
            Some(shutdown),
        )
        .expect("TLS accept");
        let client_tls = client_handle.join().unwrap();
        (srv_stream, client_tls)
    }

    #[test]
    fn server_stream_write_all_deadline_ignoring_shutdown_delivers_plain_and_tls() {
        use std::net::TcpListener;
        use std::time::Duration;

        let payload =
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 13\r\n\r\nshutting_down";

        // 1. Plain TCP with shutdown == true
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client_plain = TcpStream::connect(addr).unwrap();
        let _ = client_plain.set_read_timeout(Some(Duration::from_secs(2)));
        let (srv_tcp, _) = listener.accept().unwrap();
        let plain_shutdown = Arc::new(AtomicBool::new(false));
        let mut plain_stream = accept_server_stream(
            srv_tcp,
            None,
            Instant::now() + Duration::from_secs(2),
            Some(Arc::clone(&plain_shutdown)),
        )
        .unwrap();
        plain_shutdown.store(true, Ordering::SeqCst);

        // Normal write_all_deadline aborts immediately on shutdown
        let normal_err = plain_stream
            .write_all_deadline(payload, Instant::now() + Duration::from_secs(1), None)
            .expect_err("normal write_all_deadline must honor inner shutdown");
        assert_eq!(normal_err.kind(), io::ErrorKind::Interrupted);

        // Shutdown-bypass write delivers all bytes and leaves shutdown flag intact
        plain_stream
            .write_all_deadline_ignoring_shutdown(payload, Instant::now() + Duration::from_secs(1))
            .expect("plain write_all_deadline_ignoring_shutdown must flush 503");
        assert!(plain_stream.is_shutdown());
        drop(plain_stream);

        let mut received = Vec::new();
        client_plain.read_to_end(&mut received).unwrap();
        assert_eq!(received, payload);

        // 2. TLS with shutdown == true
        let (server_cfg, client_cfg) = build_test_tls_configs();
        let tls_shutdown = Arc::new(AtomicBool::new(false));
        let (mut tls_srv, mut tls_client) =
            open_tls_pair(&server_cfg, &client_cfg, Arc::clone(&tls_shutdown));
        tls_shutdown.store(true, Ordering::SeqCst);

        let tls_normal_err = tls_srv
            .write_all_deadline(payload, Instant::now() + Duration::from_secs(1), None)
            .expect_err("normal TLS write_all_deadline must honor inner shutdown");
        assert_eq!(tls_normal_err.kind(), io::ErrorKind::Interrupted);

        tls_srv
            .write_all_deadline_ignoring_shutdown(payload, Instant::now() + Duration::from_secs(1))
            .expect("TLS write_all_deadline_ignoring_shutdown must encrypt & flush 503");
        assert!(
            tls_srv.is_shutdown(),
            "shutdown flags must be restored after TLS shutdown-bypass write"
        );
        drop(tls_srv);

        let mut tls_received = vec![0u8; payload.len()];
        tls_client.read_exact(&mut tls_received).unwrap();
        assert_eq!(tls_received, payload);
    }

    #[test]
    fn server_stream_is_peer_closed_detects_plain_and_tls_drop_immediately() {
        use std::net::TcpListener;
        use std::time::Duration;

        // 1. Plain TCP: idle => false, peer drop => true promptly
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_plain = TcpStream::connect(addr).unwrap();
        let (srv_tcp, _) = listener.accept().unwrap();
        let mut plain_stream =
            accept_server_stream(srv_tcp, None, Instant::now() + Duration::from_secs(2), None)
                .unwrap();

        let t0 = Instant::now();
        assert!(
            !plain_stream.is_peer_closed(),
            "live idle plain peer must not be closed"
        );
        assert!(t0.elapsed() < Duration::from_millis(500));

        drop(client_plain);
        let wait_deadline = Instant::now() + Duration::from_millis(1000);
        while !plain_stream.is_peer_closed() {
            assert!(
                Instant::now() < wait_deadline,
                "plain is_peer_closed failed to detect dropped peer within 1000ms"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // 2. TLS with clean close_notify
        let (server_cfg, client_cfg) = build_test_tls_configs();
        let (mut tls_srv, mut tls_client) =
            open_tls_pair(&server_cfg, &client_cfg, Arc::new(AtomicBool::new(false)));
        let t1 = Instant::now();
        assert!(
            !tls_srv.is_peer_closed(),
            "live idle TLS peer must not be closed"
        );
        assert!(t1.elapsed() < Duration::from_millis(500));

        tls_client.conn.send_close_notify();
        let _ = tls_client.flush();
        let wait_tls = Instant::now() + Duration::from_millis(1000);
        while !tls_srv.is_peer_closed() {
            assert!(
                Instant::now() < wait_tls,
                "TLS is_peer_closed failed to detect close_notify within 1000ms"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(tls_client);

        // 3. TLS with abrupt TCP drop (no close_notify)
        let (mut tls_srv2, tls_client2) =
            open_tls_pair(&server_cfg, &client_cfg, Arc::new(AtomicBool::new(false)));
        assert!(!tls_srv2.is_peer_closed());
        drop(tls_client2);
        let wait_abrupt = Instant::now() + Duration::from_millis(1000);
        while !tls_srv2.is_peer_closed() {
            assert!(
                Instant::now() < wait_abrupt,
                "TLS is_peer_closed failed to detect abrupt peer drop within 1000ms"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
