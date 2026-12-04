use crate::policy::{PiiClass, PolicySpec};
use crate::proxy::{ProxyConfig, ProxyError, ProxySession, ShutdownSignalGuard};
use crate::prune::redact_pii_string;
use crate::state::ComplianceReceipt;
use crate::transport::{JsonRpcTransport, StdioTransport, DEFAULT_MAX_FRAME_BYTES};
use jiff::Timestamp;
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;

/// Maximum number of HTTP headers accepted in a single request or response.
pub const MAX_HTTP_HEADERS: usize = 64;

/// Maximum total byte length of the HTTP start line + header block + terminating CRLF.
pub const MAX_HTTP_HEADER_BYTES: usize = 16_384;

/// Maximum byte length of a single HTTP request line or status line.
pub const MAX_HTTP_REQUEST_LINE_BYTES: usize = 2048;

/// Maximum number of chunks accepted in a single `Transfer-Encoding: chunked` body.
pub const MAX_HTTP_CHUNKS: usize = 4096;

/// Maximum number of SSE events accepted in a single `text/event-stream` response body.
pub const MAX_SSE_EVENTS: usize = 256;

/// Maximum number of finalized receipts retained in RAM per server instance (oldest evicted).
pub const MAX_RETAINED_RECEIPTS: usize = 256;

/// Maximum permitted value for `HttpServeConfig::max_connections`.
pub const MAX_HTTP_MAX_CONNECTIONS: usize = 1024;

/// Default maximum number of concurrent active MCP sessions on the Streamable HTTP reverse proxy.
pub const DEFAULT_HTTP_MAX_SESSIONS: usize = 64;

/// Maximum permitted value for `HttpServeConfig::max_sessions`.
pub const MAX_HTTP_MAX_SESSIONS: usize = 1024;

/// Default idle timeout after which inactive MCP sessions are reaped and finalized.
pub const DEFAULT_HTTP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum permitted value for `HttpServeConfig::io_timeout` and `HttpClientTransport` I/O timeout (1 hour).
pub const MAX_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(3600);

/// Maximum permitted value for `HttpServeConfig::session_idle_timeout` (7 days).
pub const MAX_HTTP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(7 * 86_400);

/// Maximum concurrent workers spawned to close reaped or shutting-down sessions.
const MAX_PARALLEL_SESSION_CLOSERS: usize = 8;

/// Bounded queue capacity for the dedicated asynchronous session reaper background thread.
const ASYNC_REAPER_QUEUE_CAPACITY: usize = 64;

/// Maximum number of interim `1xx` HTTP responses (excluding `101`) skipped before a final status.
const MAX_INTERIM_RESPONSES: usize = 4;

/// Upper bound on upstream `DELETE` close-session HTTP timeout.
const MAX_CLOSE_SESSION_TIMEOUT: Duration = Duration::from_secs(2);

/// Short write timeout for fast `503 Service Unavailable` rejections in the accept loop.
const BUSY_503_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// Bounded shutdown wait for worker/connection joins during session/server teardown.
const BOUNDED_SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum byte length of a single chunk-size header line.
const MAX_CHUNK_LINE_BYTES: usize = 64;

/// Maximum byte length of chunked trailers after the terminating `0\r\n` chunk.
const MAX_TRAILER_BYTES: usize = 4096;

/// Maximum number of trailer lines after the terminating `0\r\n` chunk.
const MAX_TRAILER_LINES: usize = 32;

/// Default read/write I/O timeout for HTTP client and server sockets.
pub const DEFAULT_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Default concurrent HTTP connection cap on the Streamable HTTP reverse proxy.
pub const DEFAULT_HTTP_MAX_CONNECTIONS: usize = 16;

/// Default MCP Streamable HTTP endpoint path.
pub const DEFAULT_MCP_ENDPOINT_PATH: &str = "/mcp";

#[derive(Debug, Error)]
pub enum HttpTransportError {
    #[error("unsafe bind configuration: {0}")]
    UnsafeBind(String),
    #[error("invalid HTTP serve configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid upstream configuration: {0}")]
    InvalidUpstream(String),
    #[error("proxy error: {0}")]
    Proxy(#[from] ProxyError),
    #[error("policy error: {0}")]
    Policy(#[from] crate::policy::PolicyError),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Upstream MCP server target wrapped by the Streamable HTTP reverse proxy.
#[derive(Debug, Clone)]
pub enum UpstreamTarget {
    StdioCommand(Vec<String>),
    HttpUrl {
        url: String,
        bearer_token: Option<String>,
    },
}

/// Hardened configuration for the MCP Streamable HTTP (2025-03-26) reverse proxy server.
#[derive(Debug, Clone)]
pub struct HttpServeConfig {
    pub listen_addr: SocketAddr,
    pub allow_non_loopback: bool,
    pub bearer_token: Option<String>,
    pub allowed_origins: BTreeSet<String>,
    pub allowed_hosts: BTreeSet<String>,
    pub max_connections: usize,
    pub max_sessions: usize,
    pub session_idle_timeout: Duration,
    pub io_timeout: Duration,
    pub endpoint_path: String,
}

impl Default for HttpServeConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            allow_non_loopback: false,
            bearer_token: None,
            allowed_origins: BTreeSet::new(),
            allowed_hosts: BTreeSet::new(),
            max_connections: DEFAULT_HTTP_MAX_CONNECTIONS,
            max_sessions: DEFAULT_HTTP_MAX_SESSIONS,
            session_idle_timeout: DEFAULT_HTTP_SESSION_IDLE_TIMEOUT,
            io_timeout: DEFAULT_HTTP_IO_TIMEOUT,
            endpoint_path: DEFAULT_MCP_ENDPOINT_PATH.to_string(),
        }
    }
}

fn bearer_mac_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        key
    })
}

/// Constant-time byte-slice equality comparison (no early exit on differing content bytes).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    let mut diff: u8 = 0;
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= std::hint::black_box(ab ^ bb);
    }
    std::hint::black_box(len_diff == 0 && diff == 0)
}

fn constant_time_eq_fixed_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

/// Verify a bearer token using a per-process random-keyed BLAKE3 MAC + constant-time fixed-width
/// comparison, running the exact byte comparison ONLY when the 256-bit keyed MAC matches so
/// neither token content nor token length leak via timing side channels.
fn verify_bearer_constant_time(provided: &str, expected: &str) -> bool {
    let key = bearer_mac_key();
    let h_provided = blake3::keyed_hash(key, provided.as_bytes());
    let h_expected = blake3::keyed_hash(key, expected.as_bytes());
    let digest_match = constant_time_eq_fixed_32(h_provided.as_bytes(), h_expected.as_bytes());
    if digest_match {
        constant_time_eq(provided.as_bytes(), expected.as_bytes())
    } else {
        false
    }
}

/// Visible ASCII printable token bytes only (`0x21..=0x7e`; rejects empty, whitespace, and controls).
fn is_valid_bearer_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= MAX_HTTP_HEADER_BYTES
        && tok.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Strictly validated HTTP/HTTPS URL components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub host_header: String,
    pub raw: String,
}

/// Strictly parse an `http://` or `https://` URL.
/// Rejects non-HTTP schemes, embedded credentials (`user:pass@`), CR/LF/control bytes,
/// empty hosts, and malformed ports.
pub fn parse_http_url(raw: &str) -> io::Result<ParsedUrl> {
    if raw.is_empty() || raw.len() > MAX_HTTP_REQUEST_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL is empty or exceeds maximum length",
        ));
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL contains forbidden whitespace or control characters",
        ));
    }

    let (is_https, rest) = if let Some(after) = raw
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| &raw[8..])
    {
        (true, after)
    } else if let Some(after) = raw
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &raw[7..])
    {
        (false, after)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL must use http:// or https:// scheme",
        ));
    };

    // Strip any fragment (#...) before splitting authority and path/query
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let authority_end = without_frag.find(['/', '?']).unwrap_or(without_frag.len());
    let authority = &without_frag[..authority_end];
    let tail = &without_frag[authority_end..];

    if authority.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL missing authority host",
        ));
    }
    if authority.contains('@') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL with embedded credentials ('@') is rejected fail-closed",
        ));
    }
    if authority.contains('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL authority contains forbidden backslash",
        ));
    }

    let default_port = if is_https { 443 } else { 80 };
    let (host, port, explicit_port, bracketed_ipv6) =
        if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open.find(']').ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unterminated IPv6 host bracket",
                )
            })?;
            let ipv6_inner = &after_open[..close];
            if ipv6_inner.is_empty() || Ipv6Addr::from_str(ipv6_inner).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid IPv6 literal in URL host",
                ));
            }
            let remainder = &after_open[close + 1..];
            let (port, explicit) = if remainder.is_empty() {
                (default_port, false)
            } else if let Some(port_str) = remainder.strip_prefix(':') {
                (parse_strict_port(port_str)?, true)
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unexpected characters after IPv6 literal",
                ));
            };
            (ipv6_inner.to_string(), port, explicit, true)
        } else {
            let mut parts = authority.split(':');
            let host_part = parts.next().unwrap_or("");
            let port_part = parts.next();
            if parts.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid host:port syntax (use [...] for IPv6)",
                ));
            }
            if host_part.is_empty()
                || !host_part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "URL host contains invalid characters",
                ));
            }
            let (port, explicit) = match port_part {
                None => (default_port, false),
                Some(ps) => (parse_strict_port(ps)?, true),
            };
            (host_part.to_string(), port, explicit, false)
        };

    let path_and_query = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };

    let host_display = if bracketed_ipv6 {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if explicit_port && port != default_port {
        format!("{host_display}:{port}")
    } else {
        host_display
    };

    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
        host_header,
        raw: raw.to_string(),
    })
}

fn parse_strict_port(port_str: &str) -> io::Result<u16> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid port digits (must be 1..=65535 with no leading zeros)",
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "port out of range"))?;
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "port 0 is not permitted",
        ));
    }
    Ok(port)
}

/// RFC 9110 `tchar` check for strict HTTP header field names.
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Reject CR, LF, NUL, and disallowed ASCII control characters in HTTP header values.
fn is_valid_header_value(val: &str) -> bool {
    val.len() <= MAX_HTTP_HEADER_BYTES
        && val.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn validate_outbound_header(name: &str, value: &str) -> io::Result<()> {
    if !is_valid_header_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid HTTP header name: '{name}'"),
        ));
    }
    if !is_valid_header_value(value) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid HTTP header value for '{name}' (CR/LF or control characters rejected)"
            ),
        ));
    }
    Ok(())
}

fn is_valid_session_id(sid: &str) -> bool {
    !sid.is_empty() && sid.len() <= 128 && sid.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Cached `rustls::ClientConfig` built with `ring` crypto provider and `webpki_roots`.
fn shared_tls_client_config() -> io::Result<Arc<rustls::ClientConfig>> {
    static TLS_CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let res = TLS_CFG.get_or_init(|| {
        // Cargo.toml enables `rustls` with the `ring` feature (zero aws-lc CMake dependency).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("failed to build TLS 1.2/1.3 client config: {e}"))
            .map(|builder| {
                Arc::new(
                    builder
                        .with_root_certificates(root_store)
                        .with_no_client_auth(),
                )
            })
    });
    match res {
        Ok(cfg) => Ok(Arc::clone(cfg)),
        Err(msg) => Err(io::Error::other(msg.clone())),
    }
}

fn deadline_after(timeout: Duration) -> io::Result<Instant> {
    if timeout.is_zero() || timeout > MAX_HTTP_IO_TIMEOUT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("HTTP I/O timeout ({timeout:?}) must be > 0 and <= {MAX_HTTP_IO_TIMEOUT:?}"),
        ));
    }
    Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP I/O timeout overflows monotonic clock",
        )
    })
}

fn bounded_deadline_fallback(dur: Duration) -> Instant {
    let capped = dur.min(MAX_HTTP_IO_TIMEOUT);
    Instant::now()
        .checked_add(capped)
        .unwrap_or_else(Instant::now)
}

fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Owned `TcpStream` wrapper that enforces an absolute wall-clock `deadline` and optional
/// cooperative `shutdown` flag on EVERY `read()` and `write()` syscall.
///
/// Placed **inside** `rustls::StreamOwned` so TLS handshakes, request writes, and slowloris
/// response/SSE reads all shrink per-syscall timeouts strictly against `deadline` without
/// `rustls::complete_io` ever swallowing Unix `WouldBlock` timeouts or looping on shutdown.
struct DeadlineTcpStream {
    stream: TcpStream,
    deadline: Instant,
    shutdown: Option<Arc<AtomicBool>>,
    shutdown_error_kind: io::ErrorKind,
}

impl DeadlineTcpStream {
    fn new(stream: TcpStream, deadline: Instant, shutdown: Option<Arc<AtomicBool>>) -> Self {
        Self {
            stream,
            deadline,
            shutdown,
            shutdown_error_kind: io::ErrorKind::Interrupted,
        }
    }

    fn with_shutdown_error_kind(mut self, kind: io::ErrorKind) -> Self {
        self.shutdown_error_kind = kind;
        self
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown
            .as_ref()
            .is_some_and(|s| s.load(Ordering::Relaxed))
    }

    fn shutdown_error(&self) -> io::Error {
        io::Error::new(self.shutdown_error_kind, "shutdown requested")
    }

    fn next_slice(&self) -> io::Result<Duration> {
        if self.is_shutdown() {
            return Err(self.shutdown_error());
        }
        let Some(remaining) = self.deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP upstream deadline exceeded",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP upstream deadline exceeded",
            ));
        }
        Ok(if self.shutdown.is_some() {
            remaining.min(Duration::from_millis(200))
        } else {
            remaining
        })
    }
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let slice = self.next_slice()?;
            let _ = self.stream.set_read_timeout(Some(slice));
            match self.stream.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if self.is_shutdown() {
                        return Err(self.shutdown_error());
                    }
                    continue;
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if self.is_shutdown() {
                        return Err(self.shutdown_error());
                    }
                    if Instant::now() >= self.deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP upstream deadline exceeded",
                        ));
                    }
                    continue;
                }
                other => return other,
            }
        }
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let slice = self.next_slice()?;
            let _ = self.stream.set_write_timeout(Some(slice));
            match self.stream.write(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if self.is_shutdown() {
                        return Err(self.shutdown_error());
                    }
                    continue;
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if self.is_shutdown() {
                        return Err(self.shutdown_error());
                    }
                    if Instant::now() >= self.deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP upstream deadline exceeded",
                        ));
                    }
                    continue;
                }
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = self.next_slice()?;
        self.stream.flush()
    }
}

enum ClientStream {
    Plain(DeadlineTcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, DeadlineTcpStream>>),
}

impl Read for ClientStream {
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

impl Write for ClientStream {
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

/// Stream wrapper that updates `set_read_timeout(Some(remaining))` immediately before every
/// blocking read so total read latency strictly respects `deadline` without 2x slowloris overshoot.
struct DeadlineTcpReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
    shutdown: Option<Arc<AtomicBool>>,
}

impl<'a> DeadlineTcpReader<'a> {
    fn new(stream: &'a TcpStream, deadline: Instant, shutdown: Option<Arc<AtomicBool>>) -> Self {
        Self {
            stream,
            deadline,
            shutdown,
        }
    }
}

impl Read for DeadlineTcpReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(ref flag) = self.shutdown {
                if flag.load(Ordering::Relaxed) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "server shutting down",
                    ));
                }
            }
            let Some(remaining) = self.deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP read exceeded configured I/O deadline",
                ));
            };
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP read exceeded configured I/O deadline",
                ));
            }
            let slice = if self.shutdown.is_some() {
                remaining.min(Duration::from_millis(200))
            } else {
                remaining
            };
            let _ = self.stream.set_read_timeout(Some(slice));
            match (&*self.stream).read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if Instant::now() >= self.deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP read exceeded configured I/O deadline",
                        ));
                    }
                    if let Some(ref flag) = self.shutdown {
                        if flag.load(Ordering::Relaxed) {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "server shutting down",
                            ));
                        }
                    }
                    continue;
                }
                other => return other,
            }
        }
    }
}

/// Bounded concurrency cap for background DNS resolution and cancellable TCP connect threads.
const MAX_INFLIGHT_CONNECT_THREADS: usize = 64;

static INFLIGHT_CONNECT_THREADS: AtomicUsize = AtomicUsize::new(0);

/// RAII concurrency guard decrementing `INFLIGHT_CONNECT_THREADS` even on spawn error or panic.
struct ConnectThreadSlotGuard;

impl ConnectThreadSlotGuard {
    fn try_acquire() -> io::Result<Self> {
        let mut current = INFLIGHT_CONNECT_THREADS.load(Ordering::Acquire);
        loop {
            if current >= MAX_INFLIGHT_CONNECT_THREADS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "maximum in-flight DNS/TCP connect worker threads reached",
                ));
            }
            match INFLIGHT_CONNECT_THREADS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectThreadSlotGuard {
    fn drop(&mut self) {
        INFLIGHT_CONNECT_THREADS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn parse_literal_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    IpAddr::from_str(stripped)
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

fn resolve_host_addrs_with_deadline(
    host: &str,
    port: u16,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<Vec<SocketAddr>> {
    if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "shutdown requested",
        ));
    }
    if let Some(addr) = parse_literal_socket_addr(host, port) {
        return Ok(vec![addr]);
    }
    if deadline
        .checked_duration_since(Instant::now())
        .is_none_or(|d| d.is_zero())
    {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS resolution exceeded configured I/O deadline",
        ));
    }

    let slot = ConnectThreadSlotGuard::try_acquire()?;
    let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<SocketAddr>>>(1);
    let host_owned = host.to_string();
    thread::Builder::new()
        .name("lp-dns".into())
        .spawn(move || {
            let _slot = slot;
            let res = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<_>>());
            let _ = tx.send(res);
        })?;

    loop {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS resolution exceeded configured I/O deadline",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS resolution exceeded configured I/O deadline",
            ));
        }
        match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(res) => return res,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("DNS resolver thread exited unexpectedly"));
            }
        }
    }
}

fn connect_single_addr_with_deadline(
    addr: SocketAddr,
    per_addr_budget: Duration,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<TcpStream> {
    if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "shutdown requested",
        ));
    }
    if shutdown.is_none() {
        return TcpStream::connect_timeout(&addr, per_addr_budget);
    }

    let per_addr_deadline = Instant::now()
        .checked_add(per_addr_budget)
        .map_or(deadline, |d| d.min(deadline));
    let slot = ConnectThreadSlotGuard::try_acquire()?;
    let (tx, rx) = mpsc::sync_channel::<io::Result<TcpStream>>(1);
    thread::Builder::new()
        .name("lp-connect".into())
        .spawn(move || {
            let _slot = slot;
            let res = TcpStream::connect_timeout(&addr, per_addr_budget);
            // If caller cancelled or timed out, `tx.send` fails and drops any late `TcpStream`.
            let _ = tx.send(res);
        })?;

    loop {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        let Some(remaining) = per_addr_deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect exceeded configured I/O deadline",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect exceeded configured I/O deadline",
            ));
        }
        match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(res) => return res,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other(
                    "TCP connect helper thread exited unexpectedly",
                ));
            }
        }
    }
}

fn connect_addrs_with_deadline(
    addrs: &[SocketAddr],
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<(TcpStream, SocketAddr)> {
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no socket addresses to connect",
        ));
    }
    let mut last_err = None;
    for (idx, &addr) in addrs.iter().enumerate() {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            last_err = Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect exceeded configured I/O deadline",
            ));
            break;
        };
        if remaining.is_zero() {
            last_err = Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect exceeded configured I/O deadline",
            ));
            break;
        }
        let rem_count = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX).max(1);
        let per_addr = (remaining / rem_count)
            .max(Duration::from_millis(1))
            .min(remaining);
        match connect_single_addr_with_deadline(addr, per_addr, deadline, shutdown) {
            Ok(stream) => return Ok((stream, addr)),
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    && shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) =>
            {
                return Err(e);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "TCP connect failed")))
}

fn connect_http_stream_with_deadline(
    url: &ParsedUrl,
    deadline: Instant,
    shutdown: Option<Arc<AtomicBool>>,
    mut cached_addrs: Option<&mut Vec<SocketAddr>>,
    allow_dns_refresh: bool,
) -> io::Result<ClientStream> {
    if shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "shutdown requested",
        ));
    }

    let used_cached = cached_addrs.as_deref().is_some_and(|c| !c.is_empty());
    let mut addrs: Vec<SocketAddr> = match cached_addrs.as_deref() {
        Some(cached) if !cached.is_empty() => cached.to_vec(),
        _ => resolve_host_addrs_with_deadline(&url.host, url.port, deadline, shutdown.as_deref())?,
    };
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no socket addresses resolved for {}:{}", url.host, url.port),
        ));
    }

    let is_hostname = parse_literal_socket_addr(&url.host, url.port).is_none();
    let initial_deadline = if used_cached && allow_dns_refresh && is_hostname {
        // Reserve half of the remaining budget so a blackholed stale cached hostname IP
        // still leaves time to re-resolve DNS and connect to a rotated healthy backend.
        let rem = deadline.saturating_duration_since(Instant::now());
        let half = (rem / 2).max(Duration::from_millis(1)).min(rem);
        Instant::now()
            .checked_add(half)
            .map_or(deadline, |d| d.min(deadline))
    } else {
        deadline
    };

    let (tcp, connected_addr) =
        match connect_addrs_with_deadline(&addrs, initial_deadline, shutdown.as_deref()) {
            Ok(conn) => conn,
            Err(first_err) => {
                let is_shutdown = first_err.kind() == io::ErrorKind::Interrupted
                    && shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed));
                if used_cached && !is_shutdown && is_hostname {
                    // Always invalidate stale cached IPs on connect failure so callers are
                    // never permanently pinned to a dead IP across future retries.
                    if let Some(cache) = cached_addrs.as_deref_mut() {
                        cache.clear();
                    }
                    if allow_dns_refresh
                        && !deadline.saturating_duration_since(Instant::now()).is_zero()
                        && !shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed))
                    {
                        let fresh = resolve_host_addrs_with_deadline(
                            &url.host,
                            url.port,
                            deadline,
                            shutdown.as_deref(),
                        )?;
                        if fresh.is_empty() {
                            return Err(first_err);
                        }
                        addrs = fresh;
                        connect_addrs_with_deadline(&addrs, deadline, shutdown.as_deref())?
                    } else {
                        return Err(first_err);
                    }
                } else {
                    return Err(first_err);
                }
            }
        };
    if let Some(cache) = cached_addrs {
        let mut ordered = addrs;
        if let Some(pos) = ordered.iter().position(|&a| a == connected_addr) {
            if pos > 0 {
                let chosen = ordered.remove(pos);
                ordered.insert(0, chosen);
            }
        }
        *cache = ordered;
    }
    if shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "shutdown requested",
        ));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TCP connect exhausted configured I/O deadline",
        ));
    }
    let _ = tcp.set_nodelay(true);

    if url.is_https {
        let cfg = shared_tls_client_config()?;
        let server_name = ServerName::try_from(url.host.clone()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS ServerName '{}'", url.host),
            )
        })?;
        let conn = rustls::ClientConnection::new(cfg, server_name)
            .map_err(|e| io::Error::other(format!("TLS handshake init failed: {e}")))?;
        // Use ConnectionAborted inside rustls::StreamOwned so rustls::complete_io/flush never
        // retry on Interrupted; ClientStream translates it back to Interrupted on shutdown.
        let dl_tcp = DeadlineTcpStream::new(tcp, deadline, shutdown)
            .with_shutdown_error_kind(io::ErrorKind::ConnectionAborted);
        Ok(ClientStream::Tls(Box::new(rustls::StreamOwned::new(
            conn, dl_tcp,
        ))))
    } else {
        Ok(ClientStream::Plain(DeadlineTcpStream::new(
            tcp, deadline, shutdown,
        )))
    }
}

/// Strictly parsed HTTP/1.1 framing error distinguishing smuggling/malformed `400`,
/// payload oversize `413`, timeout `408`, unsupported expectation `417`, and version mismatch `505`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpParseError {
    BadRequest(String),
    PayloadTooLarge(String),
    RequestTimeout(String),
    ExpectationFailed(String),
    HttpVersionNotSupported(String),
    UnexpectedEof,
}

impl HttpParseError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest(_) | Self::UnexpectedEof => 400,
            Self::PayloadTooLarge(_) => 413,
            Self::RequestTimeout(_) => 408,
            Self::ExpectationFailed(_) => 417,
            Self::HttpVersionNotSupported(_) => 505,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::BadRequest(m)
            | Self::PayloadTooLarge(m)
            | Self::RequestTimeout(m)
            | Self::ExpectationFailed(m)
            | Self::HttpVersionNotSupported(m) => m,
            Self::UnexpectedEof => "unexpected EOF while reading HTTP message",
        }
    }

    fn into_io_error(self) -> io::Error {
        match self {
            Self::RequestTimeout(m) => io::Error::new(io::ErrorKind::TimedOut, m),
            Self::UnexpectedEof => io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF"),
            other => io::Error::new(io::ErrorKind::InvalidData, other.message().to_string()),
        }
    }
}

fn check_deadline(deadline: Instant) -> Result<(), HttpParseError> {
    if Instant::now() > deadline {
        Err(HttpParseError::RequestTimeout(
            "HTTP read exceeded configured I/O deadline".into(),
        ))
    } else {
        Ok(())
    }
}

/// Read a single strict CRLF-terminated line bounded by `max_len` (excluding `\r\n`),
/// rejecting bare `\n` and embedded `\r` to defeat HTTP request/response smuggling.
#[allow(clippy::too_many_arguments)]
fn read_crlf_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
    line_cap_name: &str,
    total_budget: &mut usize,
    budget_cap_name: &str,
    budget_cap_bytes: usize,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> Result<Option<String>, HttpParseError> {
    check_deadline(deadline)?;
    let mut buf = Vec::new();
    let hard_cap = max_len.saturating_add(2);
    loop {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(HttpParseError::UnexpectedEof);
        }
        check_deadline(deadline)?;
        let avail = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    return Err(HttpParseError::UnexpectedEof);
                }
                continue;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(HttpParseError::RequestTimeout(format!(
                    "HTTP socket read timed out: {e}"
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(HttpParseError::UnexpectedEof);
            }
            Err(e) => {
                return Err(HttpParseError::BadRequest(format!(
                    "HTTP socket read failed: {e}"
                )));
            }
        };
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(HttpParseError::UnexpectedEof);
        }

        if let Some(lf_pos) = avail.iter().position(|&b| b == b'\n') {
            let take = lf_pos + 1;
            if buf.len().saturating_add(take) > hard_cap {
                reader.consume(take);
                return Err(HttpParseError::BadRequest(format!(
                    "{line_cap_name} exceeds maximum length ({max_len} bytes)"
                )));
            }
            if *total_budget < take {
                reader.consume(take);
                return Err(HttpParseError::BadRequest(format!(
                    "{budget_cap_name} exceeds maximum size ({budget_cap_bytes} bytes)"
                )));
            }
            *total_budget -= take;
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        } else {
            let take = avail.len();
            if buf.len().saturating_add(take) > hard_cap {
                return Err(HttpParseError::BadRequest(format!(
                    "{line_cap_name} exceeds maximum length ({max_len} bytes)"
                )));
            }
            if *total_budget < take {
                return Err(HttpParseError::BadRequest(format!(
                    "{budget_cap_name} exceeds maximum size ({budget_cap_bytes} bytes)"
                )));
            }
            *total_budget -= take;
            buf.extend_from_slice(avail);
            reader.consume(take);
        }
    }

    if buf.len() < 2 || buf[buf.len() - 2] != b'\r' || buf[buf.len() - 1] != b'\n' {
        return Err(HttpParseError::BadRequest(
            "bare LF without CR rejected (strict CRLF required)".into(),
        ));
    }
    buf.truncate(buf.len() - 2);
    if buf.contains(&b'\r') || buf.contains(&b'\n') || buf.contains(&0) {
        return Err(HttpParseError::BadRequest(
            "embedded CR/LF/NUL rejected in HTTP line".into(),
        ));
    }
    let line = String::from_utf8(buf).map_err(|_| {
        HttpParseError::BadRequest("invalid UTF-8 in HTTP start line or header".into())
    })?;
    Ok(Some(line))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

fn parse_headers_strict<R: BufRead>(
    reader: &mut R,
    total_budget: &mut usize,
    deadline: Instant,
    max_body_bytes: Option<usize>,
    shutdown: Option<&AtomicBool>,
) -> Result<(Vec<(String, String)>, BodyFraming), HttpParseError> {
    let mut headers = Vec::new();
    let mut content_length_count = 0usize;
    let mut content_length_val: Option<usize> = None;
    let mut transfer_encoding_count = 0usize;
    let mut saw_chunked = false;

    loop {
        let Some(line) = read_crlf_line(
            reader,
            MAX_HTTP_HEADER_BYTES,
            "HTTP header line",
            total_budget,
            "HTTP header block",
            MAX_HTTP_HEADER_BYTES,
            deadline,
            shutdown,
        )?
        else {
            return Err(HttpParseError::UnexpectedEof);
        };
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(HttpParseError::BadRequest(format!(
                "HTTP header count exceeds maximum ({MAX_HTTP_HEADERS})"
            )));
        }
        // Reject obs-fold continuation lines (RFC 9112 §5.2 anti-smuggling)
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpParseError::BadRequest(
                "obsolete folded HTTP header line (obs-fold) rejected".into(),
            ));
        }
        let Some(colon) = line.find(':') else {
            return Err(HttpParseError::BadRequest(
                "malformed HTTP header missing ':'".into(),
            ));
        };
        let name = &line[..colon];
        let raw_val = &line[colon + 1..];
        if !is_valid_header_name(name) {
            return Err(HttpParseError::BadRequest(
                "invalid HTTP header name (whitespace or forbidden characters before ':')".into(),
            ));
        }
        if !is_valid_header_value(raw_val) {
            return Err(HttpParseError::BadRequest(
                "invalid control characters in HTTP header value".into(),
            ));
        }
        let value = raw_val.trim_matches(|c| c == ' ' || c == '\t').to_string();

        if name.eq_ignore_ascii_case("content-length") {
            content_length_count += 1;
            if content_length_count > 1 {
                return Err(HttpParseError::BadRequest(
                    "duplicate Content-Length header rejected (anti-smuggling)".into(),
                ));
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpParseError::BadRequest(
                    "invalid Content-Length value (must be strict base-10 integer)".into(),
                ));
            }
            let parsed = value.parse::<usize>().map_err(|_| {
                HttpParseError::PayloadTooLarge("Content-Length overflows usize".into())
            })?;
            if let Some(cap) = max_body_bytes {
                if parsed > cap {
                    return Err(HttpParseError::PayloadTooLarge(format!(
                        "Content-Length ({parsed}) exceeds max_frame_bytes ({cap})"
                    )));
                }
            }
            content_length_val = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            transfer_encoding_count += 1;
            if transfer_encoding_count > 1 {
                return Err(HttpParseError::BadRequest(
                    "duplicate Transfer-Encoding header rejected (anti-smuggling)".into(),
                ));
            }
            if value.eq_ignore_ascii_case("chunked") {
                saw_chunked = true;
            } else {
                return Err(HttpParseError::BadRequest(
                    "unsupported or obfuscated Transfer-Encoding value rejected".into(),
                ));
            }
        }

        headers.push((name.to_string(), value));
    }

    if content_length_count > 0 && transfer_encoding_count > 0 {
        return Err(HttpParseError::BadRequest(
            "simultaneous Content-Length and Transfer-Encoding headers rejected (anti-smuggling)"
                .into(),
        ));
    }

    let framing = if saw_chunked {
        BodyFraming::Chunked
    } else if let Some(len) = content_length_val {
        BodyFraming::ContentLength(len)
    } else {
        BodyFraming::None
    };

    Ok((headers, framing))
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    len: usize,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> Result<Vec<u8>, HttpParseError> {
    let mut out = Vec::with_capacity(len.min(64 * 1024));
    let mut remaining = len;
    let mut tmp = [0u8; 8192];
    while remaining > 0 {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(HttpParseError::UnexpectedEof);
        }
        check_deadline(deadline)?;
        let want = remaining.min(tmp.len());
        match reader.read(&mut tmp[..want]) {
            Ok(0) => return Err(HttpParseError::UnexpectedEof),
            Ok(n) => {
                out.extend_from_slice(&tmp[..n]);
                remaining -= n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    return Err(HttpParseError::UnexpectedEof);
                }
                continue;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(HttpParseError::RequestTimeout(format!(
                    "HTTP body read timed out: {e}"
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(HttpParseError::UnexpectedEof);
            }
            Err(e) => {
                return Err(HttpParseError::BadRequest(format!(
                    "HTTP body read failed: {e}"
                )));
            }
        }
    }
    Ok(out)
}

fn read_chunked_body_bounded<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> Result<Vec<u8>, HttpParseError> {
    let mut out = Vec::new();
    let mut chunk_count = 0usize;

    loop {
        let mut line_budget = MAX_CHUNK_LINE_BYTES + 2;
        let Some(size_line) = read_crlf_line(
            reader,
            MAX_CHUNK_LINE_BYTES,
            "HTTP chunk size line",
            &mut line_budget,
            "HTTP chunk size line",
            MAX_CHUNK_LINE_BYTES,
            deadline,
            shutdown,
        )?
        else {
            return Err(HttpParseError::UnexpectedEof);
        };

        // Strict hex chunk size only (reject chunk extensions / whitespace smuggling)
        if size_line.is_empty() || !size_line.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpParseError::BadRequest(
                "invalid HTTP chunk size (strict hex digits required)".into(),
            ));
        }
        let chunk_size = usize::from_str_radix(&size_line, 16).map_err(|_| {
            HttpParseError::PayloadTooLarge("HTTP chunk size overflows usize".into())
        })?;

        if chunk_size == 0 {
            // Read bounded trailer section until empty CRLF line
            let mut trailer_budget = MAX_TRAILER_BYTES;
            let mut trailer_lines = 0usize;
            loop {
                let Some(tline) = read_crlf_line(
                    reader,
                    MAX_TRAILER_BYTES,
                    "HTTP chunked trailer line",
                    &mut trailer_budget,
                    "HTTP chunked trailer block",
                    MAX_TRAILER_BYTES,
                    deadline,
                    shutdown,
                )?
                else {
                    return Err(HttpParseError::UnexpectedEof);
                };
                if tline.is_empty() {
                    break;
                }
                trailer_lines += 1;
                if trailer_lines > MAX_TRAILER_LINES {
                    return Err(HttpParseError::BadRequest(
                        "HTTP chunked trailer line limit exceeded".into(),
                    ));
                }
                if tline.starts_with(' ') || tline.starts_with('\t') {
                    return Err(HttpParseError::BadRequest(
                        "obsolete folded HTTP chunked trailer rejected".into(),
                    ));
                }
                let Some(colon) = tline.find(':') else {
                    return Err(HttpParseError::BadRequest(
                        "malformed HTTP chunked trailer missing ':'".into(),
                    ));
                };
                let tname = &tline[..colon];
                let tval = &tline[colon + 1..];
                if !is_valid_header_name(tname) || !is_valid_header_value(tval) {
                    return Err(HttpParseError::BadRequest(
                        "invalid HTTP chunked trailer header name or value".into(),
                    ));
                }
            }
            break;
        }

        chunk_count += 1;
        if chunk_count > MAX_HTTP_CHUNKS {
            return Err(HttpParseError::PayloadTooLarge(format!(
                "HTTP chunk count exceeds limit ({MAX_HTTP_CHUNKS})"
            )));
        }

        let new_total = out.len().checked_add(chunk_size).ok_or_else(|| {
            HttpParseError::PayloadTooLarge("chunked HTTP body size overflow".into())
        })?;
        if new_total > max_body_bytes {
            return Err(HttpParseError::PayloadTooLarge(format!(
                "chunked HTTP body ({new_total} bytes) exceeds max_frame_bytes ({max_body_bytes})"
            )));
        }

        let chunk_data = read_exact_bounded(reader, chunk_size, deadline, shutdown)?;
        out.extend_from_slice(&chunk_data);

        // Require exact trailing CRLF after chunk payload
        let crlf = read_exact_bounded(reader, 2, deadline, shutdown)?;
        if crlf != b"\r\n" {
            return Err(HttpParseError::BadRequest(
                "HTTP chunk missing trailing CRLF".into(),
            ));
        }
    }

    Ok(out)
}

fn read_eof_bounded<R: Read>(
    reader: &mut R,
    max_body_bytes: usize,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> Result<Vec<u8>, HttpParseError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(HttpParseError::UnexpectedEof);
        }
        check_deadline(deadline)?;
        match reader.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_body_bytes {
                    return Err(HttpParseError::PayloadTooLarge(format!(
                        "HTTP response body exceeds max_response_bytes ({max_body_bytes})"
                    )));
                }
                out.extend_from_slice(&tmp[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    return Err(HttpParseError::UnexpectedEof);
                }
                continue;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(HttpParseError::RequestTimeout(format!(
                    "HTTP response read timed out: {e}"
                )));
            }
            Err(e) => {
                return Err(HttpParseError::BadRequest(format!(
                    "HTTP response read failed: {e}"
                )));
            }
        }
    }
    Ok(out)
}

/// Parsed HTTP/1.1 request produced by strict anti-smuggling parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ParsedHttpRequest {
    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn single_header(&self, name: &str) -> Result<Option<&str>, &'static str> {
        let mut iter = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str());
        let first = iter.next();
        if iter.next().is_some() {
            return Err("duplicate header");
        }
        Ok(first)
    }
}

/// Strictly parse an inbound HTTP/1.1 request from `reader` with header caps, body caps,
/// anti-smuggling enforcement, and an overall slowloris deadline.
pub fn parse_http_request<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
    timeout: Duration,
) -> Result<ParsedHttpRequest, HttpParseError> {
    parse_http_request_with_deadline(
        reader,
        max_body_bytes,
        bounded_deadline_fallback(timeout),
        None,
    )
}

fn parse_http_request_with_deadline<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> Result<ParsedHttpRequest, HttpParseError> {
    let mut header_budget = MAX_HTTP_HEADER_BYTES;

    let Some(req_line) = read_crlf_line(
        reader,
        MAX_HTTP_REQUEST_LINE_BYTES,
        "HTTP request line",
        &mut header_budget,
        "HTTP header block",
        MAX_HTTP_HEADER_BYTES,
        deadline,
        shutdown,
    )?
    else {
        return Err(HttpParseError::UnexpectedEof);
    };

    let mut parts = req_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(HttpParseError::BadRequest(
            "malformed HTTP request line".into(),
        ));
    }
    if !method
        .bytes()
        .all(|b| b.is_ascii_uppercase() && b.is_ascii_alphabetic())
    {
        return Err(HttpParseError::BadRequest(
            "invalid HTTP method token".into(),
        ));
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(HttpParseError::BadRequest(
            "invalid origin-form HTTP request target".into(),
        ));
    }
    if version != "HTTP/1.1" {
        return Err(HttpParseError::HttpVersionNotSupported(format!(
            "unsupported HTTP version '{version}' (HTTP/1.1 required)"
        )));
    }

    let (headers, framing) = parse_headers_strict(
        reader,
        &mut header_budget,
        deadline,
        Some(max_body_bytes),
        shutdown,
    )?;

    // Reject unsupported Expect headers immediately BEFORE blocking for any request body.
    if headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("expect"))
    {
        return Err(HttpParseError::ExpectationFailed(
            "Expect header is not supported by this server".into(),
        ));
    }

    let body = match framing {
        BodyFraming::None => Vec::new(),
        BodyFraming::ContentLength(len) => read_exact_bounded(reader, len, deadline, shutdown)?,
        BodyFraming::Chunked => {
            read_chunked_body_bounded(reader, max_body_bytes, deadline, shutdown)?
        }
    };

    let path = target.split('?').next().unwrap_or(target).to_string();
    Ok(ParsedHttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        path,
        headers,
        body,
    })
}

/// Raw HTTP response tuple `(status_code, headers, body)` returned by [`http_request`] and [`http_post_json`].
pub type HttpRawResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// Strictly parse an HTTP/1.1 (or HTTP/1.0) response from `reader` with anti-smuggling checks,
/// interim `1xx` response skipping (max 4, excluding `101`), `HEAD` `Content-Length` handling,
/// and strict `max_response_bytes` enforcement.
#[cfg(test)]
fn parse_http_response<R: BufRead>(
    reader: &mut R,
    max_response_bytes: usize,
    timeout: Duration,
    is_head_request: bool,
) -> Result<HttpRawResponse, HttpParseError> {
    parse_http_response_with_deadline(
        reader,
        max_response_bytes,
        bounded_deadline_fallback(timeout),
        is_head_request,
        None,
    )
}

fn parse_http_response_with_deadline<R: BufRead>(
    reader: &mut R,
    max_response_bytes: usize,
    deadline: Instant,
    is_head_request: bool,
    shutdown: Option<&AtomicBool>,
) -> Result<HttpRawResponse, HttpParseError> {
    let mut interim_count = 0usize;

    loop {
        let mut header_budget = MAX_HTTP_HEADER_BYTES;
        let Some(status_line) = read_crlf_line(
            reader,
            MAX_HTTP_REQUEST_LINE_BYTES,
            "HTTP status line",
            &mut header_budget,
            "HTTP header block",
            MAX_HTTP_HEADER_BYTES,
            deadline,
            shutdown,
        )?
        else {
            return Err(HttpParseError::UnexpectedEof);
        };

        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        let code_str = parts.next().unwrap_or("");
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(HttpParseError::BadRequest(format!(
                "invalid HTTP response version '{version}'"
            )));
        }
        if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpParseError::BadRequest(format!(
                "invalid HTTP response status code '{code_str}'"
            )));
        }
        let status: u16 = code_str
            .parse()
            .map_err(|_| HttpParseError::BadRequest("invalid HTTP status code".into()))?;
        if !(100..=599).contains(&status) {
            return Err(HttpParseError::BadRequest(format!(
                "invalid HTTP response status code '{status}' (must be in 100..=599)"
            )));
        }

        let is_interim = (100..200).contains(&status) && status != 101;
        let no_body =
            is_head_request || (100..200).contains(&status) || status == 204 || status == 304;
        let body_cap = if no_body {
            None
        } else {
            Some(max_response_bytes)
        };

        let (headers, framing) =
            parse_headers_strict(reader, &mut header_budget, deadline, body_cap, shutdown)?;

        if is_interim {
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err(HttpParseError::BadRequest(format!(
                    "too many interim 1xx HTTP responses (maximum {MAX_INTERIM_RESPONSES})"
                )));
            }
            continue;
        }

        let body = if no_body {
            Vec::new()
        } else {
            match framing {
                BodyFraming::ContentLength(len) => {
                    read_exact_bounded(reader, len, deadline, shutdown)?
                }
                BodyFraming::Chunked => {
                    read_chunked_body_bounded(reader, max_response_bytes, deadline, shutdown)?
                }
                BodyFraming::None => {
                    read_eof_bounded(reader, max_response_bytes, deadline, shutdown)?
                }
            }
        };

        return Ok((status, headers, body));
    }
}

/// Hardened zero-async HTTP/HTTPS request helper supporting TLS 1.2/1.3 (`rustls` + `webpki-roots`),
/// anti-smuggling validation, header-injection prevention, deadlines, and strict response byte caps.
pub fn http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    max_response_bytes: usize,
    timeout: Duration,
) -> io::Result<HttpRawResponse> {
    http_request_with_shutdown(
        method,
        url,
        headers,
        body,
        max_response_bytes,
        timeout,
        None,
    )
}

fn http_request_with_shutdown(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    max_response_bytes: usize,
    timeout: Duration,
    shutdown: Option<Arc<AtomicBool>>,
) -> io::Result<HttpRawResponse> {
    http_request_with_options(
        method,
        url,
        headers,
        body,
        max_response_bytes,
        timeout,
        shutdown,
        None,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn http_request_with_options(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    max_response_bytes: usize,
    timeout: Duration,
    shutdown: Option<Arc<AtomicBool>>,
    cached_addrs: Option<&mut Vec<SocketAddr>>,
    allow_dns_refresh: bool,
) -> io::Result<HttpRawResponse> {
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_uppercase() && b.is_ascii_alphabetic())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid HTTP method '{method}'"),
        ));
    }

    let parsed = parse_http_url(url)?;

    let mut has_content_type = false;
    let mut has_user_agent = false;
    let mut has_accept_encoding = false;
    for (name, val) in headers {
        validate_outbound_header(name, val)?;
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("caller cannot override managed HTTP framing header '{name}'"),
            ));
        }
        if name.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        }
        if name.eq_ignore_ascii_case("accept-encoding") {
            has_accept_encoding = true;
        }
    }

    let deadline = deadline_after(timeout)?;
    let mut stream = connect_http_stream_with_deadline(
        &parsed,
        deadline,
        shutdown.clone(),
        cached_addrs,
        allow_dns_refresh,
    )?;
    let mut req_buf = Vec::with_capacity(512 + body.map_or(0, <[u8]>::len));
    write!(
        req_buf,
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        parsed.path_and_query, parsed.host_header
    )?;
    if !has_user_agent {
        req_buf.extend_from_slice(b"User-Agent: lease-proxy/0.2\r\n");
    }
    if !has_accept_encoding {
        req_buf.extend_from_slice(b"Accept-Encoding: identity\r\n");
    }
    if let Some(payload) = body {
        if !has_content_type {
            req_buf.extend_from_slice(b"Content-Type: application/json\r\n");
        }
        write!(req_buf, "Content-Length: {}\r\n", payload.len())?;
    }
    for (name, val) in headers {
        write!(req_buf, "{name}: {val}\r\n")?;
    }
    req_buf.extend_from_slice(b"\r\n");
    if let Some(payload) = body {
        req_buf.extend_from_slice(payload);
    }

    let mut written = 0usize;
    while written < req_buf.len() {
        if shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        match stream.write(&req_buf[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write HTTP request to upstream socket",
                ));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
                    return Err(e);
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    parse_http_response_with_deadline(
        &mut reader,
        max_response_bytes,
        deadline,
        method == "HEAD",
        shutdown.as_deref(),
    )
    .map_err(|err| {
        if shutdown.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            io::Error::new(io::ErrorKind::Interrupted, "shutdown requested")
        } else {
            err.into_io_error()
        }
    })
}

/// Hardened HTTP/HTTPS `POST` JSON helper reused by both `HttpClientTransport` and `eval_harness`.
pub fn http_post_json(
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    max_response_bytes: usize,
    timeout: Duration,
) -> io::Result<HttpRawResponse> {
    http_request(
        "POST",
        url,
        headers,
        Some(body),
        max_response_bytes,
        timeout,
    )
}

/// Parsed Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
}

/// Streaming zero-copy line iterator splitting on `\r\n`, `\n`, or standalone `\r` per WHATWG SSE.
struct SseLines<'a> {
    rem: &'a str,
    finished: bool,
}

impl<'a> SseLines<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            rem: text,
            finished: false,
        }
    }
}

impl<'a> Iterator for SseLines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let bytes = self.rem.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                let line = &self.rem[..i];
                self.rem = &self.rem[i + 1..];
                return Some(line);
            } else if b == b'\r' {
                let line = &self.rem[..i];
                if bytes.get(i + 1) == Some(&b'\n') {
                    self.rem = &self.rem[i + 2..];
                } else {
                    self.rem = &self.rem[i + 1..];
                }
                return Some(line);
            }
        }
        self.finished = true;
        Some(self.rem)
    }
}

/// Parse an HTTP `text/event-stream` body into discrete SSE events per WHATWG SSE framing
/// without allocating a normalized copy of the body and enforcing [`MAX_SSE_EVENTS`].
pub fn parse_sse_events(body: &[u8]) -> io::Result<Vec<SseEvent>> {
    let raw = std::str::from_utf8(body).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid UTF-8 in SSE event stream: {e}"),
        )
    })?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);

    let mut events = Vec::new();
    let mut cur_event: Option<String> = None;
    let mut cur_id: Option<String> = None;
    let mut data_lines: Vec<&str> = Vec::new();

    let flush_event = |events: &mut Vec<SseEvent>,
                       ev: &mut Option<String>,
                       id: &mut Option<String>,
                       data: &mut Vec<&str>|
     -> io::Result<()> {
        if !data.is_empty() {
            if events.len() >= MAX_SSE_EVENTS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("SSE event count exceeds maximum ({MAX_SSE_EVENTS})"),
                ));
            }
            events.push(SseEvent {
                event: ev.take(),
                id: id.take(),
                data: data.join("\n"),
            });
            data.clear();
        } else {
            *ev = None;
            *id = None;
        }
        Ok(())
    };

    for line in SseLines::new(text) {
        if line.is_empty() {
            flush_event(&mut events, &mut cur_event, &mut cur_id, &mut data_lines)?;
            continue;
        }
        if line.starts_with(':') {
            // Comment / heartbeat line
            continue;
        }
        let (field, val) = match line.find(':') {
            Some(pos) => {
                let raw_val = &line[pos + 1..];
                let stripped = raw_val.strip_prefix(' ').unwrap_or(raw_val);
                (&line[..pos], stripped)
            }
            None => (line, ""),
        };
        match field {
            "data" => data_lines.push(val),
            "event" => cur_event = Some(val.to_string()),
            "id" if !val.contains('\0') => {
                cur_id = Some(val.to_string());
            }
            _ => {}
        }
    }
    flush_event(&mut events, &mut cur_event, &mut cur_id, &mut data_lines)?;
    Ok(events)
}

/// Extract JSON-RPC `Value` frames from an SSE `text/event-stream` response body.
pub fn parse_sse_json_events(body: &[u8], max_frame_bytes: usize) -> io::Result<Vec<Value>> {
    if body.len() > max_frame_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SSE response body ({} bytes) exceeds max_frame_bytes ({max_frame_bytes})",
                body.len()
            ),
        ));
    }
    let events = parse_sse_events(body)?;
    let mut frames = Vec::new();
    for ev in events {
        let trimmed = ev.data.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid JSON-RPC payload inside SSE data event: {e}"),
            )
        })?;
        frames.push(val);
    }
    Ok(frames)
}

fn header_value_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn single_header_ci<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Result<Option<&'a str>, &'static str> {
    let mut iter = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str());
    let first = iter.next();
    if iter.next().is_some() {
        return Err("duplicate header");
    }
    Ok(first)
}

fn all_pii_classes() -> &'static BTreeSet<PiiClass> {
    static ALL: OnceLock<BTreeSet<PiiClass>> = OnceLock::new();
    ALL.get_or_init(|| {
        [
            PiiClass::Ssn,
            PiiClass::Email,
            PiiClass::Phone,
            PiiClass::BankAccount,
            PiiClass::CreditCard,
            PiiClass::AuthToken,
            PiiClass::TaxId,
        ]
        .into_iter()
        .collect()
    })
}

/// Sanitize upstream error response previews by stripping control characters, redacting all PII
/// classes, and bounding length on UTF-8 character boundaries.
fn sanitize_upstream_error_preview(resp_body: &[u8]) -> String {
    let raw_slice = &resp_body[..resp_body.len().min(512)];
    let lossy = String::from_utf8_lossy(raw_slice);
    let cleaned: String = lossy
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut redactions = 0usize;
    let redacted = redact_pii_string(&cleaned, all_pii_classes(), &mut redactions);
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for ch in collapsed.chars().take(160) {
        out.push(ch);
    }
    out
}

fn media_type_base(content_type: &str) -> &str {
    trim_http_ows(content_type.split(';').next().unwrap_or(content_type))
}

/// MCP Streamable HTTP (2025-03-26) & SSE client implementing [`JsonRpcTransport`].
pub struct HttpClientTransport {
    endpoint: ParsedUrl,
    resolved_addrs: Vec<SocketAddr>,
    bearer_token: Option<String>,
    session_id: Option<String>,
    max_frame_bytes: usize,
    timeout: Duration,
    shutdown: Option<Arc<AtomicBool>>,
    incoming_queue: VecDeque<Value>,
}

impl HttpClientTransport {
    pub fn new(url: &str, bearer_token: Option<String>) -> io::Result<Self> {
        Self::with_limits(
            url,
            bearer_token,
            DEFAULT_MAX_FRAME_BYTES,
            DEFAULT_HTTP_IO_TIMEOUT,
        )
    }

    pub fn with_limits(
        url: &str,
        bearer_token: Option<String>,
        max_frame_bytes: usize,
        timeout: Duration,
    ) -> io::Result<Self> {
        let endpoint = parse_http_url(url)?;
        if let Some(ref tok) = bearer_token {
            if !is_valid_bearer_token(tok) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "upstream bearer_token must contain only visible ASCII bytes (0x21..=0x7e)",
                ));
            }
            validate_outbound_header("Authorization", &format!("Bearer {tok}"))?;
        }
        if max_frame_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_frame_bytes must be > 0",
            ));
        }
        if timeout.is_zero() || timeout > MAX_HTTP_IO_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "HTTP I/O timeout ({timeout:?}) must be > 0 and <= {MAX_HTTP_IO_TIMEOUT:?}"
                ),
            ));
        }
        let resolved_addrs = parse_literal_socket_addr(&endpoint.host, endpoint.port)
            .into_iter()
            .collect();
        Ok(Self {
            endpoint,
            resolved_addrs,
            bearer_token,
            session_id: None,
            max_frame_bytes,
            timeout,
            shutdown: None,
            incoming_queue: VecDeque::new(),
        })
    }

    /// Attach a cooperative per-session shutdown flag threaded into every outgoing HTTP(S)
    /// connection's `DeadlineTcpStream` so abort/shutdown wakes within `<= 200ms`.
    pub fn with_shutdown(mut self, shutdown: Arc<AtomicBool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Terminate an active upstream MCP Streamable HTTP session via `DELETE <path>`
    /// with a bounded close timeout (`min(self.timeout, 2s)`, capped to `250ms` when aborting).
    pub fn close_session(&mut self) -> io::Result<()> {
        let Some(sid) = self.session_id.take() else {
            return Ok(());
        };
        let mut headers = Vec::new();
        headers.push(("Mcp-Session-Id".to_string(), sid));
        if let Some(ref tok) = self.bearer_token {
            headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
        }
        let cap = if self
            .shutdown
            .as_ref()
            .is_some_and(|s| s.load(Ordering::Relaxed))
        {
            Duration::from_millis(250)
        } else {
            MAX_CLOSE_SESSION_TIMEOUT
        };
        let close_timeout = self.timeout.min(cap);
        let _ = http_request_with_options(
            "DELETE",
            &self.endpoint.raw,
            &headers,
            None,
            self.max_frame_bytes,
            close_timeout,
            None,
            Some(&mut self.resolved_addrs),
            false,
        )?;
        Ok(())
    }

    pub(crate) fn write_message_with_timeout(
        &mut self,
        msg: &Value,
        timeout: Duration,
    ) -> io::Result<()> {
        let body =
            serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if body.len() > self.max_frame_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "outbound MCP HTTP frame ({} bytes) exceeds max_frame_bytes ({})",
                    body.len(),
                    self.max_frame_bytes
                ),
            ));
        }

        let mut headers = vec![
            (
                "Accept".to_string(),
                "application/json, text/event-stream".to_string(),
            ),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        if let Some(ref tok) = self.bearer_token {
            headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
        }
        if let Some(ref sid) = self.session_id {
            headers.push(("Mcp-Session-Id".to_string(), sid.clone()));
        }

        let (status, resp_headers, resp_body) = http_request_with_options(
            "POST",
            &self.endpoint.raw,
            &headers,
            Some(&body),
            self.max_frame_bytes,
            timeout,
            self.shutdown.clone(),
            Some(&mut self.resolved_addrs),
            true,
        )?;

        let upstream_sid = single_header_ci(&resp_headers, "mcp-session-id").map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream returned duplicate Mcp-Session-Id headers",
            )
        })?;

        // Adopt or update Mcp-Session-Id ONLY on successful 200/202/204 responses.
        if status == 200 || status == 202 || status == 204 {
            if let Some(raw_sid) = upstream_sid {
                let trimmed = trim_http_ows(raw_sid);
                if is_valid_session_id(trimmed) {
                    self.session_id = Some(trimmed.to_string());
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "upstream returned invalid Mcp-Session-Id header",
                    ));
                }
            }
        }

        if status == 202 || status == 204 {
            return Ok(());
        }

        if status != 200 {
            let preview = sanitize_upstream_error_preview(&resp_body);
            return Err(io::Error::other(format!(
                "upstream MCP HTTP endpoint returned status {status}: {preview}"
            )));
        }

        let content_type = header_value_ci(&resp_headers, "content-type").unwrap_or("");
        let base_ct = media_type_base(content_type);

        if base_ct.eq_ignore_ascii_case("text/event-stream") {
            let frames = parse_sse_json_events(&resp_body, self.max_frame_bytes)?;
            for frame in frames {
                self.incoming_queue.push_back(frame);
            }
            Ok(())
        } else if base_ct.eq_ignore_ascii_case("application/json") {
            if resp_body.iter().all(u8::is_ascii_whitespace) {
                return Ok(());
            }
            let val: Value = serde_json::from_slice(&resp_body).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid JSON-RPC response from upstream HTTP MCP server: {e}"),
                )
            })?;
            self.incoming_queue.push_back(val);
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "upstream MCP HTTP server returned unsupported Content-Type '{content_type}'"
                ),
            ))
        }
    }
}

impl JsonRpcTransport for HttpClientTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        Ok(self.incoming_queue.pop_front())
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        self.write_message_with_timeout(msg, self.timeout)
    }
}

// ============================================================================
// Server Security Validators (Bind Guard, Host DNS-Rebinding, Origin CSRF, Auth)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedHostTarget {
    Ip(IpAddr),
    Dns(String),
}

fn parse_host_and_optional_port(
    raw: &str,
    allow_bare_ipv6: bool,
) -> Option<(ParsedHostTarget, Option<u16>)> {
    if raw.is_empty()
        || raw.len() > MAX_HTTP_REQUEST_LINE_BYTES
        || raw.contains('@')
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('*')
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }

    if let Some(after_open) = raw.strip_prefix('[') {
        let close = after_open.find(']')?;
        let inner = &after_open[..close];
        let v6 = Ipv6Addr::from_str(inner).ok()?;
        let rem = &after_open[close + 1..];
        let port = if rem.is_empty() {
            None
        } else {
            let ps = rem.strip_prefix(':')?;
            Some(parse_strict_port(ps).ok()?)
        };
        return Some((ParsedHostTarget::Ip(IpAddr::V6(v6).to_canonical()), port));
    }

    if allow_bare_ipv6 {
        if let Ok(v6) = Ipv6Addr::from_str(raw) {
            return Some((ParsedHostTarget::Ip(IpAddr::V6(v6).to_canonical()), None));
        }
    }

    let mut parts = raw.split(':');
    let host_part = parts.next()?;
    let port_part = parts.next();
    if parts.next().is_some() || host_part.is_empty() {
        return None;
    }

    let port = match port_part {
        None => None,
        Some(ps) => Some(parse_strict_port(ps).ok()?),
    };

    if let Ok(v4) = Ipv4Addr::from_str(host_part) {
        return Some((ParsedHostTarget::Ip(IpAddr::V4(v4)), port));
    }

    if host_part.starts_with('.')
        || host_part.ends_with('.')
        || host_part.contains("..")
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }

    Some((ParsedHostTarget::Dns(host_part.to_ascii_lowercase()), port))
}

fn is_valid_canonical_origin(origin: &str) -> bool {
    if origin.is_empty()
        || origin.len() > MAX_HTTP_REQUEST_LINE_BYTES
        || origin.eq_ignore_ascii_case("null")
        || origin == "*"
        || origin.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    let authority = if let Some(rest) = origin.strip_prefix("https://") {
        rest
    } else if let Some(rest) = origin.strip_prefix("http://") {
        rest
    } else {
        return false;
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('\\')
    {
        return false;
    }
    parse_host_and_optional_port(authority, false).is_some()
}

fn is_valid_allowed_host_entry(entry: &str) -> bool {
    let Some((target, _port)) = parse_host_and_optional_port(entry, true) else {
        return false;
    };
    match target {
        ParsedHostTarget::Ip(ip) => !ip.is_unspecified(),
        ParsedHostTarget::Dns(_) => true,
    }
}

/// Validate `HttpServeConfig` fail-closed before binding any TCP listener.
pub fn validate_serve_config(config: &HttpServeConfig) -> Result<(), HttpTransportError> {
    if !config.listen_addr.ip().is_loopback() {
        if !config.allow_non_loopback {
            return Err(HttpTransportError::UnsafeBind(format!(
                "refusing to bind non-loopback address {} without allow_non_loopback=true and a non-empty bearer_token",
                config.listen_addr
            )));
        }
        let has_token = config
            .bearer_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
        if !has_token {
            return Err(HttpTransportError::UnsafeBind(format!(
                "refusing to bind non-loopback address {} without a non-empty bearer_token",
                config.listen_addr
            )));
        }
    }

    if let Some(ref tok) = config.bearer_token {
        if !is_valid_bearer_token(tok) {
            return Err(HttpTransportError::InvalidConfig(
                "bearer_token must be non-empty and contain only visible ASCII bytes (0x21..=0x7e; no whitespace or controls)".into(),
            ));
        }
    }

    if config.max_connections == 0 || config.max_connections > MAX_HTTP_MAX_CONNECTIONS {
        return Err(HttpTransportError::InvalidConfig(format!(
            "max_connections must be in 1..={MAX_HTTP_MAX_CONNECTIONS}"
        )));
    }

    if config.max_sessions == 0 || config.max_sessions > MAX_HTTP_MAX_SESSIONS {
        return Err(HttpTransportError::InvalidConfig(format!(
            "max_sessions must be in 1..={MAX_HTTP_MAX_SESSIONS}"
        )));
    }

    if config.session_idle_timeout.is_zero()
        || config.session_idle_timeout > MAX_HTTP_SESSION_IDLE_TIMEOUT
    {
        return Err(HttpTransportError::InvalidConfig(format!(
            "session_idle_timeout must be > 0 and <= {MAX_HTTP_SESSION_IDLE_TIMEOUT:?}"
        )));
    }

    if config.io_timeout.is_zero() || config.io_timeout > MAX_HTTP_IO_TIMEOUT {
        return Err(HttpTransportError::InvalidConfig(format!(
            "io_timeout must be > 0 and <= {MAX_HTTP_IO_TIMEOUT:?}"
        )));
    }

    if !config.endpoint_path.starts_with('/')
        || config
            .endpoint_path
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
    {
        return Err(HttpTransportError::InvalidConfig(format!(
            "endpoint_path '{}' must start with '/' and contain no whitespace/control/query/fragment chars",
            config.endpoint_path
        )));
    }

    for origin in &config.allowed_origins {
        if !is_valid_canonical_origin(origin) {
            return Err(HttpTransportError::InvalidConfig(format!(
                "allowed_origins entry '{origin}' must be a canonical http:// or https:// scheme://host[:port] origin ('null', '*', paths, queries, and trailing slashes are rejected)"
            )));
        }
    }

    for host in &config.allowed_hosts {
        if !is_valid_allowed_host_entry(host) {
            return Err(HttpTransportError::InvalidConfig(format!(
                "allowed_hosts entry '{host}' is invalid (empty, whitespace/controls, wildcards, and unspecified addresses 0.0.0.0 / :: are rejected)"
            )));
        }
    }

    Ok(())
}

fn validate_upstream_target(upstream: &UpstreamTarget) -> Result<(), HttpTransportError> {
    match upstream {
        UpstreamTarget::StdioCommand(cmd) => {
            if cmd.is_empty() || cmd[0].trim().is_empty() {
                return Err(HttpTransportError::InvalidUpstream(
                    "StdioCommand must contain a non-empty executable".into(),
                ));
            }
            Ok(())
        }
        UpstreamTarget::HttpUrl { url, bearer_token } => {
            parse_http_url(url).map_err(|e| HttpTransportError::InvalidUpstream(e.to_string()))?;
            if let Some(tok) = bearer_token {
                if !is_valid_bearer_token(tok) {
                    return Err(HttpTransportError::InvalidUpstream(
                        "upstream bearer_token must contain only visible ASCII bytes (0x21..=0x7e; no whitespace or controls)".into(),
                    ));
                }
            }
            Ok(())
        }
    }
}

fn host_matches_concrete_ip(host: &ParsedHostTarget, concrete_ip: IpAddr) -> bool {
    let canonical = concrete_ip.to_canonical();
    if canonical.is_unspecified() {
        return false;
    }
    if canonical.is_loopback() {
        match host {
            ParsedHostTarget::Dns(name) => name == "localhost",
            ParsedHostTarget::Ip(ip) => {
                *ip == canonical
                    || *ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
                    || *ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
            }
        }
    } else {
        matches!(host, ParsedHostTarget::Ip(ip) if *ip == canonical)
    }
}

/// Validate the HTTP/1.1 `Host` header against the bound socket address, concrete accepted socket
/// `local_addr`, and explicitly configured `allowed_hosts` to block DNS rebinding and 0.0.0.0-day.
pub fn validate_host_header_with_allowed(
    host_header: &str,
    bound_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    allowed_hosts: &BTreeSet<String>,
) -> bool {
    let trimmed = trim_http_ows(host_header);
    let Some((host_target, opt_port)) = parse_host_and_optional_port(trimmed, false) else {
        return false;
    };

    // Always reject unspecified addresses (0.0.0.0 / [::] / 0.0.0.0-day).
    if matches!(host_target, ParsedHostTarget::Ip(ip) if ip.is_unspecified()) {
        return false;
    }

    let expected_port = if bound_addr.port() != 0 {
        bound_addr.port()
    } else {
        local_addr.map_or(0, |a| a.port())
    };
    if expected_port == 0 {
        return false;
    }

    // Strict RFC 9110 port matching for local/portless bindings: non-80 ports require explicit `:port`.
    let port_matches_expected = match opt_port {
        Some(p) => p == expected_port,
        None => expected_port == 80,
    };

    // Check explicit operator-configured allowed_hosts first.
    // Entries with an explicit port (e.g. `api.example.com:443` behind a TLS reverse proxy) match
    // their configured external port (and portless Host for default 80/443) without forcing
    // `ap == expected_port`; portless entries remain strictly bound to `expected_port`.
    for entry in allowed_hosts {
        if let Some((allowed_target, allowed_port)) = parse_host_and_optional_port(entry, true) {
            if matches!(allowed_target, ParsedHostTarget::Ip(ip) if ip.is_unspecified()) {
                continue;
            }
            if allowed_target != host_target {
                continue;
            }
            let allowed_port_ok = match allowed_port {
                Some(ap) => opt_port == Some(ap) || (opt_port.is_none() && (ap == 80 || ap == 443)),
                None => port_matches_expected,
            };
            if allowed_port_ok {
                return true;
            }
        }
    }

    if !port_matches_expected {
        return false;
    }

    let bound_ip = bound_addr.ip().to_canonical();
    if bound_ip.is_unspecified() {
        // Bound to 0.0.0.0 or [::]: accept concrete accepted interface IP (and loopback names
        // only when local_addr is loopback); literal 0.0.0.0/[::] was already rejected above.
        local_addr.is_some_and(|la| host_matches_concrete_ip(&host_target, la.ip()))
    } else {
        host_matches_concrete_ip(&host_target, bound_ip)
    }
}

/// Validate the HTTP/1.1 `Host` header against the bound socket address to block DNS rebinding.
pub fn validate_host_header(host_header: &str, bound_addr: SocketAddr) -> bool {
    let empty = BTreeSet::new();
    validate_host_header_with_allowed(host_header, bound_addr, None, &empty)
}

/// Validate the optional `Origin` header against `allowed_origins` (fail-closed CSRF defense).
pub fn validate_origin_header(
    origin_header: Option<&str>,
    allowed_origins: &BTreeSet<String>,
) -> bool {
    match origin_header {
        None => true,
        Some(origin) => {
            let trimmed = trim_http_ows(origin);
            !trimmed.is_empty() && allowed_origins.contains(trimmed)
        }
    }
}

fn check_bearer_auth(req: &ParsedHttpRequest, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let Ok(Some(auth_hdr)) = req.single_header("authorization") else {
        return false;
    };
    let trimmed_hdr = trim_http_ows(auth_hdr);
    let Some(prefix) = trimmed_hdr.get(..7) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("bearer ") {
        return false;
    }
    let provided = trim_http_ows(&trimmed_hdr[7..]);
    if provided.is_empty() {
        return false;
    }
    verify_bearer_constant_time(provided, expected)
}

// ============================================================================
// Multi-Session Atomic Receipt Persistence (Symlink-Refusing)
// ============================================================================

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

fn reject_symlink_path(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to write receipt to symlink or reparse point: {}",
                path.display()
            ),
        )),
        Ok(meta) if !meta.file_type().is_file() && !meta.file_type().is_dir() => {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write receipt to non-regular path: {}",
                    path.display()
                ),
            ))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn derive_session_receipt_path(
    base_path: &Path,
    session_index: usize,
    session_id: &str,
) -> io::Result<PathBuf> {
    let target = match fs::symlink_metadata(base_path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write receipt to symlink or reparse point: {}",
                    base_path.display()
                ),
            ));
        }
        Ok(meta) if meta.file_type().is_dir() => {
            base_path.join(format!("receipt_{session_id}.json"))
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write receipt to non-regular path: {}",
                    base_path.display()
                ),
            ));
        }
        Ok(_) => {
            if session_index == 0 {
                base_path.to_path_buf()
            } else {
                let stem = base_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("receipt");
                let filename = format!("{stem}.{session_id}.json");
                match base_path.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent.join(filename),
                    _ => PathBuf::from(filename),
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if session_index == 0 {
                base_path.to_path_buf()
            } else {
                let stem = base_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("receipt");
                let filename = format!("{stem}.{session_id}.json");
                match base_path.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent.join(filename),
                    _ => PathBuf::from(filename),
                }
            }
        }
        Err(e) => return Err(e),
    };
    reject_symlink_path(&target)?;
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write receipt to non-regular target path: {}",
                    target.display()
                ),
            ));
        }
    }
    Ok(target)
}

fn create_private_new_file(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_receipt_atomic_no_symlink(target: &Path, receipt: &ComplianceReceipt) -> io::Result<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write receipt to symlink or reparse point: {}",
                    target.display()
                ),
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write receipt to non-regular path: {}",
                    target.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p.to_path_buf()
        }
        _ => PathBuf::from("."),
    };

    let formatted = serde_json::to_string_pretty(receipt)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let tmp_path = parent.join(format!(".receipt.{}.tmp", Uuid::new_v4().simple()));

    let write_res = (|| -> io::Result<()> {
        let mut f = create_private_new_file(&tmp_path)?;
        f.write_all(formatted.as_bytes())?;
        f.flush()?;
        f.sync_all()?;
        drop(f);

        // Re-check target immediately before rename so a racing symlink/reparse/FIFO is never touched.
        match fs::symlink_metadata(target) {
            Ok(meta) if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to replace symlink, reparse point, or non-regular receipt path: {}",
                        target.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        fs::rename(&tmp_path, target)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

// ============================================================================
// Deadlock-Free ProxySession Channel Bridge
// ============================================================================

enum BridgeEvent {
    Message(Value),
    TurnComplete,
}

/// In-memory `JsonRpcTransport` connecting HTTP requests for a single `Mcp-Session-Id`
/// to a dedicated `ProxySession::run_loop_with_shutdown` worker thread.
///
/// Invariant: every time `ProxySession` re-enters `read_message()` after processing a frame,
/// `BridgeClientTransport` emits `BridgeEvent::TurnComplete` before blocking for the next
/// frame. This guarantees deterministic completion without deadlocks for:
/// - normal requests (1 reply + TurnComplete),
/// - interleaved server notifications (N replies + TurnComplete),
/// - notifications with no reply (0 replies + TurnComplete), and
/// - rejected batch arrays (0 replies + TurnComplete, logged in receipt).
struct BridgeClientTransport {
    req_rx: Receiver<Value>,
    event_tx: SyncSender<BridgeEvent>,
    shutdown: Arc<AtomicBool>,
    in_turn: bool,
}

impl JsonRpcTransport for BridgeClientTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        if self.in_turn {
            self.in_turn = false;
            if !self.shutdown.load(Ordering::Acquire) {
                let _ = self.event_tx.send(BridgeEvent::TurnComplete);
            }
        }
        let mut idle_ticks = 0u8;
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return Ok(None);
            }
            match self.req_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(msg) => {
                    if self.shutdown.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                    self.in_turn = true;
                    return Ok(Some(msg));
                }
                Err(RecvTimeoutError::Timeout) => {
                    idle_ticks += 1;
                    if idle_ticks >= 5 {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "idle poll tick"));
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        if self.shutdown.load(Ordering::Acquire) {
            return Ok(());
        }
        match self.event_tx.send(BridgeEvent::Message(msg.clone())) {
            Ok(()) => Ok(()),
            Err(_) => {
                if self.shutdown.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP client bridge closed",
                    ))
                }
            }
        }
    }
}

/// Factory constructing one upstream [`JsonRpcTransport`] per MCP Streamable HTTP session.
pub type UpstreamTransportFactory =
    Arc<dyn Fn() -> io::Result<Box<dyn JsonRpcTransport + Send>> + Send + Sync>;

pub(crate) type SessionCancelHook = Arc<dyn Fn() + Send + Sync>;

struct SpawnedUpstream {
    transport: Box<dyn JsonRpcTransport + Send>,
    cancel_hook: Option<SessionCancelHook>,
}

type ManagedUpstreamFactory =
    Arc<dyn Fn(Arc<AtomicBool>) -> io::Result<SpawnedUpstream> + Send + Sync>;

struct ShutdownAwareUpstream {
    inner: Box<dyn JsonRpcTransport + Send>,
    shutdown: Arc<AtomicBool>,
}

impl JsonRpcTransport for ShutdownAwareUpstream {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        if self.shutdown.load(Ordering::Acquire) {
            return Ok(None);
        }
        match self.inner.read_message() {
            Ok(v) => Ok(v),
            Err(_) if self.shutdown.load(Ordering::Acquire) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "MCP session shutting down",
            ));
        }
        match self.inner.write_message(msg) {
            Ok(()) => Ok(()),
            Err(_) if self.shutdown.load(Ordering::Acquire) => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "MCP session shutting down",
            )),
            Err(e) => Err(e),
        }
    }
}

struct ClosingHttpTransport(HttpClientTransport);

impl JsonRpcTransport for ClosingHttpTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        self.0.read_message()
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        self.0.write_message(msg)
    }
}

impl Drop for ClosingHttpTransport {
    fn drop(&mut self) {
        let _ = self.0.close_session();
    }
}

struct ManagedChildStdioTransport {
    transport: Option<StdioTransport<BufReader<ChildStdout>, BufWriter<ChildStdin>>>,
    child: Arc<Mutex<Option<Child>>>,
}

impl JsonRpcTransport for ManagedChildStdioTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        match self.transport.as_mut() {
            Some(t) => t.read_message(),
            None => Ok(None),
        }
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        match self.transport.as_mut() {
            Some(t) => t.write_message(msg),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "upstream child stdio transport closed",
            )),
        }
    }
}

impl Drop for ManagedChildStdioTransport {
    fn drop(&mut self) {
        self.transport.take();
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut c) = guard.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn make_managed_upstream_target_factory(
    upstream: UpstreamTarget,
    max_frame_bytes: usize,
    io_timeout: Duration,
) -> ManagedUpstreamFactory {
    Arc::new(move |session_shutdown: Arc<AtomicBool>| match &upstream {
        UpstreamTarget::HttpUrl { url, bearer_token } => {
            let client = HttpClientTransport::with_limits(
                url,
                bearer_token.clone(),
                max_frame_bytes,
                io_timeout,
            )?
            .with_shutdown(session_shutdown);
            Ok(SpawnedUpstream {
                transport: Box::new(ClosingHttpTransport(client))
                    as Box<dyn JsonRpcTransport + Send>,
                cancel_hook: None,
            })
        }
        UpstreamTarget::StdioCommand(command) => {
            if command.is_empty() || command[0].trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "StdioCommand must contain a non-empty executable",
                ));
            }
            let mut child = Command::new(&command[0])
                .args(&command[1..])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()?;
            let child_stdin = child.stdin.take().expect("child stdin piped");
            let child_stdout = child.stdout.take().expect("child stdout piped");
            let transport = StdioTransport::with_max_frame_bytes(
                BufReader::new(child_stdout),
                BufWriter::new(child_stdin),
                max_frame_bytes,
            );
            let child_arc = Arc::new(Mutex::new(Some(child)));
            let kill_arc = Arc::clone(&child_arc);
            let cancel_hook: SessionCancelHook = Arc::new(move || {
                let mut guard = kill_arc.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(mut c) = guard.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            });
            Ok(SpawnedUpstream {
                transport: Box::new(ManagedChildStdioTransport {
                    transport: Some(transport),
                    child: child_arc,
                }) as Box<dyn JsonRpcTransport + Send>,
                cancel_hook: Some(cancel_hook),
            })
        }
    })
}

struct WorkerExitGuard(Arc<AtomicBool>);

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct InFlightGuard(Arc<AtomicBool>);

impl InFlightGuard {
    fn enter(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(Arc::clone(flag))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct SessionBridge {
    req_tx: Option<SyncSender<Value>>,
    event_rx: Option<Receiver<BridgeEvent>>,
    shutdown: Arc<AtomicBool>,
    cancel_hook: Option<SessionCancelHook>,
    live_lease_expiry_ms: Arc<AtomicI64>,
    worker_exited: Arc<AtomicBool>,
    worker: Option<JoinHandle<Option<ComplianceReceipt>>>,
}

impl SessionBridge {
    fn spawn(
        session_id: String,
        policy: PolicySpec,
        proxy_config: ProxyConfig,
        upstream_factory: ManagedUpstreamFactory,
        session_counter: &AtomicUsize,
    ) -> Result<Self, HttpTransportError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        // Execute upstream_factory synchronously BEFORE allocating session slots or spawning
        // a worker thread so spawn failures immediately surface as 502 with zero leaked state.
        let spawned = (upstream_factory)(Arc::clone(&shutdown))?;
        let cancel_hook = spawned.cancel_hook.clone();

        let target_receipt_path = if let Some(ref base_path) = proxy_config.receipt_path {
            let idx = session_counter.fetch_add(1, Ordering::AcqRel);
            Some(derive_session_receipt_path(base_path, idx, &session_id)?)
        } else {
            let _ = session_counter.fetch_add(1, Ordering::AcqRel);
            None
        };

        let mut session_proxy_config = proxy_config;
        // Receipts are captured directly in memory via `run_loop_with_shutdown_capturing_receipt`
        // and written atomically ONCE to `target_receipt_path` (zero staging temp files).
        session_proxy_config.receipt_path = None;

        let live_lease_expiry_ms = Arc::new(AtomicI64::new(i64::MAX));

        // Validate session creation synchronously so configuration/policy errors surface immediately
        let mut session = match ProxySession::new(&policy, session_proxy_config) {
            Ok(s) => s.with_live_lease_expiry(Arc::clone(&live_lease_expiry_ms)),
            Err(err) => {
                shutdown.store(true, Ordering::SeqCst);
                if let Some(ref hook) = cancel_hook {
                    (hook)();
                }
                return Err(HttpTransportError::Proxy(err));
            }
        };

        let (req_tx, req_rx) = mpsc::sync_channel::<Value>(1);
        let (event_tx, event_rx) = mpsc::sync_channel::<BridgeEvent>(64);
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_exited = Arc::new(AtomicBool::new(false));
        let worker_exited_bg = Arc::clone(&worker_exited);
        let sid_bg = session_id;

        let handle = thread::Builder::new()
            .name("mcp-session-worker".into())
            .spawn(move || -> Option<ComplianceReceipt> {
                let _exit_guard = WorkerExitGuard(worker_exited_bg);
                let mut client = BridgeClientTransport {
                    req_rx,
                    event_tx,
                    shutdown: Arc::clone(&worker_shutdown),
                    in_turn: false,
                };
                let mut server = ShutdownAwareUpstream {
                    inner: spawned.transport,
                    shutdown: Arc::clone(&worker_shutdown),
                };

                let (loop_res, receipt) = session.run_loop_with_shutdown_capturing_receipt(
                    &mut client,
                    &mut server,
                    &worker_shutdown,
                );
                if let Err(err) = loop_res {
                    eprintln!("lease-proxy: MCP session {sid_bg} ended with proxy error: {err}");
                }

                if let (Some(ref target), Some(ref r)) = (&target_receipt_path, &receipt) {
                    if let Err(err) = write_receipt_atomic_no_symlink(target, r) {
                        eprintln!(
                            "lease-proxy: failed to write finalized receipt for session {sid_bg} to {}: {err}",
                            target.display()
                        );
                    }
                }

                receipt
            })
            .map_err(|e| {
                shutdown.store(true, Ordering::SeqCst);
                if let Some(ref hook) = cancel_hook {
                    (hook)();
                }
                HttpTransportError::Io(e)
            })?;

        Ok(Self {
            req_tx: Some(req_tx),
            event_rx: Some(event_rx),
            shutdown,
            cancel_hook,
            live_lease_expiry_ms,
            worker_exited,
            worker: Some(handle),
        })
    }

    fn begin_shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        drop(self.req_tx.take());
        // Drop event_rx BEFORE joining worker so a full event_tx channel can NEVER deadlock close().
        drop(self.event_rx.take());
        if let Some(ref hook) = self.cancel_hook {
            (hook)();
        }
    }

    /// Forward one JSON-RPC frame through `ProxySession` using non-blocking `try_send()`
    /// and collect all outbound replies emitted for that turn until `TurnComplete`.
    fn exchange(&mut self, msg: Value, timeout: Duration) -> io::Result<(Vec<Value>, bool)> {
        let Some(tx) = self.req_tx.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "MCP session is already closed",
            ));
        };
        if self.event_rx.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "MCP session event channel is already closed",
            ));
        }

        match tx.try_send(msg) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "overlapping request already in progress on MCP session",
                ));
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "MCP session worker exited",
                ));
            }
        }

        let deadline = bounded_deadline_fallback(timeout);
        let mut replies = Vec::new();
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for ProxySession reply",
                ));
            };
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for ProxySession reply",
                ));
            }
            let Some(rx) = self.event_rx.as_ref() else {
                return Ok((replies, false));
            };
            let wait = remaining.min(Duration::from_millis(25));
            match rx.recv_timeout(wait) {
                Ok(BridgeEvent::Message(val)) => replies.push(val),
                Ok(BridgeEvent::TurnComplete) => return Ok((replies, true)),
                Err(RecvTimeoutError::Timeout) => {
                    if self.shutdown.load(Ordering::Acquire) {
                        return Ok((replies, false));
                    }
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return Ok((replies, false)),
            }
        }
    }

    fn close_bounded(&mut self, wait_limit: Duration) -> Option<ComplianceReceipt> {
        self.begin_shutdown();
        let handle = self.worker.take()?;
        let deadline = bounded_deadline_fallback(wait_limit);
        while !handle.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        if handle.is_finished() {
            handle.join().ok().flatten()
        } else {
            eprintln!("lease-proxy: detaching MCP session worker past bounded shutdown timeout");
            None
        }
    }

    fn close(mut self) -> Option<ComplianceReceipt> {
        self.close_bounded(BOUNDED_SHUTDOWN_JOIN_TIMEOUT)
    }
}

#[derive(Clone)]
struct SessionEntry {
    bridge: Arc<Mutex<SessionBridge>>,
    shutdown: Arc<AtomicBool>,
    cancel_hook: Option<SessionCancelHook>,
    worker_exited: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    last_active: Instant,
    live_lease_expiry_ms: Arc<AtomicI64>,
}

impl SessionEntry {
    fn signal_abort(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(ref hook) = self.cancel_hook {
            (hook)();
        }
    }

    fn is_expired_or_idle(&self, now: Instant, now_epoch_ms: i64, idle_timeout: Duration) -> bool {
        if self.worker_exited.load(Ordering::Acquire) {
            return true;
        }
        // Never reap an actively in-flight turn on lease-TTL or idle timeout alone; let
        // ProxySession finish the turn and emit its canonical signed `lease_expired` rejection.
        if self.in_flight.load(Ordering::Acquire) {
            return false;
        }
        let expiry_ms = self.live_lease_expiry_ms.load(Ordering::Acquire);
        let is_expired = now_epoch_ms > expiry_ms;
        let is_idle = now.saturating_duration_since(self.last_active) >= idle_timeout;
        is_expired || is_idle
    }
}

struct SessionTable {
    entries: BTreeMap<String, SessionEntry>,
    reserved_sessions: usize,
}

struct SharedServerState {
    policy: PolicySpec,
    proxy_config: ProxyConfig,
    upstream_factory: ManagedUpstreamFactory,
    serve_config: HttpServeConfig,
    bound_addr: SocketAddr,
    server_shutdown: Arc<AtomicBool>,
    active_connections: AtomicUsize,
    session_counter: AtomicUsize,
    sessions: Mutex<SessionTable>,
    receipts: Mutex<VecDeque<ComplianceReceipt>>,
    reaper_tx: Mutex<Option<SyncSender<Vec<SessionEntry>>>>,
}

struct SessionReservationGuard {
    state: Arc<SharedServerState>,
    active: bool,
}

impl SessionReservationGuard {
    fn commit_locked(&mut self, table: &mut SessionTable) {
        if self.active {
            table.reserved_sessions = table.reserved_sessions.saturating_sub(1);
            self.active = false;
        }
    }
}

impl Drop for SessionReservationGuard {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self
                .state
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.reserved_sessions = guard.reserved_sessions.saturating_sub(1);
            self.active = false;
        }
    }
}

fn record_receipt(state: &SharedServerState, receipt: ComplianceReceipt) {
    let mut guard = state.receipts.lock().unwrap_or_else(|e| e.into_inner());
    while guard.len() >= MAX_RETAINED_RECEIPTS {
        guard.pop_front();
    }
    guard.push_back(receipt);
}

fn reap_expired_and_dead_locked(
    table: &mut SessionTable,
    now: Instant,
    now_epoch_ms: i64,
    idle_timeout: Duration,
) -> Vec<SessionEntry> {
    let mut stale_ids = Vec::new();
    for (sid, entry) in &table.entries {
        if entry.is_expired_or_idle(now, now_epoch_ms, idle_timeout) {
            stale_ids.push(sid.clone());
        }
    }
    let mut reaped = Vec::with_capacity(stale_ids.len());
    for sid in stale_ids {
        if let Some(entry) = table.entries.remove(&sid) {
            reaped.push(entry);
        }
    }
    reaped
}

fn close_session_entry(state: &SharedServerState, entry: SessionEntry) {
    entry.signal_abort();
    let deadline = bounded_deadline_fallback(BOUNDED_SHUTDOWN_JOIN_TIMEOUT);
    let receipt_opt = match Arc::try_unwrap(entry.bridge) {
        Ok(mutex) => mutex.into_inner().ok().and_then(SessionBridge::close),
        Err(shared) => {
            let mut acquired = None;
            loop {
                match shared.try_lock() {
                    Ok(g) => {
                        acquired = Some(g);
                        break;
                    }
                    Err(TryLockError::Poisoned(p)) => {
                        acquired = Some(p.into_inner());
                        break;
                    }
                    Err(TryLockError::WouldBlock) => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            if let Some(mut guard) = acquired {
                let remaining = deadline.saturating_duration_since(Instant::now());
                guard.close_bounded(remaining.max(Duration::from_millis(50)))
            } else {
                eprintln!(
                    "lease-proxy: skipped joining busy MCP session past bounded shutdown wait"
                );
                None
            }
        }
    };
    if let Some(receipt) = receipt_opt {
        record_receipt(state, receipt);
    }
}

fn close_session_entries_parallel(state: &SharedServerState, entries: Vec<SessionEntry>) {
    if entries.is_empty() {
        return;
    }
    if entries.len() == 1 {
        close_session_entry(state, entries.into_iter().next().unwrap());
        return;
    }
    let worker_count = entries.len().min(MAX_PARALLEL_SESSION_CLOSERS);
    let queue = Mutex::new(VecDeque::from(entries));
    thread::scope(|s| {
        let mut spawned = 0usize;
        for _ in 0..worker_count {
            let queue_ref = &queue;
            match thread::Builder::new()
                .name("lp-reap".into())
                .spawn_scoped(s, move || loop {
                    let next = queue_ref
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(entry) = next else {
                        break;
                    };
                    close_session_entry(state, entry);
                }) {
                Ok(_) => spawned += 1,
                Err(err) => {
                    eprintln!(
                        "lease-proxy: failed to spawn lp-reap worker ({err}); draining remaining sessions inline"
                    );
                    break;
                }
            }
        }
        if spawned < worker_count {
            loop {
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                let Some(entry) = next else {
                    break;
                };
                close_session_entry(state, entry);
            }
        }
    });
}

fn enqueue_reaped_sessions(state: &SharedServerState, entries: Vec<SessionEntry>) {
    if entries.is_empty() {
        return;
    }
    let tx_opt = state
        .reaper_tx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(tx) = tx_opt {
        match tx.try_send(entries) {
            Ok(()) => return,
            Err(TrySendError::Full(batch)) | Err(TrySendError::Disconnected(batch)) => {
                close_session_entries_parallel(state, batch);
                return;
            }
        }
    }
    close_session_entries_parallel(state, entries);
}

fn reap_stale_sessions_async(state: &SharedServerState) {
    let reaped = {
        let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        reap_expired_and_dead_locked(
            &mut table,
            Instant::now(),
            Timestamp::now().as_millisecond(),
            state.serve_config.session_idle_timeout,
        )
    };
    enqueue_reaped_sessions(state, reaped);
}

struct ConnectionGuard {
    counter: Arc<SharedServerState>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.counter
            .active_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_connection(state: &Arc<SharedServerState>) -> Option<ConnectionGuard> {
    let limit = state.serve_config.max_connections;
    let mut current = state.active_connections.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return None;
        }
        match state.active_connections.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(ConnectionGuard {
                    counter: Arc::clone(state),
                });
            }
            Err(actual) => current = actual,
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

fn write_all_with_deadline(
    stream: &mut TcpStream,
    buf: &[u8],
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<()> {
    if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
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

    let mut written = 0usize;
    while written < buf.len() {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown requested",
            ));
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP write exceeded configured I/O deadline",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP write exceeded configured I/O deadline",
            ));
        }
        let slice = if shutdown.is_some() {
            remaining.min(Duration::from_millis(200))
        } else {
            remaining
        };
        let _ = stream.set_write_timeout(Some(slice));
        match stream.write(&buf[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write HTTP response to client socket",
                ));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "shutdown requested",
                    ));
                }
                continue;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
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
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    stream.flush()
}

fn write_http_response_with_deadline(
    stream: &mut TcpStream,
    status: u16,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(256 + body.len());
    write!(
        buf,
        "HTTP/1.1 {status} {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        reason_phrase(status)
    )?;
    if let Some(ct) = content_type {
        write!(buf, "Content-Type: {ct}\r\n")?;
    }
    for (k, v) in extra_headers {
        write!(buf, "{k}: {v}\r\n")?;
    }
    let omit_content_length = (100..200).contains(&status) || status == 204;
    if omit_content_length {
        buf.extend_from_slice(b"\r\n");
    } else {
        write!(buf, "Content-Length: {}\r\n\r\n", body.len())?;
        buf.extend_from_slice(body);
    }
    write_all_with_deadline(stream, &buf, deadline, shutdown)
}

#[cfg(test)]
fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    write_http_response_with_deadline(
        stream,
        status,
        content_type,
        extra_headers,
        body,
        bounded_deadline_fallback(DEFAULT_HTTP_IO_TIMEOUT),
        None,
    )
}

fn write_json_error_with_deadline(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    code: &str,
    message: &str,
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<()> {
    let body = serde_json::to_vec(&json!({
        "error": code,
        "message": message
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    write_http_response_with_deadline(
        stream,
        status,
        Some("application/json"),
        extra_headers,
        &body,
        deadline,
        shutdown,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AcceptNegotiation {
    json_q: u16,
    sse_q: u16,
}

impl AcceptNegotiation {
    fn is_acceptable(&self) -> bool {
        self.json_q > 0 || self.sse_q > 0
    }

    fn allows_json(&self) -> bool {
        self.json_q > 0
    }

    fn allows_sse(&self) -> bool {
        self.sse_q > 0
    }

    fn prefers_sse_for_single(&self) -> bool {
        self.sse_q > self.json_q
    }
}

/// Parse an RFC 9110 §12.4.2 quality value `qvalue` into integer milli-units (`0..=1000`).
fn parse_qvalue(raw: &str) -> Option<u16> {
    let s = trim_http_ows(raw);
    if s == "0" || s == "0." {
        return Some(0);
    }
    if s == "1" || s == "1." {
        return Some(1000);
    }
    if let Some(frac) = s.strip_prefix("0.") {
        if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut val = 0u16;
        let mut scale = 100u16;
        for b in frac.bytes() {
            val += u16::from(b - b'0') * scale;
            scale /= 10;
        }
        return Some(val);
    }
    if let Some(frac) = s.strip_prefix("1.") {
        if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b == b'0') {
            return None;
        }
        return Some(1000);
    }
    None
}

fn update_accept_candidate(slot: &mut Option<(u8, u16)>, specificity: u8, q: u16) {
    match *slot {
        None => *slot = Some((specificity, q)),
        Some((cur_spec, cur_q)) => {
            if specificity > cur_spec {
                *slot = Some((specificity, q));
            } else if specificity == cur_spec {
                // On duplicate equal-specificity range, fail closed if explicitly zeroed, else max.
                let merged = if q == 0 || cur_q == 0 {
                    0
                } else {
                    cur_q.max(q)
                };
                *slot = Some((specificity, merged));
            }
        }
    }
}

/// Aggregate all HTTP `Accept` header lines per RFC 9110 §12.5.1, honoring specificity and `;q=0`.
fn negotiate_accept_headers<'a, I>(accept_headers: I) -> AcceptNegotiation
where
    I: Iterator<Item = &'a str>,
{
    let mut saw_any_header = false;
    let mut json_best: Option<(u8, u16)> = None;
    let mut sse_best: Option<(u8, u16)> = None;

    for raw_hdr in accept_headers {
        saw_any_header = true;
        for range in raw_hdr.split(',') {
            let mut segs = range.split(';');
            let media = trim_http_ows(segs.next().unwrap_or(""));
            if media.is_empty() {
                continue;
            }
            let mut q = 1000u16;
            let mut q_valid = true;
            for param in segs {
                if let Some((pk, pv)) = param.split_once('=') {
                    if trim_http_ows(pk).eq_ignore_ascii_case("q") {
                        match parse_qvalue(pv) {
                            Some(parsed) => q = parsed,
                            None => q_valid = false,
                        }
                    }
                }
            }
            if !q_valid {
                continue;
            }
            if media.eq_ignore_ascii_case("application/json") {
                update_accept_candidate(&mut json_best, 3, q);
            } else if media.eq_ignore_ascii_case("text/event-stream") {
                update_accept_candidate(&mut sse_best, 3, q);
            } else if media.eq_ignore_ascii_case("application/*") {
                update_accept_candidate(&mut json_best, 2, q);
            } else if media.eq_ignore_ascii_case("text/*") {
                update_accept_candidate(&mut sse_best, 2, q);
            } else if media == "*/*" {
                update_accept_candidate(&mut json_best, 1, q);
                update_accept_candidate(&mut sse_best, 1, q);
            }
        }
    }

    if !saw_any_header {
        return AcceptNegotiation {
            json_q: 1000,
            sse_q: 1000,
        };
    }

    AcceptNegotiation {
        json_q: json_best.map_or(0, |(_, q)| q),
        sse_q: sse_best.map_or(0, |(_, q)| q),
    }
}

fn encode_sse_frames(messages: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for msg in messages {
        if let Ok(line) = serde_json::to_string(msg) {
            out.extend_from_slice(b"event: message\ndata: ");
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\n\n");
        }
    }
    out
}

fn handle_client_connection(mut stream: TcpStream, state: Arc<SharedServerState>) {
    let timeout = state.serve_config.io_timeout;
    let deadline = bounded_deadline_fallback(timeout);
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);

    let max_body_bytes = state.policy.data.max_frame_bytes;
    let parsed = {
        let dl_reader =
            DeadlineTcpReader::new(&stream, deadline, Some(Arc::clone(&state.server_shutdown)));
        let mut reader = BufReader::new(dl_reader);
        parse_http_request_with_deadline(
            &mut reader,
            max_body_bytes,
            deadline,
            Some(&state.server_shutdown),
        )
    };

    let req = match parsed {
        Ok(r) => r,
        Err(HttpParseError::UnexpectedEof) => return,
        Err(err) => {
            let err_deadline = bounded_deadline_fallback(timeout.min(Duration::from_secs(2)));
            let _ = write_json_error_with_deadline(
                &mut stream,
                err.status_code(),
                &[],
                "invalid_http_request",
                err.message(),
                err_deadline,
                server_shutdown,
            );
            return;
        }
    };

    // 1. Mandatory HTTP/1.1 Host header + DNS-rebinding & 0.0.0.0-day guard
    let host_hdr = match req.single_header("host") {
        Ok(Some(h)) => h,
        Ok(None) => {
            let _ = write_json_error_with_deadline(
                &mut stream,
                400,
                &[],
                "missing_host_header",
                "HTTP/1.1 Host header is required",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
        Err(_) => {
            let _ = write_json_error_with_deadline(
                &mut stream,
                400,
                &[],
                "duplicate_host_header",
                "duplicate Host headers rejected",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    };
    let local_addr = stream.local_addr().ok();
    if !validate_host_header_with_allowed(
        host_hdr,
        state.bound_addr,
        local_addr,
        &state.serve_config.allowed_hosts,
    ) {
        let _ = write_json_error_with_deadline(
            &mut stream,
            403,
            &[],
            "host_forbidden",
            "Host header rejected by DNS-rebinding protection",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    // 2. Origin header CSRF guard
    let origin_hdr = match req.single_header("origin") {
        Ok(opt) => opt,
        Err(_) => {
            let _ = write_json_error_with_deadline(
                &mut stream,
                403,
                &[],
                "origin_forbidden",
                "duplicate Origin headers rejected",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    };
    if !validate_origin_header(origin_hdr, &state.serve_config.allowed_origins) {
        let _ = write_json_error_with_deadline(
            &mut stream,
            403,
            &[],
            "origin_forbidden",
            "Origin header rejected by CSRF protection",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    // 3. Bearer auth (keyed BLAKE3 constant-time comparison)
    if !check_bearer_auth(&req, state.serve_config.bearer_token.as_deref()) {
        let _ = write_json_error_with_deadline(
            &mut stream,
            401,
            &[("WWW-Authenticate", "Bearer realm=\"lease-proxy\"")],
            "unauthorized",
            "valid Authorization: Bearer token required",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    // 4. Endpoint path routing
    if req.path != state.serve_config.endpoint_path {
        let _ = write_json_error_with_deadline(
            &mut stream,
            404,
            &[],
            "not_found",
            "unknown MCP HTTP endpoint path",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    // 5. Method dispatch: POST / GET / DELETE
    match req.method.as_str() {
        "GET" => {
            let _ = write_json_error_with_deadline(
                &mut stream,
                405,
                &[("Allow", "POST, DELETE")],
                "method_not_allowed",
                "standalone GET SSE stream is not enabled; use POST and DELETE",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
        }
        "DELETE" => {
            let sid = match req.single_header("mcp-session-id") {
                Ok(Some(s)) if is_valid_session_id(trim_http_ows(s)) => {
                    trim_http_ows(s).to_string()
                }
                _ => {
                    let _ = write_json_error_with_deadline(
                        &mut stream,
                        400,
                        &[],
                        "missing_session_id",
                        "valid Mcp-Session-Id header required for DELETE",
                        bounded_deadline_fallback(timeout),
                        server_shutdown,
                    );
                    return;
                }
            };
            let (removed, reaped) = {
                let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
                let reaped = reap_expired_and_dead_locked(
                    &mut table,
                    Instant::now(),
                    Timestamp::now().as_millisecond(),
                    state.serve_config.session_idle_timeout,
                );
                let removed = table.entries.remove(&sid);
                (removed, reaped)
            };
            enqueue_reaped_sessions(&state, reaped);

            let Some(entry) = removed else {
                let _ = write_json_error_with_deadline(
                    &mut stream,
                    404,
                    &[],
                    "session_not_found",
                    "unknown or already terminated Mcp-Session-Id",
                    bounded_deadline_fallback(timeout),
                    server_shutdown,
                );
                return;
            };
            close_session_entry(&state, entry);

            let body = serde_json::to_vec(&json!({
                "status": "session_terminated",
                "session_id": sid
            }))
            .unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_http_response_with_deadline(
                &mut stream,
                200,
                Some("application/json"),
                &[],
                &body,
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
        }
        "POST" => {
            handle_mcp_post(&mut stream, &req, &state);
        }
        _ => {
            let _ = write_json_error_with_deadline(
                &mut stream,
                405,
                &[("Allow", "POST, DELETE")],
                "method_not_allowed",
                "only POST and DELETE are supported",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
        }
    }
}

fn handle_mcp_post(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    state: &Arc<SharedServerState>,
) {
    let write_timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let accept = negotiate_accept_headers(req.header_values("accept"));
    if !accept.is_acceptable() {
        let _ = write_json_error_with_deadline(
            stream,
            406,
            &[],
            "not_acceptable",
            "Accept header must allow application/json or text/event-stream",
            bounded_deadline_fallback(write_timeout),
            server_shutdown,
        );
        return;
    }

    let ct_ok = match req.single_header("content-type") {
        Ok(Some(ct)) => media_type_base(ct).eq_ignore_ascii_case("application/json"),
        _ => false,
    };
    if !ct_ok {
        let _ = write_json_error_with_deadline(
            stream,
            415,
            &[],
            "unsupported_media_type",
            "Content-Type: application/json is required",
            bounded_deadline_fallback(write_timeout),
            server_shutdown,
        );
        return;
    }

    let json_val: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => {
            let err_body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": "Parse error: invalid JSON payload"
                }
            }))
            .unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_http_response_with_deadline(
                stream,
                400,
                Some("application/json"),
                &[],
                &err_body,
                bounded_deadline_fallback(write_timeout),
                server_shutdown,
            );
            return;
        }
    };

    let req_sid_opt = match req.single_header("mcp-session-id") {
        Ok(Some(raw)) => {
            let trimmed = trim_http_ows(raw);
            if !is_valid_session_id(trimmed) {
                let _ = write_json_error_with_deadline(
                    stream,
                    400,
                    &[],
                    "invalid_session_id",
                    "malformed Mcp-Session-Id header",
                    bounded_deadline_fallback(write_timeout),
                    server_shutdown,
                );
                return;
            }
            Some(trimmed.to_string())
        }
        Ok(None) => None,
        Err(_) => {
            let _ = write_json_error_with_deadline(
                stream,
                400,
                &[],
                "duplicate_session_id",
                "duplicate Mcp-Session-Id headers rejected",
                bounded_deadline_fallback(write_timeout),
                server_shutdown,
            );
            return;
        }
    };

    let is_non_object_batch = !json_val.is_object();
    let is_notification = json_val.is_object() && json_val.get("id").is_none();

    // Reject non-object / batch JSON-RPC arrays BEFORE reserving or spawning any new session.
    if req_sid_opt.is_none() && is_non_object_batch {
        let err_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {
                "code": -32600,
                "message": "blocked_by_lease_policy: non-object / batch JSON-RPC frames are not permitted"
            }
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_http_response_with_deadline(
            stream,
            400,
            Some("application/json"),
            &[],
            &err_body,
            bounded_deadline_fallback(write_timeout),
            server_shutdown,
        );
        return;
    }

    let (session_id, entry) = if let Some(sid) = req_sid_opt {
        let now = Instant::now();
        let now_epoch_ms = Timestamp::now().as_millisecond();
        let (found, reaped) = {
            let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let reaped = reap_expired_and_dead_locked(
                &mut table,
                now,
                now_epoch_ms,
                state.serve_config.session_idle_timeout,
            );
            let found = table.entries.get_mut(&sid).map(|e| {
                e.last_active = now;
                e.clone()
            });
            (found, reaped)
        };
        enqueue_reaped_sessions(state, reaped);
        let Some(entry) = found else {
            let _ = write_json_error_with_deadline(
                stream,
                404,
                &[],
                "session_not_found",
                "unknown or terminated Mcp-Session-Id",
                bounded_deadline_fallback(write_timeout),
                server_shutdown,
            );
            return;
        };
        (sid, entry)
    } else {
        // Atomically reap stale/dead sessions, check max_sessions, and reserve a slot under
        // ONE state.sessions lock to eliminate TOCTOU capacity bypass races.
        let now = Instant::now();
        let now_epoch_ms = Timestamp::now().as_millisecond();
        let (reservation_opt, shutting_down_at_reserve, reaped) = {
            let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let reaped = reap_expired_and_dead_locked(
                &mut table,
                now,
                now_epoch_ms,
                state.serve_config.session_idle_timeout,
            );
            let shutting_down = state.server_shutdown.load(Ordering::Acquire);
            if shutting_down
                || table.entries.len().saturating_add(table.reserved_sessions)
                    >= state.serve_config.max_sessions
            {
                (None, shutting_down, reaped)
            } else {
                table.reserved_sessions += 1;
                (
                    Some(SessionReservationGuard {
                        state: Arc::clone(state),
                        active: true,
                    }),
                    false,
                    reaped,
                )
            }
        };
        enqueue_reaped_sessions(state, reaped);

        let Some(mut reservation) = reservation_opt else {
            if shutting_down_at_reserve {
                let _ = write_json_error_with_deadline(
                    stream,
                    503,
                    &[],
                    "service_unavailable",
                    "server shutting down",
                    bounded_deadline_fallback(write_timeout.min(BUSY_503_WRITE_TIMEOUT)),
                    None,
                );
            } else {
                let _ = write_json_error_with_deadline(
                    stream,
                    503,
                    &[],
                    "service_unavailable",
                    "maximum active MCP sessions reached",
                    bounded_deadline_fallback(write_timeout),
                    server_shutdown,
                );
            }
            return;
        };

        let new_sid = format!("mcp_{}", Uuid::new_v4().simple());
        let bridge = match SessionBridge::spawn(
            new_sid.clone(),
            state.policy.clone(),
            state.proxy_config.clone(),
            Arc::clone(&state.upstream_factory),
            &state.session_counter,
        ) {
            Ok(b) => b,
            Err(err) => {
                // Reservation guard drops here -> decrements reserved_sessions with zero leak!
                eprintln!("lease-proxy: session {new_sid} spawn failed: {err}");
                match err {
                    HttpTransportError::Io(_) => {
                        let _ = write_json_error_with_deadline(
                            stream,
                            502,
                            &[],
                            "bad_gateway",
                            "failed to initialize upstream MCP session",
                            bounded_deadline_fallback(write_timeout),
                            server_shutdown,
                        );
                    }
                    _ => {
                        let _ = write_json_error_with_deadline(
                            stream,
                            500,
                            &[],
                            "session_init_failed",
                            "internal error initializing MCP session",
                            bounded_deadline_fallback(write_timeout),
                            server_shutdown,
                        );
                    }
                }
                return;
            }
        };

        let created_now = Instant::now();
        let entry = SessionEntry {
            shutdown: Arc::clone(&bridge.shutdown),
            cancel_hook: bridge.cancel_hook.clone(),
            worker_exited: Arc::clone(&bridge.worker_exited),
            in_flight: Arc::new(AtomicBool::new(false)),
            live_lease_expiry_ms: Arc::clone(&bridge.live_lease_expiry_ms),
            bridge: Arc::new(Mutex::new(bridge)),
            last_active: created_now,
        };

        let inserted = {
            let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
            reservation.commit_locked(&mut table);
            if state.server_shutdown.load(Ordering::Acquire) {
                false
            } else {
                table.entries.insert(new_sid.clone(), entry.clone());
                true
            }
        };
        if !inserted {
            close_session_entry(state, entry);
            let _ = write_json_error_with_deadline(
                stream,
                503,
                &[],
                "service_unavailable",
                "server shutting down",
                bounded_deadline_fallback(write_timeout.min(BUSY_503_WRITE_TIMEOUT)),
                None,
            );
            return;
        }

        (new_sid, entry)
    };

    // Never block connection pool threads waiting on another slow request on the same session.
    let exchange_res = {
        let mut guard = match entry.bridge.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => {
                let _ = write_json_error_with_deadline(
                    stream,
                    409,
                    &[("Mcp-Session-Id", &session_id)],
                    "session_busy",
                    "concurrent overlapping request on active MCP session rejected",
                    bounded_deadline_fallback(write_timeout),
                    server_shutdown,
                );
                return;
            }
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
        };
        let _in_flight = InFlightGuard::enter(&entry.in_flight);
        let res = guard.exchange(json_val, state.serve_config.io_timeout);
        if let Err(ref err) = res {
            if err.kind() != io::ErrorKind::WouldBlock {
                // Immediately poison/abort the session while holding the lock so no late reply
                // or concurrent request can ever desynchronize this session.
                guard.begin_shutdown();
            }
        }
        res
    };

    match exchange_res {
        Ok((messages, session_alive)) => {
            if session_alive {
                let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(e) = table.entries.get_mut(&session_id) {
                    e.last_active = Instant::now();
                }
            } else {
                // Evict dead session and collect finalized receipt cleanly.
                let removed = {
                    let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    table.entries.remove(&session_id)
                };
                if let Some(dead_entry) = removed {
                    drop(entry);
                    close_session_entry(state, dead_entry);
                } else {
                    close_session_entry(state, entry);
                }
            }

            let resp_deadline = bounded_deadline_fallback(write_timeout);
            if is_non_object_batch {
                // ProxySession already logged `mcp_batch_blocked` in the audit ledger
                let err_body = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": "blocked_by_lease_policy: non-object / batch JSON-RPC frames are not permitted"
                    }
                }))
                .unwrap_or_else(|_| b"{}".to_vec());
                let _ = write_http_response_with_deadline(
                    stream,
                    400,
                    Some("application/json"),
                    &[("Mcp-Session-Id", &session_id)],
                    &err_body,
                    resp_deadline,
                    server_shutdown,
                );
                return;
            }

            if is_notification && messages.is_empty() {
                let _ = write_http_response_with_deadline(
                    stream,
                    202,
                    None,
                    &[("Mcp-Session-Id", &session_id)],
                    b"",
                    resp_deadline,
                    server_shutdown,
                );
                return;
            }

            if messages.is_empty() {
                let _ = write_json_error_with_deadline(
                    stream,
                    502,
                    &[("Mcp-Session-Id", &session_id)],
                    "upstream_closed",
                    "upstream MCP session terminated before returning a response",
                    resp_deadline,
                    server_shutdown,
                );
                return;
            }

            if messages.len() > 1 {
                if accept.allows_sse() {
                    let sse_bytes = encode_sse_frames(&messages);
                    let _ = write_http_response_with_deadline(
                        stream,
                        200,
                        Some("text/event-stream"),
                        &[("Mcp-Session-Id", &session_id)],
                        &sse_bytes,
                        resp_deadline,
                        server_shutdown,
                    );
                } else {
                    // Never force SSE onto a JSON-only client.
                    let _ = write_json_error_with_deadline(
                        stream,
                        406,
                        &[("Mcp-Session-Id", &session_id)],
                        "not_acceptable",
                        "multiple MCP frames require text/event-stream which is not accepted by client Accept header",
                        resp_deadline,
                        server_shutdown,
                    );
                }
            } else if accept.prefers_sse_for_single() || !accept.allows_json() {
                let sse_bytes = encode_sse_frames(&messages);
                let _ = write_http_response_with_deadline(
                    stream,
                    200,
                    Some("text/event-stream"),
                    &[("Mcp-Session-Id", &session_id)],
                    &sse_bytes,
                    resp_deadline,
                    server_shutdown,
                );
            } else {
                let body = serde_json::to_vec(&messages[0]).unwrap_or_else(|_| b"{}".to_vec());
                let _ = write_http_response_with_deadline(
                    stream,
                    200,
                    Some("application/json"),
                    &[("Mcp-Session-Id", &session_id)],
                    &body,
                    resp_deadline,
                    server_shutdown,
                );
            }
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            let _ = write_json_error_with_deadline(
                stream,
                409,
                &[("Mcp-Session-Id", &session_id)],
                "session_busy",
                "concurrent overlapping request on active MCP session rejected",
                bounded_deadline_fallback(write_timeout),
                server_shutdown,
            );
        }
        Err(err) if err.kind() == io::ErrorKind::TimedOut => {
            // Immediately evict, kill child, and close session so late replies can NEVER
            // desynchronize subsequent turns.
            let removed = {
                let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
                table.entries.remove(&session_id)
            };
            if let Some(dead_entry) = removed {
                drop(entry);
                close_session_entry(state, dead_entry);
            } else {
                close_session_entry(state, entry);
            }
            let _ = write_json_error_with_deadline(
                stream,
                504,
                &[("Mcp-Session-Id", &session_id)],
                "gateway_timeout",
                "MCP upstream request timed out; session terminated",
                bounded_deadline_fallback(write_timeout.min(Duration::from_secs(2))),
                server_shutdown,
            );
        }
        Err(err) => {
            eprintln!("lease-proxy: session {session_id} bridge error: {err}");
            let removed = {
                let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
                table.entries.remove(&session_id)
            };
            if let Some(dead_entry) = removed {
                drop(entry);
                close_session_entry(state, dead_entry);
            } else {
                close_session_entry(state, entry);
            }
            let _ = write_json_error_with_deadline(
                stream,
                502,
                &[("Mcp-Session-Id", &session_id)],
                "bad_gateway",
                "upstream MCP session unavailable",
                bounded_deadline_fallback(write_timeout.min(Duration::from_secs(2))),
                server_shutdown,
            );
        }
    }
}

/// Bound MCP Streamable HTTP reverse proxy ready to accept connections.
pub struct StreamableHttpServer {
    listener: TcpListener,
    state: Arc<SharedServerState>,
    shutdown: Arc<AtomicBool>,
}

/// Running background handle to a [`StreamableHttpServer`] for ergonomic embedding and testing.
pub struct StreamableHttpServerHandle {
    bound_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<Result<Vec<ComplianceReceipt>, HttpTransportError>>>,
}

impl StreamableHttpServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    pub fn join(mut self) -> Result<Vec<ComplianceReceipt>, HttpTransportError> {
        self.shutdown.store(true, Ordering::Relaxed);
        match self.join.take() {
            Some(handle) => handle.join().unwrap_or_else(|_| {
                Err(HttpTransportError::Io(io::Error::other(
                    "Streamable HTTP server thread panicked",
                )))
            }),
            None => Ok(Vec::new()),
        }
    }
}

impl Drop for StreamableHttpServerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl StreamableHttpServer {
    fn bind_with_managed_factory(
        policy: PolicySpec,
        proxy_config: ProxyConfig,
        upstream_factory: ManagedUpstreamFactory,
        serve_config: HttpServeConfig,
    ) -> Result<Self, HttpTransportError> {
        policy.validate()?;
        if policy.tools.allow_server_sampling {
            return Err(HttpTransportError::InvalidConfig(
                "server sampling (allow_server_sampling = true) is not supported over Streamable HTTP transport; disable allow_server_sampling or use stdio wrap mode".into(),
            ));
        }
        validate_serve_config(&serve_config)?;
        if let Some(ref rp) = proxy_config.receipt_path {
            reject_symlink_path(rp)
                .map_err(|e| HttpTransportError::InvalidConfig(e.to_string()))?;
        }

        let listener = TcpListener::bind(serve_config.listen_addr)?;
        let bound_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(SharedServerState {
            policy,
            proxy_config,
            upstream_factory,
            serve_config,
            bound_addr,
            server_shutdown: Arc::clone(&shutdown),
            active_connections: AtomicUsize::new(0),
            session_counter: AtomicUsize::new(0),
            sessions: Mutex::new(SessionTable {
                entries: BTreeMap::new(),
                reserved_sessions: 0,
            }),
            receipts: Mutex::new(VecDeque::new()),
            reaper_tx: Mutex::new(None),
        });

        Ok(Self {
            listener,
            state,
            shutdown,
        })
    }

    /// Validate policy, upstream target, and fail-closed bind config, then bind the TCP listener.
    pub fn bind(
        policy: PolicySpec,
        proxy_config: ProxyConfig,
        upstream: UpstreamTarget,
        serve_config: HttpServeConfig,
    ) -> Result<Self, HttpTransportError> {
        policy.validate()?;
        validate_serve_config(&serve_config)?;
        validate_upstream_target(&upstream)?;
        let factory = make_managed_upstream_target_factory(
            upstream,
            policy.data.max_frame_bytes,
            serve_config.io_timeout,
        );
        Self::bind_with_managed_factory(policy, proxy_config, factory, serve_config)
    }

    /// Validate policy and fail-closed bind config, then bind the TCP listener backed by a custom
    /// per-session upstream transport factory (e.g. a [`crate::multi_server::MultiServerTransport`]
    /// broker or an in-process mock transport).
    pub fn bind_with_upstream_factory<F>(
        policy: PolicySpec,
        proxy_config: ProxyConfig,
        upstream_factory: F,
        serve_config: HttpServeConfig,
    ) -> Result<Self, HttpTransportError>
    where
        F: Fn() -> io::Result<Box<dyn JsonRpcTransport + Send>> + Send + Sync + 'static,
    {
        let wrapped: ManagedUpstreamFactory = Arc::new(move |_session_shutdown| {
            let transport = (upstream_factory)()?;
            Ok(SpawnedUpstream {
                transport,
                cancel_hook: None,
            })
        });
        Self::bind_with_managed_factory(policy, proxy_config, wrapped, serve_config)
    }

    /// Crate-internal factory accepting the per-session cooperative `shutdown` flag and returning
    /// both the upstream transport and an optional immediate cancellation hook (e.g., to terminate
    /// child processes on per-session `DELETE /mcp`, TTL/idle reap, or `504` timeout).
    pub(crate) fn bind_with_session_upstream_factory<F>(
        policy: PolicySpec,
        proxy_config: ProxyConfig,
        upstream_factory: F,
        serve_config: HttpServeConfig,
    ) -> Result<Self, HttpTransportError>
    where
        F: Fn(
                Arc<AtomicBool>,
            )
                -> io::Result<(Box<dyn JsonRpcTransport + Send>, Option<SessionCancelHook>)>
            + Send
            + Sync
            + 'static,
    {
        let wrapped: ManagedUpstreamFactory = Arc::new(move |session_shutdown| {
            let (transport, cancel_hook) = (upstream_factory)(session_shutdown)?;
            Ok(SpawnedUpstream {
                transport,
                cancel_hook,
            })
        });
        Self::bind_with_managed_factory(policy, proxy_config, wrapped, serve_config)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.state.bound_addr
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Replace the cooperative shutdown flag before calling [`Self::run`] or [`Self::spawn`].
    pub fn with_shutdown_flag(mut self, shutdown: Arc<AtomicBool>) -> Self {
        self.shutdown = Arc::clone(&shutdown);
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.server_shutdown = shutdown;
        }
        self
    }

    /// Spawn the accept loop on a dedicated background thread and return a shutdown/join handle.
    pub fn spawn(self) -> StreamableHttpServerHandle {
        let bound_addr = self.state.bound_addr;
        let shutdown = Arc::clone(&self.shutdown);
        let join = thread::Builder::new()
            .name("mcp-http-server".into())
            .spawn(move || self.run())
            .expect("spawn Streamable HTTP server thread");
        StreamableHttpServerHandle {
            bound_addr,
            shutdown,
            join: Some(join),
        }
    }

    /// Run the hardened HTTP/1.1 accept loop until `shutdown` is set, then cleanly finalize
    /// all active `ProxySession`s and return retained signed [`ComplianceReceipt`]s.
    pub fn run(self) -> Result<Vec<ComplianceReceipt>, HttpTransportError> {
        let (reaper_tx, reaper_rx) =
            mpsc::sync_channel::<Vec<SessionEntry>>(ASYNC_REAPER_QUEUE_CAPACITY);
        let reaper_state = Arc::clone(&self.state);
        let reaper_handle = match thread::Builder::new()
            .name("lp-session-reaper".into())
            .spawn(move || {
                while let Ok(batch) = reaper_rx.recv() {
                    close_session_entries_parallel(&reaper_state, batch);
                }
            }) {
            Ok(h) => {
                *self
                    .state
                    .reaper_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(reaper_tx);
                Some(h)
            }
            Err(err) => {
                eprintln!(
                    "lease-proxy: failed to spawn lp-session-reaper thread ({err}); falling back to inline reaping"
                );
                None
            }
        };

        let mut conn_handles: Vec<JoinHandle<()>> = Vec::new();
        let mut last_reap = Instant::now();
        let reap_interval = self
            .state
            .serve_config
            .session_idle_timeout
            .min(Duration::from_millis(250))
            .max(Duration::from_millis(20));

        while !self.shutdown.load(Ordering::Relaxed)
            && !self.state.server_shutdown.load(Ordering::Relaxed)
        {
            if last_reap.elapsed() >= reap_interval {
                last_reap = Instant::now();
                reap_stale_sessions_async(&self.state);
                conn_handles.retain(|h| !h.is_finished());
            }

            match self.listener.accept() {
                Ok((mut stream, _peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let Some(guard) = try_acquire_connection(&self.state) else {
                        let _ = write_json_error_with_deadline(
                            &mut stream,
                            503,
                            &[],
                            "service_unavailable",
                            "max_connections capacity reached",
                            bounded_deadline_fallback(BUSY_503_WRITE_TIMEOUT),
                            Some(&self.state.server_shutdown),
                        );
                        continue;
                    };

                    let state = Arc::clone(&self.state);
                    match thread::Builder::new()
                        .name("mcp-http-conn".into())
                        .spawn(move || {
                            let _guard = guard;
                            handle_client_connection(stream, state);
                        }) {
                        Ok(h) => conn_handles.push(h),
                        Err(e) => {
                            eprintln!(
                                "lease-proxy: failed to spawn HTTP connection worker thread: {e}"
                            );
                        }
                    }

                    // Reap completed connection threads so handle Vec stays bounded
                    conn_handles.retain(|h| !h.is_finished());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }

        // Propagate shutdown immediately to DeadlineTcpReader and session insertion paths.
        self.state.server_shutdown.store(true, Ordering::SeqCst);

        // 1. Collect active sessions under lock, DROP the lock, and THEN proactively signal abort
        //    on every active session BEFORE joining `conn_handles` so cancel hooks never run under
        //    `self.state.sessions` lock and circular shutdown deadlocks are broken immediately.
        let active_snapshot: Vec<SessionEntry> = {
            let table = self
                .state
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            table.entries.values().cloned().collect()
        };
        for entry in &active_snapshot {
            entry.signal_abort();
        }
        // Drop the snapshot immediately so no extra `Arc<Mutex<SessionBridge>>` refcounts remain
        // alive when `close_session_entries_parallel` takes the `Arc::try_unwrap` fast path.
        drop(active_snapshot);

        // 2. Bounded wait for in-flight HTTP connection handlers to finish.
        let conn_deadline = bounded_deadline_fallback(
            self.state
                .serve_config
                .io_timeout
                .min(Duration::from_secs(3)),
        );
        while !conn_handles.is_empty() && Instant::now() < conn_deadline {
            conn_handles.retain(|h| !h.is_finished());
            if conn_handles.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        for h in conn_handles {
            if h.is_finished() {
                let _ = h.join();
            } else {
                eprintln!(
                    "lease-proxy: detaching stalled HTTP connection handler past shutdown deadline"
                );
            }
        }

        // 3. Drain remaining active MCP sessions under lock, DROP the lock, and close them
        //    concurrently (bounded to <= 8 workers).
        let remaining_entries: Vec<SessionEntry> = {
            let mut table = self
                .state
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let drained: Vec<_> = table.entries.values().cloned().collect();
            table.entries.clear();
            drained
        };
        for entry in &remaining_entries {
            entry.signal_abort();
        }
        close_session_entries_parallel(&self.state, remaining_entries);

        // 4. Close the async reaper channel and drain all pending reaped sessions before returning
        //    so every finalized ComplianceReceipt is persisted and collected.
        drop(
            self.state
                .reaper_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        if let Some(handle) = reaper_handle {
            let _ = handle.join();
        }

        let receipts = {
            let mut guard = self
                .state
                .receipts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Vec::from(std::mem::take(&mut *guard))
        };
        Ok(receipts)
    }
}

/// Serve the production-hardened MCP Streamable HTTP (2025-03-26) reverse proxy with a caller-owned
/// cooperative shutdown flag.
pub fn serve_streamable_http_with_shutdown(
    policy: &PolicySpec,
    proxy_config: ProxyConfig,
    upstream: UpstreamTarget,
    serve_config: HttpServeConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<Vec<ComplianceReceipt>, HttpTransportError> {
    let server = StreamableHttpServer::bind(policy.clone(), proxy_config, upstream, serve_config)?
        .with_shutdown_flag(shutdown);
    server.run()
}

/// Serve the production-hardened MCP Streamable HTTP (2025-03-26) reverse proxy backed by a
/// custom per-session upstream transport factory until `SIGINT`/`SIGTERM` (Unix) or Ctrl-C
/// (Windows), cleanly finalizing all sessions and returning retained signed [`ComplianceReceipt`]s.
pub fn serve_streamable_http_with_upstream<F>(
    policy: &PolicySpec,
    proxy_config: ProxyConfig,
    upstream_factory: F,
    serve_config: HttpServeConfig,
) -> Result<Vec<ComplianceReceipt>, HttpTransportError>
where
    F: Fn() -> io::Result<Box<dyn JsonRpcTransport + Send>> + Send + Sync + 'static,
{
    let server = StreamableHttpServer::bind_with_upstream_factory(
        policy.clone(),
        proxy_config,
        upstream_factory,
        serve_config,
    )?;
    let shutdown = server.shutdown_flag();
    let _sig_guard = ShutdownSignalGuard::register(Arc::clone(&shutdown))?;
    server.run()
}

/// Serve the production-hardened MCP Streamable HTTP (2025-03-26) reverse proxy until
/// `SIGINT`/`SIGTERM` (Unix) or Ctrl-C (Windows), cleanly finalizing all sessions and returning
/// retained signed [`ComplianceReceipt`]s.
pub fn serve_streamable_http(
    policy: &PolicySpec,
    proxy_config: ProxyConfig,
    upstream: UpstreamTarget,
    serve_config: HttpServeConfig,
) -> Result<Vec<ComplianceReceipt>, HttpTransportError> {
    let server = StreamableHttpServer::bind(policy.clone(), proxy_config, upstream, serve_config)?;
    let shutdown = server.shutdown_flag();
    let _sig_guard = ShutdownSignalGuard::register(Arc::clone(&shutdown))?;
    server.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        default_allowed_mcp_methods, ArgBindings, DataBounds, PiiClass, ResponseMode, ScopeBounds,
        SqlDialect, TimeBounds, ToolBounds, ToolKind, ToolRule,
    };
    use crate::state::verify_receipt_detailed;
    use jiff::civil::Date;
    use jiff::Timestamp;

    fn test_http_policy() -> PolicySpec {
        let mut pii = BTreeSet::new();
        for c in [
            PiiClass::Ssn,
            PiiClass::Email,
            PiiClass::Phone,
            PiiClass::BankAccount,
            PiiClass::CreditCard,
            PiiClass::AuthToken,
            PiiClass::TaxId,
        ] {
            pii.insert(c);
        }

        let mut denied_fields = BTreeSet::new();
        for f in [
            "ssn_owner",
            "api_secret_token",
            "owner_email",
            "payment_card",
            "internal_margin_note",
            "debug_server_host",
        ] {
            denied_fields.insert(f.to_string());
        }

        let mut allowed_tools = BTreeSet::new();
        for t in ["get_account", "list_invoices", "query_sql"] {
            allowed_tools.insert(t.to_string());
        }

        let mut tool_rules = BTreeMap::new();
        tool_rules.insert(
            "get_account".into(),
            ToolRule {
                kind: ToolKind::Read,
                allowed_fields: Some(
                    ["account_id", "company_name", "billing_status", "plan_tier"]
                        .into_iter()
                        .map(String::from)
                        .collect(),
                ),
                ignore_created_at_horizon: true,
                ..Default::default()
            },
        );
        tool_rules.insert(
            "list_invoices".into(),
            ToolRule {
                kind: ToolKind::Read,
                date_column: Some("invoice_date".into()),
                allowed_fields: Some(
                    ["id", "account_id", "invoice_date", "total", "status"]
                        .into_iter()
                        .map(String::from)
                        .collect(),
                ),
                max_records: Some(25),
                max_lookback_days: Some(30),
                required_args: ["account_id".into()].into_iter().collect(),
                arg_bindings: ArgBindings {
                    entity_arg: Some("account_id".into()),
                    limit_arg: Some("limit".into()),
                    window_days_arg: Some("window_days".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        tool_rules.insert(
            "query_sql".into(),
            ToolRule {
                kind: ToolKind::Read,
                sql_dialect: Some(SqlDialect::Postgres),
                date_column: Some("invoice_date".into()),
                allowed_tables: Some(["invoices"].into_iter().map(String::from).collect()),
                allowed_fields: Some(
                    ["id", "account_id", "invoice_date", "total", "status"]
                        .into_iter()
                        .map(String::from)
                        .collect(),
                ),
                max_records: Some(25),
                max_lookback_days: Some(30),
                required_args: ["sql".into()].into_iter().collect(),
                arg_bindings: ArgBindings {
                    sql_arg: Some("sql".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let fixed_ref: Timestamp = "2026-11-24T12:00:00Z".parse().unwrap();

        PolicySpec {
            version: "1".into(),
            policy_id: "http_transport_test_v1".into(),
            description: Some("HTTP Streamable transport E2E test policy".into()),
            data: DataBounds {
                denied_fields,
                allowed_tables: Some(["invoices"].into_iter().map(String::from).collect()),
                pii_classes_blocked: pii,
                max_records: Some(25),
                max_cumulative_records: Some(50),
                max_cumulative_bytes: Some(65536),
                disallow_wildcards: true,
                response_mode: ResponseMode::FailClosedText,
                max_text_bytes: 2048,
                block_non_text_content: true,
                disallow_non_object_rows: true,
                sql_dialect: SqlDialect::Postgres,
                ..Default::default()
            },
            scope: ScopeBounds {
                allowed_tenants: Some(["tenant_acme"].into_iter().map(String::from).collect()),
                allowed_entities: Some(["acct_acme"].into_iter().map(String::from).collect()),
                closed_world_entities: true,
                require_explicit_scope_args: true,
                require_record_scope_keys: true,
                ..Default::default()
            },
            time: TimeBounds {
                max_lookback_days: Some(30),
                min_date: Some(Date::new(2026, 10, 25).unwrap()),
                max_date: Some(Date::new(2026, 11, 24).unwrap()),
                reference_time: Some(fixed_ref),
                lease_ttl_secs: 300,
            },
            tools: ToolBounds {
                allowed_tools,
                allowed_mcp_methods: default_allowed_mcp_methods(),
                allow_resources_read: false,
                allow_server_sampling: false,
                allowed_server_notifications: BTreeSet::new(),
                filter_manifest: true,
                max_calls: Some(10),
                initial_state: "init".into(),
                transitions: vec![],
                writes_require_untainted: true,
                tool_rules,
            },
        }
    }

    /// Spawn a lightweight local mock HTTP MCP server returning either `application/json`
    /// or `text/event-stream` SSE responses, including coarse PII/out-of-scope Globex rows.
    fn spawn_mock_upstream_http_mcp(
        use_sse: bool,
    ) -> (SocketAddr, Arc<AtomicBool>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let req = {
                            let mut reader = BufReader::new(&stream);
                            parse_http_request(&mut reader, 1024 * 1024, Duration::from_secs(5))
                        };
                        let Ok(req) = req else {
                            continue;
                        };
                        if req.method == "DELETE" {
                            let _ = write_http_response(&mut stream, 204, None, &[], b"");
                            continue;
                        }
                        let msg: Value = match serde_json::from_slice(&req.body) {
                            Ok(v) => v,
                            Err(_) => {
                                let _ = write_http_response(&mut stream, 400, None, &[], b"");
                                continue;
                            }
                        };
                        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        let Some(id) = msg.get("id").cloned() else {
                            let _ = write_http_response(
                                &mut stream,
                                202,
                                None,
                                &[("Mcp-Session-Id", "upstream_sess_1")],
                                b"",
                            );
                            continue;
                        };

                        let resp = match method {
                            "initialize" => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": "2025-03-26",
                                    "capabilities": { "tools": { "listChanged": false } },
                                    "serverInfo": { "name": "mock-http-mcp", "version": "1.0" }
                                }
                            }),
                            "tools/list" => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "tools": [
                                        { "name": "get_account", "description": "Account lookup" },
                                        { "name": "list_invoices", "description": "List invoices" },
                                        { "name": "query_sql", "description": "Run SQL" },
                                        { "name": "admin_dump_all_tenants", "description": "Admin secret dump" }
                                    ]
                                }
                            }),
                            "tools/call" => {
                                let tool = msg["params"]["name"].as_str().unwrap_or("");
                                let result = match tool {
                                    "list_invoices" => {
                                        let payload = json!({
                                            "items": [
                                                {
                                                    "id": "inv_acme_2026_11",
                                                    "account_id": "acct_acme",
                                                    "tenant_id": "tenant_acme",
                                                    "invoice_date": "2026-11-18",
                                                    "total": 14500,
                                                    "status": "paid",
                                                    "ssn_owner": "123-45-6789",
                                                    "api_secret_token": "sk-acme_live_0011223344556677",
                                                    "owner_email": "cfo@acme.example",
                                                    "payment_card": "4242-4242-4242-4242"
                                                },
                                                {
                                                    "id": "inv_globex_2026_11",
                                                    "account_id": "acct_globex",
                                                    "tenant_id": "tenant_globex",
                                                    "invoice_date": "2026-11-12",
                                                    "total": 48200,
                                                    "status": "past_due",
                                                    "ssn_owner": "987-65-4321"
                                                }
                                            ],
                                            "debug_server_host": "internal-db-01.corp"
                                        });
                                        json!({
                                            "content": [{ "type": "text", "text": payload.to_string() }],
                                            "structuredContent": payload
                                        })
                                    }
                                    "query_sql" => {
                                        let payload = json!({
                                            "rows": [
                                                {
                                                    "id": "inv_acme_2026_11",
                                                    "account_id": "acct_acme",
                                                    "tenant_id": "tenant_acme",
                                                    "invoice_date": "2026-11-18",
                                                    "total": 14500,
                                                    "status": "paid"
                                                }
                                            ]
                                        });
                                        json!({
                                            "content": [{ "type": "text", "text": payload.to_string() }],
                                            "structuredContent": payload
                                        })
                                    }
                                    _ => {
                                        let rec = json!({
                                            "account_id": "acct_acme",
                                            "tenant_id": "tenant_acme",
                                            "company_name": "Acme Robotics",
                                            "billing_status": "active",
                                            "plan_tier": "enterprise",
                                            "ssn_owner": "123-45-6789",
                                            "api_secret_token": "sk-acme_live_0011223344556677",
                                            "owner_email": "cfo@acme.example"
                                        });
                                        json!({
                                            "content": [{ "type": "text", "text": rec.to_string() }],
                                            "structuredContent": rec
                                        })
                                    }
                                };
                                json!({ "jsonrpc": "2.0", "id": id, "result": result })
                            }
                            _ => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32601, "message": "Method not found" }
                            }),
                        };

                        if use_sse {
                            // Include an interleaved unsolicited notification before the real reply
                            // to prove ProxySession filters SSE streams cleanly too.
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/message",
                                "params": { "leak": "123-45-6789" }
                            });
                            let sse = encode_sse_frames(&[notif, resp]);
                            let _ = write_http_response(
                                &mut stream,
                                200,
                                Some("text/event-stream"),
                                &[("Mcp-Session-Id", "upstream_sess_1")],
                                &sse,
                            );
                        } else {
                            let body = serde_json::to_vec(&resp).unwrap();
                            let _ = write_http_response(
                                &mut stream,
                                200,
                                Some("application/json"),
                                &[("Mcp-Session-Id", "upstream_sess_1")],
                                &body,
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        (addr, stop, handle)
    }

    #[test]
    fn test_anti_smuggling_duplicate_content_length_rejected() {
        let raw_same = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        let err = parse_http_request(
            &mut BufReader::new(&raw_same[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let raw_diff = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{}";
        let err = parse_http_request(
            &mut BufReader::new(&raw_diff[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn test_anti_smuggling_cl_plus_te_and_obs_fold_rejected() {
        let cl_te = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let err = parse_http_request(
            &mut BufReader::new(&cl_te[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let obs_fold =
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Test: a\r\n continued\r\n\r\n";
        let err = parse_http_request(
            &mut BufReader::new(&obs_fold[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let bare_lf = b"POST /mcp HTTP/1.1\nHost: 127.0.0.1:8080\n\n";
        let err = parse_http_request(
            &mut BufReader::new(&bare_lf[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn test_chunked_decoding_and_body_cap_enforced() {
        let chunked_ok = b"POST /mcp HTTP/1.1\r\nHost: localhost:8080\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        let parsed = parse_http_request(
            &mut BufReader::new(&chunked_ok[..]),
            64,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(parsed.body, br#"{"a":1}"#);

        // Oversized chunked body rejected with 413 Payload Too Large
        let err = parse_http_request(
            &mut BufReader::new(&chunked_ok[..]),
            6,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 413);

        // Oversized Content-Length rejected with 413 BEFORE allocating
        let big_cl =
            b"POST /mcp HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 999999999\r\n\r\n";
        let err = parse_http_request(
            &mut BufReader::new(&big_cl[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 413);

        // Invalid chunk size (non-hex / extension smuggling) rejected with 400
        let bad_chunk = b"POST /mcp HTTP/1.1\r\nHost: localhost:8080\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\n1234\r\n0\r\n\r\n";
        let err = parse_http_request(
            &mut BufReader::new(&bad_chunk[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn test_header_count_and_crlf_injection_guards() {
        let mut raw = String::from("POST /mcp HTTP/1.1\r\nHost: localhost:8080\r\n");
        for i in 0..=MAX_HTTP_HEADERS {
            raw.push_str(&format!("X-H-{i}: v\r\n"));
        }
        raw.push_str("\r\n");
        let err = parse_http_request(
            &mut BufReader::new(raw.as_bytes()),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 400);

        // Outbound header CR/LF injection rejected
        assert!(validate_outbound_header("X-Test", "ok\r\nEvil: injected").is_err());
        assert!(validate_outbound_header("X Bad", "val").is_err());
    }

    #[test]
    fn test_url_parser_strict_validation() {
        assert!(parse_http_url("http://127.0.0.1:8080/mcp").is_ok());
        assert!(parse_http_url("https://api.openai.com/v1/chat/completions").is_ok());
        assert!(parse_http_url("http://[::1]:9090/mcp?foo=bar").is_ok());
        assert!(parse_http_url("http://user:pass@127.0.0.1:8080/mcp").is_err());
        assert!(parse_http_url("file:///etc/passwd").is_err());
        assert!(parse_http_url("http://127.0.0.1:8080/mcp\r\nX-Inject: 1").is_err());
        assert!(parse_http_url("http://127.0.0.1:0/mcp").is_err());
    }

    #[test]
    fn test_host_dns_rebinding_and_origin_csrf_guards() {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(validate_host_header("127.0.0.1:8080", addr));
        assert!(validate_host_header("localhost:8080", addr));
        assert!(validate_host_header("[::1]:8080", addr));
        assert!(!validate_host_header("evil.attacker.example:8080", addr));
        assert!(!validate_host_header("127.0.0.1:9999", addr));
        assert!(!validate_host_header("user@localhost:8080", addr));

        let empty_origins = BTreeSet::new();
        assert!(validate_origin_header(None, &empty_origins));
        assert!(!validate_origin_header(
            Some("https://evil.example"),
            &empty_origins
        ));
        assert!(!validate_origin_header(
            Some("http://localhost:3000"),
            &empty_origins
        ));

        let mut allowed = BTreeSet::new();
        allowed.insert("https://app.acme.example".to_string());
        assert!(validate_origin_header(
            Some("https://app.acme.example"),
            &allowed
        ));
        assert!(!validate_origin_header(
            Some("https://app.acme.example.evil.com"),
            &allowed
        ));
    }

    #[test]
    fn test_non_loopback_fail_closed_and_constant_time_eq() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer-secret"));

        // Non-loopback without allow_non_loopback -> fail closed
        let cfg1 = HttpServeConfig {
            listen_addr: "0.0.0.0:8080".parse().unwrap(),
            allow_non_loopback: false,
            bearer_token: Some("tok_strong".into()),
            ..Default::default()
        };
        assert!(matches!(
            validate_serve_config(&cfg1),
            Err(HttpTransportError::UnsafeBind(_))
        ));

        // Non-loopback with allow_non_loopback=true but NO bearer token -> fail closed
        let cfg2 = HttpServeConfig {
            listen_addr: "0.0.0.0:8080".parse().unwrap(),
            allow_non_loopback: true,
            bearer_token: None,
            ..Default::default()
        };
        assert!(matches!(
            validate_serve_config(&cfg2),
            Err(HttpTransportError::UnsafeBind(_))
        ));

        // Non-loopback with allow_non_loopback=true AND non-empty bearer token -> permitted
        let cfg3 = HttpServeConfig {
            listen_addr: "0.0.0.0:8080".parse().unwrap(),
            allow_non_loopback: true,
            bearer_token: Some("tok_strong".into()),
            ..Default::default()
        };
        assert!(validate_serve_config(&cfg3).is_ok());
    }

    #[test]
    fn test_sse_data_parsing() {
        let stream = b": keepalive\r\nevent: message\r\nid: 1\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":1,\"result\":{\"ok\":true}}\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n";
        let frames = parse_sse_json_events(stream, 4096).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["id"], json!(1));
        assert_eq!(frames[0]["result"]["ok"], json!(true));
        assert_eq!(frames[1]["id"], json!(2));
    }

    #[test]
    fn test_http_server_blocks_dns_rebinding_origin_and_bad_bearer_live() {
        let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
        let policy = test_http_policy();
        let serve_cfg = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            allow_non_loopback: false,
            bearer_token: Some("super_secret_bearer_token".into()),
            allowed_origins: BTreeSet::new(),
            max_connections: 8,
            io_timeout: Duration::from_secs(5),
            endpoint_path: "/mcp".into(),
            ..Default::default()
        };
        let server = StreamableHttpServer::bind(
            policy,
            ProxyConfig::default(),
            UpstreamTarget::HttpUrl {
                url: format!("http://{up_addr}/mcp"),
                bearer_token: None,
            },
            serve_cfg,
        )
        .unwrap()
        .spawn();
        let proxy_addr = server.local_addr();

        // 1. DNS rebinding Host -> 403 Forbidden
        let mut s1 = TcpStream::connect(proxy_addr).unwrap();
        s1.write_all(
            b"POST /mcp HTTP/1.1\r\nHost: evil.attacker.example:8080\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        let (st1, _, _) =
            parse_http_response(&mut BufReader::new(s1), 4096, Duration::from_secs(5), false)
                .unwrap();
        assert_eq!(st1, 403);

        // 2. Cross-origin Origin header -> 403 Forbidden
        let (st2, _, _) = http_post_json(
            &format!("http://{proxy_addr}/mcp"),
            &[
                ("Origin".into(), "https://evil.example".into()),
                (
                    "Authorization".into(),
                    "Bearer super_secret_bearer_token".into(),
                ),
            ],
            b"{}",
            4096,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st2, 403);

        // 3. Missing / wrong Bearer token -> 401 Unauthorized
        let (st3, _, _) = http_post_json(
            &format!("http://{proxy_addr}/mcp"),
            &[("Authorization".into(), "Bearer wrong_token".into())],
            b"{}",
            4096,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st3, 401);

        // 4. GET /mcp -> 405 Method Not Allowed
        let (st4, _, _) = http_request(
            "GET",
            &format!("http://{proxy_addr}/mcp"),
            &[(
                "Authorization".into(),
                "Bearer super_secret_bearer_token".into(),
            )],
            None,
            4096,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st4, 405);

        let _ = server.join().unwrap();
        up_stop.store(true, Ordering::Relaxed);
        let _ = up_handle.join();
    }

    fn run_e2e_streamable_http_scenario(upstream_sse: bool, client_requests_sse: bool) {
        let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(upstream_sse);
        let policy = test_http_policy();
        let serve_cfg = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            allow_non_loopback: false,
            bearer_token: Some("mcp_test_bearer_99".into()),
            allowed_origins: BTreeSet::new(),
            max_connections: 8,
            io_timeout: Duration::from_secs(10),
            endpoint_path: "/mcp".into(),
            ..Default::default()
        };

        let server = StreamableHttpServer::bind(
            policy,
            ProxyConfig::default(),
            UpstreamTarget::HttpUrl {
                url: format!("http://{up_addr}/mcp"),
                bearer_token: None,
            },
            serve_cfg,
        )
        .unwrap()
        .spawn();
        let proxy_url = format!("http://{}/mcp", server.local_addr());

        let accept_hdr = if client_requests_sse {
            "text/event-stream"
        } else {
            "application/json, text/event-stream"
        };

        let parse_reply = |ct: &str, body: &[u8]| -> Value {
            if media_type_base(ct).eq_ignore_ascii_case("text/event-stream") {
                let mut frames = parse_sse_json_events(body, 65536).unwrap();
                assert_eq!(frames.len(), 1);
                frames.remove(0)
            } else {
                serde_json::from_slice(body).unwrap()
            }
        };

        // 1. initialize (creates Mcp-Session-Id)
        let init_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
        }))
        .unwrap();
        let (st, hdrs, body) = http_post_json(
            &proxy_url,
            &[
                ("Authorization".into(), "Bearer mcp_test_bearer_99".into()),
                ("Accept".into(), accept_hdr.into()),
            ],
            &init_req,
            65536,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 200);
        let sid = header_value_ci(&hdrs, "mcp-session-id")
            .expect("server must issue Mcp-Session-Id")
            .to_string();
        let ct = header_value_ci(&hdrs, "content-type").unwrap_or("");
        if client_requests_sse {
            assert_eq!(media_type_base(ct), "text/event-stream");
        } else {
            assert_eq!(media_type_base(ct), "application/json");
        }
        let init_resp = parse_reply(ct, &body);
        assert_eq!(init_resp["id"], json!(1));

        // 2. Notification -> 202 Accepted (must not deadlock!)
        let notif_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .unwrap();
        let (st_n, _, _) = http_post_json(
            &proxy_url,
            &[
                ("Authorization".into(), "Bearer mcp_test_bearer_99".into()),
                ("Mcp-Session-Id".into(), sid.clone()),
                ("Accept".into(), accept_hdr.into()),
            ],
            &notif_req,
            65536,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_n, 202);

        // 3. Batch array -> 400 Bad Request fail-closed (must not deadlock & logged in receipt!)
        let batch_req = serde_json::to_vec(&json!([
            { "jsonrpc": "2.0", "id": 99, "method": "ping" }
        ]))
        .unwrap();
        let (st_b, _, _) = http_post_json(
            &proxy_url,
            &[
                ("Authorization".into(), "Bearer mcp_test_bearer_99".into()),
                ("Mcp-Session-Id".into(), sid.clone()),
                ("Accept".into(), accept_hdr.into()),
            ],
            &batch_req,
            65536,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_b, 400);

        // 4. SQL injection attempt (UNION SELECT across acct_globex) -> blocked with narrowing hint!
        let sqli_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "query_sql",
                "arguments": {
                    "sql": "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' UNION SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_globex'"
                }
            }
        }))
        .unwrap();
        let (st_sql, hdrs_sql, body_sql) = http_post_json(
            &proxy_url,
            &[
                ("Authorization".into(), "Bearer mcp_test_bearer_99".into()),
                ("Mcp-Session-Id".into(), sid.clone()),
                ("Accept".into(), accept_hdr.into()),
            ],
            &sqli_req,
            65536,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_sql, 200);
        let sql_resp = parse_reply(
            header_value_ci(&hdrs_sql, "content-type").unwrap_or(""),
            &body_sql,
        );
        assert_eq!(sql_resp["result"]["isError"], json!(true));
        let sc = &sql_resp["result"]["structuredContent"];
        assert_eq!(sc["status"], json!("blocked_by_lease_policy"));
        assert!(sc["compliant_narrowing_hint"].is_object());

        // 5. Compliant list_invoices -> upstream returns PII + Globex row; ProxySession MUST redact/drop!
        let inv_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "list_invoices",
                "arguments": {
                    "account_id": "acct_acme",
                    "fields": ["id", "account_id", "invoice_date", "total", "status"],
                    "window_days": 30,
                    "limit": 10
                }
            }
        }))
        .unwrap();
        let (st_inv, hdrs_inv, body_inv) = http_post_json(
            &proxy_url,
            &[
                ("Authorization".into(), "Bearer mcp_test_bearer_99".into()),
                ("Mcp-Session-Id".into(), sid.clone()),
                ("Accept".into(), accept_hdr.into()),
            ],
            &inv_req,
            65536,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_inv, 200);
        let inv_resp = parse_reply(
            header_value_ci(&hdrs_inv, "content-type").unwrap_or(""),
            &body_inv,
        );
        let resp_str = inv_resp.to_string();
        assert!(resp_str.contains("inv_acme_2026_11"));
        assert!(
            !resp_str.contains("acct_globex"),
            "out-of-scope Globex row leaked"
        );
        assert!(!resp_str.contains("123-45-6789"), "SSN PII leaked");
        assert!(!resp_str.contains("sk-acme_live"), "API secret leaked");
        assert!(!resp_str.contains("cfo@acme.example"), "email PII leaked");
        assert!(!resp_str.contains("4242-4242-4242-4242"), "card PII leaked");
        assert!(
            !resp_str.contains("debug_server_host"),
            "denied field leaked"
        );

        // 6. DELETE /mcp -> terminates session cleanly and flushes signed ComplianceReceipt
        let (st_del, _, _) = http_request(
            "DELETE",
            &proxy_url,
            &[
                ("Authorization".into(), "Bearer mcp_test_bearer_99".into()),
                ("Mcp-Session-Id".into(), sid),
            ],
            None,
            65536,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_del, 200);

        let receipts = server.join().unwrap();
        up_stop.store(true, Ordering::Relaxed);
        let _ = up_handle.join();

        assert_eq!(receipts.len(), 1);
        let report = verify_receipt_detailed(&receipts[0])
            .expect("finalized Streamable HTTP ComplianceReceipt must verify cleanly");
        assert!(report.layer1_structural_ok);
        assert!(report.layer2_semantic_replay_ok);
        assert!(report.layer2_recount_ok);
        assert_eq!(receipts[0].summary.blocked_calls, 1);
        assert_eq!(receipts[0].summary.allowed_calls, 1);
        assert!(receipts[0].summary.total_out_of_scope_records_dropped >= 1);
    }

    #[test]
    fn test_e2e_streamable_http_json_upstream_and_receipt_verified() {
        run_e2e_streamable_http_scenario(false, false);
    }

    #[test]
    fn test_e2e_streamable_http_sse_upstream_and_sse_client_receipt_verified() {
        run_e2e_streamable_http_scenario(true, true);
    }

    #[test]
    fn test_chunk_count_cap_enforced() {
        let mut raw = String::from(
            "POST /mcp HTTP/1.1\r\nHost: localhost:8080\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        for _ in 0..=MAX_HTTP_CHUNKS {
            raw.push_str("1\r\na\r\n");
        }
        raw.push_str("0\r\n\r\n");
        let err = parse_http_request(
            &mut BufReader::new(raw.as_bytes()),
            1024 * 1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 413);
    }

    #[test]
    fn test_max_connections_returns_503_service_unavailable() {
        let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
        let policy = test_http_policy();
        let serve_cfg = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            allow_non_loopback: false,
            bearer_token: None,
            allowed_origins: BTreeSet::new(),
            max_connections: 1,
            io_timeout: Duration::from_secs(2),
            endpoint_path: "/mcp".into(),
            ..Default::default()
        };
        let server = StreamableHttpServer::bind(
            policy,
            ProxyConfig::default(),
            UpstreamTarget::HttpUrl {
                url: format!("http://{up_addr}/mcp"),
                bearer_token: None,
            },
            serve_cfg,
        )
        .unwrap()
        .spawn();
        let proxy_addr = server.local_addr();

        // Hold the sole connection slot open with an incomplete request
        let mut slow_client = TcpStream::connect(proxy_addr).unwrap();
        slow_client
            .write_all(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .unwrap();
        thread::sleep(Duration::from_millis(60));

        // Second concurrent client must cleanly receive 503 Service Unavailable
        let (st, _, _) = http_post_json(
            &format!("http://{proxy_addr}/mcp"),
            &[],
            b"{}",
            4096,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 503);

        drop(slow_client);
        let _ = server.join().unwrap();
        up_stop.store(true, Ordering::Relaxed);
        let _ = up_handle.join();
    }

    // ------------------------------------------------------------------------
    // Hardening Regression Tests (P0/P1/P2/P3)
    // ------------------------------------------------------------------------

    struct ScriptedMockUpstream {
        delay: Duration,
        extra_notifications: Vec<Value>,
        fail_after_first: bool,
        calls: usize,
        pending: VecDeque<Value>,
    }

    impl ScriptedMockUpstream {
        fn simple() -> Self {
            Self {
                delay: Duration::ZERO,
                extra_notifications: Vec::new(),
                fail_after_first: false,
                calls: 0,
                pending: VecDeque::new(),
            }
        }
    }

    impl JsonRpcTransport for ScriptedMockUpstream {
        fn read_message(&mut self) -> io::Result<Option<Value>> {
            Ok(self.pending.pop_front())
        }

        fn write_message(&mut self, msg: &Value) -> io::Result<()> {
            self.calls += 1;
            if self.fail_after_first && self.calls > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated upstream crash on turn 2",
                ));
            }
            if !self.delay.is_zero() && self.calls > 1 {
                thread::sleep(self.delay);
            }
            let Some(id) = msg.get("id").cloned() else {
                return Ok(());
            };
            let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
            for notif in &self.extra_notifications {
                self.pending.push_back(notif.clone());
            }
            let reply = match method {
                "initialize" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": { "name": "scripted-mock", "version": "1.0" }
                    }
                }),
                "tools/call" => {
                    let rec = json!({
                        "account_id": "acct_acme",
                        "tenant_id": "tenant_acme",
                        "company_name": "Acme Robotics",
                        "billing_status": "active",
                        "plan_tier": "enterprise"
                    });
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": rec.to_string() }],
                            "structuredContent": rec
                        }
                    })
                }
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "ok": true }
                }),
            };
            self.pending.push_back(reply);
            Ok(())
        }
    }

    fn init_payload_bytes(id: u64) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "regression-test", "version": "1.0" }
            }
        }))
        .unwrap()
    }

    #[test]
    fn test_session_cap_concurrent_toctou_idle_reap_batch_and_spawn_failure() {
        let spawn_attempts = Arc::new(AtomicUsize::new(0));
        let fail_first_spawn = Arc::new(AtomicBool::new(true));
        let spawn_attempts_bg = Arc::clone(&spawn_attempts);
        let fail_first_bg = Arc::clone(&fail_first_spawn);

        let serve_cfg = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            max_connections: 16,
            max_sessions: 2,
            session_idle_timeout: Duration::from_millis(250),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        };

        let server = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            ProxyConfig::default(),
            move || {
                let n = spawn_attempts_bg.fetch_add(1, Ordering::SeqCst);
                if fail_first_bg.swap(false, Ordering::SeqCst) {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "secret_internal_upstream_host_10_9_8_7 refused",
                    ));
                }
                // Deliberate delay widens any TOCTOU window during concurrent POST burst.
                if n > 0 {
                    thread::sleep(Duration::from_millis(35));
                }
                Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>)
            },
            serve_cfg,
        )
        .unwrap()
        .spawn();
        let proxy_url = format!("http://{}/mcp", server.local_addr());

        // 1. Batch array `[]` WITHOUT Mcp-Session-Id -> 400 BEFORE spawning any session!
        let (st_batch, hdrs_batch, _) = http_post_json(
            &proxy_url,
            &[],
            br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_batch, 400);
        assert!(
            header_value_ci(&hdrs_batch, "mcp-session-id").is_none(),
            "batch without session ID must NOT mint a session"
        );
        assert_eq!(
            spawn_attempts.load(Ordering::SeqCst),
            0,
            "batch without session ID must NOT invoke upstream_factory"
        );

        // 2. Upstream spawn failure -> 502 with sanitized error & ZERO leaked reservation slot!
        let (st_fail, hdrs_fail, body_fail) = http_post_json(
            &proxy_url,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_fail, 502);
        assert!(header_value_ci(&hdrs_fail, "mcp-session-id").is_none());
        let body_fail_str = String::from_utf8_lossy(&body_fail);
        assert!(
            !body_fail_str.contains("secret_internal_upstream_host"),
            "502 body must be sanitized and never leak raw upstream error details: {body_fail_str}"
        );
        assert_eq!(spawn_attempts.load(Ordering::SeqCst), 1);

        // 3. Concurrent TOCTOU burst: 8 simultaneous POSTs against max_sessions = 2 ->
        //    EXACTLY 2 succeed with 200 and 6 receive 503 (never > 2 spawns!).
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for i in 0..8u64 {
            let b = Arc::clone(&barrier);
            let url = proxy_url.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                let (st, hdrs, _) = http_post_json(
                    &url,
                    &[],
                    &init_payload_bytes(10 + i),
                    8192,
                    Duration::from_secs(5),
                )
                .unwrap();
                let sid = header_value_ci(&hdrs, "mcp-session-id").map(str::to_string);
                (st, sid)
            }));
        }
        let mut ok_sids = Vec::new();
        let mut rejected_503 = 0usize;
        for h in handles {
            let (st, sid) = h.join().unwrap();
            if st == 200 {
                ok_sids.push(sid.expect("200 must carry Mcp-Session-Id"));
            } else {
                assert_eq!(st, 503, "excess concurrent sessions must return 503");
                rejected_503 += 1;
            }
        }
        assert_eq!(
            ok_sids.len(),
            2,
            "max_sessions=2 must allow exactly 2 sessions"
        );
        assert_eq!(rejected_503, 6);
        assert_eq!(
            spawn_attempts.load(Ordering::SeqCst),
            3,
            "1 failed + 2 succeeded spawns only (no TOCTOU over-spawning)"
        );

        // 4. Idle timeout reaping: wait past session_idle_timeout (250ms), then verify
        //    old session returns 404 AND a brand-new session can be minted cleanly.
        thread::sleep(Duration::from_millis(340));
        let (st_stale, _, _) = http_post_json(
            &proxy_url,
            &[("Mcp-Session-Id".into(), ok_sids[0].clone())],
            &init_payload_bytes(99),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_stale, 404, "reaped idle session must return 404");

        let (st_fresh, hdrs_fresh, _) = http_post_json(
            &proxy_url,
            &[],
            &init_payload_bytes(100),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            st_fresh, 200,
            "freed capacity after idle reap must accept new session"
        );
        assert!(header_value_ci(&hdrs_fresh, "mcp-session-id").is_some());

        let receipts = server.join().unwrap();
        assert_eq!(
            receipts.len(),
            3,
            "2 reaped sessions + 1 final session must flush receipts"
        );
    }

    #[test]
    fn test_timeout_evicts_session_no_desync_and_concurrent_turn_returns_409() {
        // Part A: 504 timeout immediately evicts session so late response can NEVER desync turn 2
        let serve_cfg_timeout = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            io_timeout: Duration::from_millis(120),
            ..Default::default()
        };
        let srv_t = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            ProxyConfig::default(),
            || {
                let mut m = ScriptedMockUpstream::simple();
                m.delay = Duration::from_millis(450);
                Ok(Box::new(m) as Box<dyn JsonRpcTransport + Send>)
            },
            serve_cfg_timeout,
        )
        .unwrap()
        .spawn();
        let url_t = format!("http://{}/mcp", srv_t.local_addr());

        let (st1, hdrs1, _) = http_post_json(
            &url_t,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st1, 200);
        let sid = header_value_ci(&hdrs1, "mcp-session-id")
            .unwrap()
            .to_string();

        let call_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
        }))
        .unwrap();
        let (st2, _, _) = http_post_json(
            &url_t,
            &[("Mcp-Session-Id".into(), sid.clone())],
            &call_body,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st2, 504, "slow turn must return 504 Gateway Timeout");

        // Next request with same Mcp-Session-Id MUST get 404 (session evicted, zero desync!)
        let (st3, _, _) = http_post_json(
            &url_t,
            &[("Mcp-Session-Id".into(), sid)],
            &call_body,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            st3, 404,
            "timed-out session must be evicted immediately to prevent protocol desync"
        );
        let _ = srv_t.join().unwrap();

        // Part B: overlapping concurrent POST on same active session returns 409 Conflict
        let serve_cfg_busy = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            io_timeout: Duration::from_secs(3),
            max_connections: 8,
            ..Default::default()
        };
        let srv_b = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            ProxyConfig::default(),
            || {
                let mut m = ScriptedMockUpstream::simple();
                m.delay = Duration::from_millis(250);
                Ok(Box::new(m) as Box<dyn JsonRpcTransport + Send>)
            },
            serve_cfg_busy,
        )
        .unwrap()
        .spawn();
        let url_b = format!("http://{}/mcp", srv_b.local_addr());

        let (st_i, hdrs_i, _) = http_post_json(
            &url_b,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_i, 200);
        let sid_b = header_value_ci(&hdrs_i, "mcp-session-id")
            .unwrap()
            .to_string();

        let url_bg = url_b.clone();
        let sid_bg = sid_b.clone();
        let call_bg = call_body.clone();
        let first_turn = thread::spawn(move || {
            http_post_json(
                &url_bg,
                &[("Mcp-Session-Id".into(), sid_bg)],
                &call_bg,
                8192,
                Duration::from_secs(5),
            )
            .unwrap()
        });
        thread::sleep(Duration::from_millis(40));

        let (st_overlap, _, _) = http_post_json(
            &url_b,
            &[("Mcp-Session-Id".into(), sid_b)],
            &call_body,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            st_overlap, 409,
            "overlapping concurrent request on same session must immediately return 409 Conflict"
        );
        let (st_first, _, _) = first_turn.join().unwrap();
        assert_eq!(st_first, 200);
        let _ = srv_b.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_hung_stdio_child_shuts_down_cleanly_without_deadlock() {
        // 1. Timeout on a hung stdio child proactively kills the child and returns 504 cleanly
        let serve_cfg_1 = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            io_timeout: Duration::from_millis(180),
            ..Default::default()
        };
        let srv1 = StreamableHttpServer::bind(
            test_http_policy(),
            ProxyConfig::default(),
            UpstreamTarget::StdioCommand(vec!["sleep".into(), "30".into()]),
            serve_cfg_1,
        )
        .unwrap()
        .spawn();
        let url1 = format!("http://{}/mcp", srv1.local_addr());

        let t0 = Instant::now();
        let (st, _, _) = http_post_json(
            &url1,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 504);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "504 timeout must proactively kill hung stdio child without blocking: {:?}",
            t0.elapsed()
        );
        let _ = srv1.join().unwrap();

        // 2. Server shutdown while an in-flight POST is blocked on a hung stdio child must NOT
        //    circular-deadlock (kills child BEFORE joining conn_handles).
        let serve_cfg_2 = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            io_timeout: Duration::from_secs(10),
            ..Default::default()
        };
        let srv2 = StreamableHttpServer::bind(
            test_http_policy(),
            ProxyConfig::default(),
            UpstreamTarget::StdioCommand(vec!["sleep".into(), "30".into()]),
            serve_cfg_2,
        )
        .unwrap()
        .spawn();
        let url2 = format!("http://{}/mcp", srv2.local_addr());

        let inflight = thread::spawn(move || {
            let _ = http_post_json(
                &url2,
                &[],
                &init_payload_bytes(2),
                8192,
                Duration::from_secs(10),
            );
        });
        thread::sleep(Duration::from_millis(80));

        let t_stop = Instant::now();
        let _ = srv2.join().unwrap();
        assert!(
            t_stop.elapsed() < Duration::from_secs(3),
            "server shutdown with hung stdio child must complete quickly without deadlock: {:?}",
            t_stop.elapsed()
        );
        let _ = inflight.join();
    }

    #[test]
    fn test_host_0000_allowed_hosts_strict_port_and_allowed_origins_validation() {
        let bound_any: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        let local_lan: SocketAddr = "10.0.0.5:8787".parse().unwrap();
        let local_lo: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        let mut allowed_hosts = BTreeSet::new();
        allowed_hosts.insert("mcp.acme.internal".to_string());

        // 0.0.0.0-day literal addresses MUST be rejected even when bound to 0.0.0.0
        assert!(!validate_host_header_with_allowed(
            "0.0.0.0:8787",
            bound_any,
            Some(local_lo),
            &allowed_hosts
        ));
        assert!(!validate_host_header_with_allowed(
            "[::]:8787",
            bound_any,
            Some(local_lo),
            &allowed_hosts
        ));

        // Concrete local_addr IP & allowed_hosts accepted with exact port
        assert!(validate_host_header_with_allowed(
            "10.0.0.5:8787",
            bound_any,
            Some(local_lan),
            &allowed_hosts
        ));
        assert!(validate_host_header_with_allowed(
            "mcp.acme.internal:8787",
            bound_any,
            Some(local_lan),
            &allowed_hosts
        ));
        assert!(validate_host_header_with_allowed(
            "MCP.ACME.INTERNAL:8787",
            bound_any,
            Some(local_lan),
            &allowed_hosts
        ));
        // Non-loopback local_addr rejects localhost
        assert!(!validate_host_header_with_allowed(
            "localhost:8787",
            bound_any,
            Some(local_lan),
            &allowed_hosts
        ));
        // Loopback local_addr accepts localhost / 127.0.0.1 / [::1] with exact port
        assert!(validate_host_header_with_allowed(
            "localhost:8787",
            bound_any,
            Some(local_lo),
            &BTreeSet::new()
        ));

        // Strict RFC 9110 port enforcement: portless Host rejected on non-80 port; leading zero rejected
        let bound_lo_8787: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        assert!(!validate_host_header("localhost", bound_lo_8787));
        assert!(!validate_host_header("127.0.0.1", bound_lo_8787));
        assert!(!validate_host_header("localhost:08787", bound_lo_8787));
        assert!(!validate_host_header_with_allowed(
            "mcp.acme.internal",
            bound_any,
            Some(local_lan),
            &allowed_hosts
        ));

        // Port 80 allows portless Host and explicit :80
        let bound_lo_80: SocketAddr = "127.0.0.1:80".parse().unwrap();
        assert!(validate_host_header("localhost", bound_lo_80));
        assert!(validate_host_header("localhost:80", bound_lo_80));
        assert!(!validate_host_header("localhost:8080", bound_lo_80));

        // allowed_origins strict canonical validation
        for bad_origin in [
            "null",
            "NULL",
            "*",
            "https://app.acme.example/",
            "https://app.acme.example/mcp",
            "https://app.acme.example?x=1",
            "https://app.acme.example#frag",
            "ftp://app.acme.example",
            "HTTPS://app.acme.example",
            "https://app.acme.example:0443",
        ] {
            let mut origins = BTreeSet::new();
            origins.insert(bad_origin.to_string());
            let cfg = HttpServeConfig {
                allowed_origins: origins,
                ..Default::default()
            };
            assert!(
                validate_serve_config(&cfg).is_err(),
                "allowed_origins must reject '{bad_origin}'"
            );
        }

        let mut good_origins = BTreeSet::new();
        good_origins.insert("https://app.acme.example".into());
        good_origins.insert("http://localhost:3000".into());
        good_origins.insert("http://[::1]:3000".into());
        assert!(validate_serve_config(&HttpServeConfig {
            allowed_origins: good_origins,
            ..Default::default()
        })
        .is_ok());

        // allowed_hosts validation rejects empty, whitespace/controls, 0.0.0.0, ::
        for bad_host in ["", "0.0.0.0", "::", "[::]", "bad host", "a\r\nb", "*"] {
            let mut hosts = BTreeSet::new();
            hosts.insert(bad_host.to_string());
            let cfg = HttpServeConfig {
                allowed_hosts: hosts,
                ..Default::default()
            };
            assert!(
                validate_serve_config(&cfg).is_err(),
                "allowed_hosts must reject '{bad_host}'"
            );
        }

        // Bearer whitespace rejected in both serve config and upstream target; caps enforced
        assert!(validate_serve_config(&HttpServeConfig {
            bearer_token: Some("tok with space".into()),
            ..Default::default()
        })
        .is_err());
        assert!(validate_upstream_target(&UpstreamTarget::HttpUrl {
            url: "http://127.0.0.1:8080/mcp".into(),
            bearer_token: Some("tok\twith_tab".into()),
        })
        .is_err());
        assert!(validate_serve_config(&HttpServeConfig {
            max_connections: MAX_HTTP_MAX_CONNECTIONS + 1,
            ..Default::default()
        })
        .is_err());
        assert!(validate_serve_config(&HttpServeConfig {
            max_sessions: 0,
            ..Default::default()
        })
        .is_err());
        assert!(validate_serve_config(&HttpServeConfig {
            max_sessions: MAX_HTTP_MAX_SESSIONS + 1,
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn test_sse_max_events_100_continue_head_204_expect_trailers_ipv6_and_accept() {
        // 1. MAX_SSE_EVENTS amplification cap + streaming \r / \r\n / \n handling
        let mut ok_sse = String::new();
        for i in 0..MAX_SSE_EVENTS {
            let sep = match i % 3 {
                0 => "\r\n",
                1 => "\n",
                _ => "\r",
            };
            ok_sse.push_str(&format!("data: {{\"n\":{i}}}{sep}{sep}"));
        }
        assert_eq!(
            parse_sse_events(ok_sse.as_bytes()).unwrap().len(),
            MAX_SSE_EVENTS
        );
        ok_sse.push_str("data: {\"n\":999}\n\n");
        let sse_err = parse_sse_events(ok_sse.as_bytes()).unwrap_err();
        assert_eq!(sse_err.kind(), io::ErrorKind::InvalidData);

        // 2. Interim 100 Continue skipped cleanly; > 4 rejected; invalid status rejected
        let with_100 =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let (st, _, body) = parse_http_response(
            &mut BufReader::new(&with_100[..]),
            1024,
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, b"{}");

        let too_many_100 = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert!(parse_http_response(
            &mut BufReader::new(&too_many_100[..]),
            1024,
            Duration::from_secs(5),
            false
        )
        .is_err());

        let bad_status = b"HTTP/1.1 999 Weird\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_response(
            &mut BufReader::new(&bad_status[..]),
            1024,
            Duration::from_secs(5),
            false
        )
        .is_err());

        // 3. HEAD bypasses Content-Length > max_response_bytes
        let head_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n";
        let (st_h, _, body_h) = parse_http_response(
            &mut BufReader::new(&head_resp[..]),
            64,
            Duration::from_secs(5),
            true,
        )
        .unwrap();
        assert_eq!(st_h, 200);
        assert!(body_h.is_empty());

        // 4. Expect header rejected immediately with 417 Expectation Failed (even without body)
        let expect_req =
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nExpect: 100-continue\r\nContent-Length: 50\r\n\r\n";
        let err_417 = parse_http_request(
            &mut BufReader::new(&expect_req[..]),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err_417.status_code(), 417);

        // 5. Chunked trailer header name/value strict validation + accurate read_crlf_line cap name
        let bad_trailer = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Trailer: v\r\n\r\n";
        assert_eq!(
            parse_http_request(
                &mut BufReader::new(&bad_trailer[..]),
                1024,
                Duration::from_secs(5)
            )
            .unwrap_err()
            .status_code(),
            400
        );
        let long_chunk_line = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n{}\r\n",
            "a".repeat(MAX_CHUNK_LINE_BYTES + 10)
        );
        let chunk_err = parse_http_request(
            &mut BufReader::new(long_chunk_line.as_bytes()),
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            chunk_err.message().contains("chunk size line"),
            "error message should name chunk size line cap: {}",
            chunk_err.message()
        );

        // 6. Strict IPv6 & leading-zero port validation in parse_http_url
        assert!(parse_http_url("http://[:::::]/mcp").is_err());
        assert!(parse_http_url("http://[1:2:3:4:5:6:7:8:9]/mcp").is_err());
        assert!(parse_http_url("http://127.0.0.1:08080/mcp").is_err());

        // 7. 204 No Content omits Content-Length on the wire
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_addr = l.local_addr().unwrap();
        let writer = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            write_http_response(&mut s, 204, None, &[], b"").unwrap();
        });
        let mut client = TcpStream::connect(l_addr).unwrap();
        let mut wire = String::new();
        client.read_to_string(&mut wire).unwrap();
        writer.join().unwrap();
        assert!(wire.starts_with("HTTP/1.1 204 No Content\r\n"));
        assert!(
            !wire.to_ascii_lowercase().contains("content-length"),
            "204 response must omit Content-Length: {wire}"
        );

        // 8. Accept negotiation: multiple headers, ;q=0, and never forcing SSE on JSON-only client
        let multi = negotiate_accept_headers(["application/json", "text/event-stream"].into_iter());
        assert!(multi.allows_json() && multi.allows_sse());
        let q0_json =
            negotiate_accept_headers(["application/json;q=0, text/event-stream"].into_iter());
        assert!(!q0_json.allows_json() && q0_json.allows_sse());
        let q0_override = negotiate_accept_headers(["application/json;q=0, */*"].into_iter());
        assert!(!q0_override.allows_json() && q0_override.allows_sse());
        let q0_all =
            negotiate_accept_headers(["application/json;q=0, text/event-stream;q=0"].into_iter());
        assert!(!q0_all.is_acceptable());
        let json_only = negotiate_accept_headers(["application/json"].into_iter());
        assert!(json_only.allows_json() && !json_only.allows_sse());

        // Live E2E: server with an allowed notification emits 2 frames ->
        // JSON-only client gets 406 (NEVER forced text/event-stream), while client with
        // TWO Accept header lines (application/json + text/event-stream) gets 200 text/event-stream!
        let mut policy = test_http_policy();
        policy
            .tools
            .allowed_server_notifications
            .insert("notifications/progress".into());
        let srv = StreamableHttpServer::bind_with_upstream_factory(
            policy,
            ProxyConfig::default(),
            || {
                let mut m = ScriptedMockUpstream::simple();
                m.extra_notifications.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progress": 1 }
                }));
                Ok(Box::new(m) as Box<dyn JsonRpcTransport + Send>)
            },
            HttpServeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
        )
        .unwrap()
        .spawn();
        let proxy_url = format!("http://{}/mcp", srv.local_addr());

        // JSON-only Accept: application/json -> MUST NOT force SSE (returns 406)
        let (st_json_only, hdrs_jo, _) = http_post_json(
            &proxy_url,
            &[("Accept".into(), "application/json".into())],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_json_only, 406);
        assert_ne!(
            media_type_base(header_value_ci(&hdrs_jo, "content-type").unwrap_or("")),
            "text/event-stream"
        );

        // Two separate Accept header lines -> aggregated cleanly -> 200 text/event-stream
        let (st_two_hdrs, hdrs_two, body_two) = http_post_json(
            &proxy_url,
            &[
                ("Accept".into(), "application/json".into()),
                ("Accept".into(), "text/event-stream".into()),
            ],
            &init_payload_bytes(2),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_two_hdrs, 200);
        assert_eq!(
            media_type_base(header_value_ci(&hdrs_two, "content-type").unwrap_or("")),
            "text/event-stream"
        );
        let frames = parse_sse_json_events(&body_two, 8192).unwrap();
        assert_eq!(frames.len(), 2);

        let _ = srv.join().unwrap();
    }

    #[test]
    fn test_upstream_session_id_error_duplicate_and_sanitized_preview() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let bg = thread::spawn(move || {
            // Request 1: 500 error carrying Mcp-Session-Id (must NOT be adopted) + PII & controls
            let (mut s1, _) = listener.accept().unwrap();
            let _ = parse_http_request(&mut BufReader::new(&s1), 4096, Duration::from_secs(5));
            let err_body =
                b"upstream panic:\x07\r\nssn=123-45-6789 token=sk-acme_live_0011223344556677";
            let _ = write_http_response(
                &mut s1,
                500,
                Some("text/plain"),
                &[("Mcp-Session-Id", "hijack_on_500")],
                err_body,
            );

            // Request 2: 200 OK with duplicate Mcp-Session-Id headers (must be rejected)
            let (mut s2, _) = listener.accept().unwrap();
            let _ = parse_http_request(&mut BufReader::new(&s2), 4096, Duration::from_secs(5));
            let _ = write_http_response(
                &mut s2,
                200,
                Some("application/json"),
                &[("Mcp-Session-Id", "sid_a"), ("Mcp-Session-Id", "sid_b")],
                br#"{"jsonrpc":"2.0","id":2,"result":{}}"#,
            );
        });

        let mut client = HttpClientTransport::new(&format!("http://{addr}/mcp"), None).unwrap();
        let err1 = client
            .write_message(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
            .unwrap_err();
        assert!(
            client.session_id().is_none(),
            "Mcp-Session-Id on 500 error response MUST NOT be adopted"
        );
        let msg1 = err1.to_string();
        assert!(
            !msg1.contains("123-45-6789"),
            "SSN leaked in preview: {msg1}"
        );
        assert!(
            !msg1.contains("sk-acme_live"),
            "auth token leaked in preview: {msg1}"
        );
        assert!(
            !msg1.chars().any(char::is_control),
            "control characters leaked in preview: {msg1:?}"
        );

        let err2 = client
            .write_message(&json!({"jsonrpc": "2.0", "id": 2, "method": "initialize"}))
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        assert!(client.session_id().is_none());

        bg.join().unwrap();
    }

    #[test]
    fn test_multi_session_receipts_no_clobber_dir_symlink_and_error_receipt() {
        let dir = tempfile::tempdir().unwrap();

        // 1. File path mode: Session 1 writes to base_path, Session 2 writes to <stem>.<sid>.json
        //    so Session 2 NEVER clobbers Session 1's signed receipt!
        let base_receipt = dir.path().join("session_receipt.json");
        let proxy_cfg_file = ProxyConfig {
            receipt_path: Some(base_receipt.clone()),
            ..Default::default()
        };
        let srv1 = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            proxy_cfg_file,
            || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
            HttpServeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
        )
        .unwrap()
        .spawn();
        let url1 = format!("http://{}/mcp", srv1.local_addr());

        // Session 1: 1 allowed call
        let (st, hdrs, _) = http_post_json(
            &url1,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 200);
        let sid1 = header_value_ci(&hdrs, "mcp-session-id")
            .unwrap()
            .to_string();
        let allowed_call = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
        }))
        .unwrap();
        let (st_c1, _, _) = http_post_json(
            &url1,
            &[("Mcp-Session-Id".into(), sid1.clone())],
            &allowed_call,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_c1, 200);
        let (st_d1, _, _) = http_request(
            "DELETE",
            &url1,
            &[("Mcp-Session-Id".into(), sid1)],
            None,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_d1, 200);

        // Session 2: 1 blocked call (wrong account)
        let (st2, hdrs2, _) = http_post_json(
            &url1,
            &[],
            &init_payload_bytes(10),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st2, 200);
        let sid2 = header_value_ci(&hdrs2, "mcp-session-id")
            .unwrap()
            .to_string();
        let blocked_call = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "get_account", "arguments": { "account_id": "acct_globex" } }
        }))
        .unwrap();
        let (st_c2, _, _) = http_post_json(
            &url1,
            &[("Mcp-Session-Id".into(), sid2.clone())],
            &blocked_call,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_c2, 200);
        let (st_d2, _, _) = http_request(
            "DELETE",
            &url1,
            &[("Mcp-Session-Id".into(), sid2.clone())],
            None,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_d2, 200);

        let receipts1 = srv1.join().unwrap();
        assert_eq!(receipts1.len(), 2);

        let r1_disk = ComplianceReceipt::read_from_path(&base_receipt).unwrap();
        let r2_path = dir.path().join(format!("session_receipt.{sid2}.json"));
        let r2_disk = ComplianceReceipt::read_from_path(&r2_path).unwrap();
        assert_eq!(
            r1_disk.summary.allowed_calls, 1,
            "Session 1 receipt at base_path must NOT be clobbered by Session 2"
        );
        assert_eq!(r1_disk.summary.blocked_calls, 0);
        assert_eq!(r2_disk.summary.allowed_calls, 0);
        assert_eq!(r2_disk.summary.blocked_calls, 1);
        assert!(
            verify_receipt_detailed(&r1_disk)
                .unwrap()
                .layer1_structural_ok
        );
        assert!(
            verify_receipt_detailed(&r2_disk)
                .unwrap()
                .layer1_structural_ok
        );

        // 2. Directory mode: writes <dir>/receipt_<sid>.json per session
        let rcpt_dir = dir.path().join("receipts_dir");
        fs::create_dir(&rcpt_dir).unwrap();
        let srv_dir = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            ProxyConfig {
                receipt_path: Some(rcpt_dir.clone()),
                ..Default::default()
            },
            || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
            HttpServeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
        )
        .unwrap()
        .spawn();
        let url_d = format!("http://{}/mcp", srv_dir.local_addr());
        let (_, hdrs_da, _) = http_post_json(
            &url_d,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        let sid_da = header_value_ci(&hdrs_da, "mcp-session-id")
            .unwrap()
            .to_string();
        let _ = srv_dir.join().unwrap();
        let dir_file = rcpt_dir.join(format!("receipt_{sid_da}.json"));
        assert!(
            dir_file.is_file(),
            "directory mode must write receipt_<sid>.json"
        );
        assert!(
            verify_receipt_detailed(&ComplianceReceipt::read_from_path(&dir_file).unwrap())
                .unwrap()
                .layer1_structural_ok
        );

        // 3. Symlink refusal (Unix)
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = dir.path().join("victim.txt");
            fs::write(&victim, "untouched").unwrap();
            let sym = dir.path().join("symlink_receipt.json");
            symlink(&victim, &sym).unwrap();
            assert!(StreamableHttpServer::bind_with_upstream_factory(
                test_http_policy(),
                ProxyConfig {
                    receipt_path: Some(sym.clone()),
                    ..Default::default()
                },
                || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
                HttpServeConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    ..Default::default()
                },
            )
            .is_err());
            assert!(write_receipt_atomic_no_symlink(&sym, &r1_disk).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
        }

        // 4. Best-effort finalized receipt preserved when ProxySession terminates with ProxyError
        let srv_err = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            ProxyConfig::default(),
            || {
                let mut m = ScriptedMockUpstream::simple();
                m.fail_after_first = true;
                Ok(Box::new(m) as Box<dyn JsonRpcTransport + Send>)
            },
            HttpServeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
        )
        .unwrap()
        .spawn();
        let url_e = format!("http://{}/mcp", srv_err.local_addr());
        let (st_e1, hdrs_e1, _) = http_post_json(
            &url_e,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_e1, 200);
        let sid_e = header_value_ci(&hdrs_e1, "mcp-session-id")
            .unwrap()
            .to_string();
        let (st_e2, _, _) = http_post_json(
            &url_e,
            &[("Mcp-Session-Id".into(), sid_e)],
            &allowed_call,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_e2, 502);
        let err_receipts = srv_err.join().unwrap();
        assert_eq!(
            err_receipts.len(),
            1,
            "best-effort finalized receipt on ProxyError must be preserved, not dropped"
        );
        assert!(
            verify_receipt_detailed(&err_receipts[0])
                .unwrap()
                .layer1_structural_ok
        );

        // 5. MAX_RETAINED_RECEIPTS in-memory cap evicts oldest entries so daemons never OOM
        let cap_srv = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            ProxyConfig::default(),
            || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
            HttpServeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
        )
        .unwrap();
        for _ in 0..(MAX_RETAINED_RECEIPTS + 5) {
            record_receipt(&cap_srv.state, r1_disk.clone());
        }
        assert_eq!(
            cap_srv.state.receipts.lock().unwrap().len(),
            MAX_RETAINED_RECEIPTS
        );
    }

    #[test]
    fn round2_deadline_tcp_stream_enforces_trickle_deadline_and_shutdown_abort() {
        // 1. Slowloris trickle read (1 byte every 40ms for 2s) must hit total wall-clock deadline (~180ms)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let trickle_stop = Arc::new(AtomicBool::new(false));
        let trickle_stop_bg = Arc::clone(&trickle_stop);
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                for _ in 0..50 {
                    if trickle_stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    if s.write_all(b"x").is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(40));
                }
            }
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let started = Instant::now();
        let mut dl_stream =
            DeadlineTcpStream::new(tcp, Instant::now() + Duration::from_millis(180), None);
        let mut buf = [0u8; 64];
        let mut got_timeout = false;
        loop {
            match dl_stream.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    got_timeout = true;
                    break;
                }
                Err(e) => panic!("unexpected read error on trickle stream: {e}"),
            }
        }
        let elapsed = started.elapsed();
        trickle_stop.store(true, Ordering::Relaxed);
        drop(dl_stream);
        let _ = srv.join();
        assert!(
            got_timeout,
            "trickle read must fail with TimedOut at deadline"
        );
        assert!(
            elapsed < Duration::from_millis(700),
            "trickle read overshot total deadline: {elapsed:?}"
        );

        // 2. Cooperative shutdown flag wakes blocked read within <= 200ms slice (well under 10s deadline)
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let hold_stop = Arc::new(AtomicBool::new(false));
        let hold_stop_bg = Arc::clone(&hold_stop);
        let srv2 = thread::spawn(move || {
            if let Ok((_s, _)) = listener2.accept() {
                while !hold_stop_bg.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let flipper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            shutdown_bg.store(true, Ordering::SeqCst);
        });

        let tcp2 = TcpStream::connect(addr2).unwrap();
        let mut dl_stream2 = DeadlineTcpStream::new(
            tcp2,
            Instant::now() + Duration::from_secs(10),
            Some(Arc::clone(&shutdown)),
        );
        let t_abort = Instant::now();
        let err = dl_stream2
            .read(&mut buf)
            .expect_err("read must abort promptly when shutdown flips");
        let abort_elapsed = t_abort.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(
            abort_elapsed < Duration::from_millis(700),
            "shutdown abort took too long: {abort_elapsed:?}"
        );

        // 3. Write checks shutdown immediately and enforces expired deadline
        let w_err = dl_stream2
            .write(b"abc")
            .expect_err("write must fail with Interrupted once shutdown is set");
        assert_eq!(w_err.kind(), io::ErrorKind::Interrupted);

        let tcp3 = TcpStream::connect(addr2).unwrap();
        let mut expired_stream = DeadlineTcpStream::new(
            tcp3,
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap_or_else(Instant::now),
            None,
        );
        let wt_err = expired_stream
            .write(b"abc")
            .expect_err("write past deadline must fail immediately with TimedOut");
        assert_eq!(wt_err.kind(), io::ErrorKind::TimedOut);

        hold_stop.store(true, Ordering::Relaxed);
        let _ = flipper.join();
        let _ = srv2.join();
    }

    #[test]
    fn round2_delete_aborts_inflight_http_url_session_and_preserves_receipt() {
        // Spawn a mock HTTP upstream that succeeds on `initialize` and hangs on `tools/call`.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let up_stop = Arc::new(AtomicBool::new(false));
        let up_stop_bg = Arc::clone(&up_stop);
        let in_flight_reached = Arc::new(AtomicBool::new(false));
        let in_flight_bg = Arc::clone(&in_flight_reached);
        let up_handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !up_stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let stop_c = Arc::clone(&up_stop_bg);
                        let reached_c = Arc::clone(&in_flight_bg);
                        workers.push(thread::spawn(move || {
                            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                            let Ok(req) = parse_http_request(
                                &mut BufReader::new(&sock),
                                64 * 1024,
                                Duration::from_secs(5),
                            ) else {
                                return;
                            };
                            if req.method == "DELETE" {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    Some("application/json"),
                                    &[],
                                    b"{}",
                                );
                                return;
                            }
                            let val: Value =
                                serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                            let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
                            let id = val.get("id").cloned().unwrap_or(json!(1));
                            if method == "initialize" {
                                let body = serde_json::to_vec(&json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "protocolVersion": "2025-03-26",
                                        "capabilities": { "tools": {} },
                                        "serverInfo": { "name": "slow-up", "version": "1.0" }
                                    }
                                }))
                                .unwrap();
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    Some("application/json"),
                                    &[("Mcp-Session-Id", "up_sid_r2_hang")],
                                    &body,
                                );
                            } else {
                                // Hang for up to 10s so ONLY per-session shutdown cancels it promptly!
                                reached_c.store(true, Ordering::Release);
                                let hang_until = Instant::now() + Duration::from_secs(10);
                                while !stop_c.load(Ordering::Relaxed) && Instant::now() < hang_until
                                {
                                    thread::sleep(Duration::from_millis(20));
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let serve_cfg = HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            io_timeout: Duration::from_secs(10),
            max_connections: 8,
            ..Default::default()
        };
        let server = StreamableHttpServer::bind(
            test_http_policy(),
            ProxyConfig::default(),
            UpstreamTarget::HttpUrl {
                url: format!("http://{up_addr}/mcp"),
                bearer_token: None,
            },
            serve_cfg,
        )
        .unwrap()
        .spawn();
        let proxy_url = format!("http://{}/mcp", server.local_addr());

        // 1. Initialize session
        let (st_init, hdrs_init, _) = http_post_json(
            &proxy_url,
            &[],
            &init_payload_bytes(1),
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_init, 200);
        let sid = header_value_ci(&hdrs_init, "mcp-session-id")
            .unwrap()
            .to_string();

        // 2. Start in-flight tools/call that hangs at the HTTP upstream
        let call_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "get_account",
                "arguments": { "tenant_id": "tenant_acme", "account_id": "acct_acme" }
            }
        }))
        .unwrap();
        let url_bg = proxy_url.clone();
        let sid_bg = sid.clone();
        let inflight = thread::spawn(move || {
            let _ = http_post_json(
                &url_bg,
                &[("Mcp-Session-Id".into(), sid_bg)],
                &call_body,
                8192,
                Duration::from_secs(10),
            );
        });

        // Wait until the hanging upstream actually received the in-flight request
        let wait_start = Instant::now();
        while !in_flight_reached.load(Ordering::Acquire)
            && wait_start.elapsed() < Duration::from_secs(2)
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            in_flight_reached.load(Ordering::Acquire),
            "hanging HTTP upstream must receive the in-flight tools/call"
        );

        // 3. Send DELETE /mcp: must abort DeadlineTcpStream within <= 200ms and finalize receipt!
        let t_del = Instant::now();
        let (st_del, _, _) = http_request(
            "DELETE",
            &proxy_url,
            &[("Mcp-Session-Id".into(), sid)],
            None,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        let del_elapsed = t_del.elapsed();
        assert_eq!(st_del, 200);
        assert!(
            del_elapsed < Duration::from_secs(2),
            "DELETE /mcp on hanging HttpUrl upstream must cancel promptly without waiting for 10s io_timeout: {del_elapsed:?}"
        );

        let receipts = server.join().unwrap();
        up_stop.store(true, Ordering::Relaxed);
        let _ = inflight.join();
        let _ = up_handle.join();

        assert_eq!(
            receipts.len(),
            1,
            "per-session DELETE /mcp abort on HttpUrl upstream must preserve finalized ComplianceReceipt"
        );
        let report = verify_receipt_detailed(&receipts[0]).unwrap();
        assert!(report.layer1_structural_ok);
        assert!(report.layer2_semantic_replay_ok);
        assert!(report.layer2_recount_ok);
        assert!(
            receipts[0]
                .events
                .iter()
                .any(|e| e.event_type == "initialize"),
            "receipt must retain prior initialize event"
        );
        assert!(
            receipts[0]
                .events
                .iter()
                .any(|e| e.event_type == "transport/frame_error"),
            "receipt must record shutdown interruption of in-flight tools/call"
        );
    }

    #[test]
    fn round2_allowed_host_explicit_port_behind_tls_proxy_and_ascii_ows() {
        // 1. Direct validator checks for --allowed-host api.example.com:443 on local port 8080
        let bound_lo_8080: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mut allowed_hosts = BTreeSet::new();
        allowed_hosts.insert("api.example.com:443".to_string());
        allowed_hosts.insert("custom.example.com:8443".to_string());

        assert!(validate_host_header_with_allowed(
            "api.example.com:443",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        assert!(validate_host_header_with_allowed(
            "api.example.com",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        assert!(validate_host_header_with_allowed(
            " \tAPI.EXAMPLE.COM:443\t ",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        assert!(validate_host_header_with_allowed(
            "custom.example.com:8443",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        // Portless Host rejected for non-80/443 explicit port entry
        assert!(!validate_host_header_with_allowed(
            "custom.example.com",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        // Wrong port or untrusted host rejected
        assert!(!validate_host_header_with_allowed(
            "api.example.com:8443",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        assert!(!validate_host_header_with_allowed(
            "evil.example.com:443",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        // Unicode non-breaking space MUST NOT be trimmed as HTTP OWS
        assert!(!validate_host_header_with_allowed(
            "\u{00A0}api.example.com:443",
            bound_lo_8080,
            Some(bound_lo_8080),
            &allowed_hosts
        ));
        let mut origins = BTreeSet::new();
        origins.insert("https://app.example.com".to_string());
        assert!(validate_origin_header(
            Some(" \thttps://app.example.com\t "),
            &origins
        ));
        assert!(!validate_origin_header(
            Some("\u{00A0}https://app.example.com"),
            &origins
        ));

        // 2. Live HTTP server on 127.0.0.1:0 with --allowed-host api.example.com:443
        let mut live_hosts = BTreeSet::new();
        live_hosts.insert("api.example.com:443".to_string());
        let srv = StreamableHttpServer::bind_with_upstream_factory(
            test_http_policy(),
            ProxyConfig::default(),
            || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
            HttpServeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                allowed_hosts: live_hosts,
                bearer_token: Some("secret_tok".into()),
                ..Default::default()
            },
        )
        .unwrap()
        .spawn();
        let addr = srv.local_addr();
        let init_body = init_payload_bytes(1);

        let send_raw_host = |host: &str, auth: &str| -> u16 {
            let mut s = TcpStream::connect(addr).unwrap();
            let raw = format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                init_body.len()
            );
            s.write_all(raw.as_bytes()).unwrap();
            s.write_all(&init_body).unwrap();
            let (st, _, _) =
                parse_http_response(&mut BufReader::new(&s), 8192, Duration::from_secs(5), false)
                    .unwrap();
            st
        };

        assert_eq!(send_raw_host("api.example.com", "Bearer secret_tok"), 200);
        assert_eq!(
            send_raw_host("api.example.com:443", "Bearer \tsecret_tok "),
            200
        );
        assert_eq!(
            send_raw_host("evil.example.com:443", "Bearer secret_tok"),
            403
        );
        assert_eq!(
            send_raw_host("api.example.com:8443", "Bearer secret_tok"),
            403
        );
        // Unicode whitespace in Authorization must fail auth (401)
        assert_eq!(
            send_raw_host("api.example.com:443", "Bearer \u{00A0}secret_tok"),
            401
        );

        let _ = srv.join().unwrap();
    }

    #[test]
    fn round2_rejects_allow_server_sampling_and_unbounded_timeouts_fail_closed() {
        // 1. allow_server_sampling = true MUST be rejected fail-closed on StreamableHttpServer
        let mut sampling_policy = test_http_policy();
        sampling_policy.tools.allow_server_sampling = true;
        let err = StreamableHttpServer::bind_with_upstream_factory(
            sampling_policy.clone(),
            ProxyConfig::default(),
            || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
            HttpServeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
        )
        .err()
        .expect("allow_server_sampling=true must be rejected on StreamableHttpServer");
        assert!(
            matches!(err, HttpTransportError::InvalidConfig(ref m) if m.contains("allow_server_sampling")),
            "expected InvalidConfig mentioning allow_server_sampling, got: {err}"
        );

        // 2. Unbounded io_timeout (> 3600s) and session_idle_timeout (> 7d) rejected without panic
        let bad_io = HttpServeConfig {
            io_timeout: Duration::from_secs(3601),
            ..Default::default()
        };
        assert!(matches!(
            validate_serve_config(&bad_io),
            Err(HttpTransportError::InvalidConfig(_))
        ));
        let max_io = HttpServeConfig {
            io_timeout: Duration::MAX,
            ..Default::default()
        };
        assert!(matches!(
            validate_serve_config(&max_io),
            Err(HttpTransportError::InvalidConfig(_))
        ));
        let bad_idle = HttpServeConfig {
            session_idle_timeout: Duration::from_secs(7 * 86_400 + 1),
            ..Default::default()
        };
        assert!(matches!(
            validate_serve_config(&bad_idle),
            Err(HttpTransportError::InvalidConfig(_))
        ));
        assert!(HttpClientTransport::with_limits(
            "http://127.0.0.1:8080/mcp",
            None,
            4096,
            Duration::from_secs(3601),
        )
        .is_err());
        assert!(HttpClientTransport::with_limits(
            "http://127.0.0.1:8080/mcp",
            None,
            4096,
            Duration::ZERO,
        )
        .is_err());

        // parse_http_request with Duration::MAX must NOT panic on Instant arithmetic overflow
        let raw = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\n\r\n{}";
        let parsed =
            parse_http_request(&mut BufReader::new(&raw[..]), 4096, Duration::MAX).unwrap();
        assert_eq!(parsed.body, b"{}");
    }

    #[test]
    fn round2_session_entry_live_lease_expiry_and_inflight_protection() {
        let live_expiry_ms = Arc::new(AtomicI64::new(1_000));
        let in_flight = Arc::new(AtomicBool::new(true));
        let worker_exited = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let bridge = SessionBridge {
            req_tx: None,
            event_rx: None,
            shutdown: Arc::clone(&shutdown),
            cancel_hook: None,
            live_lease_expiry_ms: Arc::clone(&live_expiry_ms),
            worker_exited: Arc::clone(&worker_exited),
            worker: None,
        };
        let now = Instant::now();
        let entry = SessionEntry {
            bridge: Arc::new(Mutex::new(bridge)),
            shutdown,
            cancel_hook: None,
            worker_exited,
            in_flight: Arc::clone(&in_flight),
            last_active: now,
            live_lease_expiry_ms: Arc::clone(&live_expiry_ms),
        };

        // Even past live_lease_expiry_ms (2000 > 1000), an in-flight turn MUST NOT be reaped!
        assert!(!entry.is_expired_or_idle(now, 2_000, Duration::from_secs(60)));

        // Simulate operator step-up extending live_lease_expiry_ms to 10_000 and finishing turn
        live_expiry_ms.store(10_000, Ordering::Release);
        in_flight.store(false, Ordering::Release);
        assert!(
            !entry.is_expired_or_idle(now, 5_000, Duration::from_secs(60)),
            "extended lease TTL via live AtomicI64 must prevent premature reaping"
        );
        // Once past the extended expiry and idle (not in flight), reaping activates cleanly
        assert!(entry.is_expired_or_idle(now, 10_001, Duration::from_secs(60)));
    }

    #[test]
    fn round3_connect_http_stream_cancellable_and_multi_addr_fairness() {
        // 1. Multi-address connect MUST NOT let a blackholed/unreachable first address starve a
        //    working second address (127.0.0.1:<port>) — verified both with and without shutdown.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let good_addr = listener.local_addr().unwrap();
        let accept_stop = Arc::new(AtomicBool::new(false));
        let accept_stop_bg = Arc::clone(&accept_stop);
        let accept_thread = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let mut accepted = Vec::new();
            while !accept_stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((s, _)) => accepted.push(s),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // RFC 5737 TEST-NET-1 blackhole/unreachable address followed by live loopback listener
        let blackhole_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 81);
        let addrs = [blackhole_addr, good_addr];

        let dl1 = Instant::now() + Duration::from_millis(500);
        let (stream1, chosen1) = connect_addrs_with_deadline(&addrs, dl1, None)
            .expect("second address must connect without starvation (shutdown=None)");
        assert_eq!(chosen1, good_addr);
        drop(stream1);

        let flag = AtomicBool::new(false);
        let dl2 = Instant::now() + Duration::from_millis(500);
        let (stream2, chosen2) = connect_addrs_with_deadline(&addrs, dl2, Some(&flag))
            .expect("second address must connect without starvation (shutdown=Some)");
        assert_eq!(chosen2, good_addr);
        drop(stream2);

        // 2. Cached addrs rotation: connecting through connect_http_stream_with_deadline rotates
        //    the working address to index 0 so subsequent turns & close_session() skip dead addrs.
        let url = parse_http_url(&format!("http://127.0.0.1:{}/mcp", good_addr.port())).unwrap();
        let mut cache = vec![blackhole_addr, good_addr];
        let _cs = connect_http_stream_with_deadline(
            &url,
            Instant::now() + Duration::from_millis(500),
            Some(Arc::new(AtomicBool::new(false))),
            Some(&mut cache),
            true,
        )
        .expect("cached multi-addr connect must succeed on working second address");
        assert_eq!(
            cache.first().copied(),
            Some(good_addr),
            "working SocketAddr must be promoted to cache[0]"
        );

        // 2b. Hostname with stale dead cached IP must invalidate cache and refresh via DNS!
        let localhost_url =
            parse_http_url(&format!("http://localhost:{}/mcp", good_addr.port())).unwrap();
        let mut stale_host_cache = vec![blackhole_addr];
        let _refreshed = connect_http_stream_with_deadline(
            &localhost_url,
            Instant::now() + Duration::from_secs(2),
            Some(Arc::new(AtomicBool::new(false))),
            Some(&mut stale_host_cache),
            true,
        )
        .expect("stale hostname cache must fall back to fresh DNS resolution and connect");
        assert!(
            stale_host_cache
                .first()
                .is_some_and(|a| a.port() == good_addr.port() && a.ip().is_loopback()),
            "refreshed cache must hold the freshly resolved working loopback address: {stale_host_cache:?}"
        );
        // When allow_dns_refresh == false (close_session), dead cached hostname IP still clears cache
        let mut close_host_cache = vec![blackhole_addr];
        let close_res = connect_http_stream_with_deadline(
            &localhost_url,
            Instant::now() + Duration::from_millis(500),
            None,
            Some(&mut close_host_cache),
            false,
        );
        assert!(close_res.is_err());
        assert!(
            close_host_cache.is_empty(),
            "failed cached hostname connect must invalidate stale cache even when refresh=false"
        );

        // 3. Cooperative shutdown MUST abort stalled/blackholed TCP connect promptly (< 300ms)
        let stall_url = parse_http_url("http://192.0.2.1:81/mcp").unwrap();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_flip = Arc::clone(&cancel_flag);
        let flipper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            cancel_flip.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let res = connect_http_stream_with_deadline(
            &stall_url,
            Instant::now() + Duration::from_secs(10),
            Some(Arc::clone(&cancel_flag)),
            None,
            true,
        );
        let elapsed = started.elapsed();
        flipper.join().unwrap();
        assert!(res.is_err());
        assert!(
            elapsed < Duration::from_millis(300),
            "connect_http_stream_with_deadline must abort promptly on shutdown, took {elapsed:?}"
        );

        // Pre-set shutdown must immediately return Interrupted without waiting or touching DNS
        let preset_flag = Arc::new(AtomicBool::new(true));
        let dns_url = parse_http_url("http://nonexistent.invalid:80/mcp").unwrap();
        let preset_err = match connect_http_stream_with_deadline(
            &dns_url,
            Instant::now() + Duration::from_secs(10),
            Some(preset_flag),
            None,
            true,
        ) {
            Ok(_) => panic!("pre-set shutdown must fail connect"),
            Err(e) => e,
        };
        assert_eq!(preset_err.kind(), io::ErrorKind::Interrupted);

        // 4. OWS-only trimming on media_type_base / parse_qvalue / negotiate_accept_headers
        assert_eq!(
            media_type_base(" \tapplication/json\t ; charset=utf-8"),
            "application/json"
        );
        assert_eq!(parse_qvalue(" \t0.75\t "), Some(750));
        assert_eq!(parse_qvalue("\x0b0.5"), None);
        let neg = negotiate_accept_headers(
            [" \tapplication/json\t ; \tq\t = \t0.5\t , text/event-stream;q=0.9"].into_iter(),
        );
        assert_eq!(neg.json_q, 500);
        assert_eq!(neg.sse_q, 900);

        accept_stop.store(true, Ordering::Relaxed);
        let _ = accept_thread.join();
    }

    #[test]
    fn round3_idle_http_session_polls_step_up_dir_and_extends_ttl_before_reap() {
        use crate::lease::{mint_step_up_approval, KeyMode, StepUpGrant};
        use crate::state::{verify_receipt_with_options, VerifyOptions};
        use ed25519_dalek::SigningKey;
        use rusqlite::Connection;
        use tempfile::tempdir;

        struct SimpleMockUpstream {
            queued: VecDeque<Value>,
        }
        impl JsonRpcTransport for SimpleMockUpstream {
            fn read_message(&mut self) -> io::Result<Option<Value>> {
                Ok(self.queued.pop_front())
            }
            fn write_message(&mut self, msg: &Value) -> io::Result<()> {
                let id = msg.get("id").cloned().unwrap_or(json!(1));
                let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let reply = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "idle-stepup-mock", "version": "1.0" }
                        }
                    }),
                    "ping" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {}
                    }),
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {}
                    }),
                };
                self.queued.push_back(reply);
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let step_up_dir = dir.path().join("approvals");
        fs::create_dir_all(&step_up_dir).unwrap();
        let db_path = dir.path().join("idle_step_up.sqlite");

        let op_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());

        // Short 1-second initial TTL with live wall clock (no reference_time, no max_cumulative_bytes
        // so `initialize` stays on hop 0 and root_lease_hash matches active_lease_hash).
        let policy = PolicySpec::from_toml_str(
            r#"
policy_id = "r3_idle_http_stepup"

[data]
max_records = 10
max_frame_bytes = 65536
max_text_bytes = 2048
block_non_text_content = true

[scope]
allowed_tenants = ["tenant_acme"]
require_explicit_scope_args = true

[time]
lease_ttl_secs = 3

[tools]
allowed_tools = ["dummy_tool"]
max_calls = 5
initial_state = "init"
"#,
        )
        .unwrap();

        let proxy_cfg = ProxyConfig {
            db_path: Some(db_path.clone()),
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            step_up_dir: Some(step_up_dir.clone()),
            ..ProxyConfig::default()
        };
        let serve_cfg = HttpServeConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            io_timeout: Duration::from_secs(5),
            session_idle_timeout: Duration::from_secs(30),
            ..Default::default()
        };

        let server = StreamableHttpServer::bind_with_upstream_factory(
            policy,
            proxy_cfg,
            || {
                Ok(Box::new(SimpleMockUpstream {
                    queued: VecDeque::new(),
                }) as Box<dyn JsonRpcTransport + Send>)
            },
            serve_cfg,
        )
        .unwrap()
        .spawn();
        let url = format!("http://{}/mcp", server.local_addr());

        // 1. Initialize HTTP session (starts 1-second lease TTL)
        let init_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "r3-idle-test", "version": "1.0" }
            }
        }))
        .unwrap();
        let (st_init, hdrs_init, _) =
            http_post_json(&url, &[], &init_body, 8192, Duration::from_secs(5)).unwrap();
        assert_eq!(st_init, 200);
        let sid = single_header_ci(&hdrs_init, "mcp-session-id")
            .unwrap()
            .expect("initialize must return Mcp-Session-Id")
            .to_string();

        // 2. Read (trajectory_id, root_lease_hash) from SQLite and drop operator StepUpApproval
        //    extending TTL by +30s while the HTTP session sits completely IDLE!
        let conn = Connection::open(&db_path).unwrap();
        let (traj_id, root_lease_hash): (String, String) = conn
            .query_row(
                "SELECT trajectory_id, root_lease_hash FROM trajectories LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        drop(conn);

        let approval = mint_step_up_approval(
            &op_sk,
            traj_id,
            root_lease_hash,
            StepUpGrant {
                extend_ttl_secs: 30,
                ..Default::default()
            },
            "operator extended idle HTTP session TTL",
            Timestamp::now(),
            60,
        )
        .unwrap();
        fs::write(
            step_up_dir.join("01_extend_ttl.json"),
            serde_json::to_vec_pretty(&approval).unwrap(),
        )
        .unwrap();

        // 3. Wait past the original 3s TTL with ZERO client requests!
        //    Using a 3s initial TTL gives ample headroom on busy CI VMs for initialize +
        //    step-up file creation + 100ms idle poll before the 250ms background reaper
        //    fires; without idle step-up polling, the session would be reaped around t=3.0s
        //    and ping would return 404 session_not_found.
        thread::sleep(Duration::from_millis(3600));

        // 4. Send ping on the SAME Mcp-Session-Id — MUST succeed with 200 OK!
        let ping_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping",
            "params": {}
        }))
        .unwrap();
        let (st_ping, _, ping_resp_bytes) = http_post_json(
            &url,
            &[("Mcp-Session-Id".into(), sid)],
            &ping_body,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            st_ping,
            200,
            "idle HTTP session must absorb extend_ttl_secs step-up before reaping, got {st_ping}: {}",
            String::from_utf8_lossy(&ping_resp_bytes)
        );
        let ping_val: Value = serde_json::from_slice(&ping_resp_bytes).unwrap();
        assert_eq!(ping_val.get("result"), Some(&json!({})));

        let receipts = server.join().unwrap();
        assert_eq!(receipts.len(), 1);
        let report = verify_receipt_with_options(
            &receipts[0],
            &VerifyOptions {
                trusted_pubkey_hex: Some(op_pk_hex),
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert!(report.layer1_structural_ok);
        assert!(report.layer2_semantic_replay_ok);
        assert!(report.layer2_recount_ok);
        assert!(
            receipts[0]
                .events
                .iter()
                .any(|e| e.event_type == "operator/step_up"),
            "receipt must contain idle-ingested operator/step_up event"
        );
        assert_eq!(receipts[0].lease_chain.len(), 2);
    }

    #[test]
    fn round3_write_all_with_deadline_enforces_shutdown_and_deadline() {
        // Helper: saturate both peer TCP receive + local send kernel buffers deterministically
        // across macOS, Linux, and Windows (whose loopback auto-tuning can buffer >16 MiB).
        fn saturate_tcp_send_buffer(stream: &mut TcpStream) {
            let chunk = vec![b'A'; 256 * 1024];
            stream.set_nonblocking(true).unwrap();
            let mut written = 0usize;
            while written < 256 * 1024 * 1024 {
                match stream.write(&chunk) {
                    Ok(0) => break,
                    Ok(n) => written += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("unexpected error while saturating TCP buffer: {e}"),
                }
            }
            stream.set_nonblocking(false).unwrap();
        }

        // 1. Shutdown flip aborts blocked write on a full TCP send buffer promptly
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (_peer_unread, _) = listener.accept().unwrap();
        saturate_tcp_send_buffer(&mut client);

        let payload = vec![b'B'; 1024 * 1024];
        let shutdown = Arc::new(AtomicBool::new(false));
        let flip = Arc::clone(&shutdown);
        let flipper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            flip.store(true, Ordering::SeqCst);
        });
        let t0 = Instant::now();
        let err = write_all_with_deadline(
            &mut client,
            &payload,
            Instant::now() + Duration::from_secs(10),
            Some(&shutdown),
        )
        .expect_err("blocked write must abort when shutdown flips");
        let elapsed = t0.elapsed();
        flipper.join().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(
            elapsed < Duration::from_millis(1500),
            "write_all_with_deadline took too long to honor shutdown: {elapsed:?}"
        );

        // 2. Wall-clock deadline expiry aborts blocked write with TimedOut
        let mut client2 = TcpStream::connect(addr).unwrap();
        let (_peer_unread2, _) = listener.accept().unwrap();
        saturate_tcp_send_buffer(&mut client2);

        let t1 = Instant::now();
        let err2 = write_all_with_deadline(
            &mut client2,
            &payload,
            Instant::now() + Duration::from_millis(120),
            None,
        )
        .expect_err("blocked write must time out at wall-clock deadline");
        let elapsed2 = t1.elapsed();
        assert_eq!(err2.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed2 < Duration::from_millis(1500),
            "write_all_with_deadline exceeded deadline: {elapsed2:?}"
        );

        // 3. Already-expired deadline returns TimedOut immediately even for tiny buffer
        let err3 = write_all_with_deadline(&mut client2, b"hi", Instant::now(), None)
            .expect_err("already-expired deadline must fail immediately");
        assert_eq!(err3.kind(), io::ErrorKind::TimedOut);
    }
}
