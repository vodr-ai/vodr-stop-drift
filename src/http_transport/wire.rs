#[cfg(test)]
use super::DEFAULT_HTTP_IO_TIMEOUT;
use super::{
    HttpRawResponse, HttpServeConfig, HttpTransportError, UpstreamTarget,
    MAX_ADMIN_BEARER_TOKEN_BYTES, MAX_HTTP_CHUNKS, MAX_HTTP_HEADERS, MAX_HTTP_HEADER_BYTES,
    MAX_HTTP_IO_TIMEOUT, MAX_HTTP_MAX_CONNECTIONS, MAX_HTTP_MAX_SESSIONS,
    MAX_HTTP_REQUEST_LINE_BYTES, MAX_HTTP_SESSION_IDLE_TIMEOUT, MAX_SSE_EVENTS,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Maximum number of interim `1xx` HTTP responses (excluding `101`) skipped before a final status.
const MAX_INTERIM_RESPONSES: usize = 4;

/// Maximum byte length of a single chunk-size header line.
pub(super) const MAX_CHUNK_LINE_BYTES: usize = 64;

/// Maximum byte length of chunked trailers after the terminating `0\r\n` chunk.
const MAX_TRAILER_BYTES: usize = 4096;

/// Maximum number of trailer lines after the terminating `0\r\n` chunk.
const MAX_TRAILER_LINES: usize = 32;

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
pub(super) fn verify_bearer_constant_time(provided: &str, expected: &str) -> bool {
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

/// Constant-time secret string equality comparison backed by a per-process random-keyed BLAKE3 MAC.
pub(super) fn constant_time_eq_secret(a: &str, b: &str) -> bool {
    verify_bearer_constant_time(a, b)
}

/// Return `true` iff `host` is `"localhost"` (case-insensitive) or a loopback IP literal
/// (`127.0.0.0/8`, `::1`, or canonical IPv4-mapped loopback).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let trimmed = trim_http_ows(host);
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    IpAddr::from_str(stripped).is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Visible ASCII printable token bytes only (`0x21..=0x7e`; rejects empty, whitespace, and controls).
pub(crate) fn is_valid_bearer_token(tok: &str) -> bool {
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

pub(super) fn validate_outbound_header(name: &str, value: &str) -> io::Result<()> {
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

pub(super) fn is_valid_session_id(sid: &str) -> bool {
    !sid.is_empty() && sid.len() <= 128 && sid.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

pub(super) fn deadline_after(timeout: Duration) -> io::Result<Instant> {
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

pub(super) fn bounded_deadline_fallback(dur: Duration) -> Instant {
    let capped = dur.min(MAX_HTTP_IO_TIMEOUT);
    Instant::now()
        .checked_add(capped)
        .unwrap_or_else(Instant::now)
}

pub(super) fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Owned `TcpStream` wrapper that enforces an absolute wall-clock `deadline` and optional
/// cooperative `shutdown` flag on EVERY `read()` and `write()` syscall.
///
/// Placed **inside** `rustls::StreamOwned` so TLS handshakes, request writes, and slowloris
/// response/SSE reads all shrink per-syscall timeouts strictly against `deadline` without
/// `rustls::complete_io` ever swallowing Unix `WouldBlock` timeouts or looping on shutdown.
pub(super) struct DeadlineTcpStream {
    stream: TcpStream,
    deadline: Instant,
    shutdown: Option<Arc<AtomicBool>>,
    session_shutdown: Option<Arc<AtomicBool>>,
    shutdown_error_kind: io::ErrorKind,
}

impl DeadlineTcpStream {
    pub(super) fn new(
        stream: TcpStream,
        deadline: Instant,
        shutdown: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            stream,
            deadline,
            shutdown,
            session_shutdown: None,
            shutdown_error_kind: io::ErrorKind::Interrupted,
        }
    }

    pub(super) fn with_shutdown_error_kind(mut self, kind: io::ErrorKind) -> Self {
        self.shutdown_error_kind = kind;
        self
    }

    pub(super) fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    pub(super) fn set_session_shutdown(&mut self, shutdown: Arc<AtomicBool>) {
        self.session_shutdown = Some(shutdown);
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }

    pub(super) fn get_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }

    pub(super) fn take_shutdowns(&mut self) -> (Option<Arc<AtomicBool>>, Option<Arc<AtomicBool>>) {
        (self.shutdown.take(), self.session_shutdown.take())
    }

    pub(super) fn restore_shutdowns(
        &mut self,
        saved: (Option<Arc<AtomicBool>>, Option<Arc<AtomicBool>>),
    ) {
        self.shutdown = saved.0;
        self.session_shutdown = saved.1;
    }

    pub(super) fn is_shutdown(&self) -> bool {
        self.shutdown
            .as_ref()
            .is_some_and(|s| s.load(Ordering::Relaxed))
            || self
                .session_shutdown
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
                "HTTP socket deadline exceeded",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP socket deadline exceeded",
            ));
        }
        Ok(
            if self.shutdown.is_some() || self.session_shutdown.is_some() {
                remaining.min(Duration::from_millis(200))
            } else {
                remaining
            },
        )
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

    pub(super) fn into_io_error(self) -> io::Error {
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

pub(super) fn parse_http_request_with_deadline<R: BufRead>(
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

/// Strictly parse an HTTP/1.1 (or HTTP/1.0) response from `reader` with anti-smuggling checks,
/// interim `1xx` response skipping (max 4, excluding `101`), `HEAD` `Content-Length` handling,
/// and strict `max_response_bytes` enforcement.
#[cfg(test)]
pub(super) fn parse_http_response<R: BufRead>(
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

pub(super) fn parse_http_response_with_deadline<R: BufRead>(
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

pub(super) fn header_value_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(super) fn single_header_ci<'a>(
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

pub(super) fn media_type_base(content_type: &str) -> &str {
    trim_http_ows(content_type.split(';').next().unwrap_or(content_type))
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
    if config.bearer_token.is_some() && config.jwt_auth.is_some() {
        return Err(HttpTransportError::InvalidConfig(
            "configure either bearer_token or jwt_auth for client authentication, not both".into(),
        ));
    }

    if !config.listen_addr.ip().is_loopback() {
        if !config.allow_non_loopback {
            return Err(HttpTransportError::UnsafeBind(format!(
                "refusing to bind non-loopback address {} without allow_non_loopback=true and client authentication (bearer_token or jwt_auth)",
                config.listen_addr
            )));
        }
        let has_token = config
            .bearer_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
        let has_jwt = config.jwt_auth.is_some();
        if !has_token && !has_jwt {
            return Err(HttpTransportError::UnsafeBind(format!(
                "refusing to bind non-loopback address {} without a non-empty bearer_token or jwt_auth",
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

    if let Some(ref jwt) = config.jwt_auth {
        jwt.validate()
            .map_err(|e| HttpTransportError::InvalidConfig(e.to_string()))?;
    }

    if let Some(ref meta) = config.oauth_metadata {
        meta.validate()
            .map_err(|e| HttpTransportError::InvalidConfig(e.to_string()))?;
    }

    if let Some(ref admin_tok) = config.admin_bearer_token {
        if admin_tok.is_empty()
            || admin_tok.len() > MAX_ADMIN_BEARER_TOKEN_BYTES
            || !admin_tok.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(HttpTransportError::InvalidConfig(format!(
                "admin_bearer_token must be 1..={MAX_ADMIN_BEARER_TOKEN_BYTES} visible ASCII bytes (0x21..=0x7e; no whitespace or controls)"
            )));
        }
        if let Some(ref client_tok) = config.bearer_token {
            if verify_bearer_constant_time(admin_tok, client_tok) {
                return Err(HttpTransportError::InvalidConfig(
                    "admin_bearer_token must not equal client bearer_token (fail-closed privilege separation)".into(),
                ));
            }
        }
    }

    if let Some(ref raw_url) = config.step_up_webhook_url {
        let parsed = parse_http_url(raw_url).map_err(|e| {
            HttpTransportError::InvalidConfig(format!("invalid step_up_webhook_url: {e}"))
        })?;
        if !parsed.is_https
            && !(config.allow_insecure_loopback_webhook && is_loopback_host(&parsed.host))
        {
            return Err(HttpTransportError::InvalidConfig(
                "step_up_webhook_url must use https:// (plain http:// is permitted only for loopback hosts with allow_insecure_loopback_webhook=true)".into(),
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
    const RESERVED_ENDPOINT_PATHS: &[&str] = &[
        "/healthz",
        "/readyz",
        "/.well-known/oauth-protected-resource",
        "/metrics",
        "/admin/step-up",
    ];
    let normalized_endpoint_path = config.endpoint_path.trim_end_matches('/');
    if RESERVED_ENDPOINT_PATHS.contains(&config.endpoint_path.as_str())
        || RESERVED_ENDPOINT_PATHS.contains(&normalized_endpoint_path)
    {
        return Err(HttpTransportError::InvalidConfig(format!(
            "endpoint_path '{}' collides with a reserved built-in route ({})",
            config.endpoint_path,
            RESERVED_ENDPOINT_PATHS.join(", ")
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

pub(super) fn validate_upstream_target(
    upstream: &UpstreamTarget,
) -> Result<(), HttpTransportError> {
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
    validate_host_header_for_scheme(host_header, bound_addr, local_addr, allowed_hosts, 80)
}

pub(super) fn validate_host_header_for_scheme(
    host_header: &str,
    bound_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    allowed_hosts: &BTreeSet<String>,
    default_port: u16,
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

    // Strict RFC 9110 port matching for local/portless bindings: non-default ports require explicit `:port`.
    let port_matches_expected = match opt_port {
        Some(p) => p == expected_port,
        None => expected_port == default_port,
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

pub(super) fn extract_bearer_token(req: &ParsedHttpRequest) -> Option<&str> {
    let Ok(Some(auth_hdr)) = req.single_header("authorization") else {
        return None;
    };
    let trimmed_hdr = trim_http_ows(auth_hdr);
    let prefix = trimmed_hdr.get(..7)?;
    if !prefix.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let provided = trim_http_ows(&trimmed_hdr[7..]);
    if provided.is_empty() {
        return None;
    }
    Some(provided)
}

pub(super) fn check_bearer_auth(req: &ParsedHttpRequest, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let Some(provided) = extract_bearer_token(req) else {
        return false;
    };
    verify_bearer_constant_time(provided, expected)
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

pub(super) fn write_all_with_deadline(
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

fn format_http_response_bytes(
    status: u16,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<Vec<u8>> {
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
    Ok(buf)
}

pub(super) fn write_http_response_with_deadline(
    stream: &mut TcpStream,
    status: u16,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<()> {
    let buf = format_http_response_bytes(status, content_type, extra_headers, body)?;
    write_all_with_deadline(stream, &buf, deadline, shutdown)
}

pub(super) fn write_http_response_to_stream(
    stream: &mut super::tls::ServerStream,
    status: u16,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    deadline: Instant,
    shutdown: Option<&AtomicBool>,
) -> io::Result<()> {
    let buf = format_http_response_bytes(status, content_type, extra_headers, body)?;
    match shutdown {
        Some(flag) => stream.write_all_deadline(&buf, deadline, Some(flag)),
        None => stream.write_all_deadline_ignoring_shutdown(&buf, deadline),
    }
}

pub(super) fn write_json_error_to_stream(
    stream: &mut super::tls::ServerStream,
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
    write_http_response_to_stream(
        stream,
        status,
        Some("application/json"),
        extra_headers,
        &body,
        deadline,
        shutdown,
    )
}

#[cfg(test)]
pub(super) fn write_http_response(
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

pub(super) fn write_json_error_with_deadline(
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
pub(super) struct AcceptNegotiation {
    pub(super) json_q: u16,
    pub(super) sse_q: u16,
}

impl AcceptNegotiation {
    pub(super) fn is_acceptable(&self) -> bool {
        self.json_q > 0 || self.sse_q > 0
    }

    pub(super) fn allows_json(&self) -> bool {
        self.json_q > 0
    }

    pub(super) fn allows_sse(&self) -> bool {
        self.sse_q > 0
    }

    pub(super) fn prefers_sse_for_single(&self) -> bool {
        self.sse_q > self.json_q
    }
}

/// Parse an RFC 9110 §12.4.2 quality value `qvalue` into integer milli-units (`0..=1000`).
pub(super) fn parse_qvalue(raw: &str) -> Option<u16> {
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
pub(super) fn negotiate_accept_headers<'a, I>(accept_headers: I) -> AcceptNegotiation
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

pub(super) fn encode_sse_frames(messages: &[Value]) -> Vec<u8> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_serve_config_rejects_reserved_builtin_endpoint_paths() {
        for reserved in [
            "/healthz",
            "/healthz/",
            "/readyz",
            "/readyz/",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/",
            "/metrics",
            "/metrics/",
            "/admin/step-up",
            "/admin/step-up/",
        ] {
            let cfg = HttpServeConfig {
                endpoint_path: reserved.to_string(),
                ..HttpServeConfig::default()
            };
            let err = validate_serve_config(&cfg).expect_err(&format!(
                "reserved endpoint_path '{reserved}' must be rejected"
            ));
            assert!(
                matches!(err, HttpTransportError::InvalidConfig(_)),
                "expected InvalidConfig for '{reserved}', got: {err:?}"
            );
        }

        for allowed in ["/mcp", "/", "/v1/mcp", "/metrics-mcp", "/healthz2"] {
            let cfg = HttpServeConfig {
                endpoint_path: allowed.to_string(),
                ..HttpServeConfig::default()
            };
            validate_serve_config(&cfg)
                .unwrap_or_else(|e| panic!("non-reserved endpoint_path '{allowed}' failed: {e}"));
        }
    }
}
