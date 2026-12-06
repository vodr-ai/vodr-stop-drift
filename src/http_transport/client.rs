use super::wire::{
    deadline_after, header_value_ci, is_loopback_host, is_valid_bearer_token, is_valid_session_id,
    media_type_base, parse_http_response_with_deadline, parse_http_url, parse_sse_json_events,
    single_header_ci, trim_http_ows, validate_outbound_header, DeadlineTcpStream, ParsedUrl,
};
use super::{HttpRawResponse, DEFAULT_HTTP_IO_TIMEOUT, MAX_HTTP_IO_TIMEOUT};
use crate::policy::PiiClass;
use crate::prune::redact_pii_string;
use crate::transport::{JsonRpcTransport, DEFAULT_MAX_FRAME_BYTES};
use rustls::pki_types::ServerName;
use serde_json::Value;
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Upper bound on upstream `DELETE` close-session HTTP timeout.
const MAX_CLOSE_SESSION_TIMEOUT: Duration = Duration::from_secs(2);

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

pub(super) enum ClientStream {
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

pub(super) fn connect_addrs_with_deadline(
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

/// Verify that resolved socket addresses honor the loopback invariant whenever an insecure plain
/// `http://` URL targets a loopback host (such as `localhost`), blocking `/etc/hosts` overrides
/// and DNS rebinding to non-loopback IPs before any TCP `connect()` is attempted.
fn validate_resolved_addrs_for_scheme(
    is_https: bool,
    host: &str,
    addrs: &[SocketAddr],
) -> io::Result<()> {
    if !is_https && is_loopback_host(host) {
        for addr in addrs {
            if !addr.ip().to_canonical().is_loopback() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing plain HTTP connection for loopback host '{host}': resolved non-loopback address {addr}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn connect_http_stream_with_deadline(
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
        _ => {
            let resolved = resolve_host_addrs_with_deadline(
                &url.host,
                url.port,
                deadline,
                shutdown.as_deref(),
            )?;
            validate_resolved_addrs_for_scheme(url.is_https, &url.host, &resolved)?;
            resolved
        }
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
                        validate_resolved_addrs_for_scheme(url.is_https, &url.host, &fresh)?;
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
pub(crate) fn http_request_with_options(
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
        req_buf.extend_from_slice(
            concat!(
                "User-Agent: lease-proxy/",
                env!("CARGO_PKG_VERSION"),
                "\r\n"
            )
            .as_bytes(),
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn validate_resolved_addrs_for_scheme_blocks_non_loopback_plain_http_localhost() {
        let lo4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        let lo6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080);
        let mapped_lo = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 8080);
        let pub4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 8080);
        let priv4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 8080);
        let mapped_pub = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            8080,
        );

        // Plain HTTP loopback hostname resolving only to canonical loopback IPs succeeds
        validate_resolved_addrs_for_scheme(false, "localhost", &[lo4, lo6, mapped_lo])
            .expect("canonical loopback resolved addrs must pass");
        validate_resolved_addrs_for_scheme(false, "127.0.0.1", &[lo4])
            .expect("loopback IPv4 literal must pass");

        // Plain HTTP loopback hostname resolving to ANY non-loopback IP fails closed
        for bad_set in [
            vec![pub4],
            vec![lo4, priv4],
            vec![mapped_pub],
            vec![lo6, mapped_pub],
        ] {
            let err = validate_resolved_addrs_for_scheme(false, "LOCALHOST", &bad_set)
                .expect_err("non-loopback resolved IP for plain HTTP localhost must fail closed");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        // HTTPS and non-loopback HTTP upstreams are unaffected
        validate_resolved_addrs_for_scheme(true, "localhost", &[pub4])
            .expect("HTTPS validates server certificate/hostname");
        validate_resolved_addrs_for_scheme(false, "mcp-upstream.internal", &[priv4])
            .expect("non-loopback HTTP upstream hostnames remain permitted");
    }
}
