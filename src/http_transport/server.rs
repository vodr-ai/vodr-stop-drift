use super::client::{http_request_with_options, HttpClientTransport};
use super::tls::{accept_server_stream, build_tls_server_config, ServerStream};
use super::wire::{
    bounded_deadline_fallback, check_bearer_auth, constant_time_eq_secret, encode_sse_frames,
    extract_bearer_token, is_valid_session_id, media_type_base, negotiate_accept_headers,
    parse_http_request_with_deadline, parse_qvalue, trim_http_ows, validate_host_header_for_scheme,
    validate_origin_header, validate_serve_config, validate_upstream_target,
    verify_bearer_constant_time, write_http_response_to_stream, write_json_error_to_stream,
    write_json_error_with_deadline, HttpParseError, ParsedHttpRequest,
};
use super::{
    HttpServeConfig, HttpTransportError, SessionCancelHook, SpawnedUpstream, UpstreamTarget,
    MAX_RETAINED_RECEIPTS, MAX_STEP_UP_HTTP_BODY_BYTES,
};
use crate::auth::{
    build_caller_attenuation_plan_for_bounds, format_www_authenticate_header,
    render_oauth_protected_resource_json, AuthError, CallerAttenuationPlan, JwksSource,
    JwtVerifier, VerifiedJwtCaller,
};
use crate::lease::{
    validate_attenuation_on_bounds, verify_lease_token, ActiveBounds, KeyMode, StepUpApproval,
};
use crate::policy::{PolicySpec, MAX_LEASE_TTL_SECS};
use crate::proxy::{
    LiveStepUpRequest, ProxyConfig, ProxySession, ShutdownSignalGuard, StepUpAlertEvent,
    StepUpAppliedReceipt, LIVE_STEP_UP_CANCELLED, LIVE_STEP_UP_PENDING,
};
use crate::state::ComplianceReceipt;
use crate::transport::{JsonRpcTransport, StdioTransport};
use jiff::{SignedDuration, Timestamp};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Maximum concurrent workers spawned to close reaped or shutting-down sessions.
const MAX_PARALLEL_SESSION_CLOSERS: usize = 8;

/// Bounded queue capacity for the dedicated asynchronous session reaper background thread.
const ASYNC_REAPER_QUEUE_CAPACITY: usize = 64;

/// Bounded queue capacity for asynchronous step-up alert webhook delivery.
const STEP_UP_WEBHOOK_QUEUE_CAPACITY: usize = 64;

/// Per-session live step-up channel capacity.
const LIVE_STEP_UP_CHANNEL_CAPACITY: usize = 16;

/// Per-session standalone `GET /mcp` SSE notification queue capacity.
const SSE_NOTIFY_CHANNEL_CAPACITY: usize = 64;

/// Keepalive comment interval on standalone `GET /mcp` SSE streams.
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Short write timeout for fast `503 Service Unavailable` rejections in the accept loop.
const BUSY_503_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// Bounded shutdown wait for worker/connection joins during session/server teardown.
const BOUNDED_SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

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

pub(super) fn write_receipt_atomic_no_symlink(
    target: &Path,
    receipt: &ComplianceReceipt,
) -> io::Result<()> {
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

pub(super) enum BridgeEvent {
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
                    if idle_ticks >= 2 {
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

pub(super) struct SessionBridge {
    pub(super) req_tx: Option<SyncSender<Value>>,
    pub(super) event_rx: Option<Receiver<BridgeEvent>>,
    pub(super) shutdown: Arc<AtomicBool>,
    pub(super) cancel_hook: Option<SessionCancelHook>,
    pub(super) live_lease_expiry_ms: Arc<AtomicI64>,
    pub(super) worker_exited: Arc<AtomicBool>,
    pub(super) worker: Option<JoinHandle<Option<ComplianceReceipt>>>,
}

struct SpawnedSessionBridge {
    bridge: SessionBridge,
    trajectory_id: String,
    live_step_up_tx: SyncSender<LiveStepUpRequest>,
    sse_notify_rx: Receiver<Value>,
}

impl SessionBridge {
    fn spawn(
        session_id: String,
        policy: PolicySpec,
        proxy_config: ProxyConfig,
        upstream_factory: ManagedUpstreamFactory,
        session_counter: &AtomicUsize,
        step_up_alert_tx: Option<SyncSender<StepUpAlertEvent>>,
    ) -> Result<SpawnedSessionBridge, HttpTransportError> {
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
        let (live_step_up_tx, live_step_up_rx) =
            mpsc::sync_channel::<LiveStepUpRequest>(LIVE_STEP_UP_CHANNEL_CAPACITY);
        let (sse_notify_tx, sse_notify_rx) =
            mpsc::sync_channel::<Value>(SSE_NOTIFY_CHANNEL_CAPACITY);

        // Validate session creation synchronously so configuration/policy errors surface immediately
        let mut session = match ProxySession::new(&policy, session_proxy_config) {
            Ok(s) => {
                let s = s
                    .with_live_lease_expiry(Arc::clone(&live_lease_expiry_ms))
                    .with_live_step_up_receiver(live_step_up_rx)
                    .with_sse_notification_sender(sse_notify_tx);
                if let Some(alert_tx) = step_up_alert_tx {
                    s.with_step_up_alert_sender(alert_tx)
                } else {
                    s
                }
            }
            Err(err) => {
                shutdown.store(true, Ordering::SeqCst);
                if let Some(ref hook) = cancel_hook {
                    (hook)();
                }
                return Err(HttpTransportError::Proxy(err));
            }
        };
        let trajectory_id = session.trajectory_id().to_string();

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

        Ok(SpawnedSessionBridge {
            bridge: Self {
                req_tx: Some(req_tx),
                event_rx: Some(event_rx),
                shutdown,
                cancel_hook,
                live_lease_expiry_ms,
                worker_exited,
                worker: Some(handle),
            },
            trajectory_id,
            live_step_up_tx,
            sse_notify_rx,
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
pub(super) struct SessionEntry {
    pub(super) bridge: Arc<Mutex<SessionBridge>>,
    pub(super) shutdown: Arc<AtomicBool>,
    pub(super) cancel_hook: Option<SessionCancelHook>,
    pub(super) worker_exited: Arc<AtomicBool>,
    pub(super) in_flight: Arc<AtomicBool>,
    pub(super) last_active_ms: Arc<AtomicI64>,
    pub(super) live_lease_expiry_ms: Arc<AtomicI64>,
    pub(super) trajectory_id: String,
    pub(super) live_step_up_tx: SyncSender<LiveStepUpRequest>,
    pub(super) sse_notify_rx: Arc<Mutex<Receiver<Value>>>,
    pub(super) sse_attached: Arc<AtomicBool>,
    pub(super) owner_principal_hash: Option<String>,
}

impl SessionEntry {
    fn signal_abort(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(ref hook) = self.cancel_hook {
            (hook)();
        }
    }

    pub(super) fn is_expired_or_idle(
        &self,
        now_epoch_ms: i64,
        idle_timeout: Duration,
        expiry_grace_ms: i64,
    ) -> bool {
        if self.worker_exited.load(Ordering::Acquire) {
            return true;
        }
        // Never reap an actively in-flight turn on lease-TTL or idle timeout alone; let
        // ProxySession finish the turn and emit its canonical signed `lease_expired` rejection.
        if self.in_flight.load(Ordering::Acquire) {
            return false;
        }
        let expiry_ms = self.live_lease_expiry_ms.load(Ordering::Acquire);
        let grace_ms = expiry_grace_ms.max(0);
        let is_expired = now_epoch_ms > expiry_ms.saturating_add(grace_ms);
        let idle_ms = i64::try_from(idle_timeout.as_millis()).unwrap_or(i64::MAX);
        let last_active_ms = self.last_active_ms.load(Ordering::Acquire);
        let is_idle = now_epoch_ms.saturating_sub(last_active_ms) >= idle_ms;
        is_expired || is_idle
    }
}

struct SessionTable {
    entries: BTreeMap<String, SessionEntry>,
    reserved_sessions: usize,
}

pub(super) struct ServerMetrics {
    pub(super) sessions_created_total: AtomicU64,
    pub(super) requests_total: AtomicU64,
    pub(super) blocked_total: AtomicU64,
    pub(super) receipts_written_total: AtomicU64,
    pub(super) step_ups_applied_total: Arc<AtomicU64>,
    pub(super) auth_failures_total: AtomicU64,
    pub(super) sse_streams_active: AtomicUsize,
    pub(super) webhook_sent_total: AtomicU64,
    pub(super) webhook_failed_total: AtomicU64,
}

impl ServerMetrics {
    fn new() -> Self {
        Self {
            sessions_created_total: AtomicU64::new(0),
            requests_total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            receipts_written_total: AtomicU64::new(0),
            step_ups_applied_total: Arc::new(AtomicU64::new(0)),
            auth_failures_total: AtomicU64::new(0),
            sse_streams_active: AtomicUsize::new(0),
            webhook_sent_total: AtomicU64::new(0),
            webhook_failed_total: AtomicU64::new(0),
        }
    }

    fn render_prometheus(&self, active_sessions: usize) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP lease_proxy_sessions_created_total Total MCP sessions created"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_sessions_created_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_sessions_created_total {}",
            self.sessions_created_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_requests_total Total MCP endpoint requests received"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_requests_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_requests_total {}",
            self.requests_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_blocked_total Total MCP requests or tool calls blocked by lease policy"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_blocked_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_blocked_total {}",
            self.blocked_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_receipts_written_total Total finalized compliance receipts persisted or collected"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_receipts_written_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_receipts_written_total {}",
            self.receipts_written_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_step_ups_applied_total Total live operator step-up approvals applied"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_step_ups_applied_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_step_ups_applied_total {}",
            self.step_ups_applied_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_auth_failures_total Total authentication and authorization failures"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_auth_failures_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_auth_failures_total {}",
            self.auth_failures_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_sse_streams_active Currently attached standalone GET SSE notification streams"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_sse_streams_active gauge");
        let _ = writeln!(
            out,
            "lease_proxy_sse_streams_active {}",
            self.sse_streams_active.load(Ordering::Acquire)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_webhook_sent_total Total step-up alert webhooks delivered successfully"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_webhook_sent_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_webhook_sent_total {}",
            self.webhook_sent_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_webhook_failed_total Total step-up alert webhook delivery failures"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_webhook_failed_total counter");
        let _ = writeln!(
            out,
            "lease_proxy_webhook_failed_total {}",
            self.webhook_failed_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP lease_proxy_active_sessions Currently active MCP sessions"
        );
        let _ = writeln!(out, "# TYPE lease_proxy_active_sessions gauge");
        let _ = writeln!(out, "lease_proxy_active_sessions {active_sessions}");
        out
    }
}

pub(super) struct SharedServerState {
    policy: PolicySpec,
    proxy_config: ProxyConfig,
    upstream_factory: ManagedUpstreamFactory,
    serve_config: HttpServeConfig,
    pub(super) tls_config: Option<Arc<rustls::ServerConfig>>,
    jwt_verifier: Option<Arc<JwtVerifier>>,
    admin_bearer_key: Option<String>,
    bound_addr: SocketAddr,
    pub(super) server_shutdown: Arc<AtomicBool>,
    jwt_shutdown: Arc<AtomicBool>,
    active_connections: AtomicUsize,
    active_sse_streams: AtomicUsize,
    session_counter: AtomicUsize,
    sessions: Mutex<SessionTable>,
    pub(super) receipts: Mutex<VecDeque<ComplianceReceipt>>,
    reaper_tx: Mutex<Option<SyncSender<Vec<SessionEntry>>>>,
    step_up_alert_tx: Mutex<Option<SyncSender<StepUpAlertEvent>>>,
    metrics: ServerMetrics,
}

fn post_expiry_step_up_grace_ms(state: &SharedServerState) -> i64 {
    if (state.serve_config.admin_bearer_token.is_some() || state.proxy_config.step_up_dir.is_some())
        && state.proxy_config.key_mode == KeyMode::OperatorPinned
        && state.proxy_config.signing_key.is_some()
    {
        let capped = state
            .serve_config
            .session_idle_timeout
            .min(Duration::from_secs(60));
        i64::try_from(capped.as_millis()).unwrap_or(60_000)
    } else {
        0
    }
}

fn max_sse_streams_for(max_connections: usize) -> usize {
    if max_connections <= 1 {
        0
    } else {
        (max_connections / 2).max(1)
    }
}

struct SseSlotGuard {
    state: Arc<SharedServerState>,
}

impl Drop for SseSlotGuard {
    fn drop(&mut self) {
        self.state.active_sse_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_sse_slot(state: &Arc<SharedServerState>) -> Option<SseSlotGuard> {
    let limit = max_sse_streams_for(state.serve_config.max_connections);
    if limit == 0 {
        return None;
    }
    let mut current = state.active_sse_streams.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return None;
        }
        match state.active_sse_streams.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(SseSlotGuard {
                    state: Arc::clone(state),
                });
            }
            Err(actual) => current = actual,
        }
    }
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

pub(super) fn record_receipt(state: &SharedServerState, receipt: ComplianceReceipt) {
    state
        .metrics
        .receipts_written_total
        .fetch_add(1, Ordering::Relaxed);
    let mut guard = state.receipts.lock().unwrap_or_else(|e| e.into_inner());
    while guard.len() >= MAX_RETAINED_RECEIPTS {
        guard.pop_front();
    }
    guard.push_back(receipt);
}

fn reap_expired_and_dead_locked(
    table: &mut SessionTable,
    now_epoch_ms: i64,
    idle_timeout: Duration,
    expiry_grace_ms: i64,
) -> Vec<SessionEntry> {
    let mut stale_ids = Vec::new();
    for (sid, entry) in &table.entries {
        if entry.is_expired_or_idle(now_epoch_ms, idle_timeout, expiry_grace_ms) {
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
    let grace_ms = post_expiry_step_up_grace_ms(state);
    let reaped = {
        let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        reap_expired_and_dead_locked(
            &mut table,
            Timestamp::now().as_millisecond(),
            state.serve_config.session_idle_timeout,
            grace_ms,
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

fn resource_metadata_url(cfg: &HttpServeConfig) -> Option<&str> {
    cfg.oauth_metadata
        .as_ref()
        .and_then(|m| m.resource_metadata_url.as_deref())
}

fn check_origin_csrf(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &SharedServerState,
) -> bool {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let origin_hdr = match req.single_header("origin") {
        Ok(opt) => opt,
        Err(_) => {
            let _ = write_json_error_to_stream(
                stream,
                403,
                &[],
                "origin_forbidden",
                "duplicate Origin headers rejected",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return false;
        }
    };
    if !validate_origin_header(origin_hdr, &state.serve_config.allowed_origins) {
        let _ = write_json_error_to_stream(
            stream,
            403,
            &[],
            "origin_forbidden",
            "Origin header rejected by CSRF protection",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return false;
    }
    true
}

fn is_blocked_mcp_response(val: &Value) -> bool {
    if let Some(err) = val.get("error").and_then(Value::as_object) {
        if let Some(code) = err.get("code").and_then(Value::as_i64) {
            if matches!(code, -32003..=-32001) {
                return true;
            }
        }
        if let Some(msg) = err.get("message").and_then(Value::as_str) {
            if msg.contains("blocked_by_lease_policy")
                || msg.contains("drift_blocked")
                || msg.contains("authorization_drift")
            {
                return true;
            }
        }
        if let Some(status) = err
            .get("data")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str)
        {
            if matches!(
                status,
                "blocked_by_lease_policy" | "drift_blocked" | "authorization_drift"
            ) {
                return true;
            }
        }
    }
    if let Some(res) = val.get("result").and_then(Value::as_object) {
        if let Some(sc) = res.get("structuredContent").and_then(Value::as_object) {
            if let Some(status) = sc.get("status").and_then(Value::as_str) {
                if matches!(
                    status,
                    "blocked_by_lease_policy" | "drift_blocked" | "authorization_drift"
                ) {
                    return true;
                }
                if status == "permission_denied"
                    && res.get("isError").and_then(Value::as_bool) == Some(true)
                    && sc.get("code").and_then(Value::as_i64) == Some(403)
                {
                    return true;
                }
            }
        }
        if res.get("isError").and_then(Value::as_bool) == Some(true) {
            if let Some(items) = res.get("content").and_then(Value::as_array) {
                for item in items {
                    if let Some(text) = item.get("text").and_then(Value::as_str) {
                        if text.contains("blocked_by_lease_policy")
                            || text.contains("drift_blocked")
                            || text.contains("authorization_drift")
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn check_session_owner(caller_binding_hash: Option<&str>, entry_owner_hash: Option<&str>) -> bool {
    match (entry_owner_hash, caller_binding_hash) {
        (Some(expected_hash), Some(actual_hash)) => {
            constant_time_eq_secret(actual_hash, expected_hash)
        }
        (Some(_), None) => false,
        (None, _) => true,
    }
}

fn accept_explicitly_includes_sse(req: &ParsedHttpRequest) -> bool {
    let mut saw_valid_sse = false;
    for raw_hdr in req.header_values("accept") {
        for range in raw_hdr.split(',') {
            let mut segs = range.split(';');
            let media = trim_http_ows(segs.next().unwrap_or(""));
            if !media.eq_ignore_ascii_case("text/event-stream") {
                continue;
            }
            let mut saw_q = false;
            let mut q_val = 1000u16;
            for param in segs {
                if let Some((pk, pv)) = param.split_once('=') {
                    if trim_http_ows(pk).eq_ignore_ascii_case("q") {
                        if saw_q {
                            return false;
                        }
                        saw_q = true;
                        match parse_qvalue(pv) {
                            Some(parsed) if parsed > 0 => q_val = parsed,
                            _ => return false,
                        }
                    }
                }
            }
            if q_val == 0 {
                return false;
            }
            saw_valid_sse = true;
        }
    }
    saw_valid_sse && negotiate_accept_headers(req.header_values("accept")).allows_sse()
}

struct SseAttachGuard {
    attached: Arc<AtomicBool>,
    state: Arc<SharedServerState>,
    metric_counted: bool,
}

impl Drop for SseAttachGuard {
    fn drop(&mut self) {
        if self.metric_counted {
            self.state
                .metrics
                .sse_streams_active
                .fetch_sub(1, Ordering::AcqRel);
        }
        self.attached.store(false, Ordering::Release);
    }
}

enum CallerPlanError {
    Auth(AuthError),
    ServerConfig(String),
}

fn compute_caller_plan_for_state(
    state: &SharedServerState,
    verifier: &JwtVerifier,
    caller: &VerifiedJwtCaller,
    wall_now: Timestamp,
    enforce_lease_token_expiry: bool,
) -> Result<CallerAttenuationPlan, CallerPlanError> {
    let is_pinned_clock =
        state.proxy_config.fixed_clock.is_some() || state.policy.time.reference_time.is_some();
    let session_now = state
        .proxy_config
        .fixed_clock
        .or(state.policy.time.reference_time)
        .unwrap_or(wall_now);

    let (eff_bounds, eff_exp_session) = if let Some(ref token) = state.proxy_config.lease_token {
        let trusted_hex = state
            .proxy_config
            .trusted_pubkey_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CallerPlanError::ServerConfig(
                    "lease_token requires a non-empty trusted_pubkey_hex".into(),
                )
            })?;
        if !enforce_lease_token_expiry {
            // Existing session requests (POST/GET/DELETE with Mcp-Session-Id) and GET /metrics:
            // verify signature, policy_hash, and monotonic bounds against base policy at
            // `token.issued_at` without rejecting after root `token.expires_at`. Live JWT
            // expiry (`wall_now < jwt_expires_at`) and canonical `owner_binding_hash` are still
            // strictly enforced below.
            let verified_root =
                verify_lease_token(token, &state.policy, trusted_hex, token.issued_at).map_err(
                    |e| {
                        CallerPlanError::ServerConfig(format!(
                            "lease token verification failed: {e}"
                        ))
                    },
                )?;
            let mut eff_bounds = verified_root.bounds;
            let root_exp = token.expires_at.min(verified_root.expires_at);
            if let Some(overrides) = state
                .proxy_config
                .runtime_overrides
                .as_ref()
                .filter(|ov| !ov.is_empty())
            {
                let ov_delta = overrides.to_attenuation_delta().map_err(|e| {
                    CallerPlanError::ServerConfig(format!("invalid runtime_overrides: {e}"))
                })?;
                let (next_bounds, _) = validate_attenuation_on_bounds(
                    &eff_bounds,
                    root_exp,
                    &ov_delta,
                    token.issued_at,
                )
                .map_err(|e| {
                    CallerPlanError::ServerConfig(format!(
                        "runtime_overrides attenuation failed: {e}"
                    ))
                })?;
                eff_bounds = next_bounds;
            }
            let jwt_expires_at = Timestamp::from_second(caller.expires_at).map_err(|_| {
                CallerPlanError::Auth(AuthError::InvalidClaim(
                    "'exp' claim is outside valid timestamp range".into(),
                ))
            })?;
            return build_caller_attenuation_plan_for_bounds(
                &eff_bounds,
                jwt_expires_at,
                caller,
                &verifier.config().claim_mapping,
                wall_now,
            )
            .map_err(CallerPlanError::Auth);
        }
        let verified_root = verify_lease_token(token, &state.policy, trusted_hex, session_now)
            .map_err(|e| {
                CallerPlanError::ServerConfig(format!("lease token verification failed: {e}"))
            })?;
        let effective_ttl_secs = state
            .policy
            .time
            .lease_ttl_secs
            .min(verified_root.bounds.time.lease_ttl_secs)
            .min(MAX_LEASE_TTL_SECS) as i64;
        let base_ttl_expires_at = session_now
            .checked_add(SignedDuration::from_secs(effective_ttl_secs))
            .unwrap_or(session_now);
        let mut eff_bounds = verified_root.bounds;
        let mut eff_expires_at = verified_root
            .expires_at
            .min(token.expires_at)
            .min(base_ttl_expires_at);
        if session_now > eff_expires_at {
            return Err(CallerPlanError::ServerConfig(format!(
                "lease token '{}' expired at {eff_expires_at}",
                token.token_id
            )));
        }
        if let Some(overrides) = state
            .proxy_config
            .runtime_overrides
            .as_ref()
            .filter(|ov| !ov.is_empty())
        {
            let ov_delta = overrides.to_attenuation_delta().map_err(|e| {
                CallerPlanError::ServerConfig(format!("invalid runtime_overrides: {e}"))
            })?;
            let (next_bounds, next_exp) =
                validate_attenuation_on_bounds(&eff_bounds, eff_expires_at, &ov_delta, session_now)
                    .map_err(|e| {
                        CallerPlanError::ServerConfig(format!(
                            "runtime_overrides attenuation failed: {e}"
                        ))
                    })?;
            eff_bounds = next_bounds;
            eff_expires_at = next_exp;
        }
        (eff_bounds, eff_expires_at)
    } else {
        let base_bounds = ActiveBounds::from_policy(&state.policy);
        let clamped_ttl_secs = state.policy.time.lease_ttl_secs.min(MAX_LEASE_TTL_SECS) as i64;
        let base_expires_at = session_now
            .checked_add(SignedDuration::from_secs(clamped_ttl_secs))
            .unwrap_or(session_now);
        (base_bounds, base_expires_at)
    };

    let eff_exp_wall = if is_pinned_clock {
        let rem_session = eff_exp_session.duration_since(session_now);
        wall_now.checked_add(rem_session).unwrap_or(wall_now)
    } else {
        eff_exp_session
    };

    let mut plan = build_caller_attenuation_plan_for_bounds(
        &eff_bounds,
        eff_exp_wall,
        caller,
        &verifier.config().claim_mapping,
        wall_now,
    )
    .map_err(CallerPlanError::Auth)?;

    if is_pinned_clock {
        if let Some(wall_exp) = plan.delta.expires_at {
            let rem_wall = wall_exp.duration_since(wall_now);
            let sess_exp = session_now
                .checked_add(rem_wall)
                .unwrap_or(session_now)
                .min(eff_exp_session);
            plan.delta.expires_at = Some(sess_exp);
        }
    }

    Ok(plan)
}

fn write_caller_plan_error(
    stream: &mut ServerStream,
    state: &SharedServerState,
    err: CallerPlanError,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let meta_url = resource_metadata_url(&state.serve_config);

    match err {
        CallerPlanError::Auth(auth_err) => {
            let status = auth_err.http_status_code();
            if status == 401 || status == 403 {
                state
                    .metrics
                    .auth_failures_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            let code = match status {
                401 => "unauthorized",
                403 => "insufficient_scope",
                503 => "auth_unavailable",
                _ => "auth_error",
            };
            let safe_msg: String = if matches!(auth_err, AuthError::JwksError(_)) {
                eprintln!(
                    "lease-proxy: JWKS verification error: {}",
                    crate::telemetry::scrub_telemetry_string(&auth_err.to_string(), 256)
                );
                "JWKS verification keys temporarily unavailable".into()
            } else {
                crate::telemetry::scrub_telemetry_string(&auth_err.to_string(), 256)
            };
            if status == 401 || status == 403 {
                let www_auth = format_www_authenticate_header(
                    "lease-proxy",
                    meta_url,
                    auth_err.oauth_error_code().or(if status == 403 {
                        Some("insufficient_scope")
                    } else {
                        Some("invalid_token")
                    }),
                );
                let _ = write_json_error_to_stream(
                    stream,
                    status,
                    &[("WWW-Authenticate", www_auth.as_str())],
                    code,
                    &safe_msg,
                    bounded_deadline_fallback(timeout),
                    server_shutdown,
                );
            } else {
                let _ = write_json_error_to_stream(
                    stream,
                    status,
                    &[],
                    code,
                    &safe_msg,
                    bounded_deadline_fallback(timeout),
                    server_shutdown,
                );
            }
        }
        CallerPlanError::ServerConfig(detail) => {
            eprintln!(
                "lease-proxy: caller attenuation plan server error: {}",
                crate::telemetry::scrub_telemetry_string(&detail, 256)
            );
            let _ = write_json_error_to_stream(
                stream,
                500,
                &[],
                "session_init_failed",
                "internal error evaluating server lease configuration",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
        }
    }
}

fn authenticate_mcp_client(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &SharedServerState,
) -> Option<Option<VerifiedJwtCaller>> {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let meta_url = resource_metadata_url(&state.serve_config);

    if let Some(ref verifier) = state.jwt_verifier {
        let Some(raw_jwt) = extract_bearer_token(req) else {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let www_auth = format_www_authenticate_header("lease-proxy", meta_url, None);
            let _ = write_json_error_to_stream(
                stream,
                401,
                &[("WWW-Authenticate", www_auth.as_str())],
                "unauthorized",
                "valid Authorization: Bearer JWT required",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return None;
        };

        match verifier.verify_token(raw_jwt) {
            Ok(caller) => Some(Some(caller)),
            Err(err) => {
                write_caller_plan_error(stream, state, CallerPlanError::Auth(err));
                None
            }
        }
    } else if state.serve_config.bearer_token.is_some() {
        if !check_bearer_auth(req, state.serve_config.bearer_token.as_deref()) {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let www_auth =
                format_www_authenticate_header("lease-proxy", meta_url, Some("invalid_token"));
            let _ = write_json_error_to_stream(
                stream,
                401,
                &[("WWW-Authenticate", www_auth.as_str())],
                "unauthorized",
                "valid Authorization: Bearer token required",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return None;
        }
        Some(None)
    } else {
        Some(None)
    }
}

fn authenticate_and_plan_mcp_client(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &SharedServerState,
    enforce_lease_token_expiry: bool,
) -> Option<Option<CallerAttenuationPlan>> {
    let jwt_caller = authenticate_mcp_client(stream, req, state)?;
    if let (Some(ref verifier), Some(ref caller)) = (&state.jwt_verifier, jwt_caller) {
        match compute_caller_plan_for_state(
            state,
            verifier,
            caller,
            Timestamp::now(),
            enforce_lease_token_expiry,
        ) {
            Ok(plan) => Some(Some(plan)),
            Err(err) => {
                write_caller_plan_error(stream, state, err);
                None
            }
        }
    } else {
        Some(None)
    }
}

fn handle_healthz(stream: &mut ServerStream, req: &ParsedHttpRequest, state: &SharedServerState) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    if req.method != "GET" {
        let _ = write_json_error_to_stream(
            stream,
            405,
            &[("Allow", "GET")],
            "method_not_allowed",
            "only GET is supported on /healthz",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }
    let active_sessions = state
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entries
        .len();
    let body = serde_json::to_vec(&json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "active_sessions": active_sessions
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_http_response_to_stream(
        stream,
        200,
        Some("application/json"),
        &[],
        &body,
        bounded_deadline_fallback(timeout),
        server_shutdown,
    );
}

pub(super) fn handle_readyz(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &SharedServerState,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    if req.method != "GET" {
        let _ = write_json_error_to_stream(
            stream,
            405,
            &[("Allow", "GET")],
            "method_not_allowed",
            "only GET is supported on /readyz",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }
    let shutting_down = state.server_shutdown.load(Ordering::Acquire);
    let (active_sessions, reserved_sessions) = {
        let table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        (table.entries.len(), table.reserved_sessions)
    };
    let max_sessions = state.serve_config.max_sessions;
    let is_ready =
        !shutting_down && active_sessions.saturating_add(reserved_sessions) < max_sessions;
    if is_ready {
        let body = serde_json::to_vec(&json!({
            "status": "ready",
            "active_sessions": active_sessions,
            "max_sessions": max_sessions
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_http_response_to_stream(
            stream,
            200,
            Some("application/json"),
            &[],
            &body,
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
    } else {
        let body = serde_json::to_vec(&json!({
            "status": "not_ready",
            "shutting_down": shutting_down,
            "active_sessions": active_sessions,
            "max_sessions": max_sessions
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_http_response_to_stream(
            stream,
            503,
            Some("application/json"),
            &[],
            &body,
            bounded_deadline_fallback(timeout.min(BUSY_503_WRITE_TIMEOUT)),
            None,
        );
    }
}

fn handle_oauth_protected_resource(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &SharedServerState,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let Some(ref meta) = state.serve_config.oauth_metadata else {
        let _ = write_json_error_to_stream(
            stream,
            404,
            &[],
            "not_found",
            "OAuth protected resource metadata is not configured",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    };
    if req.method != "GET" {
        let _ = write_json_error_to_stream(
            stream,
            405,
            &[("Allow", "GET")],
            "method_not_allowed",
            "only GET is supported on /.well-known/oauth-protected-resource",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }
    let body = serde_json::to_vec(&render_oauth_protected_resource_json(meta))
        .unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_http_response_to_stream(
        stream,
        200,
        Some("application/json"),
        &[],
        &body,
        bounded_deadline_fallback(timeout),
        server_shutdown,
    );
}

fn handle_metrics(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &SharedServerState,
    local_addr: Option<SocketAddr>,
    peer_addr: SocketAddr,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    if !state.serve_config.enable_metrics {
        let _ = write_json_error_to_stream(
            stream,
            404,
            &[],
            "not_found",
            "metrics endpoint is not enabled",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }
    if req.method != "GET" {
        let _ = write_json_error_to_stream(
            stream,
            405,
            &[("Allow", "GET")],
            "method_not_allowed",
            "only GET is supported on /metrics",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }
    if !check_origin_csrf(stream, req, state) {
        return;
    }

    if let Some(ref admin_key) = state.admin_bearer_key {
        // When an admin bearer credential is configured, /metrics requires it EXCLUSIVELY
        // (never accepting client bearer_token or end-user JWTs).
        let admin_ok = extract_bearer_token(req)
            .is_some_and(|provided| verify_bearer_constant_time(provided, admin_key));
        if !admin_ok {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let www_auth = format_www_authenticate_header(
                "lease-proxy-admin",
                resource_metadata_url(&state.serve_config),
                Some("invalid_token"),
            );
            let _ = write_json_error_to_stream(
                stream,
                401,
                &[("WWW-Authenticate", www_auth.as_str())],
                "unauthorized",
                "valid admin Authorization: Bearer credential required for /metrics",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    } else if state.jwt_verifier.is_some() || state.serve_config.bearer_token.is_some() {
        if authenticate_and_plan_mcp_client(stream, req, state, false).is_none() {
            return;
        }
    } else {
        let peer_is_loopback = peer_addr.ip().to_canonical().is_loopback();
        let local_is_loopback = local_addr
            .map_or(state.bound_addr.ip().to_canonical().is_loopback(), |a| {
                a.ip().to_canonical().is_loopback()
            });
        if !peer_is_loopback || !local_is_loopback {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_json_error_to_stream(
                stream,
                403,
                &[],
                "forbidden",
                "unauthenticated /metrics is restricted to loopback",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    }

    let active_sessions = state
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entries
        .len();
    let body = state.metrics.render_prometheus(active_sessions);
    let _ = write_http_response_to_stream(
        stream,
        200,
        Some("text/plain; version=0.0.4; charset=utf-8"),
        &[],
        body.as_bytes(),
        bounded_deadline_fallback(timeout),
        server_shutdown,
    );
}

fn handle_admin_step_up(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &SharedServerState,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let Some(ref admin_key) = state.admin_bearer_key else {
        let _ = write_json_error_to_stream(
            stream,
            404,
            &[],
            "not_found",
            "admin step-up endpoint is not enabled",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    };
    if !check_origin_csrf(stream, req, state) {
        return;
    }
    if req.method != "POST" {
        let _ = write_json_error_to_stream(
            stream,
            405,
            &[("Allow", "POST")],
            "method_not_allowed",
            "only POST is supported on /admin/step-up",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    // Strictly verify against admin_bearer_key ONLY (never client bearer_token or JWT).
    let admin_ok = extract_bearer_token(req)
        .is_some_and(|provided| verify_bearer_constant_time(provided, admin_key));
    if !admin_ok {
        state
            .metrics
            .auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        let www_auth =
            format_www_authenticate_header("lease-proxy-admin", None, Some("invalid_token"));
        let _ = write_json_error_to_stream(
            stream,
            401,
            &[("WWW-Authenticate", www_auth.as_str())],
            "unauthorized",
            "valid admin Authorization: Bearer token required",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    if state.proxy_config.key_mode != KeyMode::OperatorPinned {
        let _ = write_json_error_to_stream(
            stream,
            403,
            &[],
            "step_up_disabled",
            "operator step-up requires KeyMode::OperatorPinned",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    let ct_ok = match req.single_header("content-type") {
        Ok(Some(ct)) => media_type_base(ct).eq_ignore_ascii_case("application/json"),
        _ => false,
    };
    if !ct_ok {
        let _ = write_json_error_to_stream(
            stream,
            415,
            &[],
            "unsupported_media_type",
            "Content-Type: application/json is required",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    if req.body.len() > MAX_STEP_UP_HTTP_BODY_BYTES {
        let _ = write_json_error_to_stream(
            stream,
            413,
            &[],
            "payload_too_large",
            "step-up approval payload exceeds 64 KiB maximum",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    let approval: StepUpApproval = match serde_json::from_slice(&req.body) {
        Ok(a) => a,
        Err(err) => {
            let safe_msg = crate::telemetry::scrub_telemetry_string(
                &format!("invalid StepUpApproval JSON: {err}"),
                256,
            );
            let _ = write_json_error_to_stream(
                stream,
                400,
                &[],
                "invalid_step_up_approval",
                &safe_msg,
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    };

    // Look up active session matching trajectory_id under lock, clone channel sender +
    // shared last_active_ms handle, DROP lock!
    let target: Option<(SyncSender<LiveStepUpRequest>, Arc<AtomicI64>)> = {
        let table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        table
            .entries
            .values()
            .find(|entry| {
                entry.trajectory_id == approval.trajectory_id
                    && !entry.shutdown.load(Ordering::Acquire)
                    && !entry.worker_exited.load(Ordering::Acquire)
            })
            .map(|entry| {
                (
                    entry.live_step_up_tx.clone(),
                    Arc::clone(&entry.last_active_ms),
                )
            })
    };

    let Some((live_tx, last_active_ms)) = target else {
        let _ = write_json_error_to_stream(
            stream,
            404,
            &[],
            "trajectory_not_found",
            "no active session matches trajectory_id",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    };

    struct StepUpCancelGuard(Option<Arc<AtomicU8>>);

    impl Drop for StepUpCancelGuard {
        fn drop(&mut self) {
            if let Some(ref flag) = self.0 {
                let _ = flag.compare_exchange(
                    LIVE_STEP_UP_PENDING,
                    LIVE_STEP_UP_CANCELLED,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
        }
    }

    let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<StepUpAppliedReceipt, String>>(1);
    let step_state = Arc::new(AtomicU8::new(LIVE_STEP_UP_PENDING));
    let mut cancel_guard = StepUpCancelGuard(Some(Arc::clone(&step_state)));
    match live_tx.try_send(LiveStepUpRequest {
        approval,
        reply_tx,
        state: Arc::clone(&step_state),
        applied_counter: Some(Arc::clone(&state.metrics.step_ups_applied_total)),
    }) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            let _ = write_json_error_to_stream(
                stream,
                503,
                &[],
                "step_up_queue_full",
                "session step-up queue is temporarily full",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
        Err(TrySendError::Disconnected(_)) => {
            let _ = write_json_error_to_stream(
                stream,
                503,
                &[],
                "session_closed",
                "target session has already terminated",
                bounded_deadline_fallback(timeout.min(BUSY_503_WRITE_TIMEOUT)),
                None,
            );
            return;
        }
    }

    let cancel_or_await_claimed = |is_shutdown: bool, cancel_guard: &mut StepUpCancelGuard| {
        cancel_guard.0 = None;
        if step_state
            .compare_exchange(
                LIVE_STEP_UP_PENDING,
                LIVE_STEP_UP_CANCELLED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        {
            return if is_shutdown {
                None
            } else {
                Some(Err(RecvTimeoutError::Timeout))
            };
        }
        // Worker ALREADY transitioned PENDING -> CLAIMED and committed to applying this
        // step-up approval; wait up to 5s (bounded commit grace) for its authoritative
        // outcome so we never return 504/503 on an already-applied approval.
        let commit_deadline = bounded_deadline_fallback(Duration::from_secs(5));
        loop {
            let Some(rem) = commit_deadline.checked_duration_since(Instant::now()) else {
                if let Ok(res) = reply_rx.try_recv() {
                    return Some(Ok(res));
                }
                return if is_shutdown {
                    None
                } else {
                    Some(Err(RecvTimeoutError::Timeout))
                };
            };
            if rem.is_zero() {
                if let Ok(res) = reply_rx.try_recv() {
                    return Some(Ok(res));
                }
                return if is_shutdown {
                    None
                } else {
                    Some(Err(RecvTimeoutError::Timeout))
                };
            }
            match reply_rx.recv_timeout(rem.min(Duration::from_millis(50))) {
                Ok(res) => return Some(Ok(res)),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Some(Err(RecvTimeoutError::Disconnected));
                }
            }
        }
    };

    let wait_deadline = bounded_deadline_fallback(timeout.min(Duration::from_secs(5)));
    let outcome = loop {
        if state.server_shutdown.load(Ordering::Acquire) {
            break cancel_or_await_claimed(true, &mut cancel_guard);
        }
        let Some(remaining) = wait_deadline.checked_duration_since(Instant::now()) else {
            break cancel_or_await_claimed(false, &mut cancel_guard);
        };
        if remaining.is_zero() {
            break cancel_or_await_claimed(false, &mut cancel_guard);
        }
        match reply_rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(res) => {
                cancel_guard.0 = None;
                break Some(Ok(res));
            }
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break Some(Err(RecvTimeoutError::Disconnected)),
        }
    };

    match outcome {
        Some(Ok(Ok(receipt))) => {
            last_active_ms.store(Timestamp::now().as_millisecond(), Ordering::Release);
            let (write_deadline, write_shutdown) = if state.server_shutdown.load(Ordering::Acquire)
            {
                (
                    bounded_deadline_fallback(timeout.min(BUSY_503_WRITE_TIMEOUT)),
                    None,
                )
            } else {
                (bounded_deadline_fallback(timeout), server_shutdown)
            };
            let body = serde_json::to_vec(&receipt).unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_http_response_to_stream(
                stream,
                200,
                Some("application/json"),
                &[],
                &body,
                write_deadline,
                write_shutdown,
            );
        }
        Some(Ok(Err(msg))) => {
            let (write_deadline, write_shutdown) = if state.server_shutdown.load(Ordering::Acquire)
            {
                (
                    bounded_deadline_fallback(timeout.min(BUSY_503_WRITE_TIMEOUT)),
                    None,
                )
            } else {
                (bounded_deadline_fallback(timeout), server_shutdown)
            };
            let sanitized = crate::telemetry::scrub_telemetry_string(&msg, 256);
            let _ = write_json_error_to_stream(
                stream,
                403,
                &[],
                "step_up_rejected",
                &sanitized,
                write_deadline,
                write_shutdown,
            );
        }
        Some(Err(RecvTimeoutError::Timeout)) => {
            let _ = write_json_error_to_stream(
                stream,
                504,
                &[],
                "step_up_timeout",
                "timed out waiting for session to apply step-up approval",
                bounded_deadline_fallback(timeout.min(Duration::from_secs(2))),
                server_shutdown,
            );
        }
        Some(Err(RecvTimeoutError::Disconnected)) | None => {
            let _ = write_json_error_to_stream(
                stream,
                503,
                &[],
                "session_closed",
                "target session closed before applying step-up approval",
                bounded_deadline_fallback(timeout.min(BUSY_503_WRITE_TIMEOUT)),
                None,
            );
        }
    }
}

fn handle_mcp_get_sse(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &Arc<SharedServerState>,
    caller_plan: Option<&CallerAttenuationPlan>,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());

    let sid = match req.single_header("mcp-session-id") {
        Ok(Some(s)) if is_valid_session_id(trim_http_ows(s)) => trim_http_ows(s).to_string(),
        _ => {
            let _ = write_json_error_to_stream(
                stream,
                400,
                &[],
                "missing_session_id",
                "valid Mcp-Session-Id header required for GET SSE stream",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    };

    if !accept_explicitly_includes_sse(req) {
        let _ = write_json_error_to_stream(
            stream,
            406,
            &[],
            "not_acceptable",
            "Accept header must include text/event-stream for GET SSE stream",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    enum LookupOutcome {
        Found(SessionEntry),
        NotFound,
        Forbidden,
    }

    let now_epoch_ms = Timestamp::now().as_millisecond();
    let grace_ms = post_expiry_step_up_grace_ms(state);
    let caller_binding_hash = caller_plan.map(|p| p.owner_binding_hash.as_str());
    let (lookup, reaped) = {
        let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let reaped = reap_expired_and_dead_locked(
            &mut table,
            now_epoch_ms,
            state.serve_config.session_idle_timeout,
            grace_ms,
        );
        let outcome = match table.entries.get(&sid) {
            None => LookupOutcome::NotFound,
            Some(e)
                if !check_session_owner(caller_binding_hash, e.owner_principal_hash.as_deref()) =>
            {
                LookupOutcome::Forbidden
            }
            Some(e) => LookupOutcome::Found(e.clone()),
        };
        (outcome, reaped)
    };
    enqueue_reaped_sessions(state, reaped);

    let entry = match lookup {
        LookupOutcome::Found(e) => e,
        LookupOutcome::NotFound => {
            let _ = write_json_error_to_stream(
                stream,
                404,
                &[],
                "session_not_found",
                "unknown or terminated Mcp-Session-Id",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
        LookupOutcome::Forbidden => {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_json_error_to_stream(
                stream,
                403,
                &[],
                "session_forbidden",
                "session owned by a different principal",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    };

    let jwt_expires_at = caller_plan.map(|p| p.jwt_expires_at);
    if let Some(jwt_exp) = jwt_expires_at {
        if Timestamp::now() >= jwt_exp {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let www_auth = format_www_authenticate_header(
                "lease-proxy",
                resource_metadata_url(&state.serve_config),
                Some("invalid_token"),
            );
            let _ = write_json_error_to_stream(
                stream,
                401,
                &[("WWW-Authenticate", www_auth.as_str())],
                "unauthorized",
                "JWT token has expired",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    }

    if entry
        .sse_attached
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        let _ = write_json_error_to_stream(
            stream,
            409,
            &[("Mcp-Session-Id", &sid)],
            "sse_already_attached",
            "an SSE stream is already attached to this session",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    }

    // Declare `sse_guard` BEFORE `_sse_slot_guard` so Rust's reverse drop order releases the
    // global SSE slot before clearing `entry.sse_attached`, preventing transient 503 races on
    // immediate reconnect when `max_sse_streams == 1`.
    let mut sse_guard = SseAttachGuard {
        attached: Arc::clone(&entry.sse_attached),
        state: Arc::clone(state),
        metric_counted: false,
    };

    let Some(_sse_slot_guard) = try_acquire_sse_slot(state) else {
        let _ = write_json_error_to_stream(
            stream,
            503,
            &[("Mcp-Session-Id", &sid)],
            "sse_capacity_reached",
            "maximum concurrent SSE notification streams reached",
            bounded_deadline_fallback(timeout),
            server_shutdown,
        );
        return;
    };

    state
        .metrics
        .sse_streams_active
        .fetch_add(1, Ordering::AcqRel);
    sse_guard.metric_counted = true;

    // Bind per-session shutdown into the underlying DeadlineTcpStream so DELETE /mcp aborts
    // even a stalled SSE write within <= 200ms.
    stream.set_session_shutdown(Arc::clone(&entry.shutdown));

    let write_cap = timeout.min(Duration::from_secs(5));
    let header_block = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nMcp-Session-Id: {sid}\r\n\r\n"
    );
    if stream
        .write_all_deadline(
            header_block.as_bytes(),
            bounded_deadline_fallback(write_cap),
            Some(&entry.shutdown),
        )
        .is_err()
    {
        return;
    }

    let idle_ms =
        i64::try_from(state.serve_config.session_idle_timeout.as_millis()).unwrap_or(i64::MAX);
    let mut last_write = Instant::now();

    loop {
        if state.server_shutdown.load(Ordering::Acquire)
            || entry.shutdown.load(Ordering::Acquire)
            || entry.worker_exited.load(Ordering::Acquire)
        {
            break;
        }
        let now_ts = Timestamp::now();
        if let Some(jwt_exp) = jwt_expires_at {
            if now_ts >= jwt_exp {
                break;
            }
        }
        if stream.is_peer_closed() {
            break;
        }
        let last_active_ms = entry.last_active_ms.load(Ordering::Acquire);
        if now_ts.as_millisecond().saturating_sub(last_active_ms) >= idle_ms {
            break;
        }

        let (batch, disconnected) = {
            let rx = entry
                .sse_notify_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut drained = Vec::new();
            let mut disc = false;
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(msg) => {
                    drained.push(msg);
                    while drained.len() < SSE_NOTIFY_CHANNEL_CAPACITY {
                        match rx.try_recv() {
                            Ok(more) => drained.push(more),
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                disc = true;
                                break;
                            }
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => disc = true,
            }
            (drained, disc)
        };

        if !batch.is_empty() {
            let mut write_failed = false;
            for notif in batch {
                if state.server_shutdown.load(Ordering::Acquire)
                    || entry.shutdown.load(Ordering::Acquire)
                {
                    write_failed = true;
                    break;
                }
                if let Some(jwt_exp) = jwt_expires_at {
                    if Timestamp::now() >= jwt_exp {
                        write_failed = true;
                        break;
                    }
                }
                let Ok(json_line) = serde_json::to_string(&notif) else {
                    continue;
                };
                let mut frame = Vec::with_capacity(json_line.len() + 8);
                frame.extend_from_slice(b"data: ");
                frame.extend_from_slice(json_line.as_bytes());
                frame.extend_from_slice(b"\n\n");
                if stream
                    .write_all_deadline(
                        &frame,
                        bounded_deadline_fallback(write_cap),
                        Some(&entry.shutdown),
                    )
                    .is_err()
                {
                    write_failed = true;
                    break;
                }
                entry
                    .last_active_ms
                    .store(Timestamp::now().as_millisecond(), Ordering::Release);
                last_write = Instant::now();
            }
            if write_failed {
                break;
            }
        }

        if disconnected
            || state.server_shutdown.load(Ordering::Acquire)
            || entry.shutdown.load(Ordering::Acquire)
            || entry.worker_exited.load(Ordering::Acquire)
        {
            break;
        }
        if let Some(jwt_exp) = jwt_expires_at {
            if Timestamp::now() >= jwt_exp {
                break;
            }
        }
        if stream.is_peer_closed() {
            break;
        }

        if last_write.elapsed() >= SSE_KEEPALIVE_INTERVAL {
            if stream
                .write_all_deadline(
                    b": keepalive\n\n",
                    bounded_deadline_fallback(write_cap),
                    Some(&entry.shutdown),
                )
                .is_err()
            {
                break;
            }
            last_write = Instant::now();
        }
    }
}

fn handle_mcp_delete(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &Arc<SharedServerState>,
    caller_plan: Option<&CallerAttenuationPlan>,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());

    let sid = match req.single_header("mcp-session-id") {
        Ok(Some(s)) if is_valid_session_id(trim_http_ows(s)) => trim_http_ows(s).to_string(),
        _ => {
            let _ = write_json_error_to_stream(
                stream,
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

    enum DeleteOutcome {
        Removed(SessionEntry),
        NotFound,
        Forbidden,
    }

    let grace_ms = post_expiry_step_up_grace_ms(state);
    let caller_binding_hash = caller_plan.map(|p| p.owner_binding_hash.as_str());
    let (outcome, reaped) = {
        let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let reaped = reap_expired_and_dead_locked(
            &mut table,
            Timestamp::now().as_millisecond(),
            state.serve_config.session_idle_timeout,
            grace_ms,
        );
        let outcome = match table.entries.get(&sid) {
            None => DeleteOutcome::NotFound,
            Some(entry)
                if !check_session_owner(
                    caller_binding_hash,
                    entry.owner_principal_hash.as_deref(),
                ) =>
            {
                DeleteOutcome::Forbidden
            }
            Some(_) => match table.entries.remove(&sid) {
                Some(entry) => DeleteOutcome::Removed(entry),
                None => DeleteOutcome::NotFound,
            },
        };
        (outcome, reaped)
    };
    enqueue_reaped_sessions(state, reaped);

    let entry = match outcome {
        DeleteOutcome::Removed(e) => e,
        DeleteOutcome::NotFound => {
            let _ = write_json_error_to_stream(
                stream,
                404,
                &[],
                "session_not_found",
                "unknown or already terminated Mcp-Session-Id",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
        DeleteOutcome::Forbidden => {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_json_error_to_stream(
                stream,
                403,
                &[],
                "session_forbidden",
                "session owned by a different principal",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
            return;
        }
    };
    close_session_entry(state, entry);

    let body = serde_json::to_vec(&json!({
        "status": "session_terminated",
        "session_id": sid
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_http_response_to_stream(
        stream,
        200,
        Some("application/json"),
        &[],
        &body,
        bounded_deadline_fallback(timeout),
        server_shutdown,
    );
}

fn handle_mcp_endpoint(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &Arc<SharedServerState>,
) {
    let timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());

    if !check_origin_csrf(stream, req, state) {
        return;
    }

    let enforce_lease_token_expiry =
        req.method == "POST" && matches!(req.single_header("mcp-session-id"), Ok(None));
    let Some(caller_plan) =
        authenticate_and_plan_mcp_client(stream, req, state, enforce_lease_token_expiry)
    else {
        return;
    };

    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    match req.method.as_str() {
        "GET" => {
            handle_mcp_get_sse(stream, req, state, caller_plan.as_ref());
        }
        "DELETE" => {
            handle_mcp_delete(stream, req, state, caller_plan.as_ref());
        }
        "POST" => {
            handle_mcp_post(stream, req, state, caller_plan);
        }
        _ => {
            let _ = write_json_error_to_stream(
                stream,
                405,
                &[("Allow", "POST, GET, DELETE")],
                "method_not_allowed",
                "only POST, GET, and DELETE are supported",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
        }
    }
}

fn handle_client_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<SharedServerState>,
) {
    let timeout = state.serve_config.io_timeout;
    let deadline = bounded_deadline_fallback(timeout);
    let server_shutdown = Some(state.server_shutdown.as_ref());

    let mut stream = match accept_server_stream(
        tcp_stream,
        state.tls_config.as_ref(),
        deadline,
        Some(Arc::clone(&state.server_shutdown)),
    ) {
        Ok(s) => s,
        Err(_) => return,
    };

    let max_body_bytes = state.policy.data.max_frame_bytes;
    let parsed = {
        let mut reader = BufReader::new(&mut stream);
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
            let _ = write_json_error_to_stream(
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

    // 1. Mandatory HTTP/1.1 Host header + DNS-rebinding & 0.0.0.0-day guard on ALL routes
    let host_hdr = match req.single_header("host") {
        Ok(Some(h)) => h,
        Ok(None) => {
            let _ = write_json_error_to_stream(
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
            let _ = write_json_error_to_stream(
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
    let default_port = if stream.is_tls() { 443 } else { 80 };
    if !validate_host_header_for_scheme(
        host_hdr,
        state.bound_addr,
        local_addr,
        &state.serve_config.allowed_hosts,
        default_port,
    ) {
        let _ = write_json_error_to_stream(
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

    // 2. Route dispatch across operational, OAuth metadata, admin, and MCP endpoints
    match req.path.as_str() {
        "/healthz" => handle_healthz(&mut stream, &req, &state),
        "/readyz" => handle_readyz(&mut stream, &req, &state),
        "/.well-known/oauth-protected-resource" => {
            handle_oauth_protected_resource(&mut stream, &req, &state)
        }
        "/metrics" => handle_metrics(&mut stream, &req, &state, local_addr, peer_addr),
        "/admin/step-up" => handle_admin_step_up(&mut stream, &req, &state),
        p if p == state.serve_config.endpoint_path => {
            handle_mcp_endpoint(&mut stream, &req, &state)
        }
        _ => {
            let _ = write_json_error_to_stream(
                &mut stream,
                404,
                &[],
                "not_found",
                "unknown MCP HTTP endpoint path",
                bounded_deadline_fallback(timeout),
                server_shutdown,
            );
        }
    }
}

fn handle_mcp_post(
    stream: &mut ServerStream,
    req: &ParsedHttpRequest,
    state: &Arc<SharedServerState>,
    caller_plan: Option<CallerAttenuationPlan>,
) {
    let write_timeout = state.serve_config.io_timeout;
    let server_shutdown = Some(state.server_shutdown.as_ref());
    let accept = negotiate_accept_headers(req.header_values("accept"));
    if !accept.is_acceptable() {
        let _ = write_json_error_to_stream(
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
        let _ = write_json_error_to_stream(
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
            let _ = write_http_response_to_stream(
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
                let _ = write_json_error_to_stream(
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
            let _ = write_json_error_to_stream(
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
        state.metrics.blocked_total.fetch_add(1, Ordering::Relaxed);
        let err_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {
                "code": -32600,
                "message": "blocked_by_lease_policy: non-object / batch JSON-RPC frames are not permitted"
            }
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_http_response_to_stream(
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
        enum PostLookup {
            Found(SessionEntry),
            NotFound,
            Forbidden,
        }

        let now_epoch_ms = Timestamp::now().as_millisecond();
        let grace_ms = post_expiry_step_up_grace_ms(state);
        let caller_binding_hash = caller_plan.as_ref().map(|p| p.owner_binding_hash.as_str());
        let (lookup, reaped) = {
            let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let reaped = reap_expired_and_dead_locked(
                &mut table,
                now_epoch_ms,
                state.serve_config.session_idle_timeout,
                grace_ms,
            );
            let outcome = match table.entries.get(&sid) {
                None => PostLookup::NotFound,
                Some(e)
                    if !check_session_owner(
                        caller_binding_hash,
                        e.owner_principal_hash.as_deref(),
                    ) =>
                {
                    PostLookup::Forbidden
                }
                Some(e) => {
                    e.last_active_ms.store(now_epoch_ms, Ordering::Release);
                    PostLookup::Found(e.clone())
                }
            };
            (outcome, reaped)
        };
        enqueue_reaped_sessions(state, reaped);
        match lookup {
            PostLookup::Found(entry) => (sid, entry),
            PostLookup::NotFound => {
                let _ = write_json_error_to_stream(
                    stream,
                    404,
                    &[],
                    "session_not_found",
                    "unknown or terminated Mcp-Session-Id",
                    bounded_deadline_fallback(write_timeout),
                    server_shutdown,
                );
                return;
            }
            PostLookup::Forbidden => {
                state
                    .metrics
                    .auth_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = write_json_error_to_stream(
                    stream,
                    403,
                    &[],
                    "session_forbidden",
                    "session owned by a different principal",
                    bounded_deadline_fallback(write_timeout),
                    server_shutdown,
                );
                return;
            }
        }
    } else {
        // Prepare Hop-1/Hop-2 JWT attenuation without mutating state.policy so base policy_hash
        // and unscoped_tenant_sql_locked are preserved across --lease-token and receipt verification.
        let mut session_proxy_config = state.proxy_config.clone();
        let owner_principal_hash = if let Some(plan) = caller_plan {
            session_proxy_config.jwt_attenuation = Some(plan.delta);
            Some(plan.owner_binding_hash)
        } else {
            None
        };

        // Atomically reap stale/dead sessions, check max_sessions, and reserve a slot under
        // ONE state.sessions lock to eliminate TOCTOU capacity bypass races.
        let now_epoch_ms = Timestamp::now().as_millisecond();
        let grace_ms = post_expiry_step_up_grace_ms(state);
        let (reservation_opt, shutting_down_at_reserve, reaped) = {
            let mut table = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let reaped = reap_expired_and_dead_locked(
                &mut table,
                now_epoch_ms,
                state.serve_config.session_idle_timeout,
                grace_ms,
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
                let _ = write_json_error_to_stream(
                    stream,
                    503,
                    &[],
                    "service_unavailable",
                    "server shutting down",
                    bounded_deadline_fallback(write_timeout.min(BUSY_503_WRITE_TIMEOUT)),
                    None,
                );
            } else {
                let _ = write_json_error_to_stream(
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

        let alert_tx = state
            .step_up_alert_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let new_sid = format!("mcp_{}", Uuid::new_v4().simple());
        let spawned = match SessionBridge::spawn(
            new_sid.clone(),
            state.policy.clone(),
            session_proxy_config,
            Arc::clone(&state.upstream_factory),
            &state.session_counter,
            alert_tx,
        ) {
            Ok(b) => b,
            Err(err) => {
                // Reservation guard drops here -> decrements reserved_sessions with zero leak!
                eprintln!("lease-proxy: session {new_sid} spawn failed: {err}");
                match err {
                    HttpTransportError::Io(_) => {
                        let _ = write_json_error_to_stream(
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
                        let _ = write_json_error_to_stream(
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

        let created_epoch_ms = Timestamp::now().as_millisecond();
        let entry = SessionEntry {
            shutdown: Arc::clone(&spawned.bridge.shutdown),
            cancel_hook: spawned.bridge.cancel_hook.clone(),
            worker_exited: Arc::clone(&spawned.bridge.worker_exited),
            in_flight: Arc::new(AtomicBool::new(false)),
            live_lease_expiry_ms: Arc::clone(&spawned.bridge.live_lease_expiry_ms),
            bridge: Arc::new(Mutex::new(spawned.bridge)),
            last_active_ms: Arc::new(AtomicI64::new(created_epoch_ms)),
            trajectory_id: spawned.trajectory_id,
            live_step_up_tx: spawned.live_step_up_tx,
            sse_notify_rx: Arc::new(Mutex::new(spawned.sse_notify_rx)),
            sse_attached: Arc::new(AtomicBool::new(false)),
            owner_principal_hash,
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
            let _ = write_json_error_to_stream(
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

        state
            .metrics
            .sessions_created_total
            .fetch_add(1, Ordering::Relaxed);
        (new_sid, entry)
    };

    // Never block connection pool threads waiting on another slow request on the same session.
    let exchange_res = {
        let mut guard = match entry.bridge.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => {
                let _ = write_json_error_to_stream(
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
                entry
                    .last_active_ms
                    .store(Timestamp::now().as_millisecond(), Ordering::Release);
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
                state.metrics.blocked_total.fetch_add(1, Ordering::Relaxed);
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
                let _ = write_http_response_to_stream(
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
                let _ = write_http_response_to_stream(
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
                let _ = write_json_error_to_stream(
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

            if messages.iter().any(is_blocked_mcp_response) {
                state.metrics.blocked_total.fetch_add(1, Ordering::Relaxed);
            }

            if messages.len() > 1 {
                if accept.allows_sse() {
                    let sse_bytes = encode_sse_frames(&messages);
                    let _ = write_http_response_to_stream(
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
                    let _ = write_json_error_to_stream(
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
                let _ = write_http_response_to_stream(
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
                let _ = write_http_response_to_stream(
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
            let _ = write_json_error_to_stream(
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
            let _ = write_json_error_to_stream(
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
            let _ = write_json_error_to_stream(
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
    pub(super) state: Arc<SharedServerState>,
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
        mut policy: PolicySpec,
        mut proxy_config: ProxyConfig,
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

        // Fold CLI runtime_overrides into state.policy at bind time when no lease_token is set so
        // operator bounds are strictly enforced before JWT narrowing and before spawning upstreams.
        // When lease_token IS set, verify the token and validate runtime_overrides against its
        // bounds at bind time while preserving state.policy unmodified (for token.policy_hash match)
        // and retaining proxy_config.runtime_overrides for Hop 1 on top of the verified lease token.
        if let Some(ref token) = proxy_config.lease_token {
            let trusted_hex = proxy_config
                .trusted_pubkey_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HttpTransportError::InvalidConfig(
                        "lease_token requires a non-empty trusted_pubkey_hex".into(),
                    )
                })?;
            let bind_now = proxy_config
                .fixed_clock
                .or(policy.time.reference_time)
                .unwrap_or_else(Timestamp::now);
            let verified_root =
                verify_lease_token(token, &policy, trusted_hex, bind_now).map_err(|e| {
                    HttpTransportError::InvalidConfig(format!(
                        "lease token verification failed: {e}"
                    ))
                })?;
            let effective_ttl_secs = policy
                .time
                .lease_ttl_secs
                .min(verified_root.bounds.time.lease_ttl_secs)
                .min(MAX_LEASE_TTL_SECS) as i64;
            let base_ttl_expires_at = bind_now
                .checked_add(SignedDuration::from_secs(effective_ttl_secs))
                .unwrap_or(bind_now);
            let eff_exp = verified_root
                .expires_at
                .min(token.expires_at)
                .min(base_ttl_expires_at);
            if bind_now > eff_exp {
                return Err(HttpTransportError::InvalidConfig(format!(
                    "lease token '{}' expired at {eff_exp}",
                    token.token_id
                )));
            }
            if let Some(overrides) = proxy_config
                .runtime_overrides
                .as_ref()
                .filter(|ov| !ov.is_empty())
            {
                let ov_delta = overrides
                    .to_attenuation_delta()
                    .map_err(|e| HttpTransportError::InvalidConfig(e.to_string()))?;
                validate_attenuation_on_bounds(&verified_root.bounds, eff_exp, &ov_delta, bind_now)
                    .map_err(|e| {
                        HttpTransportError::InvalidConfig(format!(
                            "runtime_overrides attenuation failed against lease_token: {e}"
                        ))
                    })?;
            }
        } else if let Some(overrides) = proxy_config
            .runtime_overrides
            .as_ref()
            .filter(|ov| !ov.is_empty())
        {
            overrides
                .apply_to_policy(&mut policy)
                .map_err(|e| HttpTransportError::InvalidConfig(e.to_string()))?;
            proxy_config.runtime_overrides = None;
        }

        let tls_config = match serve_config.tls {
            Some(ref tls_cfg) => Some(build_tls_server_config(tls_cfg).map_err(|e| {
                HttpTransportError::InvalidConfig(format!(
                    "failed to build inbound TLS config: {e}"
                ))
            })?),
            None => None,
        };

        let shutdown = Arc::new(AtomicBool::new(false));
        let jwt_verifier = match serve_config.jwt_auth {
            Some(ref jwt_cfg) => {
                let verifier = JwtVerifier::new(jwt_cfg.clone())
                    .map_err(|e| HttpTransportError::InvalidConfig(e.to_string()))?
                    .with_shutdown(Arc::clone(&shutdown));
                if matches!(verifier.config().jwks, JwksSource::StaticFile(_)) {
                    verifier.prefetch_jwks().map_err(|e| {
                        HttpTransportError::InvalidConfig(format!(
                            "failed to load static JWKS file at startup: {e}"
                        ))
                    })?;
                }
                Some(Arc::new(verifier))
            }
            None => None,
        };
        let admin_bearer_key = serve_config.admin_bearer_token.clone();

        let listener = TcpListener::bind(serve_config.listen_addr)?;
        let bound_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let state = Arc::new(SharedServerState {
            policy,
            proxy_config,
            upstream_factory,
            serve_config,
            tls_config,
            jwt_verifier,
            admin_bearer_key,
            bound_addr,
            server_shutdown: Arc::clone(&shutdown),
            jwt_shutdown: Arc::clone(&shutdown),
            active_connections: AtomicUsize::new(0),
            active_sse_streams: AtomicUsize::new(0),
            session_counter: AtomicUsize::new(0),
            sessions: Mutex::new(SessionTable {
                entries: BTreeMap::new(),
                reserved_sessions: 0,
            }),
            receipts: Mutex::new(VecDeque::new()),
            reaper_tx: Mutex::new(None),
            step_up_alert_tx: Mutex::new(None),
            metrics: ServerMetrics::new(),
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
            if shutdown.load(Ordering::Acquire) {
                st.jwt_shutdown.store(true, Ordering::SeqCst);
            }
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

        let webhook_handle = if let Some(ref webhook_url) =
            self.state.serve_config.step_up_webhook_url
        {
            let (wh_tx, wh_rx) =
                mpsc::sync_channel::<StepUpAlertEvent>(STEP_UP_WEBHOOK_QUEUE_CAPACITY);
            let wh_url = webhook_url.clone();
            let wh_state = Arc::clone(&self.state);
            match thread::Builder::new()
                .name("lp-step-up-webhook".into())
                .spawn(move || loop {
                    if wh_state.server_shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let alert = match wh_rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(a) => a,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    if wh_state.server_shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(body) = serde_json::to_vec(&alert) else {
                        wh_state
                            .metrics
                            .webhook_failed_total
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let headers =
                        vec![("Content-Type".to_string(), "application/json".to_string())];
                    match http_request_with_options(
                        "POST",
                        &wh_url,
                        &headers,
                        Some(&body),
                        16 * 1024,
                        Duration::from_secs(5),
                        Some(Arc::clone(&wh_state.server_shutdown)),
                        None,
                        true,
                    ) {
                        Ok((status, _, _)) if (200..300).contains(&status) => {
                            wh_state
                                .metrics
                                .webhook_sent_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {
                            wh_state
                                .metrics
                                .webhook_failed_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }) {
                Ok(h) => {
                    *self
                        .state
                        .step_up_alert_tx
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(wh_tx);
                    Some(h)
                }
                Err(err) => {
                    eprintln!(
                        "lease-proxy: failed to spawn lp-step-up-webhook thread ({err}); alerts disabled"
                    );
                    None
                }
            }
        } else {
            None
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
                Ok((mut stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let Some(guard) = try_acquire_connection(&self.state) else {
                        if self.state.tls_config.is_none() {
                            let _ = write_json_error_with_deadline(
                                &mut stream,
                                503,
                                &[],
                                "service_unavailable",
                                "max_connections capacity reached",
                                bounded_deadline_fallback(BUSY_503_WRITE_TIMEOUT),
                                Some(&self.state.server_shutdown),
                            );
                        }
                        continue;
                    };

                    let state = Arc::clone(&self.state);
                    match thread::Builder::new()
                        .name("mcp-http-conn".into())
                        .spawn(move || {
                            let _guard = guard;
                            handle_client_connection(stream, peer, state);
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

        // Propagate shutdown immediately to ServerStream / DeadlineTcpStream, JwtVerifier, and session insertion paths.
        self.state.server_shutdown.store(true, Ordering::SeqCst);
        self.state.jwt_shutdown.store(true, Ordering::SeqCst);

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

        // 5. Close the async webhook worker channel and join cleanly (in-flight HTTP POSTs abort
        //    within <= 200ms because server_shutdown is already set).
        drop(
            self.state
                .step_up_alert_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        if let Some(handle) = webhook_handle {
            let wh_deadline = bounded_deadline_fallback(BOUNDED_SHUTDOWN_JOIN_TIMEOUT);
            while !handle.is_finished() && Instant::now() < wh_deadline {
                thread::sleep(Duration::from_millis(5));
            }
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                eprintln!(
                    "lease-proxy: detaching step-up webhook worker past bounded shutdown timeout"
                );
            }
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
