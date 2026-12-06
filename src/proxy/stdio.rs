use super::{ProxyConfig, ProxyError, ProxySession};
use crate::policy::PolicySpec;
use crate::state::ComplianceReceipt;
use crate::transport::{JsonRpcTransport, StdioTransport};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[cfg(unix)]
pub(super) fn unix_o_nofollow() -> i32 {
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
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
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
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")),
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
pub(super) fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "ios"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "ios",
        target_os = "linux"
    )))]
    {
        0o4000
    }
}

/// Cooperative shutdown-aware stdio transport backed by a bounded `StdioTransport` reader thread.
/// Guarantees `SIGINT`/`SIGTERM` breaks out of blocking reads cleanly even when OS signal handlers use `SA_RESTART`.
struct ShutdownAwareStdioTransport<W: Write> {
    rx: Receiver<io::Result<Option<Value>>>,
    writer: StdioTransport<io::Empty, W>,
    shutdown: Arc<AtomicBool>,
}

impl<W: Write> ShutdownAwareStdioTransport<W> {
    fn new<R: BufRead + Send + 'static>(
        reader: R,
        writer: W,
        max_frame_bytes: usize,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<io::Result<Option<Value>>>(1);
        thread::spawn(move || {
            let mut reader_transport =
                StdioTransport::with_max_frame_bytes(reader, io::sink(), max_frame_bytes);
            loop {
                let res = reader_transport.read_message();
                let should_stop = matches!(res, Ok(None) | Err(_));
                if tx.send(res).is_err() || should_stop {
                    break;
                }
            }
        });
        Self {
            rx,
            writer: StdioTransport::with_max_frame_bytes(io::empty(), writer, max_frame_bytes),
            shutdown,
        }
    }
}

impl<W: Write> JsonRpcTransport for ShutdownAwareStdioTransport<W> {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "shutdown signal received",
                ));
            }
            match self.rx.recv_timeout(Duration::from_millis(20)) {
                Ok(res) => return res,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        self.writer.write_message(msg)
    }
}

/// Cross-platform cooperative shutdown signal registration guard.
///
/// - On Unix (`#[cfg(unix)]`), registers `SIGINT` and `SIGTERM` via `signal_hook` and unregisters
///   both cleanly on `Drop`.
/// - On Windows (`#[cfg(windows)]`), installs a single process-wide `ctrlc::set_handler` backed by
///   a `OnceLock<Mutex<Vec<(u64, Arc<AtomicBool>)>>>` registry so multiple sessions or tests never
///   panic from duplicate `ctrlc::set_handler` calls and unregister cleanly on `Drop`.
pub(crate) struct ShutdownSignalGuard {
    #[cfg(unix)]
    sig_ids: (signal_hook::SigId, signal_hook::SigId),
    #[cfg(windows)]
    reg_id: u64,
}

#[cfg(windows)]
mod windows_signal {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    type ShutdownEntry = (u64, Arc<AtomicBool>);

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static REGISTRY: OnceLock<Mutex<Vec<ShutdownEntry>>> = OnceLock::new();
    static HANDLER_INIT: OnceLock<Result<(), String>> = OnceLock::new();

    pub(super) fn register(shutdown: Arc<AtomicBool>) -> std::io::Result<u64> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let lock = REGISTRY.get_or_init(|| Mutex::new(Vec::new()));
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.push((id, shutdown));
        }
        let init_res = HANDLER_INIT.get_or_init(|| {
            ctrlc::set_handler(|| {
                if let Some(reg) = REGISTRY.get() {
                    let flags = reg.lock().unwrap_or_else(|e| e.into_inner());
                    if flags.is_empty() {
                        std::process::exit(130);
                    }
                    for (_, flag) in flags.iter() {
                        flag.store(true, Ordering::Relaxed);
                    }
                } else {
                    std::process::exit(130);
                }
            })
            .map_err(|e| e.to_string())
        });
        if let Err(msg) = init_res {
            unregister(id);
            return Err(std::io::Error::other(format!(
                "failed to install Windows Ctrl-C shutdown handler: {msg}"
            )));
        }
        Ok(id)
    }

    pub(super) fn unregister(id: u64) {
        if let Some(lock) = REGISTRY.get() {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|(entry_id, _)| *entry_id != id);
        }
    }
}

impl ShutdownSignalGuard {
    pub(crate) fn register(shutdown: Arc<AtomicBool>) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use signal_hook::consts::signal::{SIGINT, SIGTERM};
            let sigint_id = signal_hook::flag::register(SIGINT, Arc::clone(&shutdown))?;
            let sigterm_id = match signal_hook::flag::register(SIGTERM, shutdown) {
                Ok(id) => id,
                Err(err) => {
                    signal_hook::low_level::unregister(sigint_id);
                    return Err(err);
                }
            };
            Ok(Self {
                sig_ids: (sigint_id, sigterm_id),
            })
        }
        #[cfg(windows)]
        {
            let reg_id = windows_signal::register(shutdown)?;
            Ok(Self { reg_id })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = shutdown;
            Ok(Self {})
        }
    }
}

impl Drop for ShutdownSignalGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            signal_hook::low_level::unregister(self.sig_ids.0);
            signal_hook::low_level::unregister(self.sig_ids.1);
        }
        #[cfg(windows)]
        {
            windows_signal::unregister(self.reg_id);
        }
    }
}

/// Spawn a child stdio MCP server command and wrap it with `lease-proxy`.
/// Enforces bounded JSON-RPC frame sizes, installs SIGINT/SIGTERM (Unix) or Ctrl-C (Windows)
/// graceful receipt finalization, and kills + reaps the child server cleanly on exit so no
/// zombie processes leak.
pub fn wrap_stdio_command(
    policy: &PolicySpec,
    config: ProxyConfig,
    command: &[String],
) -> Result<ComplianceReceipt, ProxyError> {
    if command.is_empty() {
        return Err(ProxyError::MissingCommand);
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let _sig_guard = ShutdownSignalGuard::register(Arc::clone(&shutdown))?;

    let max_frame_bytes = policy.data.max_frame_bytes;

    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let child_stdin = child.stdin.take().expect("child stdin piped");
    let child_stdout = child.stdout.take().expect("child stdout piped");

    let mut server_transport = ShutdownAwareStdioTransport::new(
        BufReader::new(child_stdout),
        BufWriter::new(child_stdin),
        max_frame_bytes,
        Arc::clone(&shutdown),
    );
    let mut client_transport = ShutdownAwareStdioTransport::new(
        BufReader::new(io::stdin()),
        BufWriter::new(io::stdout()),
        max_frame_bytes,
        Arc::clone(&shutdown),
    );

    let session_res = ProxySession::new(policy, config);
    let receipt_res = match session_res {
        Ok(mut session) => {
            session.run_loop_with_shutdown(&mut client_transport, &mut server_transport, &shutdown)
        }
        Err(e) => Err(e),
    };

    drop(server_transport);
    let _ = child.kill();
    let _ = child.wait();
    receipt_res
}
