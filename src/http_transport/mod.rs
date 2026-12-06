mod client;
mod server;
#[cfg(test)]
mod tests;
mod tls;
mod wire;

pub use client::*;
pub use server::*;
pub use tls::{InboundTlsConfig, MAX_TLS_PEM_BYTES};
pub use wire::*;

use crate::proxy::ProxyError;
use crate::transport::JsonRpcTransport;
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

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

/// Default read/write I/O timeout for HTTP client and server sockets.
pub const DEFAULT_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Default concurrent HTTP connection cap on the Streamable HTTP reverse proxy.
pub const DEFAULT_HTTP_MAX_CONNECTIONS: usize = 16;

/// Maximum permitted body size for `POST /admin/step-up` (matches `MAX_STEP_UP_FILE_BYTES`).
pub const MAX_STEP_UP_HTTP_BODY_BYTES: usize = 64 * 1024;

/// Maximum permitted byte length of `HttpServeConfig::admin_bearer_token`.
pub const MAX_ADMIN_BEARER_TOKEN_BYTES: usize = 4096;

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
    pub tls: Option<InboundTlsConfig>,
    pub jwt_auth: Option<crate::auth::JwtAuthConfig>,
    pub oauth_metadata: Option<crate::auth::OAuthResourceMetadataConfig>,
    pub admin_bearer_token: Option<String>,
    pub step_up_webhook_url: Option<String>,
    pub allow_insecure_loopback_webhook: bool,
    pub enable_metrics: bool,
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
            tls: None,
            jwt_auth: None,
            oauth_metadata: None,
            admin_bearer_token: None,
            step_up_webhook_url: None,
            allow_insecure_loopback_webhook: false,
            enable_metrics: false,
        }
    }
}

/// Raw HTTP response tuple `(status_code, headers, body)` returned by [`http_request`] and [`http_post_json`].
pub type HttpRawResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// Factory constructing one upstream [`JsonRpcTransport`] per MCP Streamable HTTP session.
pub type UpstreamTransportFactory =
    Arc<dyn Fn() -> io::Result<Box<dyn JsonRpcTransport + Send>> + Send + Sync>;

pub(crate) type SessionCancelHook = Arc<dyn Fn() + Send + Sync>;

struct SpawnedUpstream {
    transport: Box<dyn JsonRpcTransport + Send>,
    cancel_hook: Option<SessionCancelHook>,
}
