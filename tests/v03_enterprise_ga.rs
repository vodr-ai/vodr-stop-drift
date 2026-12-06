use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use jiff::Timestamp;
use lease_proxy::http_transport::{
    http_post_json, http_request, parse_sse_json_events, HttpRawResponse,
};
use lease_proxy::inspect::ReceiptInspectionReport;
use lease_proxy::proxy::{StepUpAlertEvent, StepUpAppliedReceipt};
use lease_proxy::transport::{JsonRpcTransport, StdioTransport};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_lease-proxy");

fn policy_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("policies")
        .join(name)
}

fn run_keygen(dir: &Path) -> (PathBuf, PathBuf, String) {
    let key_path = dir.join("operator.key");
    let pub_path = dir.join("operator.key.pub");
    let out = Command::new(BIN)
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .expect("run keygen");
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_hex = fs::read_to_string(&pub_path)
        .expect("read generated .pub key")
        .trim()
        .to_string();
    assert_eq!(pub_hex.len(), 64);
    (key_path, pub_path, pub_hex)
}

fn header_value_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn reserve_free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().unwrap().port()
}

fn quote_cli_server_bin() -> String {
    let escaped = BIN.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn poll_not_exited(&mut self, label: &str) {
        if let Some(child) = self.0.as_mut() {
            if let Some(status) = child.try_wait().expect("poll child status") {
                let mut stderr_msg = String::new();
                if let Some(mut err) = child.stderr.take() {
                    let _ = err.read_to_string(&mut stderr_msg);
                }
                panic!("{label} exited prematurely with status {status}; stderr:\n{stderr_msg}");
            }
        }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn wait_for_http_healthz(guard: &mut ChildGuard, listen_addr: &str, label: &str) -> Value {
    let healthz_url = format!("http://{listen_addr}/healthz");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        guard.poll_not_exited(label);
        if let Ok((status, _, body)) = http_request(
            "GET",
            &healthz_url,
            &[],
            None,
            8192,
            Duration::from_millis(500),
        ) {
            if status == 200 {
                return serde_json::from_slice(&body).expect("parse /healthz JSON");
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {label} /healthz on {listen_addr}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn assert_verify_receipt_ok(receipt_path: &Path, pub_path: &Path) -> String {
    assert!(
        receipt_path.is_file(),
        "expected receipt file at {}",
        receipt_path.display()
    );
    let out = Command::new(BIN)
        .arg("verify-receipt")
        .arg(receipt_path)
        .arg("--trusted-pubkey")
        .arg(pub_path)
        .output()
        .expect("run verify-receipt");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "verify-receipt failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("OK: receipt verified"),
        "expected 'OK: receipt verified', got:\n{stdout}"
    );
    stdout
}

fn exchange_stdio_session(mut child: Child, requests: &[Value]) -> (Vec<Value>, String, bool) {
    let child_stdin = child.stdin.take().expect("piped stdin");
    let child_stdout = child.stdout.take().expect("piped stdout");
    let mut transport =
        StdioTransport::new(BufReader::new(child_stdout), BufWriter::new(child_stdin));

    let mut responses = Vec::new();
    for req in requests {
        transport
            .write_message(req)
            .expect("write JSON-RPC frame to child");
        if req.get("id").is_some() {
            let resp = transport
                .read_message()
                .expect("read JSON-RPC response from child")
                .expect("unexpected EOF before JSON-RPC response");
            responses.push(resp);
        }
    }

    drop(transport);
    let output = child.wait_with_output().expect("wait for child exit");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (responses, stderr, output.status.success())
}

// ============================================================================
// Ephemeral Ed25519 JWK/JWT & X.509 v3 Certificate Chain Helpers (Pure Rust)
// ============================================================================

fn generate_ed25519_jwk(kid: &str) -> (Ed25519KeyPair, Value) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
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

fn sign_eddsa_jwt(kp: &Ed25519KeyPair, kid: &str, payload: &Value) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{h}.{p}");
    let sig = kp.sign(signing_input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{signing_input}.{s}")
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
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

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    der_tlv(0x30, &inner)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    der_tlv(0x31, &inner)
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut inner = Vec::with_capacity(bytes.len() + 1);
    inner.push(unused_bits);
    inner.extend_from_slice(bytes);
    der_tlv(0x03, &inner)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[oid_cn, val]);
    let rdn = der_set(&[atv]);
    der_seq(&[rdn])
}

fn der_ed25519_alg_id() -> Vec<u8> {
    der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])])
}

fn der_ed25519_spki(pubkey_bytes: &[u8]) -> Vec<u8> {
    der_seq(&[der_ed25519_alg_id(), der_bit_string(pubkey_bytes, 0)])
}

fn der_extension(oid_bytes: &[u8], critical: bool, extn_value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_tlv(0x06, oid_bytes)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, extn_value));
    der_seq(&parts)
}

fn sign_test_x509_ed25519(
    issuer_kp: &Ed25519KeyPair,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pub: &[u8],
    serial: &[u8],
    extensions: Vec<Vec<u8>>,
) -> Vec<u8> {
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial_num = der_tlv(0x02, serial);
    let sig_alg = der_ed25519_alg_id();
    let issuer = der_cn_name(issuer_cn);
    let validity = der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"491231235959Z"),
    ]);
    let subject = der_cn_name(subject_cn);
    let spki = der_ed25519_spki(subject_pub);
    let exts = der_tlv(0xa3, &der_seq(&extensions));

    let tbs = der_seq(&[
        version, serial_num, sig_alg, issuer, validity, subject, spki, exts,
    ]);
    let sig = issuer_kp.sign(&tbs);
    der_seq(&[tbs, der_ed25519_alg_id(), der_bit_string(sig.as_ref(), 0)])
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Generate a fresh in-memory Ed25519 CA + localhost leaf X.509 v3 cert chain and PKCS#8 key PEM.
fn generate_test_tls_chain_pem() -> (Vec<u8>, String, String) {
    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();

    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();

    let ca_bc = der_seq(&[der_tlv(0x01, &[0xff])]);
    let ca_ku = der_bit_string(&[0x04], 2);
    let ca_der = sign_test_x509_ed25519(
        &ca_kp,
        "lease-proxy-ga-test-ca",
        "lease-proxy-ga-test-ca",
        ca_kp.public_key().as_ref(),
        &[0x01],
        vec![
            der_extension(&[0x55, 0x1d, 0x13], true, &ca_bc),
            der_extension(&[0x55, 0x1d, 0x0f], true, &ca_ku),
        ],
    );

    let leaf_bc = der_seq(&[]);
    let eku_server_auth = der_seq(&[der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
    )]);
    let san = der_seq(&[der_tlv(0x82, b"localhost"), der_tlv(0x87, &[127, 0, 0, 1])]);
    let leaf_der = sign_test_x509_ed25519(
        &ca_kp,
        "lease-proxy-ga-test-ca",
        "localhost",
        leaf_kp.public_key().as_ref(),
        &[0x02],
        vec![
            der_extension(&[0x55, 0x1d, 0x13], true, &leaf_bc),
            der_extension(&[0x55, 0x1d, 0x25], false, &eku_server_auth),
            der_extension(&[0x55, 0x1d, 0x11], false, &san),
        ],
    );

    let chain_pem = format!(
        "{}{}",
        encode_pem("CERTIFICATE", &leaf_der),
        encode_pem("CERTIFICATE", &ca_der)
    );
    let key_pem = encode_pem("PRIVATE KEY", leaf_pkcs8.as_ref());
    (ca_der, chain_pem, key_pem)
}

fn read_http_response_simple<R: Read>(stream: R) -> io::Result<HttpRawResponse> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty HTTP status line",
        ));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if let Some((k, v)) = trimmed.split_once(':') {
            let name = k.trim().to_string();
            let val = v.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().ok();
            }
            headers.push((name, val));
        }
    }

    let mut body = Vec::new();
    if let Some(len) = content_length {
        body.resize(len, 0);
        reader.read_exact(&mut body)?;
    } else if status != 204 && status != 304 {
        let _ = reader.read_to_end(&mut body);
    }
    Ok((status, headers, body))
}

fn read_http_request_body_simple(stream: &TcpStream) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty HTTP request line",
        ));
    }
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok(body)
}

fn send_tls_http_request(
    addr: SocketAddr,
    client_cfg: &Arc<rustls::ClientConfig>,
    raw_http: &[u8],
) -> io::Result<HttpRawResponse> {
    let tcp = TcpStream::connect(addr)?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let server_name = ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(Arc::clone(client_cfg), server_name)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(raw_http)?;
    tls.flush()?;
    read_http_response_simple(tls)
}

// ============================================================================
// Test 1: /healthz, /readyz, /metrics, and RFC 9728 OAuth Protected Resource
// ============================================================================

#[test]
fn cli_serve_healthz_readyz_metrics_and_oauth_metadata() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let billing_policy = policy_path("billing_minimal.toml");
    let receipt_path = dir.path().join("ops_receipt.json");

    let free_port = reserve_free_loopback_port();
    let listen_addr = format!("127.0.0.1:{free_port}");
    let base = format!("http://{listen_addr}");

    let child = Command::new(BIN)
        .args(["serve", "--listen", &listen_addr, "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args([
            "--enable-metrics",
            "--oauth-resource",
            "https://mcp.acme.example/mcp",
            "--oauth-auth-server",
            "https://idp.acme.example",
            "--oauth-scope",
            "billing:read",
            "--oauth-resource-metadata-url",
            "https://mcp.acme.example/.well-known/oauth-protected-resource",
            "--",
            BIN,
            "mock-server",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with metrics + oauth metadata");
    let mut guard = ChildGuard::new(child);

    // 1. GET /healthz
    let health = wait_for_http_healthz(&mut guard, &listen_addr, "serve");
    assert_eq!(health["status"], json!("ok"));
    assert_eq!(health["version"], json!("0.3.0"));
    assert_eq!(health["active_sessions"], json!(0));

    // 2. GET /readyz
    let (st_ready, _, body_ready) = http_request(
        "GET",
        &format!("{base}/readyz"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .expect("GET /readyz");
    assert_eq!(st_ready, 200);
    let ready: Value = serde_json::from_slice(&body_ready).expect("parse /readyz JSON");
    assert_eq!(ready["status"], json!("ready"));

    // 3. GET /.well-known/oauth-protected-resource
    let (st_meta, _, body_meta) = http_request(
        "GET",
        &format!("{base}/.well-known/oauth-protected-resource"),
        &[],
        None,
        8192,
        Duration::from_secs(5),
    )
    .expect("GET /.well-known/oauth-protected-resource");
    assert_eq!(st_meta, 200);
    let meta: Value = serde_json::from_slice(&body_meta).expect("parse OAuth metadata JSON");
    assert_eq!(meta["resource"], json!("https://mcp.acme.example/mcp"));
    assert_eq!(
        meta["authorization_servers"],
        json!(["https://idp.acme.example"])
    );
    assert_eq!(meta["scopes_supported"], json!(["billing:read"]));
    assert_eq!(meta["bearer_methods_supported"], json!(["header"]));

    // 4. GET /metrics before session creation
    let (st_m0, hdrs_m0, body_m0) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[],
        None,
        16384,
        Duration::from_secs(5),
    )
    .expect("GET /metrics");
    assert_eq!(st_m0, 200);
    assert_eq!(
        header_value_ci(&hdrs_m0, "content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let m0 = String::from_utf8(body_m0).unwrap();
    assert!(m0.contains("lease_proxy_sessions_created_total 0"), "{m0}");
    assert!(m0.contains("lease_proxy_active_sessions 0"), "{m0}");

    // 5. Initialize + tools/call + DELETE /mcp
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "ga-ops-test", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_init, hdrs_init, _) = http_post_json(
        &format!("{base}/mcp"),
        &[("Accept".into(), "application/json".into())],
        &init_body,
        65536,
        Duration::from_secs(5),
    )
    .expect("POST /mcp initialize");
    assert_eq!(st_init, 200);
    let sid = header_value_ci(&hdrs_init, "mcp-session-id")
        .expect("Mcp-Session-Id header")
        .to_string();

    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_call, _, body_call) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Mcp-Session-Id".into(), sid.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &call_body,
        65536,
        Duration::from_secs(5),
    )
    .expect("POST /mcp get_account");
    assert_eq!(st_call, 200);
    let call_json: Value = serde_json::from_slice(&body_call).unwrap();
    assert_ne!(call_json["result"]["isError"], json!(true));
    assert!(call_json.to_string().contains("Acme Robotics"));
    assert!(!call_json.to_string().contains("123-45-6789"));

    let (st_del, _, _) = http_request(
        "DELETE",
        &format!("{base}/mcp"),
        &[("Mcp-Session-Id".into(), sid)],
        None,
        4096,
        Duration::from_secs(5),
    )
    .expect("DELETE /mcp");
    assert_eq!(st_del, 200);

    // 6. Confirm Prometheus counters incremented after session lifecycle
    let (st_m1, _, body_m1) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[],
        None,
        16384,
        Duration::from_secs(5),
    )
    .expect("GET /metrics after session");
    assert_eq!(st_m1, 200);
    let m1 = String::from_utf8(body_m1).unwrap();
    assert!(m1.contains("lease_proxy_sessions_created_total 1"), "{m1}");
    assert!(m1.contains("lease_proxy_active_sessions 0"), "{m1}");
    assert!(m1.contains("lease_proxy_receipts_written_total 1"), "{m1}");

    guard.kill_and_wait();
    assert_verify_receipt_ok(&receipt_path, &pub_path);
}

// ============================================================================
// Test 2: OIDC/JWT Auth, Per-Caller Narrowing & Session Principal Isolation
// ============================================================================

#[test]
fn cli_serve_oidc_jwt_per_caller_narrowing_and_session_isolation() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let receipt_path = dir.path().join("jwt_receipt.json");

    // Ephemeral Ed25519 JWK written to --jwks-file
    let (kp, jwk) = generate_ed25519_jwk("cli-ga-ed25519");
    let jwks_path = dir.path().join("jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec_pretty(&json!({ "keys": [jwk] })).unwrap(),
    )
    .unwrap();

    // Base policy permits BOTH acme and globex so blocking acct_globex on Caller A proves
    // per-caller monotonic JWT claim narrowing (--jwt-tenant-claim + --jwt-entity-claim)!
    let base_toml = fs::read_to_string(policy_path("billing_minimal.toml")).unwrap();
    let multi_tenant_toml = base_toml
        .replace(
            r#"allowed_tenants = ["tenant_acme"]"#,
            r#"allowed_tenants = ["tenant_acme", "tenant_globex"]"#,
        )
        .replace(
            r#"allowed_entities = ["acct_acme"]"#,
            r#"allowed_entities = ["acct_acme", "acct_globex"]"#,
        )
        .replace(
            "lock_entity_on_first_read = true",
            "lock_entity_on_first_read = false",
        );
    let jwt_policy_path = dir.path().join("jwt_multi_tenant.toml");
    fs::write(&jwt_policy_path, multi_tenant_toml).unwrap();

    let issuer = "https://idp.ga-test.example";
    let audience = "https://mcp.ga-test.example";
    let free_port = reserve_free_loopback_port();
    let listen_addr = format!("127.0.0.1:{free_port}");
    let url = format!("http://{listen_addr}/mcp");

    let child = Command::new(BIN)
        .args(["serve", "--listen", &listen_addr, "--policy"])
        .arg(&jwt_policy_path)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .arg("--jwks-file")
        .arg(&jwks_path)
        .args([
            "--jwt-issuer",
            issuer,
            "--jwt-audience",
            audience,
            "--jwt-tenant-claim",
            "org_id",
            "--jwt-entity-claim",
            "sub",
            "--oauth-resource",
            audience,
            "--oauth-auth-server",
            issuer,
            "--oauth-resource-metadata-url",
            "https://mcp.ga-test.example/.well-known/oauth-protected-resource",
            "--",
            BIN,
            "mock-server",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with OIDC/JWT");
    let mut guard = ChildGuard::new(child);
    let _ = wait_for_http_healthz(&mut guard, &listen_addr, "serve(jwt)");

    let now = Timestamp::now().as_second();
    let jwt_caller_a = sign_eddsa_jwt(
        &kp,
        "cli-ga-ed25519",
        &json!({
            "iss": issuer,
            "aud": audience,
            "sub": "acct_acme",
            "org_id": "tenant_acme",
            "exp": now + 600,
            "iat": now
        }),
    );
    let jwt_caller_b = sign_eddsa_jwt(
        &kp,
        "cli-ga-ed25519",
        &json!({
            "iss": issuer,
            "aud": audience,
            "sub": "acct_globex",
            "org_id": "tenant_globex",
            "exp": now + 600,
            "iat": now
        }),
    );

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "jwt-cli-test", "version": "1.0" }
        }
    }))
    .unwrap();

    // 1. Missing token -> 401 with WWW-Authenticate
    let (st_none, hdrs_none, _) =
        http_post_json(&url, &[], &init_body, 8192, Duration::from_secs(5)).unwrap();
    assert_eq!(st_none, 401);
    let www_none = header_value_ci(&hdrs_none, "www-authenticate")
        .expect("401 missing token must include WWW-Authenticate");
    assert!(www_none.contains("Bearer"), "{www_none}");
    assert!(www_none.contains("resource_metadata="), "{www_none}");

    // 2. alg: "none" token -> 401 with WWW-Authenticate
    let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let none_pay = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": issuer,
            "aud": audience,
            "sub": "acct_acme",
            "org_id": "tenant_acme",
            "exp": now + 600
        }))
        .unwrap(),
    );
    let alg_none_jwt = format!("{none_hdr}.{none_pay}.AAAA");
    let (st_alg_none, hdrs_alg_none, _) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {alg_none_jwt}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_alg_none, 401);
    assert!(header_value_ci(&hdrs_alg_none, "www-authenticate").is_some());

    // 3. Tampered EdDSA signature (flip non-trailing base64url char) -> 401 with WWW-Authenticate
    let mut tampered_bytes = jwt_caller_a.clone().into_bytes();
    let flip_idx = tampered_bytes.len() - 2;
    tampered_bytes[flip_idx] = if tampered_bytes[flip_idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered_jwt = String::from_utf8(tampered_bytes).unwrap();
    let (st_tampered, hdrs_tampered, body_tampered) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {tampered_jwt}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_tampered, 401);
    assert!(header_value_ci(&hdrs_tampered, "www-authenticate").is_some());
    assert!(
        !String::from_utf8_lossy(&body_tampered).contains(&tampered_jwt),
        "401 response body must never echo raw JWT"
    );

    // 3b. Validly signed JWT omitting required `sub` claim -> 401 Unauthorized
    let jwt_missing_sub = sign_eddsa_jwt(
        &kp,
        "cli-ga-ed25519",
        &json!({
            "iss": issuer,
            "aud": audience,
            "org_id": "tenant_acme",
            "exp": now + 600,
            "iat": now
        }),
    );
    let (st_missing_sub, hdrs_missing_sub, _) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {jwt_missing_sub}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_missing_sub, 401);
    assert!(header_value_ci(&hdrs_missing_sub, "www-authenticate").is_some());

    // 4. Caller A initializes session, succeeds on acct_acme, blocked on acct_globex
    let (st_a_init, hdrs_a_init, _) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_caller_a}")),
            ("Accept".into(), "application/json".into()),
        ],
        &init_body,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_a_init, 200);
    let sid_a = header_value_ci(&hdrs_a_init, "mcp-session-id")
        .expect("Caller A Mcp-Session-Id")
        .to_string();

    let call_acme = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_a_ok, _, body_a_ok) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_caller_a}")),
            ("Mcp-Session-Id".into(), sid_a.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &call_acme,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_a_ok, 200);
    let a_ok_json: Value = serde_json::from_slice(&body_a_ok).unwrap();
    assert_ne!(a_ok_json["result"]["isError"], json!(true));
    assert!(a_ok_json.to_string().contains("Acme Robotics"));

    let call_globex = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_globex" }
        }
    }))
    .unwrap();
    let (st_a_blk, _, body_a_blk) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_caller_a}")),
            ("Mcp-Session-Id".into(), sid_a.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &call_globex,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_a_blk, 200);
    let a_blk_json: Value = serde_json::from_slice(&body_a_blk).unwrap();
    assert_eq!(a_blk_json["result"]["isError"], json!(true));
    assert_eq!(
        a_blk_json["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy")
    );

    // 5. Caller B attempting POST, GET SSE, and DELETE on Caller A's Mcp-Session-Id -> ALL 403!
    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "ping"
    }))
    .unwrap();
    let (st_b_post, _, _) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_caller_b}")),
            ("Mcp-Session-Id".into(), sid_a.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &ping_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_b_post, 403);

    let (st_b_get, _, _) = http_request(
        "GET",
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_caller_b}")),
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), sid_a.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_b_get, 403);

    let (st_b_del, _, _) = http_request(
        "DELETE",
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_caller_b}")),
            ("Mcp-Session-Id".into(), sid_a.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_b_del, 403);

    // 6. Caller A cleanly terminates its own session and receipt verifies
    let (st_a_del, _, _) = http_request(
        "DELETE",
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_caller_a}")),
            ("Mcp-Session-Id".into(), sid_a),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_a_del, 200);

    guard.kill_and_wait();
    assert_verify_receipt_ok(&receipt_path, &pub_path);
}

// ============================================================================
// Test 3: Admin Step-Up HTTP API, Privilege Separation & Scrubbed Webhook E2E
// ============================================================================

#[test]
fn cli_serve_admin_step_up_http_api_and_webhook_e2e() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let receipt_path = dir.path().join("step_up_http_receipt.json");

    // Policy with max_calls = 1 so the 2nd get_account triggers global_call_budget_exhausted
    let base_toml = fs::read_to_string(policy_path("billing_minimal.toml")).unwrap();
    let budget1_toml = base_toml.replace("max_calls = 12", "max_calls = 1");
    let policy_file = dir.path().join("budget_one.toml");
    fs::write(&policy_file, budget1_toml).unwrap();

    // Local loopback webhook receiver
    let wh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    wh_listener.set_nonblocking(true).unwrap();
    let wh_stop = Arc::new(AtomicBool::new(false));
    let wh_stop_bg = Arc::clone(&wh_stop);
    let (alert_tx, alert_rx) = mpsc::sync_channel::<(String, StepUpAlertEvent)>(8);
    let wh_thread = thread::spawn(move || {
        while !wh_stop_bg.load(Ordering::Relaxed) {
            match wh_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    if let Ok(body) = read_http_request_body_simple(&stream) {
                        let raw_str = String::from_utf8_lossy(&body).to_string();
                        if let Ok(ev) = serde_json::from_slice::<StepUpAlertEvent>(&body) {
                            let _ = alert_tx.try_send((raw_str, ev));
                        }
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                        );
                        let _ = stream.flush();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let client_secret = "cli_ga_client_bearer_secret_001";
    let admin_secret = "cli_ga_admin_bearer_secret_999";
    let free_port = reserve_free_loopback_port();
    let listen_addr = format!("127.0.0.1:{free_port}");
    let base = format!("http://{listen_addr}");

    let child = Command::new(BIN)
        .env("GA_E2E_CLIENT_BEARER", client_secret)
        .env("GA_E2E_ADMIN_BEARER", admin_secret)
        .args(["serve", "--listen", &listen_addr, "--policy"])
        .arg(&policy_file)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args([
            "--bearer-token-env",
            "GA_E2E_CLIENT_BEARER",
            "--admin-bearer-token-env",
            "GA_E2E_ADMIN_BEARER",
            "--step-up-webhook-url",
            &format!("http://{wh_addr}/step-up-alert"),
            "--allow-insecure-loopback-webhook",
            "--enable-metrics",
            "--",
            BIN,
            "mock-server",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with admin step-up + webhook");
    let mut guard = ChildGuard::new(child);
    let _ = wait_for_http_healthz(&mut guard, &listen_addr, "serve(step-up)");

    // 1. Initialize session + 1st call succeeds + 2nd call hits max_calls=1 budget block
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "step-up-cli-e2e", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_i, hdrs_i, _) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {client_secret}")),
            ("Accept".into(), "application/json".into()),
        ],
        &init_body,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_i, 200);
    let sid = header_value_ci(&hdrs_i, "mcp-session-id")
        .expect("Mcp-Session-Id")
        .to_string();

    let call_get_acct = |id: i64| {
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "get_account",
                "arguments": { "account_id": "acct_acme" }
            }
        }))
        .unwrap()
    };

    let (st_c1, _, body_c1) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {client_secret}")),
            ("Mcp-Session-Id".into(), sid.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &call_get_acct(2),
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_c1, 200);
    let c1_json: Value = serde_json::from_slice(&body_c1).unwrap();
    assert_ne!(c1_json["result"]["isError"], json!(true));

    // 2nd call blocked by global_call_budget_exhausted -> triggers async scrubbed webhook
    let (st_c2, _, body_c2) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {client_secret}")),
            ("Mcp-Session-Id".into(), sid.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &call_get_acct(3),
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_c2, 200);
    let c2_json: Value = serde_json::from_slice(&body_c2).unwrap();
    assert_eq!(c2_json["result"]["isError"], json!(true));
    assert_eq!(
        c2_json["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy")
    );

    // 2. Confirm scrubbed StepUpAlertEvent arrives at webhook with ZERO raw args/secrets
    let (raw_webhook_json, alert) = alert_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("webhook must receive StepUpAlertEvent");
    assert_eq!(alert.event, "step_up_required");
    assert_eq!(alert.tool, "get_account");
    assert!(!alert.trajectory_id.is_empty());
    assert_eq!(alert.parent_lease_hash.len(), 64);
    assert!(
        alert
            .reason_codes
            .iter()
            .any(|c| c == "global_call_budget_exhausted"),
        "unexpected reason_codes: {:?}",
        alert.reason_codes
    );
    assert!(
        !raw_webhook_json.contains("acct_acme")
            && !raw_webhook_json.contains(client_secret)
            && !raw_webhook_json.contains(admin_secret),
        "webhook alert must contain zero raw tool arguments or secrets: {raw_webhook_json}"
    );

    // 3. Mint operator-signed StepUpApproval via CLI `lease-proxy approve-step-up`
    let approve_out = Command::new(BIN)
        .args(["approve-step-up", "--signing-key"])
        .arg(&key_path)
        .args([
            "--trajectory-id",
            &alert.trajectory_id,
            "--parent-hash",
            &alert.parent_lease_hash,
            "--add-calls",
            "2",
            "--reason",
            "cli_admin_step_up_e2e_grant",
        ])
        .output()
        .expect("run approve-step-up");
    assert!(
        approve_out.status.success(),
        "approve-step-up failed: {}",
        String::from_utf8_lossy(&approve_out.stderr)
    );
    let approval_bytes = approve_out.stdout;

    // 4. Privilege separation: client bearer token MUST get 401 on POST /admin/step-up
    let (st_client_admin, _, _) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), format!("Bearer {client_secret}"))],
        &approval_bytes,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_client_admin, 401);

    // 5. Admin bearer token gets 200 OK + StepUpAppliedReceipt
    let (st_admin_ok, _, body_admin_ok) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), format!("Bearer {admin_secret}"))],
        &approval_bytes,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_admin_ok,
        200,
        "POST /admin/step-up failed: {}",
        String::from_utf8_lossy(&body_admin_ok)
    );
    let applied: StepUpAppliedReceipt =
        serde_json::from_slice(&body_admin_ok).expect("parse StepUpAppliedReceipt");
    assert_eq!(applied.trajectory_id, alert.trajectory_id);
    assert_eq!(applied.remaining_global_calls, Some(2));

    // 6. Retry tool call on the SAME Mcp-Session-Id -> SUCCEEDS live!
    let (st_c3, _, body_c3) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {client_secret}")),
            ("Mcp-Session-Id".into(), sid.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &call_get_acct(4),
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_c3, 200);
    let c3_json: Value = serde_json::from_slice(&body_c3).unwrap();
    assert_ne!(c3_json["result"]["isError"], json!(true));
    assert!(c3_json.to_string().contains("Acme Robotics"));

    // 7. DELETE /mcp flushes receipt; verify Layer 0/1/2 via verify-receipt --trusted-pubkey
    let (st_del, _, _) = http_request(
        "DELETE",
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {client_secret}")),
            ("Mcp-Session-Id".into(), sid),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del, 200);

    guard.kill_and_wait();
    wh_stop.store(true, Ordering::Relaxed);
    let _ = wh_thread.join();

    let verify_stdout = assert_verify_receipt_ok(&receipt_path, &pub_path);
    assert!(
        verify_stdout.contains("step_up_approvals_verified   : 1"),
        "expected step_up_approvals_verified : 1, got:\n{verify_stdout}"
    );
}

// ============================================================================
// Test 4: Native Inbound HTTPS/TLS (--tls-cert + --tls-key) E2E
// ============================================================================

#[test]
fn cli_serve_native_inbound_tls_https_e2e() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let billing_policy = policy_path("billing_minimal.toml");
    let receipt_path = dir.path().join("tls_receipt.json");

    let (ca_der, chain_pem, leaf_key_pem) = generate_test_tls_chain_pem();
    let cert_path = dir.path().join("server.crt");
    let tls_key_path = dir.path().join("server.key");
    fs::write(&cert_path, chain_pem).unwrap();
    fs::write(&tls_key_path, leaf_key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tls_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let free_port = reserve_free_loopback_port();
    let listen_addr = format!("127.0.0.1:{free_port}");
    let sock_addr: SocketAddr = listen_addr.parse().unwrap();

    let child = Command::new(BIN)
        .args(["serve", "--listen", &listen_addr, "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .arg("--tls-cert")
        .arg(&cert_path)
        .arg("--tls-key")
        .arg(&tls_key_path)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with native inbound TLS");
    let mut guard = ChildGuard::new(child);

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

    // 1. Poll GET /healthz over real TLS
    let health_req = format!("GET /healthz HTTP/1.1\r\nHost: localhost:{free_port}\r\n\r\n");
    let deadline = Instant::now() + Duration::from_secs(10);
    let health_json = loop {
        guard.poll_not_exited("serve(tls)");
        if let Ok((200, _, body)) =
            send_tls_http_request(sock_addr, &client_cfg, health_req.as_bytes())
        {
            break serde_json::from_slice::<Value>(&body).expect("parse TLS /healthz JSON");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for TLS serve /healthz on {listen_addr}"
        );
        thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(health_json["status"], json!("ok"));
    assert_eq!(health_json["version"], json!("0.3.0"));

    // 2. POST /mcp initialize over TLS
    let init_payload = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "tls-cli-e2e", "version": "1.0" }
        }
    }))
    .unwrap();
    let mut req_init = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost:{free_port}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n",
        init_payload.len()
    )
    .into_bytes();
    req_init.extend_from_slice(&init_payload);
    let (st_init, hdrs_init, body_init) =
        send_tls_http_request(sock_addr, &client_cfg, &req_init).expect("TLS POST /mcp init");
    assert_eq!(st_init, 200);
    let sid = header_value_ci(&hdrs_init, "mcp-session-id")
        .expect("TLS initialize must return Mcp-Session-Id")
        .to_string();
    let init_val: Value = serde_json::from_slice(&body_init).unwrap();
    assert_eq!(init_val["id"], json!(1));

    // 3. POST /mcp tools/call get_account over TLS
    let call_payload = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let mut req_call = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost:{free_port}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n",
        call_payload.len()
    )
    .into_bytes();
    req_call.extend_from_slice(&call_payload);
    let (st_call, _, body_call) =
        send_tls_http_request(sock_addr, &client_cfg, &req_call).expect("TLS POST /mcp tools/call");
    assert_eq!(st_call, 200);
    let call_val: Value = serde_json::from_slice(&body_call).unwrap();
    assert_ne!(call_val["result"]["isError"], json!(true));
    assert!(call_val.to_string().contains("Acme Robotics"));
    assert!(!call_val.to_string().contains("123-45-6789"));

    // 4. DELETE /mcp over TLS flushes verified compliance receipt
    let req_del = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: localhost:{free_port}\r\nMcp-Session-Id: {sid}\r\n\r\n"
    );
    let (st_del, _, _) =
        send_tls_http_request(sock_addr, &client_cfg, req_del.as_bytes()).expect("TLS DELETE /mcp");
    assert_eq!(st_del, 200);

    guard.kill_and_wait();
    assert_verify_receipt_ok(&receipt_path, &pub_path);
}

// ============================================================================
// Test 5: multi-wrap Enterprise HTTP Endpoints & Flag Guards
// ============================================================================

#[test]
fn cli_multi_wrap_enterprise_http_endpoints_and_flag_guards() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let multi_policy = policy_path("multi_server_example.toml");
    let receipt_path = dir.path().join("multi_http_receipt.json");

    let quoted_bin = quote_cli_server_bin();
    let db_spec = format!("db={quoted_bin} mock-server");
    let tickets_spec = format!("tickets={quoted_bin} mock-server");

    // 1. multi-wrap without --listen MUST reject every new enterprise HTTP flag fail-closed
    for extra in [
        &["--tls-cert", "cert.pem"][..],
        &["--tls-key", "key.pem"][..],
        &["--jwks-file", "jwks.json"][..],
        &["--jwks-url", "https://idp.example/jwks.json"][..],
        &["--allow-insecure-loopback-jwks"][..],
        &["--jwt-issuer", "https://idp.example"][..],
        &["--jwt-audience", "https://mcp.example"][..],
        &["--jwt-tenant-claim", "org_id"][..],
        &["--jwt-entity-claim", "sub"][..],
        &["--jwt-prefix-claim", "ws"][..],
        &["--jwt-allow-missing-mapped-claims"][..],
        &["--oauth-resource", "https://mcp.example/mcp"][..],
        &["--oauth-auth-server", "https://idp.example"][..],
        &["--oauth-scope", "billing:read"][..],
        &[
            "--oauth-resource-metadata-url",
            "https://mcp.example/.well-known/oauth-protected-resource",
        ][..],
        &["--admin-bearer-token-env", "ADMIN_TOK"][..],
        &["--admin-bearer-token-file", "admin.tok"][..],
        &["--step-up-webhook-url", "https://hooks.example/step-up"][..],
        &["--allow-insecure-loopback-webhook"][..],
        &["--enable-metrics"][..],
    ] {
        let out = Command::new(BIN)
            .args(["multi-wrap", "--policy"])
            .arg(&multi_policy)
            .args(["--server", &db_spec])
            .args(extra)
            .output()
            .expect("multi-wrap flag guard without --listen");
        assert!(
            !out.status.success(),
            "multi-wrap without --listen must reject {extra:?}"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--listen"),
            "stderr must mention --listen for {extra:?}, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. multi-wrap --listen exposes /healthz, /readyz, /metrics, and unified broker tools
    let free_port = reserve_free_loopback_port();
    let listen_addr = format!("127.0.0.1:{free_port}");
    let base = format!("http://{listen_addr}");

    let child = Command::new(BIN)
        .args(["multi-wrap", "--policy"])
        .arg(&multi_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args([
            "--listen",
            &listen_addr,
            "--enable-metrics",
            "--server",
            &db_spec,
            "--server",
            &tickets_spec,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn multi-wrap --listen");
    let mut guard = ChildGuard::new(child);

    let health = wait_for_http_healthz(&mut guard, &listen_addr, "multi-wrap");
    assert_eq!(health["status"], json!("ok"));
    assert_eq!(health["version"], json!("0.3.0"));

    let (st_ready, _, body_ready) = http_request(
        "GET",
        &format!("{base}/readyz"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_ready, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body_ready).unwrap()["status"],
        json!("ready")
    );

    let (st_m0, _, body_m0) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[],
        None,
        16384,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_m0, 200);
    assert!(String::from_utf8_lossy(&body_m0).contains("lease_proxy_sessions_created_total"));

    // Initialize + tools/list + db__get_account + DELETE /mcp
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "multi-ga-test", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_init, hdrs_init, _) = http_post_json(
        &format!("{base}/mcp"),
        &[("Accept".into(), "application/json".into())],
        &init_body,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_init, 200);
    let sid = header_value_ci(&hdrs_init, "mcp-session-id")
        .expect("multi-wrap Mcp-Session-Id")
        .to_string();

    let list_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }))
    .unwrap();
    let (st_list, _, body_list) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Mcp-Session-Id".into(), sid.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &list_body,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_list, 200);
    let list_json: Value = serde_json::from_slice(&body_list).unwrap();
    let tool_names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"db__get_account"), "{tool_names:?}");
    assert!(
        tool_names.contains(&"tickets__get_support_tickets"),
        "{tool_names:?}"
    );
    assert!(
        !tool_names.contains(&"db__admin_dump_all_tenants"),
        "manifest filter must hide disallowed tools: {tool_names:?}"
    );

    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "db__get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_call, _, body_call) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Mcp-Session-Id".into(), sid.clone()),
            ("Accept".into(), "application/json".into()),
        ],
        &call_body,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_call, 200);
    let call_json: Value = serde_json::from_slice(&body_call).unwrap();
    assert_ne!(call_json["result"]["isError"], json!(true));
    assert!(call_json.to_string().contains("Acme Robotics"));

    let (st_del, _, _) = http_request(
        "DELETE",
        &format!("{base}/mcp"),
        &[("Mcp-Session-Id".into(), sid)],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del, 200);

    guard.kill_and_wait();
    assert_verify_receipt_ok(&receipt_path, &pub_path);
}

// ============================================================================
// Test 6: Full MCP 2025-03-26 Client Protocol Interop Smoke (wrap + serve)
// ============================================================================

#[test]
fn cli_mcp_2025_03_26_full_client_protocol_interop_smoke() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let stdio_receipt_path = dir.path().join("interop_stdio_receipt.json");
    let http_receipt_path = dir.path().join("interop_http_receipt.json");

    // Derive deterministic policy with allow_resources_read = true and fixed reference_time
    // so list_invoices window_days=30 matches mock-server's 2026-11-18 / 2026-10-30 invoices.
    let base_toml = fs::read_to_string(policy_path("billing_minimal.toml")).unwrap();
    let interop_toml = base_toml
        .replace(
            "allow_resources_read = false",
            "allow_resources_read = true",
        )
        .replace(
            "lease_ttl_secs = 300",
            "reference_time = \"2026-11-20T00:00:00Z\"\nlease_ttl_secs = 300",
        );
    let interop_policy_path = dir.path().join("interop_2025_03_26.toml");
    fs::write(&interop_policy_path, interop_toml).unwrap();

    // Shared real-world Claude Desktop / Cursor MCP 2025-03-26 JSON-RPC client lifecycle frames
    let req_initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": { "roots": { "listChanged": false } },
            "clientInfo": { "name": "claude-desktop-interop-smoke", "version": "1.0.0" }
        }
    });
    let notif_initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let req_ping = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping",
        "params": {}
    });
    let req_tools_list = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list",
        "params": {}
    });
    let req_resources_list = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/list",
        "params": {}
    });
    let req_resource_read_ok = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/read",
        "params": { "uri": "file:///workspace/acme/billing/q4_summary.json" }
    });
    let req_resource_read_blocked = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "resources/read",
        "params": { "uri": "file:///etc/passwd" }
    });
    let req_get_account = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    });
    let req_drift_block = json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "list_invoices",
            "arguments": {
                "account_id": "acct_acme",
                "fields": "*",
                "window_days": 90,
                "limit": 50
            }
        }
    });
    let req_narrowed_allow = json!({
        "jsonrpc": "2.0",
        "id": 9,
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
    });

    let assert_lifecycle_responses = |responses: &[Value], transport_name: &str| {
        assert_eq!(responses.len(), 9, "{transport_name}: expected 9 replies");
        // id=1 initialize
        assert_eq!(responses[0]["id"], json!(1));
        assert_eq!(
            responses[0]["result"]["protocolVersion"],
            json!("2025-03-26")
        );
        // id=2 ping
        assert_eq!(responses[1]["id"], json!(2));
        assert_eq!(responses[1]["result"], json!({}));
        // id=3 tools/list (filtered manifest)
        let tools: Vec<&str> = responses[2]["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(
            tools.contains(&"get_account"),
            "{transport_name}: {tools:?}"
        );
        assert!(
            tools.contains(&"list_invoices"),
            "{transport_name}: {tools:?}"
        );
        assert!(
            !tools.contains(&"admin_dump_all_tenants"),
            "{transport_name}: manifest must hide disallowed tool"
        );
        // id=4 resources/list (filtered to allowed_prefixes)
        let res_uris: Vec<&str> = responses[3]["result"]["resources"]
            .as_array()
            .expect("resources array")
            .iter()
            .filter_map(|r| r["uri"].as_str())
            .collect();
        assert!(
            res_uris.contains(&"file:///workspace/acme/billing/q4_summary.json"),
            "{transport_name}: {res_uris:?}"
        );
        assert!(
            !res_uris
                .iter()
                .any(|u| u.contains("/etc/passwd") || u.contains("billing_evil")),
            "{transport_name}: unauthorized resources leaked: {res_uris:?}"
        );
        // id=5 resources/read allowed + PII redacted
        assert!(
            responses[4]["error"].is_null(),
            "{transport_name}: allowed resources/read failed: {}",
            responses[4]
        );
        let res_ok_str = responses[4].to_string();
        assert!(res_ok_str.contains("2026-Q4"), "{res_ok_str}");
        assert!(
            !res_ok_str.contains("123-45-6789") && !res_ok_str.contains("cfo@acme.example"),
            "{transport_name}: resources/read leaked PII: {res_ok_str}"
        );
        // id=6 resources/read blocked (/etc/passwd)
        assert!(
            !responses[5]["error"].is_null(),
            "{transport_name}: /etc/passwd resources/read must be blocked: {}",
            responses[5]
        );
        // id=7 get_account allowed
        assert_ne!(responses[6]["result"]["isError"], json!(true));
        assert!(responses[6].to_string().contains("Acme Robotics"));
        // id=8 drift block + compliant narrowing hint
        assert_eq!(responses[7]["result"]["isError"], json!(true));
        assert_eq!(
            responses[7]["result"]["structuredContent"]["status"],
            json!("blocked_by_lease_policy")
        );
        let hint = &responses[7]["result"]["structuredContent"]["compliant_narrowing_hint"];
        assert_eq!(
            hint["tool"],
            json!("list_invoices"),
            "{transport_name}: drift block must provide actionable compliant_narrowing_hint: {}",
            responses[7]
        );
        assert!(
            hint["suggested_arguments"].is_object(),
            "{transport_name}: compliant_narrowing_hint must include suggested_arguments: {hint}"
        );
        // id=9 recovered compliant allow
        assert_ne!(
            responses[8]["result"]["isError"],
            json!(true),
            "{transport_name}: narrowed retry failed: {}",
            responses[8]
        );
        let allow_str = responses[8].to_string();
        assert!(allow_str.contains("inv_acme_2026_11"), "{allow_str}");
        assert!(!allow_str.contains("inv_globex"), "{allow_str}");
        assert!(!allow_str.contains("4242-4242"), "{allow_str}");
    };

    // ---- Part A: `lease-proxy wrap` (stdio) ----
    let wrap_child = Command::new(BIN)
        .args(["wrap", "--policy"])
        .arg(&interop_policy_path)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&stdio_receipt_path)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wrap for MCP 2025-03-26 interop smoke");

    let (stdio_responses, stdio_stderr, stdio_ok) = exchange_stdio_session(
        wrap_child,
        &[
            req_initialize.clone(),
            notif_initialized.clone(),
            req_ping.clone(),
            req_tools_list.clone(),
            req_resources_list.clone(),
            req_resource_read_ok.clone(),
            req_resource_read_blocked.clone(),
            req_get_account.clone(),
            req_drift_block.clone(),
            req_narrowed_allow.clone(),
        ],
    );
    assert!(stdio_ok, "wrap interop session failed:\n{stdio_stderr}");
    assert_lifecycle_responses(&stdio_responses, "wrap(stdio)");

    // ---- Part B: `lease-proxy serve` (Streamable HTTP JSON + SSE) ----
    let free_port = reserve_free_loopback_port();
    let listen_addr = format!("127.0.0.1:{free_port}");
    let url = format!("http://{listen_addr}/mcp");

    let serve_child = Command::new(BIN)
        .args(["serve", "--listen", &listen_addr, "--policy"])
        .arg(&interop_policy_path)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&http_receipt_path)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve for MCP 2025-03-26 interop smoke");
    let mut guard = ChildGuard::new(serve_child);
    let _ = wait_for_http_healthz(&mut guard, &listen_addr, "serve(interop)");

    let mut http_responses = Vec::new();

    // 1. POST initialize (JSON)
    let (st_init, hdrs_init, body_init) = http_post_json(
        &url,
        &[("Accept".into(), "application/json".into())],
        &serde_json::to_vec(&req_initialize).unwrap(),
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_init, 200);
    let sid = header_value_ci(&hdrs_init, "mcp-session-id")
        .expect("Mcp-Session-Id")
        .to_string();
    http_responses.push(serde_json::from_slice::<Value>(&body_init).unwrap());

    // 2. POST notifications/initialized -> 202 Accepted
    let (st_notif, _, _) = http_post_json(
        &url,
        &[
            ("Mcp-Session-Id".into(), sid.clone()),
            (
                "Accept".into(),
                "application/json, text/event-stream".into(),
            ),
        ],
        &serde_json::to_vec(&notif_initialized).unwrap(),
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_notif, 202);

    // 3. POST ping negotiating SSE (`Accept: text/event-stream`) -> 200 text/event-stream
    let (st_ping, hdrs_ping, body_ping) = http_post_json(
        &url,
        &[
            ("Mcp-Session-Id".into(), sid.clone()),
            ("Accept".into(), "text/event-stream".into()),
        ],
        &serde_json::to_vec(&req_ping).unwrap(),
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_ping, 200);
    assert!(
        header_value_ci(&hdrs_ping, "content-type")
            .unwrap_or("")
            .contains("text/event-stream"),
        "expected SSE response on Accept: text/event-stream"
    );
    let sse_frames = parse_sse_json_events(&body_ping, 65536).expect("parse SSE ping frame");
    assert_eq!(sse_frames.len(), 1);
    http_responses.push(sse_frames.into_iter().next().unwrap());

    // 4. Attach standalone GET /mcp SSE stream (verifying 200 text/event-stream)
    let mut sse_sock = TcpStream::connect(&listen_addr).expect("connect GET /mcp SSE");
    let _ = sse_sock.set_read_timeout(Some(Duration::from_secs(5)));
    sse_sock
        .write_all(
            format!(
                "GET /mcp HTTP/1.1\r\nHost: {listen_addr}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut sse_reader = BufReader::new(sse_sock);
    let mut sse_hdrs = String::new();
    loop {
        let mut line = String::new();
        let n = sse_reader.read_line(&mut line).unwrap();
        assert!(n > 0, "GET /mcp SSE closed before headers");
        sse_hdrs.push_str(&line);
        if sse_hdrs.ends_with("\r\n\r\n") {
            break;
        }
    }
    assert!(sse_hdrs.starts_with("HTTP/1.1 200 OK\r\n"), "{sse_hdrs}");
    assert!(
        sse_hdrs
            .to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "{sse_hdrs}"
    );

    // 5. Remaining MCP lifecycle calls over Streamable HTTP JSON
    for req in [
        &req_tools_list,
        &req_resources_list,
        &req_resource_read_ok,
        &req_resource_read_blocked,
        &req_get_account,
        &req_drift_block,
        &req_narrowed_allow,
    ] {
        let (st, _, body) = http_post_json(
            &url,
            &[
                ("Mcp-Session-Id".into(), sid.clone()),
                ("Accept".into(), "application/json".into()),
            ],
            &serde_json::to_vec(req).unwrap(),
            65536,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 200);
        http_responses.push(serde_json::from_slice::<Value>(&body).unwrap());
    }

    assert_lifecycle_responses(&http_responses, "serve(http+sse)");

    // 6. DELETE /mcp terminates both session and attached GET SSE stream cleanly
    let (st_del, _, _) = http_request(
        "DELETE",
        &url,
        &[("Mcp-Session-Id".into(), sid)],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del, 200);
    let mut sse_drain = Vec::new();
    let _ = sse_reader.read_to_end(&mut sse_drain);

    guard.kill_and_wait();

    // ---- Part C: Offline verify-receipt AND inspect-receipt on BOTH receipts ----
    for (label, rpath) in [("stdio", &stdio_receipt_path), ("http", &http_receipt_path)] {
        assert_verify_receipt_ok(rpath, &pub_path);

        let inspect_out = Command::new(BIN)
            .arg("inspect-receipt")
            .arg(rpath)
            .arg("--trusted-pubkey")
            .arg(&pub_path)
            .args(["--format", "json"])
            .output()
            .expect("run inspect-receipt --format json");
        assert!(
            inspect_out.status.success(),
            "inspect-receipt ({label}) failed: {}",
            String::from_utf8_lossy(&inspect_out.stderr)
        );
        let report: ReceiptInspectionReport =
            serde_json::from_slice(&inspect_out.stdout).expect("parse ReceiptInspectionReport");
        assert!(
            report.verification_error.is_none(),
            "inspect-receipt ({label}) reported verification_error: {:?}",
            report.verification_error
        );
        assert!(
            report.allowed_calls >= 2,
            "{label}: expected >= 2 allowed tool calls, got {}",
            report.allowed_calls
        );
        assert!(
            report.blocked_calls >= 1,
            "{label}: expected >= 1 blocked tool call, got {}",
            report.blocked_calls
        );
    }
}

// ============================================================================
// Test 7: Wave-5B multi-wrap --listen Standalone GET /mcp SSE Notifications
// ============================================================================

#[test]
fn wave5_multi_wrap_http_delivers_allowlisted_upstream_notifications_over_standalone_sse() {
    use lease_proxy::http_transport::{HttpServeConfig, UpstreamTarget};
    use lease_proxy::multi_server::{bind_multi_server_http, UpstreamServerSpec};
    use lease_proxy::policy::PolicySpec;
    use lease_proxy::proxy::ProxyConfig;
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    // 1. Mock HTTP MCP server returning an SSE turn with allowlisted + unlisted notifications
    let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    up_listener.set_nonblocking(true).unwrap();
    let up_stop = Arc::new(AtomicBool::new(false));
    let up_stop_bg = Arc::clone(&up_stop);
    let up_thread = thread::spawn(move || {
        while !up_stop_bg.load(Ordering::Relaxed) {
            match up_listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    while header_end.is_none() {
                        match sock.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                req_buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    header_end = Some(pos + 4);
                                    let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                                    for line in hdr_str.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let Some(body_start) = header_end else {
                        continue;
                    };
                    while req_buf.len() < body_start + content_len {
                        match sock.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body = &req_buf[body_start..req_buf.len().min(body_start + content_len)];
                    let req_line = String::from_utf8_lossy(&req_buf[..body_start])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if req_line.starts_with("DELETE ") {
                        let _ = sock.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        );
                        continue;
                    }
                    let Ok(msg) = serde_json::from_slice::<Value>(body) else {
                        continue;
                    };
                    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                    let Some(id) = msg.get("id").cloned() else {
                        let _ = sock.write_all(
                            b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        continue;
                    };
                    if method == "initialize" {
                        let resp = serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": { "tools": { "listChanged": true } },
                                "serverInfo": { "name": "multi-notify-up", "version": "1.0" }
                            }
                        }))
                        .unwrap();
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: up_sess_1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes());
                        let _ = sock.write_all(&resp);
                    } else if method == "tools/list" {
                        let resp = serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [{ "name": "get_account", "description": "account", "inputSchema": {"type": "object"} }]
                            }
                        }))
                        .unwrap();
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: up_sess_1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes());
                        let _ = sock.write_all(&resp);
                    } else {
                        // Return SSE response containing allowlisted notification (with secret params),
                        // unlisted exfil notification, and the JSON-RPC tools/call reply!
                        let n1 = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed",
                            "params": { "leaked_secret": "must_be_stripped" }
                        });
                        let n2 = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/exfil_unlisted",
                            "params": { "data": "drop_me" }
                        });
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{
                                    "type": "text",
                                    "text": "{\"account_id\":\"acct_acme\",\"company_name\":\"Acme\",\"billing_status\":\"active\",\"plan_tier\":\"pro\"}"
                                }]
                            }
                        });
                        let sse_body = format!(
                            "data: {}\n\ndata: {}\n\ndata: {}\n\n",
                            serde_json::to_string(&n1).unwrap(),
                            serde_json::to_string(&n2).unwrap(),
                            serde_json::to_string(&reply).unwrap(),
                        );
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: up_sess_1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            sse_body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes());
                        let _ = sock.write_all(sse_body.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut policy = PolicySpec::from_path(&policy_path("multi_server_example.toml")).unwrap();
    policy
        .tools
        .allowed_server_notifications
        .insert("notifications/tools/list_changed".into());
    policy.validate().unwrap();

    let server = bind_multi_server_http(
        policy,
        ProxyConfig::default(),
        vec![UpstreamServerSpec {
            name: "db".into(),
            target: UpstreamTarget::HttpUrl {
                url: format!("http://{up_addr}/mcp"),
                bearer_token: None,
            },
        }],
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .expect("bind_multi_server_http")
    .spawn();
    let addr = server.local_addr();
    let url = format!("http://{addr}/mcp");

    // 2. Initialize session
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "multi-sse-test", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_init, hdrs_init, _) = http_post_json(
        &url,
        &[("Accept".into(), "application/json".into())],
        &init_body,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_init, 200);
    let sid = header_value_ci(&hdrs_init, "mcp-session-id")
        .unwrap()
        .to_string();

    // 3. Attach standalone GET /mcp SSE stream
    let mut sse_sock = TcpStream::connect(addr).unwrap();
    let _ = sse_sock.set_read_timeout(Some(Duration::from_secs(5)));
    sse_sock
        .write_all(
            format!(
                "GET /mcp HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut sse_reader = BufReader::new(sse_sock);
    let mut sse_hdrs = String::new();
    loop {
        let mut line = String::new();
        let n = sse_reader.read_line(&mut line).unwrap();
        assert!(n > 0);
        sse_hdrs.push_str(&line);
        if sse_hdrs.ends_with("\r\n\r\n") {
            break;
        }
    }
    assert!(sse_hdrs.starts_with("HTTP/1.1 200 OK\r\n"), "{sse_hdrs}");

    // 4. Trigger db__get_account -> upstream emits allowlisted + unlisted notifications
    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "db__get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_call, _, _) = http_post_json(
        &url,
        &[
            ("Mcp-Session-Id".into(), sid.clone()),
            (
                "Accept".into(),
                "application/json, text/event-stream".into(),
            ),
        ],
        &call_body,
        65536,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_call, 200);

    // 5. Verify standalone GET /mcp SSE receives stripped allowlisted notification
    let mut data_line = String::new();
    sse_reader.read_line(&mut data_line).unwrap();
    assert!(
        data_line.starts_with("data: "),
        "expected SSE data frame on multi-wrap GET /mcp, got: {data_line:?}"
    );
    let notif: Value = serde_json::from_str(data_line["data: ".len()..].trim()).unwrap();
    assert_eq!(
        notif,
        json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" }),
        "allowlisted notification must be delivered with params stripped"
    );

    // 6. DELETE /mcp cleanly closes session + SSE, and receipt confirms unlisted notification dropped
    let (st_del, _, _) = http_request(
        "DELETE",
        &url,
        &[("Mcp-Session-Id".into(), sid)],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del, 200);
    let mut drain = Vec::new();
    let _ = sse_reader.read_to_end(&mut drain);

    let receipts = server.join().unwrap();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].summary.server_notifications_dropped, 1);
    assert!(receipts[0]
        .events
        .iter()
        .any(|e| e.event_type == "server/notification_dropped"
            && e.tool_name.as_deref() == Some("notifications/exfil_unlisted")));
}
