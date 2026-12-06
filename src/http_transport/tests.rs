use super::*;
use crate::policy::{
    default_allowed_mcp_methods, ArgBindings, DataBounds, PiiClass, PolicySpec, ResponseMode,
    ScopeBounds, SqlDialect, TimeBounds, ToolBounds, ToolKind, ToolRule,
};
use crate::proxy::ProxyConfig;
use crate::state::{verify_receipt_detailed, ComplianceReceipt};
use crate::transport::JsonRpcTransport;
use jiff::civil::Date;
use jiff::Timestamp;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
fn spawn_mock_upstream_http_mcp(use_sse: bool) -> (SocketAddr, Arc<AtomicBool>, JoinHandle<()>) {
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

    let obs_fold = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Test: a\r\n continued\r\n\r\n";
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
    let big_cl = b"POST /mcp HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 999999999\r\n\r\n";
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
        parse_http_response(&mut BufReader::new(s1), 4096, Duration::from_secs(5), false).unwrap();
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

    // 4. GET /mcp without Mcp-Session-Id -> 400 Bad Request; PUT /mcp -> 405 Method Not Allowed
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
    assert_eq!(st4, 400);

    let (st5, _, _) = http_request(
        "PUT",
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
    assert_eq!(st5, 405);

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
    let with_100 = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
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
    let q0_json = negotiate_accept_headers(["application/json;q=0, text/event-stream"].into_iter());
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
                        let val: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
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
                            while !stop_c.load(Ordering::Relaxed) && Instant::now() < hang_until {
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
    let parsed = parse_http_request(&mut BufReader::new(&raw[..]), 4096, Duration::MAX).unwrap();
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
    let (live_step_up_tx, _live_step_up_rx) = std::sync::mpsc::sync_channel(1);
    let (_sse_tx, sse_rx) = std::sync::mpsc::sync_channel(1);
    let entry = SessionEntry {
        bridge: Arc::new(Mutex::new(bridge)),
        shutdown,
        cancel_hook: None,
        worker_exited,
        in_flight: Arc::clone(&in_flight),
        last_active_ms: Arc::new(AtomicI64::new(1_000)),
        live_lease_expiry_ms: Arc::clone(&live_expiry_ms),
        trajectory_id: "traj_unit_test".into(),
        live_step_up_tx,
        sse_notify_rx: Arc::new(Mutex::new(sse_rx)),
        sse_attached: Arc::new(AtomicBool::new(false)),
        owner_principal_hash: None,
    };

    // Even past live_lease_expiry_ms (2000 > 1000), an in-flight turn MUST NOT be reaped!
    assert!(!entry.is_expired_or_idle(2_000, Duration::from_secs(60), 0));

    // Simulate operator step-up extending live_lease_expiry_ms to 10_000 and finishing turn
    live_expiry_ms.store(10_000, Ordering::Release);
    in_flight.store(false, Ordering::Release);
    assert!(
        !entry.is_expired_or_idle(5_000, Duration::from_secs(60), 0),
        "extended lease TTL via live AtomicI64 must prevent premature reaping"
    );
    // Once past the extended expiry and idle (not in flight) with grace_ms = 0, reaping activates cleanly
    assert!(entry.is_expired_or_idle(10_001, Duration::from_secs(60), 0));
    // With bounded post-expiry step-up grace window (e.g., 5_000 ms), session stays alive until 15_000 ms
    assert!(!entry.is_expired_or_idle(12_000, Duration::from_secs(60), 5_000));
    assert!(entry.is_expired_or_idle(15_001, Duration::from_secs(60), 5_000));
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

    // 1. Initialize HTTP session (starts 3-second lease TTL)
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
    //    ticks. (With `step_up_dir` + `KeyMode::OperatorPinned`, the post-expiry
    //    step-up grace window also keeps the session alive past t=3.0s; idle step-up
    //    polling ingests the approval before the next turn so the receipt records the
    //    `operator/step_up` event and Hop 1 extension.)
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
    // across macOS, Linux, and Windows (whose loopback auto-tuning can grow after initial fill).
    fn saturate_tcp_send_buffer(stream: &mut TcpStream) {
        let big_chunk = vec![b'A'; 256 * 1024];
        let small_chunk = vec![b'A'; 1024];
        let cap_bytes = 256 * 1024 * 1024;
        let deadline = Instant::now() + Duration::from_secs(3);
        stream.set_nonblocking(true).unwrap();
        let mut written = 0usize;

        while written < cap_bytes && Instant::now() < deadline {
            match stream.write(&big_chunk) {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("unexpected error while saturating TCP buffer: {e}"),
            }
        }

        // Settle until 3 consecutive passes return WouldBlock with 0 bytes accepted so macOS
        // lo0 send/recv buffer auto-tuning has completely stabilized.
        let mut consecutive_blocked = 0u8;
        while consecutive_blocked < 3 && written < cap_bytes && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
            let mut accepted_this_pass = 0usize;
            while written < cap_bytes && Instant::now() < deadline {
                match stream.write(&big_chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        written += n;
                        accepted_this_pass += n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => panic!("unexpected error while settling TCP buffer: {e}"),
                }
            }
            while written < cap_bytes && Instant::now() < deadline {
                match stream.write(&small_chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        written += n;
                        accepted_this_pass += n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => panic!("unexpected error while fine-settling TCP buffer: {e}"),
                }
            }
            if accepted_this_pass == 0 {
                consecutive_blocked += 1;
            } else {
                consecutive_blocked = 0;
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
    let fixed_deadline1 = Instant::now() + Duration::from_secs(10);
    let mut err_opt = None;
    for _ in 0..64 {
        if let Err(e) =
            write_all_with_deadline(&mut client, &payload, fixed_deadline1, Some(&shutdown))
        {
            err_opt = Some(e);
            break;
        }
    }
    let err = err_opt.expect("blocked write must abort when shutdown flips");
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
    let fixed_deadline2 = Instant::now() + Duration::from_millis(120);
    let mut err2_opt = None;
    for _ in 0..64 {
        if let Err(e) = write_all_with_deadline(&mut client2, &payload, fixed_deadline2, None) {
            err2_opt = Some(e);
            break;
        }
    }
    let err2 = err2_opt.expect("blocked write must time out at wall-clock deadline");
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

// ============================================================================
// Enterprise GA Integration Tests (TLS, Operational Endpoints, JWT, SSE,
// Operator /admin/step-up HTTP API, and Async Step-Up Webhook)
// ============================================================================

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
    // OID 2.5.4.3 (commonName)
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[oid_cn, val]);
    let rdn = der_set(&[atv]);
    der_seq(&[rdn])
}

fn der_ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519), no parameters per RFC 8410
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
    issuer_kp: &ring::signature::Ed25519KeyPair,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pub: &[u8],
    serial: &[u8],
    extensions: Vec<Vec<u8>>,
) -> Vec<u8> {
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3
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
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Generate a fresh in-memory Ed25519 CA + server leaf X.509 v3 chain (SAN: localhost + 127.0.0.1)
/// returning `(ca_der, chain_pem, leaf_pkcs8_pem)` with zero external crates or hardcoded keys.
fn generate_test_tls_chain_pem() -> (Vec<u8>, String, String) {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();

    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();

    // CA extensions: BasicConstraints(cA=true) + KeyUsage(keyCertSign = bit 5 -> 0x04, 2 unused bits)
    let ca_bc = der_seq(&[der_tlv(0x01, &[0xff])]);
    let ca_ku = der_bit_string(&[0x04], 2);
    let ca_der = sign_test_x509_ed25519(
        &ca_kp,
        "lease-proxy-test-ca",
        "lease-proxy-test-ca",
        ca_kp.public_key().as_ref(),
        &[0x01],
        vec![
            der_extension(&[0x55, 0x1d, 0x13], true, &ca_bc),
            der_extension(&[0x55, 0x1d, 0x0f], true, &ca_ku),
        ],
    );

    // Leaf extensions: BasicConstraints(cA=false), EKU(id-kp-serverAuth), SAN(DNS=localhost, IP=127.0.0.1)
    let leaf_bc = der_seq(&[]);
    let eku_server_auth = der_seq(&[der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
    )]);
    let san = der_seq(&[der_tlv(0x82, b"localhost"), der_tlv(0x87, &[127, 0, 0, 1])]);
    let leaf_der = sign_test_x509_ed25519(
        &ca_kp,
        "lease-proxy-test-ca",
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

fn generate_test_ed25519_jwk(kid: &str) -> (ring::signature::Ed25519KeyPair, Value) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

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

fn sign_test_eddsa_jwt(kp: &ring::signature::Ed25519KeyPair, kid: &str, payload: &Value) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{h}.{p}");
    let sig = kp.sign(signing_input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{signing_input}.{s}")
}

#[test]
fn ga_validate_serve_config_enterprise_guards() {
    use crate::auth::{JwksSource, JwtAuthConfig, OAuthResourceMetadataConfig};
    use std::path::PathBuf;

    let sample_jwt = JwtAuthConfig::new(
        "https://idp.example.test",
        "https://mcp.example.test",
        JwksSource::StaticFile(PathBuf::from("/tmp/jwks.json")),
    );

    // 1. Dual client auth (bearer_token + jwt_auth) MUST fail closed
    let dual_auth = HttpServeConfig {
        bearer_token: Some("client_tok".into()),
        jwt_auth: Some(sample_jwt.clone()),
        ..Default::default()
    };
    let err = validate_serve_config(&dual_auth).unwrap_err();
    assert!(
        matches!(err, HttpTransportError::InvalidConfig(ref m) if m.contains("either bearer_token or jwt_auth")),
        "unexpected error: {err:?}"
    );

    // 2. Non-loopback with allow_non_loopback=true and jwt_auth (no bearer_token) succeeds
    let non_loopback_jwt = HttpServeConfig {
        listen_addr: "0.0.0.0:8443".parse().unwrap(),
        allow_non_loopback: true,
        jwt_auth: Some(sample_jwt.clone()),
        ..Default::default()
    };
    assert!(validate_serve_config(&non_loopback_jwt).is_ok());

    // 3. Non-loopback with allow_non_loopback=false and jwt_auth fails closed
    let non_loopback_disallowed = HttpServeConfig {
        listen_addr: "0.0.0.0:8443".parse().unwrap(),
        allow_non_loopback: false,
        jwt_auth: Some(sample_jwt),
        ..Default::default()
    };
    assert!(matches!(
        validate_serve_config(&non_loopback_disallowed),
        Err(HttpTransportError::UnsafeBind(_))
    ));

    // 4. admin_bearer_token guards: empty, whitespace, >4096 bytes, equal to bearer_token
    for bad_admin in ["".to_string(), "has space".to_string(), "a".repeat(4097)] {
        let cfg = HttpServeConfig {
            admin_bearer_token: Some(bad_admin),
            ..Default::default()
        };
        assert!(matches!(
            validate_serve_config(&cfg),
            Err(HttpTransportError::InvalidConfig(_))
        ));
    }
    let same_as_client = HttpServeConfig {
        bearer_token: Some("shared_secret_123".into()),
        admin_bearer_token: Some("shared_secret_123".into()),
        ..Default::default()
    };
    assert!(matches!(
        validate_serve_config(&same_as_client),
        Err(HttpTransportError::InvalidConfig(_))
    ));
    let distinct_admin = HttpServeConfig {
        bearer_token: Some("client_secret_123".into()),
        admin_bearer_token: Some("admin_secret_456".into()),
        ..Default::default()
    };
    assert!(validate_serve_config(&distinct_admin).is_ok());

    // 5. step_up_webhook_url TLS & loopback enforcement
    assert!(validate_serve_config(&HttpServeConfig {
        step_up_webhook_url: Some("https://hooks.example.test/step-up".into()),
        ..Default::default()
    })
    .is_ok());
    // Plain HTTP to external host rejected even when allow_insecure_loopback_webhook=true
    assert!(matches!(
        validate_serve_config(&HttpServeConfig {
            step_up_webhook_url: Some("http://hooks.example.test/step-up".into()),
            allow_insecure_loopback_webhook: true,
            ..Default::default()
        }),
        Err(HttpTransportError::InvalidConfig(_))
    ));
    // Plain HTTP to loopback rejected when allow_insecure_loopback_webhook=false
    assert!(matches!(
        validate_serve_config(&HttpServeConfig {
            step_up_webhook_url: Some("http://127.0.0.1:9000/hook".into()),
            allow_insecure_loopback_webhook: false,
            ..Default::default()
        }),
        Err(HttpTransportError::InvalidConfig(_))
    ));
    // Plain HTTP to loopback allowed ONLY when allow_insecure_loopback_webhook=true
    for ok_loopback in [
        "http://127.0.0.1:9000/hook",
        "http://localhost:9000/hook",
        "http://[::1]:9000/hook",
    ] {
        assert!(validate_serve_config(&HttpServeConfig {
            step_up_webhook_url: Some(ok_loopback.into()),
            allow_insecure_loopback_webhook: true,
            ..Default::default()
        })
        .is_ok());
    }

    // 6. Invalid oauth_metadata rejected fail-closed
    assert!(matches!(
        validate_serve_config(&HttpServeConfig {
            oauth_metadata: Some(OAuthResourceMetadataConfig {
                resource: "".into(),
                authorization_servers: vec![],
                scopes_supported: vec![],
                bearer_methods_supported: vec!["header".into()],
                resource_metadata_url: None,
            }),
            ..Default::default()
        }),
        Err(HttpTransportError::InvalidConfig(_))
    ));

    // 7. Missing TLS cert/key fails fast at StreamableHttpServer::bind time
    let bad_tls = HttpServeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls: Some(InboundTlsConfig {
            cert_path: PathBuf::from("/nonexistent/cert.pem"),
            key_path: PathBuf::from("/nonexistent/key.pem"),
        }),
        ..Default::default()
    };
    let bind_res = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        bad_tls,
    );
    assert!(matches!(
        bind_res,
        Err(HttpTransportError::InvalidConfig(_))
    ));
}

#[test]
fn ga_inbound_native_tls_e2e_healthz_and_mcp() {
    use rustls::pki_types::{CertificateDer, ServerName};

    let dir = tempfile::tempdir().unwrap();
    let (ca_der, chain_pem, key_pem) = generate_test_tls_chain_pem();
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    fs::write(&cert_path, chain_pem).unwrap();
    fs::write(&key_path, key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let serve_cfg = HttpServeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        bearer_token: Some("tls_client_token".into()),
        tls: Some(InboundTlsConfig {
            cert_path,
            key_path,
        }),
        enable_metrics: true,
        io_timeout: Duration::from_secs(5),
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
    let addr = server.local_addr();

    // Build a rustls client trusting ONLY our freshly generated test CA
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

    let tls_req = |raw_http: &[u8]| -> HttpRawResponse {
        let tcp = TcpStream::connect(addr).unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
        let server_name = ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(Arc::clone(&client_cfg), server_name).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(raw_http).unwrap();
        tls.flush().unwrap();
        let mut reader = BufReader::new(tls);
        parse_http_response(&mut reader, 65536, Duration::from_secs(5), false).unwrap()
    };

    // 1. GET /healthz over native TLS (no auth needed)
    let req_health = format!(
        "GET /healthz HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        addr.port()
    );
    let (st_h, _, body_h) = tls_req(req_health.as_bytes());
    assert_eq!(st_h, 200);
    let health_json: Value = serde_json::from_slice(&body_h).unwrap();
    assert_eq!(health_json["status"], json!("ok"));
    assert_eq!(health_json["version"], json!(env!("CARGO_PKG_VERSION")));
    assert_eq!(health_json["active_sessions"], json!(0));

    // 2. POST /mcp initialize over native TLS
    let init_payload = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "tls-e2e", "version": "1.0" }
        }
    }))
    .unwrap();
    let mut req_init = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer tls_client_token\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n",
        addr.port(),
        init_payload.len()
    )
    .into_bytes();
    req_init.extend_from_slice(&init_payload);
    let (st_init, hdrs_init, body_init) = tls_req(&req_init);
    assert_eq!(st_init, 200);
    let sid = single_header_ci(&hdrs_init, "mcp-session-id")
        .unwrap()
        .expect("TLS initialize must return Mcp-Session-Id")
        .to_string();
    let init_json: Value = serde_json::from_slice(&body_init).unwrap();
    assert_eq!(init_json["id"], json!(1));

    // 3. GET /metrics over native TLS
    let req_metrics = format!(
        "GET /metrics HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer tls_client_token\r\n\r\n",
        addr.port()
    );
    let (st_m, _, body_m) = tls_req(req_metrics.as_bytes());
    assert_eq!(st_m, 200);
    let m_text = String::from_utf8(body_m).unwrap();
    assert!(m_text.contains("lease_proxy_sessions_created_total 1"));
    assert!(m_text.contains("lease_proxy_active_sessions 1"));

    // 4. DELETE /mcp over native TLS
    let req_del = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer tls_client_token\r\nMcp-Session-Id: {sid}\r\n\r\n",
        addr.port()
    );
    let (st_del, _, _) = tls_req(req_del.as_bytes());
    assert_eq!(st_del, 200);

    let receipts = server.join().unwrap();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
    assert_eq!(receipts.len(), 1);
    let rep = verify_receipt_detailed(&receipts[0]).unwrap();
    assert!(rep.layer1_structural_ok && rep.layer2_semantic_replay_ok);
}

#[test]
fn ga_operational_endpoints_healthz_readyz_metrics_oauth_metadata() {
    use crate::auth::OAuthResourceMetadataConfig;

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let serve_cfg = HttpServeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        bearer_token: Some("ops_client_tok".into()),
        admin_bearer_token: Some("ops_admin_tok".into()),
        max_sessions: 1,
        enable_metrics: true,
        oauth_metadata: Some(OAuthResourceMetadataConfig {
            resource: "https://mcp.acme.example/mcp".into(),
            authorization_servers: vec!["https://auth.acme.example".into()],
            scopes_supported: vec!["mcp:read".into()],
            bearer_methods_supported: vec!["header".into()],
            resource_metadata_url: Some(
                "https://mcp.acme.example/.well-known/oauth-protected-resource".into(),
            ),
        }),
        io_timeout: Duration::from_secs(5),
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
    let addr = server.local_addr();
    let base = format!("http://{addr}");

    // 1. Host header enforcement applies to /healthz, /readyz, and /.well-known
    for path in [
        "/healthz",
        "/readyz",
        "/.well-known/oauth-protected-resource",
    ] {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: evil.attacker.example\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let (st, _, _) =
            parse_http_response(&mut BufReader::new(s), 4096, Duration::from_secs(5), false)
                .unwrap();
        assert_eq!(st, 403, "Host guard must block DNS rebinding on {path}");
    }

    // 2. GET /healthz & GET /readyz (unauthenticated probes)
    let (st_h, hdrs_h, body_h) = http_request(
        "GET",
        &format!("{base}/healthz"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_h, 200);
    assert_eq!(
        single_header_ci(&hdrs_h, "cache-control").unwrap(),
        Some("no-store")
    );
    let h_json: Value = serde_json::from_slice(&body_h).unwrap();
    assert_eq!(h_json["status"], json!("ok"));
    assert_eq!(h_json["active_sessions"], json!(0));

    let (st_r, _, body_r) = http_request(
        "GET",
        &format!("{base}/readyz"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_r, 200);
    let r_json: Value = serde_json::from_slice(&body_r).unwrap();
    assert_eq!(r_json["status"], json!("ready"));
    assert_eq!(r_json["max_sessions"], json!(1));

    // 3. GET /.well-known/oauth-protected-resource (RFC 9728, unauthenticated)
    let (st_meta, _, body_meta) = http_request(
        "GET",
        &format!("{base}/.well-known/oauth-protected-resource"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_meta, 200);
    let meta_json: Value = serde_json::from_slice(&body_meta).unwrap();
    assert_eq!(meta_json["resource"], json!("https://mcp.acme.example/mcp"));
    assert_eq!(
        meta_json["authorization_servers"],
        json!(["https://auth.acme.example"])
    );

    // 4. GET /metrics requires admin_bearer_token EXCLUSIVELY when configured (401 without token or with client token)
    let (st_m0, hdrs_m0, _) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_m0, 401);
    let www_auth = single_header_ci(&hdrs_m0, "www-authenticate")
        .unwrap()
        .expect("401 must include WWW-Authenticate");
    assert!(www_auth.contains(
        "resource_metadata=\"https://mcp.acme.example/.well-known/oauth-protected-resource\""
    ));

    let (st_mc_denied, _, _) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[("Authorization".into(), "Bearer ops_client_tok".into())],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_mc_denied, 401,
        "client bearer_token must be rejected on /metrics when admin_bearer_token is configured"
    );

    let (st_ma, hdrs_ma, body_ma) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[("Authorization".into(), "Bearer ops_admin_tok".into())],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_ma, 200);
    assert_eq!(
        single_header_ci(&hdrs_ma, "content-type").unwrap(),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let text_a = String::from_utf8(body_ma).unwrap();
    assert!(text_a.contains("# HELP lease_proxy_auth_failures_total"));
    assert!(text_a.contains("# TYPE lease_proxy_auth_failures_total counter"));
    assert!(text_a.contains("lease_proxy_auth_failures_total 2"));

    // 5. Open 1 session -> /readyz becomes 503 (at max_sessions=1); blocked call increments blocked_total
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "ops-test", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_i, hdrs_i, _) = http_post_json(
        &format!("{base}/mcp"),
        &[("Authorization".into(), "Bearer ops_client_tok".into())],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_i, 200);
    let sid = single_header_ci(&hdrs_i, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    let (st_r_full, _, body_r_full) = http_request(
        "GET",
        &format!("{base}/readyz"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_r_full, 503);
    let r_full_json: Value = serde_json::from_slice(&body_r_full).unwrap();
    assert_eq!(r_full_json["status"], json!("not_ready"));
    assert_eq!(r_full_json["active_sessions"], json!(1));

    // Trigger policy block (disallowed tool)
    let blocked_call = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "delete_database",
            "arguments": {}
        }
    }))
    .unwrap();
    let (st_blk, _, _) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), "Bearer ops_client_tok".into()),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        &blocked_call,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_blk, 200);

    // Close session -> receipt written, readyz returns 200 again
    let (st_del, _, _) = http_request(
        "DELETE",
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), "Bearer ops_client_tok".into()),
            ("Mcp-Session-Id".into(), sid),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del, 200);

    let (st_m2, _, body_m2) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[("Authorization".into(), "Bearer ops_admin_tok".into())],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_m2, 200);
    let m2 = String::from_utf8(body_m2).unwrap();
    assert!(m2.contains("lease_proxy_sessions_created_total 1"), "{m2}");
    assert!(m2.contains("lease_proxy_blocked_total 1"), "{m2}");
    assert!(m2.contains("lease_proxy_receipts_written_total 1"), "{m2}");
    assert!(m2.contains("lease_proxy_active_sessions 0"), "{m2}");

    let (st_r2, _, _) = http_request(
        "GET",
        &format!("{base}/readyz"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_r2, 200);

    let _ = server.join().unwrap();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
}

#[test]
fn ga_jwt_auth_per_caller_narrowing_and_session_principal_pinning() {
    use crate::auth::{
        JwksSource, JwtAlgorithm, JwtAuthConfig, JwtClaimMapping, OAuthResourceMetadataConfig,
    };

    let dir = tempfile::tempdir().unwrap();
    let (kp, jwk) = generate_test_ed25519_jwk("kid-ga-1");
    let jwks_path = dir.path().join("jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec(&json!({ "keys": [jwk] })).unwrap(),
    )
    .unwrap();

    // Base policy allows tenant_acme + {acct_acme, acct_bob}; JWT narrows each caller to their own acct!
    let mut policy = test_http_policy();
    policy.scope.allowed_entities = Some(
        ["acct_acme".to_string(), "acct_bob".to_string()]
            .into_iter()
            .collect(),
    );

    let mut jwt_cfg = JwtAuthConfig::new(
        "https://idp.acme.test",
        "https://mcp.acme.test",
        JwksSource::StaticFile(jwks_path),
    );
    jwt_cfg.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    jwt_cfg.claim_mapping = JwtClaimMapping {
        tenant_claim: Some("org_id".into()),
        entity_claim: Some("acct".into()),
        prefix_claim: None,
        require_mapped_claims: true,
    };

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let serve_cfg = HttpServeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        jwt_auth: Some(jwt_cfg),
        oauth_metadata: Some(OAuthResourceMetadataConfig {
            resource: "https://mcp.acme.test".into(),
            authorization_servers: vec!["https://idp.acme.test".into()],
            scopes_supported: vec![],
            bearer_methods_supported: vec!["header".into()],
            resource_metadata_url: Some(
                "https://mcp.acme.test/.well-known/oauth-protected-resource".into(),
            ),
        }),
        io_timeout: Duration::from_secs(5),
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
    let url = format!("http://{}/mcp", server.local_addr());

    let now = Timestamp::now().as_second();
    let jwt_alice = sign_test_eddsa_jwt(
        &kp,
        "kid-ga-1",
        &json!({
            "iss": "https://idp.acme.test",
            "aud": "https://mcp.acme.test",
            "sub": "user-alice",
            "exp": now + 600,
            "iat": now,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );
    let jwt_bob = sign_test_eddsa_jwt(
        &kp,
        "kid-ga-1",
        &json!({
            "iss": "https://idp.acme.test",
            "aud": "https://mcp.acme.test",
            "sub": "user-bob",
            "exp": now + 600,
            "iat": now,
            "org_id": "tenant_acme",
            "acct": "acct_bob"
        }),
    );
    let jwt_out_of_scope = sign_test_eddsa_jwt(
        &kp,
        "kid-ga-1",
        &json!({
            "iss": "https://idp.acme.test",
            "aud": "https://mcp.acme.test",
            "sub": "user-eve",
            "exp": now + 600,
            "iat": now,
            "org_id": "tenant_evil",
            "acct": "acct_acme"
        }),
    );

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "jwt-test", "version": "1.0" }
        }
    }))
    .unwrap();

    // 1. Missing Authorization -> 401 with WWW-Authenticate resource_metadata
    let (st_no_auth, hdrs_no_auth, _) =
        http_post_json(&url, &[], &init_body, 4096, Duration::from_secs(5)).unwrap();
    assert_eq!(st_no_auth, 401);
    assert!(single_header_ci(&hdrs_no_auth, "www-authenticate")
        .unwrap()
        .unwrap()
        .contains("resource_metadata="));

    // 2. Tampered JWT -> 401 and raw token MUST NEVER be echoed
    let tampered = format!("{jwt_alice}x");
    let (st_bad, _, body_bad) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {tampered}"))],
        &init_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_bad, 401);
    assert!(
        !String::from_utf8_lossy(&body_bad).contains(&tampered),
        "error body must never echo raw JWT"
    );

    // 3. Caller outside policy tenant scope -> 403 insufficient_scope
    let (st_eve, hdrs_eve, _) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {jwt_out_of_scope}"))],
        &init_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_eve, 403);
    assert!(single_header_ci(&hdrs_eve, "www-authenticate")
        .unwrap()
        .unwrap()
        .contains("insufficient_scope"));

    // 4. Alice initializes session -> narrowed strictly to acct_acme (NOT acct_bob!)
    let (st_a, hdrs_a, _) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {jwt_alice}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_a, 200);
    let sid_alice = single_header_ci(&hdrs_a, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // Alice calling list_invoices for her own acct_acme MUST succeed!
    let call_alice_acct = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "list_invoices",
            "arguments": { "account_id": "acct_acme", "limit": 5, "window_days": 7 }
        }
    }))
    .unwrap();
    let (st_alice_ok, _, body_alice_ok) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_alice}")),
            ("Mcp-Session-Id".into(), sid_alice.clone()),
        ],
        &call_alice_acct,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_alice_ok, 200);
    let alice_ok_resp: Value = serde_json::from_slice(&body_alice_ok).unwrap();
    assert!(
        alice_ok_resp["result"]["isError"].is_null(),
        "Alice must be allowed to query her own narrowed entity acct_acme: {alice_ok_resp}"
    );

    // Alice calling list_invoices for acct_bob MUST be blocked by her narrowed lease!
    let call_bob_acct = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "list_invoices",
            "arguments": { "account_id": "acct_bob", "limit": 5, "window_days": 7 }
        }
    }))
    .unwrap();
    let (st_narrow, _, body_narrow) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_alice}")),
            ("Mcp-Session-Id".into(), sid_alice.clone()),
        ],
        &call_bob_acct,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_narrow, 200);
    let narrow_resp: Value = serde_json::from_slice(&body_narrow).unwrap();
    assert_eq!(
        narrow_resp["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy"),
        "Alice's JWT-narrowed lease must block acct_bob even though base policy allows acct_bob"
    );

    // 5. Bob attempting POST, GET SSE, and DELETE on Alice's Mcp-Session-Id -> ALL 403 Forbidden!
    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "ping"
    }))
    .unwrap();
    let (st_bob_post, _, _) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_bob}")),
            ("Mcp-Session-Id".into(), sid_alice.clone()),
        ],
        &ping_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_bob_post, 403);

    let (st_bob_get, _, _) = http_request(
        "GET",
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_bob}")),
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), sid_alice.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_bob_get, 403);

    let (st_bob_del, _, _) = http_request(
        "DELETE",
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_bob}")),
            ("Mcp-Session-Id".into(), sid_alice.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_bob_del, 403);

    // 6. Alice's session MUST still be intact and usable by Alice!
    let (st_alice_ping, _, _) = http_post_json(
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_alice}")),
            ("Mcp-Session-Id".into(), sid_alice.clone()),
        ],
        &ping_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_alice_ping, 200);

    let (st_alice_del, _, _) = http_request(
        "DELETE",
        &url,
        &[
            ("Authorization".into(), format!("Bearer {jwt_alice}")),
            ("Mcp-Session-Id".into(), sid_alice),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_alice_del, 200);

    let _ = server.join().unwrap();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
}

#[test]
fn ga_standalone_get_mcp_sse_stream_notifications_and_lifecycle() {
    struct NotifyingUpstream {
        queued: VecDeque<Value>,
    }

    impl JsonRpcTransport for NotifyingUpstream {
        fn read_message(&mut self) -> io::Result<Option<Value>> {
            Ok(self.queued.pop_front())
        }
        fn write_message(&mut self, msg: &Value) -> io::Result<()> {
            let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(id) = msg.get("id").cloned() {
                if method == "initialize" {
                    self.queued.push_back(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": { "tools": { "listChanged": true } },
                            "serverInfo": { "name": "notify-mock", "version": "1.0" }
                        }
                    }));
                } else {
                    // Emit an allowlisted server notification before replying
                    self.queued.push_back(json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed"
                    }));
                    self.queued.push_back(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {}
                    }));
                }
            }
            Ok(())
        }
    }

    let mut policy = test_http_policy();
    policy
        .tools
        .allowed_server_notifications
        .insert("notifications/tools/list_changed".into());

    let serve_cfg = HttpServeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        enable_metrics: true,
        io_timeout: Duration::from_secs(5),
        session_idle_timeout: Duration::from_secs(30),
        ..Default::default()
    };
    let server = StreamableHttpServer::bind_with_upstream_factory(
        policy,
        ProxyConfig::default(),
        || {
            Ok(Box::new(NotifyingUpstream {
                queued: VecDeque::new(),
            }) as Box<dyn JsonRpcTransport + Send>)
        },
        serve_cfg,
    )
    .unwrap()
    .spawn();
    let addr = server.local_addr();
    let url = format!("http://{addr}/mcp");

    // 1. Initialize session
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "sse-test", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_init, hdrs_init, _) =
        http_post_json(&url, &[], &init_body, 8192, Duration::from_secs(5)).unwrap();
    assert_eq!(st_init, 200);
    let sid = single_header_ci(&hdrs_init, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // 2. Rejections: missing sid -> 400, missing text/event-stream Accept -> 406, unknown sid -> 404
    let (st_400, _, _) = http_request(
        "GET",
        &url,
        &[("Accept".into(), "text/event-stream".into())],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_400, 400);

    let (st_406, _, _) = http_request(
        "GET",
        &url,
        &[
            ("Accept".into(), "application/json".into()),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_406, 406);

    let (st_404, _, _) = http_request(
        "GET",
        &url,
        &[
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), "mcp_does_not_exist".into()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_404, 404);

    // 3. Attach 1st GET /mcp SSE stream on a live TCP socket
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

    // Read response header block until \r\n\r\n
    let mut sse_reader = BufReader::new(sse_sock);
    let mut hdr_buf = String::new();
    loop {
        let mut line = String::new();
        let n = std::io::BufRead::read_line(&mut sse_reader, &mut line).unwrap();
        assert!(n > 0, "SSE headers closed prematurely");
        hdr_buf.push_str(&line);
        if hdr_buf.ends_with("\r\n\r\n") {
            break;
        }
    }
    assert!(hdr_buf.starts_with("HTTP/1.1 200 OK\r\n"), "{hdr_buf}");
    assert!(
        hdr_buf
            .to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "{hdr_buf}"
    );

    // 4. Concurrent 2nd GET /mcp on same session MUST return 409 Conflict
    let (st_409, _, _) = http_request(
        "GET",
        &url,
        &[
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_409, 409);

    // /metrics reports sse_streams_active == 1
    let (st_m1, _, body_m1) = http_request(
        "GET",
        &format!("http://{addr}/metrics"),
        &[],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_m1, 200);
    assert!(String::from_utf8_lossy(&body_m1).contains("lease_proxy_sse_streams_active 1"));

    // 5. Trigger a POST /mcp request that causes upstream to emit an allowlisted notification
    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    }))
    .unwrap();
    let (st_ping, _, _) = http_post_json(
        &url,
        &[
            ("Mcp-Session-Id".into(), sid.clone()),
            (
                "Accept".into(),
                "application/json, text/event-stream".into(),
            ),
        ],
        &ping_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_ping, 200);

    // Read SSE event frame (`data: {...}\n\n`) from our live GET /mcp socket
    let mut data_line = String::new();
    std::io::BufRead::read_line(&mut sse_reader, &mut data_line).unwrap();
    assert!(
        data_line.starts_with("data: "),
        "expected SSE data frame, got: {data_line:?}"
    );
    let notif_val: Value = serde_json::from_str(data_line["data: ".len()..].trim()).unwrap();
    assert_eq!(
        notif_val["method"],
        json!("notifications/tools/list_changed")
    );

    // 6. DELETE /mcp MUST immediately terminate the attached GET SSE stream cleanly!
    let t_del = Instant::now();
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
    sse_reader.read_to_end(&mut drain).unwrap();
    let close_elapsed = t_del.elapsed();
    assert!(
        close_elapsed < Duration::from_secs(2),
        "GET SSE stream must close promptly on DELETE /mcp: {close_elapsed:?}"
    );

    // Give SseAttachGuard a brief tick to finish dropping after TCP FIN
    thread::sleep(Duration::from_millis(40));
    let (st_m2, _, body_m2) = http_request(
        "GET",
        &format!("http://{addr}/metrics"),
        &[],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_m2, 200);
    assert!(String::from_utf8_lossy(&body_m2).contains("lease_proxy_sse_streams_active 0"));

    let _ = server.join().unwrap();
}

#[test]
fn ga_admin_step_up_http_api_and_async_webhook_e2e() {
    use crate::lease::{mint_step_up_approval, KeyMode, StepUpGrant};
    use crate::proxy::StepUpAlertEvent;
    use ed25519_dalek::SigningKey;

    // 1. Spawn a local loopback webhook receiver
    let wh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    wh_listener.set_nonblocking(true).unwrap();
    let wh_stop = Arc::new(AtomicBool::new(false));
    let wh_stop_bg = Arc::clone(&wh_stop);
    let (alert_tx, alert_rx) = std::sync::mpsc::sync_channel::<StepUpAlertEvent>(8);
    let wh_thread = thread::spawn(move || {
        while !wh_stop_bg.load(Ordering::Relaxed) {
            match wh_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let req = {
                        let mut r = BufReader::new(&s);
                        parse_http_request(&mut r, 65536, Duration::from_secs(5))
                    };
                    if let Ok(req) = req {
                        if let Ok(ev) = serde_json::from_slice::<StepUpAlertEvent>(&req.body) {
                            let _ = alert_tx.try_send(ev);
                        }
                        let _ = write_http_response(
                            &mut s,
                            200,
                            Some("application/json"),
                            &[],
                            b"{\"ok\":true}",
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Policy with max_calls = 1 so the 2nd tools/call triggers global_call_budget_exhausted
    let mut policy = test_http_policy();
    policy.tools.max_calls = Some(1);
    policy.time.reference_time = None;
    policy.time.min_date = None;
    policy.time.max_date = None;
    policy.time.max_lookback_days = None;

    let op_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let wrong_sk = SigningKey::from_bytes(&[0x99u8; 32]);

    let proxy_cfg = ProxyConfig {
        signing_key: Some(op_sk.clone()),
        key_mode: KeyMode::OperatorPinned,
        trusted_pubkey_hex: Some(op_pk_hex.clone()),
        ..ProxyConfig::default()
    };

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let serve_cfg = HttpServeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        bearer_token: Some("ga_client_secret".into()),
        admin_bearer_token: Some("ga_admin_secret".into()),
        step_up_webhook_url: Some(format!("http://{wh_addr}/step-up-alert")),
        allow_insecure_loopback_webhook: true,
        enable_metrics: true,
        io_timeout: Duration::from_secs(5),
        ..Default::default()
    };

    let server = StreamableHttpServer::bind(
        policy,
        proxy_cfg,
        UpstreamTarget::HttpUrl {
            url: format!("http://{up_addr}/mcp"),
            bearer_token: None,
        },
        serve_cfg,
    )
    .unwrap()
    .spawn();
    let base = format!("http://{}", server.local_addr());

    // 3. Privilege separation: client bearer_token MUST be rejected (401) on /admin/step-up
    let (st_priv, _, _) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), "Bearer ga_client_secret".into())],
        b"{}",
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_priv, 401);

    // Wrong Content-Type -> 415
    let (st_ct, _, _) = http_request(
        "POST",
        &format!("{base}/admin/step-up"),
        &[
            ("Authorization".into(), "Bearer ga_admin_secret".into()),
            ("Content-Type".into(), "text/plain".into()),
        ],
        Some(b"{}"),
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_ct, 415);

    // 4. Run initialize + 1st tool call (allowed) + 2nd tool call (blocked by max_calls=1!)
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "stepup-e2e", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_i, hdrs_i, _) = http_post_json(
        &format!("{base}/mcp"),
        &[("Authorization".into(), "Bearer ga_client_secret".into())],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_i, 200);
    let sid = single_header_ci(&hdrs_i, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    let call1 = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_c1, _, body_c1) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), "Bearer ga_client_secret".into()),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        &call1,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_c1, 200);
    let v1: Value = serde_json::from_slice(&body_c1).unwrap();
    assert!(v1["result"]["isError"].is_null());

    // 2nd call hits max_calls=1 -> blocked AND fires async StepUpAlertEvent webhook!
    let call2 = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_c2, _, body_c2) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), "Bearer ga_client_secret".into()),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        &call2,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_c2, 200);
    let v2: Value = serde_json::from_slice(&body_c2).unwrap();
    assert_eq!(
        v2["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy")
    );

    // 5. Wait for async webhook delivery and inspect scrubbed alert payload
    let alert = alert_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("step-up webhook worker must deliver StepUpAlertEvent");
    assert_eq!(alert.event, "step_up_required");
    assert_eq!(alert.tool, "get_account");
    assert!(
        alert
            .reason_codes
            .iter()
            .any(|c| c == "global_call_budget_exhausted"),
        "unexpected reason_codes: {:?}",
        alert.reason_codes
    );

    // 6. Unknown trajectory_id -> 404 trajectory_not_found
    let unknown_approval = mint_step_up_approval(
        &op_sk,
        "traj_does_not_exist".into(),
        alert.parent_lease_hash.clone(),
        StepUpGrant {
            add_global_calls: 2,
            ..Default::default()
        },
        "test unknown",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (st_404, _, _) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), "Bearer ga_admin_secret".into())],
        &serde_json::to_vec(&unknown_approval).unwrap(),
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_404, 404);

    // 7. Forged signature -> 403 step_up_rejected
    let forged = mint_step_up_approval(
        &wrong_sk,
        alert.trajectory_id.clone(),
        alert.parent_lease_hash.clone(),
        StepUpGrant {
            add_global_calls: 2,
            ..Default::default()
        },
        "forged key",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (st_forged, _, _) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), "Bearer ga_admin_secret".into())],
        &serde_json::to_vec(&forged).unwrap(),
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_forged, 403);

    // 8. Valid operator-signed StepUpApproval -> 200 OK with StepUpAppliedReceipt in < 1s!
    let valid_approval = mint_step_up_approval(
        &op_sk,
        alert.trajectory_id.clone(),
        alert.parent_lease_hash.clone(),
        StepUpGrant {
            add_global_calls: 2,
            ..Default::default()
        },
        "approved budget expansion via HTTP API",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let valid_bytes = serde_json::to_vec(&valid_approval).unwrap();
    let t_su = Instant::now();
    let (st_ok, _, body_ok) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), "Bearer ga_admin_secret".into())],
        &valid_bytes,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_ok, 200, "body: {}", String::from_utf8_lossy(&body_ok));
    assert!(
        t_su.elapsed() < Duration::from_secs(1),
        "live /admin/step-up should apply promptly on idle session"
    );
    let receipt_reply: Value = serde_json::from_slice(&body_ok).unwrap();
    assert_eq!(receipt_reply["trajectory_id"], json!(alert.trajectory_id));
    assert_eq!(receipt_reply["remaining_global_calls"], json!(2));

    // 9. Replay of exact same StepUpApproval -> 403 step_up_rejected
    let (st_replay, _, _) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), "Bearer ga_admin_secret".into())],
        &valid_bytes,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_replay, 403);

    // 10. Retry tool call on same Mcp-Session-Id -> SUCCEEDS live with zero restart!
    let call3 = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_c3, _, body_c3) = http_post_json(
        &format!("{base}/mcp"),
        &[
            ("Authorization".into(), "Bearer ga_client_secret".into()),
            ("Mcp-Session-Id".into(), sid),
        ],
        &call3,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_c3, 200);
    let v3: Value = serde_json::from_slice(&body_c3).unwrap();
    assert!(v3["result"]["isError"].is_null());

    // 11. Verify Prometheus metrics counters
    let (st_m, _, body_m) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[("Authorization".into(), "Bearer ga_admin_secret".into())],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_m, 200);
    let m_text = String::from_utf8(body_m).unwrap();
    assert!(
        m_text.contains("lease_proxy_step_ups_applied_total 1"),
        "{m_text}"
    );
    assert!(
        m_text.contains("lease_proxy_webhook_sent_total 1"),
        "{m_text}"
    );
    assert!(m_text.contains("lease_proxy_blocked_total 1"), "{m_text}");

    let receipts = server.join().unwrap();
    wh_stop.store(true, Ordering::Relaxed);
    let _ = wh_thread.join();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();

    assert_eq!(receipts.len(), 1);
    let rep = crate::state::verify_receipt_with_options(
        &receipts[0],
        &crate::state::VerifyOptions {
            trusted_pubkey_hex: Some(op_pk_hex),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rep.layer1_structural_ok);
    assert!(rep.layer2_semantic_replay_ok);
    assert!(rep.layer2_recount_ok);
    assert!(receipts[0]
        .events
        .iter()
        .any(|e| e.event_type == "operator/step_up"));

    // 12. Ephemeral key mode MUST reject /admin/step-up with 403 step_up_disabled
    let eph_srv = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admin_bearer_token: Some("eph_admin_tok".into()),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let (st_eph, _, _) = http_post_json(
        &format!("http://{}/admin/step-up", eph_srv.local_addr()),
        &[("Authorization".into(), "Bearer eph_admin_tok".into())],
        b"{}",
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_eph, 403);
    let _ = eph_srv.join().unwrap();
}

// ============================================================================
// Wave-5B Regression Suite
// ============================================================================

#[test]
fn wave5_jwt_missing_sub_scope_change_refresh_static_jwks_prefetch_and_static_503() {
    use crate::auth::{JwksSource, JwtAlgorithm, JwtAuthConfig, JwtClaimMapping};

    let dir = tempfile::tempdir().unwrap();
    let (kp, jwk) = generate_test_ed25519_jwk("kid-w5-1");
    let jwks_path = dir.path().join("jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec(&json!({ "keys": [jwk] })).unwrap(),
    )
    .unwrap();

    // 1. Eager StaticFile JWKS prefetch fails closed BEFORE TcpListener::bind
    let missing_jwks = dir.path().join("does_not_exist_jwks.json");
    let mut bad_jwt_cfg = JwtAuthConfig::new(
        "https://idp.w5.test",
        "https://mcp.w5.test",
        JwksSource::StaticFile(missing_jwks),
    );
    bad_jwt_cfg.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    let bind_err = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(bad_jwt_cfg),
            ..Default::default()
        },
    )
    .err()
    .expect("missing static JWKS file must fail at bind()");
    assert!(
        matches!(bind_err, HttpTransportError::InvalidConfig(ref m) if m.contains("static JWKS")),
        "unexpected bind error: {bind_err:?}"
    );

    // 2. Remote JWKS unreachable -> 503 with static body (zero URL/socket detail leaks)
    let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_jwks_url = format!("http://127.0.0.1:{dead_port}/secret-internal-jwks-path.json");
    let mut remote_jwt_cfg = JwtAuthConfig::new(
        "https://idp.w5.test",
        "https://mcp.w5.test",
        JwksSource::HttpsUrl {
            url: dead_jwks_url.clone(),
            allow_insecure_loopback: true,
        },
    );
    remote_jwt_cfg.jwks_http_timeout_secs = 2;
    remote_jwt_cfg.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    let remote_srv = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(remote_jwt_cfg),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let now = Timestamp::now().as_second();
    let dummy_jwt = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-alice",
            "exp": now + 300
        }),
    );
    let (st_503, _, body_503) = http_post_json(
        &format!("http://{}/mcp", remote_srv.local_addr()),
        &[("Authorization".into(), format!("Bearer {dummy_jwt}"))],
        b"{}",
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_503, 503);
    let body_503_str = String::from_utf8_lossy(&body_503);
    assert!(
        body_503_str.contains("JWKS verification keys temporarily unavailable"),
        "expected static 503 message, got: {body_503_str}"
    );
    assert!(
        !body_503_str.contains("secret-internal-jwks-path")
            && !body_503_str.contains(&dead_port.to_string()),
        "503 body must never leak internal JWKS URL or socket details: {body_503_str}"
    );
    let _ = remote_srv.join().unwrap();

    // 3. Omitted `sub` -> 401; changed mapped scope on existing session -> 403; identical refresh -> 200
    let mut policy = test_http_policy();
    policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".into(), "acct_bob".into()]));

    let mut jwt_cfg = JwtAuthConfig::new(
        "https://idp.w5.test",
        "https://mcp.w5.test",
        JwksSource::StaticFile(jwks_path),
    );
    jwt_cfg.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    jwt_cfg.claim_mapping = JwtClaimMapping {
        tenant_claim: Some("org_id".into()),
        entity_claim: Some("acct".into()),
        prefix_claim: None,
        require_mapped_claims: true,
    };

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let server = StreamableHttpServer::bind(
        policy,
        ProxyConfig::default(),
        UpstreamTarget::HttpUrl {
            url: format!("http://{up_addr}/mcp"),
            bearer_token: None,
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let url = format!("http://{}/mcp", server.local_addr());

    let jwt_no_sub = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "exp": now + 600,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );
    let jwt_alice_1 = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-alice",
            "exp": now + 600,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );
    let jwt_alice_refreshed = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-alice",
            "exp": now + 1200,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );
    // Same `iss` and `sub`, but changed mapped entity claim (`acct_bob` instead of `acct_acme`)!
    let jwt_alice_changed_scope = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-alice",
            "exp": now + 1200,
            "org_id": "tenant_acme",
            "acct": "acct_bob"
        }),
    );

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "w5-jwt", "version": "1.0" }
        }
    }))
    .unwrap();
    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    }))
    .unwrap();

    // Omitted `sub` -> 401
    let (st_no_sub, _, _) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {jwt_no_sub}"))],
        &init_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_no_sub, 401,
        "JWT omitting `sub` must be rejected with 401"
    );

    // Initialize with jwt_alice_1 -> 200
    let (st_init, hdrs_init, _) = http_post_json(
        &url,
        &[("Authorization".into(), format!("Bearer {jwt_alice_1}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_init, 200);
    let sid = single_header_ci(&hdrs_init, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // Seamless JWT refresh with identical (iss, sub, scope) and newer `exp` -> 200
    let (st_refresh, _, _) = http_post_json(
        &url,
        &[
            (
                "Authorization".into(),
                format!("Bearer {jwt_alice_refreshed}"),
            ),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        &ping_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_refresh, 200,
        "refreshed JWT with identical (iss, sub, mapped scope) must succeed"
    );

    // Same `sub` with changed mapped scope (`acct_bob`) -> 403 on POST, GET SSE, and DELETE!
    let (st_chg_post, _, _) = http_post_json(
        &url,
        &[
            (
                "Authorization".into(),
                format!("Bearer {jwt_alice_changed_scope}"),
            ),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        &ping_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_chg_post, 403);

    let (st_chg_get, _, _) = http_request(
        "GET",
        &url,
        &[
            (
                "Authorization".into(),
                format!("Bearer {jwt_alice_changed_scope}"),
            ),
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_chg_get, 403);

    let (st_chg_del, _, _) = http_request(
        "DELETE",
        &url,
        &[
            (
                "Authorization".into(),
                format!("Bearer {jwt_alice_changed_scope}"),
            ),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_chg_del, 403);

    // Original refreshed Alice JWT cleanly closes session -> 200
    let (st_del_ok, _, _) = http_request(
        "DELETE",
        &url,
        &[
            (
                "Authorization".into(),
                format!("Bearer {jwt_alice_refreshed}"),
            ),
            ("Mcp-Session-Id".into(), sid),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del_ok, 200);

    let _ = server.join().unwrap();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
}

#[test]
fn wave5_hop1_jwt_attenuation_preserves_sql_lock_lease_token_and_runtime_overrides() {
    use crate::auth::{JwksSource, JwtAlgorithm, JwtAuthConfig, JwtClaimMapping};
    use crate::lease::{mint_lease_token, AttenuationDelta, KeyMode};
    use crate::proxy::RuntimeScopeOverrides;
    use crate::state::{verify_receipt_with_options, VerifyOptions};
    use ed25519_dalek::SigningKey;
    use jiff::SignedDuration;

    let dir = tempfile::tempdir().unwrap();
    let (kp, jwk) = generate_test_ed25519_jwk("kid-w5-hop1");
    let jwks_path = dir.path().join("jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec(&json!({ "keys": [jwk] })).unwrap(),
    )
    .unwrap();

    let now = Timestamp::now().as_second();
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "w5-hop1", "version": "1.0" }
        }
    }))
    .unwrap();

    // ---- Part A: Hop-1 JWT attenuation preserves `unscoped_tenant_sql_locked` & base policy_hash ----
    let mut locked_policy = test_http_policy();
    locked_policy.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".into()]));
    locked_policy.scope.allowed_entities = None;
    locked_policy.scope.require_tenant_in_sql = false;
    locked_policy.scope.require_explicit_scope_args = false;
    locked_policy.scope.lock_entity_on_first_read = false;
    locked_policy.validate().unwrap();
    let expected_locked_hash = locked_policy.policy_hash();

    let op_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut jwt_cfg_a = JwtAuthConfig::new(
        "https://idp.w5.test",
        "https://mcp.w5.test",
        JwksSource::StaticFile(jwks_path.clone()),
    );
    jwt_cfg_a.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    jwt_cfg_a.claim_mapping = JwtClaimMapping {
        tenant_claim: Some("org_id".into()),
        entity_claim: Some("acct".into()),
        prefix_claim: None,
        require_mapped_claims: true,
    };

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let srv_a = StreamableHttpServer::bind(
        locked_policy,
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            ..ProxyConfig::default()
        },
        UpstreamTarget::HttpUrl {
            url: format!("http://{up_addr}/mcp"),
            bearer_token: None,
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg_a.clone()),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let url_a = format!("http://{}/mcp", srv_a.local_addr());

    let jwt_acme = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-hop1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-acme",
            "exp": now + 600,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );

    let (st_a_init, hdrs_a, _) = http_post_json(
        &url_a,
        &[("Authorization".into(), format!("Bearer {jwt_acme}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_a_init, 200);
    let sid_a = single_header_ci(&hdrs_a, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // Cross-tenant aggregate SQL MUST STILL be blocked because unscoped_tenant_sql_locked survived Hop-1!
    let agg_sql_call = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "query_sql",
            "arguments": {
                "sql": "SELECT COUNT(id) FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-11-01' LIMIT 5"
            }
        }
    }))
    .unwrap();
    let (st_sql, _, body_sql) = http_post_json(
        &url_a,
        &[
            ("Authorization".into(), format!("Bearer {jwt_acme}")),
            ("Mcp-Session-Id".into(), sid_a.clone()),
        ],
        &agg_sql_call,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_sql, 200);
    let sql_resp: Value = serde_json::from_slice(&body_sql).unwrap();
    assert_eq!(
        sql_resp["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy"),
        "Hop-1 JWT entity binding must NOT unlock unscoped_tenant_sql_locked aggregate SQL: {sql_resp}"
    );

    let (st_del_a, _, _) = http_request(
        "DELETE",
        &url_a,
        &[
            ("Authorization".into(), format!("Bearer {jwt_acme}")),
            ("Mcp-Session-Id".into(), sid_a),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del_a, 200);
    let receipts_a = srv_a.join().unwrap();
    assert_eq!(receipts_a.len(), 1);
    assert_eq!(receipts_a[0].policy_hash, expected_locked_hash);
    assert!(receipts_a[0].lease_chain.len() >= 2);
    assert_eq!(
        receipts_a[0].lease_chain[1].reason,
        "oidc_jwt_caller_attenuation"
    );
    assert!(
        receipts_a[0].lease_chain[1]
            .bounds
            .unscoped_tenant_sql_locked,
        "Hop-1 JWT attenuation must preserve unscoped_tenant_sql_locked"
    );
    let rep_a = verify_receipt_with_options(
        &receipts_a[0],
        &VerifyOptions {
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            ..Default::default()
        },
    )
    .expect("Hop-1 JWT attenuated receipt must verify offline");
    assert!(
        rep_a.layer1_structural_ok && rep_a.layer2_semantic_replay_ok && rep_a.layer2_recount_ok
    );

    // ---- Part B: --lease-token + JWT narrowing + base policy_hash receipt verification ----
    let mut token_base_policy = test_http_policy();
    token_base_policy.scope.allowed_tenants = Some(BTreeSet::from([
        "tenant_acme".into(),
        "tenant_globex".into(),
    ]));
    token_base_policy.scope.allowed_entities =
        Some(BTreeSet::from(["acct_acme".into(), "acct_globex".into()]));
    token_base_policy.time.reference_time = None;
    token_base_policy.time.min_date = None;
    token_base_policy.time.max_date = None;
    token_base_policy.time.max_lookback_days = None;
    token_base_policy.validate().unwrap();
    let expected_token_policy_hash = token_base_policy.policy_hash();

    let t_now = Timestamp::now();
    let lease_token = mint_lease_token(
        &token_base_policy,
        &op_sk,
        AttenuationDelta {
            allowed_tenants: Some(BTreeSet::from(["tenant_acme".into()])),
            expires_at: Some(t_now + SignedDuration::from_secs(180)),
            ..AttenuationDelta::default()
        },
        "operator_tenant_slice",
        t_now,
    )
    .unwrap();

    let token_spawns = Arc::new(AtomicUsize::new(0));
    let token_spawns_bg = Arc::clone(&token_spawns);
    let up_url_b = format!("http://{up_addr}/mcp");
    let srv_b = StreamableHttpServer::bind_with_upstream_factory(
        token_base_policy,
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            lease_token: Some(lease_token),
            ..ProxyConfig::default()
        },
        move || {
            token_spawns_bg.fetch_add(1, Ordering::SeqCst);
            let client =
                HttpClientTransport::with_limits(&up_url_b, None, 65536, Duration::from_secs(5))?;
            Ok(Box::new(client) as Box<dyn JsonRpcTransport + Send>)
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg_a.clone()),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let url_b = format!("http://{}/mcp", srv_b.local_addr());

    // JWT requesting tenant_globex (allowed in base policy, excluded by LeaseToken!) -> 403 BEFORE spawn!
    let jwt_globex = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-hop1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-globex",
            "exp": now + 600,
            "org_id": "tenant_globex",
            "acct": "acct_globex"
        }),
    );
    let (st_tok_deny, _, _) = http_post_json(
        &url_b,
        &[("Authorization".into(), format!("Bearer {jwt_globex}"))],
        &init_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_tok_deny, 403);
    assert_eq!(
        token_spawns.load(Ordering::SeqCst),
        0,
        "JWT rejected against LeaseToken bounds must not spawn upstream"
    );

    // JWT matching LeaseToken's tenant_acme -> 200, narrows entity to acct_acme, verifies offline!
    let (st_tok_ok, hdrs_tok_ok, _) = http_post_json(
        &url_b,
        &[("Authorization".into(), format!("Bearer {jwt_acme}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_tok_ok, 200);
    assert_eq!(token_spawns.load(Ordering::SeqCst), 1);
    let sid_b = single_header_ci(&hdrs_tok_ok, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();
    let (st_del_b, _, _) = http_request(
        "DELETE",
        &url_b,
        &[
            ("Authorization".into(), format!("Bearer {jwt_acme}")),
            ("Mcp-Session-Id".into(), sid_b),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_del_b, 200);
    let receipts_b = srv_b.join().unwrap();
    assert_eq!(receipts_b.len(), 1);
    assert_eq!(receipts_b[0].policy_hash, expected_token_policy_hash);
    assert!(receipts_b[0].lease_chain.len() >= 2);
    assert_eq!(
        receipts_b[0].lease_chain[1].reason,
        "oidc_jwt_caller_attenuation"
    );
    let rep_b = verify_receipt_with_options(
        &receipts_b[0],
        &VerifyOptions {
            trusted_pubkey_hex: Some(op_pk_hex),
            ..Default::default()
        },
    )
    .expect("lease_token + Hop-1 JWT receipt must verify offline against base policy");
    assert!(
        rep_b.layer1_structural_ok && rep_b.layer2_semantic_replay_ok && rep_b.layer2_recount_ok
    );

    // ---- Part C: CLI runtime_overrides folded at bind time BEFORE JWT narrowing & upstream spawn ----
    let mut ov_policy = test_http_policy();
    ov_policy.scope.allowed_tenants = Some(BTreeSet::from([
        "acme".into(),
        "beta".into(),
        "evil".into(),
    ]));
    ov_policy.validate().unwrap();

    let mut jwt_cfg_c = JwtAuthConfig::new(
        "https://idp.w5.test",
        "https://mcp.w5.test",
        JwksSource::StaticFile(jwks_path),
    );
    jwt_cfg_c.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    jwt_cfg_c.claim_mapping = JwtClaimMapping {
        tenant_claim: Some("org_id".into()),
        entity_claim: None,
        prefix_claim: None,
        require_mapped_claims: true,
    };

    let ov_spawns = Arc::new(AtomicUsize::new(0));
    let ov_spawns_bg = Arc::clone(&ov_spawns);
    let srv_c = StreamableHttpServer::bind_with_upstream_factory(
        ov_policy,
        ProxyConfig {
            runtime_overrides: Some(RuntimeScopeOverrides {
                tenants: vec!["acme".into(), "beta".into()],
                ..Default::default()
            }),
            ..ProxyConfig::default()
        },
        move || {
            ov_spawns_bg.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>)
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg_c),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let url_c = format!("http://{}/mcp", srv_c.local_addr());

    let jwt_evil = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-hop1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-evil",
            "exp": now + 600,
            "org_id": "evil"
        }),
    );
    let jwt_acme_ov = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-hop1",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-acme",
            "exp": now + 600,
            "org_id": "acme"
        }),
    );

    let (st_evil, _, _) = http_post_json(
        &url_c,
        &[("Authorization".into(), format!("Bearer {jwt_evil}"))],
        &init_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_evil, 403);
    assert_eq!(
        ov_spawns.load(Ordering::SeqCst),
        0,
        "JWT rejected against CLI runtime_overrides must not spawn upstream"
    );

    let (st_acme_ov, _, _) = http_post_json(
        &url_c,
        &[("Authorization".into(), format!("Bearer {jwt_acme_ov}"))],
        &init_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_acme_ov, 200);
    assert_eq!(ov_spawns.load(Ordering::SeqCst), 1);

    let _ = srv_c.join().unwrap();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
}

#[test]
fn wave5_metrics_requires_admin_token_exclusively_and_enforces_jwt_scope_without_admin() {
    use crate::auth::{JwksSource, JwtAlgorithm, JwtAuthConfig, JwtClaimMapping};

    let dir = tempfile::tempdir().unwrap();
    let (kp, jwk) = generate_test_ed25519_jwk("kid-w5-metrics");
    let jwks_path = dir.path().join("jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec(&json!({ "keys": [jwk] })).unwrap(),
    )
    .unwrap();

    let mut jwt_cfg = JwtAuthConfig::new(
        "https://idp.w5.test",
        "https://mcp.w5.test",
        JwksSource::StaticFile(jwks_path),
    );
    jwt_cfg.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    jwt_cfg.claim_mapping = JwtClaimMapping {
        tenant_claim: Some("org_id".into()),
        entity_claim: None,
        prefix_claim: None,
        require_mapped_claims: true,
    };

    let now = Timestamp::now().as_second();
    let valid_jwt = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-metrics",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-alice",
            "exp": now + 600,
            "org_id": "tenant_acme"
        }),
    );
    let bad_scope_jwt = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-metrics",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-eve",
            "exp": now + 600,
            "org_id": "tenant_evil"
        }),
    );

    // 1. With BOTH jwt_auth AND admin_bearer_token: end-user JWT MUST be rejected (401), admin -> 200!
    let srv_admin = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg.clone()),
            admin_bearer_token: Some("metrics_admin_only".into()),
            enable_metrics: true,
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let metrics_admin_url = format!("http://{}/metrics", srv_admin.local_addr());

    let (st_jwt_denied, _, _) = http_request(
        "GET",
        &metrics_admin_url,
        &[("Authorization".into(), format!("Bearer {valid_jwt}"))],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_jwt_denied, 401,
        "end-user JWT must be rejected on /metrics when admin_bearer_token is configured"
    );

    let (st_admin_ok, _, body_admin_ok) = http_request(
        "GET",
        &metrics_admin_url,
        &[("Authorization".into(), "Bearer metrics_admin_only".into())],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_admin_ok, 200);
    assert!(String::from_utf8_lossy(&body_admin_ok).contains("lease_proxy_active_sessions"));
    let _ = srv_admin.join().unwrap();

    // 2. With jwt_auth ONLY (no admin_bearer_token): out-of-scope JWT -> 403, valid scoped JWT -> 200!
    let srv_jwt = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg),
            enable_metrics: true,
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let metrics_jwt_url = format!("http://{}/metrics", srv_jwt.local_addr());

    let (st_bad_scope, _, _) = http_request(
        "GET",
        &metrics_jwt_url,
        &[("Authorization".into(), format!("Bearer {bad_scope_jwt}"))],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_bad_scope, 403,
        "out-of-scope JWT must receive 403 on /metrics"
    );

    let (st_good_scope, _, _) = http_request(
        "GET",
        &metrics_jwt_url,
        &[("Authorization".into(), format!("Bearer {valid_jwt}"))],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_good_scope, 200);
    let _ = srv_jwt.join().unwrap();
}

#[test]
fn wave5_graceful_shutdown_readyz_flushes_503_json_over_plain_and_tls() {
    use super::server::handle_readyz;
    use super::tls::accept_server_stream;
    use rustls::pki_types::{CertificateDer, ServerName};

    let dir = tempfile::tempdir().unwrap();
    let (ca_der, chain_pem, key_pem) = generate_test_tls_chain_pem();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    fs::write(&cert_path, chain_pem).unwrap();
    fs::write(&key_path, key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let req = ParsedHttpRequest {
        method: "GET".into(),
        target: "/readyz".into(),
        path: "/readyz".into(),
        headers: vec![("host".into(), "localhost".into())],
        body: Vec::new(),
    };

    // 1. Plain TCP: server_shutdown == true MUST still flush full HTTP 503 JSON bytes
    let plain_srv = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            io_timeout: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .unwrap();
    let pair_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let pair_addr = pair_l.local_addr().unwrap();
    let mut client_plain = TcpStream::connect(pair_addr).unwrap();
    let _ = client_plain.set_read_timeout(Some(Duration::from_secs(2)));
    let (srv_tcp, _) = pair_l.accept().unwrap();
    let mut srv_stream = accept_server_stream(
        srv_tcp,
        None,
        Instant::now() + Duration::from_secs(2),
        Some(Arc::clone(&plain_srv.state.server_shutdown)),
    )
    .unwrap();
    // Flip shutdown AFTER accept and invoke handle_readyz!
    plain_srv
        .state
        .server_shutdown
        .store(true, Ordering::SeqCst);
    handle_readyz(&mut srv_stream, &req, &plain_srv.state);
    drop(srv_stream);

    let (st_plain, _, body_plain) = parse_http_response(
        &mut BufReader::new(&mut client_plain),
        4096,
        Duration::from_secs(2),
        false,
    )
    .expect("plain /readyz during shutdown must deliver complete HTTP 503 response");
    assert_eq!(st_plain, 503);
    let plain_json: Value = serde_json::from_slice(&body_plain).unwrap();
    assert_eq!(plain_json["status"], json!("not_ready"));
    assert_eq!(plain_json["shutting_down"], json!(true));

    // 2. TLS: server_shutdown == true MUST still encrypt & flush full HTTP 503 JSON bytes
    let tls_srv = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tls: Some(InboundTlsConfig {
                cert_path,
                key_path,
            }),
            io_timeout: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .unwrap();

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

    let tls_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_addr = tls_l.local_addr().unwrap();
    let c_cfg = Arc::clone(&client_cfg);
    let client_handle = thread::spawn(move || {
        let mut tcp = TcpStream::connect(tls_addr).unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
        let mut conn =
            rustls::ClientConnection::new(c_cfg, ServerName::try_from("localhost").unwrap())
                .unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }
        rustls::StreamOwned::new(conn, tcp)
    });
    let (srv_tls_tcp, _) = tls_l.accept().unwrap();
    let mut srv_tls_stream = accept_server_stream(
        srv_tls_tcp,
        tls_srv.state.tls_config.as_ref(),
        Instant::now() + Duration::from_secs(2),
        Some(Arc::clone(&tls_srv.state.server_shutdown)),
    )
    .unwrap();
    let mut client_tls = client_handle.join().unwrap();

    // Flip shutdown AFTER handshake and invoke handle_readyz!
    tls_srv.state.server_shutdown.store(true, Ordering::SeqCst);
    handle_readyz(&mut srv_tls_stream, &req, &tls_srv.state);
    drop(srv_tls_stream);

    let (st_tls, _, body_tls) = parse_http_response(
        &mut BufReader::new(&mut client_tls),
        4096,
        Duration::from_secs(2),
        false,
    )
    .expect("TLS /readyz during shutdown must deliver complete HTTP 503 response");
    assert_eq!(st_tls, 503);
    let tls_json: Value = serde_json::from_slice(&body_tls).unwrap();
    assert_eq!(tls_json["status"], json!("not_ready"));
    assert_eq!(tls_json["shutting_down"], json!(true));
}

fn open_sse_stream(
    addr: SocketAddr,
    sid: &str,
    accept: &str,
    auth: Option<&str>,
) -> (BufReader<TcpStream>, String) {
    let mut sock = TcpStream::connect(addr).unwrap();
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut req_str = format!(
        "GET /mcp HTTP/1.1\r\nHost: {addr}\r\nAccept: {accept}\r\nMcp-Session-Id: {sid}\r\n"
    );
    if let Some(a) = auth {
        req_str.push_str(&format!("Authorization: {a}\r\n"));
    }
    req_str.push_str("\r\n");
    sock.write_all(req_str.as_bytes()).unwrap();
    let mut reader = BufReader::new(sock);
    let mut hdrs = String::new();
    loop {
        let mut line = String::new();
        let n = std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
        assert!(n > 0, "SSE headers closed prematurely");
        hdrs.push_str(&line);
        if hdrs.ends_with("\r\n\r\n") {
            break;
        }
    }
    (reader, hdrs)
}

#[test]
fn wave5_sse_capacity_headroom_peer_eof_qvalue_shared_idle_and_jwt_exp() {
    use crate::auth::{JwksSource, JwtAlgorithm, JwtAuthConfig, JwtClaimMapping};
    use crate::lease::{mint_step_up_approval, KeyMode, StepUpGrant};
    use crate::proxy::StepUpAlertEvent;
    use ed25519_dalek::SigningKey;

    // ---- Part A + B: max_sse_streams headroom + invalid Accept q= + fast peer-EOF release ----
    let srv = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            max_connections: 2, // => max_sse_streams = 1, reserving 1 non-SSE slot!
            max_sessions: 4,
            io_timeout: Duration::from_secs(5),
            session_idle_timeout: Duration::from_secs(30),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let addr = srv.local_addr();
    let base = format!("http://{addr}");
    let url = format!("{base}/mcp");

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "w5-sse", "version": "1.0" }
        }
    }))
    .unwrap();
    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    }))
    .unwrap();

    let (st1, h1, _) = http_post_json(&url, &[], &init_body, 8192, Duration::from_secs(5)).unwrap();
    assert_eq!(st1, 200);
    let sid1 = single_header_ci(&h1, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();
    let (st2, h2, _) = http_post_json(&url, &[], &init_body, 8192, Duration::from_secs(5)).unwrap();
    assert_eq!(st2, 200);
    let sid2 = single_header_ci(&h2, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // Invalid/zero Accept q= parameters MUST return 406 even with `, */*`!
    for bad_accept in [
        "text/event-stream;q=invalid, */*",
        "text/event-stream;q=-1, */*",
        "text/event-stream;q=2, */*",
        "text/event-stream;q=NaN, */*",
        "text/event-stream;q=0, */*",
        "text/event-stream;q=0.0",
    ] {
        let (st_bad, _, _) = http_request(
            "GET",
            &url,
            &[
                ("Accept".into(), bad_accept.into()),
                ("Mcp-Session-Id".into(), sid1.clone()),
            ],
            None,
            4096,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            st_bad, 406,
            "Accept: {bad_accept} must be rejected with 406"
        );
    }

    // Attach 1st SSE stream (fills 1/1 max_sse_streams)
    let (sse1, hdrs1) = open_sse_stream(addr, &sid1, "text/event-stream;q=0.5", None);
    assert!(hdrs1.starts_with("HTTP/1.1 200 OK\r\n"), "{hdrs1}");

    // While SSE is saturated: /healthz and POST /mcp MUST still succeed via reserved headroom!
    let (st_hz, _, _) = http_request(
        "GET",
        &format!("{base}/healthz"),
        &[],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_hz, 200);

    let (st_post_ok, _, _) = http_post_json(
        &url,
        &[("Mcp-Session-Id".into(), sid1.clone())],
        &ping_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_post_ok, 200);

    // 2nd GET /mcp SSE on Session 2 MUST return 503 sse_capacity_reached!
    let (st_cap, _, body_cap) = http_request(
        "GET",
        &url,
        &[
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), sid2),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_cap, 503);
    assert!(
        String::from_utf8_lossy(&body_cap).contains("sse_capacity_reached"),
        "expected sse_capacity_reached, got: {}",
        String::from_utf8_lossy(&body_cap)
    );

    // Drop Session 1's SSE socket -> peer-EOF detection releases sse_attached & SSE slot in < 1s!
    drop(sse1);
    let reconn_deadline = Instant::now() + Duration::from_secs(1);
    let mut reconnected = false;
    while Instant::now() < reconn_deadline {
        let (sse_re, hdrs_re) = open_sse_stream(addr, &sid1, "text/event-stream", None);
        if hdrs_re.starts_with("HTTP/1.1 200 OK\r\n") {
            drop(sse_re);
            reconnected = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        reconnected,
        "peer disconnect must release sse_attached and SSE slot within < 1s (no 409 lockout)"
    );
    let _ = srv.join().unwrap();

    // ---- Part C: Shared last_active_ms keeps SSE alive during POST-busy activity ----
    let srv_idle = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            session_idle_timeout: Duration::from_millis(800),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let idle_addr = srv_idle.local_addr();
    let idle_url = format!("http://{idle_addr}/mcp");
    let (st_i, h_i, _) =
        http_post_json(&idle_url, &[], &init_body, 8192, Duration::from_secs(5)).unwrap();
    assert_eq!(st_i, 200);
    let sid_i = single_header_ci(&h_i, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();
    let (sse_idle, hdrs_idle) = open_sse_stream(idle_addr, &sid_i, "text/event-stream", None);
    assert!(hdrs_idle.starts_with("HTTP/1.1 200 OK\r\n"));

    // Keep sending POST /mcp every 200ms for 1000ms (past 800ms session_idle_timeout)
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(200));
        let (st_p, _, _) = http_post_json(
            &idle_url,
            &[("Mcp-Session-Id".into(), sid_i.clone())],
            &ping_body,
            4096,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st_p, 200);
    }
    // SSE MUST STILL be attached (2nd GET /mcp returns 409, proving the 1st SSE stayed alive!)
    let (st_still_attached, _, _) = http_request(
        "GET",
        &idle_url,
        &[
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), sid_i),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_still_attached, 409,
        "POST-busy session must keep its attached SSE stream alive past session_idle_timeout"
    );
    drop(sse_idle);
    let _ = srv_idle.join().unwrap();

    // ---- Part D: JWT `exp` closes attached GET SSE even after /admin/step-up extends lease TTL ----
    let dir = tempfile::tempdir().unwrap();
    let (kp, jwk) = generate_test_ed25519_jwk("kid-w5-sse-exp");
    let jwks_path = dir.path().join("jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec(&json!({ "keys": [jwk] })).unwrap(),
    )
    .unwrap();

    let mut jwt_cfg = JwtAuthConfig::new(
        "https://idp.w5.test",
        "https://mcp.w5.test",
        JwksSource::StaticFile(jwks_path),
    );
    jwt_cfg.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    jwt_cfg.claim_mapping = JwtClaimMapping {
        tenant_claim: Some("org_id".into()),
        entity_claim: Some("acct".into()),
        prefix_claim: None,
        require_mapped_claims: true,
    };

    // Webhook listener to grab exact (trajectory_id, parent_lease_hash) from a max_calls=1 trigger
    let wh_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let wh_addr = wh_l.local_addr().unwrap();
    wh_l.set_nonblocking(true).unwrap();
    let wh_stop = Arc::new(AtomicBool::new(false));
    let wh_stop_bg = Arc::clone(&wh_stop);
    let (alert_tx, alert_rx) = std::sync::mpsc::sync_channel::<StepUpAlertEvent>(4);
    let wh_thread = thread::spawn(move || {
        while !wh_stop_bg.load(Ordering::Relaxed) {
            match wh_l.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let req = {
                        let mut r = BufReader::new(&s);
                        parse_http_request(&mut r, 65536, Duration::from_secs(2))
                    };
                    if let Ok(req) = req {
                        if let Ok(ev) = serde_json::from_slice::<StepUpAlertEvent>(&req.body) {
                            let _ = alert_tx.try_send(ev);
                        }
                        let _ = write_http_response(
                            &mut s,
                            200,
                            Some("application/json"),
                            &[],
                            b"{\"ok\":true}",
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let op_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut exp_policy = test_http_policy();
    exp_policy.tools.max_calls = Some(1);
    exp_policy.time.reference_time = None;
    exp_policy.time.min_date = None;
    exp_policy.time.max_date = None;
    exp_policy.time.max_lookback_days = None;
    exp_policy.time.lease_ttl_secs = 60;

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let srv_exp = StreamableHttpServer::bind(
        exp_policy,
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex),
            ..ProxyConfig::default()
        },
        UpstreamTarget::HttpUrl {
            url: format!("http://{up_addr}/mcp"),
            bearer_token: None,
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg),
            admin_bearer_token: Some("sse_exp_admin".into()),
            step_up_webhook_url: Some(format!("http://{wh_addr}/alert")),
            allow_insecure_loopback_webhook: true,
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let exp_addr = srv_exp.local_addr();
    let exp_base = format!("http://{exp_addr}");

    let now_s = Timestamp::now().as_second();
    let refreshed_jwt = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-sse-exp",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-short",
            "exp": now_s + 120,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );

    let (st_si, h_si, _) = http_post_json(
        &format!("{exp_base}/mcp"),
        &[("Authorization".into(), format!("Bearer {refreshed_jwt}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_si, 200);
    let sid_exp = single_header_ci(&h_si, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // Trigger max_calls=1 webhook to obtain trajectory_id + parent_lease_hash, then extend TTL by +60s
    let call_acct = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
    }))
    .unwrap();
    for _ in 0..2 {
        let (st, _, _) = http_post_json(
            &format!("{exp_base}/mcp"),
            &[
                ("Authorization".into(), format!("Bearer {refreshed_jwt}")),
                ("Mcp-Session-Id".into(), sid_exp.clone()),
            ],
            &call_acct,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 200);
    }
    let alert = alert_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Mint short_jwt immediately before opening SSE (exp = now + 3s) for Windows CI headroom,
    // THEN extend lease TTL by +60s via /admin/step-up!
    let short_jwt = sign_test_eddsa_jwt(
        &kp,
        "kid-w5-sse-exp",
        &json!({
            "iss": "https://idp.w5.test",
            "aud": "https://mcp.w5.test",
            "sub": "user-short",
            "exp": Timestamp::now().as_second() + 3,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );
    let (mut sse_exp, hdrs_exp) = open_sse_stream(
        exp_addr,
        &sid_exp,
        "text/event-stream",
        Some(&format!("Bearer {short_jwt}")),
    );
    assert!(hdrs_exp.starts_with("HTTP/1.1 200 OK\r\n"));

    let approval = mint_step_up_approval(
        &op_sk,
        alert.trajectory_id,
        alert.parent_lease_hash,
        StepUpGrant {
            add_global_calls: 2,
            extend_ttl_secs: 60,
            ..Default::default()
        },
        "extend lease past short JWT exp",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (st_su, _, _) = http_post_json(
        &format!("{exp_base}/admin/step-up"),
        &[("Authorization".into(), "Bearer sse_exp_admin".into())],
        &serde_json::to_vec(&approval).unwrap(),
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_su, 200);

    // SSE stream MUST close promptly once short_jwt `exp` passes, EVEN THOUGH lease was extended +60s!
    let t_wait = Instant::now();
    let mut drain = Vec::new();
    sse_exp.read_to_end(&mut drain).unwrap();
    assert!(
        t_wait.elapsed() < Duration::from_secs(6),
        "GET SSE must close when bearer JWT exp elapses even after lease extension: {:?}",
        t_wait.elapsed()
    );

    // Session itself survived (extended TTL!) and accepts a refreshed JWT for the same principal!
    let (st_ref_ok, _, _) = http_post_json(
        &format!("{exp_base}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {refreshed_jwt}")),
            ("Mcp-Session-Id".into(), sid_exp),
        ],
        &ping_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_ref_ok, 200);

    let _ = srv_exp.join().unwrap();
    wh_stop.store(true, Ordering::Relaxed);
    let _ = wh_thread.join();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
}

#[test]
fn wave5_post_expiry_step_up_grace_window_and_504_timeout_cancellation() {
    use crate::lease::{mint_step_up_approval, KeyMode, StepUpGrant};
    use crate::proxy::StepUpAlertEvent;
    use ed25519_dalek::SigningKey;

    let spawn_webhook = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        l.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::sync_channel::<StepUpAlertEvent>(8);
        let h = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let req = {
                            let mut r = BufReader::new(&s);
                            parse_http_request(&mut r, 65536, Duration::from_secs(2))
                        };
                        if let Ok(req) = req {
                            if let Ok(ev) = serde_json::from_slice::<StepUpAlertEvent>(&req.body) {
                                let _ = tx.try_send(ev);
                            }
                            let _ = write_http_response(
                                &mut s,
                                200,
                                Some("application/json"),
                                &[],
                                b"{\"ok\":true}",
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, stop, rx, h)
    };

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "w5-grace", "version": "1.0" }
        }
    }))
    .unwrap();
    let call_acct = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
    }))
    .unwrap();

    // ---- Part A: Post-expiry step-up renewal grace window revives expired trajectory ----
    let (wh_addr, wh_stop, alert_rx, wh_thread) = spawn_webhook();
    let op_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut policy = test_http_policy();
    policy.time.reference_time = None;
    policy.time.min_date = None;
    policy.time.max_date = None;
    policy.time.max_lookback_days = None;
    policy.time.lease_ttl_secs = 1;

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let srv = StreamableHttpServer::bind(
        policy,
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex),
            ..ProxyConfig::default()
        },
        UpstreamTarget::HttpUrl {
            url: format!("http://{up_addr}/mcp"),
            bearer_token: None,
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admin_bearer_token: Some("grace_admin_tok".into()),
            step_up_webhook_url: Some(format!("http://{wh_addr}/alert")),
            allow_insecure_loopback_webhook: true,
            session_idle_timeout: Duration::from_secs(30),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let base = format!("http://{}", srv.local_addr());

    let (st_init, h_init, _) = http_post_json(
        &format!("{base}/mcp"),
        &[],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_init, 200);
    let sid = single_header_ci(&h_init, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // Wait past 1s lease_ttl_secs (inside 30s post-expiry step-up grace window!)
    thread::sleep(Duration::from_millis(1250));

    // Session MUST still exist (not 404 reaped!), fail closed with `lease_expired`, and fire webhook!
    let (st_exp, _, body_exp) = http_post_json(
        &format!("{base}/mcp"),
        &[("Mcp-Session-Id".into(), sid.clone())],
        &call_acct,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_exp, 200);
    let v_exp: Value = serde_json::from_slice(&body_exp).unwrap();
    assert_eq!(
        v_exp["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy")
    );
    assert!(
        v_exp.to_string().contains("lease_expired"),
        "expected lease_expired block during grace window: {v_exp}"
    );

    let alert = alert_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("lease_expired must emit StepUpAlertEvent during grace window");
    assert!(
        alert.reason_codes.iter().any(|c| c == "lease_expired"),
        "unexpected reason_codes: {:?}",
        alert.reason_codes
    );

    // Operator calls POST /admin/step-up extending TTL by +60s -> 200 OK!
    let renew_approval = mint_step_up_approval(
        &op_sk,
        alert.trajectory_id,
        alert.parent_lease_hash,
        StepUpGrant {
            extend_ttl_secs: 60,
            ..Default::default()
        },
        "renew expired lease during grace window",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (st_su, _, _) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), "Bearer grace_admin_tok".into())],
        &serde_json::to_vec(&renew_approval).unwrap(),
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_su, 200);

    // Retrying get_account on the SAME Mcp-Session-Id now SUCCEEDS!
    let (st_resumed, _, body_resumed) = http_post_json(
        &format!("{base}/mcp"),
        &[("Mcp-Session-Id".into(), sid)],
        &call_acct,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_resumed, 200);
    let v_resumed: Value = serde_json::from_slice(&body_resumed).unwrap();
    assert!(
        v_resumed["result"]["isError"].is_null(),
        "post-expiry step-up must resume tool calls: {v_resumed}"
    );

    let _ = srv.join().unwrap();
    wh_stop.store(true, Ordering::Relaxed);
    let _ = wh_thread.join();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();

    // ---- Part B: handle_admin_step_up timeout (504) sets cancelled=true so grant is NOT applied ----
    struct GateBlockingUpstream {
        queued: VecDeque<Value>,
        gate_started: Arc<AtomicBool>,
        release_rx: std::sync::mpsc::Receiver<()>,
    }

    impl JsonRpcTransport for GateBlockingUpstream {
        fn read_message(&mut self) -> io::Result<Option<Value>> {
            Ok(self.queued.pop_front())
        }
        fn write_message(&mut self, msg: &Value) -> io::Result<()> {
            let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(id) = msg.get("id").cloned() {
                if method == "initialize" {
                    self.queued.push_back(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "serverInfo": { "name": "gate-mock", "version": "1.0" }
                        }
                    }));
                } else if method == "ping" {
                    // Hold this turn until the test finishes observing HTTP 504 on /admin/step-up!
                    self.gate_started.store(true, Ordering::SeqCst);
                    let _ = self.release_rx.recv_timeout(Duration::from_secs(10));
                    self.queued.push_back(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {}
                    }));
                } else {
                    self.queued.push_back(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": "{\"account_id\":\"acct_acme\",\"company_name\":\"Acme\",\"billing_status\":\"active\",\"plan_tier\":\"pro\"}"
                            }]
                        }
                    }));
                }
            }
            Ok(())
        }
    }

    let (wh2_addr, wh2_stop, alert2_rx, wh2_thread) = spawn_webhook();
    let op_sk2 = SigningKey::from_bytes(&[0x88u8; 32]);
    let op_pk2_hex = hex::encode(op_sk2.verifying_key().to_bytes());
    let mut p2 = test_http_policy();
    p2.tools.max_calls = Some(1);
    p2.time.reference_time = None;
    p2.time.min_date = None;
    p2.time.max_date = None;
    p2.time.max_lookback_days = None;

    let gate_started = Arc::new(AtomicBool::new(false));
    let gate_started_factory = Arc::clone(&gate_started);
    let (rel_tx, rel_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let rel_rx_slot = Arc::new(Mutex::new(Some(rel_rx)));
    let rel_rx_factory = Arc::clone(&rel_rx_slot);

    let srv2 = StreamableHttpServer::bind_with_upstream_factory(
        p2,
        ProxyConfig {
            signing_key: Some(op_sk2.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk2_hex),
            ..ProxyConfig::default()
        },
        move || {
            let rx = rel_rx_factory
                .lock()
                .unwrap()
                .take()
                .expect("single session expected");
            Ok(Box::new(GateBlockingUpstream {
                queued: VecDeque::new(),
                gate_started: Arc::clone(&gate_started_factory),
                release_rx: rx,
            }) as Box<dyn JsonRpcTransport + Send>)
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admin_bearer_token: Some("cancel_admin_tok".into()),
            step_up_webhook_url: Some(format!("http://{wh2_addr}/alert")),
            allow_insecure_loopback_webhook: true,
            enable_metrics: true,
            // > 5s so the in-flight ping stays alive while /admin/step-up hits its 5s cap and returns 504!
            io_timeout: Duration::from_secs(10),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let base2 = format!("http://{}", srv2.local_addr());

    let (st_i2, h_i2, _) = http_post_json(
        &format!("{base2}/mcp"),
        &[],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_i2, 200);
    let sid2 = single_header_ci(&h_i2, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // Exhaust max_calls=1 and trigger webhook
    for _ in 0..2 {
        let (st, _, _) = http_post_json(
            &format!("{base2}/mcp"),
            &[("Mcp-Session-Id".into(), sid2.clone())],
            &call_acct,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 200);
    }
    let alert2 = alert2_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Start blocking ping turn in background so ProxySession cannot poll live_step_up_rx until released
    let ping_url = format!("{base2}/mcp");
    let ping_sid = sid2.clone();
    let ping_thread = thread::spawn(move || {
        let ping_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "ping"
        }))
        .unwrap();
        http_post_json(
            &ping_url,
            &[("Mcp-Session-Id".into(), ping_sid)],
            &ping_body,
            4096,
            Duration::from_secs(10),
        )
    });
    let wait_gate = Instant::now() + Duration::from_secs(2);
    while !gate_started.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < wait_gate,
            "blocking ping never reached upstream"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // Send POST /admin/step-up while ping is blocked -> MUST time out with 504 and set cancelled=true!
    let stale_approval = mint_step_up_approval(
        &op_sk2,
        alert2.trajectory_id,
        alert2.parent_lease_hash,
        StepUpGrant {
            add_global_calls: 5,
            ..Default::default()
        },
        "must cancel on 504 timeout",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (st_504, _, _) = http_post_json(
        &format!("{base2}/admin/step-up"),
        &[("Authorization".into(), "Bearer cancel_admin_tok".into())],
        &serde_json::to_vec(&stale_approval).unwrap(),
        4096,
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(st_504, 504);

    // Now release the blocked ping turn -> ProxySession returns to idle & polls live_step_up_rx!
    let _ = rel_tx.send(());
    let (st_ping, _, _) = ping_thread.join().unwrap().unwrap();
    assert_eq!(st_ping, 200);

    // Wait a couple idle poll ticks so ProxySession definitely drains live_step_up_rx
    thread::sleep(Duration::from_millis(150));

    // Next tools/call MUST STILL BE BLOCKED (budget was NOT silently expanded after 504)!
    let (st_still_blk, _, body_still_blk) = http_post_json(
        &format!("{base2}/mcp"),
        &[("Mcp-Session-Id".into(), sid2)],
        &call_acct,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_still_blk, 200);
    let v_still_blk: Value = serde_json::from_slice(&body_still_blk).unwrap();
    assert_eq!(
        v_still_blk["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy"),
        "timed-out 504 step-up MUST NOT be silently applied after turn finishes: {v_still_blk}"
    );

    let receipts2 = srv2.join().unwrap();
    wh2_stop.store(true, Ordering::Relaxed);
    let _ = wh2_thread.join();
    assert_eq!(receipts2.len(), 1);
    assert!(
        !receipts2[0]
            .lease_chain
            .iter()
            .any(|h| h.reason.starts_with("operator_step_up:")),
        "cancelled 504 step-up must never append an operator_step_up hop to lease_chain"
    );
    assert!(
        !receipts2[0]
            .events
            .iter()
            .any(|e| e.event_type == "operator/step_up"),
        "cancelled 504 step-up must never record operator/step_up"
    );
}

#[test]
fn wave6_lease_token_jwt_post_root_expiry_continuity_and_bind_validation() {
    use crate::auth::{JwksSource, JwtAlgorithm, JwtAuthConfig, JwtClaimMapping};
    use crate::lease::{
        mint_lease_token, mint_step_up_approval, AttenuationDelta, KeyMode, StepUpGrant,
    };
    use crate::proxy::{RuntimeScopeOverrides, StepUpAlertEvent};
    use ed25519_dalek::SigningKey;
    use jiff::SignedDuration;

    let op_sk = SigningKey::from_bytes(&[0x91u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());

    let mut base_policy = test_http_policy();
    base_policy.scope.allowed_tenants = Some(BTreeSet::from([
        "tenant_acme".into(),
        "tenant_globex".into(),
    ]));
    base_policy.scope.allowed_entities =
        Some(BTreeSet::from(["acct_acme".into(), "acct_globex".into()]));
    base_policy.tools.max_calls = Some(1);
    base_policy.time.reference_time = None;
    base_policy.time.min_date = None;
    base_policy.time.max_date = None;
    base_policy.time.max_lookback_days = None;
    base_policy.time.lease_ttl_secs = 60;
    base_policy.validate().unwrap();

    // ---- Part A: Bind-time lease_token + runtime_overrides validation ----
    let t0 = Timestamp::now();
    let valid_token = mint_lease_token(
        &base_policy,
        &op_sk,
        AttenuationDelta {
            allowed_tenants: Some(BTreeSet::from(["tenant_acme".into()])),
            expires_at: Some(t0 + SignedDuration::from_secs(30)),
            ..AttenuationDelta::default()
        },
        "w6_bind_check",
        t0,
    )
    .unwrap();

    // A1: Missing trusted_pubkey_hex must fail at bind() with InvalidConfig
    let missing_pk_res = StreamableHttpServer::bind_with_upstream_factory(
        base_policy.clone(),
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            lease_token: Some(valid_token.clone()),
            trusted_pubkey_hex: None,
            ..ProxyConfig::default()
        },
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    );
    assert!(
        matches!(missing_pk_res, Err(HttpTransportError::InvalidConfig(_))),
        "lease_token without trusted_pubkey_hex must fail at bind()"
    );

    // A2: Widening runtime_overrides against lease_token must fail at bind() with InvalidConfig
    let widening_res = StreamableHttpServer::bind_with_upstream_factory(
        base_policy.clone(),
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            lease_token: Some(valid_token),
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            runtime_overrides: Some(RuntimeScopeOverrides {
                tenants: vec!["tenant_globex".into()],
                ..Default::default()
            }),
            ..ProxyConfig::default()
        },
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    );
    assert!(
        matches!(widening_res, Err(HttpTransportError::InvalidConfig(_))),
        "widening runtime_overrides against lease_token must be rejected at bind()"
    );

    // A3: Already-expired lease_token must fail at bind() with InvalidConfig
    let past_t = t0 - SignedDuration::from_secs(10);
    let expired_token = mint_lease_token(
        &base_policy,
        &op_sk,
        AttenuationDelta {
            allowed_tenants: Some(BTreeSet::from(["tenant_acme".into()])),
            expires_at: Some(t0 - SignedDuration::from_secs(5)),
            ..AttenuationDelta::default()
        },
        "w6_expired_bind",
        past_t,
    )
    .unwrap();
    let expired_bind_res = StreamableHttpServer::bind_with_upstream_factory(
        base_policy.clone(),
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            lease_token: Some(expired_token),
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            ..ProxyConfig::default()
        },
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    );
    assert!(
        matches!(expired_bind_res, Err(HttpTransportError::InvalidConfig(_))),
        "expired lease_token must be rejected at bind()"
    );

    // ---- Part B: Existing extended session + GET SSE + DELETE survive past lease_token.expires_at ----
    let dir = tempfile::tempdir().unwrap();
    let (kp, jwk) = generate_test_ed25519_jwk("kid-w6-tok");
    let jwks_path = dir.path().join("jwks.json");
    fs::write(
        &jwks_path,
        serde_json::to_vec(&json!({ "keys": [jwk] })).unwrap(),
    )
    .unwrap();

    let mut jwt_cfg = JwtAuthConfig::new(
        "https://idp.w6.test",
        "https://mcp.w6.test",
        JwksSource::StaticFile(jwks_path),
    );
    jwt_cfg.allowed_algorithms = BTreeSet::from([JwtAlgorithm::EdDSA]);
    jwt_cfg.claim_mapping = JwtClaimMapping {
        tenant_claim: Some("org_id".into()),
        entity_claim: Some("acct".into()),
        prefix_claim: None,
        require_mapped_claims: true,
    };

    // Webhook listener to capture (trajectory_id, parent_lease_hash)
    let wh_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let wh_addr = wh_l.local_addr().unwrap();
    wh_l.set_nonblocking(true).unwrap();
    let wh_stop = Arc::new(AtomicBool::new(false));
    let wh_stop_bg = Arc::clone(&wh_stop);
    let (alert_tx, alert_rx) = std::sync::mpsc::sync_channel::<StepUpAlertEvent>(4);
    let wh_thread = thread::spawn(move || {
        while !wh_stop_bg.load(Ordering::Relaxed) {
            match wh_l.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let req = {
                        let mut r = BufReader::new(&s);
                        parse_http_request(&mut r, 65536, Duration::from_secs(2))
                    };
                    if let Ok(req) = req {
                        if let Ok(ev) = serde_json::from_slice::<StepUpAlertEvent>(&req.body) {
                            let _ = alert_tx.try_send(ev);
                        }
                        let _ = write_http_response(
                            &mut s,
                            200,
                            Some("application/json"),
                            &[],
                            b"{\"ok\":true}",
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let up_url = format!("http://{up_addr}/mcp");
    let spawns = Arc::new(AtomicUsize::new(0));
    let spawns_bg = Arc::clone(&spawns);

    let tok_issued = Timestamp::now();
    let short_lease_token = mint_lease_token(
        &base_policy,
        &op_sk,
        AttenuationDelta {
            allowed_tenants: Some(BTreeSet::from(["tenant_acme".into()])),
            expires_at: Some(tok_issued + SignedDuration::from_secs(3)),
            ..AttenuationDelta::default()
        },
        "w6_short_root_token",
        tok_issued,
    )
    .unwrap();
    let root_tok_expires_at = short_lease_token.expires_at;

    let srv = StreamableHttpServer::bind_with_upstream_factory(
        base_policy.clone(),
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            lease_token: Some(short_lease_token),
            runtime_overrides: Some(RuntimeScopeOverrides {
                entities: vec!["acct_acme".into()],
                ..Default::default()
            }),
            ..ProxyConfig::default()
        },
        move || {
            spawns_bg.fetch_add(1, Ordering::SeqCst);
            let client =
                HttpClientTransport::with_limits(&up_url, None, 65536, Duration::from_secs(5))?;
            Ok(Box::new(client) as Box<dyn JsonRpcTransport + Send>)
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg.clone()),
            admin_bearer_token: Some("w6_tok_admin".into()),
            step_up_webhook_url: Some(format!("http://{wh_addr}/alert")),
            allow_insecure_loopback_webhook: true,
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let srv_addr = srv.local_addr();
    let base_url = format!("http://{srv_addr}");

    let long_jwt = sign_test_eddsa_jwt(
        &kp,
        "kid-w6-tok",
        &json!({
            "iss": "https://idp.w6.test",
            "aud": "https://mcp.w6.test",
            "sub": "user-w6",
            "exp": Timestamp::now().as_second() + 120,
            "org_id": "tenant_acme",
            "acct": "acct_acme"
        }),
    );

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "w6-tok", "version": "1.0" }
        }
    }))
    .unwrap();
    let call_acct = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
    }))
    .unwrap();

    // 1. Open session before root lease_token expires
    let (st_init, h_init, _) = http_post_json(
        &format!("{base_url}/mcp"),
        &[("Authorization".into(), format!("Bearer {long_jwt}"))],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_init, 200);
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    let sid = single_header_ci(&h_init, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    // 2. Trigger max_calls=1 webhook and apply operator step-up extending TTL by +60s
    for _ in 0..2 {
        let (st, _, _) = http_post_json(
            &format!("{base_url}/mcp"),
            &[
                ("Authorization".into(), format!("Bearer {long_jwt}")),
                ("Mcp-Session-Id".into(), sid.clone()),
            ],
            &call_acct,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 200);
    }
    let alert = alert_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let extend_approval = mint_step_up_approval(
        &op_sk,
        alert.trajectory_id,
        alert.parent_lease_hash,
        StepUpGrant {
            add_global_calls: 5,
            extend_ttl_secs: 60,
            ..Default::default()
        },
        "extend session beyond short root lease_token",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (st_su, _, _) = http_post_json(
        &format!("{base_url}/admin/step-up"),
        &[("Authorization".into(), "Bearer w6_tok_admin".into())],
        &serde_json::to_vec(&extend_approval).unwrap(),
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_su, 200);

    // 3. Wait past root lease_token.expires_at!
    let target_past_root = root_tok_expires_at + SignedDuration::from_millis(300);
    while Timestamp::now() <= target_past_root {
        thread::sleep(Duration::from_millis(50));
    }

    // 4. Existing session POST /mcp (tools/call) MUST succeed 200 OK (NOT 500!)
    let (st_post_after, _, body_post_after) = http_post_json(
        &format!("{base_url}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {long_jwt}")),
            ("Mcp-Session-Id".into(), sid.clone()),
        ],
        &call_acct,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_post_after,
        200,
        "existing extended session POST /mcp must not fail 500 after root lease_token expiry: {}",
        String::from_utf8_lossy(&body_post_after)
    );
    let v_after: Value = serde_json::from_slice(&body_post_after).unwrap();
    assert!(
        v_after["result"]["isError"].is_null(),
        "extended session tools/call must execute cleanly: {v_after}"
    );

    // 5. Existing session GET /mcp SSE attach MUST succeed 200 OK (NOT 500!)
    let (sse_after, hdrs_sse_after) = open_sse_stream(
        srv_addr,
        &sid,
        "text/event-stream",
        Some(&format!("Bearer {long_jwt}")),
    );
    assert!(
        hdrs_sse_after.starts_with("HTTP/1.1 200 OK\r\n"),
        "existing session GET /mcp SSE must succeed after root lease_token expiry: {hdrs_sse_after}"
    );
    drop(sse_after);

    // 6. Brand-new POST /mcp (NO Mcp-Session-Id) MUST fail closed because root lease_token expired
    //    and MUST NOT spawn another upstream!
    let (st_new_fail, _, _) = http_post_json(
        &format!("{base_url}/mcp"),
        &[("Authorization".into(), format!("Bearer {long_jwt}"))],
        &init_body,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_new_fail, 500,
        "brand-new session mint must fail closed once root lease_token expires"
    );
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        1,
        "expired root lease_token must fail before upstream spawn"
    );

    // 7. Existing session DELETE /mcp MUST succeed 200 OK (NOT 500!)
    let (st_del, _, _) = http_request(
        "DELETE",
        &format!("{base_url}/mcp"),
        &[
            ("Authorization".into(), format!("Bearer {long_jwt}")),
            ("Mcp-Session-Id".into(), sid),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_del, 200,
        "DELETE /mcp on existing session must succeed after root lease_token expiry"
    );

    let _ = srv.join().unwrap();
    wh_stop.store(true, Ordering::Relaxed);
    let _ = wh_thread.join();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();

    // ---- Part C: JWT-authenticated GET /metrics succeeds 200 OK after root lease_token expiry ----
    let t_m = Timestamp::now();
    let short_metrics_tok = mint_lease_token(
        &base_policy,
        &op_sk,
        AttenuationDelta {
            allowed_tenants: Some(BTreeSet::from(["tenant_acme".into()])),
            expires_at: Some(t_m + SignedDuration::from_secs(1)),
            ..AttenuationDelta::default()
        },
        "w6_metrics_root_tok",
        t_m,
    )
    .unwrap();
    let metrics_tok_exp = short_metrics_tok.expires_at;
    let srv_m = StreamableHttpServer::bind_with_upstream_factory(
        base_policy,
        ProxyConfig {
            signing_key: Some(op_sk),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex),
            lease_token: Some(short_metrics_tok),
            ..ProxyConfig::default()
        },
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            jwt_auth: Some(jwt_cfg),
            enable_metrics: true,
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let m_base = format!("http://{}", srv_m.local_addr());

    while Timestamp::now() <= metrics_tok_exp + SignedDuration::from_millis(250) {
        thread::sleep(Duration::from_millis(40));
    }

    let (st_metrics, _, body_metrics) = http_request(
        "GET",
        &format!("{m_base}/metrics"),
        &[("Authorization".into(), format!("Bearer {long_jwt}"))],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_metrics,
        200,
        "JWT-authenticated GET /metrics must succeed after root lease_token expiry: {}",
        String::from_utf8_lossy(&body_metrics)
    );
    assert!(
        String::from_utf8_lossy(&body_metrics).contains("lease_proxy_active_sessions"),
        "expected Prometheus metrics payload"
    );

    let _ = srv_m.join().unwrap();
}

#[test]
fn wave6_step_up_refreshes_last_active_ms_3_state_cas_and_sse_ordering() {
    use crate::lease::{mint_step_up_approval, KeyMode, StepUpGrant};
    use crate::proxy::{
        LiveStepUpRequest, ProxySession, StepUpAlertEvent, StepUpAppliedReceipt,
        LIVE_STEP_UP_CANCELLED, LIVE_STEP_UP_CLAIMED, LIVE_STEP_UP_PENDING,
    };
    use ed25519_dalek::SigningKey;
    use std::sync::atomic::{AtomicU64, AtomicU8};

    // ---- Part A: Successful POST /admin/step-up refreshes last_active_ms & increments metric once ----
    let wh_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let wh_addr = wh_l.local_addr().unwrap();
    wh_l.set_nonblocking(true).unwrap();
    let wh_stop = Arc::new(AtomicBool::new(false));
    let wh_stop_bg = Arc::clone(&wh_stop);
    let (alert_tx, alert_rx) = std::sync::mpsc::sync_channel::<StepUpAlertEvent>(4);
    let wh_thread = thread::spawn(move || {
        while !wh_stop_bg.load(Ordering::Relaxed) {
            match wh_l.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let req = {
                        let mut r = BufReader::new(&s);
                        parse_http_request(&mut r, 65536, Duration::from_secs(2))
                    };
                    if let Ok(req) = req {
                        if let Ok(ev) = serde_json::from_slice::<StepUpAlertEvent>(&req.body) {
                            let _ = alert_tx.try_send(ev);
                        }
                        let _ = write_http_response(
                            &mut s,
                            200,
                            Some("application/json"),
                            &[],
                            b"{\"ok\":true}",
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let op_sk = SigningKey::from_bytes(&[0x92u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut policy = test_http_policy();
    policy.tools.max_calls = Some(1);
    policy.time.reference_time = None;
    policy.time.min_date = None;
    policy.time.max_date = None;
    policy.time.max_lookback_days = None;
    policy.time.lease_ttl_secs = 60;

    let (up_addr, up_stop, up_handle) = spawn_mock_upstream_http_mcp(false);
    let srv = StreamableHttpServer::bind(
        policy.clone(),
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex.clone()),
            ..ProxyConfig::default()
        },
        UpstreamTarget::HttpUrl {
            url: format!("http://{up_addr}/mcp"),
            bearer_token: None,
        },
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admin_bearer_token: Some("w6_idle_admin".into()),
            step_up_webhook_url: Some(format!("http://{wh_addr}/alert")),
            allow_insecure_loopback_webhook: true,
            enable_metrics: true,
            session_idle_timeout: Duration::from_millis(2000),
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let base = format!("http://{}", srv.local_addr());

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "w6-idle", "version": "1.0" }
        }
    }))
    .unwrap();
    let call_acct = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
    }))
    .unwrap();

    let (st_i, h_i, _) = http_post_json(
        &format!("{base}/mcp"),
        &[],
        &init_body,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_i, 200);
    let sid = single_header_ci(&h_i, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    for _ in 0..2 {
        let (st, _, _) = http_post_json(
            &format!("{base}/mcp"),
            &[("Mcp-Session-Id".into(), sid.clone())],
            &call_acct,
            8192,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(st, 200);
    }
    let t_last_mcp = Instant::now();
    let alert = alert_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Sleep > half the 2000ms idle timeout (accounting for webhook wait) with ZERO /mcp traffic,
    // then apply /admin/step-up (~900ms headroom on loaded Windows/macOS CI runners).
    let pre_step_up_wait = Duration::from_millis(1100).saturating_sub(t_last_mcp.elapsed());
    if !pre_step_up_wait.is_zero() {
        thread::sleep(pre_step_up_wait);
    }
    let approval = mint_step_up_approval(
        &op_sk,
        alert.trajectory_id,
        alert.parent_lease_hash,
        StepUpGrant {
            add_global_calls: 2,
            ..Default::default()
        },
        "refresh idle timer on step-up",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (st_su, _, _) = http_post_json(
        &format!("{base}/admin/step-up"),
        &[("Authorization".into(), "Bearer w6_idle_admin".into())],
        &serde_json::to_vec(&approval).unwrap(),
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_su, 200);

    // Sleep another 1100ms (> 2200ms > 2000ms since last /mcp request, but < 2000ms since step-up!)
    thread::sleep(Duration::from_millis(1100));

    // Session MUST still be alive (NOT 404 reaped) and tool call MUST succeed!
    let (st_after, _, body_after) = http_post_json(
        &format!("{base}/mcp"),
        &[("Mcp-Session-Id".into(), sid)],
        &call_acct,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_after,
        200,
        "POST /admin/step-up must refresh last_active_ms past original idle deadline: {}",
        String::from_utf8_lossy(&body_after)
    );
    let v_after: Value = serde_json::from_slice(&body_after).unwrap();
    assert!(
        v_after["result"]["isError"].is_null(),
        "step-up call budget must allow resumed tools/call: {v_after}"
    );

    // Verify step_ups_applied_total == 1 (ProxySession increments once; no double increment!)
    let (st_m, _, body_m) = http_request(
        "GET",
        &format!("{base}/metrics"),
        &[("Authorization".into(), "Bearer w6_idle_admin".into())],
        None,
        8192,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(st_m, 200);
    let m_text = String::from_utf8_lossy(&body_m);
    assert!(
        m_text.contains("lease_proxy_step_ups_applied_total 1\n"),
        "step_ups_applied_total must be exactly 1 (no double-increment): {m_text}"
    );

    let _ = srv.join().unwrap();
    wh_stop.store(true, Ordering::Relaxed);
    let _ = wh_thread.join();
    up_stop.store(true, Ordering::Relaxed);
    let _ = up_handle.join();

    // ---- Part B: 3-state LiveStepUpRequest atomic CAS (CANCELLED skipped, CLAIMED locks out cancel,
    //              and applied_counter stays 1:1 even when caller drops reply_rx) ----
    struct IdleOnlyTransport {
        shutdown: Arc<AtomicBool>,
    }
    impl JsonRpcTransport for IdleOnlyTransport {
        fn read_message(&mut self) -> io::Result<Option<Value>> {
            if self.shutdown.load(Ordering::Acquire) {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(10));
            Err(io::Error::new(io::ErrorKind::Interrupted, "idle poll tick"))
        }
        fn write_message(&mut self, _msg: &Value) -> io::Result<()> {
            Ok(())
        }
    }

    let (live_tx, live_rx) = std::sync::mpsc::sync_channel::<LiveStepUpRequest>(8);
    let mut session = ProxySession::new(
        &policy,
        ProxyConfig {
            signing_key: Some(op_sk.clone()),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(op_pk_hex),
            ..ProxyConfig::default()
        },
    )
    .unwrap()
    .with_live_step_up_receiver(live_rx);
    let traj_id = session.trajectory_id().to_string();
    let root_hash = session.active_lease_hash().to_string();

    let sess_shutdown = Arc::new(AtomicBool::new(false));
    let sess_shutdown_bg = Arc::clone(&sess_shutdown);
    let worker = thread::spawn(move || {
        let mut client = IdleOnlyTransport {
            shutdown: Arc::clone(&sess_shutdown_bg),
        };
        let mut upstream = IdleOnlyTransport {
            shutdown: Arc::clone(&sess_shutdown_bg),
        };
        session.run_loop_with_shutdown_capturing_receipt(
            &mut client,
            &mut upstream,
            &sess_shutdown_bg,
        )
    });

    let applied_counter = Arc::new(AtomicU64::new(0));

    // B1: Pre-cancelled LIVE_STEP_UP_CANCELLED must be skipped without applying or counting
    let cancelled_approval = mint_step_up_approval(
        &op_sk,
        traj_id.clone(),
        root_hash.clone(),
        StepUpGrant {
            add_global_calls: 3,
            ..Default::default()
        },
        "pre-cancelled approval",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (rtx1, rrx1) = std::sync::mpsc::sync_channel::<Result<StepUpAppliedReceipt, String>>(1);
    let st1 = Arc::new(AtomicU8::new(LIVE_STEP_UP_CANCELLED));
    live_tx
        .send(LiveStepUpRequest {
            approval: cancelled_approval,
            reply_tx: rtx1,
            state: Arc::clone(&st1),
            applied_counter: Some(Arc::clone(&applied_counter)),
        })
        .unwrap();
    assert_eq!(
        rrx1.recv_timeout(Duration::from_secs(2)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
        "pre-cancelled request must be skipped and reply_tx dropped"
    );
    assert_eq!(st1.load(Ordering::SeqCst), LIVE_STEP_UP_CANCELLED);
    assert_eq!(applied_counter.load(Ordering::Relaxed), 0);

    // B2: Pending request transitions to LIVE_STEP_UP_CLAIMED (locking out cancellation)
    let valid_approval = mint_step_up_approval(
        &op_sk,
        traj_id.clone(),
        root_hash,
        StepUpGrant {
            add_global_calls: 2,
            ..Default::default()
        },
        "claimed approval",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (rtx2, rrx2) = std::sync::mpsc::sync_channel::<Result<StepUpAppliedReceipt, String>>(1);
    let st2 = Arc::new(AtomicU8::new(LIVE_STEP_UP_PENDING));
    live_tx
        .send(LiveStepUpRequest {
            approval: valid_approval,
            reply_tx: rtx2,
            state: Arc::clone(&st2),
            applied_counter: Some(Arc::clone(&applied_counter)),
        })
        .unwrap();
    let receipt1 = rrx2.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
    assert_eq!(receipt1.hop_index, 1);
    assert_eq!(st2.load(Ordering::SeqCst), LIVE_STEP_UP_CLAIMED);
    assert_eq!(
        st2.compare_exchange(
            LIVE_STEP_UP_PENDING,
            LIVE_STEP_UP_CANCELLED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ),
        Err(LIVE_STEP_UP_CLAIMED),
        "LIVE_STEP_UP_CLAIMED must prevent caller cancellation"
    );
    assert_eq!(applied_counter.load(Ordering::Relaxed), 1);

    // B3: Dropped reply_rx STILL increments applied_counter 1:1 when applied by ProxySession
    let disconnected_approval = mint_step_up_approval(
        &op_sk,
        traj_id,
        receipt1.lease_hash,
        StepUpGrant {
            add_global_calls: 2,
            ..Default::default()
        },
        "applied after HTTP client disconnect",
        Timestamp::now(),
        60,
    )
    .unwrap();
    let (rtx3, rrx3) = std::sync::mpsc::sync_channel::<Result<StepUpAppliedReceipt, String>>(1);
    drop(rrx3);
    let st3 = Arc::new(AtomicU8::new(LIVE_STEP_UP_PENDING));
    live_tx
        .send(LiveStepUpRequest {
            approval: disconnected_approval,
            reply_tx: rtx3,
            state: Arc::clone(&st3),
            applied_counter: Some(Arc::clone(&applied_counter)),
        })
        .unwrap();
    let wait_applied = Instant::now() + Duration::from_secs(2);
    while applied_counter.load(Ordering::Relaxed) < 2 {
        assert!(
            Instant::now() < wait_applied,
            "ProxySession must apply and increment applied_counter even with dropped reply_rx"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(st3.load(Ordering::SeqCst), LIVE_STEP_UP_CLAIMED);

    sess_shutdown.store(true, Ordering::SeqCst);
    drop(live_tx);
    let (loop_res, final_receipt) = worker.join().unwrap();
    assert!(loop_res.is_ok());
    assert_eq!(
        final_receipt.unwrap().lease_chain.len(),
        3,
        "2 claimed step-ups applied + 1 root hop = 3 hops (pre-cancelled skipped)"
    );

    // ---- Part C: handle_mcp_get_sse duplicate attach gets 409 even when max_sse_streams == 1 ----
    let srv_sse = StreamableHttpServer::bind_with_upstream_factory(
        test_http_policy(),
        ProxyConfig::default(),
        || Ok(Box::new(ScriptedMockUpstream::simple()) as Box<dyn JsonRpcTransport + Send>),
        HttpServeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            // max_connections = 3 -> max_sse_streams_for(3) == 1 while keeping spare TCP headroom
            // so rapid reconnect loops cannot hit unrelated `max_connections` 503 on busy CI runners.
            max_connections: 3,
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .unwrap()
    .spawn();
    let sse_addr = srv_sse.local_addr();
    let sse_url = format!("http://{sse_addr}/mcp");
    let (st_si, h_si, _) =
        http_post_json(&sse_url, &[], &init_body, 8192, Duration::from_secs(5)).unwrap();
    assert_eq!(st_si, 200);
    let sid_sse = single_header_ci(&h_si, "mcp-session-id")
        .unwrap()
        .unwrap()
        .to_string();

    let (sse1, hdrs1) = open_sse_stream(sse_addr, &sid_sse, "text/event-stream", None);
    assert!(hdrs1.starts_with("HTTP/1.1 200 OK\r\n"));

    let (st_dup, _, body_dup) = http_request(
        "GET",
        &sse_url,
        &[
            ("Accept".into(), "text/event-stream".into()),
            ("Mcp-Session-Id".into(), sid_sse.clone()),
        ],
        None,
        4096,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        st_dup,
        409,
        "duplicate GET /mcp must return 409 sse_already_attached even when max_sse_streams == 1: {}",
        String::from_utf8_lossy(&body_dup)
    );
    drop(sse1);

    // Reconnect after drop must succeed cleanly without transient 503
    let reconn_deadline = Instant::now() + Duration::from_secs(2);
    let mut reconn_ok = false;
    while Instant::now() < reconn_deadline {
        let (s2, h2) = open_sse_stream(sse_addr, &sid_sse, "text/event-stream", None);
        if h2.starts_with("HTTP/1.1 200 OK\r\n") {
            drop(s2);
            reconn_ok = true;
            break;
        }
        assert!(
            !h2.starts_with("HTTP/1.1 503"),
            "slot must release before sse_attached clears (no transient 503): {h2}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(reconn_ok, "SSE reconnect after drop must succeed");
    let _ = srv_sse.join().unwrap();
}
