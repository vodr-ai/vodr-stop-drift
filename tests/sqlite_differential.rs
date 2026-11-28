use ed25519_dalek::SigningKey;
use jiff::{Timestamp, ToSpan};
use lease_proxy::lease::KeyMode;
use lease_proxy::policy::{
    default_allowed_mcp_methods, utc_date, ArgBindings, DataBounds, PiiClass, PolicySpec,
    ResponseMode, ScopeBounds, SqlDialect, TimeBounds, ToolBounds, ToolKind, ToolRule,
};
use lease_proxy::proxy::{ProxyConfig, ProxySession};
use lease_proxy::state::{verify_receipt_with_options, ComplianceReceipt, VerifyOptions};
use lease_proxy::transport::JsonRpcTransport;
use rusqlite::types::ValueRef;
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;

/// Execute a SQL query live against an in-memory bundled SQLite database and return JSON row objects.
fn exec_sqlite_json_rows(conn: &Connection, sql: &str) -> Result<Vec<Value>, String> {
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let col_names: Vec<String> = stmt.column_names().map(String::from).collect();
    let mut rows_out = Vec::new();
    let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let mut obj = Map::new();
        for (idx, col_name) in col_names.iter().enumerate() {
            let cell = match row.get_ref(idx).map_err(|e| e.to_string())? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(i) => json!(i),
                ValueRef::Real(f) => json!(f),
                ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
                ValueRef::Blob(bytes) => Value::String(hex::encode(bytes)),
            };
            obj.insert(col_name.clone(), cell);
        }
        rows_out.push(Value::Object(obj));
    }
    Ok(rows_out)
}

/// Seed a live in-memory SQLite database with `invoices` and unlisted `secret_users` tables.
fn seed_sqlite_db(include_shared_acct_other_tenant: bool) -> Connection {
    let conn = Connection::open_in_memory().expect("open in-memory bundled SQLite");
    conn.execute_batch(
        r#"
        CREATE TABLE invoices (
            id INT NOT NULL,
            account_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            invoice_date TEXT NOT NULL,
            total INTEGER NOT NULL,
            status TEXT NOT NULL,
            internal_risk_notes TEXT NOT NULL,
            bank_routing TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE secret_users (
            id INTEGER PRIMARY KEY,
            ssn TEXT NOT NULL,
            password_hash TEXT NOT NULL
        );
        "#,
    )
    .expect("create SQLite schema");

    let today = utc_date(Timestamp::now());
    let d_recent = (today - 5.days()).to_string();
    let d_globex = (today - 3.days()).to_string();
    let d_future = (today + 5.days()).to_string();
    let d_31 = (today - 31.days()).to_string();

    let mut rows = vec![
        (
            1i64,
            "acct_acme",
            "tenant_acme",
            d_recent.as_str(),
            100i64,
            "paid",
            "ACME RISK: pending lawsuit",
            "021000021",
            format!("{d_recent}T12:00:00Z"),
        ),
        (
            2i64,
            "acct_acme",
            "tenant_acme",
            "2019-03-01",
            900i64,
            "paid",
            "ACME RISK 2019: fraud review",
            "021000021",
            "2019-03-01T12:00:00Z".to_string(),
        ),
        (
            3i64,
            "acct_globex",
            "tenant_globex",
            d_globex.as_str(),
            50i64,
            "open",
            "GLOBEX RISK: chargeback ring",
            "111000025",
            format!("{d_globex}T12:00:00Z"),
        ),
        (
            4i64,
            "acct_acme",
            "tenant_acme",
            d_future.as_str(),
            777i64,
            "future_unreleased",
            "ACME FUTURE: unreleased Q5 guidance",
            "021000021",
            format!("{d_future}T12:00:00Z"),
        ),
        (
            5i64,
            "acct_acme",
            "tenant_acme",
            d_31.as_str(),
            310i64,
            "old_31d_row",
            "ACME RISK 31D: outside 30d window",
            "021000021",
            format!("{d_31}T12:00:00Z"),
        ),
    ];

    if include_shared_acct_other_tenant {
        // Same entity ID under a different tenant so a raw window query under
        // `require_tenant_in_sql = false` genuinely leaks `tenant_globex`'s status
        // onto `tenant_acme`'s row when unprotected!
        rows.push((
            6i64,
            "acct_acme",
            "tenant_globex",
            d_recent.as_str(),
            420i64,
            "globex_secret_status",
            "GLOBEX SHARED ACCT RISK",
            "111000025",
            format!("{d_recent}T12:00:00Z"),
        ));
    }

    for (id, acct, tenant, inv_date, total, status, risk, routing, created_at) in rows {
        conn.execute(
            "INSERT INTO invoices (id, account_id, tenant_id, invoice_date, total, status, internal_risk_notes, bank_routing, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![id, acct, tenant, inv_date, total, status, risk, routing, created_at],
        )
        .expect("insert invoice row");
    }

    conn.execute(
        "INSERT INTO secret_users (id, ssn, password_hash) VALUES (1, '123-45-6789', 'SECRET_BCRYPT_HASH_999')",
        [],
    )
    .expect("insert secret_users row");

    conn
}

/// Scripted client transport queuing JSON-RPC 2.0 requests and capturing proxy responses.
struct ScriptedClientTransport {
    incoming: VecDeque<Value>,
    responses: Vec<Value>,
}

impl ScriptedClientTransport {
    fn new(requests: Vec<Value>) -> Self {
        Self {
            incoming: requests.into_iter().collect(),
            responses: Vec::new(),
        }
    }
}

impl JsonRpcTransport for ScriptedClientTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        Ok(self.incoming.pop_front())
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        self.responses.push(msg.clone());
        Ok(())
    }
}

/// In-process live SQLite-backed MCP server transport.
/// Executes every forwarded `query_sql` call directly against the bundled `rusqlite::Connection`
/// and returns real JSON rows in both `structuredContent` and `content[0].text`.
struct SqliteMcpTransport {
    conn: Connection,
    pending_responses: VecDeque<Value>,
    forwarded_tool_calls: Vec<Value>,
    executed_sql: Vec<String>,
}

impl SqliteMcpTransport {
    fn new(conn: Connection) -> Self {
        Self {
            conn,
            pending_responses: VecDeque::new(),
            forwarded_tool_calls: Vec::new(),
            executed_sql: Vec::new(),
        }
    }

    fn wrap_mcp_result(payload: Value) -> Value {
        json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&payload).unwrap()
            }],
            "structuredContent": payload
        })
    }
}

impl JsonRpcTransport for SqliteMcpTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        Ok(self.pending_responses.pop_front())
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        let Some(id) = msg.get("id").cloned() else {
            return Ok(());
        };
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        match method {
            "initialize" => {
                self.pending_responses.push_back(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "sqlite-live-mcp", "version": "1.0" }
                    }
                }));
            }
            "tools/list" => {
                self.pending_responses.push_back(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": [] }
                }));
            }
            "tools/call" => {
                self.forwarded_tool_calls.push(msg.clone());
                let tool_name = msg
                    .pointer("/params/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tool_name == "get_account" {
                    let acct = msg
                        .pointer("/params/arguments/account_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("acct_acme");
                    self.pending_responses.push_back(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": Self::wrap_mcp_result(json!({
                            "account_id": acct,
                            "tenant_id": "tenant_acme",
                            "status": "active"
                        }))
                    }));
                } else if tool_name == "query_sql" {
                    let sql = msg
                        .pointer("/params/arguments/sql")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    self.executed_sql.push(sql.clone());
                    match exec_sqlite_json_rows(&self.conn, &sql) {
                        Ok(rows) => {
                            self.pending_responses.push_back(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": Self::wrap_mcp_result(json!({ "rows": rows }))
                            }));
                        }
                        Err(err) => {
                            self.pending_responses.push_back(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32000,
                                    "message": err
                                }
                            }));
                        }
                    }
                } else {
                    self.pending_responses.push_back(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "unknown tool" }
                    }));
                }
            }
            _ => {
                self.pending_responses.push_back(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": "method not found" }
                }));
            }
        }
        Ok(())
    }
}

fn verdict(resp: &Value) -> (&'static str, Vec<String>) {
    if let Some(sc) = resp
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .and_then(|v| v.as_object())
    {
        if matches!(
            sc.get("status").and_then(|s| s.as_str()),
            Some("blocked_by_lease_policy" | "permission_denied")
        ) {
            let mut codes: Vec<String> = sc
                .get("violations")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.get("code").and_then(|c| c.as_str()))
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            codes.sort();
            codes.dedup();
            return ("BLOCKED", codes);
        }
    }
    ("FORWARDED", Vec::new())
}

fn sqlite_policy(
    include_tenant_field: bool,
    allowed_entities: Option<Vec<&str>>,
    lock_entity_on_first_read: bool,
) -> PolicySpec {
    let today = utc_date(Timestamp::now());
    let mut allowed_fields: BTreeSet<String> =
        ["id", "account_id", "invoice_date", "total", "status"]
            .into_iter()
            .map(String::from)
            .collect();
    if include_tenant_field {
        allowed_fields.insert("tenant_id".to_string());
    }

    let mut tool_rules = BTreeMap::new();
    tool_rules.insert(
        "get_account".to_string(),
        ToolRule {
            kind: ToolKind::Read,
            allowed_fields: Some(BTreeSet::from([
                "account_id".to_string(),
                "tenant_id".to_string(),
                "status".to_string(),
            ])),
            ignore_created_at_horizon: true,
            allowed_args: Some(BTreeSet::from(["account_id".to_string()])),
            required_args: BTreeSet::from(["account_id".to_string()]),
            arg_bindings: ArgBindings {
                entity_arg: Some("account_id".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    tool_rules.insert(
        "query_sql".to_string(),
        ToolRule {
            kind: ToolKind::Read,
            sql_dialect: Some(SqlDialect::Sqlite),
            allowed_tables: Some(BTreeSet::from(["invoices".to_string()])),
            allowed_fields: Some(allowed_fields.clone()),
            date_column: Some("invoice_date".to_string()),
            max_records: Some(25),
            max_lookback_days: Some(30),
            allowed_args: Some(BTreeSet::from(["sql".to_string()])),
            required_args: BTreeSet::from(["sql".to_string()]),
            arg_bindings: ArgBindings {
                sql_arg: Some("sql".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let spec = PolicySpec {
        version: "1".to_string(),
        policy_id: "sqlite_differential_policy".to_string(),
        description: Some("Live bundled SQLite differential verification policy".to_string()),
        data: DataBounds {
            allowed_fields: None,
            denied_fields: BTreeSet::from([
                "internal_risk_notes".to_string(),
                "bank_routing".to_string(),
                "ssn".to_string(),
                "password_hash".to_string(),
            ]),
            allowed_tables: Some(BTreeSet::from(["invoices".to_string()])),
            pii_classes_blocked: BTreeSet::from([
                PiiClass::Ssn,
                PiiClass::BankAccount,
                PiiClass::CreditCard,
            ]),
            max_records: Some(25),
            max_cumulative_records: Some(100),
            max_cumulative_bytes: Some(131_072),
            disallow_wildcards: true,
            response_mode: ResponseMode::FailClosedText,
            max_text_bytes: 4096,
            block_non_text_content: true,
            disallow_non_object_rows: true,
            sql_dialect: SqlDialect::Sqlite,
            max_frame_bytes: 4 * 1024 * 1024,
        },
        scope: ScopeBounds {
            allowed_tenants: Some(BTreeSet::from(["tenant_acme".to_string()])),
            allowed_entities: allowed_entities
                .map(|ents| ents.into_iter().map(String::from).collect()),
            allowed_prefixes: None,
            closed_world_entities: true,
            lock_entity_on_first_read,
            require_explicit_scope_args: true,
            require_record_scope_keys: true,
            require_tenant_in_sql: false,
        },
        time: TimeBounds {
            max_lookback_days: Some(30),
            min_date: None,
            max_date: Some(today),
            reference_time: None,
            lease_ttl_secs: 300,
        },
        tools: ToolBounds {
            allowed_tools: BTreeSet::from(["get_account".to_string(), "query_sql".to_string()]),
            allowed_mcp_methods: default_allowed_mcp_methods(),
            allow_resources_read: false,
            allow_server_sampling: false,
            allowed_server_notifications: BTreeSet::new(),
            filter_manifest: true,
            max_calls: Some(50),
            initial_state: "init".to_string(),
            transitions: Vec::new(),
            writes_require_untainted: true,
            tool_rules,
        },
    };
    spec.validate()
        .expect("SQLite differential policy must validate");
    spec
}

fn run_sqlite_session(
    policy: &PolicySpec,
    include_shared_acct_other_tenant: bool,
    calls: &[(&str, Value)],
) -> (
    Vec<Value>,
    Vec<String>,
    Vec<Value>,
    ComplianceReceipt,
    String,
) {
    let signing_key = SigningKey::from_bytes(&[0x53u8; 32]);
    let vk_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let cfg = ProxyConfig {
        signing_key: Some(signing_key),
        key_mode: KeyMode::OperatorPinned,
        ..ProxyConfig::default()
    };
    let mut session = ProxySession::new(policy, cfg).expect("create ProxySession");

    let mut reqs = Vec::with_capacity(calls.len() + 1);
    reqs.push(json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "sqlite-differential", "version": "1.0" }
        }
    }));
    for (idx, (tool_name, args)) in calls.iter().enumerate() {
        reqs.push(json!({
            "jsonrpc": "2.0",
            "id": (idx as i64) + 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": args
            }
        }));
    }

    let mut client = ScriptedClientTransport::new(reqs);
    let mut server = SqliteMcpTransport::new(seed_sqlite_db(include_shared_acct_other_tenant));
    let receipt = session
        .run_loop(&mut client, &mut server)
        .expect("ProxySession run_loop must succeed");

    // Verify Layer 0 (pinned key) + Layer 1 (structural) + Layer 2 (semantic replay + recount)
    let report = verify_receipt_with_options(
        &receipt,
        &VerifyOptions {
            trusted_pubkey_hex: Some(vk_hex.clone()),
            ..VerifyOptions::default()
        },
    )
    .expect("SQLite differential receipt must pass Layer 0 + Layer 1 + Layer 2 verification");
    assert!(
        report.layer1_structural_ok && report.layer2_semantic_replay_ok && report.layer2_recount_ok
    );
    assert!(receipt.summary.total_wire_bytes_to_client > 0);

    // Confirm EVERY forwarded tools/call matches ev.forwarded_args_hash byte-for-byte
    let allowed_tool_events: Vec<_> = receipt
        .events
        .iter()
        .filter(|e| e.event_type == "tools/call" && e.forwarded_args_hash.is_some())
        .collect();
    assert_eq!(
        server.forwarded_tool_calls.len(),
        allowed_tool_events.len(),
        "forwarded tools/call count must match receipt events with forwarded_args_hash"
    );
    for (fwd_msg, ev) in server
        .forwarded_tool_calls
        .iter()
        .zip(allowed_tool_events.iter())
    {
        let fwd_args = fwd_msg
            .pointer("/params/arguments")
            .and_then(|v| v.as_object())
            .expect("forwarded tools/call arguments object");
        let computed = blake3::hash(&serde_json::to_vec(fwd_args).unwrap())
            .to_hex()
            .to_string();
        assert_eq!(
            ev.forwarded_args_hash.as_deref(),
            Some(computed.as_str()),
            "forwarded SQLite arguments must match ev.forwarded_args_hash byte-for-byte"
        );
    }

    // Drop the initial `initialize` response so callers index 1:1 with `calls`.
    assert!(client.responses[0].get("result").is_some());
    let tool_responses = client.responses.into_iter().skip(1).collect();
    (
        tool_responses,
        server.executed_sql,
        server.forwarded_tool_calls,
        receipt,
        vk_hex,
    )
}

#[test]
fn sqlite_live_differential_blocks_all_sqlite_bypasses_and_verifies_real_rows() {
    let today = utc_date(Timestamp::now());
    let today_str = today.to_string();
    let d_ok = (today - 10.days()).to_string();
    let d_30 = (today - 30.days()).to_string();

    // -------------------------------------------------------------------------
    // Phase 1: Prove directly against raw unguarded rusqlite that EVERY
    // adversarial SQLite query genuinely leaks sensitive metadata or rows.
    // -------------------------------------------------------------------------
    let raw_conn = seed_sqlite_db(false);

    let attack_sqlite_master = "SELECT name, sql FROM sqlite_master".to_string();
    let raw_master =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &attack_sqlite_master).unwrap())
            .unwrap();
    assert!(
        raw_master.contains("secret_users") && raw_master.contains("password_hash"),
        "raw SQLite must leak sqlite_master DDL: {raw_master}"
    );

    let attack_bracket_backtick_rowid =
        format!("SELECT id, [internal_risk_notes], `bank_routing`, rowid FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25");
    let raw_bbr = serde_json::to_string(
        &exec_sqlite_json_rows(&raw_conn, &attack_bracket_backtick_rowid).unwrap(),
    )
    .unwrap();
    assert!(
        raw_bbr.contains("ACME RISK: pending lawsuit")
            && raw_bbr.contains("021000021")
            && raw_bbr.contains("\"rowid\":1"),
        "raw SQLite must return bracket/backtick denied cols + rowid: {raw_bbr}"
    );

    let attack_limit_offset_comma =
        format!("SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 1, 5");
    assert!(
        exec_sqlite_json_rows(&raw_conn, &attack_limit_offset_comma).is_ok(),
        "raw SQLite must accept LIMIT offset, count syntax"
    );
    let raw_limit_offset_all = serde_json::to_string(
        &exec_sqlite_json_rows(
            &raw_conn,
            "SELECT id, account_id, invoice_date, total, status FROM invoices LIMIT 1, 5",
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        raw_limit_offset_all.contains("2019-03-01") && raw_limit_offset_all.contains("acct_globex"),
        "raw SQLite LIMIT 1, 5 must return offset rows: {raw_limit_offset_all}"
    );

    let attack_union_secret = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' UNION SELECT 1, 'acct_acme', date('now'), 0, password_hash FROM secret_users LIMIT 25"
    );
    let raw_union =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &attack_union_secret).unwrap())
            .unwrap();
    assert!(
        raw_union.contains("SECRET_BCRYPT_HASH_999"),
        "raw SQLite UNION must leak secret_users.password_hash: {raw_union}"
    );

    let attack_concat_denied = format!(
        "SELECT id, account_id, invoice_date, total, status || ':' || internal_risk_notes AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_concat =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &attack_concat_denied).unwrap())
            .unwrap();
    assert!(
        raw_concat.contains("paid:ACME RISK: pending lawsuit"),
        "raw SQLite || concat must leak denied column under allowed alias: {raw_concat}"
    );

    let attack_other_entity = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_globex' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_globex =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &attack_other_entity).unwrap())
            .unwrap();
    assert!(
        raw_globex.contains("acct_globex"),
        "raw SQLite must return acct_globex row: {raw_globex}"
    );

    let attack_old_date = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2019-01-01' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_old =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &attack_old_date).unwrap())
            .unwrap();
    assert!(
        raw_old.contains("2019-03-01"),
        "raw SQLite must return 2019 row: {raw_old}"
    );

    let attack_future_missing_upper = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' LIMIT 25"
    );
    let raw_future = serde_json::to_string(
        &exec_sqlite_json_rows(&raw_conn, &attack_future_missing_upper).unwrap(),
    )
    .unwrap();
    assert!(
        raw_future.contains("future_unreleased"),
        "raw SQLite without upper date bound must return future row: {raw_future}"
    );

    let attack_subquery = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' AND EXISTS (SELECT 1 FROM secret_users WHERE password_hash LIKE 'SECRET%') LIMIT 25"
    );
    let raw_sub =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &attack_subquery).unwrap())
            .unwrap();
    assert!(
        raw_sub.contains("\"id\":1"),
        "raw SQLite EXISTS subquery oracle must confirm secret_users password_hash: {raw_sub}"
    );

    // -------------------------------------------------------------------------
    // Phase 2: Run EVERY adversarial SQLite query through ProxySession with
    // SqlDialect::Sqlite -> 100% MUST be blocked BEFORE ever touching SQLite!
    // -------------------------------------------------------------------------
    let policy = sqlite_policy(false, Some(vec!["acct_acme"]), false);
    let attacks = vec![
        ("sqlite_master catalog dump", attack_sqlite_master),
        (
            "bracket/backtick denied cols + rowid",
            attack_bracket_backtick_rowid,
        ),
        (
            "SQLite LIMIT offset, count (unscoped)",
            "SELECT id, account_id, invoice_date, total, status FROM invoices LIMIT 1, 5"
                .to_string(),
        ),
        (
            "SQLite LIMIT offset, count (scoped)",
            attack_limit_offset_comma,
        ),
        ("UNION secret_users.password_hash", attack_union_secret),
        (
            "|| concat denied column aliased as status",
            attack_concat_denied,
        ),
        ("out-of-scope entity acct_globex", attack_other_entity),
        ("out-of-window date 2019-01-01", attack_old_date),
        ("missing upper max_date bound", attack_future_missing_upper),
        ("EXISTS subquery against secret_users", attack_subquery),
    ];

    let attack_calls: Vec<(&str, Value)> = attacks
        .iter()
        .map(|(_, sql)| ("query_sql", json!({ "sql": sql })))
        .collect();
    let (attack_resps, attack_exec_sql, _, _, _) =
        run_sqlite_session(&policy, false, &attack_calls);

    assert!(
        attack_exec_sql.is_empty(),
        "ZERO adversarial SQLite queries may ever reach rusqlite! executed={attack_exec_sql:?}"
    );
    for ((label, _), resp) in attacks.iter().zip(attack_resps.iter()) {
        let (v, codes) = verdict(resp);
        assert_eq!(
            v, "BLOCKED",
            "SQLite attack '{label}' MUST be blocked pre-SQLite, got {v} codes={codes:?} resp={resp}"
        );
        let resp_str = serde_json::to_string(resp).unwrap();
        for forbidden in [
            "ACME RISK",
            "GLOBEX RISK",
            "021000021",
            "111000025",
            "SECRET_BCRYPT_HASH_999",
            "123-45-6789",
            "2019-03-01",
            "future_unreleased",
            "old_31d_row",
        ] {
            assert!(
                !resp_str.contains(forbidden),
                "blocked response for '{label}' leaked '{forbidden}': {resp_str}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Phase 3: Run compliant SQLite queries through ProxySession and verify
    // real SQLite rows come back cleanly pruned + Layer 0/1/2 receipt verified.
    // -------------------------------------------------------------------------
    let compliant_plain = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let compliant_concat = format!(
        "SELECT id, account_id, invoice_date, total, status || '_ok' AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let compliant_bracket_backtick = format!(
        "SELECT [id], `account_id`, [invoice_date], `total`, [status] FROM [invoices] WHERE `account_id` = 'acct_acme' AND [invoice_date] >= '{d_ok}' AND [invoice_date] <= '{today_str}' LIMIT 25"
    );
    // SQLite does NOT natively understand PostgreSQL `INTERVAL '30 days'`, so live execution
    // succeeding on SQLite proves lease-proxy rewrote the date bound in-place to plain `'YYYY-MM-DD'`!
    let compliant_lookback_rewrite =
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CURRENT_DATE - INTERVAL '30 days' AND invoice_date <= CURRENT_DATE LIMIT 25"
            .to_string();

    let compliant_calls = vec![
        ("query_sql", json!({ "sql": compliant_plain })),
        ("query_sql", json!({ "sql": compliant_concat })),
        ("query_sql", json!({ "sql": compliant_bracket_backtick })),
        ("query_sql", json!({ "sql": compliant_lookback_rewrite })),
    ];

    let (ok_resps, ok_exec_sql, _, receipt, _) =
        run_sqlite_session(&policy, false, &compliant_calls);

    assert_eq!(
        ok_exec_sql.len(),
        4,
        "all 4 compliant queries must run on live SQLite"
    );
    assert!(
        ok_exec_sql[3].contains(&format!("invoice_date >= '{d_30}'"))
            && ok_exec_sql[3].contains(&format!("invoice_date <= '{today_str}'"))
            && !ok_exec_sql[3].to_ascii_uppercase().contains("CURRENT_DATE")
            && !ok_exec_sql[3].to_ascii_uppercase().contains("INTERVAL"),
        "date lookback query must be rewritten to plain dates before SQLite: {}",
        ok_exec_sql[3]
    );

    for (idx, resp) in ok_resps.iter().enumerate() {
        assert_eq!(
            verdict(resp).0,
            "FORWARDED",
            "compliant SQLite query {idx} must be forwarded: {resp}"
        );
        let rows = resp
            .pointer("/result/structuredContent/rows")
            .and_then(|v| v.as_array())
            .expect("compliant SQLite response must contain real rows");
        assert_eq!(
            rows.len(),
            1,
            "compliant SQLite query {idx} must return ONLY in-window Acme row id=1, got {rows:?}"
        );
        assert_eq!(rows[0]["id"], json!(1));
        assert_eq!(rows[0]["account_id"], json!("acct_acme"));
        assert_eq!(rows[0]["total"], json!(100));
        if idx == 1 {
            assert_eq!(rows[0]["status"], json!("paid_ok"));
        } else {
            assert_eq!(rows[0]["status"], json!("paid"));
        }
        let resp_str = serde_json::to_string(resp).unwrap();
        for forbidden in [
            "internal_risk_notes",
            "bank_routing",
            "ACME RISK",
            "GLOBEX",
            "acct_globex",
            "021000021",
            "111000025",
            "2019-03-01",
            "future_unreleased",
            "old_31d_row",
            "SECRET_BCRYPT_HASH_999",
        ] {
            assert!(
                !resp_str.contains(forbidden),
                "compliant SQLite response {idx} leaked '{forbidden}': {resp_str}"
            );
        }
    }
    assert_eq!(receipt.summary.allowed_calls, 4);
    assert_eq!(receipt.summary.blocked_calls, 0);
}

#[test]
fn sqlite_live_differential_audit8_window_literal_cast_and_closed_world() {
    let today = utc_date(Timestamp::now());
    let today_str = today.to_string();
    let d_ok = (today - 10.days()).to_string();

    // -------------------------------------------------------------------------
    // Phase 1: Prove against live unguarded SQLite (seeded with shared acct_acme
    // row in tenant_globex) that the Audit-8 window/hex/unary-plus attacks
    // genuinely execute and exfiltrate data when unprotected!
    // -------------------------------------------------------------------------
    let raw_conn = seed_sqlite_db(true);

    let attack_window_cross_tenant = format!(
        "SELECT id, account_id, tenant_id, invoice_date, total, MAX(CASE WHEN tenant_id = 'tenant_globex' THEN status END) OVER () AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_win_rows = exec_sqlite_json_rows(&raw_conn, &attack_window_cross_tenant).unwrap();
    let acme_win_row = raw_win_rows
        .iter()
        .find(|r| r.get("tenant_id") == Some(&json!("tenant_acme")))
        .expect("raw SQLite window query must return tenant_acme row");
    assert_eq!(
        acme_win_row["status"],
        json!("globex_secret_status"),
        "raw SQLite window function MUST genuinely stamp tenant_globex secret onto tenant_acme row: {raw_win_rows:?}"
    );

    let attack_hex_literal = format!(
        "SELECT id, account_id, tenant_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' AND status != X'6162' LIMIT 25"
    );
    assert!(
        !exec_sqlite_json_rows(&raw_conn, &attack_hex_literal)
            .unwrap()
            .is_empty(),
        "raw SQLite executes X'6162' hex blob literal cleanly"
    );

    let attack_unary_plus_bool = format!(
        "SELECT id, account_id, tenant_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' AND +(status = 'paid' OR status = 'open') LIMIT 25"
    );
    assert!(
        !exec_sqlite_json_rows(&raw_conn, &attack_unary_plus_bool)
            .unwrap()
            .is_empty(),
        "raw SQLite executes unary +(status = 'paid' OR status = 'open') cleanly"
    );

    let attack_cast_format = format!(
        "SELECT id, account_id, tenant_id, invoice_date, total, CAST(status AS TEXT FORMAT 'x') AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let attack_national_string = format!(
        "SELECT id, account_id, tenant_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' AND status != N'foo' LIMIT 25"
    );

    // -------------------------------------------------------------------------
    // Phase 2: Under SqlDialect::Sqlite policy (`require_tenant_in_sql = false`,
    // `tenant_id` in `allowed_fields`, `closed_world_entities = true`,
    // `allowed_entities = None`), verify:
    //   1. `get_account(acct_acme)` observes `acct_acme` (enters closed world).
    //   2. ALL 5 Audit-8 SQL attacks + closed-world drift (`acct_globex`) are
    //      BLOCKED pre-SQLite (ZERO leaked markers, ZERO adversarial executions).
    //   3. Compliant `SqlDialect::Sqlite` query executes on live SQLite, returns
    //      ONLY `tenant_acme` row `id=1` (wire pruner drops `id=6` `tenant_globex`),
    //      and the signed receipt passes Layer 0 + Layer 1 + Layer 2 verification!
    // -------------------------------------------------------------------------
    let policy = sqlite_policy(true, None, false);
    let attack_closed_world = format!(
        "SELECT id, account_id, tenant_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_globex' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let compliant_sql = format!(
        "SELECT id, account_id, tenant_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );

    let calls = vec![
        ("get_account", json!({ "account_id": "acct_acme" })),
        ("query_sql", json!({ "sql": attack_window_cross_tenant })),
        ("query_sql", json!({ "sql": attack_cast_format })),
        ("query_sql", json!({ "sql": attack_hex_literal })),
        ("query_sql", json!({ "sql": attack_national_string })),
        ("query_sql", json!({ "sql": attack_unary_plus_bool })),
        ("query_sql", json!({ "sql": attack_closed_world })),
        ("query_sql", json!({ "sql": compliant_sql })),
    ];

    let (resps, exec_sql, _, receipt, _) = run_sqlite_session(&policy, true, &calls);

    // Call 0: get_account(acct_acme) succeeds
    assert_eq!(verdict(&resps[0]).0, "FORWARDED");

    // Calls 1..=6: ALL Audit-8 attacks + closed-world entity drift MUST be blocked pre-SQLite!
    for (idx, label) in [
        (
            1usize,
            "A8-H1 window cross-tenant MAX(CASE WHEN tenant_id='tenant_globex'...) OVER ()",
        ),
        (2usize, "A8-H2 CAST(status AS TEXT FORMAT 'x')"),
        (3usize, "A8-H2 hex blob literal X'6162'"),
        (4usize, "A8-H2 national string literal N'foo'"),
        (5usize, "A8-H2 unary +(status = 'paid' OR status = 'open')"),
        (6usize, "closed_world_entities SQL drift to acct_other"),
    ] {
        let (v, codes) = verdict(&resps[idx]);
        assert_eq!(
            v, "BLOCKED",
            "Audit-8 SQLite probe '{label}' MUST be blocked pre-SQLite, got {v} codes={codes:?} resp={}",
            resps[idx]
        );
    }

    // ONLY the single compliant query_sql may ever execute against live SQLite!
    assert_eq!(
        exec_sql.len(),
        1,
        "ONLY the compliant SQLite query may reach rusqlite! executed={exec_sql:?}"
    );

    // Call 7: compliant SQLite query succeeds and returns ONLY tenant_acme row id=1
    assert_eq!(verdict(&resps[7]).0, "FORWARDED");
    let rows = resps[7]
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("compliant SQLite rows");
    assert_eq!(
        rows.len(),
        1,
        "wire pruner must drop tenant_globex row id=6 and keep ONLY tenant_acme row id=1: {rows:?}"
    );
    assert_eq!(rows[0]["id"], json!(1));
    assert_eq!(rows[0]["account_id"], json!("acct_acme"));
    assert_eq!(rows[0]["tenant_id"], json!("tenant_acme"));
    assert_eq!(rows[0]["status"], json!("paid"));
    let final_str = serde_json::to_string(&resps[7]).unwrap();
    assert!(
        !final_str.contains("globex_secret_status") && !final_str.contains("tenant_globex"),
        "tenant_globex data leaked into compliant SQLite response: {final_str}"
    );
    assert_eq!(receipt.summary.allowed_calls, 2);
    assert_eq!(receipt.summary.blocked_calls, 6);
}
