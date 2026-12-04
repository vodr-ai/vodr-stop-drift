use ed25519_dalek::SigningKey;
use jiff::{Timestamp, ToSpan};
use lease_proxy::lease::KeyMode;
use lease_proxy::policy::{
    default_allowed_mcp_methods, utc_date, AllowedJoin, ArgBindings, DataBounds, PiiClass,
    PolicySpec, ResponseMode, ScopeBounds, SqlDialect, SqlJoinType, TimeBounds, ToolBounds,
    ToolKind, ToolRule,
};
use lease_proxy::proxy::{ProxyConfig, ProxySession};
use lease_proxy::sql_ast::{evaluate_sql_ast, evaluate_sql_ast_with_joins, SqlCheckParams};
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
    inject_rogue_fields: Vec<(String, Value)>,
}

impl SqliteMcpTransport {
    fn new(conn: Connection) -> Self {
        Self {
            conn,
            pending_responses: VecDeque::new(),
            forwarded_tool_calls: Vec::new(),
            executed_sql: Vec::new(),
            inject_rogue_fields: Vec::new(),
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
                        Ok(mut rows) => {
                            if !self.inject_rogue_fields.is_empty() {
                                for row in &mut rows {
                                    if let Some(obj) = row.as_object_mut() {
                                        for (k, v) in &self.inject_rogue_fields {
                                            obj.insert(k.clone(), v.clone());
                                        }
                                    }
                                }
                            }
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
            allowed_joins: None,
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
            allowed_joins: Vec::new(),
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

#[test]
fn sqlite_live_differential_allowlisted_bounded_joins() {
    let today = utc_date(Timestamp::now());
    let today_str = today.to_string();
    let d_30 = today - 30.days();
    let d_ok = (today - 10.days()).to_string();
    let d_recent = (today - 2.days()).to_string();

    // Seed live bundled SQLite DB with `invoices`, `accounts` (including cross-tenant shadow row),
    // an orphan `acct_acme_orphan` invoice (for LEFT JOIN NULL proof), and unlisted `secret_users`.
    let conn = seed_sqlite_db(true);
    conn.execute_batch(
        r#"
        CREATE TABLE accounts (
            account_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            company_name TEXT NOT NULL,
            plan_tier TEXT NOT NULL,
            ssn_owner TEXT NOT NULL,
            internal_margin_note TEXT NOT NULL
        );
        INSERT INTO accounts (account_id, tenant_id, company_name, plan_tier, ssn_owner, internal_margin_note) VALUES
            ('acct_acme',   'tenant_acme',   'Acme Robotics',      'enterprise', '123-45-6789', 'ACME SECRET MARGIN 92%'),
            ('acct_acme',   'tenant_globex', 'GLOBEX SHADOW ACME', 'shadow',     '555-66-7777', 'GLOBEX SHADOW MARGIN'),
            ('acct_globex', 'tenant_globex', 'Globex Evil Corp',   'shadow',     '999-88-7777', 'GLOBEX SECRET MARGIN');
        "#,
    )
    .expect("create and seed SQLite accounts table");
    conn.execute(
        "INSERT INTO invoices (id, account_id, tenant_id, invoice_date, total, status, internal_risk_notes, bank_routing, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            7i64,
            "acct_acme_orphan",
            "tenant_acme",
            d_recent.as_str(),
            175i64,
            "pending",
            "ORPHAN RISK",
            "021000021",
            format!("{d_recent}T12:00:00Z"),
        ],
    )
    .expect("insert orphan acme invoice");

    // -------------------------------------------------------------------------
    // Phase 1: Prove against live unguarded bundled SQLite that EVERY adversarial
    // JOIN probe genuinely executes and leaks cross-entity / cross-tenant / denied data!
    // -------------------------------------------------------------------------
    let atk_undeclared_secret = format!(
        "SELECT i.id, s.password_hash FROM invoices AS i INNER JOIN secret_users AS s ON i.id = s.id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_secret =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_undeclared_secret).unwrap())
            .unwrap();
    assert!(
        raw_secret.contains("SECRET_BCRYPT_HASH_999"),
        "raw SQLite undeclared join leak: {raw_secret}"
    );

    let atk_cross_join = format!(
        "SELECT i.id, a.company_name FROM invoices AS i CROSS JOIN accounts AS a WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_cross =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_cross_join).unwrap()).unwrap();
    assert!(
        raw_cross.contains("Globex Evil Corp"),
        "raw SQLite CROSS JOIN leak: {raw_cross}"
    );

    let atk_right_join =
        "SELECT i.id, a.company_name FROM invoices AS i RIGHT JOIN accounts AS a ON i.account_id = a.account_id LIMIT 25"
            .to_string();
    let raw_right =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_right_join).unwrap()).unwrap();
    assert!(
        raw_right.contains("Globex Evil Corp"),
        "raw SQLite RIGHT JOIN leak: {raw_right}"
    );

    let atk_full_join =
        "SELECT i.id, a.company_name FROM invoices AS i FULL OUTER JOIN accounts AS a ON i.account_id = a.account_id LIMIT 25"
            .to_string();
    let raw_full =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_full_join).unwrap()).unwrap();
    assert!(
        raw_full.contains("Globex Evil Corp"),
        "raw SQLite FULL OUTER JOIN leak: {raw_full}"
    );

    let atk_natural_join = format!(
        "SELECT invoices.id, accounts.company_name FROM invoices NATURAL JOIN accounts WHERE invoices.account_id = 'acct_acme' AND invoices.tenant_id = 'tenant_acme' AND invoices.invoice_date >= '{d_ok}' AND invoices.invoice_date <= '{today_str}' LIMIT 25"
    );
    assert!(!exec_sqlite_json_rows(&conn, &atk_natural_join)
        .unwrap()
        .is_empty());

    let atk_using_join = format!(
        "SELECT invoices.id, accounts.company_name FROM invoices INNER JOIN accounts USING (account_id) WHERE invoices.account_id = 'acct_acme' AND invoices.tenant_id = 'tenant_acme' AND invoices.invoice_date >= '{d_ok}' AND invoices.invoice_date <= '{today_str}' LIMIT 25"
    );
    assert!(!exec_sqlite_json_rows(&conn, &atk_using_join)
        .unwrap()
        .is_empty());

    let atk_on_or_1eq1 = format!(
        "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id OR 1 = 1 WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_or =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_on_or_1eq1).unwrap()).unwrap();
    assert!(
        raw_or.contains("Globex Evil Corp"),
        "raw SQLite ON OR 1=1 leak: {raw_or}"
    );

    let atk_inverted_left = format!(
        "SELECT a.company_name, i.id FROM accounts AS a LEFT JOIN invoices AS i ON a.account_id = i.account_id AND a.tenant_id = i.tenant_id WHERE a.account_id = 'acct_acme' AND a.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    assert!(!exec_sqlite_json_rows(&conn, &atk_inverted_left)
        .unwrap()
        .is_empty());

    let atk_denied_col = format!(
        "SELECT [i].[id], `a`.`ssn_owner` FROM [invoices] AS [i] INNER JOIN `accounts` AS `a` ON [i].[account_id] = `a`.`account_id` AND [i].[tenant_id] = `a`.`tenant_id` WHERE [i].[account_id] = 'acct_acme' AND [i].[tenant_id] = 'tenant_acme' AND [i].[invoice_date] >= '{d_ok}' AND [i].[invoice_date] <= '{today_str}' LIMIT 25"
    );
    let raw_denied =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_denied_col).unwrap()).unwrap();
    assert!(
        raw_denied.contains("123-45-6789"),
        "raw SQLite bracket/backtick denied col leak: {raw_denied}"
    );

    let atk_cross_tenant = format!(
        "SELECT i.id, i.account_id, i.tenant_id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_xt =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_cross_tenant).unwrap()).unwrap();
    assert!(
        raw_xt.contains("GLOBEX SHADOW ACME"),
        "raw SQLite cross-tenant join MUST genuinely leak tenant_globex company_name onto tenant_acme row: {raw_xt}"
    );

    let atk_subquery_join = format!(
        "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN (SELECT account_id, tenant_id, ssn_owner AS company_name FROM accounts) AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_sub =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_subquery_join).unwrap()).unwrap();
    assert!(
        raw_sub.contains("123-45-6789"),
        "raw SQLite subquery join leak: {raw_sub}"
    );

    let atk_alias_shadow_swap = format!(
        "SELECT accounts.id, invoices.company_name FROM invoices AS accounts INNER JOIN accounts AS invoices ON accounts.account_id = invoices.account_id AND accounts.tenant_id = invoices.tenant_id WHERE accounts.account_id = 'acct_acme' AND accounts.tenant_id = 'tenant_acme' AND accounts.invoice_date >= '{d_ok}' AND accounts.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_swap =
        serde_json::to_string(&exec_sqlite_json_rows(&conn, &atk_alias_shadow_swap).unwrap())
            .unwrap();
    assert!(
        raw_swap.contains("Acme Robotics"),
        "raw SQLite alias shadow swap executes: {raw_swap}"
    );

    // -------------------------------------------------------------------------
    // Phase 2: Verify evaluate_sql_ast_with_joins (SqlDialect::Sqlite) blocks 100%
    // -------------------------------------------------------------------------
    let allowed_joins = vec![AllowedJoin {
        left_table: "invoices".into(),
        left_column: "account_id".into(),
        right_table: "accounts".into(),
        right_column: "account_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
    }];
    let allowed_tables: BTreeSet<String> = ["invoices", "accounts"]
        .into_iter()
        .map(String::from)
        .collect();
    let allowed_fields: BTreeSet<String> = [
        "id",
        "account_id",
        "tenant_id",
        "invoices.invoice_date",
        "total",
        "status",
        "accounts.company_name",
        "accounts.plan_tier",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let denied_fields: BTreeSet<String> = [
        "ssn_owner",
        "accounts.internal_margin_note",
        "internal_risk_notes",
        "bank_routing",
        "password_hash",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let entities: BTreeSet<String> = ["acct_acme", "acct_acme_orphan"]
        .into_iter()
        .map(String::from)
        .collect();
    let tenants: BTreeSet<String> = ["tenant_acme"].into_iter().map(String::from).collect();

    let params = SqlCheckParams {
        sql_arg_name: "sql",
        sql_dialect: SqlDialect::Sqlite,
        date_column: Some("invoices.invoice_date"),
        disallow_wildcards: true,
        allowed_fields: Some(&allowed_fields),
        denied_fields: &denied_fields,
        allowed_tables: Some(&allowed_tables),
        allowed_entities: Some(&entities),
        allowed_tenants: Some(&tenants),
        require_tenant_in_sql: true,
        earliest_allowed: Some(d_30),
        latest_allowed: Some(today),
        reference_date: today,
        max_records: Some(25),
        remaining_cumulative_records: Some(25),
    };

    let atk_alias_same = format!(
        "SELECT invoices.id FROM invoices INNER JOIN accounts AS invoices ON invoices.account_id = invoices.account_id AND invoices.tenant_id = invoices.tenant_id WHERE invoices.account_id = 'acct_acme' AND invoices.tenant_id = 'tenant_acme' AND invoices.invoice_date >= '{d_ok}' AND invoices.invoice_date <= '{today_str}' LIMIT 25"
    );

    for (label, bad_sql, expected_code) in [
        (
            "undeclared table secret_users",
            &atk_undeclared_secret,
            "sql_table_not_allowed",
        ),
        ("CROSS JOIN", &atk_cross_join, "sql_join_type_blocked"),
        ("RIGHT JOIN", &atk_right_join, "sql_join_type_blocked"),
        ("FULL OUTER JOIN", &atk_full_join, "sql_join_type_blocked"),
        ("NATURAL JOIN", &atk_natural_join, "sql_join_type_blocked"),
        (
            "USING (account_id)",
            &atk_using_join,
            "sql_join_type_blocked",
        ),
        ("ON ... OR 1=1", &atk_on_or_1eq1, "sql_join_on_blocked"),
        (
            "inverted LEFT JOIN",
            &atk_inverted_left,
            "sql_join_not_allowed",
        ),
        (
            "bracket/backtick denied joined col",
            &atk_denied_col,
            "sql_denied_column",
        ),
        (
            "cross-tenant join leak",
            &atk_cross_tenant,
            "sql_join_scope_blocked",
        ),
        (
            "subquery in JOIN",
            &atk_subquery_join,
            "sql_derived_table_blocked",
        ),
        (
            "alias shadowing accounts AS invoices",
            &atk_alias_same,
            "sql_join_alias_collision",
        ),
        (
            "alias shadow swap",
            &atk_alias_shadow_swap,
            "sql_join_alias_collision",
        ),
    ] {
        let out = evaluate_sql_ast_with_joins(bad_sql, &params, &allowed_joins);
        assert!(
            out.violations.iter().any(|v| v.code == expected_code),
            "[SQLITE-JOIN] probe '{label}' expected '{expected_code}', got: {:?}",
            out.violations
        );
        assert!(
            out.canonical_sql.is_none(),
            "[SQLITE-JOIN] probe '{label}' must never emit canonical_sql"
        );
    }

    // -------------------------------------------------------------------------
    // Phase 3: Execute proxy-verified canonical JOIN SQL live against bundled SQLite!
    // -------------------------------------------------------------------------
    // 3a. Bracket/backtick INNER JOIN + PostgreSQL-style CURRENT_DATE - INTERVAL rewritten to plain ISO dates
    let ok_inner_sql = "SELECT [i].[id], `i`.`account_id`, [i].[tenant_id], [i].[invoice_date], [i].[total], `a`.`company_name`, `a`.`plan_tier` FROM [invoices] AS [i] INNER JOIN `accounts` AS `a` ON [i].[account_id] = `a`.`account_id` AND [i].[tenant_id] = `a`.`tenant_id` WHERE [i].[account_id] = 'acct_acme' AND [i].[tenant_id] = 'tenant_acme' AND [i].[invoice_date] >= CURRENT_DATE - INTERVAL '30 days' AND [i].[invoice_date] <= CURRENT_DATE LIMIT 25";
    assert!(evaluate_sql_ast(ok_inner_sql, &params)
        .violations
        .iter()
        .any(|v| v.code == "sql_join_blocked"));

    let inner_out = evaluate_sql_ast_with_joins(ok_inner_sql, &params, &allowed_joins);
    assert!(
        inner_out.violations.is_empty(),
        "{:?}",
        inner_out.violations
    );
    let inner_canon = inner_out
        .canonical_sql
        .expect("SQLite INNER JOIN canonical_sql");
    assert!(
        inner_canon.contains("[invoices] AS [i]")
            && inner_canon.contains("`accounts` AS `a`")
            && !inner_canon.to_ascii_uppercase().contains("INTERVAL"),
        "canonical SQLite quoted-identifier INNER JOIN must preserve quotes & normalize plain dates: {inner_canon}"
    );
    let inner_rows =
        exec_sqlite_json_rows(&conn, &inner_canon).expect("execute INNER JOIN on live SQLite");
    assert_eq!(
        inner_rows.len(),
        1,
        "expected only tenant_acme id=1: {inner_rows:?}"
    );
    assert_eq!(inner_rows[0]["id"], json!(1));
    assert_eq!(inner_rows[0]["account_id"], json!("acct_acme"));
    assert_eq!(inner_rows[0]["tenant_id"], json!("tenant_acme"));
    assert_eq!(inner_rows[0]["company_name"], json!("Acme Robotics"));
    assert_eq!(inner_rows[0]["plan_tier"], json!("enterprise"));

    // 3a-ii. Unquoted INNER JOIN still canonicalizes aliases to bare table names
    let ok_unquoted_sql = format!(
        "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let unq_out = evaluate_sql_ast_with_joins(&ok_unquoted_sql, &params, &allowed_joins);
    assert!(unq_out.violations.is_empty(), "{:?}", unq_out.violations);
    assert!(
        unq_out
            .canonical_sql
            .as_deref()
            .unwrap()
            .contains("FROM invoices JOIN accounts"),
        "unquoted INNER JOIN must canonicalize aliases: {:?}",
        unq_out.canonical_sql
    );

    // 3b. Symmetric INNER JOIN (`accounts INNER JOIN invoices`) on live SQLite (with qualified date_column)
    let mut params_qual_date = params.clone();
    params_qual_date.date_column = Some("invoices.invoice_date");
    let ok_rev_sql = format!(
        "SELECT a.company_name, i.id, i.total FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id AND a.tenant_id = i.tenant_id WHERE a.account_id = 'acct_acme' AND a.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let rev_out = evaluate_sql_ast_with_joins(&ok_rev_sql, &params_qual_date, &allowed_joins);
    assert!(rev_out.violations.is_empty(), "{:?}", rev_out.violations);
    let rev_rows = exec_sqlite_json_rows(&conn, rev_out.canonical_sql.as_deref().unwrap())
        .expect("execute symmetric INNER JOIN on live SQLite");
    assert_eq!(rev_rows.len(), 1);
    assert_eq!(rev_rows[0]["company_name"], json!("Acme Robotics"));

    // 3c. Tenant-bound LEFT JOIN on live SQLite (matched id=1 + unmatched NULL id=7, ZERO tenant_globex!)
    let ok_left_sql = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.total, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id IN ('acct_acme', 'acct_acme_orphan') AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' ORDER BY i.id LIMIT 25"
    );
    let left_out = evaluate_sql_ast_with_joins(&ok_left_sql, &params, &allowed_joins);
    assert!(left_out.violations.is_empty(), "{:?}", left_out.violations);
    let left_rows = exec_sqlite_json_rows(&conn, left_out.canonical_sql.as_deref().unwrap())
        .expect("execute LEFT JOIN on live SQLite");
    assert_eq!(
        left_rows.len(),
        2,
        "expected matched id=1 and unmatched LEFT JOIN id=7 (zero tenant_globex): {left_rows:?}"
    );
    assert_eq!(left_rows[0]["id"], json!(1));
    assert_eq!(left_rows[0]["company_name"], json!("Acme Robotics"));
    assert_eq!(left_rows[1]["id"], json!(7));
    assert_eq!(left_rows[1]["company_name"], Value::Null);
    let left_str = serde_json::to_string(&left_rows).unwrap();
    for forbidden in [
        "GLOBEX",
        "tenant_globex",
        "123-45-6789",
        "555-66-7777",
        "999-88-7777",
    ] {
        assert!(
            !left_str.contains(forbidden),
            "SQLite LEFT JOIN leaked '{forbidden}': {left_str}"
        );
    }
}

fn seed_sqlite_join_e2e_db() -> Connection {
    let today = utc_date(Timestamp::now());
    let d_4 = (today - 4.days()).to_string();
    let d_2 = (today - 2.days()).to_string();
    let d_3 = (today - 3.days()).to_string();
    let d_1 = (today - 1.days()).to_string();

    let conn = Connection::open_in_memory().expect("open SQLite join E2E db");
    conn.execute_batch(&format!(
        r#"
        CREATE TABLE plans (
            id INTEGER NOT NULL,
            account_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            plan_name TEXT NOT NULL
        );
        INSERT INTO plans VALUES
            (100, 'acct_acme', 'tenant_acme',   'Enterprise Plus'),
            (100, 'acct_acme', 'tenant_globex', 'GLOBEX SHADOW PLAN');

        CREATE TABLE accounts (
            account_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            plan_id INTEGER NOT NULL,
            company_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            ssn_owner TEXT NOT NULL,
            internal_margin_note TEXT NOT NULL
        );
        INSERT INTO accounts VALUES
            ('acct_acme', 'tenant_acme',   100, 'Acme Robotics',      '{d_1}', '123-45-6789', 'ACME SECRET MARGIN 92%'),
            ('acct_acme', 'tenant_globex', 100, 'GLOBEX SHADOW ACME', '{d_1}', '555-66-7777', 'GLOBEX SECRET MARGIN');

        CREATE TABLE invoices (
            id INTEGER NOT NULL,
            parent_id INTEGER,
            account_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            plan_id INTEGER NOT NULL,
            invoice_date TEXT NOT NULL,
            total INTEGER NOT NULL,
            status TEXT NOT NULL
        );
        INSERT INTO invoices VALUES
            (10, NULL, 'acct_acme',        'tenant_acme',   100, '{d_4}',      250,  'paid'),
            (11, 10,   'acct_acme',        'tenant_acme',   100, '{d_2}',      300,  'child_recent'),
            (12, NULL, 'acct_acme',        'tenant_globex', 100, '{d_3}',      999,  'globex_shared_id'),
            (13, 10,   'acct_acme',        'tenant_acme',   100, '2019-02-01', 8888, 'legacy_2019_secret'),
            (14, NULL, 'acct_acme_orphan', 'tenant_acme',   100, '{d_1}',      175,  'orphan_open');
        "#
    ))
    .expect("seed SQLite join E2E tables");
    conn
}

fn run_sqlite_session_with_conn(
    policy: &PolicySpec,
    conn: Connection,
    calls: &[(&str, Value)],
    inject_rogue_fields: Vec<(String, Value)>,
) -> (Vec<Value>, Vec<String>, ComplianceReceipt) {
    let signing_key = SigningKey::from_bytes(&[0x54u8; 32]);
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
            "clientInfo": { "name": "sqlite-join-e2e", "version": "1.0" }
        }
    }));
    for (idx, (tool_name, args)) in calls.iter().enumerate() {
        reqs.push(json!({
            "jsonrpc": "2.0",
            "id": (idx as i64) + 1,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args }
        }));
    }

    let mut client = ScriptedClientTransport::new(reqs);
    let mut server = SqliteMcpTransport::new(conn);
    server.inject_rogue_fields = inject_rogue_fields;
    let receipt = session
        .run_loop(&mut client, &mut server)
        .expect("SQLite join ProxySession run_loop");

    let report = verify_receipt_with_options(
        &receipt,
        &VerifyOptions {
            trusted_pubkey_hex: Some(vk_hex),
            ..VerifyOptions::default()
        },
    )
    .expect("Layer 0+1+2 receipt verification for SQLite JOIN session");
    assert!(
        report.layer1_structural_ok && report.layer2_semantic_replay_ok && report.layer2_recount_ok
    );

    let allowed_events: Vec<_> = receipt
        .events
        .iter()
        .filter(|e| e.event_type == "tools/call" && e.forwarded_args_hash.is_some())
        .collect();
    assert_eq!(server.forwarded_tool_calls.len(), allowed_events.len());
    for (fwd, ev) in server
        .forwarded_tool_calls
        .iter()
        .zip(allowed_events.iter())
    {
        let fwd_args = fwd
            .pointer("/params/arguments")
            .and_then(|v| v.as_object())
            .unwrap();
        let digest = blake3::hash(&serde_json::to_vec(fwd_args).unwrap())
            .to_hex()
            .to_string();
        assert_eq!(ev.forwarded_args_hash.as_deref(), Some(digest.as_str()));
    }

    let tool_responses = client.responses.into_iter().skip(1).collect();
    (tool_responses, server.executed_sql, receipt)
}

#[test]
fn sqlite_live_differential_end_to_end_proxy_joins_and_audit_fixes() {
    let today = utc_date(Timestamp::now());
    let today_str = today.to_string();
    let d_ok = (today - 10.days()).to_string();

    // Phase 1: Prove raw unguarded SQLite leaks on every adversarial vector!
    let raw_conn = seed_sqlite_join_e2e_db();
    let atk_xtenant_soft = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_xt =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &atk_xtenant_soft).unwrap())
            .unwrap();
    assert!(
        raw_xt.contains("GLOBEX SHADOW ACME"),
        "raw SQLite cross-tenant leak: {raw_xt}"
    );

    let atk_tenant_launder = format!(
        "SELECT i.id, i.account_id, a.tenant_id, i.invoice_date, i.status, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND a.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_launder =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &atk_tenant_launder).unwrap())
            .unwrap();
    assert!(
        raw_launder.contains("globex_shared_id"),
        "raw SQLite a.tenant_id laundering leak: {raw_launder}"
    );

    let atk_date_shadow = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.total, i.status, a.created_at FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND a.created_at >= '{d_ok}' AND a.created_at <= '{today_str}' LIMIT 25"
    );
    let raw_shadow =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &atk_date_shadow).unwrap())
            .unwrap();
    assert!(
        raw_shadow.contains("legacy_2019_secret"),
        "raw SQLite a.created_at shadowing leak: {raw_shadow}"
    );

    let atk_self_2019 = format!(
        "SELECT e.id, e.account_id, e.tenant_id, e.invoice_date, m.total, m.status FROM invoices AS e INNER JOIN invoices AS m ON e.id = m.parent_id AND e.account_id = m.account_id AND e.tenant_id = m.tenant_id WHERE e.account_id = 'acct_acme' AND e.tenant_id = 'tenant_acme' AND e.invoice_date >= '{d_ok}' AND e.invoice_date <= '{today_str}' LIMIT 25"
    );
    let raw_self =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &atk_self_2019).unwrap()).unwrap();
    assert!(
        raw_self.contains("legacy_2019_secret"),
        "raw SQLite self-join 2019 leak: {raw_self}"
    );

    // Phase 2: Real end-to-end ProxySession with require_tenant_in_sql = false, table-qualified
    // allowed_fields & denied_fields, non-scope FK joins, 3-table chains, quoted mixed-case self-joins!
    let e2e_policy_toml = format!(
        r#"
version = "1"
policy_id = "sqlite_e2e_hardened_joins"

[data]
sql_dialect = "sqlite"
allowed_tables = ["invoices", "accounts", "plans"]
allowed_fields = [
    "invoices.id",
    "invoices.account_id",
    "invoices.tenant_id",
    "invoices.invoice_date",
    "invoices.total",
    "invoices.status",
    "accounts.company_name",
    "plans.plan_name",
]
denied_fields = ["ssn_owner", "accounts.internal_margin_note"]
max_records = 25

[[data.allowed_joins]]
left_table = "invoices"
left_column = "account_id"
right_table = "accounts"
right_column = "account_id"
join_types = ["inner", "left"]

[[data.allowed_joins]]
left_table = "invoices"
left_column = "plan_id"
right_table = "plans"
right_column = "id"
join_types = ["inner"]

[[data.allowed_joins]]
left_table = "accounts"
left_column = "plan_id"
right_table = "plans"
right_column = "id"
join_types = ["inner"]

[[data.allowed_joins]]
left_table = "invoices"
left_column = "id"
right_table = "invoices"
right_column = "parent_id"
join_types = ["inner"]

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme", "acct_acme_orphan"]
require_tenant_in_sql = false

[time]
max_lookback_days = 30
max_date = "{today_str}"

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
sql_dialect = "sqlite"
date_column = "invoices.invoice_date"
max_records = 25
"#
    );
    let e2e_policy =
        PolicySpec::from_toml_str(&e2e_policy_toml).expect("SQLite E2E join policy validates");

    let atk_unqual_date = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND invoice_date >= '{d_ok}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let ok_inner = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, i.total, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' ORDER BY i.id LIMIT 25"
    );
    let ok_left = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id IN ('acct_acme', 'acct_acme_orphan') AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' ORDER BY i.id LIMIT 25"
    );
    let ok_fk = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, p.plan_name FROM invoices AS i INNER JOIN plans AS p ON i.plan_id = p.id AND i.account_id = p.account_id AND i.tenant_id = p.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' ORDER BY i.id LIMIT 25"
    );
    let ok_3table = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, a.company_name, p.plan_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id INNER JOIN plans AS p ON a.plan_id = p.id AND a.account_id = p.account_id AND a.tenant_id = p.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' ORDER BY i.id LIMIT 25"
    );
    let ok_quoted_self = format!(
        r#"SELECT "E".id, "E".account_id, "E".tenant_id, "E".invoice_date, "M".total, "M".status FROM invoices AS "E" INNER JOIN invoices AS "M" ON "E".id = "M".parent_id AND "E".account_id = "M".account_id AND "E".tenant_id = "M".tenant_id WHERE "E".account_id = 'acct_acme' AND "E".tenant_id = 'tenant_acme' AND "E".invoice_date >= '{d_ok}' AND "E".invoice_date <= '{today_str}' AND "M".invoice_date >= '{d_ok}' AND "M".invoice_date <= '{today_str}' LIMIT 25"#
    );

    let (resps, executed, receipt) = run_sqlite_session_with_conn(
        &e2e_policy,
        seed_sqlite_join_e2e_db(),
        &[
            ("query_sql", json!({ "sql": atk_xtenant_soft })),
            ("query_sql", json!({ "sql": atk_tenant_launder })),
            ("query_sql", json!({ "sql": atk_self_2019 })),
            ("query_sql", json!({ "sql": atk_unqual_date })),
            ("query_sql", json!({ "sql": ok_inner })),
            ("query_sql", json!({ "sql": ok_left })),
            ("query_sql", json!({ "sql": ok_fk })),
            ("query_sql", json!({ "sql": ok_3table })),
            ("query_sql", json!({ "sql": ok_quoted_self })),
        ],
        vec![
            (
                "internal_margin_note".to_string(),
                json!("ACME SECRET MARGIN 92%"),
            ),
            ("unlisted_secret".to_string(), json!("DROP ME")),
        ],
    );

    assert_eq!(verdict(&resps[0]).0, "BLOCKED");
    assert!(verdict(&resps[0])
        .1
        .contains(&"sql_join_scope_blocked".to_string()));
    assert_eq!(verdict(&resps[1]).0, "BLOCKED");
    assert!(verdict(&resps[1])
        .1
        .contains(&"sql_join_scope_blocked".to_string()));
    assert_eq!(verdict(&resps[2]).0, "BLOCKED");
    assert!(verdict(&resps[2])
        .1
        .contains(&"sql_missing_date_horizon".to_string()));
    assert_eq!(verdict(&resps[3]).0, "BLOCKED");
    assert!(verdict(&resps[3])
        .1
        .contains(&"sql_missing_date_horizon".to_string()));

    assert_eq!(executed.len(), 5);
    assert_eq!(receipt.summary.blocked_calls, 4);
    assert_eq!(receipt.summary.allowed_calls, 5);

    let inner_rows = resps[4]
        .pointer("/result/structuredContent/rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(inner_rows.len(), 2);
    assert_eq!(inner_rows[0]["company_name"], json!("Acme Robotics"));
    assert!(
        inner_rows[0].get("internal_margin_note").is_none(),
        "table-qualified denied_fields MUST strip internal_margin_note from live SQLite ProxySession row: {:?}",
        inner_rows[0]
    );
    assert!(inner_rows[0].get("unlisted_secret").is_none());

    let left_rows = resps[5]
        .pointer("/result/structuredContent/rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(left_rows.len(), 3);
    assert_eq!(left_rows[2]["id"], json!(14));
    assert_eq!(left_rows[2]["company_name"], Value::Null);

    let fk_rows = resps[6]
        .pointer("/result/structuredContent/rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(fk_rows.len(), 2);
    assert_eq!(fk_rows[0]["plan_name"], json!("Enterprise Plus"));

    let chain_rows = resps[7]
        .pointer("/result/structuredContent/rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(chain_rows.len(), 2);
    assert_eq!(chain_rows[0]["company_name"], json!("Acme Robotics"));
    assert_eq!(chain_rows[0]["plan_name"], json!("Enterprise Plus"));

    let self_rows = resps[8]
        .pointer("/result/structuredContent/rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(self_rows.len(), 1);
    assert_eq!(self_rows[0]["status"], json!("child_recent"));
    assert!(
        executed[4].contains(r#""E".id"#) && executed[4].contains(r#""M".parent_id"#),
        "quoted mixed-case aliases must execute verbatim on SQLite: {}",
        executed[4]
    );

    // Phase 3: Joined-table date shadowing (`a.created_at`) blocked under date_column = None
    let no_dc_policy_toml = format!(
        r#"
version = "1"
policy_id = "sqlite_e2e_no_dc"

[data]
sql_dialect = "sqlite"
allowed_tables = ["invoices", "accounts"]
allowed_fields = [
    "invoices.id",
    "invoices.account_id",
    "invoices.tenant_id",
    "invoices.invoice_date",
    "invoices.total",
    "invoices.status",
    "accounts.company_name",
    "accounts.created_at",
]
denied_fields = ["ssn_owner", "accounts.internal_margin_note"]
max_records = 25

[[data.allowed_joins]]
left_table = "invoices"
left_column = "account_id"
right_table = "accounts"
right_column = "account_id"
join_types = ["inner"]

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]

[time]
max_lookback_days = 30
max_date = "{today_str}"

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
sql_dialect = "sqlite"
max_records = 25
"#
    );
    let no_dc_policy = PolicySpec::from_toml_str(&no_dc_policy_toml).unwrap();
    let atk_project_unbounded_created_at = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.total, a.created_at FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    // Round-2 [P0-A]: Symmetric INNER JOIN driving-table flip leaks 2019 row id=13 on raw unguarded SQLite!
    let atk_symmetric_flip = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.total, i.status, a.company_name FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id AND a.tenant_id = i.tenant_id WHERE a.account_id = 'acct_acme' AND a.tenant_id = 'tenant_acme' AND a.created_at >= '{d_ok}' AND a.created_at <= '{today_str}' LIMIT 25"
    );
    let raw_flip =
        serde_json::to_string(&exec_sqlite_json_rows(&raw_conn, &atk_symmetric_flip).unwrap())
            .unwrap();
    assert!(
        raw_flip.contains("legacy_2019_secret") && raw_flip.contains("8888"),
        "raw SQLite symmetric INNER JOIN flip MUST leak 2019 row id=13: {raw_flip}"
    );
    let atk_alias_unbounded_created_at = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.total, a.created_at AS company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    assert!(
        !exec_sqlite_json_rows(&raw_conn, &atk_alias_unbounded_created_at)
            .unwrap()
            .is_empty(),
        "raw SQLite aliased a.created_at AS company_name executes"
    );
    let ok_both_tables_bounded = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.total, i.status, a.company_name FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id AND a.tenant_id = i.tenant_id WHERE a.account_id = 'acct_acme' AND a.tenant_id = 'tenant_acme' AND a.created_at >= '{d_ok}' AND a.created_at <= '{today_str}' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' ORDER BY i.id LIMIT 25"
    );
    let (dc_resps, dc_exec, _) = run_sqlite_session_with_conn(
        &no_dc_policy,
        seed_sqlite_join_e2e_db(),
        &[
            ("query_sql", json!({ "sql": atk_date_shadow })),
            (
                "query_sql",
                json!({ "sql": atk_project_unbounded_created_at }),
            ),
            ("query_sql", json!({ "sql": atk_symmetric_flip })),
            (
                "query_sql",
                json!({ "sql": atk_alias_unbounded_created_at }),
            ),
            ("query_sql", json!({ "sql": ok_both_tables_bounded })),
        ],
        Vec::new(),
    );
    assert_eq!(
        dc_exec.len(),
        1,
        "ONLY the query bounding ALL joined tables may execute on SQLite under date_column=None"
    );
    for resp in &dc_resps[..4] {
        let (v, codes) = verdict(resp);
        assert_eq!(v, "BLOCKED");
        assert!(codes.contains(&"sql_missing_date_horizon".to_string()));
    }
    assert_eq!(verdict(&dc_resps[4]).0, "FORWARDED");
    let both_rows = dc_resps[4]
        .pointer("/result/structuredContent/rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(both_rows.len(), 2);
    assert!(!serde_json::to_string(both_rows)
        .unwrap()
        .contains("legacy_2019_secret"));

    // Phase 4: Round-2 [P0-A] Symmetric INNER JOIN flip blocked under bare `date_column = "created_at"`
    let bare_dc_policy_toml = format!(
        r#"
version = "1"
policy_id = "sqlite_e2e_bare_dc"

[data]
sql_dialect = "sqlite"
allowed_tables = ["invoices", "accounts"]
allowed_fields = [
    "id",
    "account_id",
    "tenant_id",
    "created_at",
    "total",
    "status",
    "company_name",
]
denied_fields = ["ssn_owner", "accounts.internal_margin_note"]
max_records = 25

[[data.allowed_joins]]
left_table = "invoices"
left_column = "account_id"
right_table = "accounts"
right_column = "account_id"
join_types = ["inner"]

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]

[time]
max_lookback_days = 30
max_date = "{today_str}"

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
sql_dialect = "sqlite"
date_column = "created_at"
max_records = 25
"#
    );
    let bare_dc_policy = PolicySpec::from_toml_str(&bare_dc_policy_toml).unwrap();
    let (bare_resps, bare_exec, _) = run_sqlite_session_with_conn(
        &bare_dc_policy,
        seed_sqlite_join_e2e_db(),
        &[("query_sql", json!({ "sql": atk_symmetric_flip }))],
        Vec::new(),
    );
    assert!(bare_exec.is_empty());
    let (bare_v, bare_codes) = verdict(&bare_resps[0]);
    assert_eq!(bare_v, "BLOCKED");
    assert!(bare_codes.contains(&"sql_missing_date_horizon".to_string()));

    // Phase 5: Round-3 [P0-1], [P1-1], [P2-3] live SQLite proxy regression probes
    // 5a. [P0-1]: Bare `date_column = "created_at"` with attenuated `allowed_fields` containing
    // ONLY `accounts.created_at` (dropping `invoices.created_at`) MUST STILL block symmetric flip!
    let p0_1_policy_toml = format!(
        r#"
version = "1"
policy_id = "sqlite_e2e_r3_p0_1"

[data]
sql_dialect = "sqlite"
allowed_tables = ["invoices", "accounts"]
allowed_fields = [
    "invoices.id",
    "invoices.account_id",
    "invoices.tenant_id",
    "invoices.total",
    "invoices.status",
    "accounts.account_id",
    "accounts.tenant_id",
    "accounts.company_name",
    "accounts.created_at",
]
denied_fields = ["ssn_owner", "accounts.internal_margin_note"]
max_records = 25

[[data.allowed_joins]]
left_table = "invoices"
left_column = "account_id"
right_table = "accounts"
right_column = "account_id"
join_types = ["inner"]

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]

[time]
max_lookback_days = 30
max_date = "{today_str}"

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
sql_dialect = "sqlite"
date_column = "created_at"
max_records = 25
"#
    );
    let p0_1_policy = PolicySpec::from_toml_str(&p0_1_policy_toml).unwrap();
    let (p0_1_resps, p0_1_exec, _) = run_sqlite_session_with_conn(
        &p0_1_policy,
        seed_sqlite_join_e2e_db(),
        &[("query_sql", json!({ "sql": atk_symmetric_flip }))],
        Vec::new(),
    );
    assert!(p0_1_exec.is_empty());
    let (p0_1_v, p0_1_codes) = verdict(&p0_1_resps[0]);
    assert_eq!(p0_1_v, "BLOCKED");
    assert!(
        p0_1_codes.contains(&"sql_missing_date_horizon".to_string()),
        "[P0-1] expected sql_missing_date_horizon, got {p0_1_codes:?}"
    );

    // 5b. [P1-1]: Under `date_column = "invoices.invoice_date"`, aliasing/wrapping unbounded
    // `a.created_at` (`AS company_name`, `CAST(...) AS company_name`, `COALESCE(...) AS company_name`)
    // MUST be blocked before reaching SQLite!
    let p1_1_policy_toml = format!(
        r#"
version = "1"
policy_id = "sqlite_e2e_r3_p1_1"

[data]
sql_dialect = "sqlite"
allowed_tables = ["invoices", "accounts"]
allowed_fields = [
    "invoices.id",
    "invoices.account_id",
    "invoices.tenant_id",
    "invoices.invoice_date",
    "invoices.total",
    "accounts.company_name",
    "accounts.created_at",
]
denied_fields = ["ssn_owner", "accounts.internal_margin_note"]
max_records = 25

[[data.allowed_joins]]
left_table = "invoices"
left_column = "account_id"
right_table = "accounts"
right_column = "account_id"
join_types = ["inner"]

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]

[time]
max_lookback_days = 30
max_date = "{today_str}"

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
sql_dialect = "sqlite"
date_column = "invoices.invoice_date"
max_records = 25
"#
    );
    let p1_1_policy = PolicySpec::from_toml_str(&p1_1_policy_toml).unwrap();
    let atk_p1_1_cast = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, CAST(a.created_at AS TEXT) AS company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let atk_p1_1_coalesce = format!(
        "SELECT i.id, i.account_id, i.tenant_id, i.invoice_date, COALESCE(a.created_at, 'x') AS company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' LIMIT 25"
    );
    let (p1_1_resps, p1_1_exec, _) = run_sqlite_session_with_conn(
        &p1_1_policy,
        seed_sqlite_join_e2e_db(),
        &[
            (
                "query_sql",
                json!({ "sql": atk_alias_unbounded_created_at }),
            ),
            ("query_sql", json!({ "sql": atk_p1_1_cast })),
            ("query_sql", json!({ "sql": atk_p1_1_coalesce })),
        ],
        Vec::new(),
    );
    assert!(p1_1_exec.is_empty());
    for resp in &p1_1_resps {
        let (v, codes) = verdict(resp);
        assert_eq!(v, "BLOCKED");
        assert!(
            codes.contains(&"sql_missing_date_horizon".to_string()),
            "[P1-1] expected sql_missing_date_horizon, got {codes:?}"
        );
    }

    // 5c. [P2-3]: Side-channel oracle predicates on unpermitted WHERE-exempted date column blocked!
    let p2_3_policy_toml = format!(
        r#"
version = "1"
policy_id = "sqlite_e2e_r3_p2_3"

[data]
sql_dialect = "sqlite"
allowed_tables = ["invoices"]
allowed_fields = ["id", "account_id", "tenant_id", "status"]
denied_fields = ["ssn_owner"]
max_records = 25

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]

[time]
max_lookback_days = 30
max_date = "{today_str}"

[tools]
allowed_tools = ["query_sql"]

[tools.tool_rules.query_sql]
kind = "read"
sql_dialect = "sqlite"
date_column = "invoice_date"
max_records = 25
"#
    );
    let p2_3_policy = PolicySpec::from_toml_str(&p2_3_policy_toml).unwrap();
    let atk_p2_3_like = format!(
        "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' AND CAST(i.invoice_date AS TEXT) LIKE '%20%' LIMIT 25"
    );
    let atk_p2_3_coalesce = format!(
        "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '{d_ok}' AND i.invoice_date <= '{today_str}' AND COALESCE(i.invoice_date, '{today_str}') = '{today_str}' LIMIT 25"
    );
    let (p2_3_resps, p2_3_exec, _) = run_sqlite_session_with_conn(
        &p2_3_policy,
        seed_sqlite_join_e2e_db(),
        &[
            ("query_sql", json!({ "sql": atk_p2_3_like })),
            ("query_sql", json!({ "sql": atk_p2_3_coalesce })),
        ],
        Vec::new(),
    );
    assert!(p2_3_exec.is_empty());
    for resp in &p2_3_resps {
        let (v, codes) = verdict(resp);
        assert_eq!(v, "BLOCKED");
        assert!(
            codes.contains(&"sql_unpermitted_column_in_clause".to_string()),
            "[P2-3] expected sql_unpermitted_column_in_clause, got {codes:?}"
        );
    }
}
