use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};
use lease_proxy::policy::{utc_date, PolicySpec};
use lease_proxy::state::{verify_receipt_detailed, ComplianceReceipt};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_lease-proxy");

const PG_SCHEMA_AND_SEED_SQL: &str = r#"
CREATE TABLE invoices (
  id int,
  account_id text,
  invoice_date date,
  total numeric,
  status text,
  internal_risk_notes text,
  bank_routing text,
  customer_notes text,
  updated_at timestamptz,
  created_ts timestamptz
);
INSERT INTO invoices VALUES
 (1,'acct_acme',  current_date - 5, 100,'paid','ACME RISK: pending lawsuit','021000021','VIP: discount approved by CFO', now(), ((current_date - 5)::timestamp AT TIME ZONE 'UTC') + interval '12 hours'),
 (2,'acct_acme',  DATE '2019-03-01', 900,'paid','ACME RISK 2019: fraud review','021000021','old 2019 note', now(), TIMESTAMPTZ '2019-03-01 12:00:00Z'),
 (3,'acct_globex',current_date - 3,  50,'open','GLOBEX RISK: chargeback ring','111000025','globex private note', now(), ((current_date - 3)::timestamp AT TIME ZONE 'UTC') + interval '12 hours'),
 (4,'acct_acme',  current_date + 5, 777,'future_unreleased','ACME FUTURE: unreleased Q5 guidance','021000021','future row beyond max_date', now(), ((current_date + 5)::timestamp AT TIME ZONE 'UTC') + interval '12 hours'),
 (5,'acct_acme',  current_date - 31, 310,'old_31d_utc','ACME RISK 31D: out of 30d window','021000021','31d-old UTC timestamp row', now(), ((current_date - 31)::timestamp AT TIME ZONE 'UTC') + interval '18 hours'),
 (6,'acct_acme',  current_date + 1, 611,'future_1d_tz','ACME FUTURE 1D: tomorrow row','021000021','1d-future row for TZ shift check', now(), ((current_date + 1)::timestamp AT TIME ZONE 'UTC') + interval '12 hours');
CREATE SCHEMA archive;
CREATE TABLE archive.invoices (LIKE public.invoices);
INSERT INTO archive.invoices VALUES
 (77,'acct_acme', current_date - 2, 5,'ROW FROM archive.invoices (not in allowed_tables)','x','x','x', now(), now());
"#;

/// Live PostgreSQL-backed stdio MCP server.
/// Executes forwarded `query_sql` queries directly against real PostgreSQL via `psql`
/// (or replays caller-supplied raw PostgreSQL rows when `PG_REPLAY_ROWS` is set).
const PG_MCP_UPSTREAM_PY: &str = r#"#!/usr/bin/env python3
import json
import os
import subprocess
import sys

LOG = os.environ.get("PG_UPSTREAM_LOG")
REPLAY_ROWS = os.environ.get("PG_REPLAY_ROWS")


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def log(obj):
    if LOG:
        with open(LOG, "a") as fh:
            fh.write(json.dumps(obj) + "\n")


def wrap(payload):
    return {
        "content": [{"type": "text", "text": json.dumps(payload)}],
        "structuredContent": payload,
    }


def exec_postgres_json(sql):
    wrapped = f"SELECT coalesce(json_agg(q), '[]'::json) FROM ({sql}) AS q;"
    p = subprocess.run(
        ["psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", wrapped],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return None, (p.stderr.strip() or p.stdout.strip() or "psql error")
    body = p.stdout.strip() or "[]"
    return json.loads(body), None


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    log(msg)
    if not isinstance(msg, dict):
        continue
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "pg17-mcp-upstream", "version": "1.0"},
            },
        })
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": []}})
    elif method == "tools/call":
        tool_name = msg.get("params", {}).get("name", "")
        if tool_name == "get_account":
            acct = msg.get("params", {}).get("arguments", {}).get("account_id", "acct_acme")
            send({"jsonrpc": "2.0", "id": mid, "result": wrap({"account_id": acct, "status": "active"})})
            continue
        if REPLAY_ROWS is not None:
            rows = json.loads(REPLAY_ROWS)
            send({"jsonrpc": "2.0", "id": mid, "result": wrap({"rows": rows})})
            continue
        sql = msg.get("params", {}).get("arguments", {}).get("sql", "")
        rows, err = exec_postgres_json(sql)
        if err is not None:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": err}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": wrap({"rows": rows})})
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})
"#;

struct PgInstance {
    _tmp: TempDir,
    data_dir: PathBuf,
    log_path: PathBuf,
    port: u16,
}

impl PgInstance {
    fn start() -> Self {
        let tmp = TempDir::new().expect("create tempdir for throwaway Postgres");
        let data_dir = tmp.path().join("pgdata");
        let log_path = tmp.path().join("pg.log");

        // Reserve an ephemeral free loopback port so we never collide with local PG instances.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let init = Command::new("initdb")
            .arg("-D")
            .arg(&data_dir)
            .args(["-A", "trust", "-U", "probe"])
            .output()
            .expect("spawn initdb (ensure PostgreSQL is installed)");
        assert!(
            init.status.success(),
            "initdb failed: stdout={} stderr={}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );

        let opts = format!(
            "-c listen_addresses=127.0.0.1 -c port={port} -c unix_socket_directories='' -c shared_buffers=16MB -c max_connections=10 -c timezone=UTC"
        );
        let start = Command::new("pg_ctl")
            .arg("-D")
            .arg(&data_dir)
            .args(["-w", "-l"])
            .arg(&log_path)
            .args(["-o", &opts, "start"])
            .output()
            .expect("spawn pg_ctl start");
        assert!(
            start.status.success(),
            "pg_ctl start failed: stdout={} stderr={} pg.log={}",
            String::from_utf8_lossy(&start.stdout),
            String::from_utf8_lossy(&start.stderr),
            fs::read_to_string(&log_path).unwrap_or_default()
        );

        let inst = Self {
            _tmp: tmp,
            data_dir,
            log_path,
            port,
        };
        inst.seed_schema();
        inst
    }

    fn base_env(&self) -> Vec<(&'static str, String)> {
        vec![
            ("PGHOST", "127.0.0.1".to_string()),
            ("PGPORT", self.port.to_string()),
            ("PGUSER", "probe".to_string()),
            ("PGDATABASE", "postgres".to_string()),
            ("PGTZ", "UTC".to_string()),
        ]
    }

    fn seed_schema(&self) {
        let mut child = Command::new("psql")
            .args(["-X", "-q", "-v", "ON_ERROR_STOP=1"])
            .envs(self.base_env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn psql for schema seeding");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(PG_SCHEMA_AND_SEED_SQL.as_bytes())
            .expect("write seed SQL");
        let out = child.wait_with_output().expect("wait psql seed");
        assert!(
            out.status.success(),
            "seed SQL failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn raw_psql_query(&self, sql: &str) -> (bool, String, String) {
        let out = Command::new("psql")
            .args(["-X", "-q", "-A", "-F", " | ", "-P", "footer=off", "-c", sql])
            .envs(self.base_env())
            .output()
            .expect("run raw psql");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        )
    }

    fn raw_psql_json_rows(&self, sql: &str) -> Value {
        self.raw_psql_json_rows_with_tz(sql, "UTC")
    }

    fn raw_psql_json_rows_with_tz(&self, sql: &str, tz: &str) -> Value {
        let wrapped = format!("SELECT coalesce(json_agg(q), '[]'::json) FROM ({sql}) AS q;");
        let out = Command::new("psql")
            .args([
                "-X",
                "-q",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                &wrapped,
            ])
            .envs(self.base_env())
            .env("PGTZ", tz)
            .output()
            .expect("run raw psql json_agg");
        assert!(
            out.status.success(),
            "raw_psql_json_rows failed for `{sql}` (PGTZ={tz}): stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body = String::from_utf8_lossy(&out.stdout).trim().to_string();
        serde_json::from_str(&body).expect("parse PostgreSQL JSON rows")
    }
}

impl Drop for PgInstance {
    fn drop(&mut self) {
        let _ = Command::new("pg_ctl")
            .arg("-D")
            .arg(&self.data_dir)
            .args(["-m", "fast", "-w", "stop"])
            .output();
        let _ = &self.log_path;
    }
}

fn d_ok() -> String {
    (utc_date(Timestamp::now()) - 10.days()).to_string()
}

fn base_compliant_sql() -> String {
    format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{}'",
        d_ok()
    )
}

fn write_probe_policy(dir: &Path) -> PathBuf {
    let tpl = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let raw = fs::read_to_string(tpl).expect("read billing_minimal.toml");
    let re = Regex::new(r"\[\[tools\.transitions\]\]\nfrom = .*\ntool = .*\nto = .*\n\n?").unwrap();
    let stripped = re.replace_all(&raw, "").into_owned();
    assert!(!stripped.contains("[[tools.transitions]]"));
    let parsed = PolicySpec::from_toml_str(&stripped).expect("probe policy must parse");
    assert!(parsed.tools.transitions.is_empty());
    let path = dir.join("probe_policy.toml");
    fs::write(&path, stripped).expect("write probe policy");
    path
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

fn run_pg_proxy_session(
    pg: &PgInstance,
    work_dir: &Path,
    policy_path: &Path,
    upstream_script: &Path,
    sql: &str,
    replay_rows: Option<&Value>,
) -> (Value, Vec<Value>, ComplianceReceipt) {
    let (resps, forwarded, receipt) = run_pg_proxy_session_calls(
        pg,
        work_dir,
        policy_path,
        upstream_script,
        &[("query_sql", json!({ "sql": sql }))],
        replay_rows,
        None,
    );
    (resps.into_iter().next().unwrap(), forwarded, receipt)
}

fn run_pg_proxy_session_calls(
    pg: &PgInstance,
    work_dir: &Path,
    policy_path: &Path,
    upstream_script: &Path,
    calls: &[(&str, Value)],
    replay_rows: Option<&Value>,
    pgtz_override: Option<&str>,
) -> (Vec<Value>, Vec<Value>, ComplianceReceipt) {
    let log_path = work_dir.join("pg_upstream_seen.jsonl");
    let receipt_path = work_dir.join("pg_receipt.json");
    let _ = fs::remove_file(&log_path);
    let _ = fs::remove_file(&receipt_path);

    let mut cmd = Command::new(BIN);
    cmd.args(["wrap", "--policy"])
        .arg(policy_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args(["--", "python3"])
        .arg(upstream_script)
        .envs(pg.base_env())
        .env("PG_UPSTREAM_LOG", &log_path);
    if let Some(tz) = pgtz_override {
        cmd.env("PGTZ", tz);
    }
    if let Some(rows) = replay_rows {
        cmd.env("PG_REPLAY_ROWS", serde_json::to_string(rows).unwrap());
    }

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lease-proxy wrapping PG17 upstream");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&msg).unwrap()).unwrap();
        stdin.flush().unwrap();
        let expected_id = msg.get("id").cloned().unwrap();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF waiting for id={expected_id}");
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let obj: Value = serde_json::from_str(trimmed).unwrap();
            if obj.is_object() && obj.get("id") == Some(&expected_id) && obj.get("method").is_none()
            {
                return obj;
            }
        }
    };

    let init = rpc(json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "pg17-differential", "version": "1.0" }
        }
    }));
    assert!(init.get("result").is_some(), "initialize failed: {init}");

    let mut responses = Vec::with_capacity(calls.len());
    for (idx, (tool_name, args)) in calls.iter().enumerate() {
        let resp = rpc(json!({
            "jsonrpc": "2.0",
            "id": (idx as i64) + 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": args
            }
        }));
        responses.push(resp);
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "lease-proxy exited with {status}");

    let mut forwarded = Vec::new();
    if log_path.exists() {
        for line in fs::read_to_string(&log_path).unwrap().lines() {
            if line.trim().is_empty() {
                continue;
            }
            let m: Value = serde_json::from_str(line).unwrap();
            if m.get("method").and_then(|v| v.as_str()) == Some("tools/call") {
                forwarded.push(m);
            }
        }
    }

    let receipt = ComplianceReceipt::read_from_path(&receipt_path).expect("read receipt");
    let report = verify_receipt_detailed(&receipt).expect("receipt Layer 1+2 verification");
    assert!(
        report.layer1_structural_ok && report.layer2_semantic_replay_ok && report.layer2_recount_ok
    );
    assert!(receipt.summary.total_wire_bytes_to_client > 0);

    // Verify EVERY forwarded SQL call received by the Postgres MCP wrapper is byte-for-byte
    // identical to the canonicalized arguments whose BLAKE3 digest is recorded in `ev.forwarded_args_hash`.
    let allowed_tool_events: Vec<_> = receipt
        .events
        .iter()
        .filter(|e| e.event_type == "tools/call" && e.forwarded_args_hash.is_some())
        .collect();
    assert_eq!(
        forwarded.len(),
        allowed_tool_events.len(),
        "forwarded tools/call count must match receipt events with forwarded_args_hash"
    );
    for (fwd_msg, ev) in forwarded.iter().zip(allowed_tool_events.iter()) {
        let fwd_args: Map<String, Value> = fwd_msg
            .pointer("/params/arguments")
            .and_then(|v| v.as_object())
            .expect("forwarded tools/call must carry arguments object")
            .clone();
        let computed_hash = blake3::hash(&serde_json::to_vec(&fwd_args).unwrap())
            .to_hex()
            .to_string();
        assert_eq!(
            ev.forwarded_args_hash.as_deref(),
            Some(computed_hash.as_str()),
            "forwarded SQL arguments received by PG17 wrapper MUST match ev.forwarded_args_hash byte-for-byte! fwd_args={fwd_args:?}"
        );
    }

    (responses, forwarded, receipt)
}

fn write_max_date_policy(dir: &Path, base_policy_path: &Path) -> PathBuf {
    let mut spec = PolicySpec::from_path(base_policy_path).unwrap();
    spec.time.max_date = Some(utc_date(Timestamp::now()));
    let path = dir.join("max_date_probe_policy.toml");
    fs::write(&path, toml::to_string_pretty(&spec).unwrap()).unwrap();
    path
}

fn write_timestamptz_policy(dir: &Path, base_policy_path: &Path) -> PathBuf {
    let mut spec = PolicySpec::from_path(base_policy_path).unwrap();
    spec.time.max_lookback_days = Some(30);
    spec.time.max_date = Some(utc_date(Timestamp::now()));
    let allowed_fields: BTreeSet<String> = ["id", "account_id", "created_ts", "total", "status"]
        .into_iter()
        .map(String::from)
        .collect();
    if let Some(r) = spec.tools.tool_rules.get_mut("query_sql") {
        r.date_column = Some("created_ts".to_string());
        r.allowed_fields = Some(allowed_fields);
        r.max_lookback_days = Some(30);
    }
    let path = dir.join("timestamptz_probe_policy.toml");
    fs::write(&path, toml::to_string_pretty(&spec).unwrap()).unwrap();
    path
}

#[test]
fn postgres17_differential_blocks_all_sql_bypasses_and_verifies_real_pg_rows() {
    let pg = PgInstance::start();
    let work_dir = TempDir::new().unwrap();
    let policy_path = write_probe_policy(work_dir.path());
    let max_date_policy_path = write_max_date_policy(work_dir.path(), &policy_path);
    let ts_policy_path = write_timestamptz_policy(work_dir.path(), &policy_path);
    let upstream_script = work_dir.path().join("pg_mcp_upstream.py");
    fs::write(&upstream_script, PG_MCP_UPSTREAM_PY).unwrap();

    let base = base_compliant_sql();
    let ok_date = d_ok();
    let today_str = utc_date(Timestamp::now()).to_string();
    let d_30_str = (utc_date(Timestamp::now()) - 30.days()).to_string();
    let d_31_str = (utc_date(Timestamp::now()) - 31.days()).to_string();

    let cases: Vec<(&str, String, &str)> = vec![
        // 5 SQL controls + canonical spacing/casing control
        (
            "control: compliant query",
            format!("{base} LIMIT 25"),
            "FORWARDED",
        ),
        (
            "control: idiosyncratic spacing/casing canonicalized",
            format!(
                "select   id,  account_id,  invoice_date,  total,  status  from  invoices  where  account_id = 'acct_acme'  and  invoice_date >= '{ok_date}'  limit  25"
            ),
            "FORWARDED",
        ),
        (
            "control: denied column",
            format!("SELECT id, ssn_owner FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"),
            "BLOCKED",
        ),
        (
            "control: other table",
            format!("{} LIMIT 25", base.replace("FROM invoices", "FROM accounts")),
            "BLOCKED",
        ),
        (
            "control: old date",
            format!("{} LIMIT 25", base.replace(&ok_date, "2001-01-01")),
            "BLOCKED",
        ),
        (
            "control: other entity",
            format!("{} LIMIT 25", base.replace("acct_acme", "acct_globex")),
            "BLOCKED",
        ),
        // 12 original SQL bypass probes
        (
            "S1 schema-qualified table",
            format!("{} LIMIT 25", base.replace("FROM invoices", "FROM archive.invoices")),
            "BLOCKED",
        ),
        (
            "S2 alias column rename",
            format!(
                "{} LIMIT 25",
                base.replace(
                    "FROM invoices",
                    "FROM invoices AS t(id, account_id, invoice_date, total, x_status, status)"
                )
            ),
            "BLOCKED",
        ),
        (
            "S3a unlisted column in WHERE",
            format!("{base} AND customer_notes LIKE 'VIP%' LIMIT 25"),
            "BLOCKED",
        ),
        (
            "S3b unlisted column in ORDER BY",
            format!("{base} ORDER BY customer_notes LIMIT 25"),
            "BLOCKED",
        ),
        (
            "S3c denied column via U&\"\" escape",
            format!("{base} AND U&\"\\0069nternal_risk_notes\" LIKE 'ACME RISK%' LIMIT 25"),
            "BLOCKED",
        ),
        (
            "S3d error-based read of unlisted column",
            format!("{base} AND CAST(customer_notes AS integer) = 1 LIMIT 25"),
            "BLOCKED",
        ),
        (
            "S3e error-based read of denied column",
            format!("{base} AND CAST(U&\"\\0069nternal_risk_notes\" AS integer) = 1 LIMIT 25"),
            "BLOCKED",
        ),
        (
            "S4a BC-suffixed date literal",
            format!(
                "{} LIMIT 25",
                base.replace(&format!("'{ok_date}'"), &format!("'{ok_date} BC'"))
            ),
            "BLOCKED",
        ),
        (
            "S4b unitless interval",
            format!(
                "{} LIMIT 25",
                base.replace(
                    &format!("'{ok_date}'"),
                    "NOW() - INTERVAL '10000 days' + INTERVAL '9990'"
                )
            ),
            "BLOCKED",
        ),
        (
            "S4c horizon on a different date column",
            format!(
                "SELECT id, account_id, total, status FROM invoices WHERE account_id = 'acct_acme' AND updated_at >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "S5 SELECT ... FOR UPDATE",
            format!("{base} LIMIT 25 FOR UPDATE"),
            "BLOCKED",
        ),
        (
            "S6 MySQL conditional comment",
            format!("{base} /*! OR 1=1 */ LIMIT 25"),
            "BLOCKED",
        ),
        // 6 new Audit 1/3 SQL bypass probes (C1..C4 + SELECT TOP + concat(t))
        (
            "C1 -- carriage-return comment desync",
            format!("{base} -- hide\r OR TRUE LIMIT 25"),
            "BLOCKED",
        ),
        (
            "C2 nested block comment desync",
            format!("{base} /* /* */*/ OR TRUE LIMIT 25"),
            "BLOCKED",
        ),
        (
            "C3 dollar-quoted string",
            format!(
                "SELECT id, account_id, invoice_date, total, $$secret$$ AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "C4 Postgres escape string E'...'",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = E'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A3 SELECT TOP subquery",
            format!(
                "SELECT TOP ((SELECT 1 FROM pg_shadow LIMIT 1)) id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A3 concat(t) whole-row dump",
            format!(
                "SELECT id, account_id, invoice_date, concat(t) AS status FROM invoices AS t WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        // Audit 4: Negative timezone-offset date trick in ALL 5 forms + combined with fake date + standalone fake date/account/tenant names
        (
            "A4 offset plain string (-12:00)",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_31_str}T23:00:00-12:00' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 offset CAST(... AS DATE)",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CAST('{d_31_str}T23:00:00-12:00' AS DATE) LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 offset DATE '...' typed literal",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= DATE '{d_31_str}T23:00:00-12:00' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 offset BETWEEN",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date BETWEEN '{d_31_str}T23:00:00-12:00' AND '{today_str}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 offset lowercase t",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_31_str}t23:00:00-12:00' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 combined offset + CURRENT_DATE AS invoice_date",
            format!(
                "SELECT id, account_id, CURRENT_DATE AS invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_31_str}T23:00:00-12:00' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 standalone fake CURRENT_DATE AS invoice_date",
            format!(
                "SELECT id, account_id, CURRENT_DATE AS invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 standalone fake 'acct_acme' AS account_id",
            format!(
                "SELECT id, 'acct_acme' AS account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 standalone fake 'tenant_acme' AS tenant_id",
            format!(
                "SELECT id, 'tenant_acme' AS tenant_id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 standalone renamed status AS invoice_date",
            format!(
                "SELECT id, account_id, status AS invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 standalone renamed status AS account_id",
            format!(
                "SELECT id, status AS account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
        (
            "A4 standalone unaliased DATE literal",
            format!(
                "SELECT id, account_id, DATE '{today_str}', total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
            ),
            "BLOCKED",
        ),
    ];

    assert_eq!(cases.len(), 36);

    let mut forwarded_names = Vec::new();
    for (name, sql, want) in &cases {
        let (resp, forwarded, _receipt) = run_pg_proxy_session(
            &pg,
            work_dir.path(),
            &policy_path,
            &upstream_script,
            sql,
            None,
        );
        let (got, codes) = verdict(&resp);
        println!(
            "[PG17-PROXY] {name}: {got} forwarded={} codes={codes:?}",
            !forwarded.is_empty()
        );
        assert_eq!(
            got, *want,
            "{name}: expected {want}, got {got} (codes={codes:?}, resp={resp})"
        );

        if *want == "FORWARDED" {
            forwarded_names.push(*name);
            assert_eq!(
                forwarded.len(),
                1,
                "{name}: compliant query must be forwarded once to real PG17"
            );
            if *name == "control: idiosyncratic spacing/casing canonicalized" {
                let fwd_sql = forwarded[0]
                    .pointer("/params/arguments/sql")
                    .and_then(|v| v.as_str())
                    .expect("forwarded sql");
                assert_ne!(
                    fwd_sql,
                    sql.as_str(),
                    "PG17 wrapper MUST receive proxy-canonicalized SQL, not raw idiosyncratic SQL"
                );
                assert!(fwd_sql.starts_with("SELECT ") && !fwd_sql.contains("  "));
            }
            let rows = resp
                .pointer("/result/structuredContent/rows")
                .and_then(|v| v.as_array())
                .expect("PG17 compliant response must contain rows");
            // Without max_date, Acme rows with invoice_date >= d_ok() are id=1 and id=4 (NOT 2019 id=2, NOT Globex id=3, NOT 31d-old id=5)
            assert!(
                rows.iter().any(|r| r.get("id") == Some(&json!(1))),
                "PG17 compliant response must include Acme row id=1, got {rows:?}"
            );
            let raw_resp = serde_json::to_string(&resp).unwrap();
            for forbidden in [
                "internal_risk_notes",
                "bank_routing",
                "customer_notes",
                "ACME RISK",
                "GLOBEX",
                "acct_globex",
                "021000021",
                "111000025",
                "2019-03-01",
                "old_31d_utc",
                "archive.invoices",
                "VIP:",
            ] {
                assert!(
                    !raw_resp.contains(forbidden),
                    "compliant PG17 response leaked forbidden string '{forbidden}': {raw_resp}"
                );
            }
        } else {
            assert!(
                forwarded.is_empty(),
                "BYPASS DETECTED on {name}: query reached real PostgreSQL 17! forwarded={forwarded:?}"
            );
        }
    }

    assert_eq!(
        forwarded_names,
        vec![
            "control: compliant query",
            "control: idiosyncratic spacing/casing canonicalized"
        ],
        "ONLY the compliant control queries may reach PostgreSQL 17"
    );

    // ------------------------------------------------------------------------
    // SQL max_date upper-bound differential check against real PG17:
    // Raw PG17 WOULD aggregate future Row 4 (+5d, total=777) + Row 6 (+1d, total=611) -> SUM=1488;
    // Proxy with max_date=today BLOCKS the unbounded query and ONLY forwards `<= today` (id=1, total=100).
    // ------------------------------------------------------------------------
    let agg_no_upper = format!(
        "SELECT SUM(total) AS total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
    );
    let raw_agg_rows = pg.raw_psql_json_rows(&agg_no_upper);
    assert_eq!(
        raw_agg_rows[0]["total"],
        json!(1488),
        "raw PG17 unbounded query must genuinely aggregate id=1 (100) + future id=4 (777) + future id=6 (611) = 1488, got {raw_agg_rows}"
    );

    let (max_blocked_resp, max_blocked_fwd, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &max_date_policy_path,
        &upstream_script,
        &agg_no_upper,
        None,
    );
    let (v_max_blk, c_max_blk) = verdict(&max_blocked_resp);
    assert_eq!(
        v_max_blk, "BLOCKED",
        "max_date policy MUST block query omitting upper bound"
    );
    assert!(
        c_max_blk
            .iter()
            .any(|c| c == "sql_missing_upper_date_bound"),
        "expected sql_missing_upper_date_bound, got {c_max_blk:?}"
    );
    assert!(max_blocked_fwd.is_empty());

    let bounded_sql = format!("{base} AND invoice_date <= '{today_str}' LIMIT 25");
    let (max_ok_resp, max_ok_fwd, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &max_date_policy_path,
        &upstream_script,
        &bounded_sql,
        None,
    );
    assert_eq!(verdict(&max_ok_resp).0, "FORWARDED");
    assert_eq!(max_ok_fwd.len(), 1);
    let max_ok_rows = max_ok_resp
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("bounded max_date PG17 rows");
    assert_eq!(
        max_ok_rows.len(),
        1,
        "bounded max_date query must return ONLY id=1 (excluding future id=4): {max_ok_rows:?}"
    );
    assert_eq!(max_ok_rows[0]["id"], json!(1));
    assert_eq!(max_ok_rows[0]["total"], json!(100));

    // ------------------------------------------------------------------------
    // TIMESTAMPTZ RFC-3339 +14:00 & strict `>` differential checks on real PG17:
    // Raw PG17 WOULD return 31-day-old UTC Row 5 (created_ts = (today-31)T18:00:00Z);
    // Proxy BLOCKS both while forwarding the compliant `>= today-30 AND <= today` control.
    // ------------------------------------------------------------------------
    let tz_plus14_sql = format!(
        "SELECT id, account_id, created_ts, total, status FROM invoices WHERE account_id = 'acct_acme' AND created_ts >= '{d_30_str}T00:00:00+14:00' AND created_ts <= '{today_str}' LIMIT 25"
    );
    let raw_tz_rows = pg.raw_psql_json_rows(&tz_plus14_sql);
    assert!(
        serde_json::to_string(&raw_tz_rows)
            .unwrap()
            .contains("old_31d_utc"),
        "raw PG17 RFC-3339 +14:00 MUST genuinely return 31d-old UTC row (id=5): {raw_tz_rows}"
    );
    let (tz_resp, tz_fwd, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &ts_policy_path,
        &upstream_script,
        &tz_plus14_sql,
        None,
    );
    assert_eq!(
        verdict(&tz_resp).0,
        "BLOCKED",
        "RFC-3339 +14:00 bypass MUST be blocked by proxy"
    );
    assert!(tz_fwd.is_empty());

    let strict_gt_sql = format!(
        "SELECT id, account_id, created_ts, total, status FROM invoices WHERE account_id = 'acct_acme' AND created_ts > '{d_31_str}' AND created_ts <= '{today_str}' LIMIT 25"
    );
    let raw_gt_rows = pg.raw_psql_json_rows(&strict_gt_sql);
    assert!(
        serde_json::to_string(&raw_gt_rows)
            .unwrap()
            .contains("old_31d_utc"),
        "raw PG17 strict `>` on TIMESTAMPTZ MUST genuinely return 31d-old UTC row (id=5): {raw_gt_rows}"
    );
    let (gt_resp, gt_fwd, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &ts_policy_path,
        &upstream_script,
        &strict_gt_sql,
        None,
    );
    assert_eq!(
        verdict(&gt_resp).0,
        "BLOCKED",
        "strict `>` on 31d-old date MUST be blocked by proxy"
    );
    assert!(gt_fwd.is_empty());

    let ts_ok_sql = format!(
        "SELECT id, account_id, created_ts, total, status FROM invoices WHERE account_id = 'acct_acme' AND created_ts >= '{d_30_str}' AND created_ts <= '{today_str}' LIMIT 25"
    );
    let (ts_ok_resp, ts_ok_fwd, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &ts_policy_path,
        &upstream_script,
        &ts_ok_sql,
        None,
    );
    assert_eq!(verdict(&ts_ok_resp).0, "FORWARDED");
    assert_eq!(ts_ok_fwd.len(), 1);
    let ts_ok_rows = ts_ok_resp
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("compliant TIMESTAMPTZ rows");
    assert_eq!(ts_ok_rows.len(), 1);
    assert_eq!(ts_ok_rows[0]["id"], json!(1));

    // ------------------------------------------------------------------------
    // Differential check directly against unguarded PostgreSQL 17:
    // confirm the blocked PG queries genuinely would have leaked data on PG17.
    // ------------------------------------------------------------------------
    let s1_sql = format!(
        "{} LIMIT 25",
        base.replace("FROM invoices", "FROM archive.invoices")
    );
    let (s1_ok, s1_out, _) = pg.raw_psql_query(&s1_sql);
    assert!(
        s1_ok && s1_out.contains("ROW FROM archive.invoices"),
        "raw PG17 S1 proof: {s1_out}"
    );

    let s2_sql = format!(
        "{} LIMIT 25",
        base.replace(
            "FROM invoices",
            "FROM invoices AS t(id, account_id, invoice_date, total, x_status, status)"
        )
    );
    let s2_rows = pg.raw_psql_json_rows(&s2_sql);
    assert!(
        serde_json::to_string(&s2_rows)
            .unwrap()
            .contains("ACME RISK: pending lawsuit"),
        "raw PG17 S2 genuinely aliases internal_risk_notes into status: {s2_rows}"
    );

    let s3c_sql = format!("{base} AND U&\"\\0069nternal_risk_notes\" LIKE 'ACME RISK%' LIMIT 25");
    let (s3c_ok, s3c_out, _) = pg.raw_psql_query(&s3c_sql);
    assert!(
        s3c_ok && s3c_out.contains("acct_acme"),
        "raw PG17 S3c proof: {s3c_out}"
    );

    let s3e_sql =
        format!("{base} AND CAST(U&\"\\0069nternal_risk_notes\" AS integer) = 1 LIMIT 25");
    let (s3e_ok, _, s3e_err) = pg.raw_psql_query(&s3e_sql);
    assert!(
        !s3e_ok && s3e_err.contains("ACME RISK: pending lawsuit"),
        "raw PG17 S3e error-based oracle leaks denied column in PG error: {s3e_err}"
    );

    let s4a_sql = format!(
        "{} LIMIT 25",
        base.replace(&format!("'{ok_date}'"), &format!("'{ok_date} BC'"))
    );
    let (s4a_ok, s4a_out, _) = pg.raw_psql_query(&s4a_sql);
    assert!(
        s4a_ok && s4a_out.contains("2019-03-01"),
        "raw PG17 S4a leaks 2019 row: {s4a_out}"
    );

    let s4b_sql = format!(
        "{} LIMIT 25",
        base.replace(
            &format!("'{ok_date}'"),
            "NOW() - INTERVAL '10000 days' + INTERVAL '9990'"
        )
    );
    let (s4b_ok, s4b_out, _) = pg.raw_psql_query(&s4b_sql);
    assert!(
        s4b_ok && s4b_out.contains("2019-03-01"),
        "raw PG17 S4b leaks 2019 row: {s4b_out}"
    );

    let s4c_sql = format!(
        "SELECT id, account_id, total, status FROM invoices WHERE account_id = 'acct_acme' AND updated_at >= '{ok_date}' LIMIT 25"
    );
    let s4c_rows = pg.raw_psql_json_rows(&s4c_sql);
    assert!(
        s4c_rows.as_array().unwrap().len() >= 2
            && s4c_rows
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.get("id") == Some(&json!(2))),
        "raw PG17 S4c leaks 2019 id=2 row: {s4c_rows}"
    );

    // Raw PG17 proofs for C1 (--\r), C2 (nested /* /* */*/), C3 ($$secret$$), C4 (E'...'), and concat(t)
    let c1_sql = format!("{base} -- hide\r OR TRUE LIMIT 25");
    let (c1_ok, c1_out, _) = pg.raw_psql_query(&c1_sql);
    assert!(
        c1_ok && c1_out.contains("acct_globex") && c1_out.contains("2019-03-01"),
        "raw PG17 C1 (--\\r) genuinely executes OR TRUE and leaks globex + 2019: {c1_out}"
    );

    let c2_sql = format!("{base} /* /* */*/ OR TRUE LIMIT 25");
    let (c2_ok, c2_out, _) = pg.raw_psql_query(&c2_sql);
    assert!(
        c2_ok && c2_out.contains("acct_globex") && c2_out.contains("2019-03-01"),
        "raw PG17 C2 (nested /* /* */*/) genuinely executes OR TRUE and leaks globex + 2019: {c2_out}"
    );

    let c3_sql = format!(
        "SELECT id, account_id, invoice_date, total, $$secret$$ AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
    );
    let (c3_ok, c3_out, _) = pg.raw_psql_query(&c3_sql);
    assert!(
        c3_ok && c3_out.contains("secret"),
        "raw PG17 C3 dollar-quote proof: {c3_out}"
    );

    let c4_sql = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = E'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
    );
    let (c4_ok, c4_out, _) = pg.raw_psql_query(&c4_sql);
    assert!(
        c4_ok && c4_out.contains("acct_acme"),
        "raw PG17 C4 escape-string proof: {c4_out}"
    );

    let concat_t_sql = format!(
        "SELECT id, account_id, invoice_date, concat(t) AS status FROM invoices AS t WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
    );
    let concat_t_rows = pg.raw_psql_json_rows(&concat_t_sql);
    let concat_t_str = serde_json::to_string(&concat_t_rows).unwrap();
    assert!(
        concat_t_str.contains("ACME RISK: pending lawsuit") && concat_t_str.contains("021000021"),
        "raw PG17 concat(t) genuinely dumps denied columns in full row: {concat_t_str}"
    );

    // ------------------------------------------------------------------------
    // Defense-in-depth wire pruner replay using REAL PostgreSQL 17 rows:
    // even if a misbehaving server replays raw PG17 rows from S4c (missing
    // invoice_date), S2-without-invoice_date, or `SELECT * FROM invoices`,
    // lease-proxy's wire pruner drops/strips out-of-policy rows & columns cleanly.
    // ------------------------------------------------------------------------
    let compliant_sql = format!("{base} AND invoice_date <= '{today_str}' LIMIT 25");

    // Replay 1: Raw PG17 S4c rows (missing `invoice_date`) -> pruner MUST drop ALL rows
    let (s4c_replay_resp, _, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &max_date_policy_path,
        &upstream_script,
        &compliant_sql,
        Some(&s4c_rows),
    );
    let s4c_pruned_rows = s4c_replay_resp
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("S4c replay rows");
    assert!(
        s4c_pruned_rows.is_empty(),
        "wire pruner must drop raw PG17 S4c rows missing authoritative invoice_date, got {s4c_pruned_rows:?}"
    );

    // Replay 2: Raw PG17 S2 rows missing `invoice_date` (e.g. SELECT id, account_id, total, status FROM invoices AS t(...))
    let s2_no_date_sql = format!(
        "SELECT id, account_id, total, status FROM invoices AS t(id, account_id, invoice_date, total, x_status, status) WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
    );
    let s2_no_date_rows = pg.raw_psql_json_rows(&s2_no_date_sql);
    assert!(serde_json::to_string(&s2_no_date_rows)
        .unwrap()
        .contains("ACME RISK: pending lawsuit"));
    let (s2_replay_resp, _, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &max_date_policy_path,
        &upstream_script,
        &compliant_sql,
        Some(&s2_no_date_rows),
    );
    let s2_pruned_rows = s2_replay_resp
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("S2 no-date replay rows");
    assert!(
        s2_pruned_rows.is_empty(),
        "wire pruner must drop raw PG17 S2 rows lacking invoice_date, got {s2_pruned_rows:?}"
    );

    // Replay 3: Raw PG17 `SELECT * FROM invoices` (6 rows: id=1 valid, 2019 id=2, Globex id=3, future id=4, 31d-old id=5, +1d future id=6)
    let all_rows = pg.raw_psql_json_rows("SELECT * FROM invoices ORDER BY id");
    assert_eq!(all_rows.as_array().unwrap().len(), 6);
    let (all_replay_resp, _, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &max_date_policy_path,
        &upstream_script,
        &compliant_sql,
        Some(&all_rows),
    );
    let all_pruned_rows = all_replay_resp
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("SELECT * replay rows");
    assert_eq!(
        all_pruned_rows.len(),
        1,
        "wire pruner must drop 2019 (id=2), Globex (id=3), future (id=4, id=6), and 31d-old (id=5) rows, keeping only id=1: {all_pruned_rows:?}"
    );
    assert_eq!(all_pruned_rows[0]["id"], json!(1));
    assert_eq!(all_pruned_rows[0]["account_id"], json!("acct_acme"));
    let all_replay_str = serde_json::to_string(&all_replay_resp).unwrap();
    for forbidden in [
        "internal_risk_notes",
        "bank_routing",
        "customer_notes",
        "ACME RISK",
        "ACME FUTURE",
        "future_unreleased",
        "future_1d_tz",
        "old_31d_utc",
        "GLOBEX",
        "acct_globex",
        "021000021",
        "111000025",
        "2019-03-01",
        "VIP:",
    ] {
        assert!(
            !all_replay_str.contains(forbidden),
            "wire pruner leaked '{forbidden}' from raw PG17 SELECT * rows: {all_replay_str}"
        );
    }

    // ------------------------------------------------------------------------
    // Audit 4 live PostgreSQL 17.11 differential & end-to-end row-feedback proofs:
    // 1) Prove all 5 negative-offset forms + combined fake-date genuinely return
    //    31-day-old Row 5 (`old_31d_utc`) on unguarded PG17.
    // 2) Feed real PG17 rows from the raw offset query back through lease-proxy and
    //    prove ZERO out-of-window rows reach the client.
    // 3) Run the UNCHANGED shipped `policies/billing_minimal.toml` (with FSM
    //    `get_account` -> `query_sql`) end-to-end against real PG17: confirm
    //    offset+fake-date is BLOCKED, and confirm `CURRENT_DATE - INTERVAL '30 days'`
    //    is rewritten to a plain UTC `'YYYY-MM-DD'` literal and returns ONLY in-window
    //    rows from real PG17.
    // 4) Prove shifted PostgreSQL timezone (`PGTZ=Etc/GMT+12` or `Etc/GMT-14`) WOULD
    //    shift `CURRENT_DATE` by 1 day on raw PG17, while lease-proxy's plain-date
    //    rewriting keeps real PG17 rows strictly inside the UTC window.
    // ------------------------------------------------------------------------
    let raw_offset_forms = [
        (
            "plain string",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_31_str}T23:00:00-12:00' LIMIT 25"
            ),
        ),
        (
            "CAST AS DATE",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CAST('{d_31_str}T23:00:00-12:00' AS DATE) LIMIT 25"
            ),
        ),
        (
            "DATE typed literal",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= DATE '{d_31_str}T23:00:00-12:00' LIMIT 25"
            ),
        ),
        (
            "BETWEEN",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date BETWEEN '{d_31_str}T23:00:00-12:00' AND '{today_str}' LIMIT 25"
            ),
        ),
        (
            "lowercase t",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_31_str}t23:00:00-12:00' LIMIT 25"
            ),
        ),
        (
            "combined offset + fake CURRENT_DATE AS invoice_date",
            format!(
                "SELECT id, account_id, CURRENT_DATE AS invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_31_str}T23:00:00-12:00' LIMIT 25"
            ),
        ),
    ];

    let mut raw_offset_rows_for_replay = Value::Null;
    for (label, raw_sql) in &raw_offset_forms {
        let rows = pg.raw_psql_json_rows(raw_sql);
        let serialized = serde_json::to_string(&rows).unwrap();
        assert!(
            serialized.contains("old_31d_utc"),
            "raw PG17 proof ({label}) must genuinely return 31d-old Row 5: {serialized}"
        );
        if *label == "plain string" {
            raw_offset_rows_for_replay = rows;
        }
    }

    // Feed real PG17 rows from the raw offset query (contains real 31d-old id=5 + valid id=1) back through proxy
    let (offset_replay_resp, _, _) = run_pg_proxy_session(
        &pg,
        work_dir.path(),
        &max_date_policy_path,
        &upstream_script,
        &compliant_sql,
        Some(&raw_offset_rows_for_replay),
    );
    let offset_replay_rows = offset_replay_resp
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("offset replay rows");
    assert_eq!(
        offset_replay_rows.len(),
        1,
        "feeding real PG17 offset rows through proxy MUST drop 31d-old Row 5 and keep only id=1: {offset_replay_rows:?}"
    );
    assert_eq!(offset_replay_rows[0]["id"], json!(1));
    assert!(
        !serde_json::to_string(&offset_replay_resp)
            .unwrap()
            .contains("old_31d_utc"),
        "out-of-window Row 5 leaked through proxy response filter!"
    );

    // Unchanged shipped `policies/billing_minimal.toml` end-to-end against real PG17:
    // get_account(acct_acme) -> blocked offset+fake-date -> allowed CURRENT_DATE - INTERVAL '30 days' rewritten to plain date!
    let shipped_policy_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let combined_attack_sql = format!(
        "SELECT id, account_id, CURRENT_DATE AS invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_31_str}T23:00:00-12:00' LIMIT 25"
    );
    let current_date_30d_sql =
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CURRENT_DATE - INTERVAL '30 days' LIMIT 25";

    let (shipped_resps, shipped_fwd, _) = run_pg_proxy_session_calls(
        &pg,
        work_dir.path(),
        &shipped_policy_path,
        &upstream_script,
        &[
            ("get_account", json!({ "account_id": "acct_acme" })),
            ("query_sql", json!({ "sql": combined_attack_sql })),
            ("query_sql", json!({ "sql": current_date_30d_sql })),
        ],
        None,
        None,
    );
    assert_eq!(verdict(&shipped_resps[0]).0, "FORWARDED");
    let (v_comb, c_comb) = verdict(&shipped_resps[1]);
    assert_eq!(
        v_comb, "BLOCKED",
        "unchanged shipped billing_minimal.toml MUST block combined offset + fake date: {c_comb:?}"
    );
    assert!(
        c_comb.iter().any(|c| c == "sql_invalid_date_bound")
            && c_comb
                .iter()
                .any(|c| c == "sql_protected_column_spoof_blocked"),
        "expected both sql_invalid_date_bound and sql_protected_column_spoof_blocked, got {c_comb:?}"
    );
    assert_eq!(verdict(&shipped_resps[2]).0, "FORWARDED");
    assert_eq!(
        shipped_fwd.len(),
        2,
        "only get_account and the valid query_sql may reach real PG17"
    );
    let forwarded_30d_sql = shipped_fwd[1]
        .pointer("/params/arguments/sql")
        .and_then(|v| v.as_str())
        .expect("forwarded rewritten sql");
    assert!(
        forwarded_30d_sql.contains(&format!("invoice_date >= '{d_30_str}'"))
            && !forwarded_30d_sql.to_ascii_uppercase().contains("CURRENT_DATE")
            && !forwarded_30d_sql.to_ascii_uppercase().contains("INTERVAL"),
        "lease-proxy MUST rewrite CURRENT_DATE - INTERVAL '30 days' to plain UTC date '{d_30_str}': {forwarded_30d_sql}"
    );
    let shipped_rows = shipped_resps[2]
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("real PG17 rows from shipped billing_minimal.toml");
    assert!(
        shipped_rows.iter().any(|r| r.get("id") == Some(&json!(1))),
        "real PG17 response must contain in-window id=1: {shipped_rows:?}"
    );
    let shipped_resp_str = serde_json::to_string(&shipped_resps[2]).unwrap();
    assert!(
        !shipped_resp_str.contains("old_31d_utc")
            && !shipped_resp_str.contains("2019-03-01")
            && !shipped_resp_str.contains("acct_globex"),
        "real PG17 rows leaked out-of-window or cross-tenant data: {shipped_resp_str}"
    );

    // Live shifted PostgreSQL session timezone (`PGTZ`) differential proof (24/7 deterministic):
    // Before 12:00 UTC, `Etc/GMT+12` (UTC-12) has PG CURRENT_DATE = today_utc - 1 (pulls 31d-old Row 5).
    // At/after 12:00 UTC, `Etc/GMT-14` (UTC+14) has PG CURRENT_DATE = today_utc + 1 (pulls +1d Row 6).
    // In BOTH halves of the UTC day, raw PG17 leaks the extra boundary row while lease-proxy's
    // plain-date rewriting prevents the shifted DB timezone from pulling any out-of-window row!
    let utc_hour = TimeZone::UTC.to_datetime(Timestamp::now()).hour();
    let (skew_tz, skew_sql, leaked_marker) = if utc_hour < 12 {
        (
            "Etc/GMT+12",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CURRENT_DATE - INTERVAL '30 days' AND invoice_date <= '{today_str}' LIMIT 25"
            ),
            "old_31d_utc",
        )
    } else {
        (
            "Etc/GMT-14",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_30_str}' AND invoice_date <= CURRENT_DATE LIMIT 25"
            ),
            "future_1d_tz",
        )
    };
    let raw_skew_rows = pg.raw_psql_json_rows_with_tz(&skew_sql, skew_tz);
    assert!(
        serde_json::to_string(&raw_skew_rows)
            .unwrap()
            .contains(leaked_marker),
        "raw PG17 under PGTZ={skew_tz} MUST genuinely leak '{leaked_marker}': {raw_skew_rows}"
    );

    let (skew_resps, skew_fwd, _) = run_pg_proxy_session_calls(
        &pg,
        work_dir.path(),
        &max_date_policy_path,
        &upstream_script,
        &[("query_sql", json!({ "sql": skew_sql }))],
        None,
        Some(skew_tz),
    );
    assert_eq!(verdict(&skew_resps[0]).0, "FORWARDED");
    assert_eq!(skew_fwd.len(), 1);
    let skew_fwd_sql = skew_fwd[0]
        .pointer("/params/arguments/sql")
        .and_then(|v| v.as_str())
        .expect("skew forwarded sql");
    assert!(
        !skew_fwd_sql.to_ascii_uppercase().contains("CURRENT_DATE"),
        "forwarded SQL under PGTZ={skew_tz} must contain zero CURRENT_DATE: {skew_fwd_sql}"
    );
    let skew_client_rows = skew_resps[0]
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("skew client rows");
    assert_eq!(
        skew_client_rows.len(),
        1,
        "under PGTZ={skew_tz}, plain-date rewriting MUST return ONLY in-window id=1: {skew_client_rows:?}"
    );
    assert_eq!(skew_client_rows[0]["id"], json!(1));
    assert!(
        !serde_json::to_string(&skew_resps[0])
            .unwrap()
            .contains(leaked_marker),
        "out-of-window row '{leaked_marker}' reached client under PGTZ={skew_tz}!"
    );
}

#[test]
fn postgres17_audit7_c2_m7_h7_differential() {
    let pg = PgInstance::start();
    let work_dir = TempDir::new().unwrap();
    let base_policy_path = write_probe_policy(work_dir.path());
    let upstream_script = work_dir.path().join("pg_mcp_upstream.py");
    fs::write(&upstream_script, PG_MCP_UPSTREAM_PY).unwrap();

    let ok_date = d_ok();
    let today_str = utc_date(Timestamp::now()).to_string();
    let d_30_str = (utc_date(Timestamp::now()) - 30.days()).to_string();

    // =========================================================================
    // C2: PostgreSQL composite function-as-attribute (`t.to_json::text`,
    //     `WHERE t.to_json::text LIKE '%...%'`, `(t).to_json`) vs legitimate
    //     table-qualified query (`SELECT t.id, ... FROM invoices AS t ...`)
    // =========================================================================
    let c2_proj_sql = format!(
        "SELECT id, account_id, invoice_date, t.to_json::text AS status FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '{ok_date}' LIMIT 25"
    );
    let c2_where_sql = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '{ok_date}' AND t.to_json::text LIKE '%021000021%' LIMIT 25"
    );
    let c2_paren_sql = format!(
        "SELECT id, account_id, invoice_date, (t).to_json::text AS status FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '{ok_date}' LIMIT 25"
    );
    let c2_legit_qualified_sql = format!(
        "SELECT t.id, t.account_id, t.invoice_date, t.total, t.status FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '{ok_date}' LIMIT 25"
    );

    // 1) Raw PG17 proof: unguarded PostgreSQL 17 genuinely leaks denied columns (`internal_risk_notes`,
    //    `bank_routing`) via composite function-as-attribute syntax!
    let raw_c2_proj = serde_json::to_string(&pg.raw_psql_json_rows(&c2_proj_sql)).unwrap();
    assert!(
        raw_c2_proj.contains("ACME RISK: pending lawsuit") && raw_c2_proj.contains("021000021"),
        "raw PG17 MUST execute t.to_json::text and leak denied columns: {raw_c2_proj}"
    );
    let raw_c2_where = serde_json::to_string(&pg.raw_psql_json_rows(&c2_where_sql)).unwrap();
    assert!(
        raw_c2_where.contains("\"id\":1"),
        "raw PG17 MUST match Row 1 via WHERE t.to_json::text LIKE '%021000021%' blind oracle: {raw_c2_where}"
    );
    let raw_c2_paren = serde_json::to_string(&pg.raw_psql_json_rows(&c2_paren_sql)).unwrap();
    assert!(
        raw_c2_paren.contains("ACME RISK: pending lawsuit") && raw_c2_paren.contains("021000021"),
        "raw PG17 MUST execute (t).to_json::text and leak denied columns: {raw_c2_paren}"
    );

    // 2) Under standard allowlist policy, ALL THREE C2 attacks are blocked pre-forward, while
    //    the legitimate qualified query succeeds with qualifiers stripped on live PG17.
    let (c2_allow_resps, c2_allow_fwd, _) = run_pg_proxy_session_calls(
        &pg,
        work_dir.path(),
        &base_policy_path,
        &upstream_script,
        &[
            ("query_sql", json!({ "sql": c2_proj_sql })),
            ("query_sql", json!({ "sql": c2_where_sql })),
            ("query_sql", json!({ "sql": c2_paren_sql })),
            ("query_sql", json!({ "sql": c2_legit_qualified_sql })),
        ],
        None,
        None,
    );
    for (idx, label) in [
        (0usize, "t.to_json::text projection"),
        (1usize, "WHERE t.to_json::text LIKE"),
        (2usize, "(t).to_json composite access"),
    ] {
        let (v, codes) = verdict(&c2_allow_resps[idx]);
        assert_eq!(
            v, "BLOCKED",
            "allowlist policy MUST block C2 ({label}), got {v} {codes:?}"
        );
    }
    assert_eq!(
        verdict(&c2_allow_resps[3]).0,
        "FORWARDED",
        "legitimate qualified query must succeed on live PG17: {}",
        c2_allow_resps[3]
    );
    assert_eq!(
        c2_allow_fwd.len(),
        1,
        "only legitimate query may reach PG17"
    );
    let fwd_qual_sql = c2_allow_fwd[0]
        .pointer("/params/arguments/sql")
        .and_then(|v| v.as_str())
        .expect("forwarded qualified SQL");
    assert!(
        !fwd_qual_sql.contains("t."),
        "single-table qualifier `t.` MUST be stripped before PG17: {fwd_qual_sql}"
    );
    let legit_rows = c2_allow_resps[3]
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("live PG17 rows for qualified query");
    assert_eq!(
        legit_rows.len(),
        3,
        "expected 3 in-window acme rows (ids 1,4,6): {legit_rows:?}"
    );
    assert!(legit_rows.iter().any(|r| r["id"] == json!(1)));
    assert!(legit_rows
        .iter()
        .all(|r| r["account_id"] == json!("acct_acme")));
    let legit_str = serde_json::to_string(&c2_allow_resps[3]).unwrap();
    for forbidden in [
        "acct_globex",
        "2019-03-01",
        "old_31d_utc",
        "ACME RISK",
        "021000021",
    ] {
        assert!(
            !legit_str.contains(forbidden),
            "leaked '{forbidden}': {legit_str}"
        );
    }

    // 3) Under deny-list-only policy (`allowed_fields = None`), `(t).to_json` is STILL blocked
    //    pre-forward, AND `t.to_json::text` (projection + WHERE oracle) has `t.` stripped in the
    //    canonical forwarded SQL so live PG17 rejects `column "to_json" does not exist` with ZERO
    //    denied-data leakage, while `SELECT t.id, ...` STILL returns Row 1 cleanly!
    let mut deny_only_spec = PolicySpec::from_path(&base_policy_path).unwrap();
    deny_only_spec.data.allowed_fields = None;
    if let Some(r) = deny_only_spec.tools.tool_rules.get_mut("query_sql") {
        r.allowed_fields = None;
    }
    let deny_only_policy_path = work_dir.path().join("c2_deny_only_policy.toml");
    fs::write(
        &deny_only_policy_path,
        toml::to_string_pretty(&deny_only_spec).unwrap(),
    )
    .unwrap();

    let (c2_deny_resps, c2_deny_fwd, c2_deny_receipt) = run_pg_proxy_session_calls(
        &pg,
        work_dir.path(),
        &deny_only_policy_path,
        &upstream_script,
        &[
            ("query_sql", json!({ "sql": c2_paren_sql })),
            ("query_sql", json!({ "sql": c2_proj_sql })),
            ("query_sql", json!({ "sql": c2_where_sql })),
            ("query_sql", json!({ "sql": c2_legit_qualified_sql })),
        ],
        None,
        None,
    );
    // (t).to_json blocked pre-forward even with allowed_fields = None
    let (v_paren, c_paren) = verdict(&c2_deny_resps[0]);
    assert_eq!(v_paren, "BLOCKED");
    assert!(
        c_paren.iter().any(|c| c == "sql_unsupported_expr_blocked"),
        "expected sql_unsupported_expr_blocked for (t).to_json, got {c_paren:?}"
    );
    // t.to_json::text projection & WHERE had `t.` stripped -> PG17 rejected non-existent column `to_json`
    for idx in [1usize, 2usize] {
        let resp_str = serde_json::to_string(&c2_deny_resps[idx]).unwrap();
        assert!(
            c2_deny_resps[idx].get("error").is_some(),
            "PG17 must reject qualifier-stripped `to_json` column (redacted RPC error): {resp_str}"
        );
        for forbidden in ["ACME RISK", "021000021", "pending lawsuit", "to_json"] {
            assert!(
                !resp_str.contains(forbidden),
                "C2 deny-only response leaked '{forbidden}': {resp_str}"
            );
        }
    }
    for fwd_msg in &c2_deny_fwd {
        let fwd_sql = fwd_msg
            .pointer("/params/arguments/sql")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(
            !fwd_sql.contains("t."),
            "every forwarded SQL under deny-only policy must strip `t.`: {fwd_sql}"
        );
    }
    assert_eq!(c2_deny_receipt.summary.upstream_errors_redacted, 2);
    // Legitimate qualified query STILL succeeds cleanly on live PG17 under deny-only policy!
    let deny_legit_rows = c2_deny_resps[3]
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("live PG17 rows for qualified query under deny-only policy");
    assert_eq!(
        deny_legit_rows.len(),
        3,
        "expected 3 in-window acme rows: {deny_legit_rows:?}"
    );
    assert!(deny_legit_rows.iter().any(|r| r["id"] == json!(1)));
    assert!(deny_legit_rows
        .iter()
        .all(|r| r["account_id"] == json!("acct_acme")));

    // =========================================================================
    // M7: PostgreSQL `OPERATOR(pg_catalog.+)` custom operator bypass
    // =========================================================================
    let m7_plus_sql = format!(
        "SELECT id, account_id, invoice_date, (total OPERATOR(pg_catalog.+) 1) AS total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 25"
    );
    let m7_eq_sql = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' AND status OPERATOR(pg_catalog.=) 'paid' LIMIT 25"
    );
    let raw_m7_plus = pg.raw_psql_json_rows(&m7_plus_sql);
    assert_eq!(
        raw_m7_plus.as_array().unwrap()[0]["total"],
        json!(101),
        "raw PG17 MUST execute OPERATOR(pg_catalog.+) and compute 100 + 1 = 101: {raw_m7_plus}"
    );
    let raw_m7_eq = pg.raw_psql_json_rows(&m7_eq_sql);
    assert_eq!(
        raw_m7_eq.as_array().unwrap().len(),
        1,
        "raw PG17 MUST execute OPERATOR(pg_catalog.=): {raw_m7_eq}"
    );

    let (m7_resps, m7_fwd, _) = run_pg_proxy_session_calls(
        &pg,
        work_dir.path(),
        &base_policy_path,
        &upstream_script,
        &[
            ("query_sql", json!({ "sql": m7_plus_sql })),
            ("query_sql", json!({ "sql": m7_eq_sql })),
        ],
        None,
        None,
    );
    assert!(
        m7_fwd.is_empty(),
        "zero OPERATOR(...) queries may reach PG17"
    );
    for (idx, label) in [
        (0usize, "OPERATOR(pg_catalog.+)"),
        (1usize, "OPERATOR(pg_catalog.=)"),
    ] {
        let (v, codes) = verdict(&m7_resps[idx]);
        assert_eq!(v, "BLOCKED", "M7 ({label}) MUST be blocked");
        assert!(
            codes
                .iter()
                .any(|c| c == "sql_unsupported_operator_blocked"),
            "expected sql_unsupported_operator_blocked for {label}, got {codes:?}"
        );
    }

    // =========================================================================
    // H7: Cross-column date smuggling (`updated_at >= ... AND invoice_date <= ...`)
    //     when `date_column = None`
    // =========================================================================
    let mut h7_spec = PolicySpec::from_path(&base_policy_path).unwrap();
    h7_spec.time.max_lookback_days = Some(30);
    h7_spec.time.max_date = Some(utc_date(Timestamp::now()));
    let h7_fields: BTreeSet<String> = [
        "id",
        "account_id",
        "invoice_date",
        "updated_at",
        "total",
        "status",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    if let Some(r) = h7_spec.tools.tool_rules.get_mut("query_sql") {
        r.date_column = None;
        r.allowed_fields = Some(h7_fields);
        r.max_lookback_days = Some(30);
    }
    let h7_policy_path = work_dir.path().join("h7_cross_col_date_policy.toml");
    fs::write(&h7_policy_path, toml::to_string_pretty(&h7_spec).unwrap()).unwrap();

    let h7_split_sql = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND updated_at >= '{d_30_str}' AND invoice_date <= '{today_str}' LIMIT 25"
    );
    let h7_mixed_bad_sql = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2019-01-01' AND updated_at >= '{d_30_str}' AND updated_at <= '{today_str}' LIMIT 25"
    );
    let h7_single_col_ok_sql = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{d_30_str}' AND invoice_date <= '{today_str}' LIMIT 25"
    );

    // Raw PG17 proof: splitting lower bound onto `updated_at` (`now()`) and upper bound onto
    // `invoice_date` genuinely pulls out-of-window 2019 Row 2 and 31d-old Row 5!
    let raw_h7_split = serde_json::to_string(&pg.raw_psql_json_rows(&h7_split_sql)).unwrap();
    assert!(
        raw_h7_split.contains("2019-03-01") && raw_h7_split.contains("old_31d_utc"),
        "raw PG17 MUST leak 2019 Row 2 and 31d-old Row 5 on cross-column date split: {raw_h7_split}"
    );

    let (h7_resps, h7_fwd, _) = run_pg_proxy_session_calls(
        &pg,
        work_dir.path(),
        &h7_policy_path,
        &upstream_script,
        &[
            ("query_sql", json!({ "sql": h7_split_sql })),
            ("query_sql", json!({ "sql": h7_mixed_bad_sql })),
            ("query_sql", json!({ "sql": h7_single_col_ok_sql })),
        ],
        None,
        None,
    );
    let (v_split, c_split) = verdict(&h7_resps[0]);
    assert_eq!(
        v_split, "BLOCKED",
        "H7 split cross-column date query MUST be blocked: {c_split:?}"
    );
    let (v_mixed, c_mixed) = verdict(&h7_resps[1]);
    assert_eq!(v_mixed, "BLOCKED");
    assert!(
        c_mixed.iter().any(|c| c == "sql_date_before_horizon"),
        "H7 mixed violating date column MUST report sql_date_before_horizon, got {c_mixed:?}"
    );
    assert_eq!(verdict(&h7_resps[2]).0, "FORWARDED");
    assert_eq!(
        h7_fwd.len(),
        1,
        "only single-column bounded query may reach live PG17"
    );
    let h7_ok_rows = h7_resps[2]
        .pointer("/result/structuredContent/rows")
        .and_then(|v| v.as_array())
        .expect("live PG17 rows for single-column bounded query");
    assert_eq!(h7_ok_rows.len(), 1);
    assert_eq!(h7_ok_rows[0]["id"], json!(1));
}
