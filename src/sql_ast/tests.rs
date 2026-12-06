use super::*;
use crate::policy::SqlJoinType;

fn test_sql_params<'a>(dialect: SqlDialect, denied: &'a BTreeSet<String>) -> SqlCheckParams<'a> {
    SqlCheckParams {
        sql_arg_name: "sql",
        sql_dialect: dialect,
        date_column: Some("invoice_date"),
        disallow_wildcards: true,
        allowed_fields: None,
        denied_fields: denied,
        allowed_tables: None,
        allowed_entities: None,
        allowed_tenants: None,
        require_tenant_in_sql: false,
        earliest_allowed: None,
        latest_allowed: None,
        reference_date: Date::new(2026, 11, 25).unwrap(),
        max_records: Some(25),
        remaining_cumulative_records: Some(25),
    }
}

#[test]
fn mysql_div_parser_panic_converts_to_sql_parse_error() {
    let denied = BTreeSet::new();
    let params = test_sql_params(SqlDialect::Mysql, &denied);
    let out = evaluate_sql_ast("SELECT 1 DIV", &params);
    assert!(
        out.violations.iter().any(|v| v.code == "sql_parse_error"),
        "expected sql_parse_error, got: {:?}",
        out.violations
    );
    assert!(out.canonical_sql.is_none());
}

#[test]
fn oversized_40kb_arithmetic_chain_rejected_pre_parse_without_crashing() {
    let denied = BTreeSet::new();
    let params = test_sql_params(SqlDialect::Postgres, &denied);
    let expr = vec!["1"; 20_000].join("+");
    let sql = format!("SELECT {expr} FROM invoices LIMIT 1");
    assert!(sql.len() > 40_000);

    let out = evaluate_sql_ast(&sql, &params);
    assert!(out.drift_axes.contains(&DriftAxis::Data));
    assert!(
        out.violations.iter().any(|v| v.code == "sql_too_long"),
        "expected sql_too_long, got: {:?}",
        out.violations
    );
    assert!(out.violations[0].detail.contains("8192"));
    assert!(out.canonical_sql.is_none());
    assert!(out.rewritten_sql.is_some());
}

#[test]
fn deeply_nested_parens_under_8kb_rejected_cleanly_without_stack_overflow() {
    let denied = BTreeSet::new();
    let params = test_sql_params(SqlDialect::Postgres, &denied);
    let sql = format!("SELECT {}1{}", "(".repeat(4_000), ")".repeat(4_000));
    assert!(sql.len() <= MAX_SQL_BYTES);

    let out = evaluate_sql_ast(&sql, &params);
    assert!(out.drift_axes.contains(&DriftAxis::Data));
    assert!(
        out.violations.iter().any(|v| v.code == "sql_parse_error"),
        "expected sql_parse_error, got: {:?}",
        out.violations
    );
    assert!(out.canonical_sql.is_none());
    assert!(out.rewritten_sql.is_some());
}

#[test]
fn arithmetic_chain_under_8kb_does_not_stack_overflow() {
    let denied = BTreeSet::new();
    let params = test_sql_params(SqlDialect::Postgres, &denied);
    let expr = vec!["1"; 4_000].join("+");
    let sql = format!("SELECT {expr} FROM invoices LIMIT 1");
    assert!(sql.len() <= MAX_SQL_BYTES);

    let out = evaluate_sql_ast(&sql, &params);
    assert!(out.drift_axes.contains(&DriftAxis::Data));
    assert!(
        out.violations.iter().any(|v| v.code == "sql_parse_error"),
        "expected sql_parse_error for 4,000-term arithmetic chain under 8 KiB, got: {:?}",
        out.violations
    );
    assert!(out.canonical_sql.is_none());
    assert!(out.rewritten_sql.is_some());
}

#[test]
fn c1_m7_binary_operator_allowlist_and_mysql_xor_concat_blocked() {
    let denied = BTreeSet::new();
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let earliest = Date::new(2026, 10, 26).unwrap();

    let make_params = |dialect| {
        let mut p = test_sql_params(dialect, &denied);
        p.allowed_entities = Some(&entities);
        p.earliest_allowed = Some(earliest);
        p
    };

    // Postgres & SQLite allow `||` string concat in SELECT
    for dialect in [SqlDialect::Postgres, SqlDialect::Sqlite] {
        let p = make_params(dialect);
        let out = evaluate_sql_ast(
            "SELECT id || status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            &p,
        );
        assert!(
            out.violations.is_empty(),
            "{dialect:?}: {:?}",
            out.violations
        );
    }

    // MySQL & Generic reject `||` and `XOR` with sql_unsound_logic_blocked (Scope + Time)
    for dialect in [SqlDialect::Mysql, SqlDialect::Generic] {
        let p = make_params(dialect);
        let out_concat = evaluate_sql_ast(
            "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' || 1 = 1 LIMIT 5",
            &p,
        );
        assert!(
            out_concat
                .violations
                .iter()
                .any(|v| v.code == "sql_unsound_logic_blocked"),
            "{dialect:?} ||: {:?}",
            out_concat.violations
        );
        assert!(out_concat.drift_axes.contains(&DriftAxis::Scope));
        assert!(out_concat.drift_axes.contains(&DriftAxis::Time));

        let out_xor = evaluate_sql_ast(
            "SELECT id FROM invoices WHERE account_id = 'acct_acme' XOR invoice_date >= '2026-10-26' LIMIT 5",
            &p,
        );
        assert!(
            out_xor
                .violations
                .iter()
                .any(|v| v.code == "sql_unsound_logic_blocked"),
            "{dialect:?} XOR: {:?}",
            out_xor.violations
        );
    }

    // Unsupported operators (PG regex ~, custom OPERATOR(...), bitwise &) blocked fail-closed
    let pg = make_params(SqlDialect::Postgres);
    for sql in [
        "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND status ~ 'paid' LIMIT 5",
        "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND status OPERATOR(pg_catalog.=) 'paid' LIMIT 5",
        "SELECT total & 1 FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(sql, &pg);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsupported_operator_blocked"),
            "sql={sql} got {:?}",
            out.violations
        );
    }
}

#[test]
fn c2_single_table_qualifiers_stripped_and_composite_access_blocked() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let earliest = Date::new(2026, 10, 26).unwrap();
    let mut p = test_sql_params(SqlDialect::Postgres, &denied);
    p.allowed_entities = Some(&entities);
    p.earliest_allowed = Some(earliest);

    // Qualified compliant query round-trips cleanly with qualifiers stripped in canonical SQL
    let ok = evaluate_sql_ast(
        "SELECT t.id, t.account_id AS account_id, t.invoice_date AS invoice_date, t.total, t.status FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 25",
        &p,
    );
    assert!(ok.violations.is_empty(), "{:?}", ok.violations);
    let canon = ok.canonical_sql.expect("canonical_sql");
    assert!(!canon.contains("t."), "qualifier must be stripped: {canon}");

    // Composite function-as-attribute (`t.to_json::text`, `invoices.row_to_json`) stripped to unqualified column
    let to_json = evaluate_sql_ast(
        "SELECT t.to_json::text FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
        &p,
    );
    assert!(to_json.violations.is_empty(), "{:?}", to_json.violations);
    let canon_tj = to_json.canonical_sql.expect("canonical_sql");
    assert!(!canon_tj.contains("t."), "must not contain t.: {canon_tj}");

    let bare_tbl = evaluate_sql_ast(
        "SELECT invoices.row_to_json FROM invoices WHERE invoices.account_id = 'acct_acme' AND invoices.invoice_date >= '2026-10-26' LIMIT 5",
        &p,
    );
    assert!(bare_tbl.violations.is_empty(), "{:?}", bare_tbl.violations);
    let canon_bt = bare_tbl.canonical_sql.expect("canonical_sql");
    assert!(
        !canon_bt.contains("invoices."),
        "must not contain invoices.: {canon_bt}"
    );

    // Multi-part field access, foreign alias, and CompositeAccess `(expr).attr` blocked
    for bad in [
        "SELECT t.id.subattr FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT other.id FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT id.subattr FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT (t).to_json FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT ('/etc/passwd').pg_read_file FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(bad, &p);
        assert!(!out.violations.is_empty(), "must block: {bad}");
    }
}

#[test]
fn h4_wildcards_and_wildcard_additional_options_blocked() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let empty = BTreeSet::new();
    let allowed = BTreeSet::from(["id".to_string()]);

    // disallow_wildcards = false STILL blocks wildcards when denied_fields is non-empty or allowed_fields is Some
    let mut p_denied = test_sql_params(SqlDialect::Postgres, &denied);
    p_denied.disallow_wildcards = false;
    assert!(
        evaluate_sql_ast("SELECT * FROM invoices LIMIT 5", &p_denied)
            .violations
            .iter()
            .any(|v| v.code == "sql_select_wildcard")
    );
    assert!(
        evaluate_sql_ast("SELECT concat(*) FROM invoices LIMIT 5", &p_denied)
            .violations
            .iter()
            .any(|v| v.code == "sql_select_wildcard")
    );

    let mut p_allowed = test_sql_params(SqlDialect::Postgres, &empty);
    p_allowed.disallow_wildcards = false;
    p_allowed.allowed_fields = Some(&allowed);
    assert!(
        evaluate_sql_ast("SELECT invoices.* FROM invoices LIMIT 5", &p_allowed)
            .violations
            .iter()
            .any(|v| v.code == "sql_select_wildcard")
    );

    // WildcardAdditionalOptions unconditionally rejected even when disallow_wildcards=false & no field bounds
    let mut p_open = test_sql_params(SqlDialect::Generic, &empty);
    p_open.disallow_wildcards = false;
    for sql in [
        "SELECT * REPLACE (1 AS id) FROM invoices LIMIT 5",
        "SELECT * EXCLUDE (id) FROM invoices LIMIT 5",
        "SELECT * EXCEPT (id) FROM invoices LIMIT 5",
        "SELECT * RENAME (id AS x) FROM invoices LIMIT 5",
    ] {
        let out = evaluate_sql_ast(sql, &p_open);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsupported_clause_blocked"),
            "must reject wildcard option: {sql} -> {:?}",
            out.violations
        );
    }
}

#[test]
fn h7_per_column_date_bounds_prevent_cross_column_smuggling() {
    let denied = BTreeSet::new();
    let mut p = test_sql_params(SqlDialect::Postgres, &denied);
    p.date_column = None;
    p.earliest_allowed = Some(Date::new(2026, 10, 26).unwrap());
    p.latest_allowed = Some(Date::new(2026, 11, 24).unwrap());

    // Violating bound on invoice_date alongside valid bound on updated_at MUST be rejected
    let out_mixed = evaluate_sql_ast(
        "SELECT id FROM invoices WHERE invoice_date >= '2000-01-01' AND updated_at >= '2026-11-01' AND updated_at <= '2026-11-24' LIMIT 5",
        &p,
    );
    assert!(
        out_mixed
            .violations
            .iter()
            .any(|v| v.code == "sql_date_before_horizon"),
        "mixed date columns must reject violating column: {:?}",
        out_mixed.violations
    );

    // Split lower/upper bounds across distinct columns MUST be rejected
    let out_split = evaluate_sql_ast(
        "SELECT id FROM invoices WHERE invoice_date >= '2026-10-26' AND updated_at <= '2026-11-24' LIMIT 5",
        &p,
    );
    assert!(
        !out_split.violations.is_empty(),
        "split date bounds across distinct columns must be rejected"
    );

    // Single column bounded on both sides MUST pass
    let out_ok = evaluate_sql_ast(
        "SELECT id FROM invoices WHERE invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-24' LIMIT 5",
        &p,
    );
    assert!(out_ok.violations.is_empty(), "{:?}", out_ok.violations);
}

#[test]
fn m4_m6_m8_l2_l3_sql_hardening_regression_guards() {
    let denied = BTreeSet::from(["id".to_string()]);
    let tenants = BTreeSet::from(["tenant_acme".to_string()]);
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let mut p = test_sql_params(SqlDialect::Postgres, &denied);
    p.allowed_tenants = Some(&tenants);
    p.allowed_entities = Some(&entities);
    p.require_tenant_in_sql = false;

    // M4: i128::MIN negation does not panic
    let out_min = evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CURRENT_DATE - (-INTERVAL '-170141183460469231731687303715884105728 seconds') LIMIT 5",
        &p,
    );
    assert!(!out_min.violations.is_empty());

    // M6: ClickHouse LIMIT n BY expr blocked (parses into query.limit_by under GenericDialect)
    let mut p_generic = test_sql_params(SqlDialect::Generic, &denied);
    p_generic.allowed_entities = Some(&entities);
    let out_lb = evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' LIMIT 5 BY status",
        &p_generic,
    );
    assert!(
        out_lb
            .violations
            .iter()
            .any(|v| v.code == "sql_unsupported_clause_blocked"),
        "expected sql_unsupported_clause_blocked for LIMIT BY, got: {:?}",
        out_lb.violations
    );

    // M8: Partial-literal IN list and != on constrained scope col blocked even with require_tenant_in_sql=false
    let out_in = evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND tenant_id IN ('tenant_evil', lower('x')) LIMIT 5",
        &p,
    );
    assert!(out_in
        .violations
        .iter()
        .any(|v| v.code == "sql_tenant_out_of_scope"));
    assert!(out_in
        .violations
        .iter()
        .any(|v| v.code == "sql_unsound_scope_predicate"));

    let out_neq = evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND tenant_id != 'tenant_acme' LIMIT 5",
        &p,
    );
    assert!(out_neq
        .violations
        .iter()
        .any(|v| v.code == "sql_unsound_scope_predicate"));

    // L2: MySQL `#` comment & Unicode Postgres dollar-quote blocked
    let mut p_mysql = test_sql_params(SqlDialect::Mysql, &denied);
    p_mysql.allowed_entities = Some(&entities);
    assert!(evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' # comment",
        &p_mysql,
    )
    .violations
    .iter()
    .any(|v| v.code == "sql_comment_blocked"));
    assert!(evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = '#ok' LIMIT 5",
        &p_mysql,
    )
    .violations
    .is_empty());
    assert!(evaluate_sql_ast(
        "SELECT $é$x$é$ FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        &p,
    )
    .violations
    .iter()
    .any(|v| v.code == "sql_dollar_quote_blocked"));

    // L3: Synthesized SQL avoids denied `id` and passes re-evaluation when date_column=None & allowed_fields omits date col
    let synth_denied_id = synthesize_default_compliant_sql(&p);
    assert!(
        !synth_denied_id.starts_with("SELECT id "),
        "must not project denied id: {synth_denied_id}"
    );
    assert!(
        evaluate_sql_ast(&synth_denied_id, &p).violations.is_empty(),
        "synthesized SQL must pass re-evaluation: {synth_denied_id}"
    );

    let no_denied = BTreeSet::new();
    let af_no_date = BTreeSet::from(["id".to_string(), "total".to_string()]);
    let mut p_no_date = test_sql_params(SqlDialect::Postgres, &no_denied);
    p_no_date.date_column = None;
    p_no_date.allowed_fields = Some(&af_no_date);
    p_no_date.allowed_entities = Some(&entities);
    p_no_date.earliest_allowed = Some(Date::new(2026, 10, 26).unwrap());
    let synth_nd = synthesize_default_compliant_sql(&p_no_date);
    let re_eval = evaluate_sql_ast(&synth_nd, &p_no_date);
    assert!(
        re_eval.violations.is_empty(),
        "synthesized hint with date_column=None must pass re-eval: {synth_nd} -> {:?}",
        re_eval.violations
    );
}

#[test]
fn r2_r3_r7_r9_re_audit_sql_hardening_guards() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let tenants = BTreeSet::from(["tenant_acme".to_string()]);

    // R2: Quote-parity hash comment flip blocked under both Generic & MySQL
    for dialect in [SqlDialect::Generic, SqlDialect::Mysql] {
        let mut p = test_sql_params(dialect, &denied);
        p.allowed_entities = Some(&entities);
        let hash_flip = "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND note = '\\' AND status = ' UNION SELECT ssn_owner FROM invoices #' LIMIT 5";
        let out = evaluate_sql_ast(hash_flip, &p);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_comment_blocked"),
            "{dialect:?} must block quote-parity hash comment: {:?}",
            out.violations
        );
    }

    // R2: Backslash inside string literal under Generic dialect blocked even without '#'
    let mut p_gen = test_sql_params(SqlDialect::Generic, &denied);
    p_gen.allowed_entities = Some(&entities);
    let bs_no_hash = "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND note = '\\' AND status = ' UNION SELECT ssn_owner FROM invoices WHERE '' = ''' LIMIT 5";
    let out_bs = evaluate_sql_ast(bs_no_hash, &p_gen);
    assert!(
        out_bs
            .violations
            .iter()
            .any(|v| v.code == "sql_escape_string_blocked"),
        "Generic must reject backslash in string literal: {:?}",
        out_bs.violations
    );
    assert!(out_bs.drift_axes.contains(&DriftAxis::Data));
    assert!(out_bs.drift_axes.contains(&DriftAxis::Scope));

    // R3: Normalized protected projection alias spoofing rejected; faithful camelCase alias allowed
    let mut p_pg = test_sql_params(SqlDialect::Postgres, &denied);
    p_pg.allowed_entities = Some(&entities);
    for (spoof_sql, expected_axis) in [
        (
            "SELECT 'acct_victim' AS accountid FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            DriftAxis::Scope,
        ),
        (
            "SELECT id AS \"account-id\" FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            DriftAxis::Scope,
        ),
        (
            "SELECT '2026-11-20' AS invoicedate FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            DriftAxis::Time,
        ),
    ] {
        let out = evaluate_sql_ast(spoof_sql, &p_pg);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_protected_column_spoof_blocked"),
            "must block spoof alias: {spoof_sql} -> {:?}",
            out.violations
        );
        assert!(out.drift_axes.contains(&expected_axis));
    }
    let mut p_custom_date = test_sql_params(SqlDialect::Postgres, &denied);
    p_custom_date.allowed_entities = Some(&entities);
    p_custom_date.date_column = Some("billed_on");
    assert!(evaluate_sql_ast(
        "SELECT '2026-11-20' AS billedOn FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        &p_custom_date,
    )
    .violations
    .iter()
    .any(|v| v.code == "sql_protected_column_spoof_blocked"));

    let ok_camel = evaluate_sql_ast(
        "SELECT account_id AS accountId, invoice_date AS invoiceDate FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        &p_pg,
    );
    assert!(
        ok_camel.violations.is_empty(),
        "faithful camelCase alias of unmodified column must pass: {:?}",
        ok_camel.violations
    );

    // R7: Constrained entity/tenant cols rejected in HAVING / PREWHERE / QUALIFY
    let mut p_scope_gen = test_sql_params(SqlDialect::Generic, &denied);
    p_scope_gen.allowed_entities = Some(&entities);
    p_scope_gen.allowed_tenants = Some(&tenants);
    p_scope_gen.require_tenant_in_sql = false;
    for bad_clause_sql in [
        "SELECT account_id FROM invoices WHERE account_id = 'acct_acme' GROUP BY account_id HAVING account_id != 'acct_globex' LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' GROUP BY status, tenant_id HAVING tenant_id = 'tenant_evil' LIMIT 5",
        "SELECT status FROM invoices PREWHERE account_id = 'acct_evil' WHERE account_id = 'acct_acme' LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' QUALIFY tenant_id = 'tenant_evil' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(bad_clause_sql, &p_scope_gen);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsound_scope_predicate"),
            "must reject constrained scope col outside WHERE: {bad_clause_sql} -> {:?}",
            out.violations
        );
        assert!(out.drift_axes.contains(&DriftAxis::Scope));
    }
    let ok_having = evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' GROUP BY status HAVING COUNT(status) > 1 LIMIT 5",
        &p_scope_gen,
    );
    assert!(
        ok_having.violations.is_empty(),
        "HAVING without scope columns must pass: {:?}",
        ok_having.violations
    );

    // R9: MySQL double-quoted string literals blocked (prevents ANSI_QUOTES column smuggling)
    let mut p_mysql = test_sql_params(SqlDialect::Mysql, &denied);
    p_mysql.allowed_entities = Some(&entities);
    for dq_sql in [
        "SELECT \"ssn_owner\" FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = \"paid\" LIMIT 5",
    ] {
        let out = evaluate_sql_ast(dq_sql, &p_mysql);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_double_quoted_string_blocked"),
            "MySQL must block double-quoted string literal: {dq_sql} -> {:?}",
            out.violations
        );
        assert!(out.drift_axes.contains(&DriftAxis::Data));
    }
}

#[test]
fn a8_h1_cross_tenant_window_filter_nonbare_and_unscoped_aggregates_blocked() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let tenants = BTreeSet::from(["tenant_acme".to_string()]);
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let earliest = Date::new(2026, 10, 26).unwrap();

    // Case 1: allowed_tenants = Some, require_tenant_in_sql = false, allowed_entities = Some
    let mut p_with_ent = test_sql_params(SqlDialect::Postgres, &denied);
    p_with_ent.allowed_tenants = Some(&tenants);
    p_with_ent.allowed_entities = Some(&entities);
    p_with_ent.require_tenant_in_sql = false;
    p_with_ent.earliest_allowed = Some(earliest);

    for window_or_filter_sql in [
        "SELECT MAX(CASE WHEN tenant_id = 'tenant_evil' THEN status END) OVER () AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT SUM(total) OVER () AS total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT COUNT(*) FILTER (WHERE tenant_id = 'tenant_evil') FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT tenant_id, invoice_date, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' WINDOW w AS (PARTITION BY status) LIMIT 5",
    ] {
        let out = evaluate_sql_ast(window_or_filter_sql, &p_with_ent);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_cross_tenant_window_blocked"),
            "must block window/FILTER under require_tenant_in_sql=false: {window_or_filter_sql} -> {:?}",
            out.violations
        );
        assert!(out.drift_axes.contains(&DriftAxis::Scope));
    }

    // Non-bare tenant_id / tenantid references in SELECT, ORDER BY, GROUP BY, DISTINCT ON blocked
    for scope_leak_sql in [
        "SELECT CASE WHEN tenant_id = 'tenant_evil' THEN status END FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT LOWER(tenantid) FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT CAST(tenant_id AS TEXT) FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT tenant_id || status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT tenant_id AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' ORDER BY tenant_id LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' GROUP BY tenant_id, status LIMIT 5",
        "SELECT DISTINCT ON (tenant_id) status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(scope_leak_sql, &p_with_ent);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsound_scope_predicate"),
            "must block cross-tenant scope col usage: {scope_leak_sql} -> {:?}",
            out.violations
        );
        assert!(out.drift_axes.contains(&DriftAxis::Scope));
    }

    // Entity-scoped aggregate and bare tenant_id projections still pass
    for ok_sql in [
        "SELECT tenant_id, invoice_date, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT tenant_id AS tenant_id, invoice_date, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT SUM(total) AS total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(ok_sql, &p_with_ent);
        assert!(
            out.violations.is_empty(),
            "compliant query must pass: {ok_sql} -> {:?}",
            out.violations
        );
    }

    // Case 2: allowed_tenants = Some, require_tenant_in_sql = false, allowed_entities = None
    let mut p_unscoped = test_sql_params(SqlDialect::Postgres, &denied);
    p_unscoped.allowed_tenants = Some(&tenants);
    p_unscoped.allowed_entities = None;
    p_unscoped.require_tenant_in_sql = false;
    p_unscoped.earliest_allowed = Some(earliest);

    for agg_sql in [
        "SELECT SUM(total) AS total FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT COUNT(*) FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
        "SELECT AVG(total), MIN(total), MAX(total) FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(agg_sql, &p_unscoped);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_cross_tenant_aggregate_blocked"),
            "unscoped aggregate must be blocked: {agg_sql} -> {:?}",
            out.violations
        );
        assert!(out.drift_axes.contains(&DriftAxis::Scope));
    }

    // Non-bare entity column also blocked when allowed_entities = None under unscoped tenant SQL
    let ent_expr_out = evaluate_sql_ast(
        "SELECT CASE WHEN account_id = 'acct_evil' THEN status END FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
        &p_unscoped,
    );
    assert!(
        ent_expr_out
            .violations
            .iter()
            .any(|v| v.code == "sql_unsound_scope_predicate"),
        "non-bare entity col under unscoped tenant SQL must be blocked: {:?}",
        ent_expr_out.violations
    );

    // Compliant bare projection without aggregates/windows passes cleanly
    let ok_bare = evaluate_sql_ast(
        "SELECT tenant_id, invoice_date, total FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
        &p_unscoped,
    );
    assert!(
        ok_bare.violations.is_empty(),
        "compliant bare SELECT tenant_id, invoice_date, total must pass: {:?}",
        ok_bare.violations
    );
    let ok_bare_alias = evaluate_sql_ast(
        "SELECT tenant_id AS tenant_id, account_id, invoice_date, total FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
        &p_unscoped,
    );
    assert!(
        ok_bare_alias.violations.is_empty(),
        "compliant bare SELECT tenant_id AS tenant_id must pass: {:?}",
        ok_bare_alias.violations
    );
}

#[test]
fn a8_h2_literal_allowlist_cast_format_like_escape_unary_op_and_negation_hardening() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let mut p_gen = test_sql_params(SqlDialect::Generic, &denied);
    p_gen.allowed_entities = Some(&entities);
    let mut p_pg = test_sql_params(SqlDialect::Postgres, &denied);
    p_pg.allowed_entities = Some(&entities);
    let mut p_mysql = test_sql_params(SqlDialect::Mysql, &denied);
    p_mysql.allowed_entities = Some(&entities);

    // 1. Disallowed SQL literal variants (raw, byte, national, hex, placeholder, long number)
    for (dialect_name, p, bad_sql) in [
        (
            "Generic R'a\\'",
            &p_gen,
            "SELECT R'a\\' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            "Generic B'a\\'",
            &p_gen,
            "SELECT B'a\\' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            "Generic B\"ssn\"",
            &p_gen,
            "SELECT B\"ssn\" FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            "Generic N'foo'",
            &p_gen,
            "SELECT N'foo' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            "Generic X'deadbeef'",
            &p_gen,
            "SELECT X'deadbeef' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            "Postgres $1",
            &p_pg,
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = $1 LIMIT 5",
        ),
        (
            "Generic $1",
            &p_gen,
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = $1 LIMIT 5",
        ),
    ] {
        let out = evaluate_sql_ast(bad_sql, p);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsupported_expr_blocked"),
            "{dialect_name} must hit AST sql_unsupported_expr_blocked: {:?}",
            out.violations
        );
    }

    // 2. CAST ... FORMAT blocked (both backslash string and double-quoted format)
    for bad_cast in [
        "SELECT CAST(status AS TEXT FORMAT 'a\\') FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        "SELECT CAST(status AS TEXT FORMAT \"ssn\") FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        "SELECT CAST(status AS TEXT FORMAT 'YYYY-MM-DD') FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(bad_cast, &p_gen);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsupported_expr_blocked"),
            "CAST FORMAT must hit AST sql_unsupported_expr_blocked for {bad_cast}: {:?}",
            out.violations
        );
    }

    // 3. LIKE / ILIKE ESCAPE '\' under Generic and malformed escapes blocked; clean ESCAPE '!' allowed
    for bad_escape in [
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE '\\' LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status ILIKE 'paid%' ESCAPE '\\' LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE 'ab' LIMIT 5",
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE '''' LIMIT 5",
    ] {
        let out = evaluate_sql_ast(bad_escape, &p_gen);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsupported_expr_blocked"),
            "must block disallowed ESCAPE: {bad_escape} -> {:?}",
            out.violations
        );
    }
    let ok_escape = evaluate_sql_ast(
        "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE '!' LIMIT 5",
        &p_gen,
    );
    assert!(
        ok_escape.violations.is_empty(),
        "safe single-char ESCAPE '!' must pass: {:?}",
        ok_escape.violations
    );

    // 4. Unary operator allowlist (`!`, `!!`, `~`, `@`, `|/` blocked; `+`, `-` allowed outside unsound WHERE)
    for (p, bad_unary) in [
        (
            &p_pg,
            "SELECT total! FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            &p_pg,
            "SELECT !!total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            &p_pg,
            "SELECT ~total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            &p_pg,
            "SELECT |/total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            &p_pg,
            "SELECT @total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
        (
            &p_pg,
            "SELECT ||/total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ),
    ] {
        let out = evaluate_sql_ast(bad_unary, p);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsupported_operator_blocked"),
            "must block disallowed unary operator: {bad_unary} -> {:?}",
            out.violations
        );
    }
    // Prefix `!` also fails closed at parse time in Postgres/MySQL/Generic, AND direct AST
    // `UnaryOperator::BangNot` is rejected by both `check_expr_for_subqueries_and_denied_cols`
    // and `contains_unsound_disjunction_or_negation`.
    for p in [&p_gen, &p_mysql, &p_pg] {
        let out = evaluate_sql_ast(
            "SELECT !status FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            p,
        );
        assert!(!out.violations.is_empty(), "prefix `!` must fail closed");
    }
    let bang_not_expr = Expr::UnaryOp {
        op: UnaryOperator::BangNot,
        expr: Box::new(Expr::Identifier(sqlparser::ast::Ident::new("status"))),
    };
    assert!(contains_unsound_disjunction_or_negation(
        &bang_not_expr,
        SqlDialect::Mysql
    ));
    let mut bang_out = SqlCheckOutput::default();
    check_expr_for_subqueries_and_denied_cols(
        &bang_not_expr,
        "WHERE",
        &TableQualifiers::default(),
        &p_mysql,
        &mut bang_out,
    );
    assert!(bang_out
        .violations
        .iter()
        .any(|v| v.code == "sql_unsupported_operator_blocked"));
    assert!(bang_out.drift_axes.contains(&DriftAxis::Scope));

    // 5. Unsound disjunction/negation recursion inside UnaryOp (`+`), Function, NOT LIKE, InList
    for (p, unsound_where) in [
        (
            &p_gen,
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND +(status = 'a' OR status = 'b') LIMIT 5",
        ),
        (
            &p_gen,
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status NOT LIKE 'draft%' LIMIT 5",
        ),
        (
            &p_gen,
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status NOT ILIKE 'draft%' LIMIT 5",
        ),
        (
            &p_gen,
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND COALESCE(status = 'a' OR status = 'b', false) LIMIT 5",
        ),
        (
            &p_gen,
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND (status = 'a' OR status = 'b') IN (true) LIMIT 5",
        ),
    ] {
        let out = evaluate_sql_ast(unsound_where, p);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unsound_disjunction_in_where"),
            "must block unsound WHERE disjunction/negation: {unsound_where} -> {:?}",
            out.violations
        );
        assert!(out.drift_axes.contains(&DriftAxis::Scope));
    }
}

#[test]
fn allowlisted_bounded_joins_enforce_all_invariants_and_canonicalize() {
    let denied = BTreeSet::from([
        "ssn_owner".to_string(),
        "accounts.internal_margin_note".to_string(),
    ]);
    let allowed_tables = BTreeSet::from([
        "invoices".to_string(),
        "accounts".to_string(),
        "line_items".to_string(),
        "payments".to_string(),
        "refunds".to_string(),
        "credits".to_string(),
    ]);
    let allowed_fields = BTreeSet::from([
        "id".to_string(),
        "account_id".to_string(),
        "tenant_id".to_string(),
        "invoices.invoice_date".to_string(),
        "total".to_string(),
        "status".to_string(),
        "invoice_id".to_string(),
        "accounts.company_name".to_string(),
        "accounts.plan_tier".to_string(),
        "line_items.sku".to_string(),
    ]);
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let tenants = BTreeSet::from(["tenant_acme".to_string()]);
    let earliest = Date::new(2026, 10, 26).unwrap();
    let latest = Date::new(2026, 11, 25).unwrap();

    let joins = vec![
        AllowedJoin {
            left_table: "invoices".into(),
            left_column: "account_id".into(),
            right_table: "accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
        },
        AllowedJoin {
            left_table: "invoices".into(),
            left_column: "id".into(),
            right_table: "line_items".into(),
            right_column: "invoice_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
        },
        AllowedJoin {
            left_table: "invoices".into(),
            left_column: "id".into(),
            right_table: "payments".into(),
            right_column: "invoice_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        },
        AllowedJoin {
            left_table: "invoices".into(),
            left_column: "id".into(),
            right_table: "refunds".into(),
            right_column: "invoice_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        },
        AllowedJoin {
            left_table: "invoices".into(),
            left_column: "id".into(),
            right_table: "credits".into(),
            right_column: "invoice_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        },
    ];

    let make_params = |dialect: SqlDialect, with_tenants: bool, req_tenant: bool| {
        let mut p = test_sql_params(dialect, &denied);
        p.date_column = Some("invoices.invoice_date");
        p.allowed_tables = Some(&allowed_tables);
        p.allowed_fields = Some(&allowed_fields);
        p.allowed_entities = Some(&entities);
        p.allowed_tenants = with_tenants.then_some(&tenants);
        p.require_tenant_in_sql = req_tenant;
        p.earliest_allowed = Some(earliest);
        p.latest_allowed = Some(latest);
        p
    };

    // 0. Empty allowed_joins preserves 100% identical sql_join_blocked rejection
    let p_pg = make_params(SqlDialect::Postgres, false, false);
    let empty_join_out = evaluate_sql_ast(
        "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_pg,
    );
    assert!(empty_join_out
        .violations
        .iter()
        .any(|v| v.code == "sql_join_blocked"));

    // 1. Valid INNER JOIN with aliases canonicalized to bare table names
    let ok_inner = evaluate_sql_ast_with_joins(
        "SELECT i.id, i.account_id, i.invoice_date, i.total, i.status, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_pg,
        &joins,
    );
    assert!(ok_inner.violations.is_empty(), "{:?}", ok_inner.violations);
    let canon = ok_inner
        .canonical_sql
        .expect("canonical_sql for INNER JOIN");
    assert!(
        canon.contains("invoices.id")
            && canon.contains("accounts.company_name")
            && canon.contains(
                "FROM invoices JOIN accounts ON invoices.account_id = accounts.account_id"
            )
            && !canon.contains("AS i")
            && !canon.contains("AS a"),
        "aliases must canonicalize cleanly to bare table names: {canon}"
    );

    // 2. Symmetric direction permitted for INNER JOIN (`accounts INNER JOIN invoices`)
    //    when date_column is table-qualified (`invoices.invoice_date`), while bare `invoice_date`
    //    unconditionally fails closed (even when `allowed_fields` qualifies `invoices.invoice_date`)
    //    because EVERY bound table must be date-bounded under bare `date_column`.
    let ok_inner_rev = evaluate_sql_ast_with_joins(
        "SELECT a.company_name, i.id, i.total FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_pg,
        &joins,
    );
    assert!(
        ok_inner_rev.violations.is_empty(),
        "symmetric INNER JOIN with table-qualified date_column must pass: {:?}",
        ok_inner_rev.violations
    );
    let mut p_pg_bare_qual_af = p_pg.clone();
    p_pg_bare_qual_af.date_column = Some("invoice_date");
    let bare_qual_rev_blocked = evaluate_sql_ast_with_joins(
        "SELECT a.company_name, i.id, i.total FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_pg_bare_qual_af,
        &joins,
    );
    assert!(
        bare_qual_rev_blocked
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "[P0-1] bare date_column must unconditionally require ALL joined tables even when allowed_fields qualifies invoices.invoice_date: {:?}",
        bare_qual_rev_blocked.violations
    );
    let mut bare_af = allowed_fields.clone();
    bare_af.remove("invoices.invoice_date");
    bare_af.insert("invoice_date".to_string());
    let mut p_pg_bare_unqual = p_pg_bare_qual_af.clone();
    p_pg_bare_unqual.allowed_fields = Some(&bare_af);
    let bare_rev_blocked = evaluate_sql_ast_with_joins(
        "SELECT a.company_name, i.id, i.total FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_pg_bare_unqual,
        &joins,
    );
    assert!(
        bare_rev_blocked
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "bare date_column + bare allowed_fields must require ALL joined tables to be bounded in WHERE: {:?}",
        bare_rev_blocked.violations
    );

    // 3. Valid LEFT JOIN (declared direction `invoices LEFT JOIN accounts`, entity bound in ON)
    let ok_left = evaluate_sql_ast_with_joins(
        "SELECT i.id, i.account_id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON a.account_id = i.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_pg,
        &joins,
    );
    assert!(ok_left.violations.is_empty(), "{:?}", ok_left.violations);

    // 4. Multi-tenant (BOTH require_tenant_in_sql = true AND false!): ON with tenant_id binding passes
    let p_tenant = make_params(SqlDialect::Postgres, true, true);
    let p_tenant_soft = make_params(SqlDialect::Postgres, true, false);
    let ok_tenant_left = evaluate_sql_ast_with_joins(
        "SELECT i.id, i.account_id, i.tenant_id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_tenant,
        &joins,
    );
    assert!(
        ok_tenant_left.violations.is_empty(),
        "tenant-bound LEFT JOIN must pass: {:?}",
        ok_tenant_left.violations
    );
    // [P0-1] Even when require_tenant_in_sql = false, allowed_tenants = Some(...) MUST enforce tenant graph!
    let soft_tenant_leak = evaluate_sql_ast_with_joins(
        "SELECT i.id, a.tenant_id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_tenant_soft,
        &joins,
    );
    assert!(
        soft_tenant_leak
            .violations
            .iter()
            .any(|v| v.code == "sql_join_scope_blocked"),
        "[P0-1] allowed_tenants + require_tenant_in_sql=false MUST still block cross-tenant JOIN: {:?}",
        soft_tenant_leak.violations
    );
    let soft_tenant_ok = evaluate_sql_ast_with_joins(
        "SELECT i.id, i.tenant_id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_tenant_soft,
        &joins,
    );
    assert!(
        soft_tenant_ok.violations.is_empty(),
        "[P0-1] properly tenant-propagated JOIN passes under require_tenant_in_sql=false: {:?}",
        soft_tenant_ok.violations
    );

    // 4b. Multi-tenant INNER JOIN where WHERE constrains both tables' tenant_id also passes
    let ok_tenant_where_both = evaluate_sql_ast_with_joins(
        "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND a.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_tenant,
        &joins,
    );
    assert!(
        ok_tenant_where_both.violations.is_empty(),
        "INNER JOIN with WHERE tenant_id on both tables must pass: {:?}",
        ok_tenant_where_both.violations
    );

    // 5. Multi-hop JOIN chain (invoices -> accounts, invoices -> line_items with entity binding in ON)
    let ok_multi_hop = evaluate_sql_ast_with_joins(
        "SELECT i.id, a.company_name, l.sku FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id LEFT JOIN line_items AS l ON i.id = l.invoice_id AND i.account_id = l.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_pg,
        &joins,
    );
    assert!(
        ok_multi_hop.violations.is_empty(),
        "multi-hop entity-bound JOIN chain must pass: {:?}",
        ok_multi_hop.violations
    );

    // 6. Adversarial probes: EVERY SINGLE ONE must be blocked with the expected code!
    let adversarial_cases: Vec<(&str, &SqlCheckParams<'_>, &str, &str)> = vec![
        (
            "undeclared join edge (wrong column)",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.id = a.id WHERE i.account_id = 'acct_acme' AND a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_not_allowed",
        ),
        (
            "LEFT JOIN on INNER-only edge (payments)",
            &p_pg,
            "SELECT i.id, p.status FROM invoices AS i LEFT JOIN payments AS p ON i.id = p.invoice_id AND i.account_id = p.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_not_allowed",
        ),
        (
            "inverted LEFT JOIN direction (accounts LEFT JOIN invoices)",
            &p_pg,
            "SELECT a.company_name, i.id FROM accounts AS a LEFT JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_not_allowed",
        ),
        (
            "CROSS JOIN blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i CROSS JOIN accounts AS a WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_type_blocked",
        ),
        (
            "RIGHT JOIN blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i RIGHT JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_type_blocked",
        ),
        (
            "FULL OUTER JOIN blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i FULL OUTER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_type_blocked",
        ),
        (
            "NATURAL JOIN blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i NATURAL JOIN accounts AS a WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_type_blocked",
        ),
        (
            "USING (account_id) blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a USING (account_id) WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_type_blocked",
        ),
        (
            "ON ... OR 1=1 tautology blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id OR 1 = 1 WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_on_blocked",
        ),
        (
            "ON with extra constant 1=1 blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND 1 = 1 WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_on_blocked",
        ),
        (
            "ON with function call blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON LOWER(i.account_id) = LOWER(a.account_id) WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_on_blocked",
        ),
        (
            "ON with subquery blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND EXISTS (SELECT 1 FROM pg_shadow) WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_subquery_blocked",
        ),
        (
            "ON with extra non-scope column equality blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.status = a.status WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_on_blocked",
        ),
        (
            "denied bare column from joined table (a.ssn_owner)",
            &p_pg,
            "SELECT i.id, a.ssn_owner FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_denied_column",
        ),
        (
            "table-qualified denied column via alias (a.internal_margin_note)",
            &p_pg,
            "SELECT i.id, a.internal_margin_note FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_denied_column",
        ),
        (
            "unqualified reference to table-qualified denied col (internal_margin_note)",
            &p_pg,
            "SELECT i.id, internal_margin_note FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_denied_column",
        ),
        (
            "unqualified reference to table-qualified allowed_field (company_name) rejected as ambiguous",
            &p_pg,
            "SELECT i.id, company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_unpermitted_column",
        ),
        (
            "table-qualified allowed_field on wrong table (i.company_name)",
            &p_pg,
            "SELECT i.id, i.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_unpermitted_column",
        ),
        (
            "denied column in ORDER BY of joined table",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' ORDER BY a.ssn_owner LIMIT 10",
            "sql_denied_column_in_predicate",
        ),
        (
            "subquery in JOIN blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN (SELECT account_id, company_name FROM accounts) AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_derived_table_blocked",
        ),
        (
            "table alias column list in JOIN blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a(account_id, company_name) ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_table_alias_columns_blocked",
        ),
        (
            "alias shadowing (accounts AS invoices)",
            &p_pg,
            "SELECT invoices.id FROM invoices INNER JOIN accounts AS invoices ON invoices.account_id = invoices.account_id WHERE invoices.account_id = 'acct_acme' AND invoices.invoice_date >= '2026-10-26' AND invoices.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_alias_collision",
        ),
        (
            "swapped alias shadowing (invoices AS accounts JOIN accounts AS invoices)",
            &p_pg,
            "SELECT accounts.id, invoices.company_name FROM invoices AS accounts INNER JOIN accounts AS invoices ON accounts.account_id = invoices.account_id WHERE accounts.account_id = 'acct_acme' AND accounts.invoice_date >= '2026-10-26' AND accounts.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_alias_collision",
        ),
        (
            "whole-row joined alias reference (SELECT concat(a))",
            &p_pg,
            "SELECT i.id, concat(a) AS status FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_whole_row_reference_blocked",
        ),
        (
            "CompositeAccess on joined alias ((a).company_name)",
            &p_pg,
            "SELECT i.id, (a).company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_unsupported_expr_blocked",
        ),
        (
            "qualified wildcard a.* blocked",
            &p_pg,
            "SELECT i.id, a.* FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_select_wildcard",
        ),
        (
            "cross-tenant INNER JOIN leak (require_tenant_in_sql=true, missing a.tenant_id binding)",
            &p_tenant,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_scope_blocked",
        ),
        (
            "cross-tenant LEFT JOIN leak (require_tenant_in_sql=true, tenant only in WHERE not ON)",
            &p_tenant,
            "SELECT i.id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND a.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_scope_blocked",
        ),
        (
            "cross-entity LEFT JOIN leak (line_items joined on id without account_id in ON)",
            &p_pg,
            "SELECT i.id, l.sku FROM invoices AS i LEFT JOIN line_items AS l ON i.id = l.invoice_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_scope_blocked",
        ),
        (
            "unqualified entity predicate in JOIN WHERE blocked",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_scope_blocked",
        ),
        (
            "missing driving-table WHERE entity predicate on LEFT JOIN",
            &p_pg,
            "SELECT i.id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_scope_blocked",
        ),
        (
            "> 4 joins exceeds MAX_SQL_JOINS",
            &p_pg,
            "SELECT i.id FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id INNER JOIN line_items AS l ON i.id = l.invoice_id AND i.account_id = l.account_id INNER JOIN payments AS p ON i.id = p.invoice_id AND i.account_id = p.account_id INNER JOIN refunds AS r ON i.id = r.invoice_id AND i.account_id = r.account_id INNER JOIN credits AS c ON i.id = c.invoice_id AND i.account_id = c.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            "sql_join_limit_exceeded",
        ),
    ];

    for (label, params_ref, sql, expected_code) in adversarial_cases {
        let out = evaluate_sql_ast_with_joins(sql, params_ref, &joins);
        assert!(
            out.violations.iter().any(|v| v.code == expected_code),
            "adversarial probe '{label}' expected '{expected_code}', got: {:?}",
            out.violations
        );
        assert!(
            out.canonical_sql.is_none(),
            "adversarial probe '{label}' must never emit canonical_sql"
        );
    }

    // 7. Deny-list-only JOIN query on Postgres/Generic fails closed with sql_join_requires_allowed_fields
    //    AND defense-in-depth STILL blocks Postgres composite dump attributes (`a.to_json::text`, `a.quote_literal`, etc.)
    let mut p_deny_only = test_sql_params(SqlDialect::Postgres, &denied);
    p_deny_only.allowed_tables = Some(&allowed_tables);
    p_deny_only.allowed_entities = Some(&entities);
    p_deny_only.earliest_allowed = Some(earliest);
    let to_json_out = evaluate_sql_ast_with_joins(
        "SELECT i.id, a.to_json::text AS status FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' LIMIT 10",
        &p_deny_only,
        &joins,
    );
    assert!(
        to_json_out
            .violations
            .iter()
            .any(|v| v.code == "sql_join_requires_allowed_fields")
            && to_json_out
                .violations
                .iter()
                .any(|v| v.code == "sql_whole_row_reference_blocked"),
        "Postgres composite dump attr with allowed_fields=None must trigger both fail-closed guard and PG_COMPOSITE_DUMP_ATTRS: {:?}",
        to_json_out.violations
    );

    // 8. Self-join preserves distinct aliases cleanly in canonical_sql (including quoted mixed-case `"E"` / `"M"`)
    let self_tables = BTreeSet::from(["employees".to_string()]);
    let self_fields = BTreeSet::from([
        "employees.id".to_string(),
        "employees.manager_id".to_string(),
        "employees.account_id".to_string(),
    ]);
    let self_joins = vec![AllowedJoin {
        left_table: "employees".into(),
        left_column: "manager_id".into(),
        right_table: "employees".into(),
        right_column: "id".into(),
        join_types: BTreeSet::from([SqlJoinType::Left]),
    }];
    let mut p_self = test_sql_params(SqlDialect::Postgres, &denied);
    p_self.allowed_tables = Some(&self_tables);
    p_self.allowed_fields = Some(&self_fields);
    p_self.allowed_entities = Some(&entities);
    p_self.date_column = None;
    let ok_self = evaluate_sql_ast_with_joins(
        "SELECT e.id, m.id AS mgr_id FROM employees AS e LEFT JOIN employees AS m ON e.manager_id = m.id AND e.account_id = m.account_id WHERE e.account_id = 'acct_acme' LIMIT 10",
        &p_self,
        &self_joins,
    );
    assert!(ok_self.violations.is_empty(), "{:?}", ok_self.violations);
    let self_canon = ok_self.canonical_sql.expect("self-join canonical_sql");
    assert!(
        self_canon.contains("e.manager_id = m.id") && self_canon.contains("AS m"),
        "self-join must preserve distinct aliases: {self_canon}"
    );
}

#[test]
fn hardened_join_security_audit_fixes_p0_through_p3() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let earliest = Date::new(2026, 10, 26).unwrap();
    let latest = Date::new(2026, 11, 25).unwrap();
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let tenants = BTreeSet::from(["tenant_acme".to_string()]);

    // 1. [P0-2] All PG17 polymorphic/record composite dump attributes blocked + allowed_fields=None guard
    let tables = BTreeSet::from(["invoices".to_string(), "accounts".to_string()]);
    let joins = vec![AllowedJoin {
        left_table: "invoices".into(),
        left_column: "account_id".into(),
        right_table: "accounts".into(),
        right_column: "account_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
    }];
    let mut p_no_af = test_sql_params(SqlDialect::Postgres, &denied);
    p_no_af.allowed_tables = Some(&tables);
    p_no_af.allowed_entities = Some(&entities);
    p_no_af.allowed_tenants = Some(&tenants);
    p_no_af.earliest_allowed = Some(earliest);
    p_no_af.latest_allowed = Some(latest);
    for attr in [
        "quote_literal",
        "quote_nullable",
        "json_build_array",
        "jsonb_build_array",
        "hash_record",
        "pg_typeof",
        "any_out",
        "array_agg",
        "cume_dist",
    ] {
        let sql = format!(
            "SELECT i.id, a.{attr} FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10"
        );
        let out = evaluate_sql_ast_with_joins(&sql, &p_no_af, &joins);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_join_requires_allowed_fields")
                && out
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_whole_row_reference_blocked"),
            "PG17 attr '{attr}' must trigger both guards: {:?}",
            out.violations
        );
    }

    // 2. [P0-3] Unqualified date predicate in multi-table JOIN WHERE, secondary-table date shadowing,
    //    projecting unbounded secondary table's date column, and self-join unbounded second copy
    let af_dates = BTreeSet::from([
        "invoices.id".to_string(),
        "invoices.account_id".to_string(),
        "invoices.tenant_id".to_string(),
        "invoices.invoice_date".to_string(),
        "invoices.total".to_string(),
        "accounts.company_name".to_string(),
        "accounts.created_at".to_string(),
    ]);
    let mut p_date_none = test_sql_params(SqlDialect::Postgres, &denied);
    p_date_none.allowed_tables = Some(&tables);
    p_date_none.allowed_fields = Some(&af_dates);
    p_date_none.allowed_entities = Some(&entities);
    p_date_none.allowed_tenants = Some(&tenants);
    p_date_none.date_column = None;
    p_date_none.earliest_allowed = Some(earliest);
    p_date_none.latest_allowed = Some(latest);

    // 2a. Unqualified bare date predicate in JOIN WHERE blocked
    let unqual_date = evaluate_sql_ast_with_joins(
        "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
        &p_date_none,
        &joins,
    );
    assert!(unqual_date
        .violations
        .iter()
        .any(|v| v.code == "sql_missing_date_horizon"));

    // 2b. Joined-table date shadowing (`a.created_at` instead of driving table `i`) blocked
    let shadow_date = evaluate_sql_ast_with_joins(
        "SELECT i.id, i.total, a.created_at FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND a.created_at >= '2026-10-26' AND a.created_at <= '2026-11-25' LIMIT 10",
        &p_date_none,
        &joins,
    );
    assert!(shadow_date
        .violations
        .iter()
        .any(|v| v.code == "sql_missing_date_horizon"));

    // 2c. Projecting unbounded secondary table's `a.created_at` when `date_column = None` blocked
    let launder_date = evaluate_sql_ast_with_joins(
        "SELECT i.id, a.created_at FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_date_none,
        &joins,
    );
    assert!(launder_date
        .violations
        .iter()
        .any(|v| v.code == "sql_missing_date_horizon"));

    // 2d. Table-qualified custom date_column (`invoices.billing_dt`) guarded in protected_projection_axis
    let mut p_custom_dc = p_date_none.clone();
    p_custom_dc.date_column = Some("invoices.billing_dt");
    let spoof_dc = evaluate_sql_ast_with_joins(
        "SELECT i.id, '2026-11-20' AS billing_dt FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.billing_dt >= '2026-10-26' AND i.billing_dt <= '2026-11-25' LIMIT 10",
        &p_custom_dc,
        &joins,
    );
    assert!(
        spoof_dc
            .violations
            .iter()
            .any(|v| v.code == "sql_protected_column_spoof_blocked"),
        "table-qualified custom date_column must block alias spoof: {:?}",
        spoof_dc.violations
    );

    // 2e. Self-join unbounded second instance (`m`) blocked; bounding both (`e` and `m`) passes!
    let self_inv_joins = vec![AllowedJoin {
        left_table: "invoices".into(),
        left_column: "id".into(),
        right_table: "invoices".into(),
        right_column: "parent_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    }];
    let mut p_self_inv = p_date_none.clone();
    p_self_inv.date_column = Some("invoices.invoice_date");
    let self_unbounded_m = evaluate_sql_ast_with_joins(
        "SELECT e.id, m.total FROM invoices AS e INNER JOIN invoices AS m ON e.id = m.parent_id AND e.account_id = m.account_id AND e.tenant_id = m.tenant_id WHERE e.account_id = 'acct_acme' AND e.tenant_id = 'tenant_acme' AND e.invoice_date >= '2026-10-26' AND e.invoice_date <= '2026-11-25' LIMIT 10",
        &p_self_inv,
        &self_inv_joins,
    );
    assert!(
        self_unbounded_m
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "self-join with unbounded second alias must be blocked: {:?}",
        self_unbounded_m.violations
    );
    let self_both_bounded = evaluate_sql_ast_with_joins(
        "SELECT e.id, m.total FROM invoices AS e INNER JOIN invoices AS m ON e.id = m.parent_id AND e.account_id = m.account_id AND e.tenant_id = m.tenant_id WHERE e.account_id = 'acct_acme' AND e.tenant_id = 'tenant_acme' AND e.invoice_date >= '2026-10-26' AND e.invoice_date <= '2026-11-25' AND m.invoice_date >= '2026-10-26' AND m.invoice_date <= '2026-11-25' LIMIT 10",
        &p_self_inv,
        &self_inv_joins,
    );
    assert!(
        self_both_bounded.violations.is_empty(),
        "self-join with both aliases date-bounded must pass: {:?}",
        self_both_bounded.violations
    );

    // 3. [P1-1] No bare_table fallback in is_col_allowed (`invoices.status` must NOT allow `archive.invoices.status`)
    let arch_tables = BTreeSet::from(["archive.invoices".to_string()]);
    let arch_af = BTreeSet::from([
        "invoices.status".to_string(),
        "archive.invoices.account_id".to_string(),
    ]);
    let mut p_arch = test_sql_params(SqlDialect::Postgres, &denied);
    p_arch.allowed_tables = Some(&arch_tables);
    p_arch.allowed_fields = Some(&arch_af);
    p_arch.allowed_entities = Some(&entities);
    p_arch.date_column = None;
    let arch_out = evaluate_sql_ast(
        "SELECT status FROM archive.invoices WHERE account_id = 'acct_acme' LIMIT 5",
        &p_arch,
    );
    assert!(
        arch_out
            .violations
            .iter()
            .any(|v| v.code == "sql_unpermitted_column"),
        "[P1-1] invoices.status must NOT allow archive.invoices.status: {:?}",
        arch_out.violations
    );

    // 4. [P1-3] Quoted mixed-case self-join (`AS "E"`, `AS "M"`), reserved-word quoted table (`"order"`),
    //    and QualifiedWildcard canonicalization (SQLite, disallow_wildcards=false, allowed_fields=None)
    let quoted_self = evaluate_sql_ast_with_joins(
        r#"SELECT "E".id, "M".total FROM invoices AS "E" INNER JOIN invoices AS "M" ON "E".id = "M".parent_id AND "E".account_id = "M".account_id AND "E".tenant_id = "M".tenant_id WHERE "E".account_id = 'acct_acme' AND "E".tenant_id = 'tenant_acme' AND "E".invoice_date >= '2026-10-26' AND "E".invoice_date <= '2026-11-25' AND "M".invoice_date >= '2026-10-26' AND "M".invoice_date <= '2026-11-25' LIMIT 10"#,
        &p_self_inv,
        &self_inv_joins,
    );
    assert!(
        quoted_self.violations.is_empty(),
        "quoted mixed-case self-join must pass: {:?}",
        quoted_self.violations
    );
    let q_canon = quoted_self.canonical_sql.unwrap();
    assert!(
        q_canon.contains(r#""E".id"#) && q_canon.contains(r#""M".total"#),
        "quoted mixed-case aliases must be preserved verbatim: {q_canon}"
    );
    // Verify quoted mixed-case self-join also parses & round-trips cleanly under Sqlite dialect!
    let mut p_self_inv_sqlite = p_self_inv.clone();
    p_self_inv_sqlite.sql_dialect = SqlDialect::Sqlite;
    let quoted_self_sqlite = evaluate_sql_ast_with_joins(
        r#"SELECT "E".id, "M".total FROM invoices AS "E" INNER JOIN invoices AS "M" ON "E".id = "M".parent_id AND "E".account_id = "M".account_id AND "E".tenant_id = "M".tenant_id WHERE "E".account_id = 'acct_acme' AND "E".tenant_id = 'tenant_acme' AND "E".invoice_date >= '2026-10-26' AND "E".invoice_date <= '2026-11-25' AND "M".invoice_date >= '2026-10-26' AND "M".invoice_date <= '2026-11-25' LIMIT 10"#,
        &p_self_inv_sqlite,
        &self_inv_joins,
    );
    assert!(
        quoted_self_sqlite.violations.is_empty(),
        "quoted mixed-case self-join on Sqlite must pass: {:?}",
        quoted_self_sqlite.violations
    );
    let q_sqlite_canon = quoted_self_sqlite.canonical_sql.unwrap();
    assert!(
        q_sqlite_canon.contains(r#""E".id"#) && q_sqlite_canon.contains(r#""M".total"#),
        "quoted mixed-case aliases on Sqlite must be preserved verbatim: {q_sqlite_canon}"
    );

    let ord_tables = BTreeSet::from(["order".to_string(), "accounts".to_string()]);
    let ord_af = BTreeSet::from([
        "order.id".to_string(),
        "order.account_id".to_string(),
        "order.tenant_id".to_string(),
        "order.invoice_date".to_string(),
        "accounts.company_name".to_string(),
    ]);
    let ord_joins = vec![AllowedJoin {
        left_table: "order".into(),
        left_column: "account_id".into(),
        right_table: "accounts".into(),
        right_column: "account_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    }];
    let mut p_ord = test_sql_params(SqlDialect::Postgres, &denied);
    p_ord.allowed_tables = Some(&ord_tables);
    p_ord.allowed_fields = Some(&ord_af);
    p_ord.allowed_entities = Some(&entities);
    p_ord.allowed_tenants = Some(&tenants);
    p_ord.date_column = Some("order.invoice_date");
    p_ord.earliest_allowed = Some(earliest);
    p_ord.latest_allowed = Some(latest);
    let ord_out = evaluate_sql_ast_with_joins(
        r#"SELECT "order".id, a.company_name FROM "order" INNER JOIN accounts AS a ON "order".account_id = a.account_id AND "order".tenant_id = a.tenant_id WHERE "order".account_id = 'acct_acme' AND "order".tenant_id = 'tenant_acme' AND "order".invoice_date >= '2026-10-26' AND "order".invoice_date <= '2026-11-25' LIMIT 10"#,
        &p_ord,
        &ord_joins,
    );
    assert!(
        ord_out.violations.is_empty(),
        "quoted reserved-word table JOIN must pass: {:?}",
        ord_out.violations
    );
    assert!(
        ord_out
            .canonical_sql
            .as_deref()
            .unwrap()
            .contains(r#""order".id"#),
        "quoted reserved-word table must remain quoted: {:?}",
        ord_out.canonical_sql
    );

    let empty_denied = BTreeSet::new();
    let mut p_sqlite_wc = test_sql_params(SqlDialect::Sqlite, &empty_denied);
    p_sqlite_wc.disallow_wildcards = false;
    p_sqlite_wc.allowed_tables = Some(&tables);
    p_sqlite_wc.allowed_entities = Some(&entities);
    p_sqlite_wc.date_column = None;
    let wc_out = evaluate_sql_ast_with_joins(
        "SELECT i.*, a.* FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' LIMIT 10",
        &p_sqlite_wc,
        &joins,
    );
    assert!(wc_out.violations.is_empty(), "{:?}", wc_out.violations);
    let wc_canon = wc_out.canonical_sql.unwrap();
    assert!(
        wc_canon.contains("SELECT invoices.*, accounts.* FROM invoices JOIN accounts"),
        "QualifiedWildcard must be rewritten when aliases are canonicalized: {wc_canon}"
    );

    // 5. [P2-1] Internal FK join keys omitted from allowed_fields work in ON, unallowlisted
    //    `a.account_id` in WHERE is blocked, and extra non-allowlisted ENTITY_COLS in ON are blocked
    let plan_tables = BTreeSet::from(["invoices".to_string(), "plans".to_string()]);
    let plan_af = BTreeSet::from([
        "invoices.id".to_string(),
        "invoices.customer_id".to_string(),
        "invoices.tenant_id".to_string(),
        "invoices.invoice_date".to_string(),
        "plans.name".to_string(),
    ]);
    let plan_joins = vec![AllowedJoin {
        left_table: "invoices".into(),
        left_column: "plan_id".into(),
        right_table: "plans".into(),
        right_column: "id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    }];
    let mut p_plan = test_sql_params(SqlDialect::Postgres, &denied);
    p_plan.allowed_tables = Some(&plan_tables);
    p_plan.allowed_fields = Some(&plan_af);
    p_plan.allowed_entities = Some(&entities);
    p_plan.allowed_tenants = Some(&tenants);
    p_plan.date_column = Some("invoices.invoice_date");
    p_plan.earliest_allowed = Some(earliest);
    p_plan.latest_allowed = Some(latest);
    // Non-scope FK (`i.plan_id = p.id`) + matching scope cols (`customer_id`, `tenant_id`) in ON pass!
    let fk_ok = evaluate_sql_ast_with_joins(
        "SELECT i.id, p.name FROM invoices AS i INNER JOIN plans AS p ON i.plan_id = p.id AND i.customer_id = p.customer_id AND i.tenant_id = p.tenant_id WHERE i.customer_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_plan,
        &plan_joins,
    );
    assert!(
        fk_ok.violations.is_empty(),
        "[P2-1] internal FK join keys + matching scope cols in ON must pass: {:?}",
        fk_ok.violations
    );
    // Unallowlisted `p.account_id` in WHERE must be BLOCKED!
    let unallow_where_a = evaluate_sql_ast_with_joins(
        "SELECT i.id, p.name FROM invoices AS i INNER JOIN plans AS p ON i.plan_id = p.id AND i.customer_id = p.customer_id AND i.tenant_id = p.tenant_id WHERE i.customer_id = 'acct_acme' AND p.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_plan,
        &plan_joins,
    );
    assert!(
        unallow_where_a
            .violations
            .iter()
            .any(|v| v.code == "sql_unpermitted_column_in_clause"),
        "[P2-1] unallowlisted p.account_id in WHERE must be blocked: {:?}",
        unallow_where_a.violations
    );
    // Blind extra ENTITY_COLS (`patient_id`) in ON must be BLOCKED!
    let extra_entity_on = evaluate_sql_ast_with_joins(
        "SELECT i.id, p.name FROM invoices AS i INNER JOIN plans AS p ON i.plan_id = p.id AND i.customer_id = p.customer_id AND i.patient_id = p.patient_id AND i.tenant_id = p.tenant_id WHERE i.customer_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
        &p_plan,
        &plan_joins,
    );
    assert!(
        extra_entity_on
            .violations
            .iter()
            .any(|v| v.code == "sql_unpermitted_column_in_clause"),
        "[P2-1] unallowlisted patient_id in ON must be blocked: {:?}",
        extra_entity_on.violations
    );

    // 6. [P3-1] choose_compliant_entity_col / choose_compliant_tenant_col recognize table-qualified allowed_fields
    let synth = synthesize_default_compliant_sql(&p_plan);
    assert!(
        synth.contains("customer_id = 'acct_acme'"),
        "[P3-1] synthesized SQL must pick qualified invoices.customer_id: {synth}"
    );
}

#[test]
fn round2_audit_remediation_p0a_symmetric_flip_alias_and_p2a_synth() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let earliest = Date::new(2026, 10, 26).unwrap();
    let latest = Date::new(2026, 11, 25).unwrap();
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let tenants = BTreeSet::from(["tenant_acme".to_string()]);
    let tables = BTreeSet::from(["tenant_accounts".to_string(), "tenant_invoices".to_string()]);
    let joins = vec![AllowedJoin {
        left_table: "tenant_invoices".into(),
        left_column: "account_id".into(),
        right_table: "tenant_accounts".into(),
        right_column: "account_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
    }];

    // [P0-A.1] Symmetric INNER JOIN flip under date_column = None MUST be blocked!
    let af_none = BTreeSet::from([
        "tenant_invoices.id".to_string(),
        "tenant_invoices.account_id".to_string(),
        "tenant_invoices.tenant_id".to_string(),
        "tenant_invoices.invoice_date".to_string(),
        "tenant_invoices.created_at".to_string(),
        "tenant_invoices.total".to_string(),
        "tenant_invoices.status".to_string(),
        "tenant_accounts.account_id".to_string(),
        "tenant_accounts.tenant_id".to_string(),
        "tenant_accounts.company_name".to_string(),
        "tenant_accounts.created_at".to_string(),
    ]);
    let mut p_none = test_sql_params(SqlDialect::Postgres, &denied);
    p_none.allowed_tables = Some(&tables);
    p_none.allowed_fields = Some(&af_none);
    p_none.allowed_entities = Some(&entities);
    p_none.allowed_tenants = Some(&tenants);
    p_none.date_column = None;
    p_none.earliest_allowed = Some(earliest);
    p_none.latest_allowed = Some(latest);

    let flipped_none = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
        &p_none,
        &joins,
    );
    assert!(
        flipped_none
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "[P0-A] symmetric INNER JOIN flip under date_column=None must be blocked: {:?}",
        flipped_none.violations
    );

    // Bounding BOTH joined tables under date_column=None passes cleanly!
    let both_bounded_none = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
        &p_none,
        &joins,
    );
    assert!(
        both_bounded_none.violations.is_empty(),
        "bounding ALL joined tables under date_column=None must pass: {:?}",
        both_bounded_none.violations
    );

    // [P0-A.2] Symmetric INNER JOIN flip under bare date_column = Some("created_at") MUST be blocked!
    let af_bare_dc = BTreeSet::from([
        "id".to_string(),
        "account_id".to_string(),
        "tenant_id".to_string(),
        "created_at".to_string(),
        "total".to_string(),
        "company_name".to_string(),
    ]);
    let mut p_bare = p_none.clone();
    p_bare.date_column = Some("created_at");
    p_bare.allowed_fields = Some(&af_bare_dc);
    let flipped_bare = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
        &p_bare,
        &joins,
    );
    assert!(
        flipped_bare
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "[P0-A] symmetric INNER JOIN flip under bare date_column must be blocked: {:?}",
        flipped_bare.violations
    );
    let both_bounded_bare = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' AND ti.created_at >= '2026-10-26' AND ti.created_at <= '2026-11-25' LIMIT 10",
        &p_bare,
        &joins,
    );
    assert!(
        both_bounded_bare.violations.is_empty(),
        "bounding ALL joined tables under bare date_column must pass: {:?}",
        both_bounded_bare.violations
    );

    // Bare date_column + qualified allowed_fields listing ONLY tenant_invoices.created_at blocks flip!
    let af_qual_inv_only = BTreeSet::from([
        "tenant_invoices.id".to_string(),
        "tenant_invoices.account_id".to_string(),
        "tenant_invoices.tenant_id".to_string(),
        "tenant_invoices.created_at".to_string(),
        "tenant_invoices.total".to_string(),
        "tenant_accounts.account_id".to_string(),
        "tenant_accounts.tenant_id".to_string(),
        "tenant_accounts.company_name".to_string(),
    ]);
    let mut p_bare_qual_af = p_none.clone();
    p_bare_qual_af.date_column = Some("created_at");
    p_bare_qual_af.allowed_fields = Some(&af_qual_inv_only);
    let flipped_qual_af = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
        &p_bare_qual_af,
        &joins,
    );
    assert!(
        flipped_qual_af
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "[P0-A] bare date_column with qualified tenant_invoices.created_at must require tenant_invoices even when flipped: {:?}",
        flipped_qual_af.violations
    );

    // [P0-A.3] Aliased unbounded date projection (`ta.created_at AS company_name` and same-table unbounded `ti.created_at AS status`) blocked under date_column = None!
    let alias_unbounded_other = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ta.created_at AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
        &p_none,
        &joins,
    );
    assert!(
        alias_unbounded_other
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "[P0-A] projecting ta.created_at AS company_name from unbounded table must be blocked: {:?}",
        alias_unbounded_other.violations
    );
    let alias_unbounded_same = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.created_at AS status FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
        &p_none,
        &joins,
    );
    assert!(
        alias_unbounded_same
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "[P0-A] projecting unbounded ti.created_at AS status (when only ti.invoice_date bounded) must be blocked: {:?}",
        alias_unbounded_same.violations
    );

    // [P2-A] synthesize_compliant_sql prefers table-qualified date_column table (`tenant_invoices` over alphabetically-first `accounts`)
    let synth_tables = BTreeSet::from(["accounts".to_string(), "tenant_invoices".to_string()]);
    let synth_af = BTreeSet::from([
        "tenant_invoices.id".to_string(),
        "tenant_invoices.account_id".to_string(),
        "tenant_invoices.tenant_id".to_string(),
        "tenant_invoices.invoice_date".to_string(),
        "accounts.company_name".to_string(),
    ]);
    let mut p_synth = test_sql_params(SqlDialect::Postgres, &denied);
    p_synth.allowed_tables = Some(&synth_tables);
    p_synth.allowed_fields = Some(&synth_af);
    p_synth.allowed_entities = Some(&entities);
    p_synth.allowed_tenants = Some(&tenants);
    p_synth.require_tenant_in_sql = true;
    p_synth.date_column = Some("tenant_invoices.invoice_date");
    p_synth.earliest_allowed = Some(earliest);
    p_synth.latest_allowed = Some(latest);

    let synth_default = synthesize_default_compliant_sql(&p_synth);
    assert!(
        synth_default.contains("FROM tenant_invoices"),
        "[P2-A] default synthesized SQL must pick qualified date_column table tenant_invoices, got: {synth_default}"
    );
    let reeval_default = evaluate_sql_ast(&synth_default, &p_synth);
    assert!(
        reeval_default.violations.is_empty(),
        "[P2-A] synthesized SQL must pass re-evaluation: {synth_default} -> {:?}",
        reeval_default.violations
    );

    // Even when the rejected query targeted `accounts`, rewritten hint switches to `tenant_invoices`!
    let rejected_acct = evaluate_sql_ast("SELECT company_name FROM accounts LIMIT 5", &p_synth);
    let rewritten = rejected_acct
        .rewritten_sql
        .expect("rejected query must emit rewritten_sql");
    assert!(
        rewritten.contains("FROM tenant_invoices"),
        "[P2-A] rewritten hint must switch to qualified date_column table: {rewritten}"
    );
    let reeval_rewritten = evaluate_sql_ast(&rewritten, &p_synth);
    assert!(
        reeval_rewritten.violations.is_empty(),
        "[P2-A] rewritten hint must pass re-evaluation: {rewritten} -> {:?}",
        reeval_rewritten.violations
    );
}

#[test]
fn round3_audit_remediation_p0_through_p3() {
    let denied = BTreeSet::from(["ssn_owner".to_string()]);
    let earliest = Date::new(2026, 10, 26).unwrap();
    let latest = Date::new(2026, 11, 25).unwrap();
    let entities = BTreeSet::from(["acct_acme".to_string()]);
    let tenants = BTreeSet::from(["tenant_acme".to_string()]);
    let tables = BTreeSet::from(["tenant_invoices".to_string(), "tenant_accounts".to_string()]);
    let joins = vec![AllowedJoin {
        left_table: "tenant_invoices".into(),
        left_column: "account_id".into(),
        right_table: "tenant_accounts".into(),
        right_column: "account_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
    }];

    // [P0-1] Bare `date_column = Some("created_at")` on INNER JOIN MUST require ALL bound
    // tables even after `allowed_fields` attenuation drops `"tenant_invoices.created_at"`
    // leaving ONLY `"tenant_accounts.created_at"`!
    let af_attenuated_accounts_only = BTreeSet::from([
        "tenant_invoices.id".to_string(),
        "tenant_invoices.account_id".to_string(),
        "tenant_invoices.tenant_id".to_string(),
        "tenant_invoices.total".to_string(),
        "tenant_accounts.account_id".to_string(),
        "tenant_accounts.tenant_id".to_string(),
        "tenant_accounts.company_name".to_string(),
        "tenant_accounts.created_at".to_string(),
    ]);
    let mut p_p0_1 = test_sql_params(SqlDialect::Postgres, &denied);
    p_p0_1.allowed_tables = Some(&tables);
    p_p0_1.allowed_fields = Some(&af_attenuated_accounts_only);
    p_p0_1.allowed_entities = Some(&entities);
    p_p0_1.allowed_tenants = Some(&tenants);
    p_p0_1.date_column = Some("created_at");
    p_p0_1.earliest_allowed = Some(earliest);
    p_p0_1.latest_allowed = Some(latest);

    let p0_1_flip = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
        &p_p0_1,
        &joins,
    );
    assert!(
        p0_1_flip
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"),
        "[P0-1] attenuated allowed_fields dropping tenant_invoices.created_at MUST NOT drop tenant_invoices from required date tables: {:?}",
        p0_1_flip.violations
    );
    // Bounding BOTH bound tables passes cleanly (using WHERE exemption for ti.created_at)!
    let p0_1_both_bounded = evaluate_sql_ast_with_joins(
        "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' AND ti.created_at >= '2026-10-26' AND ti.created_at <= '2026-11-25' LIMIT 10",
        &p_p0_1,
        &joins,
    );
    assert!(
        p0_1_both_bounded.violations.is_empty(),
        "[P0-1] bounding BOTH joined tables under bare date_column must pass: {:?}",
        p0_1_both_bounded.violations
    );

    // [P1-1] Under `date_column = Some("tenant_invoices.invoice_date")`, projecting ANY
    // unbounded `DATE_COLS` column (aliased, CAST/COALESCE-wrapped, unaliased, or single-table)
    // MUST be blocked!
    let af_p1_1 = BTreeSet::from([
        "tenant_invoices.id".to_string(),
        "tenant_invoices.account_id".to_string(),
        "tenant_invoices.tenant_id".to_string(),
        "tenant_invoices.invoice_date".to_string(),
        "tenant_invoices.created_at".to_string(),
        "tenant_invoices.status".to_string(),
        "tenant_accounts.account_id".to_string(),
        "tenant_accounts.tenant_id".to_string(),
        "tenant_accounts.company_name".to_string(),
        "tenant_accounts.created_at".to_string(),
    ]);
    let mut p_p1_1 = test_sql_params(SqlDialect::Postgres, &denied);
    p_p1_1.allowed_tables = Some(&tables);
    p_p1_1.allowed_fields = Some(&af_p1_1);
    p_p1_1.allowed_entities = Some(&entities);
    p_p1_1.allowed_tenants = Some(&tenants);
    p_p1_1.date_column = Some("tenant_invoices.invoice_date");
    p_p1_1.earliest_allowed = Some(earliest);
    p_p1_1.latest_allowed = Some(latest);

    for (label, sql) in [
        (
            "multi-table ta.created_at AS company_name",
            "SELECT ti.id, ti.invoice_date, ta.created_at AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
        ),
        (
            "multi-table CAST(ta.created_at AS TEXT) AS company_name",
            "SELECT ti.id, ti.invoice_date, CAST(ta.created_at AS TEXT) AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
        ),
        (
            "multi-table COALESCE(ta.created_at, 'x') AS company_name",
            "SELECT ti.id, ti.invoice_date, COALESCE(ta.created_at, 'x') AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
        ),
        (
            "multi-table unaliased ta.created_at",
            "SELECT ti.id, ti.invoice_date, ta.created_at FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
        ),
        (
            "multi-table same-table ti.created_at AS status",
            "SELECT ti.id, ti.invoice_date, ti.created_at AS status FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
        ),
    ] {
        let out = evaluate_sql_ast_with_joins(sql, &p_p1_1, &joins);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P1-1] {label} must be blocked: {:?}",
            out.violations
        );
    }

    // Single-table unbounded `DATE_COLS` aliasing / wrapping / bare projection also blocked!
    let single_tables = BTreeSet::from(["invoices".to_string()]);
    let single_af = BTreeSet::from([
        "id".to_string(),
        "account_id".to_string(),
        "invoice_date".to_string(),
        "created_at".to_string(),
        "status".to_string(),
    ]);
    let mut p_single = test_sql_params(SqlDialect::Postgres, &denied);
    p_single.allowed_tables = Some(&single_tables);
    p_single.allowed_fields = Some(&single_af);
    p_single.allowed_entities = Some(&entities);
    p_single.date_column = Some("invoice_date");
    p_single.earliest_allowed = Some(earliest);
    p_single.latest_allowed = Some(latest);
    for (label, sql) in [
        (
            "single-table created_at AS status",
            "SELECT id, account_id, invoice_date, created_at AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
        ),
        (
            "single-table CAST(created_at AS TEXT) AS status",
            "SELECT id, account_id, invoice_date, CAST(created_at AS TEXT) AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
        ),
        (
            "single-table COALESCE(created_at, 'x') AS status",
            "SELECT id, account_id, invoice_date, COALESCE(created_at, 'x') AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
        ),
        (
            "single-table unaliased unbounded created_at",
            "SELECT id, account_id, invoice_date, created_at FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
        ),
    ] {
        let out = evaluate_sql_ast(sql, &p_single);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P1-1] {label} must be blocked: {:?}",
            out.violations
        );
    }
    // Synthesized SQL omits unbounded secondary `created_at` and passes re-evaluation cleanly!
    let synth_p1_1 = synthesize_default_compliant_sql(&p_single);
    assert!(
        !synth_p1_1.contains("created_at"),
        "[P1-1] synthesized SQL must omit unbounded secondary DATE_COLS col: {synth_p1_1}"
    );
    let reeval_p1_1 = evaluate_sql_ast(&synth_p1_1, &p_single);
    assert!(
        reeval_p1_1.violations.is_empty(),
        "[P1-1] synthesized SQL must pass re-evaluation: {synth_p1_1} -> {:?}",
        reeval_p1_1.violations
    );

    // [P2-3] Side-channel oracle predicates on unpermitted WHERE-exempted date columns blocked!
    let af_hidden_date = BTreeSet::from([
        "id".to_string(),
        "account_id".to_string(),
        "status".to_string(),
    ]);
    let mut p_hidden_date = test_sql_params(SqlDialect::Postgres, &denied);
    p_hidden_date.allowed_tables = Some(&single_tables);
    p_hidden_date.allowed_fields = Some(&af_hidden_date);
    p_hidden_date.allowed_entities = Some(&entities);
    p_hidden_date.date_column = Some("created_at");
    p_hidden_date.earliest_allowed = Some(earliest);
    p_hidden_date.latest_allowed = Some(latest);

    for (label, sql) in [
        (
            "CAST LIKE oracle",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND CAST(i.created_at AS TEXT) LIKE '%14:32:%' LIMIT 10",
        ),
        (
            "COALESCE equality oracle",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND COALESCE(i.created_at, '2026-11-20') = '2026-11-20' LIMIT 10",
        ),
        (
            "EXTRACT hour oracle",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND EXTRACT(HOUR FROM i.created_at) = 14 LIMIT 10",
        ),
        (
            "IS NULL oracle",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND i.created_at IS NOT NULL LIMIT 10",
        ),
        (
            "NotEq exclusion oracle",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND i.created_at != '2026-11-20' LIMIT 10",
        ),
    ] {
        let out = evaluate_sql_ast(sql, &p_hidden_date);
        assert!(
            out.violations
                .iter()
                .any(|v| v.code == "sql_unpermitted_column_in_clause"),
            "[P2-3] {label} on hidden WHERE-exempted date col must be blocked: {:?}",
            out.violations
        );
    }
    // Legitimate direct date bounds (>=, <=, >, <, =, BETWEEN, IN) on the hidden date col STILL PASS!
    for ok_sql in [
        "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' LIMIT 10",
        "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at > '2026-10-26' AND i.created_at < '2026-11-25' LIMIT 10",
        "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at = '2026-11-20' LIMIT 10",
        "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at BETWEEN '2026-10-26' AND '2026-11-25' LIMIT 10",
        "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at IN ('2026-11-10', '2026-11-20') LIMIT 10",
    ] {
        let out = evaluate_sql_ast(ok_sql, &p_hidden_date);
        assert!(
            out.violations.is_empty(),
            "[P2-3] legitimate date bound on hidden WHERE-exempted date col must pass: {ok_sql} -> {:?}",
            out.violations
        );
    }

    // [P3-1] `synthesize_compliant_sql` on schema-qualified `public.invoices` respects bare-table
    // denied fields (`invoices.secret` and `invoices.id`) in BOTH Some and None allowed_fields!
    let schema_tables = BTreeSet::from(["public.invoices".to_string()]);
    let schema_denied = BTreeSet::from(["invoices.secret".to_string(), "invoices.id".to_string()]);
    let schema_af = BTreeSet::from([
        "public.invoices.secret".to_string(),
        "public.invoices.status".to_string(),
        "public.invoices.account_id".to_string(),
        "public.invoices.invoice_date".to_string(),
    ]);
    let mut p_schema_af = test_sql_params(SqlDialect::Postgres, &schema_denied);
    p_schema_af.allowed_tables = Some(&schema_tables);
    p_schema_af.allowed_fields = Some(&schema_af);
    p_schema_af.allowed_entities = Some(&entities);
    p_schema_af.date_column = Some("public.invoices.invoice_date");
    p_schema_af.earliest_allowed = Some(earliest);
    p_schema_af.latest_allowed = Some(latest);
    let synth_schema_af = synthesize_default_compliant_sql(&p_schema_af);
    assert!(
        !synth_schema_af.contains("secret") && synth_schema_af.contains("status"),
        "[P3-1] schema-qualified synthesis must omit bare-table denied invoices.secret: {synth_schema_af}"
    );
    assert!(
        evaluate_sql_ast(&synth_schema_af, &p_schema_af)
            .violations
            .is_empty(),
        "[P3-1] synthesized schema-qualified SQL must re-evaluate cleanly: {synth_schema_af}"
    );

    let mut p_schema_no_af = p_schema_af.clone();
    p_schema_no_af.allowed_fields = None;
    let synth_schema_no_af = synthesize_default_compliant_sql(&p_schema_no_af);
    assert!(
        synth_schema_no_af.starts_with("SELECT status FROM public.invoices"),
        "[P3-1] fallback column synthesis on public.invoices must skip denied invoices.id: {synth_schema_no_af}"
    );

    // [P3-2] Unicode U+2028, U+2029, U+202F rejected in both SQL and identifiers
    for ch in ['\u{2028}', '\u{2029}', '\u{202F}'] {
        assert!(
            contains_disallowed_control_or_format_char(&format!("SELECT id{ch}FROM invoices")),
            "[P3-2] SQL format char U+{:04X} must be blocked",
            ch as u32
        );
        assert!(
            has_escape_or_control_char(&format!("col{ch}name")),
            "[P3-2] identifier format char U+{:04X} must be blocked",
            ch as u32
        );
    }
}
