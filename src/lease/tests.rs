use super::verify::{
    is_policy_sql_tool, prune_expects_entity, prune_expects_resource, prune_expects_tenant,
};
use super::*;
use crate::policy::{ScopeBounds, SqlDialect, TimeBounds, ToolBounds};

fn test_policy_with_fields(fields: &[&str]) -> PolicySpec {
    PolicySpec {
        version: "1".into(),
        policy_id: "r11_test".into(),
        description: None,
        data: DataBounds {
            allowed_fields: Some(fields.iter().map(|s| (*s).to_string()).collect()),
            ..DataBounds::default()
        },
        scope: ScopeBounds {
            allowed_tenants: Some(BTreeSet::from(["tenant_acme".to_string()])),
            allowed_entities: Some(BTreeSet::from(["acct_acme".to_string()])),
            allowed_prefixes: Some(BTreeSet::from(["/workspace/acme/billing".to_string()])),
            require_record_scope_keys: true,
            require_explicit_scope_args: false,
            ..ScopeBounds::default()
        },
        time: TimeBounds::default(),
        tools: ToolBounds {
            allowed_tools: BTreeSet::from(["fetch_records".to_string()]),
            allowed_mcp_methods: crate::policy::default_allowed_mcp_methods(),
            allow_resources_read: false,
            allow_server_sampling: false,
            allowed_server_notifications: BTreeSet::new(),
            filter_manifest: true,
            max_calls: None,
            initial_state: "init".into(),
            transitions: Vec::new(),
            writes_require_untainted: true,
            tool_rules: BTreeMap::new(),
        },
    }
}

#[test]
fn r11_cannot_drop_camelcase_or_kebab_record_scope_keys_via_allowed_fields() {
    let now = Timestamp::now();
    let exp = now + SignedDuration::from_secs(300);

    for (initial_fields, narrowed_fields, label) in [
        (
            &["id", "accountId"][..],
            &["id"][..],
            "camelCase entity key",
        ),
        (
            &["id", "customer-id"][..],
            &["id"][..],
            "kebab-case entity key",
        ),
        (&["id", "tenantId"][..], &["id"][..], "camelCase tenant key"),
        (&["id", "org-id"][..], &["id"][..], "kebab-case tenant key"),
        (
            &["id", "filePath"][..],
            &["id"][..],
            "camelCase resource key",
        ),
        (
            &["id", "file-path"][..],
            &["id"][..],
            "kebab-case resource key",
        ),
    ] {
        let prev = ActiveBounds::from_policy(&test_policy_with_fields(initial_fields));
        let next = ActiveBounds::from_policy(&test_policy_with_fields(narrowed_fields));
        let res = verify_monotonic_step(&prev, exp, &next, exp);
        assert!(
            matches!(
                res,
                Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    ..
                })
            ),
            "dropping {label} must be rejected: got {res:?}"
        );
    }

    // Positive control: retaining an equivalent entity key while dropping another succeeds
    let prev_ok =
        ActiveBounds::from_policy(&test_policy_with_fields(&["id", "accountId", "account_id"]));
    let next_ok = ActiveBounds::from_policy(&test_policy_with_fields(&["id", "account_id"]));
    assert!(verify_monotonic_step(&prev_ok, exp, &next_ok, exp).is_ok());
}

#[test]
fn a8_h3_closed_world_entities_cannot_drop_entity_fields_from_allowed_fields() {
    use crate::policy::ToolRule;

    let now = Timestamp::now();
    let exp = now + SignedDuration::from_secs(300);

    // 1. Global data.allowed_fields: allowed_entities = None, closed_world_entities = true
    //    must reject dropping entity keys under BOTH require_explicit_scope_args and
    //    require_record_scope_keys (and via LeaseChain::attenuate).
    for (req_explicit, req_record, expected_axis) in [
        (true, false, "scope.require_explicit_scope_args"),
        (false, true, "scope.require_record_scope_keys"),
        (true, true, "scope.require_explicit_scope_args"),
    ] {
        for entity_key in ["account_id", "entity_id", "customer_id"] {
            let mut prev_pol = test_policy_with_fields(&["id", entity_key]);
            prev_pol.scope.allowed_entities = None;
            prev_pol.scope.closed_world_entities = true;
            prev_pol.scope.require_explicit_scope_args = req_explicit;
            prev_pol.scope.require_record_scope_keys = req_record;

            let mut next_pol = prev_pol.clone();
            next_pol.data.allowed_fields = Some(BTreeSet::from(["id".to_string()]));

            let prev = ActiveBounds::from_policy(&prev_pol);
            let next = ActiveBounds::from_policy(&next_pol);
            let res = verify_monotonic_step(&prev, exp, &next, exp);
            assert!(
                matches!(
                    res,
                    Err(LeaseError::NonMonotonicWidening { axis, .. }) if axis == expected_axis
                ),
                "closed_world_entities=true must reject dropping global '{entity_key}' (req_explicit={req_explicit}, req_record={req_record}): got {res:?}"
            );

            // Also verify LeaseChain::attenuate rejects dropping the entity field
            let mut chain = LeaseChain::new(&prev_pol, "traj_a8_h3_global".into(), now);
            let att_res = chain.attenuate(
                AttenuationDelta {
                    allowed_fields: Some(BTreeSet::from(["id".to_string()])),
                    ..Default::default()
                },
                "drop_entity_field",
                now,
            );
            assert!(
                matches!(
                    att_res,
                    Err(LeaseError::NonMonotonicWidening { axis, .. }) if axis == expected_axis
                ),
                "LeaseChain::attenuate must reject dropping '{entity_key}' under closed_world_entities=true: got {att_res:?}"
            );
        }
    }

    // 2. Per-tool tool_rules[*].allowed_fields: allowed_entities = None, closed_world_entities = true
    //    must reject dropping entity fields via tool_rules[tool].allowed_fields (both when global
    //    allowed_fields is None and when inserting a narrowing ToolRule over global allowed_fields).
    let mut prev_tool_pol = test_policy_with_fields(&["id"]);
    prev_tool_pol.data.allowed_fields = None;
    prev_tool_pol.scope.allowed_entities = None;
    prev_tool_pol.scope.closed_world_entities = true;
    prev_tool_pol.scope.require_explicit_scope_args = true;
    prev_tool_pol.scope.require_record_scope_keys = true;
    prev_tool_pol.tools.tool_rules.insert(
        "fetch_records".into(),
        ToolRule {
            allowed_fields: Some(BTreeSet::from(["id".to_string(), "account_id".to_string()])),
            ..Default::default()
        },
    );

    let mut next_tool_pol = prev_tool_pol.clone();
    next_tool_pol
        .tools
        .tool_rules
        .get_mut("fetch_records")
        .unwrap()
        .allowed_fields = Some(BTreeSet::from(["id".to_string()]));
    let res_tool = verify_monotonic_step(
        &ActiveBounds::from_policy(&prev_tool_pol),
        exp,
        &ActiveBounds::from_policy(&next_tool_pol),
        exp,
    );
    assert!(
        matches!(
            res_tool,
            Err(LeaseError::NonMonotonicWidening {
                axis: "scope.require_explicit_scope_args",
                ..
            })
        ),
        "dropping account_id via tool_rules[*].allowed_fields must be rejected: got {res_tool:?}"
    );

    // Also test camelCase entity key in tool_rules[*].allowed_fields (checked by prune_expects_entity)
    let mut prev_camel_pol = prev_tool_pol.clone();
    prev_camel_pol.scope.require_explicit_scope_args = false;
    prev_camel_pol
        .tools
        .tool_rules
        .get_mut("fetch_records")
        .unwrap()
        .allowed_fields = Some(BTreeSet::from(["id".to_string(), "accountId".to_string()]));
    let mut next_camel_pol = prev_camel_pol.clone();
    next_camel_pol
        .tools
        .tool_rules
        .get_mut("fetch_records")
        .unwrap()
        .allowed_fields = Some(BTreeSet::from(["id".to_string()]));
    let res_camel = verify_monotonic_step(
        &ActiveBounds::from_policy(&prev_camel_pol),
        exp,
        &ActiveBounds::from_policy(&next_camel_pol),
        exp,
    );
    assert!(
        matches!(
            res_camel,
            Err(LeaseError::NonMonotonicWidening {
                axis: "scope.require_record_scope_keys",
                ..
            })
        ),
        "dropping camelCase accountId via tool_rules[*].allowed_fields must be rejected: got {res_camel:?}"
    );

    // Inserting a ToolRule whose allowed_fields drops a globally allowed entity field must also fail
    let mut prev_unruled = test_policy_with_fields(&["id", "account_id"]);
    prev_unruled.scope.allowed_entities = None;
    prev_unruled.scope.closed_world_entities = true;
    prev_unruled.scope.require_explicit_scope_args = true;
    prev_unruled.scope.require_record_scope_keys = true;
    let mut next_inserted_rule = prev_unruled.clone();
    next_inserted_rule.tools.tool_rules.insert(
        "fetch_records".into(),
        ToolRule {
            allowed_fields: Some(BTreeSet::from(["id".to_string()])),
            ..Default::default()
        },
    );
    let res_inserted = verify_monotonic_step(
        &ActiveBounds::from_policy(&prev_unruled),
        exp,
        &ActiveBounds::from_policy(&next_inserted_rule),
        exp,
    );
    assert!(
        matches!(
            res_inserted,
            Err(LeaseError::NonMonotonicWidening {
                axis: "scope.require_explicit_scope_args",
                ..
            })
        ),
        "inserting ToolRule dropping global account_id under closed_world_entities=true must be rejected: got {res_inserted:?}"
    );

    // 3. Positive controls:
    //    (a) retaining account_id while dropping a non-entity field succeeds
    let mut prev_retain = prev_unruled.clone();
    prev_retain.data.allowed_fields = Some(BTreeSet::from([
        "id".to_string(),
        "account_id".to_string(),
        "total".to_string(),
    ]));
    let mut next_retain = prev_retain.clone();
    next_retain.data.allowed_fields =
        Some(BTreeSet::from(["id".to_string(), "account_id".to_string()]));
    assert!(verify_monotonic_step(
        &ActiveBounds::from_policy(&prev_retain),
        exp,
        &ActiveBounds::from_policy(&next_retain),
        exp,
    )
    .is_ok());

    //    (b) when BOTH allowed_entities = None AND closed_world_entities = false, dropping account_id succeeds
    let mut prev_open = prev_unruled;
    prev_open.scope.closed_world_entities = false;
    let mut next_open = prev_open.clone();
    next_open.data.allowed_fields = Some(BTreeSet::from(["id".to_string()]));
    assert!(verify_monotonic_step(
        &ActiveBounds::from_policy(&prev_open),
        exp,
        &ActiveBounds::from_policy(&next_open),
        exp,
    )
    .is_ok());
}

#[test]
fn p0_keygen_refuses_symlinks_and_existing_files() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Existing regular private key file must not be clobbered
    let existing_priv = dir.path().join("existing.key");
    let fresh_pub = dir.path().join("existing.pub");
    fs::write(&existing_priv, b"ORIGINAL_PRIV_SENTINEL").unwrap();
    let err_priv = generate_keypair_files(&existing_priv, Some(&fresh_pub))
        .expect_err("keygen must refuse to overwrite an existing private key file");
    assert!(
        err_priv.to_string().contains("refusing to overwrite")
            || err_priv.to_string().contains("failed to create"),
        "unexpected error: {err_priv}"
    );
    assert_eq!(fs::read(&existing_priv).unwrap(), b"ORIGINAL_PRIV_SENTINEL");
    assert!(!fresh_pub.exists(), "must not create pub key on failure");

    // 2. Existing regular public key file must not be clobbered or leave an orphan private key
    let fresh_priv = dir.path().join("orphan.key");
    let existing_pub = dir.path().join("existing_only.pub");
    fs::write(&existing_pub, b"ORIGINAL_PUB_SENTINEL").unwrap();
    assert!(generate_keypair_files(&fresh_priv, Some(&existing_pub)).is_err());
    assert_eq!(fs::read(&existing_pub).unwrap(), b"ORIGINAL_PUB_SENTINEL");
    assert!(
        !fresh_priv.exists(),
        "must not leave orphan private key when pub_path already exists"
    );

    // 3. Unix symlinks (live target + dangling) at either path must be refused without touching targets
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"DO_NOT_CLOBBER").unwrap();

        let priv_link = dir.path().join("priv_link.key");
        let priv_link_pub = dir.path().join("priv_link.pub");
        symlink(&victim, &priv_link).unwrap();
        assert!(
            generate_keypair_files(&priv_link, Some(&priv_link_pub)).is_err(),
            "keygen must refuse symlink at private_path"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_CLOBBER");
        assert!(!priv_link_pub.exists());

        let pub_link_priv = dir.path().join("pub_link.key");
        let pub_link = dir.path().join("pub_link.pub");
        symlink(&victim, &pub_link).unwrap();
        assert!(
            generate_keypair_files(&pub_link_priv, Some(&pub_link)).is_err(),
            "keygen must refuse symlink at pub_path"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_CLOBBER");
        assert!(!pub_link_priv.exists());

        // Dangling symlink must also be refused
        let missing_target = dir.path().join("never_created.txt");
        let dangling_priv = dir.path().join("dangling.key");
        symlink(&missing_target, &dangling_priv).unwrap();
        assert!(
            generate_keypair_files(&dangling_priv, None).is_err(),
            "keygen must refuse dangling symlink"
        );
        assert!(!missing_target.exists());
    }
}

#[test]
fn p2_prepared_lease_rejects_stale_and_cross_chain_commits() {
    let now: Timestamp = "2026-11-27T12:00:00Z".parse().unwrap();
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let policy = PolicySpec::from_path(&policy_path).unwrap();

    let mut chain_a = LeaseChain::new(&policy, "traj_prepared_a".into(), now);
    let mut chain_b = LeaseChain::new(&policy, "traj_prepared_b".into(), now);

    // 1. Stale prepared hop: prepare -> attenuate -> commit_prepared(stale) must fail
    let stale_hop = chain_a
        .prepare_attenuate(
            AttenuationDelta {
                debit_bytes: 16,
                ..Default::default()
            },
            "stale_debit",
            now,
        )
        .unwrap();
    assert_eq!(stale_hop.hop_index(), 1);
    assert_eq!(chain_a.hops().len(), 1);

    chain_a
        .attenuate(
            AttenuationDelta {
                debit_bytes: 32,
                ..Default::default()
            },
            "intervening_debit",
            now,
        )
        .unwrap();
    assert_eq!(chain_a.hops().len(), 2);

    let stale_err = chain_a
        .commit_prepared(stale_hop.clone())
        .expect_err("stale PreparedLease must be rejected");
    assert!(
        matches!(stale_err, LeaseError::ParentHashMismatch { .. }),
        "expected ParentHashMismatch for stale hop, got: {stale_err:?}"
    );
    assert_eq!(chain_a.hops().len(), 2);

    // 2. Cross-chain prepared hop: prepared on chain_a cannot commit onto chain_b
    let fresh_a = chain_a
        .prepare_attenuate(
            AttenuationDelta {
                debit_bytes: 8,
                ..Default::default()
            },
            "cross_chain_debit",
            now,
        )
        .unwrap();
    let cross_err = chain_b
        .commit_prepared(fresh_a)
        .expect_err("PreparedLease from chain_a must be rejected on chain_b");
    assert!(
        matches!(cross_err, LeaseError::ParentHashMismatch { .. }),
        "expected ParentHashMismatch for cross-chain hop, got: {cross_err:?}"
    );
    assert_eq!(chain_b.hops().len(), 1);

    // 3. Valid prepared hop commits cleanly and preserves full chain verification
    let valid_b = chain_b
        .prepare_attenuate(
            AttenuationDelta {
                debit_bytes: 24,
                ..Default::default()
            },
            "valid_prepared_debit",
            now,
        )
        .unwrap();
    chain_b.commit_prepared(valid_b).unwrap();
    assert_eq!(chain_b.hops().len(), 2);
    verify_lease_chain(chain_b.hops(), &chain_b.verifying_key())
        .expect("committed PreparedLease chain must verify");
}

#[test]
fn wave2_allowed_joins_monotonic_narrowing_and_widening_rejection() {
    use crate::policy::ToolRule;

    let now: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
    let exp = now + SignedDuration::from_secs(300);

    let edge_inv_acct_both = AllowedJoin {
        left_table: "invoices".into(),
        left_column: "account_id".into(),
        right_table: "accounts".into(),
        right_column: "id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
    };
    let edge_inv_acct_inner = AllowedJoin {
        left_table: "INVOICES".into(),
        left_column: "ACCOUNT_ID".into(),
        right_table: "ACCOUNTS".into(),
        right_column: "ID".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    };
    let edge_inv_line_inner = AllowedJoin {
        left_table: "invoices".into(),
        left_column: "id".into(),
        right_table: "line_items".into(),
        right_column: "invoice_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    };
    let edge_unapproved = AllowedJoin {
        left_table: "invoices".into(),
        left_column: "created_by".into(),
        right_table: "users".into(),
        right_column: "id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    };

    let mut policy = test_policy_with_fields(&["id", "account_id"]);
    policy.data.allowed_tables = Some(BTreeSet::from([
        "invoices".into(),
        "accounts".into(),
        "line_items".into(),
        "users".into(),
    ]));
    policy.data.allowed_joins = vec![edge_inv_acct_both.clone(), edge_inv_line_inner.clone()];
    policy.tools.allowed_tools.insert("query_sql".into());
    policy.tools.tool_rules.insert(
        "query_sql".into(),
        ToolRule {
            allowed_joins: Some(vec![edge_inv_acct_both.clone()]),
            ..Default::default()
        },
    );
    policy.tools.allowed_tools.insert("forbid_joins_sql".into());
    policy.tools.tool_rules.insert(
        "forbid_joins_sql".into(),
        ToolRule {
            allowed_joins: Some(Vec::new()),
            ..Default::default()
        },
    );
    policy
        .validate()
        .expect("base policy with joins must validate");

    // ActiveBounds::from_policy copies global and tool_rules allowed_joins cleanly.
    let mut chain = LeaseChain::new_deterministic(&policy, "traj_joins".into(), now, [3u8; 32]);
    assert_eq!(chain.active().bounds.data.allowed_joins.len(), 2);
    assert_eq!(
        chain
            .active()
            .bounds
            .effective_allowed_joins("query_sql")
            .len(),
        1
    );
    // Explicit `Some(vec![])` MUST forbid ALL joins and never inherit global `data.allowed_joins`!
    assert!(
        chain
            .active()
            .bounds
            .effective_allowed_joins("forbid_joins_sql")
            .is_empty(),
        "Some(vec![]) must explicitly forbid all joins instead of inheriting global joins"
    );

    // 1. Valid narrowing: drop second edge and restrict {Inner, Left} -> {Inner} (case-insensitive)
    chain
        .attenuate(
            AttenuationDelta {
                allowed_joins: Some(vec![edge_inv_acct_inner.clone()]),
                ..Default::default()
            },
            "narrow_joins_to_inner",
            now,
        )
        .expect("strictly narrowing allowed_joins must succeed");
    assert_eq!(chain.active().bounds.data.allowed_joins.len(), 1);
    assert_eq!(
        chain.active().bounds.tools.tool_rules["query_sql"]
            .allowed_joins
            .as_ref()
            .unwrap()[0]
            .join_types,
        BTreeSet::from([SqlJoinType::Inner])
    );
    assert_eq!(
        chain.active().bounds.tools.tool_rules["forbid_joins_sql"].allowed_joins,
        Some(Vec::new()),
        "Some(vec![]) must remain Some(vec![]) across global narrowing"
    );

    // 1b. Leading/trailing whitespace in allowed_joins identifiers MUST be rejected fail-closed!
    let ws_edge = AllowedJoin {
        left_table: " invoices ".into(),
        left_column: "account_id".into(),
        right_table: "accounts".into(),
        right_column: "id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    };
    let err_ws = chain
        .attenuate(
            AttenuationDelta {
                allowed_joins: Some(vec![ws_edge]),
                ..Default::default()
            },
            "whitespace_join_edge",
            now,
        )
        .expect_err("whitespace-padded join table/column names must be rejected");
    assert!(matches!(
        err_ws,
        LeaseError::NonMonotonicWidening {
            axis: "data.allowed_joins",
            ..
        }
    ));

    // 2. Widening join_types back to {Inner, Left} MUST FAIL
    let err_type = chain
        .attenuate(
            AttenuationDelta {
                allowed_joins: Some(vec![edge_inv_acct_both.clone()]),
                ..Default::default()
            },
            "widen_join_types",
            now,
        )
        .expect_err("re-enabling LEFT join must be rejected");
    assert!(matches!(
        err_type,
        LeaseError::NonMonotonicWidening {
            axis: "data.allowed_joins",
            ..
        }
    ));

    // 3. Adding an unapproved edge MUST FAIL
    let err_edge = chain
        .attenuate(
            AttenuationDelta {
                allowed_joins: Some(vec![edge_inv_acct_inner.clone(), edge_unapproved.clone()]),
                ..Default::default()
            },
            "widen_join_edge",
            now,
        )
        .expect_err("adding unapproved join edge must be rejected");
    assert!(matches!(
        err_edge,
        LeaseError::NonMonotonicWidening {
            axis: "data.allowed_joins",
            ..
        }
    ));

    // 4. Untrusted sublease proposal intersects allowed_joins downward and logs rejected widenings
    let report = chain
        .apply_untrusted_sublease_proposal(
            AttenuationDelta {
                allowed_joins: Some(vec![edge_inv_acct_both.clone(), edge_unapproved.clone()]),
                ..Default::default()
            },
            now,
        )
        .expect("untrusted sublease proposal must intersect safely");
    assert!(report.applied);
    assert!(!report.rejected_widening_clauses.is_empty());
    assert_eq!(chain.active().bounds.data.allowed_joins.len(), 1);
    assert_eq!(
        chain.active().bounds.data.allowed_joins[0].join_types,
        BTreeSet::from([SqlJoinType::Inner])
    );

    // 5. Direct assert_monotonic_narrowing rejects widening tool_rules[*].allowed_joins
    let prev_bounds = ActiveBounds::from_policy(&policy);
    let mut widened_tool_bounds = prev_bounds.clone();
    widened_tool_bounds
        .tools
        .tool_rules
        .get_mut("query_sql")
        .unwrap()
        .allowed_joins
        .as_mut()
        .unwrap()
        .push(edge_inv_line_inner.clone());
    let err_tool_widen = assert_monotonic_narrowing(&prev_bounds, exp, &widened_tool_bounds, exp)
        .expect_err("widening tool_rules.allowed_joins must be rejected");
    assert!(matches!(
        err_tool_widen,
        LeaseError::NonMonotonicWidening {
            axis: "tools.tool_rules.allowed_joins",
            ..
        }
    ));

    // 6a. Removing explicit `Some(...)` -> `None` on tool_rules[*].allowed_joins MUST FAIL
    let mut removed_tool_bounds = prev_bounds.clone();
    removed_tool_bounds
        .tools
        .tool_rules
        .get_mut("query_sql")
        .unwrap()
        .allowed_joins = None;
    let err_remove_explicit =
        assert_monotonic_narrowing(&prev_bounds, exp, &removed_tool_bounds, exp).expect_err(
            "removing explicit Some(...) -> None on tool_rules.allowed_joins must fail",
        );
    assert!(matches!(
        err_remove_explicit,
        LeaseError::NonMonotonicWidening {
            axis: "tools.tool_rules.allowed_joins",
            ..
        }
    ));

    // 6b. Removing explicit `Some(vec![])` -> `None` (inheriting wider global joins) MUST FAIL
    let mut removed_forbid_bounds = prev_bounds.clone();
    removed_forbid_bounds
        .tools
        .tool_rules
        .get_mut("forbid_joins_sql")
        .unwrap()
        .allowed_joins = None;
    let err_forbid_to_none =
        assert_monotonic_narrowing(&prev_bounds, exp, &removed_forbid_bounds, exp)
            .expect_err("changing explicit Some(vec![]) -> None must be rejected as widening");
    assert!(matches!(
        err_forbid_to_none,
        LeaseError::NonMonotonicWidening {
            axis: "tools.tool_rules.allowed_joins",
            ..
        }
    ));

    // 6c. Narrowing explicit `Some(non_empty)` -> `Some(vec![])` (forbid all joins) SUCCEEDS
    let mut narrowed_to_empty = prev_bounds.clone();
    narrowed_to_empty
        .tools
        .tool_rules
        .get_mut("query_sql")
        .unwrap()
        .allowed_joins = Some(Vec::new());
    assert_monotonic_narrowing(&prev_bounds, exp, &narrowed_to_empty, exp)
        .expect("narrowing Some(joins) -> Some(vec![]) to forbid all joins must succeed");
    assert!(narrowed_to_empty
        .effective_allowed_joins("query_sql")
        .is_empty());

    // 6d. Inserting a brand-new ToolRule with `Some(subset)` narrowing inherited global joins SUCCEEDS
    let mut prev_unruled = prev_bounds.clone();
    prev_unruled.tools.allowed_tools.insert("ad_hoc_sql".into());
    let mut next_ruled_narrow = prev_unruled.clone();
    next_ruled_narrow.tools.tool_rules.insert(
        "ad_hoc_sql".into(),
        ToolRule {
            allowed_joins: Some(vec![edge_inv_acct_inner.clone()]),
            ..Default::default()
        },
    );
    assert_monotonic_narrowing(&prev_unruled, exp, &next_ruled_narrow, exp)
        .expect("inserting new ToolRule with subset of inherited global joins must succeed");

    // 6e. Inserting a brand-new ToolRule with an edge NOT in inherited global joins MUST FAIL
    let mut next_ruled_wide = prev_unruled.clone();
    next_ruled_wide.tools.tool_rules.insert(
        "ad_hoc_sql".into(),
        ToolRule {
            allowed_joins: Some(vec![edge_unapproved.clone()]),
            ..Default::default()
        },
    );
    assert!(assert_monotonic_narrowing(&prev_unruled, exp, &next_ruled_wide, exp).is_err());

    // 7. Narrowing all joins to empty preserves `Some(vec![])` on ruled tools and verifies cleanly
    chain
        .attenuate(
            AttenuationDelta {
                allowed_joins: Some(Vec::new()),
                ..Default::default()
            },
            "block_all_joins",
            now,
        )
        .expect("narrowing allowed_joins to empty must succeed");
    assert!(chain.active().bounds.data.allowed_joins.is_empty());
    assert_eq!(
        chain.active().bounds.tools.tool_rules["query_sql"].allowed_joins,
        Some(Vec::new()),
        "narrowing a tool rule's joins to empty must preserve Some(vec![]) rather than None"
    );
    assert!(chain
        .active()
        .bounds
        .effective_allowed_joins("query_sql")
        .is_empty());
    verify_lease_chain(chain.hops(), &chain.verifying_key())
        .expect("valid join-narrowed chain must verify");
}

#[test]
fn wave_b_cumulative_ceilings_future_tokens_root_ttl_and_windows_sid_parser() {
    let now: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let base_policy = PolicySpec::from_path(&policy_path).unwrap();
    let operator_sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let operator_pk_hex = hex::encode(operator_sk.verifying_key().to_bytes());

    // 1. Cumulative ceiling attenuation: bind None -> Some, narrow downward, debit, clamp remaining, reject widening
    let mut policy_no_cum = base_policy.clone();
    policy_no_cum.data.max_cumulative_records = None;
    policy_no_cum.data.max_cumulative_bytes = None;
    let mut chain =
        LeaseChain::new_deterministic(&policy_no_cum, "traj_cum".into(), now, [9u8; 32]);
    assert_eq!(chain.active().bounds.data.max_cumulative_records, None);
    assert_eq!(chain.active().bounds.remaining_cumulative_records, None);

    chain
        .attenuate(
            AttenuationDelta {
                max_cumulative_records: Some(100),
                max_cumulative_bytes: Some(8192),
                ..Default::default()
            },
            "bind_cumulative_ceilings",
            now,
        )
        .expect("binding cumulative ceilings from None -> Some must succeed");
    assert_eq!(chain.active().bounds.data.max_cumulative_records, Some(100));
    assert_eq!(
        chain.active().bounds.remaining_cumulative_records,
        Some(100)
    );
    assert_eq!(chain.active().bounds.data.max_cumulative_bytes, Some(8192));
    assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(8192));

    // Debit 30 records and 2000 bytes -> remaining 70 records, 6192 bytes
    chain
        .attenuate(
            AttenuationDelta {
                debit_records: 30,
                debit_bytes: 2000,
                ..Default::default()
            },
            "debit_usage",
            now,
        )
        .unwrap();
    assert_eq!(chain.active().bounds.remaining_cumulative_records, Some(70));
    assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(6192));

    // Narrow ceiling to 80 records (remaining stays 70 = min(70, 80)) and 4096 bytes (remaining clamps to 4096)
    chain
        .attenuate(
            AttenuationDelta {
                max_cumulative_records: Some(80),
                max_cumulative_bytes: Some(4096),
                ..Default::default()
            },
            "narrow_cumulative_ceilings",
            now,
        )
        .expect("narrowing cumulative ceilings must succeed");
    assert_eq!(chain.active().bounds.data.max_cumulative_records, Some(80));
    assert_eq!(chain.active().bounds.remaining_cumulative_records, Some(70));
    assert_eq!(chain.active().bounds.data.max_cumulative_bytes, Some(4096));
    assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(4096));

    // Raising cumulative ceilings MUST fail with NonMonotonicWidening
    let err_rec = chain
        .attenuate(
            AttenuationDelta {
                max_cumulative_records: Some(81),
                ..Default::default()
            },
            "widen_cum_rec",
            now,
        )
        .expect_err("raising max_cumulative_records must fail");
    assert!(matches!(
        err_rec,
        LeaseError::NonMonotonicWidening {
            axis: "data.max_cumulative_records",
            ..
        }
    ));
    let err_bytes = chain
        .attenuate(
            AttenuationDelta {
                max_cumulative_bytes: Some(4097),
                ..Default::default()
            },
            "widen_cum_bytes",
            now,
        )
        .expect_err("raising max_cumulative_bytes must fail");
    assert!(matches!(
        err_bytes,
        LeaseError::NonMonotonicWidening {
            axis: "data.max_cumulative_bytes",
            ..
        }
    ));

    // Untrusted sublease proposal intersects cumulative ceilings safely
    let report = chain
        .apply_untrusted_sublease_proposal(
            AttenuationDelta {
                max_cumulative_records: Some(500),
                max_cumulative_bytes: Some(2048),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert!(report
        .rejected_widening_clauses
        .iter()
        .any(|c| c.contains("max_cumulative_records")));
    assert_eq!(chain.active().bounds.data.max_cumulative_records, Some(80));
    assert_eq!(chain.active().bounds.data.max_cumulative_bytes, Some(2048));
    assert_eq!(chain.active().bounds.remaining_cumulative_bytes, Some(2048));
    verify_lease_chain(chain.hops(), &chain.verifying_key()).unwrap();

    // 2. Future-dated LeaseToken & mismatched root_lease fields MUST fail verify_lease_token
    let future_issued = now + SignedDuration::from_secs(600);
    let future_token = mint_lease_token(
        &base_policy,
        &operator_sk,
        AttenuationDelta::default(),
        "future_dated",
        future_issued,
    )
    .unwrap();
    let err_future = verify_lease_token(&future_token, &base_policy, &operator_pk_hex, now)
        .expect_err("future-dated lease token (now < issued_at) must be rejected");
    assert!(matches!(err_future, LeaseError::InvalidToken(_)));

    // Re-sign a token with mismatched root_lease.trajectory_id != token.token_id
    let mut bad_traj = mint_lease_token(
        &base_policy,
        &operator_sk,
        AttenuationDelta::default(),
        "ok",
        now,
    )
    .unwrap();
    bad_traj.root_lease.trajectory_id = "other_traj".into();
    bad_traj.root_lease.lease_hash = bad_traj.root_lease.compute_hash();
    bad_traj.root_lease.signature_hex = hex::encode(
        operator_sk
            .sign(bad_traj.root_lease.lease_hash.as_bytes())
            .to_bytes(),
    );
    bad_traj.token_hash = bad_traj.compute_hash();
    bad_traj.signature_hex = hex::encode(
        operator_sk
            .sign(format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", bad_traj.token_hash).as_bytes())
            .to_bytes(),
    );
    assert!(matches!(
        verify_lease_token(&bad_traj, &base_policy, &operator_pk_hex, now),
        Err(LeaseError::InvalidToken(_))
    ));

    // Narrowed root_lease.bounds.time.lease_ttl_secs must cap verify_lease_token & new_from_verified_token
    let mut narrow_ttl_tok = mint_lease_token(
        &base_policy,
        &operator_sk,
        AttenuationDelta::default(),
        "narrow_ttl",
        now,
    )
    .unwrap();
    narrow_ttl_tok.root_lease.bounds.time.lease_ttl_secs = 30;
    narrow_ttl_tok.root_lease.lease_hash = narrow_ttl_tok.root_lease.compute_hash();
    narrow_ttl_tok.root_lease.signature_hex = hex::encode(
        operator_sk
            .sign(narrow_ttl_tok.root_lease.lease_hash.as_bytes())
            .to_bytes(),
    );
    narrow_ttl_tok.token_hash = narrow_ttl_tok.compute_hash();
    narrow_ttl_tok.signature_hex = hex::encode(
        operator_sk
            .sign(format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", narrow_ttl_tok.token_hash).as_bytes())
            .to_bytes(),
    );
    assert!(
        verify_lease_token(&narrow_ttl_tok, &base_policy, &operator_pk_hex, now).is_err(),
        "token expires_at exceeding narrowed root_lease.bounds.time.lease_ttl_secs must fail"
    );

    // 3. Root lease exceeding MAX_LEASE_TTL_SECS MUST be rejected by verify_lease_chain_with_step_ups
    let bad_root_chain = LeaseChain::new_with_signing_key(
        &base_policy,
        "traj_bad_ttl".into(),
        now,
        clone_signing_key(&operator_sk),
        KeyMode::OperatorPinned,
    );
    let mut forged_root = bad_root_chain.hops()[0].clone();
    forged_root.expires_at =
        forged_root.issued_at + SignedDuration::from_secs((MAX_LEASE_TTL_SECS + 1) as i64);
    forged_root.lease_hash = forged_root.compute_hash();
    forged_root.signature_hex = hex::encode(
        operator_sk
            .sign(forged_root.lease_hash.as_bytes())
            .to_bytes(),
    );
    let ttl_err = verify_lease_chain(&[forged_root], &operator_sk.verifying_key())
        .expect_err("root lease exceeding MAX_LEASE_TTL_SECS must be rejected");
    assert!(matches!(
        ttl_err,
        LeaseError::NonMonotonicWidening {
            axis: "time.expires_at",
            ..
        }
    ));
    let _ = bad_root_chain.active();

    // 4. Windows whoami CSV SID parser strictness
    assert_eq!(
        parse_whoami_csv_sid(
            "\"CORP\\alice\",\"S-1-5-21-3623811015-3361044348-30300820-1013\"\r\n"
        ),
        Some("S-1-5-21-3623811015-3361044348-30300820-1013".to_string())
    );
    assert_eq!(
        parse_whoami_csv_sid("\"CORP\\alice\",\"S-1-5-21;calc\""),
        None
    );
    assert_eq!(parse_whoami_csv_sid("\"CORP\\alice\",\"S-1-3-4\""), None);
    assert_eq!(
        parse_whoami_csv_sid("\"AzureAD\\alice\",\"S-1-12-1-123456789-987654321-111-222\"\r\n"),
        Some("S-1-12-1-123456789-987654321-111-222".to_string())
    );
    assert_eq!(parse_whoami_csv_sid("\"CORP\\alice\",\"Everyone\""), None);
    assert_eq!(parse_whoami_csv_sid(""), None);
}

#[test]
fn wave2_lease_token_mint_encode_decode_verify_and_attack_rejections() {
    let now: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let base_policy = PolicySpec::from_path(&policy_path).unwrap();

    let operator_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let operator_pk_hex = hex::encode(operator_sk.verifying_key().to_bytes());
    let wrong_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let wrong_pk_hex = hex::encode(wrong_sk.verifying_key().to_bytes());

    // 1. Mint narrowed token + encode (`vlp1.`) + decode + verify
    let narrowed_exp = now + SignedDuration::from_secs(120);
    let delta = AttenuationDelta {
        max_records: Some(5),
        expires_at: Some(narrowed_exp),
        revoke_tools: BTreeSet::from(["export_report".to_string()]),
        ..Default::default()
    };
    let token = mint_lease_token(&base_policy, &operator_sk, delta, "ci_scoped_run", now)
        .expect("minting strictly narrowed lease token must succeed");
    assert_eq!(token.schema_version, "1");
    assert_eq!(token.policy_hash, base_policy.policy_hash());
    assert_eq!(token.root_lease.hop_index, 0);
    assert_eq!(token.root_lease.bounds.data.max_records, Some(5));
    assert!(!token
        .root_lease
        .bounds
        .tools
        .allowed_tools
        .contains("export_report"));

    let wire = encode_lease_token(&token).expect("encode_lease_token must succeed");
    assert!(wire.starts_with(LEASE_TOKEN_WIRE_PREFIX));
    let decoded_wire = decode_lease_token(&format!("  {wire}\n"))
        .expect("decode_lease_token must accept vlp1. wire format with whitespace");
    assert_eq!(decoded_wire, token);

    let raw_json = serde_json::to_string(&token).unwrap();
    let decoded_json =
        decode_lease_token(&raw_json).expect("decode_lease_token must also accept raw JSON object");
    assert_eq!(decoded_json, token);

    let oversized = format!(
        "{LEASE_TOKEN_WIRE_PREFIX}{}",
        "A".repeat(MAX_LEASE_TOKEN_BYTES + 1)
    );
    assert!(decode_lease_token(&oversized).is_err());

    let verified = verify_lease_token(&decoded_wire, &base_policy, &operator_pk_hex, now)
        .expect("valid narrowed lease token must verify");
    assert_eq!(verified.bounds.data.max_records, Some(5));

    // 2. Empty delta mints Hop-0 directly and verifies
    let full_token = mint_lease_token(
        &base_policy,
        &operator_sk,
        AttenuationDelta::default(),
        "",
        now,
    )
    .expect("empty delta lease token must succeed");
    verify_lease_token(&full_token, &base_policy, &operator_pk_hex, now)
        .expect("empty delta lease token must verify");

    // 3. LeaseChain::new_from_verified_token constructs Hop 0 with narrowed bounds & capped TTL
    let runtime_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let chain = LeaseChain::new_from_verified_token(
        &base_policy,
        &decoded_wire,
        &operator_pk_hex,
        runtime_sk,
        KeyMode::OperatorPinned,
        "traj_from_token".into(),
        now + SignedDuration::from_secs(10),
    )
    .expect("new_from_verified_token must succeed");
    assert_eq!(chain.hops().len(), 1);
    assert_eq!(chain.active().bounds.data.max_records, Some(5));
    assert_eq!(chain.active().expires_at, narrowed_exp);
    verify_lease_chain(chain.hops(), &chain.verifying_key())
        .expect("chain from verified token must verify");

    // 4. Wrong trusted pubkey rejected
    assert!(verify_lease_token(&token, &base_policy, &wrong_pk_hex, now).is_err());

    // 5. Wrong policy_hash rejected
    let mut other_policy = base_policy.clone();
    other_policy.policy_id = "different_policy".into();
    assert!(verify_lease_token(&token, &other_policy, &operator_pk_hex, now).is_err());

    // 6. Expired token rejected
    assert!(verify_lease_token(
        &token,
        &base_policy,
        &operator_pk_hex,
        narrowed_exp + SignedDuration::from_secs(1),
    )
    .is_err());

    // 7. Tampered token rejected
    let mut tampered = token.clone();
    tampered.root_lease.bounds.data.max_records = Some(10);
    assert!(verify_lease_token(&tampered, &base_policy, &operator_pk_hex, now).is_err());

    // 8. Even an operator-re-signed token that widens beyond base_policy MUST BE REJECTED!
    let mut widened = token.clone();
    widened.root_lease.bounds.data.max_records = Some(999);
    widened.root_lease.lease_hash = widened.root_lease.compute_hash();
    widened.root_lease.signature_hex = hex::encode(
        operator_sk
            .sign(widened.root_lease.lease_hash.as_bytes())
            .to_bytes(),
    );
    widened.token_hash = widened.compute_hash();
    widened.signature_hex = hex::encode(
        operator_sk
            .sign(format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", widened.token_hash).as_bytes())
            .to_bytes(),
    );
    let widen_err = verify_lease_token(&widened, &base_policy, &operator_pk_hex, now)
        .expect_err("widened lease token must fail monotonic check against base_policy");
    assert!(matches!(
        widen_err,
        LeaseError::NonMonotonicWidening {
            axis: "data.max_records",
            ..
        }
    ));
}

#[test]
fn wave2_step_up_approval_mint_verify_and_chain_enforcement() {
    let t0: Timestamp = "2026-12-04T09:00:00Z".parse().unwrap();
    let t1 = t0 + SignedDuration::from_secs(10);
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let mut policy = PolicySpec::from_path(&policy_path).unwrap();
    policy.tools.max_calls = Some(2);
    policy.time.lease_ttl_secs = 60;

    let op_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let other_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let other_pk_hex = hex::encode(other_sk.verifying_key().to_bytes());

    // Mint validation checks
    assert!(mint_step_up_approval(
        &op_sk,
        "traj_su".into(),
        "parent".into(),
        StepUpGrant::default(),
        "empty grant",
        t0,
        60,
    )
    .is_err());
    assert!(mint_step_up_approval(
        &op_sk,
        "traj_su".into(),
        "parent".into(),
        StepUpGrant {
            add_global_calls: MAX_STEP_UP_CALLS_GRANT + 1,
            ..Default::default()
        },
        "too many calls",
        t0,
        60,
    )
    .is_err());
    assert!(mint_step_up_approval(
        &op_sk,
        "traj_su".into(),
        "parent".into(),
        StepUpGrant {
            extend_ttl_secs: MAX_LEASE_TTL_SECS + 1,
            ..Default::default()
        },
        "too long ttl",
        t0,
        60,
    )
    .is_err());
    assert!(mint_step_up_approval(
        &op_sk,
        "traj_su".into(),
        "parent".into(),
        StepUpGrant {
            add_global_calls: 1,
            ..Default::default()
        },
        "   ",
        t0,
        60,
    )
    .is_err());
    assert!(mint_step_up_approval(
        &op_sk,
        "traj_su".into(),
        "parent".into(),
        StepUpGrant {
            add_global_calls: 1,
            ..Default::default()
        },
        "zero validity",
        t0,
        0,
    )
    .is_err());

    // Ephemeral chain strictly rejects step-up
    let eph_chain = LeaseChain::new(&policy, "traj_eph".into(), t0);
    let eph_approval = mint_step_up_approval(
        &op_sk,
        "traj_eph".into(),
        eph_chain.active().lease_hash.clone(),
        StepUpGrant {
            add_global_calls: 3,
            ..Default::default()
        },
        "attempt on ephemeral",
        t0,
        60,
    )
    .unwrap();
    assert!(eph_chain
        .prepare_operator_step_up(&eph_approval, &op_pk_hex, t1)
        .is_err());

    // Operator-pinned chain accepts valid step-up
    let mut chain = LeaseChain::new_with_signing_key(
        &policy,
        "traj_pinned".into(),
        t0,
        clone_signing_key(&op_sk),
        KeyMode::OperatorPinned,
    );
    let parent_hash = chain.active().lease_hash.clone();
    let orig_exp = chain.active().expires_at;
    let approval = mint_step_up_approval(
        &op_sk,
        "traj_pinned".into(),
        parent_hash.clone(),
        StepUpGrant {
            add_global_calls: 5,
            extend_ttl_secs: 120,
            clear_taint_labels: BTreeSet::from(["broad_read".to_string()]),
        },
        "operator approved extra calls and taint clear",
        t0,
        30,
    )
    .unwrap();

    // Negative verification controls
    assert!(
        verify_step_up_approval(&approval, "wrong_traj", &parent_hash, &op_pk_hex, t1).is_err()
    );
    assert!(
        verify_step_up_approval(&approval, "traj_pinned", "wrong_parent", &op_pk_hex, t1).is_err()
    );
    assert!(
        verify_step_up_approval(&approval, "traj_pinned", &parent_hash, &other_pk_hex, t1).is_err()
    );
    assert!(verify_step_up_approval(
        &approval,
        "traj_pinned",
        &parent_hash,
        &op_pk_hex,
        t0 + SignedDuration::from_secs(31),
    )
    .is_err());
    assert!(verify_step_up_approval(
        &approval,
        "traj_pinned",
        &parent_hash,
        &op_pk_hex,
        t0 - SignedDuration::from_secs(1),
    )
    .is_err());

    // Prepare and commit valid step-up hop
    let prepared = chain
        .prepare_operator_step_up(&approval, &op_pk_hex, t1)
        .expect("valid step-up on OperatorPinned chain must prepare");
    chain.commit_prepared(prepared).unwrap();
    assert_eq!(chain.active().bounds.remaining_global_calls, Some(7));
    assert_eq!(
        chain.active().expires_at,
        orig_exp + SignedDuration::from_secs(120)
    );
    assert_eq!(
        chain.active().reason,
        format!("operator_step_up:{}", approval.approval_id)
    );

    // Plain verify_lease_chain MUST reject step-up hops (no approval / no trusted key)
    assert!(verify_lease_chain(chain.hops(), &chain.verifying_key()).is_err());

    // verify_lease_chain_with_step_ups verifies cleanly and returns 1
    let count = verify_lease_chain_with_step_ups(
        chain.hops(),
        &chain.verifying_key(),
        std::slice::from_ref(&approval),
        Some(&op_pk_hex),
    )
    .expect("step-up chain with matching approval and trusted key must verify");
    assert_eq!(count, 1);

    // Orphan unused approval MUST be rejected
    let orphan = mint_step_up_approval(
        &op_sk,
        "traj_pinned".into(),
        chain.active().lease_hash.clone(),
        StepUpGrant {
            add_global_calls: 1,
            ..Default::default()
        },
        "unused orphan",
        t1,
        30,
    )
    .unwrap();
    assert!(verify_lease_chain_with_step_ups(
        chain.hops(),
        &chain.verifying_key(),
        &[approval.clone(), orphan],
        Some(&op_pk_hex),
    )
    .is_err());

    // Forged widening of unrelated axis (max_records) on a step-up hop MUST be rejected
    let mut forged_hops = chain.hops().to_vec();
    forged_hops[1].bounds.data.max_records = Some(999);
    forged_hops[1].lease_hash = forged_hops[1].compute_hash();
    forged_hops[1].signature_hex =
        hex::encode(op_sk.sign(forged_hops[1].lease_hash.as_bytes()).to_bytes());
    assert!(verify_lease_chain_with_step_ups(
        &forged_hops,
        &chain.verifying_key(),
        std::slice::from_ref(&approval),
        Some(&op_pk_hex),
    )
    .is_err());
}

#[test]
fn round2_audit_remediation_p0b_qualified_scope_keys_p1a_sql_tool_and_p3_icacls() {
    let now = Timestamp::now();
    let exp = now + SignedDuration::from_secs(600);

    // [P0-B] Dropping table-qualified scope keys ("invoices.tenant_id", "invoices.customer_id",
    // "docs.file_path") from allowed_fields MUST be rejected by verify_monotonic_step AND
    // apply_untrusted_sublease_proposal!
    let mut policy = test_policy_with_fields(&[
        "invoices.id",
        "invoices.tenant_id",
        "invoices.customer_id",
        "docs.file_path",
        "invoices.total",
    ]);
    policy.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);

    let prev = ActiveBounds::from_policy(&policy);
    assert!(prune_expects_tenant(&prev, "query_sql"));
    assert!(prune_expects_entity(&prev, "query_sql"));
    assert!(prune_expects_resource(&prev, "query_sql"));

    // Drop invoices.tenant_id
    let mut drop_tenant = prev.clone();
    drop_tenant
        .data
        .allowed_fields
        .as_mut()
        .unwrap()
        .remove("invoices.tenant_id");
    let err_t = verify_monotonic_step(&prev, exp, &drop_tenant, exp)
        .expect_err("dropping qualified invoices.tenant_id must be rejected");
    assert!(
        matches!(
            err_t,
            LeaseError::NonMonotonicWidening {
                axis: "scope.require_record_scope_keys",
                ..
            }
        ),
        "unexpected error: {err_t:?}"
    );

    // Drop invoices.customer_id
    let mut drop_entity = prev.clone();
    drop_entity
        .data
        .allowed_fields
        .as_mut()
        .unwrap()
        .remove("invoices.customer_id");
    let err_e = verify_monotonic_step(&prev, exp, &drop_entity, exp)
        .expect_err("dropping qualified invoices.customer_id must be rejected");
    assert!(
        matches!(
            err_e,
            LeaseError::NonMonotonicWidening {
                axis: "scope.require_record_scope_keys",
                ..
            }
        ),
        "unexpected error: {err_e:?}"
    );

    // Drop docs.file_path
    let mut drop_res = prev.clone();
    drop_res
        .data
        .allowed_fields
        .as_mut()
        .unwrap()
        .remove("docs.file_path");
    let err_r = verify_monotonic_step(&prev, exp, &drop_res, exp)
        .expect_err("dropping qualified docs.file_path must be rejected");
    assert!(
        matches!(
            err_r,
            LeaseError::NonMonotonicWidening {
                axis: "scope.require_record_scope_keys",
                ..
            }
        ),
        "unexpected error: {err_r:?}"
    );

    // Untrusted sublease proposal trying to drop invoices.tenant_id MUST fail closed
    let mut chain = LeaseChain::new_deterministic(&policy, "traj_p0b".into(), now, [7u8; 32]);
    let untrusted_res = chain.apply_untrusted_sublease_proposal(
        AttenuationDelta {
            allowed_fields: Some(BTreeSet::from([
                "invoices.id".to_string(),
                "invoices.customer_id".to_string(),
                "docs.file_path".to_string(),
            ])),
            ..Default::default()
        },
        now,
    );
    assert!(
        untrusted_res.is_err(),
        "untrusted sublease dropping invoices.tenant_id must be rejected"
    );

    // [P1-A] Custom non-"sql" tool (`billing_fetch`) with `allowed_joins = Some([edge])`
    // remains a SQL tool when narrowed to `Some(vec![])`, and cannot be downgraded to non-SQL!
    let edge = AllowedJoin {
        left_table: "invoices".into(),
        left_column: "account_id".into(),
        right_table: "accounts".into(),
        right_column: "account_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    };
    let mut sql_pol = test_policy_with_fields(&["id"]);
    sql_pol.data.allowed_fields = None;
    sql_pol.tools.allowed_tools = BTreeSet::from(["billing_fetch".to_string()]);
    sql_pol.data.allowed_joins = vec![edge.clone()];
    sql_pol.tools.tool_rules.insert(
        "billing_fetch".into(),
        crate::policy::ToolRule {
            allowed_joins: Some(vec![edge]),
            ..Default::default()
        },
    );
    let prev_sql = ActiveBounds::from_policy(&sql_pol);
    assert!(
        is_policy_sql_tool(&prev_sql, "billing_fetch"),
        "tool with allowed_joins=Some([edge]) must be recognized as SQL tool"
    );

    // Narrowing allowed_joins to Some(vec![]) keeps is_policy_sql_tool == true and passes monotonic check!
    let mut next_empty_joins = prev_sql.clone();
    next_empty_joins
        .tools
        .tool_rules
        .get_mut("billing_fetch")
        .unwrap()
        .allowed_joins = Some(Vec::new());
    next_empty_joins.data.allowed_joins.clear();
    assert!(
        is_policy_sql_tool(&next_empty_joins, "billing_fetch"),
        "[P1-A] narrowing allowed_joins Some([edge]) -> Some(vec![]) MUST keep is_policy_sql_tool == true"
    );
    assert!(
        verify_monotonic_step(&prev_sql, exp, &next_empty_joins, exp).is_ok(),
        "legitimate narrowing of allowed_joins to Some(vec![]) must succeed"
    );

    // Downgrading SQL tool to non-SQL (removing rule / allowed_joins) MUST be rejected!
    let mut downgraded = prev_sql.clone();
    downgraded.tools.tool_rules.remove("billing_fetch");
    assert!(!is_policy_sql_tool(&downgraded, "billing_fetch"));
    assert!(
        verify_monotonic_step(&prev_sql, exp, &downgraded, exp).is_err(),
        "[P1-A] downgrading SQL tool to non-SQL must be rejected"
    );

    // [P3-2] Windows icacls path normalization converts `/` -> `\` and shields leading `-`
    assert_eq!(
        normalize_windows_icacls_path(Path::new("C:/Users/operator/keys/lease.key")),
        r"C:\Users\operator\keys\lease.key"
    );
    assert_eq!(
        normalize_windows_icacls_path(Path::new("/relative/lease.key")),
        r"\relative\lease.key"
    );
    assert_eq!(
        normalize_windows_icacls_path(Path::new("-flag-like.key")),
        r".\-flag-like.key"
    );
}

#[test]
fn round3_audit_remediation_p1_2_forbids_non_sql_to_sql_reclassification() {
    let exp = Timestamp::from_second(1_760_000_000).unwrap() + SignedDuration::from_secs(300);

    // 1. Existing non-SQL ToolRule with `allowed_joins: None` flipping to `Some(vec![])`
    //    (which flips `is_policy_sql_tool` from `false -> true`) MUST be rejected!
    let mut pol = test_policy_with_fields(&["id", "account_id"]);
    pol.tools.allowed_tools = BTreeSet::from(["billing_fetch".to_string()]);
    pol.tools.tool_rules.insert(
        "billing_fetch".into(),
        crate::policy::ToolRule {
            allowed_joins: None,
            ..Default::default()
        },
    );
    let prev = ActiveBounds::from_policy(&pol);
    assert!(!is_policy_sql_tool(&prev, "billing_fetch"));

    let mut next_upgraded = prev.clone();
    next_upgraded
        .tools
        .tool_rules
        .get_mut("billing_fetch")
        .unwrap()
        .allowed_joins = Some(Vec::new());
    assert!(is_policy_sql_tool(&next_upgraded, "billing_fetch"));
    let err = verify_monotonic_step(&prev, exp, &next_upgraded, exp)
        .expect_err("[P1-2] flipping is_policy_sql_tool false -> true via allowed_joins: None -> Some(vec![]) must be rejected");
    assert!(
        matches!(
            err,
            LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules",
                ..
            }
        ),
        "expected tools.tool_rules NonMonotonicWidening, got: {err:?}"
    );

    // 2. Unruled non-SQL tool gaining a new ToolRule with `allowed_joins: Some(vec![])`
    //    MUST ALSO be rejected!
    let mut pol_unruled = test_policy_with_fields(&["id", "account_id"]);
    pol_unruled.tools.allowed_tools = BTreeSet::from(["billing_fetch".to_string()]);
    let prev_unruled = ActiveBounds::from_policy(&pol_unruled);
    assert!(!is_policy_sql_tool(&prev_unruled, "billing_fetch"));

    let mut next_unruled_upgraded = prev_unruled.clone();
    next_unruled_upgraded.tools.tool_rules.insert(
        "billing_fetch".into(),
        crate::policy::ToolRule {
            allowed_joins: Some(Vec::new()),
            ..Default::default()
        },
    );
    assert!(is_policy_sql_tool(&next_unruled_upgraded, "billing_fetch"));
    assert!(
        verify_monotonic_step(&prev_unruled, exp, &next_unruled_upgraded, exp).is_err(),
        "[P1-2] inserting ToolRule with allowed_joins=Some(vec![]) on non-SQL tool must be rejected"
    );
}

#[test]
fn round4_audit_remediation_monotonicity_invariants() {
    let now = Timestamp::from_second(1_760_000_000).unwrap();
    let exp = now + SignedDuration::from_secs(300);

    // 1. [R4 P0-1] Under date_column = None + time bounds, denying all allowed DATE_COLS
    //    or dropping created_at MUST be rejected by verify_monotonic_step & sublease proposal.
    let mut pol_date = test_policy_with_fields(&["id", "account_id", "invoice_date", "total"]);
    pol_date.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    pol_date.time.max_lookback_days = Some(30);
    let mut chain_date =
        LeaseChain::new_deterministic(&pol_date, "traj_r4_p0_1".into(), now, [21u8; 32]);
    assert!(
        chain_date
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    add_denied_fields: BTreeSet::from([
                        "invoice_date".to_string(),
                        "date".to_string(),
                        "created_at".to_string(),
                    ]),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R4 P0-1] denying all allowed DATE_COLS must be rejected"
    );

    let mut pol_created = test_policy_with_fields(&["id", "account_id", "created_at", "total"]);
    pol_created.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    pol_created.time.max_lookback_days = Some(30);
    let mut chain_created =
        LeaseChain::new_deterministic(&pol_created, "traj_r4_p0_1b".into(), now, [22u8; 32]);
    assert!(
        chain_created
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    allowed_fields: Some(BTreeSet::from([
                        "id".to_string(),
                        "account_id".to_string(),
                        "total".to_string(),
                    ])),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R4 P0-1] dropping created_at under date_column=None must be rejected"
    );

    // 2. [R4 P0-2] Postgres/Generic JOIN policy with allowed_fields = None MUST reject
    //    introducing allowed_fields = Some(...) while allowed_joins remain non-empty,
    //    but allow it if allowed_joins are simultaneously emptied.
    let edge = AllowedJoin {
        left_table: "tenant_invoices".into(),
        left_column: "account_id".into(),
        right_table: "tenant_accounts".into(),
        right_column: "account_id".into(),
        join_types: BTreeSet::from([SqlJoinType::Inner]),
    };
    let mut pol_pg_join = test_policy_with_fields(&["id"]);
    pol_pg_join.data.allowed_fields = None;
    pol_pg_join.data.sql_dialect = SqlDialect::Postgres;
    pol_pg_join.data.allowed_joins = vec![edge];
    pol_pg_join.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_pg =
        LeaseChain::new_deterministic(&pol_pg_join, "traj_r4_p0_2".into(), now, [23u8; 32]);
    assert!(
        chain_pg
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    allowed_fields: Some(BTreeSet::from([
                        "tenant_invoices.id".to_string(),
                        "tenant_accounts.hstore".to_string(),
                    ])),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R4 P0-2] introducing allowed_fields on Postgres JOIN lease without emptying allowed_joins must be rejected"
    );
    assert!(
        chain_pg
            .attenuate(
                AttenuationDelta {
                    allowed_fields: Some(BTreeSet::from(["tenant_invoices.id".to_string()])),
                    allowed_joins: Some(Vec::new()),
                    ..Default::default()
                },
                "empty joins while narrowing fields",
                now,
            )
            .is_ok(),
        "[R4 P0-2] introducing allowed_fields while emptying allowed_joins must succeed"
    );

    // 3. [R4 P1-3] unscoped_tenant_sql_locked set at root and preserved across allowed_entities
    //    attenuation; clearing lock or flipping require_tenant_in_sql false -> true rejected.
    let mut pol_unscoped = test_policy_with_fields(&["id", "account_id", "invoice_date", "total"]);
    pol_unscoped.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
    pol_unscoped.scope.allowed_entities = None;
    pol_unscoped.scope.require_tenant_in_sql = false;
    pol_unscoped.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_unscoped =
        LeaseChain::new_deterministic(&pol_unscoped, "traj_r4_p1_3".into(), now, [24u8; 32]);
    assert!(chain_unscoped.active().bounds.unscoped_tenant_sql_locked);
    chain_unscoped
        .attenuate(
            AttenuationDelta {
                allowed_entities: Some(BTreeSet::from(["acct_globex".to_string()])),
                ..Default::default()
            },
            "lock entity",
            now,
        )
        .expect("entity attenuation preserves unscoped_tenant_sql_locked");
    assert!(
        chain_unscoped.active().bounds.unscoped_tenant_sql_locked,
        "[R4 P1-3] unscoped_tenant_sql_locked must remain true after allowed_entities attenuation"
    );
    let ctx = crate::enforce::EvaluationContext {
        current_fsm_state: "init".into(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::new(),
        now,
    };
    let agg_args = serde_json::json!({
        "sql": "SELECT account_id, SUM(total) AS total FROM invoices WHERE account_id = 'acct_globex' GROUP BY account_id LIMIT 10"
    })
    .as_object()
    .unwrap()
    .clone();
    let agg_eval =
        crate::enforce::evaluate_tool_call(chain_unscoped.active(), "query_sql", &agg_args, &ctx);
    assert!(
        !agg_eval.allowed
            && agg_eval
                .violations
                .iter()
                .any(|v| v.code == "sql_cross_tenant_aggregate_blocked"),
        "[R4 P1-3] cross-tenant SQL aggregate MUST remain blocked after allowed_entities attenuation: {:?}",
        agg_eval.violations
    );
    let prev_u = chain_unscoped.active().bounds.clone();
    let mut cleared_u = prev_u.clone();
    cleared_u.unscoped_tenant_sql_locked = false;
    assert!(
        verify_monotonic_step(&prev_u, exp, &cleared_u, exp).is_err(),
        "[R4 P1-3] clearing unscoped_tenant_sql_locked must be rejected"
    );
    let mut flipped_req = prev_u.clone();
    flipped_req.scope.require_tenant_in_sql = true;
    assert!(
        verify_monotonic_step(&prev_u, exp, &flipped_req, exp).is_err(),
        "[R4 P1-3] flipping require_tenant_in_sql false -> true under active allowed_tenants must be rejected"
    );

    // 4. [R4 P1-4] Denying active scope cols or dropping per-table entity col rejected.
    let mut pol_scope = test_policy_with_fields(&["id", "customer_id", "org_id", "total"]);
    pol_scope.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
    pol_scope.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
    pol_scope.scope.require_tenant_in_sql = true;
    pol_scope.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_scope =
        LeaseChain::new_deterministic(&pol_scope, "traj_r4_p1_4a".into(), now, [25u8; 32]);
    assert!(
        chain_scope
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    add_denied_fields: BTreeSet::from([
                        "customer_id".to_string(),
                        "org_id".to_string(),
                    ]),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R4 P1-4] denying all allowed ENTITY_COLS/TENANT_COLS must be rejected"
    );

    let mut pol_mt_scope = test_policy_with_fields(&[
        "invoices.id",
        "invoices.customer_id",
        "accounts.account_id",
        "accounts.company_name",
    ]);
    pol_mt_scope.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
    pol_mt_scope.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_mt =
        LeaseChain::new_deterministic(&pol_mt_scope, "traj_r4_p1_4b".into(), now, [26u8; 32]);
    assert!(
        chain_mt
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    allowed_fields: Some(BTreeSet::from([
                        "invoices.id".to_string(),
                        "accounts.account_id".to_string(),
                        "accounts.company_name".to_string(),
                    ])),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R4 P1-4] dropping invoices.customer_id while keeping accounts.account_id must be rejected"
    );

    // 5. [R5 P0] Table-qualified denied_fields on allowed_tables = None & quoted allowed_tables
    let mut pol_qual_deny =
        test_policy_with_fields(&["id", "created_at", "customer_id", "org_id", "total"]);
    pol_qual_deny.data.allowed_tables = None;
    pol_qual_deny.time.max_lookback_days = Some(30);
    pol_qual_deny.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
    pol_qual_deny.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
    pol_qual_deny.scope.require_tenant_in_sql = true;
    pol_qual_deny.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_qd =
        LeaseChain::new_deterministic(&pol_qual_deny, "traj_r5_p0a".into(), now, [27u8; 32]);
    assert!(
        chain_qd
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    add_denied_fields: BTreeSet::from(["invoices.created_at".to_string()]),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R5 P0] table-qualified invoices.created_at deny on allowed_tables=None must be rejected"
    );
    assert!(
        chain_qd
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    add_denied_fields: BTreeSet::from(["public.invoices.customer_id".to_string()]),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R5 P0] schema-qualified public.invoices.customer_id deny must be rejected"
    );

    // 6. [R5 P1-2] allowed_tenants None -> Some(...) sets unscoped_tenant_sql_locked = true
    //    and keeps closed_world_entities + observed_entities from unlocking SQL aggregates.
    let mut pol_cw = test_policy_with_fields(&["id", "account_id", "invoice_date", "total"]);
    pol_cw.scope.allowed_tenants = None;
    pol_cw.scope.allowed_entities = None;
    pol_cw.scope.require_tenant_in_sql = false;
    pol_cw.scope.closed_world_entities = true;
    pol_cw.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_cw =
        LeaseChain::new_deterministic(&pol_cw, "traj_r5_p1_2".into(), now, [28u8; 32]);
    assert!(!chain_cw.active().bounds.unscoped_tenant_sql_locked);
    chain_cw
        .attenuate(
            AttenuationDelta {
                allowed_tenants: Some(BTreeSet::from(["tenant_acme".to_string()])),
                ..Default::default()
            },
            "introduce tenant ceiling",
            now,
        )
        .expect("introducing allowed_tenants with account_id allowed succeeds");
    assert!(
        chain_cw.active().bounds.unscoped_tenant_sql_locked,
        "[R5 P1-2] introducing allowed_tenants while allowed_entities=None must set unscoped_tenant_sql_locked"
    );
    let cw_ctx = crate::enforce::EvaluationContext {
        current_fsm_state: "init".into(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::from(["acct_acme".to_string()]),
        now,
    };
    let cw_agg_args = serde_json::json!({
        "sql": "SELECT account_id, SUM(total) AS total FROM invoices WHERE account_id = 'acct_acme' GROUP BY account_id LIMIT 10"
    })
    .as_object()
    .unwrap()
    .clone();
    let cw_eval =
        crate::enforce::evaluate_tool_call(chain_cw.active(), "query_sql", &cw_agg_args, &cw_ctx);
    assert!(
        !cw_eval.allowed
            && cw_eval
                .violations
                .iter()
                .any(|v| v.code == "sql_cross_tenant_aggregate_blocked"),
        "[R5 P1-2] observed_entities must NOT unlock cross-tenant SQL aggregates: {:?}",
        cw_eval.violations
    );

    // 7. [R5 P1-3] 1-hop simultaneous drop + bound introduction AND hidden-column WHERE oracle rejected
    let mut pol_1hop = test_policy_with_fields(&["id", "created_at", "total"]);
    pol_1hop.time.max_lookback_days = None;
    pol_1hop.scope.allowed_entities = None;
    pol_1hop.scope.closed_world_entities = false;
    pol_1hop.scope.allowed_tenants = None;
    pol_1hop.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_1hop =
        LeaseChain::new_deterministic(&pol_1hop, "traj_r5_p1_3a".into(), now, [29u8; 32]);
    assert!(
        chain_1hop
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    allowed_fields: Some(BTreeSet::from(["id".to_string(), "total".to_string(),])),
                    min_date: Some(Date::new(1970, 1, 1).unwrap()),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R5 P1-3] 1-hop simultaneous drop of created_at + min_date introduction must be rejected"
    );
    let mut pol_hidden = test_policy_with_fields(&["id", "total"]);
    pol_hidden.time.max_lookback_days = None;
    pol_hidden.scope.allowed_entities = None;
    pol_hidden.scope.closed_world_entities = false;
    pol_hidden.scope.allowed_tenants = None;
    pol_hidden.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_hidden =
        LeaseChain::new_deterministic(&pol_hidden, "traj_r5_p1_3b".into(), now, [30u8; 32]);
    assert!(
        chain_hidden
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    min_date: Some(Date::new(1970, 1, 1).unwrap()),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R5 P1-3] introducing min_date when allowed_fields omits all DATE_COLS must be rejected"
    );
    assert!(
        chain_hidden
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    allowed_entities: Some(BTreeSet::from(["acct_victim".to_string()])),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R5 P1-3] introducing allowed_entities when allowed_fields omits all ENTITY_COLS must be rejected"
    );

    // 8. [R5 P1-1, P1-2, P2-1] Qualified date_column under allowed_tables=None rejected on
    //    time introduction; valid schema-qualified policy cleanly accepts lock_entity_on_first_read;
    //    closed_world_entities false -> true rejected when ENTITY_COLS absent.
    let mut pol_qdc = test_policy_with_fields(&["id", "total"]);
    pol_qdc.data.allowed_tables = None;
    pol_qdc.time.max_lookback_days = None;
    pol_qdc.scope.allowed_entities = None;
    pol_qdc.scope.closed_world_entities = false;
    pol_qdc.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    pol_qdc.tools.tool_rules.insert(
        "query_sql".into(),
        crate::policy::ToolRule {
            date_column: Some("invoices.bill_date".into()),
            ..Default::default()
        },
    );
    let mut chain_qdc =
        LeaseChain::new_deterministic(&pol_qdc, "traj_r5_p1_1".into(), now, [31u8; 32]);
    assert!(
        chain_qdc
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    min_date: Some(Date::new(1970, 1, 1).unwrap()),
                    ..Default::default()
                },
                now,
            )
            .is_err(),
        "[R5 P1-1] introducing time bounds for unpermitted qualified date_column under allowed_tables=None must be rejected"
    );
    let prev_cw_off = chain_qdc.active().bounds.clone();
    let mut next_cw_on = prev_cw_off.clone();
    next_cw_on.scope.closed_world_entities = true;
    assert!(
        verify_monotonic_step(&prev_cw_off, exp, &next_cw_on, exp).is_err(),
        "[R5 P2-1] flipping closed_world_entities false -> true without ENTITY_COLS must be rejected"
    );

    // Schema-qualified policy MUST allow legitimate lock_entity_on_first_read attenuation!
    let mut pol_schema = test_policy_with_fields(&[
        "public.invoices.id",
        "public.invoices.account_id",
        "public.invoices.invoice_date",
    ]);
    pol_schema.data.allowed_tables = Some(BTreeSet::from(["public.invoices".to_string()]));
    pol_schema.scope.allowed_entities = None;
    pol_schema.scope.lock_entity_on_first_read = true;
    pol_schema.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
    let mut chain_schema =
        LeaseChain::new_deterministic(&pol_schema, "traj_r5_p1_2_ok".into(), now, [32u8; 32]);
    assert!(
        chain_schema
            .attenuate(
                AttenuationDelta {
                    allowed_entities: Some(BTreeSet::from(["acct_acme".to_string()])),
                    ..Default::default()
                },
                "lock_entity_on_first_read",
                now,
            )
            .is_ok(),
        "[R5 P1-2] valid schema-qualified allowed_fields must allow lock_entity_on_first_read attenuation"
    );
}
