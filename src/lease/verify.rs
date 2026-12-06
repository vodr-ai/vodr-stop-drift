use super::{
    parse_verifying_key_hex, verify_step_up_approval, ActiveBounds, CapabilityLease, LeaseError,
    StepUpApproval,
};
use crate::policy::{
    check_normalized_resource_prefix, AllowedJoin, ArgBindings, ResponseMode, SqlDialect,
    SqlJoinType, ToolKind, MAX_LEASE_TTL_SECS, MAX_LOOKBACK_DAYS,
};
use crate::sql_ast::{table_has_any_col_in_allowed, DATE_COLS, ENTITY_COLS, TENANT_COLS};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use jiff::{SignedDuration, Timestamp};
use std::collections::BTreeSet;

pub(super) fn normalize_join_key(edge: &AllowedJoin) -> (String, String, String, String) {
    (
        edge.left_table.to_ascii_lowercase(),
        edge.left_column.to_ascii_lowercase(),
        edge.right_table.to_ascii_lowercase(),
        edge.right_column.to_ascii_lowercase(),
    )
}

pub(super) fn is_valid_join_table_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && raw.split('.').all(|seg| !seg.is_empty())
}

pub(super) fn is_valid_join_column_name(raw: &str) -> bool {
    !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn assert_allowed_joins_subset(
    parent_joins: &[AllowedJoin],
    child_joins: &[AllowedJoin],
    axis: &'static str,
) -> Result<(), LeaseError> {
    for child in child_joins {
        if !is_valid_join_table_name(&child.left_table)
            || !is_valid_join_column_name(&child.left_column)
            || !is_valid_join_table_name(&child.right_table)
            || !is_valid_join_column_name(&child.right_column)
            || child.join_types.is_empty()
        {
            return Err(LeaseError::NonMonotonicWidening {
                axis,
                detail: format!(
                    "malformed allowed_joins edge '{}.{} = {}.{}' ({:?})",
                    child.left_table,
                    child.left_column,
                    child.right_table,
                    child.right_column,
                    child.join_types
                ),
            });
        }
        let (c_lt, c_lc, c_rt, c_rc) = normalize_join_key(child);
        for &jt in &child.join_types {
            let covered = parent_joins.iter().any(|parent| {
                if !parent.join_types.contains(&jt) {
                    return false;
                }
                let (p_lt, p_lc, p_rt, p_rc) = normalize_join_key(parent);
                let forward = p_lt == c_lt && p_lc == c_lc && p_rt == c_rt && p_rc == c_rc;
                let reverse = jt == SqlJoinType::Inner
                    && p_lt == c_rt
                    && p_lc == c_rc
                    && p_rt == c_lt
                    && p_rc == c_lc;
                forward || reverse
            });
            if !covered {
                return Err(LeaseError::NonMonotonicWidening {
                    axis,
                    detail: format!(
                        "join edge '{}.{} = {}.{}' ({:?}) is not permitted by parent allowed_joins",
                        child.left_table,
                        child.left_column,
                        child.right_table,
                        child.right_column,
                        child.join_types
                    ),
                });
            }
        }
    }
    Ok(())
}

pub fn verify_lease_chain(
    hops: &[CapabilityLease],
    verifying_key: &VerifyingKey,
) -> Result<(), LeaseError> {
    verify_lease_chain_with_step_ups(hops, verifying_key, &[], None).map(|_| ())
}

pub fn verify_lease_chain_with_step_ups(
    hops: &[CapabilityLease],
    verifying_key: &VerifyingKey,
    step_up_approvals: &[StepUpApproval],
    trusted_pubkey_hex: Option<&str>,
) -> Result<usize, LeaseError> {
    if hops.is_empty() {
        return Err(LeaseError::EmptyChain);
    }

    let root = &hops[0];
    let max_allowed_expiry = root
        .issued_at
        .checked_add(SignedDuration::from_secs(MAX_LEASE_TTL_SECS as i64))
        .unwrap_or(root.issued_at);
    if root.expires_at > max_allowed_expiry {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.expires_at",
            detail: format!(
                "root lease expires_at {} exceeds MAX_LEASE_TTL_SECS ceiling {max_allowed_expiry}",
                root.expires_at
            ),
        });
    }
    let mut used_approvals = vec![false; step_up_approvals.len()];
    let mut step_ups_verified: usize = 0;

    for (idx, hop) in hops.iter().enumerate() {
        let computed = hop.compute_hash();
        if computed != hop.lease_hash {
            return Err(LeaseError::HashMismatch {
                hop: hop.hop_index,
                expected: hop.lease_hash.clone(),
                computed,
            });
        }
        if hop.hop_index as usize != idx {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "lease.hop_index",
                detail: format!(
                    "hop at index {idx} has mismatched hop_index {}",
                    hop.hop_index
                ),
            });
        }
        if hop.issued_at > hop.expires_at {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "lease.issued_at",
                detail: format!(
                    "hop {} issued_at {} > expires_at {}",
                    hop.hop_index, hop.issued_at, hop.expires_at
                ),
            });
        }
        if hop.bounds.time.lease_ttl_secs == 0
            || hop.bounds.time.lease_ttl_secs > MAX_LEASE_TTL_SECS
        {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "time.lease_ttl_secs",
                detail: format!(
                    "hop {} lease_ttl_secs {} outside valid range 1..={MAX_LEASE_TTL_SECS}",
                    hop.hop_index, hop.bounds.time.lease_ttl_secs
                ),
            });
        }
        if let Some(days) = hop.bounds.time.max_lookback_days {
            if !(0..=MAX_LOOKBACK_DAYS).contains(&days) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_lookback_days",
                    detail: format!(
                        "hop {} max_lookback_days {days} outside valid range 0..={MAX_LOOKBACK_DAYS}",
                        hop.hop_index
                    ),
                });
            }
        }
        for (tool, rule) in &hop.bounds.tools.tool_rules {
            if let Some(days) = rule.max_lookback_days {
                if !(0..=MAX_LOOKBACK_DAYS).contains(&days) {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.max_lookback_days",
                        detail: format!(
                            "hop {} tool '{tool}' max_lookback_days {days} outside valid range 0..={MAX_LOOKBACK_DAYS}",
                            hop.hop_index
                        ),
                    });
                }
            }
        }
        if idx == 0 {
            if hop.parent_hash != "GENESIS" {
                return Err(LeaseError::ParentHashMismatch {
                    hop: hop.hop_index,
                    expected: "GENESIS".into(),
                    found: hop.parent_hash.clone(),
                });
            }
        } else {
            let prev = &hops[idx - 1];
            if hop.parent_hash != prev.lease_hash {
                return Err(LeaseError::ParentHashMismatch {
                    hop: hop.hop_index,
                    expected: prev.lease_hash.clone(),
                    found: hop.parent_hash.clone(),
                });
            }
            if hop.trajectory_id != root.trajectory_id {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "lease.trajectory_id",
                    detail: format!(
                        "hop {} trajectory_id '{}' != root '{}'",
                        hop.hop_index, hop.trajectory_id, root.trajectory_id
                    ),
                });
            }
            if hop.policy_hash != root.policy_hash {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "lease.policy_hash",
                    detail: format!(
                        "hop {} policy_hash '{}' != root '{}'",
                        hop.hop_index, hop.policy_hash, root.policy_hash
                    ),
                });
            }
            if hop.issued_at < prev.issued_at {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "lease.issued_at",
                    detail: format!(
                        "hop {} issued_at {} < prev hop {} issued_at {}",
                        hop.hop_index, hop.issued_at, prev.hop_index, prev.issued_at
                    ),
                });
            }

            if let Some(approval_id) = hop.reason.strip_prefix("operator_step_up:") {
                let Some(trusted_pk) = trusted_pubkey_hex else {
                    return Err(LeaseError::InvalidStepUp(format!(
                        "hop {} claims operator_step_up '{}' without a trusted operator verifying key",
                        hop.hop_index, approval_id
                    )));
                };
                let (_, normalized_trusted_hex) = parse_verifying_key_hex(trusted_pk)?;
                let chain_vk_hex = hex::encode(verifying_key.to_bytes());
                if !chain_vk_hex.eq_ignore_ascii_case(&normalized_trusted_hex) {
                    return Err(LeaseError::InvalidStepUp(format!(
                        "hop {} lease chain key '{chain_vk_hex}' does not match trusted operator key '{normalized_trusted_hex}'",
                        hop.hop_index
                    )));
                }
                let Some(a_idx) = step_up_approvals.iter().enumerate().position(|(i, a)| {
                    !used_approvals[i]
                        && a.approval_id == approval_id
                        && a.parent_lease_hash == prev.lease_hash
                }) else {
                    return Err(LeaseError::InvalidStepUp(format!(
                        "hop {} references operator_step_up '{}' with no matching unused StepUpApproval for parent {}",
                        hop.hop_index, approval_id, prev.lease_hash
                    )));
                };
                let approval = &step_up_approvals[a_idx];
                verify_step_up_approval(
                    approval,
                    &root.trajectory_id,
                    &prev.lease_hash,
                    &normalized_trusted_hex,
                    hop.issued_at,
                )?;

                let mut expected_bounds = prev.bounds.clone();
                if approval.grant.add_global_calls > 0 {
                    if let Some(rem) = expected_bounds.remaining_global_calls.as_mut() {
                        *rem = rem.saturating_add(approval.grant.add_global_calls);
                    }
                }
                if hop.bounds != expected_bounds {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "operator_step_up.bounds",
                        detail: format!(
                            "hop {} bounds diverge from approved step-up grant '{}'",
                            hop.hop_index, approval.approval_id
                        ),
                    });
                }

                let max_step_exp = prev
                    .expires_at
                    .checked_add(SignedDuration::from_secs(
                        approval.grant.extend_ttl_secs as i64,
                    ))
                    .unwrap_or(max_allowed_expiry)
                    .min(max_allowed_expiry);
                if hop.expires_at < prev.expires_at || hop.expires_at > max_step_exp {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "operator_step_up.expires_at",
                        detail: format!(
                            "hop {} expires_at {} outside approved step-up range [{}, {}]",
                            hop.hop_index, hop.expires_at, prev.expires_at, max_step_exp
                        ),
                    });
                }

                used_approvals[a_idx] = true;
                step_ups_verified += 1;
            } else {
                assert_monotonic_narrowing(
                    &prev.bounds,
                    prev.expires_at,
                    &hop.bounds,
                    hop.expires_at,
                )?;
            }
        }

        let sig_bytes =
            hex::decode(&hop.signature_hex).map_err(|e| LeaseError::InvalidSignature {
                hop: hop.hop_index,
                detail: e.to_string(),
            })?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| LeaseError::InvalidSignature {
                hop: hop.hop_index,
                detail: "signature length != 64 bytes".into(),
            })?;
        let sig = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify(hop.lease_hash.as_bytes(), &sig)
            .map_err(|e| LeaseError::InvalidSignature {
                hop: hop.hop_index,
                detail: e.to_string(),
            })?;
    }

    if let Some((idx, orphan)) = step_up_approvals
        .iter()
        .enumerate()
        .find(|(i, _)| !used_approvals[*i])
    {
        return Err(LeaseError::InvalidStepUp(format!(
            "unused/orphan StepUpApproval[{idx}] '{}' has no matching step-up hop in lease chain",
            orphan.approval_id
        )));
    }

    Ok(step_ups_verified)
}

/// Alias for [`verify_monotonic_step`] asserting strict monotonic narrowing across all axes.
pub fn assert_monotonic_narrowing(
    prev: &ActiveBounds,
    prev_exp: Timestamp,
    next: &ActiveBounds,
    next_exp: Timestamp,
) -> Result<(), LeaseError> {
    verify_monotonic_step(prev, prev_exp, next, next_exp)
}

fn response_mode_strictness(mode: ResponseMode) -> u8 {
    match mode {
        ResponseMode::RedactPiiOnly => 0,
        ResponseMode::FailClosedText => 1,
        ResponseMode::StrictStructured => 2,
    }
}

const PRUNE_ENTITY_ID_KEYS_NORM: &[&str] =
    &["entityid", "accountid", "customerid", "userid", "patientid"];
const PRUNE_TENANT_ID_KEYS_NORM: &[&str] = &["tenantid", "orgid", "workspaceid"];
const PRUNE_RESOURCE_PATH_KEYS_NORM: &[&str] = &["path", "filepath", "uri"];

fn normalize_key_id(k: &str) -> String {
    k.to_ascii_lowercase().replace(['_', '-'], "")
}

pub(super) fn is_policy_sql_tool(bounds: &ActiveBounds, tool: &str) -> bool {
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| {
        r.arg_bindings.sql_arg.is_some() || r.allowed_tables.is_some() || r.allowed_joins.is_some()
    }) || tool.to_ascii_lowercase().contains("sql")
}

fn enforce_expects_entity(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_entities.is_none() && !bounds.scope.closed_world_entities {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.entity_arg.is_some())
        || (!is_policy_sql_tool(bounds, tool)
            && bounds.effective_allowed_fields(tool).is_some_and(|af| {
                af.contains("account_id") || af.contains("entity_id") || af.contains("customer_id")
            }))
}

fn enforce_expects_resource(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_prefixes.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.resource_arg.is_some())
        || (!is_policy_sql_tool(bounds, tool)
            && bounds
                .effective_allowed_fields(tool)
                .is_some_and(|af| af.contains("path")))
}

pub(super) fn prune_expects_entity(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_entities.is_none() && !bounds.scope.closed_world_entities {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.entity_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter().any(|f| {
                let bare = f.rsplit('.').next().unwrap_or(f);
                PRUNE_ENTITY_ID_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
            })
        })
}

pub(super) fn prune_expects_tenant(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_tenants.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.tenant_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter().any(|f| {
                let bare = f.rsplit('.').next().unwrap_or(f);
                PRUNE_TENANT_ID_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
            })
        })
}

pub(super) fn prune_expects_resource(bounds: &ActiveBounds, tool: &str) -> bool {
    if bounds.scope.allowed_prefixes.is_none() {
        return false;
    }
    let rule = bounds.tools.tool_rules.get(tool);
    rule.is_some_and(|r| r.arg_bindings.resource_arg.is_some())
        || bounds.effective_allowed_fields(tool).is_some_and(|af| {
            af.iter().any(|f| {
                let bare = f.rsplit('.').next().unwrap_or(f);
                PRUNE_RESOURCE_PATH_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
            })
        })
}

pub fn verify_monotonic_step(
    prev: &ActiveBounds,
    prev_exp: Timestamp,
    next: &ActiveBounds,
    next_exp: Timestamp,
) -> Result<(), LeaseError> {
    if next_exp > prev_exp {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.expires_at",
            detail: format!("{next_exp} > {prev_exp}"),
        });
    }
    if let Some(pf) = &prev.data.allowed_fields {
        match &next.data.allowed_fields {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.allowed_fields",
                    detail: "cannot remove allowed_fields allowlist".into(),
                })
            }
            Some(nf) if !nf.is_subset(pf) => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.allowed_fields",
                    detail: "next.allowed_fields is not a subset of prev.allowed_fields".into(),
                })
            }
            _ => {}
        }
    }
    if !prev.data.denied_fields.is_subset(&next.data.denied_fields) {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.denied_fields",
            detail: "cannot remove denied fields".into(),
        });
    }
    if !prev
        .data
        .pii_classes_blocked
        .is_subset(&next.data.pii_classes_blocked)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.pii_classes_blocked",
            detail: "cannot remove blocked PII classes".into(),
        });
    }
    if let Some(pt) = &prev.data.allowed_tables {
        match &next.data.allowed_tables {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.allowed_tables",
                    detail: "cannot remove allowed_tables allowlist".into(),
                })
            }
            Some(nt) => {
                let prev_lower: BTreeSet<String> =
                    pt.iter().map(|t| t.to_ascii_lowercase()).collect();
                if nt
                    .iter()
                    .any(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_tables",
                        detail: "next.allowed_tables is not a subset of prev.allowed_tables".into(),
                    });
                }
            }
        }
    }
    for tool in &next.tools.allowed_tools {
        if let Some(prev_tables) = prev.effective_allowed_tables(tool) {
            match next.effective_allowed_tables(tool) {
                None => {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_tables",
                        detail: format!("cannot remove allowed_tables allowlist for tool '{tool}'"),
                    })
                }
                Some(next_tables) => {
                    let prev_lower: BTreeSet<String> =
                        prev_tables.iter().map(|t| t.to_ascii_lowercase()).collect();
                    if next_tables
                        .iter()
                        .any(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                    {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "data.allowed_tables",
                            detail: format!(
                                "next.allowed_tables for tool '{tool}' is not a subset of prev"
                            ),
                        });
                    }
                }
            }
        }
    }
    assert_allowed_joins_subset(
        &prev.data.allowed_joins,
        &next.data.allowed_joins,
        "data.allowed_joins",
    )?;
    if let Some(pm) = prev.data.max_records {
        match next.data.max_records {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_records",
                    detail: "cannot lift max_records ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_records",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pm) = prev.data.max_cumulative_records {
        match next.data.max_cumulative_records {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_records",
                    detail: "cannot lift max_cumulative_records ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_records",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pm) = prev.data.max_cumulative_bytes {
        match next.data.max_cumulative_bytes {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_bytes",
                    detail: "cannot lift max_cumulative_bytes ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.max_cumulative_bytes",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if prev.data.disallow_wildcards && !next.data.disallow_wildcards {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.disallow_wildcards",
            detail: "cannot disable disallow_wildcards after lease issuance".into(),
        });
    }
    if response_mode_strictness(next.data.response_mode)
        < response_mode_strictness(prev.data.response_mode)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.response_mode",
            detail: format!(
                "cannot weaken response_mode from {:?} to {:?}",
                prev.data.response_mode, next.data.response_mode
            ),
        });
    }
    if next.data.max_text_bytes > prev.data.max_text_bytes {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.max_text_bytes",
            detail: format!(
                "{} > {}",
                next.data.max_text_bytes, prev.data.max_text_bytes
            ),
        });
    }
    if prev.data.block_non_text_content && !next.data.block_non_text_content {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.block_non_text_content",
            detail: "cannot disable block_non_text_content after lease issuance".into(),
        });
    }
    if prev.data.disallow_non_object_rows && !next.data.disallow_non_object_rows {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.disallow_non_object_rows",
            detail: "cannot disable disallow_non_object_rows after lease issuance".into(),
        });
    }
    if prev.data.sql_dialect != next.data.sql_dialect {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.sql_dialect",
            detail: format!(
                "cannot change sql_dialect from {:?} to {:?}",
                prev.data.sql_dialect, next.data.sql_dialect
            ),
        });
    }
    if next.data.max_frame_bytes > prev.data.max_frame_bytes {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "data.max_frame_bytes",
            detail: format!(
                "{} > {}",
                next.data.max_frame_bytes, prev.data.max_frame_bytes
            ),
        });
    }
    if !next
        .tools
        .allowed_tools
        .is_subset(&prev.tools.allowed_tools)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allowed_tools",
            detail: "next.allowed_tools is not a subset of prev.allowed_tools".into(),
        });
    }
    if let Some(pm) = prev.tools.max_calls {
        match next.tools.max_calls {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.max_calls",
                    detail: "cannot lift tools.max_calls ceiling".into(),
                })
            }
            Some(nm) if nm > pm => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.max_calls",
                    detail: format!("{nm} > {pm}"),
                })
            }
            _ => {}
        }
    }
    if prev.tools.writes_require_untainted && !next.tools.writes_require_untainted {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.writes_require_untainted",
            detail: "cannot disable writes_require_untainted after lease issuance".into(),
        });
    }
    if prev.tools.filter_manifest && !next.tools.filter_manifest {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.filter_manifest",
            detail: "cannot disable filter_manifest after lease issuance".into(),
        });
    }
    if !prev.tools.transitions.is_empty() {
        if next.tools.transitions.is_empty() && !next.tools.allowed_tools.is_empty() {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.transitions",
                detail: "cannot clear FSM transitions while tools remain allowed".into(),
            });
        }
        for t in &next.tools.transitions {
            if !prev.tools.transitions.contains(t) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.transitions",
                    detail: format!(
                        "cannot add new FSM transition {} --({})--> {}",
                        t.from, t.tool, t.to
                    ),
                });
            }
        }
    }
    if prev.tools.initial_state != next.tools.initial_state {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.initial_state",
            detail: format!(
                "cannot change initial_state from '{}' to '{}'",
                prev.tools.initial_state, next.tools.initial_state
            ),
        });
    }
    let mut checked_rule_keys: BTreeSet<&str> = next
        .tools
        .allowed_tools
        .iter()
        .map(String::as_str)
        .collect();
    if next.tools.allow_resources_read || next.tools.allowed_mcp_methods.contains("resources/read")
    {
        checked_rule_keys.insert("resources/read");
    }
    for &tool in &checked_rule_keys {
        let prev_dialect = prev.tools.tool_rules.get(tool).and_then(|r| r.sql_dialect);
        let next_dialect = next.tools.tool_rules.get(tool).and_then(|r| r.sql_dialect);
        if prev_dialect != next_dialect {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.sql_dialect",
                detail: format!(
                    "cannot change sql_dialect for tool '{tool}' from {:?} to {:?}",
                    prev_dialect, next_dialect
                ),
            });
        }
        let prev_date_col = prev
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.date_column.as_deref());
        let next_date_col = next
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.date_column.as_deref());
        if prev_date_col != next_date_col {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.date_column",
                detail: format!(
                    "cannot change or add date_column for tool '{tool}' from {:?} to {:?}",
                    prev_date_col, next_date_col
                ),
            });
        }
        let prev_has_tables = prev
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.allowed_tables.is_some());
        let next_has_tables = next
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.allowed_tables.is_some());
        if prev_has_tables != next_has_tables {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.allowed_tables",
                detail: format!(
                    "cannot toggle allowed_tables presence for tool '{tool}' ({prev_has_tables} -> {next_has_tables})"
                ),
            });
        }
        let prev_ignore_created = prev
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.ignore_created_at_horizon);
        let next_ignore_created = next
            .tools
            .tool_rules
            .get(tool)
            .is_some_and(|r| r.ignore_created_at_horizon);
        if !prev_ignore_created && next_ignore_created {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules.ignore_created_at_horizon",
                detail: format!(
                    "cannot enable ignore_created_at_horizon for tool '{tool}' after lease issuance"
                ),
            });
        }

        if let Some(prev_rule) = prev.tools.tool_rules.get(tool) {
            let Some(next_rule) = next.tools.tool_rules.get(tool) else {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules",
                    detail: format!("cannot remove ToolRule for active tool '{tool}'"),
                });
            };
            if prev_rule.kind != next_rule.kind {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.kind",
                    detail: format!(
                        "cannot change kind for tool '{tool}' from {:?} to {:?}",
                        prev_rule.kind, next_rule.kind
                    ),
                });
            }
            if let Some(pm) = prev_rule.max_calls {
                match next_rule.max_calls {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_calls",
                            detail: format!("cannot lift max_calls ceiling for tool '{tool}'"),
                        })
                    }
                    Some(nm) if nm > pm => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_calls",
                            detail: format!("for tool '{tool}': {nm} > {pm}"),
                        })
                    }
                    _ => {}
                }
            }
            if let (Some(pt), Some(nt)) = (&prev_rule.allowed_tables, &next_rule.allowed_tables) {
                let prev_lower: BTreeSet<String> =
                    pt.iter().map(|t| t.to_ascii_lowercase()).collect();
                if nt
                    .iter()
                    .any(|t| !prev_lower.contains(&t.to_ascii_lowercase()))
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.allowed_tables",
                        detail: format!(
                            "next.allowed_tables for tool '{tool}' is not a subset of prev"
                        ),
                    });
                }
            }
            match (&prev_rule.allowed_joins, &next_rule.allowed_joins) {
                (Some(_), None) => {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.allowed_joins",
                        detail: format!(
                            "cannot remove explicit allowed_joins allowlist for tool '{tool}'"
                        ),
                    });
                }
                (Some(prev_local), Some(next_local)) => {
                    assert_allowed_joins_subset(
                        prev_local,
                        next_local,
                        "tools.tool_rules.allowed_joins",
                    )?;
                }
                (None, Some(next_local)) => {
                    assert_allowed_joins_subset(
                        &prev.effective_allowed_joins(tool),
                        next_local,
                        "tools.tool_rules.allowed_joins",
                    )?;
                }
                (None, None) => {}
            }
            if let Some(pf) = &prev_rule.allowed_fields {
                match &next_rule.allowed_fields {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_fields",
                            detail: format!(
                                "cannot remove allowed_fields allowlist for tool '{tool}'"
                            ),
                        })
                    }
                    Some(nf) if !nf.is_subset(pf) => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_fields",
                            detail: format!(
                                "next.allowed_fields for tool '{tool}' is not a subset of prev"
                            ),
                        })
                    }
                    _ => {}
                }
            }
            if !prev_rule.denied_fields.is_subset(&next_rule.denied_fields) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.denied_fields",
                    detail: format!("cannot remove denied_fields for tool '{tool}'"),
                });
            }
            if let Some(pa) = &prev_rule.allowed_args {
                match &next_rule.allowed_args {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_args",
                            detail: format!(
                                "cannot remove allowed_args allowlist for tool '{tool}'"
                            ),
                        })
                    }
                    Some(na) if !na.is_subset(pa) => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.allowed_args",
                            detail: format!(
                                "next.allowed_args for tool '{tool}' is not a subset of prev"
                            ),
                        })
                    }
                    _ => {}
                }
            }
            if !prev_rule.required_args.is_subset(&next_rule.required_args) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.required_args",
                    detail: format!("cannot remove required_args for tool '{tool}'"),
                });
            }
            if let Some(pm) = prev_rule.max_records {
                match next_rule.max_records {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_records",
                            detail: format!("cannot lift max_records ceiling for tool '{tool}'"),
                        })
                    }
                    Some(nm) if nm > pm => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_records",
                            detail: format!("for tool '{tool}': {nm} > {pm}"),
                        })
                    }
                    _ => {}
                }
            }
            if let Some(pd) = prev_rule.max_lookback_days {
                match next_rule.max_lookback_days {
                    None => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_lookback_days",
                            detail: format!(
                                "cannot lift max_lookback_days ceiling for tool '{tool}'"
                            ),
                        })
                    }
                    Some(nd) if nd > pd => {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "tools.tool_rules.max_lookback_days",
                            detail: format!("for tool '{tool}': {nd} > {pd}"),
                        })
                    }
                    _ => {}
                }
            }
            let prev_eff_rm = prev_rule.response_mode.unwrap_or(prev.data.response_mode);
            let next_eff_rm = next_rule.response_mode.unwrap_or(next.data.response_mode);
            if response_mode_strictness(next_eff_rm) < response_mode_strictness(prev_eff_rm) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.response_mode",
                    detail: format!(
                        "cannot weaken response_mode for tool '{tool}' from {:?} to {:?}",
                        prev_eff_rm, next_eff_rm
                    ),
                });
            }
            if prev_rule.arg_bindings != next_rule.arg_bindings {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.arg_bindings",
                    detail: format!("cannot mutate arg_bindings for tool '{tool}'"),
                });
            }
            for (arg_name, prev_avr) in &prev_rule.arg_value_rules {
                let Some(next_avr) = next_rule.arg_value_rules.get(arg_name) else {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.arg_value_rules",
                        detail: format!(
                            "cannot remove arg_value_rule '{arg_name}' for tool '{tool}'"
                        ),
                    });
                };
                if let Some(pv) = &prev_avr.allowed_values {
                    match &next_avr.allowed_values {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_values",
                                detail: format!(
                                    "cannot remove allowed_values on '{tool}.{arg_name}'"
                                ),
                            })
                        }
                        Some(nv) if !nv.is_subset(pv) => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_values",
                                detail: format!(
                                    "next.allowed_values on '{tool}.{arg_name}' is not a subset of prev"
                                ),
                            })
                        }
                        _ => {}
                    }
                }
                if let Some(pp) = &prev_avr.allowed_prefixes {
                    match &next_avr.allowed_prefixes {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_prefixes",
                                detail: format!(
                                    "cannot remove allowed_prefixes on '{tool}.{arg_name}'"
                                ),
                            })
                        }
                        Some(np)
                            if np
                                .iter()
                                .any(|n| !pp.iter().any(|p| n.starts_with(p.as_str()))) =>
                        {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.allowed_prefixes",
                                detail: format!(
                                    "next.allowed_prefixes on '{tool}.{arg_name}' is not contained in prev"
                                ),
                            })
                        }
                        _ => {}
                    }
                }
                if let Some(pl) = prev_avr.max_length {
                    match next_avr.max_length {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.max_length",
                                detail: format!("cannot lift max_length on '{tool}.{arg_name}'"),
                            })
                        }
                        Some(nl) if nl > pl => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.arg_value_rules.max_length",
                                detail: format!("on '{tool}.{arg_name}': {nl} > {pl}"),
                            })
                        }
                        _ => {}
                    }
                }
                if prev_avr.disallow_urls && !next_avr.disallow_urls {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.arg_value_rules.disallow_urls",
                        detail: format!("cannot disable disallow_urls on '{tool}.{arg_name}'"),
                    });
                }
            }
            if let Some(prev_pc) = &prev_rule.post_call {
                let Some(next_pc) = &next_rule.post_call else {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.post_call",
                        detail: format!("cannot remove post_call rule for tool '{tool}'"),
                    });
                };
                if !prev_pc.revoke_tools.is_subset(&next_pc.revoke_tools) {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.post_call.revoke_tools",
                        detail: format!("cannot remove revoke_tools for tool '{tool}'"),
                    });
                }
                if !prev_pc
                    .add_taint_labels
                    .is_subset(&next_pc.add_taint_labels)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.tool_rules.post_call.add_taint_labels",
                        detail: format!("cannot remove add_taint_labels for tool '{tool}'"),
                    });
                }
                if let Some(pt) = prev_pc.tighten_max_records {
                    match next_pc.tighten_max_records {
                        None => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.post_call.tighten_max_records",
                                detail: format!(
                                    "cannot lift tighten_max_records for tool '{tool}'"
                                ),
                            })
                        }
                        Some(nt) if nt > pt => {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "tools.tool_rules.post_call.tighten_max_records",
                                detail: format!("for tool '{tool}': {nt} > {pt}"),
                            })
                        }
                        _ => {}
                    }
                }
            }
        } else if let Some(next_rule) = next.tools.tool_rules.get(tool) {
            // An unruled tool defaults to `ToolKind::Read`, `prev.data.response_mode`, and
            // `ArgBindings::default()`. Inserting a new `ToolRule` in a later hop may only
            // narrow bounds — never change tool kind, weaken response_mode, or alter arg_bindings.
            if next_rule.kind != ToolKind::Read {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.kind",
                    detail: format!(
                        "cannot insert ToolRule for unruled tool '{tool}' with non-Read kind {:?}",
                        next_rule.kind
                    ),
                });
            }
            let next_eff_rm = next_rule.response_mode.unwrap_or(next.data.response_mode);
            if response_mode_strictness(next_eff_rm)
                < response_mode_strictness(prev.data.response_mode)
            {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.response_mode",
                    detail: format!(
                        "cannot insert ToolRule for unruled tool '{tool}' weakening response_mode from {:?} to {:?}",
                        prev.data.response_mode, next_eff_rm
                    ),
                });
            }
            if next_rule.arg_bindings != ArgBindings::default() {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.tool_rules.arg_bindings",
                    detail: format!("cannot insert custom arg_bindings for unruled tool '{tool}'"),
                });
            }
            if let Some(ref next_local) = next_rule.allowed_joins {
                assert_allowed_joins_subset(
                    &prev.effective_allowed_joins(tool),
                    next_local,
                    "tools.tool_rules.allowed_joins",
                )?;
            }
        }
        assert_allowed_joins_subset(
            &prev.effective_allowed_joins(tool),
            &next.effective_allowed_joins(tool),
            "data.allowed_joins",
        )?;
    }
    if !next
        .tools
        .allowed_mcp_methods
        .is_subset(&prev.tools.allowed_mcp_methods)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allowed_mcp_methods",
            detail: "next.allowed_mcp_methods is not a subset of prev.allowed_mcp_methods".into(),
        });
    }
    if !prev.tools.allow_resources_read && next.tools.allow_resources_read {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allow_resources_read",
            detail: "cannot enable allow_resources_read after lease issuance".into(),
        });
    }
    if !prev.tools.allow_server_sampling && next.tools.allow_server_sampling {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allow_server_sampling",
            detail: "cannot enable allow_server_sampling after lease issuance".into(),
        });
    }
    if !next
        .tools
        .allowed_server_notifications
        .is_subset(&prev.tools.allowed_server_notifications)
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allowed_server_notifications",
            detail: "next.allowed_server_notifications is not a subset of prev.allowed_server_notifications".into(),
        });
    }
    if let Some(pp) = &prev.scope.allowed_prefixes {
        match &next.scope.allowed_prefixes {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_prefixes",
                    detail: "cannot lift allowed_prefixes ceiling".into(),
                })
            }
            Some(np) => {
                for p in np {
                    if check_normalized_resource_prefix(p, Some(pp)).is_err() {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "scope.allowed_prefixes",
                            detail: format!("prefix '{p}' is not contained under prev prefixes"),
                        });
                    }
                }
            }
        }
    }
    if let Some(pe) = &prev.scope.allowed_entities {
        match &next.scope.allowed_entities {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_entities",
                    detail: "cannot lift allowed_entities ceiling".into(),
                })
            }
            Some(ne) if !ne.is_subset(pe) => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_entities",
                    detail: "next.allowed_entities is not a subset of prev".into(),
                })
            }
            _ => {}
        }
    }
    if let Some(pt) = &prev.scope.allowed_tenants {
        match &next.scope.allowed_tenants {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_tenants",
                    detail: "cannot lift allowed_tenants ceiling".into(),
                })
            }
            Some(nt) if !nt.is_subset(pt) => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.allowed_tenants",
                    detail: "next.allowed_tenants is not a subset of prev".into(),
                })
            }
            _ => {}
        }
    }
    if prev.scope.closed_world_entities && !next.scope.closed_world_entities {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.closed_world_entities",
            detail: "cannot disable closed_world_entities after lease issuance".into(),
        });
    }
    if prev.scope.lock_entity_on_first_read && !next.scope.lock_entity_on_first_read {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.lock_entity_on_first_read",
            detail: "cannot disable lock_entity_on_first_read after lease issuance".into(),
        });
    }
    if prev.scope.require_explicit_scope_args && !next.scope.require_explicit_scope_args {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_explicit_scope_args",
            detail: "cannot disable require_explicit_scope_args after lease issuance".into(),
        });
    }
    if prev.scope.require_record_scope_keys && !next.scope.require_record_scope_keys {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_record_scope_keys",
            detail: "cannot disable require_record_scope_keys after lease issuance".into(),
        });
    }
    for &tool in &checked_rule_keys {
        let prev_is_sql = is_policy_sql_tool(prev, tool);
        let next_is_sql = is_policy_sql_tool(next, tool);
        if prev_is_sql != next_is_sql {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "tools.tool_rules",
                detail: format!(
                    "cannot reclassify SQL status for tool '{tool}' ({prev_is_sql} -> {next_is_sql})"
                ),
            });
        }
        if prev.scope.require_explicit_scope_args {
            if enforce_expects_entity(prev, tool) && !enforce_expects_entity(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_explicit_scope_args",
                    detail: format!(
                        "cannot drop explicit entity scope-key expectation for tool '{tool}'"
                    ),
                });
            }
            if enforce_expects_resource(prev, tool) && !enforce_expects_resource(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_explicit_scope_args",
                    detail: format!(
                        "cannot drop explicit resource scope-key expectation for tool '{tool}'"
                    ),
                });
            }
        }
        if prev.scope.require_record_scope_keys {
            if prune_expects_entity(prev, tool) && !prune_expects_entity(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    detail: format!(
                        "cannot drop record entity scope-key expectation for tool '{tool}'"
                    ),
                });
            }
            if prune_expects_tenant(prev, tool) && !prune_expects_tenant(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    detail: format!(
                        "cannot drop record tenant scope-key expectation for tool '{tool}'"
                    ),
                });
            }
            if prune_expects_resource(prev, tool) && !prune_expects_resource(next, tool) {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "scope.require_record_scope_keys",
                    detail: format!(
                        "cannot drop record resource scope-key expectation for tool '{tool}'"
                    ),
                });
            }
        }

        // [R4 P0-2] Postgres/Generic multi-table JOINs fail closed when `allowed_fields = None`
        // (`sql_join_requires_allowed_fields`). Introducing `allowed_fields: None -> Some(...)`
        // while `allowed_joins` remain non-empty would unlock JOINs that were blocked at parent!
        let effective_dialect = prev
            .tools
            .tool_rules
            .get(tool)
            .and_then(|r| r.sql_dialect)
            .unwrap_or(prev.data.sql_dialect);
        let prev_eff_af = prev.effective_allowed_fields(tool);
        let next_eff_af = next.effective_allowed_fields(tool);
        if matches!(
            effective_dialect,
            SqlDialect::Postgres | SqlDialect::Generic
        ) && !prev.effective_allowed_joins(tool).is_empty()
            && prev_eff_af.is_none()
            && next_eff_af.is_some()
            && !next.effective_allowed_joins(tool).is_empty()
        {
            return Err(LeaseError::NonMonotonicWidening {
                axis: "data.allowed_fields",
                detail: format!(
                    "cannot unlock Postgres/Generic JOINs for tool '{tool}' by introducing allowed_fields while allowed_joins remain non-empty"
                ),
            });
        }

        // [R4 P0-1 & P1-4, R5 P0/P1] Prevent non-monotonic activation of SQL WHERE/ON fallback
        // column exemptions (`!table_has_any_col_in_allowed(...)`) via allowed_fields narrowing,
        // denied_fields growth (including table-qualified denies & quoted allowed_tables), or
        // 1-hop bound introduction (`None -> Some`) for DATE_COLS, ENTITY_COLS, and TENANT_COLS.
        if let (Some(pf), Some(nf)) = (&prev_eff_af, &next_eff_af) {
            let normalize_table_scope = |raw: &str| -> String {
                raw.split('.')
                    .map(|p| {
                        p.trim()
                            .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                            .to_ascii_lowercase()
                    })
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join(".")
            };
            let insert_table_and_bare = |scopes: &mut BTreeSet<String>, raw: &str| {
                let norm = normalize_table_scope(raw);
                if !norm.is_empty() {
                    if let Some((_, bare)) = norm.rsplit_once('.') {
                        if !bare.is_empty() {
                            scopes.insert(bare.to_string());
                        }
                    }
                    scopes.insert(norm);
                }
            };

            let prev_denied = prev.effective_denied_fields(tool);
            let next_denied = next.effective_denied_fields(tool);
            let next_allowed_tables = next.effective_allowed_tables(tool);
            let mut table_scopes: BTreeSet<String> = BTreeSet::new();
            if let Some(ref next_tables) = next_allowed_tables {
                // Only tables still queryable under `next` can ever enter SQL AST evaluation,
                // and `field_denied_for_table` already matches bare-table denies against
                // schema-qualified names. Do NOT synthesize `""` or bare suffixes here so
                // valid table- or schema-qualified policies can cleanly attenuate scope/time.
                let mut bare_next_tables: BTreeSet<String> = BTreeSet::new();
                for t in next_tables {
                    let norm = normalize_table_scope(t);
                    if !norm.is_empty() {
                        if !norm.contains('.') {
                            bare_next_tables.insert(norm.clone());
                        }
                        table_scopes.insert(norm);
                    }
                }
                // Also include any schema-qualified prefix from `pf`/`prev_denied`/`next_denied`
                // whose bare table name matches a bare entry in `next_tables`.
                if !bare_next_tables.is_empty() {
                    for f in pf
                        .iter()
                        .chain(prev_denied.iter())
                        .chain(next_denied.iter())
                    {
                        if let Some((tbl, _)) = f.rsplit_once('.') {
                            let norm = normalize_table_scope(tbl);
                            if let Some((_, bare)) = norm.rsplit_once('.') {
                                if bare_next_tables.contains(bare) {
                                    table_scopes.insert(norm);
                                }
                            }
                        }
                    }
                }
            } else {
                table_scopes.insert(String::new());
                for edge in prev.effective_allowed_joins(tool) {
                    insert_table_and_bare(&mut table_scopes, &edge.left_table);
                    insert_table_and_bare(&mut table_scopes, &edge.right_table);
                }
                for f in pf
                    .iter()
                    .chain(prev_denied.iter())
                    .chain(next_denied.iter())
                {
                    if let Some((tbl, _)) = f.rsplit_once('.') {
                        insert_table_and_bare(&mut table_scopes, tbl);
                    }
                }
            }

            let prev_has_time_bounds = prev.effective_max_lookback_days(tool).is_some()
                || prev.time.min_date.is_some()
                || prev.time.max_date.is_some();
            let next_has_time_bounds = next.effective_max_lookback_days(tool).is_some()
                || next.time.min_date.is_some()
                || next.time.max_date.is_some();
            let prev_date_col = prev
                .tools
                .tool_rules
                .get(tool)
                .and_then(|r| r.date_column.as_deref());
            let prev_date_col_none = prev_date_col.is_none();
            let check_date = (prev_has_time_bounds || next_has_time_bounds) && prev_date_col_none;
            let check_entity = prev.scope.allowed_entities.is_some()
                || next.scope.allowed_entities.is_some()
                || prev.scope.closed_world_entities
                || next.scope.closed_world_entities;
            let check_tenant =
                prev.scope.allowed_tenants.is_some() || next.scope.allowed_tenants.is_some();

            let time_newly_activated = !prev_has_time_bounds && next_has_time_bounds;
            let entity_newly_activated = prev.scope.allowed_entities.is_none()
                && (next.scope.allowed_entities.is_some()
                    || (!prev.scope.closed_world_entities && next.scope.closed_world_entities));
            let tenant_where_newly_activated = prev.scope.allowed_tenants.is_none()
                && next.scope.allowed_tenants.is_some()
                && (next.scope.require_tenant_in_sql
                    || !next.effective_allowed_joins(tool).is_empty());

            // [R5 P1-1] Check table-qualified `date_column = "table.col"` directly outside
            // `table_scopes` so it is enforced even when `allowed_tables = None`, when its
            // table prefix never appeared in `allowed_fields`/`denied_fields`, or when
            // `prev_date_col` and `next_allowed_tables` differ by schema qualification.
            let prev_date_col_qualified = prev_date_col.and_then(|dc| {
                let (req_tbl, col) = dc.rsplit_once('.')?;
                let req_tbl_norm = normalize_table_scope(req_tbl);
                (!req_tbl_norm.is_empty() && !col.is_empty()).then_some((req_tbl_norm, col))
            });
            if time_newly_activated {
                if let Some((ref req_tbl_norm, col)) = prev_date_col_qualified {
                    let req_bare = req_tbl_norm
                        .rsplit_once('.')
                        .map_or(req_tbl_norm.as_str(), |(_, b)| b);
                    let mut target_tables: Vec<String> = Vec::new();
                    if let Some(ref next_tables) = next_allowed_tables {
                        for t in next_tables {
                            let t_norm = normalize_table_scope(t);
                            if t_norm.is_empty() {
                                continue;
                            }
                            let t_bare =
                                t_norm.rsplit_once('.').map_or(t_norm.as_str(), |(_, b)| b);
                            if t_norm == *req_tbl_norm
                                || t_bare == req_tbl_norm.as_str()
                                || t_norm.as_str() == req_bare
                            {
                                target_tables.push(t_norm);
                            }
                        }
                    } else {
                        target_tables.push(req_tbl_norm.clone());
                    }
                    for target_t in &target_tables {
                        if !table_has_any_col_in_allowed(
                            Some(target_t.as_str()),
                            &[col],
                            pf,
                            &prev_denied,
                        ) {
                            return Err(LeaseError::NonMonotonicWidening {
                                axis: "time.max_lookback_days",
                                detail: format!(
                                    "cannot introduce time bounds for tool '{tool}' (qualified date_column '{target_t}.{col}') when that column was not allowed at parent (would activate hidden-column WHERE oracle)"
                                ),
                            });
                        }
                    }
                }
            }

            let prev_date_col_is_qualified = prev_date_col_qualified.is_some();
            for t in &table_scopes {
                let t_opt = if t.is_empty() { None } else { Some(t.as_str()) };
                let scope_label = if t.is_empty() { "<flat>" } else { t.as_str() };
                if check_date
                    && table_has_any_col_in_allowed(t_opt, DATE_COLS, pf, &prev_denied)
                    && !table_has_any_col_in_allowed(t_opt, DATE_COLS, nf, &next_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_fields",
                        detail: format!(
                            "cannot remove/deny all allowed DATE_COLS for tool '{tool}' (table scope '{scope_label}') when date_column is None and time bounds are active"
                        ),
                    });
                }
                if time_newly_activated && !prev_date_col_is_qualified {
                    let prev_permits_date = match prev_date_col {
                        Some(dc) => table_has_any_col_in_allowed(t_opt, &[dc], pf, &prev_denied),
                        None => table_has_any_col_in_allowed(t_opt, DATE_COLS, pf, &prev_denied),
                    };
                    if !prev_permits_date {
                        return Err(LeaseError::NonMonotonicWidening {
                            axis: "time.max_lookback_days",
                            detail: format!(
                                "cannot introduce time bounds for tool '{tool}' (table scope '{scope_label}') when no non-denied date column was allowed at parent (would activate hidden-column WHERE oracle)"
                            ),
                        });
                    }
                }
                if check_entity
                    && table_has_any_col_in_allowed(t_opt, ENTITY_COLS, pf, &prev_denied)
                    && !table_has_any_col_in_allowed(t_opt, ENTITY_COLS, nf, &next_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_fields",
                        detail: format!(
                            "cannot remove/deny all allowed ENTITY_COLS for tool '{tool}' (table scope '{scope_label}') while entity scoping is active"
                        ),
                    });
                }
                if entity_newly_activated
                    && !table_has_any_col_in_allowed(t_opt, ENTITY_COLS, pf, &prev_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "scope.allowed_entities",
                        detail: format!(
                            "cannot introduce allowed_entities for tool '{tool}' (table scope '{scope_label}') when no non-denied ENTITY_COLS column was allowed at parent (would activate hidden-column WHERE oracle)"
                        ),
                    });
                }
                if check_tenant
                    && table_has_any_col_in_allowed(t_opt, TENANT_COLS, pf, &prev_denied)
                    && !table_has_any_col_in_allowed(t_opt, TENANT_COLS, nf, &next_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "data.allowed_fields",
                        detail: format!(
                            "cannot remove/deny all allowed TENANT_COLS for tool '{tool}' (table scope '{scope_label}') while tenant scoping is active"
                        ),
                    });
                }
                if tenant_where_newly_activated
                    && !table_has_any_col_in_allowed(t_opt, TENANT_COLS, pf, &prev_denied)
                {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "scope.allowed_tenants",
                        detail: format!(
                            "cannot introduce allowed_tenants for tool '{tool}' (table scope '{scope_label}') when no non-denied TENANT_COLS column was allowed at parent (would activate hidden-column WHERE oracle)"
                        ),
                    });
                }
            }
        }
    }
    if prev.scope.require_tenant_in_sql && !next.scope.require_tenant_in_sql {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_tenant_in_sql",
            detail: "cannot disable require_tenant_in_sql after lease issuance".into(),
        });
    }
    if prev.scope.allowed_tenants.is_some()
        && !prev.scope.require_tenant_in_sql
        && next.scope.require_tenant_in_sql
    {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.require_tenant_in_sql",
            detail: "cannot flip require_tenant_in_sql false -> true after lease issuance when allowed_tenants is active (would lift cross-tenant SQL window/aggregate blocks)".into(),
        });
    }
    let must_lock_unscoped_tenant_sql = prev.unscoped_tenant_sql_locked
        || (prev.scope.allowed_tenants.is_some()
            && !prev.scope.require_tenant_in_sql
            && prev.scope.allowed_entities.is_none())
        || (next.scope.allowed_tenants.is_some()
            && !next.scope.require_tenant_in_sql
            && next.scope.allowed_entities.is_none());
    if must_lock_unscoped_tenant_sql && !next.unscoped_tenant_sql_locked {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "scope.unscoped_tenant_sql_locked",
            detail: "cannot clear or omit unscoped_tenant_sql_locked when allowed_tenants is active without entity/SQL-tenant scoping".into(),
        });
    }
    if prev.time.reference_time != next.time.reference_time {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.reference_time",
            detail: format!(
                "cannot mutate time.reference_time from {:?} to {:?}",
                prev.time.reference_time, next.time.reference_time
            ),
        });
    }
    if next.time.lease_ttl_secs > prev.time.lease_ttl_secs {
        return Err(LeaseError::NonMonotonicWidening {
            axis: "time.lease_ttl_secs",
            detail: format!(
                "{} > {}",
                next.time.lease_ttl_secs, prev.time.lease_ttl_secs
            ),
        });
    }
    if let Some(pd) = prev.time.max_lookback_days {
        match next.time.max_lookback_days {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_lookback_days",
                    detail: "cannot lift max_lookback_days ceiling".into(),
                })
            }
            Some(nd) if nd > pd => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_lookback_days",
                    detail: format!("{nd} > {pd}"),
                })
            }
            _ => {}
        }
    }
    if let Some(prev_min) = prev.time.min_date {
        match next.time.min_date {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.min_date",
                    detail: "cannot remove min_date lower bound".into(),
                })
            }
            Some(next_min) if next_min < prev_min => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.min_date",
                    detail: format!("{next_min} < {prev_min}"),
                })
            }
            _ => {}
        }
    }
    if let Some(prev_max) = prev.time.max_date {
        match next.time.max_date {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_date",
                    detail: "cannot remove max_date upper bound".into(),
                })
            }
            Some(next_max) if next_max > prev_max => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "time.max_date",
                    detail: format!("{next_max} > {prev_max}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pg) = prev.remaining_global_calls {
        match next.remaining_global_calls {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.remaining_global_calls",
                    detail: "cannot lift remaining_global_calls budget".into(),
                })
            }
            Some(ng) if ng > pg => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.remaining_global_calls",
                    detail: format!("{ng} > {pg}"),
                })
            }
            _ => {}
        }
    }
    for (tool, &prev_rem) in &prev.remaining_tool_calls {
        match next.remaining_tool_calls.get(tool) {
            None => {
                if next.tools.allowed_tools.contains(tool) {
                    return Err(LeaseError::NonMonotonicWidening {
                        axis: "tools.remaining_tool_calls",
                        detail: format!("cannot lift remaining_tool_calls budget for '{tool}'"),
                    });
                }
            }
            Some(&next_rem) if next_rem > prev_rem => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "tools.remaining_tool_calls",
                    detail: format!("for '{tool}': {next_rem} > {prev_rem}"),
                });
            }
            _ => {}
        }
    }
    if let Some(pr) = prev.remaining_cumulative_records {
        match next.remaining_cumulative_records {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_records",
                    detail: "cannot lift remaining_cumulative_records budget".into(),
                })
            }
            Some(nr) if nr > pr => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_records",
                    detail: format!("{nr} > {pr}"),
                })
            }
            _ => {}
        }
    }
    if let Some(pb) = prev.remaining_cumulative_bytes {
        match next.remaining_cumulative_bytes {
            None => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_bytes",
                    detail: "cannot lift remaining_cumulative_bytes budget".into(),
                })
            }
            Some(nb) if nb > pb => {
                return Err(LeaseError::NonMonotonicWidening {
                    axis: "data.remaining_cumulative_bytes",
                    detail: format!("{nb} > {pb}"),
                })
            }
            _ => {}
        }
    }
    Ok(())
}
