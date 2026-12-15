// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Upstream AWS Cedar (`cedar-policy` 4.15) authorization edge-case corpus.
//!
//! Covers precedence, baseline-`forbid` invariance, hierarchy cycles/deep chains/missing entities,
//! runtime evaluation errors & boolean short-circuiting, `has` vs optional/record access, `like`
//! wildcard escaping, `ip()`/`decimal()`/`datetime()`/`duration()` edge bounds, set operations,
//! `is`/`in` type constraints, Unicode/control-byte entity IDs, `EvaluationLimits`, and shadow diff.

use std::collections::BTreeMap;

use omni_policy::{
    ActionSpec, AttrValue, DecisionEffect, EntitySpec, EvaluationLimits, PolicyBundle,
    PolicyEngine, PolicyError, PolicyRequest, RESERVED_BUILTIN_ID_PREFIX,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EDGE_SCHEMA: &str = r#"
namespace Corp {
    entity Team in [Team];
    entity User in [Team] = {
        tenant: String,
        clearance?: Long,
        meta?: {
            region?: String,
            tier: Long,
        },
        roles: Set<String>,
    };
    entity Folder in [Folder];
    entity Document in [Folder] = {
        tenant: String,
        owner: User,
    };
    action "read", "write" appliesTo {
        principal: [User],
        resource: [Document],
        context: {
            client_ip?: String,
            amount?: String,
            ts?: String,
            label?: String,
            meta?: {
                region?: String,
            },
        },
    };
}
"#;

fn make_corp_entities(tenant: &str) -> Result<(EntitySpec, ActionSpec, EntitySpec), PolicyError> {
    let user = EntitySpec::new("Corp::User", "alice")?
        .with_attr("tenant", tenant)?
        .with_attr("roles", vec!["reader".to_owned()])?;
    let doc = EntitySpec::new("Corp::Document", "doc_1")?
        .with_attr("tenant", tenant)?
        .with_attr("owner", AttrValue::entity_ref("Corp::User", "alice")?)?;
    let read = ActionSpec::with_type("Corp::Action", "read")?;
    Ok((user, read, doc))
}

#[test]
fn cedar_precedence_forbid_overrides_multiple_permits_and_baseline_locks() -> TestResult {
    let baseline_id = format!("{RESERVED_BUILTIN_ID_PREFIX}tenant_fence");
    let baseline = r#"
forbid(principal, action, resource)
unless {
    principal.tenant == resource.tenant
};
"#;
    let custom = r#"
@require_approval("sec-ops")
permit(principal, action == Corp::Action::"read", resource);
permit(principal, action, resource) when { principal.roles.contains("reader") };
forbid(principal, action == Corp::Action::"write", resource);
"#;

    let bundle = PolicyBundle::new(custom)
        .with_baseline_forbid(&baseline_id, baseline)?
        .with_schema(EDGE_SCHEMA);
    let engine = PolicyEngine::new(bundle)?;

    let (user, read, doc_same) = make_corp_entities("t1")?;
    let write = ActionSpec::with_type("Corp::Action", "write")?;
    let doc_other = EntitySpec::new("Corp::Document", "doc_2")?
        .with_attr("tenant", "t2")?
        .with_attr("owner", AttrValue::entity_ref("Corp::User", "alice")?)?;

    // Same-tenant read matches both permits without matching any forbid
    let d_read = engine.evaluate(&PolicyRequest::new(
        user.clone(),
        read.clone(),
        doc_same.clone(),
    ))?;
    assert!(d_read.is_allowed());
    assert!(d_read.require_approval);
    assert_eq!(d_read.matched_permits.len(), 2);
    assert!(d_read.matched_forbids.is_empty());

    // Write matches explicit custom forbid + both permits -> Deny (not built-in)
    let d_write = engine.evaluate(&PolicyRequest::new(user.clone(), write, doc_same))?;
    assert!(d_write.is_denied());
    assert!(!d_write.is_denied_by_builtin());
    assert_eq!(d_write.matched_forbids, vec!["policy2".to_owned()]);

    // Cross-tenant read matches baseline forbid despite both permits -> built-in Deny
    let d_cross = engine.evaluate(&PolicyRequest::new(user, read, doc_other))?;
    assert!(d_cross.is_denied_by_builtin());
    assert_eq!(d_cross.matched_forbids, vec![baseline_id]);
    Ok(())
}

#[test]
fn cedar_hierarchy_cycles_deep_chains_and_missing_entities() -> TestResult {
    let custom = r#"
permit(principal in Corp::Team::"root", action == Corp::Action::"read", resource);
permit(principal in Corp::Team::"ghost", action == Corp::Action::"write", resource);
"#;
    let engine = PolicyEngine::new(PolicyBundle::new(custom).with_schema(EDGE_SCHEMA))?;

    // Build a 25-hop acyclic chain (`hop_24 -> ... -> hop_0 -> root`)
    let mut chain = Vec::new();
    for i in 0..25_usize {
        let mut node = EntitySpec::new("Corp::Team", format!("hop_{i}"))?;
        if i == 0 {
            node = node.with_parent("Corp::Team", "root")?;
        } else {
            node = node.with_parent("Corp::Team", format!("hop_{}", i - 1))?;
        }
        chain.push(node);
    }
    chain.push(EntitySpec::new("Corp::Team", "root")?);

    let (base_user, read, doc) = make_corp_entities("t1")?;
    let deep_user = base_user
        .clone()
        .with_parent("Corp::Team", "hop_24")?
        .with_parent("Corp::Team", "missing_parent")?;
    let d_deep = engine.evaluate(
        &PolicyRequest::new(deep_user, read.clone(), doc.clone()).with_entities(chain.clone()),
    )?;
    assert!(d_deep.is_allowed());

    // Direct parent edge to an unlisted ancestor UID (`ghost`) still evaluates `in` without error
    let ghost_child = base_user.clone().with_parent("Corp::Team", "ghost")?;
    let write = ActionSpec::with_type("Corp::Action", "write")?;
    let d_ghost = engine.evaluate(&PolicyRequest::new(ghost_child, write, doc.clone()))?;
    assert!(d_ghost.is_allowed());

    // 3-node cyclic hierarchy (`c1 -> c2 -> c3 -> c1`) terminates deterministically (either
    // Cedar TC rejection via `EvaluationSetup` or `Deny`, never hanging/panicking).
    let cycle_entities = vec![
        EntitySpec::new("Corp::Team", "c1")?.with_parent("Corp::Team", "c2")?,
        EntitySpec::new("Corp::Team", "c2")?.with_parent("Corp::Team", "c3")?,
        EntitySpec::new("Corp::Team", "c3")?.with_parent("Corp::Team", "c1")?,
    ];
    let cycle_user = base_user.with_parent("Corp::Team", "c1")?;
    match engine.evaluate(&PolicyRequest::new(cycle_user, read, doc).with_entities(cycle_entities))
    {
        Ok(dec) => assert!(dec.is_denied()),
        Err(PolicyError::EvaluationSetup(_)) => {}
        Err(other) => return Err(format!("unexpected cyclic hierarchy error: {other}").into()),
    }
    Ok(())
}

#[test]
fn cedar_when_unless_short_circuiting_and_eval_errors_fail_closed() -> TestResult {
    // Schemaless policies so we can exercise runtime missing-attribute and overflow errors
    let short_circuit_true = PolicyEngine::new(PolicyBundle::new(
        r#"permit(principal, action, resource) when { true || (principal.missing == "x") };"#,
    ))?;
    let short_circuit_false = PolicyEngine::new(PolicyBundle::new(
        r#"permit(principal, action, resource) when { false && (principal.missing == "x") };"#,
    ))?;
    let lhs_err_and = PolicyEngine::new(PolicyBundle::new(
        r#"permit(principal, action, resource) when { (principal.missing == "x") && false };"#,
    ))?;
    let overflow_when = PolicyEngine::new(PolicyBundle::new(
        r#"permit(principal, action, resource) when { context.n + 1 > 0 };"#,
    ))?;
    let overflow_unless_forbid = PolicyEngine::new(PolicyBundle::new(
        r#"
permit(principal, action, resource);
forbid(principal, action, resource) unless { context.n + 1 > 0 };
"#,
    ))?;

    let user = EntitySpec::new("User", "alice")?;
    let action = ActionSpec::new("read")?;
    let doc = EntitySpec::new("Document", "doc_1")?;

    let d_or = short_circuit_true.evaluate(&PolicyRequest::new(
        user.clone(),
        action.clone(),
        doc.clone(),
    ))?;
    assert!(d_or.is_allowed());
    assert!(d_or.errors.is_empty());

    let d_and = short_circuit_false.evaluate(&PolicyRequest::new(
        user.clone(),
        action.clone(),
        doc.clone(),
    ))?;
    assert!(d_and.is_denied());
    assert!(d_and.errors.is_empty());

    let d_lhs_err = lhs_err_and.evaluate(&PolicyRequest::new(
        user.clone(),
        action.clone(),
        doc.clone(),
    ))?;
    assert!(d_lhs_err.is_denied());
    assert_eq!(d_lhs_err.errors.len(), 1);

    let d_overflow = overflow_when.evaluate(
        &PolicyRequest::new(user.clone(), action.clone(), doc.clone())
            .with_context("n", i64::MAX)?,
    )?;
    assert!(d_overflow.is_denied());
    assert!(!d_overflow.errors.is_empty());

    // Error inside `forbid ... unless` causes fail-closed `Deny` (`fail_closed_on_eval_errors = true`)
    // and surfaces the evaluation diagnostic cleanly.
    let d_forbid_err = overflow_unless_forbid
        .evaluate(&PolicyRequest::new(user, action, doc).with_context("n", i64::MAX)?)?;
    assert_eq!(d_forbid_err.effect, DecisionEffect::Deny);
    assert_eq!(d_forbid_err.errors.len(), 1);
    Ok(())
}

#[test]
fn cedar_has_vs_optional_and_nested_record_attributes() -> TestResult {
    // Unguarded access on optional schema attr must fail strict schema validation at compile time
    let unguarded = r#"
permit(principal, action == Corp::Action::"read", resource)
when { principal.clearance >= 3 };
"#;
    assert!(matches!(
        PolicyEngine::new(PolicyBundle::new(unguarded).with_schema(EDGE_SCHEMA)),
        Err(PolicyError::SchemaValidation(_))
    ));

    let guarded = r#"
permit(principal, action == Corp::Action::"read", resource)
when {
    principal has clearance &&
    principal.clearance >= 3 &&
    principal has meta &&
    principal.meta has region &&
    principal.meta.region == "us-east" &&
    context has meta &&
    context.meta has region &&
    context.meta.region == principal.meta.region
};
"#;
    let engine = PolicyEngine::new(PolicyBundle::new(guarded).with_schema(EDGE_SCHEMA))?;
    let (base_user, read, doc) = make_corp_entities("t1")?;

    // Missing optional `clearance` / `meta` fails gracefully (no error) -> Deny
    let d_absent = engine.evaluate(&PolicyRequest::new(
        base_user.clone(),
        read.clone(),
        doc.clone(),
    ))?;
    assert!(d_absent.is_denied());
    assert!(d_absent.errors.is_empty());

    let mut user_meta = BTreeMap::new();
    user_meta.insert("region".to_owned(), AttrValue::from("us-east"));
    user_meta.insert("tier".to_owned(), AttrValue::from(2));
    let rich_user = base_user
        .with_attr("clearance", 5)?
        .with_attr("meta", AttrValue::Record(user_meta))?;

    let mut ctx_meta = BTreeMap::new();
    ctx_meta.insert("region".to_owned(), AttrValue::from("us-east"));
    let d_ok = engine.evaluate(
        &PolicyRequest::new(rich_user, read, doc)
            .with_context("meta", AttrValue::Record(ctx_meta))?,
    )?;
    assert!(d_ok.is_allowed());
    assert!(d_ok.errors.is_empty());
    Ok(())
}

#[test]
fn cedar_like_wildcard_and_escape_semantics() -> TestResult {
    let policy = r#"
permit(principal, action == Corp::Action::"read", resource)
when {
    context has label &&
    context.label like "a\*b\\c*" &&
    !(context.label like "*\**") == false
};
"#;
    let engine = PolicyEngine::new(PolicyBundle::new(policy).with_schema(EDGE_SCHEMA))?;
    let (user, read, doc) = make_corp_entities("t1")?;

    for (candidate, expected) in [
        (r"a*b\c", true),
        (r"a*b\c_tail", true),
        (r"a*b\c***", true),
        (r"axb\c", false),
        (r"a*bXc", false),
        ("", false),
    ] {
        let dec = engine.evaluate(
            &PolicyRequest::new(user.clone(), read.clone(), doc.clone())
                .with_context("label", candidate)?,
        )?;
        assert_eq!(
            dec.is_allowed(),
            expected,
            "candidate `{candidate}` mismatch"
        );
    }
    Ok(())
}

#[test]
fn cedar_ip_ipv4_ipv6_cidr_and_malformed_ip_fail_closed() -> TestResult {
    let policy = r#"
permit(principal, action == Corp::Action::"read", resource)
when {
    context has client_ip &&
    (
        (ip(context.client_ip).isIpv4() && ip(context.client_ip).isInRange(ip("10.20.0.0/16"))) ||
        (ip(context.client_ip).isIpv6() && (
            ip(context.client_ip).isInRange(ip("fd00:1234::/32")) ||
            ip(context.client_ip).isLoopback()
        ))
    )
};
"#;
    // Cedar strict schema requires literal arguments on extension constructors
    assert!(matches!(
        PolicyEngine::new(PolicyBundle::new(policy).with_schema(EDGE_SCHEMA)),
        Err(PolicyError::SchemaValidation(_))
    ));

    let engine = PolicyEngine::new(PolicyBundle::new(policy))?;
    let (user, read, doc) = make_corp_entities("t1")?;

    for (addr, expected, expect_err) in [
        ("10.20.42.7", true, false),
        ("10.21.0.1", false, false),
        ("fd00:1234::cafe", true, false),
        ("::1", true, false),
        ("2001:db8::1", false, false),
        ("999.0.0.1", false, true),
        ("10.20.0.1/24;drop", false, true),
    ] {
        let dec = engine.evaluate(
            &PolicyRequest::new(user.clone(), read.clone(), doc.clone())
                .with_context("client_ip", addr)?,
        )?;
        assert_eq!(dec.is_allowed(), expected, "ip `{addr}` decision mismatch");
        assert_eq!(
            !dec.errors.is_empty(),
            expect_err,
            "ip `{addr}` err mismatch"
        );
    }
    Ok(())
}

#[test]
fn cedar_decimal_precision_and_overflow_bounds() -> TestResult {
    let policy = r#"
permit(principal, action == Corp::Action::"read", resource)
when {
    context has amount &&
    decimal(context.amount).greaterThan(decimal("100.25")) &&
    decimal(context.amount).lessThanOrEqual(decimal("500.0000"))
};
"#;
    assert!(matches!(
        PolicyEngine::new(PolicyBundle::new(policy).with_schema(EDGE_SCHEMA)),
        Err(PolicyError::SchemaValidation(_))
    ));

    let engine = PolicyEngine::new(PolicyBundle::new(policy))?;
    let (user, read, doc) = make_corp_entities("t1")?;

    for (amt, expected, expect_err) in [
        ("100.2500", false, false),
        ("100.2501", true, false),
        ("500.0", true, false),
        ("-0.0001", false, false),
        // Exceeds Cedar's 4 fractional digits
        ("100.25001", false, true),
        // Exceeds Cedar decimal i64 * 10^-4 magnitude bound
        ("922337203685478.0000", false, true),
        ("not-a-decimal", false, true),
    ] {
        let dec = engine.evaluate(
            &PolicyRequest::new(user.clone(), read.clone(), doc.clone())
                .with_context("amount", amt)?,
        )?;
        assert_eq!(
            dec.is_allowed(),
            expected,
            "decimal `{amt}` decision mismatch"
        );
        assert_eq!(
            !dec.errors.is_empty(),
            expect_err,
            "decimal `{amt}` error mismatch"
        );
    }
    Ok(())
}

#[test]
fn cedar_datetime_and_duration_bounds() -> TestResult {
    let policy = r#"
permit(principal, action == Corp::Action::"read", resource)
when {
    context has ts &&
    datetime(context.ts) >= datetime("2026-01-01T00:00:00Z") &&
    datetime(context.ts) < datetime("2026-01-01T00:00:00Z").offset(duration("2d12h"))
};
"#;
    assert!(matches!(
        PolicyEngine::new(PolicyBundle::new(policy).with_schema(EDGE_SCHEMA)),
        Err(PolicyError::SchemaValidation(_))
    ));

    let engine = PolicyEngine::new(PolicyBundle::new(policy))?;
    let (user, read, doc) = make_corp_entities("t1")?;

    for (ts, expected, expect_err) in [
        ("2026-01-01T00:00:00Z", true, false),
        ("2026-01-03T11:59:59Z", true, false),
        ("2026-01-03T12:00:00Z", false, false),
        ("2025-12-31T23:59:59Z", false, false),
        ("not-a-timestamp", false, true),
    ] {
        let dec = engine.evaluate(
            &PolicyRequest::new(user.clone(), read.clone(), doc.clone()).with_context("ts", ts)?,
        )?;
        assert_eq!(dec.is_allowed(), expected, "ts `{ts}` decision mismatch");
        assert_eq!(
            !dec.errors.is_empty(),
            expect_err,
            "ts `{ts}` error mismatch"
        );
    }
    Ok(())
}

#[test]
fn cedar_empty_and_mixed_sets_and_is_in_type_checks() -> TestResult {
    // Schemaless test covers mixed-type Sets + vacuous containsAll on empty Set
    let schemaless = PolicyEngine::new(PolicyBundle::new(
        r#"
permit(principal, action, resource)
when {
    context.empty.containsAll([]) &&
    !context.empty.containsAny([1, "a"]) &&
    ![].contains("x") &&
    context.mixed.contains("alpha") &&
    context.mixed.contains(42) &&
    [1, 2, 1] == [2, 1] &&
    principal is Corp::User &&
    !(principal is Corp::Team)
};
"#,
    ))?;

    let user = EntitySpec::new("Corp::User", "alice")?;
    let team = EntitySpec::new("Corp::Team", "eng")?;
    let action = ActionSpec::with_type("Corp::Action", "read")?;
    let doc = EntitySpec::new("Corp::Document", "doc_1")?;

    let mixed = AttrValue::Set(vec![
        AttrValue::from("alpha"),
        AttrValue::from(42),
        AttrValue::from(true),
    ]);
    let req_ok = PolicyRequest::new(
        user.with_parent("Corp::Team", "eng")?,
        action.clone(),
        doc.clone(),
    )
    .with_entities(vec![team.clone()])
    .with_context("empty", AttrValue::Set(Vec::new()))?
    .with_context("mixed", mixed.clone())?;
    assert!(schemaless.evaluate(&req_ok)?.is_allowed());

    // Wrong principal entity type fails `principal is Corp::User` cleanly
    let req_wrong_type = PolicyRequest::new(team, action, doc)
        .with_context("empty", AttrValue::Set(Vec::new()))?
        .with_context("mixed", mixed)?;
    assert!(schemaless.evaluate(&req_wrong_type)?.is_denied());

    // Typed schema check for `principal is Corp::User in Corp::Team::"eng"`
    let typed = PolicyEngine::new(
        PolicyBundle::new(
            r#"permit(principal is Corp::User in Corp::Team::"eng", action == Corp::Action::"read", resource is Corp::Document);"#,
        )
        .with_schema(EDGE_SCHEMA),
    )?;
    let (corp_user, corp_read, corp_doc) = make_corp_entities("t1")?;
    let team_eng = EntitySpec::new("Corp::Team", "eng")?;
    let d_in = typed.evaluate(
        &PolicyRequest::new(
            corp_user.clone().with_parent("Corp::Team", "eng")?,
            corp_read.clone(),
            corp_doc.clone(),
        )
        .with_entities(vec![team_eng]),
    )?;
    assert!(d_in.is_allowed());
    assert!(typed
        .evaluate(&PolicyRequest::new(corp_user, corp_read, corp_doc))?
        .is_denied());
    Ok(())
}

#[test]
fn cedar_unicode_and_control_char_entity_ids_fail_closed() -> TestResult {
    // Structural UID construction allows Unicode + quotes/colons without policy injection,
    // while NUL and ASCII control bytes are rejected fail-closed.
    for bad_id in [
        "user\0null",
        "user\nnewline",
        "user\rreturn",
        "user\ttab",
        "   ",
    ] {
        assert!(matches!(
            EntitySpec::new("Corp::User", bad_id),
            Err(PolicyError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            AttrValue::entity_ref("Corp::User", bad_id),
            Err(PolicyError::InvalidIdentifier { .. })
        ));
    }

    let unicode_id = "usr-αβγ-日本語-a\"b\\c::d";
    let engine = PolicyEngine::new(
        PolicyBundle::new(
            r#"permit(principal, action == Corp::Action::"read", resource) when { resource.owner == principal };"#,
        )
        .with_schema(EDGE_SCHEMA),
    )?;
    let user = EntitySpec::new("Corp::User", unicode_id)?
        .with_attr("tenant", "t1")?
        .with_attr("roles", Vec::<String>::new())?;
    let doc = EntitySpec::new("Corp::Document", "doc-日本語-1")?
        .with_attr("tenant", "t1")?
        .with_attr("owner", AttrValue::entity_ref("Corp::User", unicode_id)?)?;
    let read = ActionSpec::with_type("Corp::Action", "read")?;

    assert!(engine
        .evaluate(&PolicyRequest::new(user, read, doc))?
        .is_allowed());
    Ok(())
}

#[test]
fn cedar_limits_and_shadow_diff_preserve_baseline_lock() -> TestResult {
    let tight = EvaluationLimits {
        max_policy_bytes: 512,
        max_policy_count: 3,
        max_entities: 3,
        max_context_attrs: 2,
        max_context_depth: 3,
    };

    // Baseline + 2 custom = 3 (ok); Baseline + 3 custom = 4 (LimitExceeded)
    let baseline_id = format!("{RESERVED_BUILTIN_ID_PREFIX}lock");
    let baseline = r#"forbid(principal, action, resource) when { principal.tenant == "blocked" };"#;
    let two_policies = r#"
permit(principal, action, resource);
forbid(principal, action == Corp::Action::"write", resource);
"#;
    let three_policies = r#"
permit(principal, action, resource);
permit(principal, action == Corp::Action::"read", resource);
forbid(principal, action == Corp::Action::"write", resource);
"#;

    let err_count = PolicyEngine::new(
        PolicyBundle::new(three_policies)
            .with_baseline_forbid(&baseline_id, baseline)?
            .with_schema(EDGE_SCHEMA)
            .with_limits(tight),
    );
    assert!(matches!(
        err_count,
        Err(PolicyError::LimitExceeded {
            limit: "max_policy_count",
            actual: 4,
            max: 3
        })
    ));

    let engine = PolicyEngine::new(
        PolicyBundle::new(two_policies)
            .with_baseline_forbid(&baseline_id, baseline)?
            .with_schema(EDGE_SCHEMA)
            .with_limits(tight),
    )?;

    let (user, read, doc) = make_corp_entities("t1")?;
    // 2 entities (`user` + `doc`) + 1 extra = 3 (ok); + 2 extras = 4 (> max_entities 3)
    let extra1 = EntitySpec::new("Corp::Team", "team1")?;
    let extra2 = EntitySpec::new("Corp::Team", "team2")?;
    let ok_req = PolicyRequest::new(user.clone(), read.clone(), doc.clone())
        .with_entities(vec![extra1.clone()])
        .with_context("label", "ok")?
        .with_context("ts", "2026-01-01T00:00:00Z")?;
    assert!(engine.evaluate(&ok_req)?.is_allowed());

    let over_entities = PolicyRequest::new(user.clone(), read.clone(), doc.clone())
        .with_entities(vec![extra1, extra2]);
    assert!(matches!(
        engine.evaluate(&over_entities),
        Err(PolicyError::LimitExceeded {
            limit: "max_entities",
            actual: 4,
            max: 3
        })
    ));

    // Depth 3 record (`{ a: { b: "v" } }`) ok vs depth 4 rejected (`max_context_depth = 3`)
    let mut inner = BTreeMap::new();
    inner.insert("b".to_owned(), AttrValue::from("v"));
    let mut mid = BTreeMap::new();
    mid.insert("a".to_owned(), AttrValue::Record(inner));
    let mut outer = BTreeMap::new();
    outer.insert("x".to_owned(), AttrValue::Record(mid));
    let req_depth4 = PolicyRequest::new(user.clone(), read.clone(), doc.clone())
        .with_context("meta", AttrValue::Record(outer))?;
    assert!(matches!(
        engine.evaluate(&req_depth4),
        Err(PolicyError::LimitExceeded {
            limit: "max_context_depth",
            actual: 4,
            max: 3
        })
    ));

    // Shadow diff shows Allow -> Deny delta without relaxing baseline forbid
    let candidate =
        engine.compile_shadow(r#"forbid(principal, action == Corp::Action::"read", resource);"#)?;
    let diff = engine.evaluate_with_shadow(&ok_req, &candidate)?;
    assert_eq!(diff.primary.effect, DecisionEffect::Allow);
    assert_eq!(diff.shadow.effect, DecisionEffect::Deny);
    assert!(diff.effect_changed);
    assert!(diff.has_divergence());

    let blocked_user = EntitySpec::new("Corp::User", "mallory")?
        .with_attr("tenant", "blocked")?
        .with_attr("roles", Vec::<String>::new())?;
    let blocked_req = PolicyRequest::new(blocked_user, read, doc);
    let permit_all_shadow = engine.compile_shadow("permit(principal, action, resource);")?;
    let blocked_diff = engine.evaluate_with_shadow(&blocked_req, &permit_all_shadow)?;
    assert_eq!(blocked_diff.primary.effect, DecisionEffect::Deny);
    assert_eq!(blocked_diff.shadow.effect, DecisionEffect::Deny);
    assert!(blocked_diff.shadow.is_denied_by_builtin());
    assert!(!blocked_diff.has_divergence());
    Ok(())
}
