// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

use std::collections::BTreeMap;

use omni_policy::{
    ActionSpec, AttrValue, BaselinePolicy, DecisionEffect, EntitySpec, EvaluationLimits,
    PolicyBundle, PolicyEngine, PolicyError, PolicyRequest, RESERVED_BUILTIN_ID_PREFIX,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SIMPLE_SCHEMA: &str = r#"
entity User = {
    tenant: String,
    role: String,
};
entity Document = {
    tenant: String,
    restricted: Bool,
};
action "read", "write" appliesTo {
    principal: [User],
    resource: [Document],
    context: {
        human_approved?: Bool,
        nested?: {
            flag: Bool,
        },
    },
};
"#;

#[test]
fn baseline_forbid_cannot_be_overridden_and_survives_hot_reload() -> TestResult {
    let baseline_id = format!("{RESERVED_BUILTIN_ID_PREFIX}same_tenant");
    let baseline_src = r#"
forbid(principal, action, resource)
unless {
    principal.tenant == resource.tenant
};
"#;

    let bundle = PolicyBundle::new("permit(principal, action, resource);")
        .with_baseline_forbid(&baseline_id, baseline_src)?
        .with_schema(SIMPLE_SCHEMA);

    let engine = PolicyEngine::new(bundle)?;
    let initial_hash = engine.bundle_hash();
    assert_eq!(initial_hash.len(), 64);

    let alice = EntitySpec::new("User", "alice")?
        .with_attr("tenant", "t1")?
        .with_attr("role", "editor")?;
    let doc_t1 = EntitySpec::new("Document", "d1")?
        .with_attr("tenant", "t1")?
        .with_attr("restricted", false)?;
    let doc_t2 = EntitySpec::new("Document", "d2")?
        .with_attr("tenant", "t2")?
        .with_attr("restricted", false)?;

    let req_same = PolicyRequest::new(alice.clone(), ActionSpec::new("read")?, doc_t1.clone());
    let dec_same = engine.evaluate(&req_same)?;
    assert!(dec_same.is_allowed());
    assert_eq!(dec_same.effect, DecisionEffect::Allow);
    assert_eq!(dec_same.bundle_hash, initial_hash);
    assert!(!dec_same.matched_permits.is_empty());
    assert!(dec_same.matched_forbids.is_empty());

    let req_cross = PolicyRequest::new(alice.clone(), ActionSpec::new("read")?, doc_t2.clone());
    let dec_cross = engine.evaluate(&req_cross)?;
    assert!(dec_cross.is_denied());
    assert!(dec_cross.is_denied_by_builtin());
    assert_eq!(dec_cross.matched_forbids, vec![baseline_id.clone()]);

    // Invalid reload fails closed and preserves active bundle hash & behavior
    assert!(matches!(
        engine.reload_custom_policies("permit(principal == broken"),
        Err(PolicyError::PolicyParse(_))
    ));
    assert!(matches!(
        engine.reload_custom_policies(
            r#"permit(principal, action == Action::"unknown_action", resource);"#
        ),
        Err(PolicyError::SchemaValidation(_))
    ));
    assert_eq!(engine.bundle_hash(), initial_hash);

    // Valid hot-reload swaps custom policy atomically while retaining immutable baseline forbid
    let new_hash = engine.reload_custom_policies(
        r#"
permit(principal, action == Action::"read", resource)
when { principal.role == "editor" };
"#,
    )?;
    assert_ne!(new_hash, initial_hash);
    assert_eq!(engine.bundle_hash(), new_hash);

    assert!(engine.evaluate(&req_same)?.is_allowed());
    assert!(engine.evaluate(&req_cross)?.is_denied_by_builtin());
    let req_write = PolicyRequest::new(alice, ActionSpec::new("write")?, doc_t1);
    assert!(engine.evaluate(&req_write)?.is_denied());
    Ok(())
}

#[test]
fn require_approval_annotations_and_hard_forbid_precedence() -> TestResult {
    let hard_forbid_id = format!("{RESERVED_BUILTIN_ID_PREFIX}restricted");
    let approval_forbid_id = format!("{RESERVED_BUILTIN_ID_PREFIX}write_approval");

    let bundle = PolicyBundle::new(
        r#"
@require_approval("read requires reviewer sign-off")
permit(principal, action == Action::"read", resource);

permit(principal, action == Action::"write", resource);
"#,
    )
    .with_baseline_forbid(
        &hard_forbid_id,
        r#"forbid(principal, action, resource) when { resource.restricted };"#,
    )?
    .with_baseline_forbid(
        &approval_forbid_id,
        r#"
@require_approval("write requires human confirmation")
forbid(principal, action == Action::"write", resource)
unless { context has human_approved && context.human_approved };
"#,
    )?
    .with_schema(SIMPLE_SCHEMA);

    let engine = PolicyEngine::new(bundle)?;
    let user = EntitySpec::new("User", "u1")?
        .with_attr("tenant", "t1")?
        .with_attr("role", "ops")?;
    let normal_doc = EntitySpec::new("Document", "d1")?
        .with_attr("tenant", "t1")?
        .with_attr("restricted", false)?;
    let restricted_doc = EntitySpec::new("Document", "d2")?
        .with_attr("tenant", "t1")?
        .with_attr("restricted", true)?;

    // Permit with @require_approval -> Allow + require_approval=true
    let read_dec = engine.evaluate(&PolicyRequest::new(
        user.clone(),
        ActionSpec::new("read")?,
        normal_doc.clone(),
    ))?;
    assert!(read_dec.is_allowed());
    assert!(read_dec.require_approval);
    assert_eq!(
        read_dec.approval_reasons,
        vec!["read requires reviewer sign-off".to_owned()]
    );

    // Baseline @require_approval forbid without human_approved -> Deny + require_approval=true
    let write_unapproved = engine.evaluate(&PolicyRequest::new(
        user.clone(),
        ActionSpec::new("write")?,
        normal_doc.clone(),
    ))?;
    assert!(write_unapproved.is_denied());
    assert!(write_unapproved.require_approval);
    assert_eq!(
        write_unapproved.approval_reasons,
        vec!["write requires human confirmation".to_owned()]
    );

    // Once human_approved=true -> Allow + require_approval=false
    let write_approved = engine.evaluate(
        &PolicyRequest::new(user.clone(), ActionSpec::new("write")?, normal_doc)
            .with_context("human_approved", true)?,
    )?;
    assert!(write_approved.is_allowed());
    assert!(!write_approved.require_approval);
    assert!(write_approved.approval_reasons.is_empty());

    // When a hard forbid ALSO matches alongside an approval forbid -> Deny + require_approval=false
    let write_restricted = engine.evaluate(&PolicyRequest::new(
        user,
        ActionSpec::new("write")?,
        restricted_doc,
    ))?;
    assert!(write_restricted.is_denied());
    assert!(!write_restricted.require_approval);
    assert!(write_restricted.approval_reasons.is_empty());
    assert!(write_restricted.matched_forbids.contains(&hard_forbid_id));
    Ok(())
}

#[test]
fn shadow_evaluation_reports_deterministic_diff() -> TestResult {
    let baseline_id = format!("{RESERVED_BUILTIN_ID_PREFIX}same_tenant");
    let bundle = PolicyBundle::new(
        r#"permit(principal, action == Action::"read", resource);"#,
    )
    .with_baseline_forbid(
        &baseline_id,
        r#"forbid(principal, action, resource) unless { principal.tenant == resource.tenant };"#,
    )?
    .with_schema(SIMPLE_SCHEMA);

    let engine = PolicyEngine::new(bundle)?;
    let shadow = engine.compile_shadow(
        r#"
@require_approval("shadow approval")
permit(principal, action == Action::"read", resource);
permit(principal, action == Action::"write", resource);
"#,
    )?;

    let user = EntitySpec::new("User", "u1")?
        .with_attr("tenant", "t1")?
        .with_attr("role", "member")?;
    let doc = EntitySpec::new("Document", "d1")?
        .with_attr("tenant", "t1")?
        .with_attr("restricted", false)?;

    // Read: primary allows without approval; shadow allows WITH approval
    let diff_read = engine.evaluate_with_shadow(
        &PolicyRequest::new(user.clone(), ActionSpec::new("read")?, doc.clone()),
        &shadow,
    )?;
    assert!(!diff_read.effect_changed);
    assert!(diff_read.approval_changed);
    assert!(diff_read.has_divergence());
    assert!(!diff_read.primary.require_approval);
    assert!(diff_read.shadow.require_approval);

    // Write: primary denies, shadow allows
    let diff_write = engine.evaluate_with_shadow(
        &PolicyRequest::new(user, ActionSpec::new("write")?, doc),
        &shadow,
    )?;
    assert!(diff_write.effect_changed);
    assert!(diff_write.primary.is_denied());
    assert!(diff_write.shadow.is_allowed());
    assert!(!diff_write.added_permits.is_empty());
    Ok(())
}

#[test]
fn enforces_bounded_dos_limits_and_fail_closed_validation() -> TestResult {
    // max_policy_bytes
    let tiny_bytes = EvaluationLimits {
        max_policy_bytes: 10,
        ..EvaluationLimits::default()
    };
    assert!(matches!(
        PolicyBundle::new("permit(principal, action, resource);")
            .with_limits(tiny_bytes)
            .compile(),
        Err(PolicyError::LimitExceeded {
            limit: "max_policy_bytes",
            ..
        })
    ));

    // max_policy_count
    let tiny_count = EvaluationLimits {
        max_policy_count: 1,
        ..EvaluationLimits::default()
    };
    assert!(matches!(
        PolicyBundle::new(
            "permit(principal, action, resource); permit(principal, action, resource);"
        )
        .with_limits(tiny_count)
        .compile(),
        Err(PolicyError::LimitExceeded {
            limit: "max_policy_count",
            ..
        })
    ));

    // Baseline must be forbid and use reserved prefix
    assert!(matches!(
        BaselinePolicy::new("unprefixed_id", "forbid(principal, action, resource);"),
        Err(PolicyError::InvalidBaselinePolicy { .. })
    ));
    assert!(matches!(
        PolicyBundle::new("")
            .with_baseline_forbid(
                format!("{RESERVED_BUILTIN_ID_PREFIX}bad_permit"),
                "permit(principal, action, resource);",
            )?
            .compile(),
        Err(PolicyError::InvalidBaselinePolicy { .. })
    ));

    // Custom policy cannot spoof reserved baseline ID
    assert!(matches!(
        PolicyBundle::new(format!(
            r#"@id("{RESERVED_BUILTIN_ID_PREFIX}spoof") permit(principal, action, resource);"#
        ))
        .compile(),
        Err(PolicyError::ReservedPolicyId { .. })
    ));

    // Runtime entity, context attribute count, and context nesting depth limits
    let strict_limits = EvaluationLimits {
        max_entities: 2,
        max_context_attrs: 2,
        max_context_depth: 2,
        ..EvaluationLimits::default()
    };
    let engine = PolicyEngine::new(
        PolicyBundle::new("permit(principal, action, resource);").with_limits(strict_limits),
    )?;

    let p = EntitySpec::new("User", "u1")?;
    let r = EntitySpec::new("Doc", "d1")?;
    let extra = EntitySpec::new("Role", "admin")?;

    // Exceeds max_entities (3 > 2)
    let too_many_entities =
        PolicyRequest::new(p.clone(), ActionSpec::new("read")?, r.clone()).with_entity(extra);
    assert!(matches!(
        engine.evaluate(&too_many_entities),
        Err(PolicyError::LimitExceeded {
            limit: "max_entities",
            ..
        })
    ));

    // Exceeds max_context_attrs (3 > 2)
    let too_many_ctx = PolicyRequest::new(p.clone(), ActionSpec::new("read")?, r.clone())
        .with_context("a", 1i64)?
        .with_context("b", 2i64)?
        .with_context("c", 3i64)?;
    assert!(matches!(
        engine.evaluate(&too_many_ctx),
        Err(PolicyError::LimitExceeded {
            limit: "max_context_attrs",
            ..
        })
    ));

    // Exceeds max_context_depth (depth 3 > 2)
    let mut inner = BTreeMap::new();
    inner.insert("leaf".to_owned(), AttrValue::Bool(true));
    let mut outer = BTreeMap::new();
    outer.insert("inner".to_owned(), AttrValue::Record(inner));
    let too_deep = PolicyRequest::new(p, ActionSpec::new("read")?, r)
        .with_context("deep", AttrValue::Record(outer))?;
    assert!(matches!(
        engine.evaluate(&too_deep),
        Err(PolicyError::LimitExceeded {
            limit: "max_context_depth",
            ..
        })
    ));
    Ok(())
}
