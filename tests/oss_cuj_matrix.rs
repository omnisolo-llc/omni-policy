// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! OSS-benchmarked zero-mock CUJ test suite for `omni-policy` core authorization semantics.
//!
//! Benchmarks `cedar-policy/cedar` integration tests (`cedar-policy-core`,
//! `cedar-integration-tests`), `open-policy-agent/opa` authz decision matrix, and AWS Verified
//! Permissions invariants without mocks, stubs, or ignored tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use omni_policy::{
    ActionSpec, AttrValue, BaselinePolicy, DecisionEffect, EntitySpec, EvaluationLimits,
    PolicyBundle, PolicyDecision, PolicyEngine, PolicyError, PolicyRequest, ShadowDiff,
    RESERVED_BUILTIN_ID_PREFIX,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HIERARCHY_SCHEMA: &str = r#"
entity Group in [Group];
entity User in [Group] = {
    tenant: String,
    clearance?: Long,
    tags: Set<String>,
};
entity Folder in [Folder];
entity Document in [Folder] = {
    tenant: String,
    owner: User,
    classification: Long,
};
action "read", "write", "delete" appliesTo {
    principal: [User],
    resource: [Document],
    context: {
        mfa_verified?: Bool,
        risk_score?: Long,
        metadata?: {
            source_ip: String,
        },
    },
};
"#;

const JSON_SCHEMA: &str = r#"{"":{"entityTypes":{"User":{"shape":{"type":"Record","attributes":{"tenant":{"type":"String","required":true}}}},"Document":{"shape":{"type":"Record","attributes":{"tenant":{"type":"String","required":true}}}}},"actions":{"read":{"appliesTo":{"principalTypes":["User"],"resourceTypes":["Document"],"context":{"type":"Record","attributes":{"approved":{"type":"Boolean","required":false}}}}}}}}"#;

const SIMPLE_CONCURRENT_SCHEMA: &str = r#"
entity User = { tenant: String };
entity Document = { tenant: String };
action "read", "write" appliesTo {
    principal: [User],
    resource: [Document],
};
"#;

#[test]
fn cuj_default_deny_empty_and_non_matching_policies() -> TestResult {
    let user = EntitySpec::new("User", "alice")?;
    let doc = EntitySpec::new("Document", "doc1")?;
    let req = PolicyRequest::new(user, ActionSpec::new("read")?, doc);

    // Empty custom policy string -> default deny
    let empty_engine = PolicyEngine::new(PolicyBundle::new(""))?;
    let d_empty = empty_engine.evaluate(&req)?;
    assert_eq!(d_empty.effect, DecisionEffect::Deny);
    assert!(d_empty.is_denied());
    assert!(!d_empty.is_allowed());
    assert!(!d_empty.is_denied_by_builtin());
    assert!(!d_empty.require_approval);
    assert!(d_empty.matched_permits.is_empty());
    assert!(d_empty.matched_forbids.is_empty());
    assert!(d_empty.errors.is_empty());

    // Whitespace + comments only -> default deny
    let comment_engine = PolicyEngine::new(PolicyBundle::new("// comment only\n   \n"))?;
    assert!(comment_engine.evaluate(&req)?.is_denied());

    // Non-matching permit (different action) -> default deny
    let non_matching = PolicyEngine::new(PolicyBundle::new(
        r#"permit(principal, action == Action::"write", resource);"#,
    ))?;
    let d_nomatch = non_matching.evaluate(&req)?;
    assert!(d_nomatch.is_denied());
    assert!(d_nomatch.matched_permits.is_empty());
    assert!(d_nomatch.matched_forbids.is_empty());
    Ok(())
}

#[test]
fn cuj_explicit_forbid_overrides_permit_regardless_of_order() -> TestResult {
    let user = EntitySpec::new("User", "bob")?.with_attr("blocked", true)?;
    let doc = EntitySpec::new("Document", "d1")?;
    let req = PolicyRequest::new(user, ActionSpec::new("read")?, doc);

    let permit_then_forbid = r#"
@id("p1")
permit(principal, action, resource);

@id("p2")
permit(principal == User::"bob", action == Action::"read", resource == Document::"d1");

@id("f1")
forbid(principal, action, resource) when { principal.blocked };
"#;
    let forbid_then_permit = r#"
@id("f1")
forbid(principal, action, resource) when { principal.blocked };

@id("p1")
permit(principal, action, resource);

@id("p2")
permit(principal == User::"bob", action == Action::"read", resource == Document::"d1");
"#;

    for policies in [permit_then_forbid, forbid_then_permit] {
        let engine = PolicyEngine::new(PolicyBundle::new(policies))?;
        let dec = engine.evaluate(&req)?;
        assert!(dec.is_denied());
        assert!(!dec.is_denied_by_builtin());
        assert_eq!(dec.matched_forbids.len(), 1);
        assert!(dec.matched_permits.is_empty());
        assert!(dec.errors.is_empty());
    }
    Ok(())
}

#[test]
fn cuj_entity_hierarchy_transitivity_diamonds_and_cycles() -> TestResult {
    let policies = r#"
permit(
    principal in Group::"org_root",
    action in [Action::"read", Action::"write"],
    resource in Folder::"corp_vault"
) when {
    principal.tenant == resource.tenant
};

forbid(
    principal in Group::"suspended",
    action,
    resource
);
"#;
    let engine = PolicyEngine::new(PolicyBundle::new(policies).with_schema(HIERARCHY_SCHEMA))?;

    // Multi-hop diamond DAG: alice -> {team_a, team_b} -> dept_eng -> org_root
    let org_root = EntitySpec::new("Group", "org_root")?;
    let dept_eng = EntitySpec::new("Group", "dept_eng")?.with_parent("Group", "org_root")?;
    let team_a = EntitySpec::new("Group", "team_a")?.with_parent("Group", "dept_eng")?;
    let team_b = EntitySpec::new("Group", "team_b")?.with_parent("Group", "dept_eng")?;
    let alice = EntitySpec::new("User", "alice")?
        .with_parent("Group", "team_a")?
        .with_parent("Group", "team_b")?
        .with_attr("tenant", "acme")?
        .with_attr("tags", AttrValue::string_set(["eng"]))?;

    // Folder hierarchy: doc -> sub_folder -> corp_vault
    let corp_vault = EntitySpec::new("Folder", "corp_vault")?;
    let sub_folder =
        EntitySpec::new("Folder", "sub_folder")?.with_parent("Folder", "corp_vault")?;
    let doc = EntitySpec::new("Document", "spec")?
        .with_parent("Folder", "sub_folder")?
        .with_attr("tenant", "acme")?
        .with_attr("owner", AttrValue::entity_ref("User", "alice")?)?
        .with_attr("classification", 2i64)?;

    let req = PolicyRequest::new(alice.clone(), ActionSpec::new("read")?, doc.clone())
        .with_entities([
            org_root.clone(),
            dept_eng.clone(),
            team_a.clone(),
            team_b.clone(),
            corp_vault.clone(),
            sub_folder.clone(),
        ]);
    assert!(engine.evaluate(&req)?.is_allowed());

    // Action outside action-group list (`delete`) denied
    let req_delete = PolicyRequest::new(alice.clone(), ActionSpec::new("delete")?, doc.clone())
        .with_entities([
            org_root.clone(),
            dept_eng.clone(),
            team_a.clone(),
            team_b.clone(),
            corp_vault.clone(),
            sub_folder.clone(),
        ]);
    assert!(engine.evaluate(&req_delete)?.is_denied());

    // Transitive forbid via deep ancestor (`team_a -> suspended`) overrides permit
    let suspended = EntitySpec::new("Group", "suspended")?;
    let team_a_suspended = team_a.with_parent("Group", "suspended")?;
    let req_suspended = PolicyRequest::new(alice, ActionSpec::new("read")?, doc.clone())
        .with_entities([
            org_root,
            dept_eng,
            team_a_suspended,
            team_b,
            suspended,
            corp_vault.clone(),
            sub_folder.clone(),
        ]);
    let dec_susp = engine.evaluate(&req_suspended)?;
    assert!(dec_susp.is_denied());
    assert_eq!(dec_susp.matched_forbids.len(), 1);

    // Cyclic entity hierarchy (self-loop and 2-node cycle) must terminate deterministically
    // without panicking or looping infinitely.
    let cycle_a = EntitySpec::new("Group", "cycle_a")?.with_parent("Group", "cycle_b")?;
    let cycle_b = EntitySpec::new("Group", "cycle_b")?
        .with_parent("Group", "cycle_a")?
        .with_parent("Group", "cycle_b")?;
    let cyclic_user = EntitySpec::new("User", "carol")?
        .with_parent("Group", "cycle_a")?
        .with_attr("tenant", "acme")?
        .with_attr("tags", AttrValue::string_set(["ops"]))?;
    let cycle_engine = PolicyEngine::new(
        PolicyBundle::new(r#"permit(principal in Group::"cycle_b", action, resource);"#)
            .with_schema(HIERARCHY_SCHEMA),
    )?;
    let cyclic_req = PolicyRequest::new(cyclic_user.clone(), ActionSpec::new("read")?, doc)
        .with_entities([cycle_a, cycle_b, corp_vault, sub_folder, cyclic_user]);
    let cyclic_outcome = cycle_engine.evaluate(&cyclic_req);
    match cyclic_outcome {
        Ok(dec) => assert!(dec.is_allowed()),
        Err(PolicyError::EvaluationSetup(_)) => {}
        Err(other) => return Err(format!("unexpected cyclic hierarchy error: {other}").into()),
    }
    Ok(())
}

#[test]
fn cuj_missing_optional_wrong_type_and_overflow_fail_closed() -> TestResult {
    // 1. Schemaless bundle where a `forbid` hits a runtime evaluation error (missing attribute)
    // alongside an unconditional `permit`. Raw Cedar ignores the erroring forbid and returns Allow;
    // omni-policy MUST fail closed (`fail_closed_on_eval_errors = true` by default).
    let policies = r#"
permit(principal, action, resource);
forbid(principal, action, resource) when { principal.risk_tier == "high" };
"#;
    let strict_engine = PolicyEngine::new(PolicyBundle::new(policies))?;
    let user_missing_attr = EntitySpec::new("User", "u1")?;
    let doc = EntitySpec::new("Document", "d1")?;
    let req_missing = PolicyRequest::new(user_missing_attr, ActionSpec::new("read")?, doc.clone());
    let dec_missing = strict_engine.evaluate(&req_missing)?;
    assert!(dec_missing.is_denied());
    assert!(!dec_missing.errors.is_empty());

    // Wrong type on attribute (`Long` instead of `String` compared with `>` or arithmetic)
    let type_err_engine = PolicyEngine::new(PolicyBundle::new(
        r#"
permit(principal, action, resource);
forbid(principal, action, resource) when { context.limit > 10 };
"#,
    ))?;
    let req_wrong_type = PolicyRequest::new(
        EntitySpec::new("User", "u1")?,
        ActionSpec::new("read")?,
        doc.clone(),
    )
    .with_context("limit", "not_a_number")?;
    let dec_wrong_type = type_err_engine.evaluate(&req_wrong_type)?;
    assert!(dec_wrong_type.is_denied());
    assert!(!dec_wrong_type.errors.is_empty());

    // Integer overflow in forbid condition (`i64::MAX + 1`) must also fail closed
    let overflow_engine = PolicyEngine::new(PolicyBundle::new(
        r#"
permit(principal, action, resource);
forbid(principal, action, resource) when { context.amount + 1 > 0 };
"#,
    ))?;
    let req_overflow = PolicyRequest::new(
        EntitySpec::new("User", "u1")?,
        ActionSpec::new("read")?,
        doc.clone(),
    )
    .with_context("amount", i64::MAX)?;
    let dec_overflow = overflow_engine.evaluate(&req_overflow)?;
    assert!(dec_overflow.is_denied());
    assert!(!dec_overflow.errors.is_empty());

    // Explicit opt-out (`with_fail_closed_on_eval_errors(false)`) preserves Cedar's Allow while
    // still surfacing deterministic errors.
    let lenient_engine =
        PolicyEngine::new(PolicyBundle::new(policies).with_fail_closed_on_eval_errors(false))?;
    let dec_lenient = lenient_engine.evaluate(&req_missing)?;
    assert!(dec_lenient.is_allowed());
    assert!(!dec_lenient.errors.is_empty());

    // Proper optional attribute guard (`has`) evaluates cleanly with zero errors
    let guarded_engine = PolicyEngine::new(PolicyBundle::new(
        r#"
permit(principal, action, resource)
when { !(context has blocked) || !context.blocked };
"#,
    ))?;
    let req_opt_absent = PolicyRequest::new(
        EntitySpec::new("User", "u1")?,
        ActionSpec::new("read")?,
        doc.clone(),
    );
    let dec_opt = guarded_engine.evaluate(&req_opt_absent)?;
    assert!(dec_opt.is_allowed());
    assert!(dec_opt.errors.is_empty());

    let req_opt_blocked = PolicyRequest::new(
        EntitySpec::new("User", "u1")?,
        ActionSpec::new("read")?,
        doc,
    )
    .with_context("blocked", true)?;
    assert!(guarded_engine.evaluate(&req_opt_blocked)?.is_denied());
    Ok(())
}

#[test]
fn cuj_scoping_self_entity_and_duplicate_entity_conflict() -> TestResult {
    let engine = PolicyEngine::new(PolicyBundle::new(
        r#"
permit(principal is User, action == Action::"update_profile", resource is User)
when { principal == resource };
"#,
    ))?;

    // Self-targeting request (principal == resource) with identical EntitySpec succeeds
    let alice = EntitySpec::new("User", "alice")?.with_attr("active", true)?;
    let self_req = PolicyRequest::new(
        alice.clone(),
        ActionSpec::new("update_profile")?,
        alice.clone(),
    )
    .with_entity(alice.clone());
    assert!(engine.evaluate(&self_req)?.is_allowed());

    // Different user denied
    let bob = EntitySpec::new("User", "bob")?.with_attr("active", true)?;
    let cross_req = PolicyRequest::new(alice.clone(), ActionSpec::new("update_profile")?, bob);
    assert!(engine.evaluate(&cross_req)?.is_denied());

    // Conflicting duplicate entity specification for same UID fails closed
    let alice_spoofed = EntitySpec::new("User", "alice")?.with_attr("active", false)?;
    let conflict_req = PolicyRequest::new(alice, ActionSpec::new("update_profile")?, alice_spoofed);
    assert!(matches!(
        engine.evaluate(&conflict_req),
        Err(PolicyError::EvaluationSetup(_))
    ));
    Ok(())
}

#[test]
fn cuj_policy_templates_rejected_fail_closed() -> TestResult {
    let template_src = r#"
permit(
    principal == ?principal,
    action == Action::"read",
    resource == ?resource
);
"#;

    // Initial compile must reject policy templates fail-closed (never silently drop them)
    assert!(matches!(
        PolicyBundle::new(template_src).compile(),
        Err(PolicyError::PolicyParse(_))
    ));

    // Hot-reload must also reject policy templates and keep the active bundle untouched
    let engine = PolicyEngine::new(PolicyBundle::new(
        r#"permit(principal, action == Action::"read", resource);"#,
    ))?;
    let before_hash = engine.bundle_hash();
    assert!(matches!(
        engine.reload_custom_policies(template_src),
        Err(PolicyError::PolicyParse(_))
    ));
    assert_eq!(engine.bundle_hash(), before_hash);
    Ok(())
}

#[test]
fn cuj_schema_validation_cedarschema_json_and_runtime_type_enforcement() -> TestResult {
    // 1. JSON Cedar schema compiles and validates strictly
    let json_engine = PolicyEngine::new(
        PolicyBundle::new(
            r#"permit(principal, action == Action::"read", resource) when { principal.tenant == resource.tenant };"#,
        )
        .with_schema(JSON_SCHEMA),
    )?;
    let u = EntitySpec::new("User", "u1")?.with_attr("tenant", "t1")?;
    let d = EntitySpec::new("Document", "d1")?.with_attr("tenant", "t1")?;
    assert!(json_engine
        .evaluate(&PolicyRequest::new(
            u.clone(),
            ActionSpec::new("read")?,
            d.clone()
        ))?
        .is_allowed());

    // Runtime entity missing required schema attribute fails closed with EvaluationSetup
    let bad_user = EntitySpec::new("User", "u_missing")?;
    assert!(matches!(
        json_engine.evaluate(&PolicyRequest::new(
            bad_user,
            ActionSpec::new("read")?,
            d.clone(),
        )),
        Err(PolicyError::EvaluationSetup(_))
    ));

    // Runtime context wrong type against schema fails closed with EvaluationSetup
    let bad_ctx_req = PolicyRequest::new(u, ActionSpec::new("read")?, d)
        .with_context("approved", "should_be_bool")?;
    assert!(matches!(
        json_engine.evaluate(&bad_ctx_req),
        Err(PolicyError::EvaluationSetup(_))
    ));

    // 2. Empty and malformed schemas fail closed with SchemaParse
    for bad_schema in ["", "   \n ", "{ not valid json", "entity 123invalid;"] {
        assert!(matches!(
            PolicyBundle::new("permit(principal, action, resource);")
                .with_schema(bad_schema)
                .compile(),
            Err(PolicyError::SchemaParse(_))
        ));
    }

    // 3. Strict schema validation rejects unknown entity type, unknown action, unknown attr,
    // and type mismatch in `when` clause
    for invalid_policy in [
        r#"permit(principal is Ghost, action == Action::"read", resource);"#,
        r#"permit(principal, action == Action::"nonexistent", resource);"#,
        r#"permit(principal, action == Action::"read", resource) when { principal.ghost_attr == "x" };"#,
        r#"permit(principal, action == Action::"read", resource) when { principal.tenant == 42 };"#,
    ] {
        assert!(matches!(
            PolicyBundle::new(invalid_policy)
                .with_schema(JSON_SCHEMA)
                .compile(),
            Err(PolicyError::SchemaValidation(_))
        ));
    }
    Ok(())
}

#[test]
fn cuj_malformed_oversized_deep_ast_and_identifier_diagnostics() -> TestResult {
    // 1. Identifier validation rejects empty, whitespace, and control characters
    assert!(matches!(
        EntitySpec::new("", "id"),
        Err(PolicyError::InvalidIdentifier {
            field: "entity.type",
            ..
        })
    ));
    assert!(matches!(
        EntitySpec::new("User", "   "),
        Err(PolicyError::InvalidIdentifier {
            field: "entity.id",
            ..
        })
    ));
    assert!(matches!(
        EntitySpec::new("User", "bad\nid"),
        Err(PolicyError::InvalidIdentifier {
            field: "entity.id",
            ..
        })
    ));
    assert!(matches!(
        ActionSpec::new("read\x00"),
        Err(PolicyError::InvalidIdentifier {
            field: "action.name",
            ..
        })
    ));
    assert!(matches!(
        AttrValue::entity_ref("Bad Type", "id"),
        Err(PolicyError::InvalidIdentifier {
            field: "entity.type",
            ..
        })
    ));

    // 2. Baseline validation: empty source, duplicate ID, missing prefix, non-forbid effect
    let dup_id = format!("{RESERVED_BUILTIN_ID_PREFIX}dup");
    assert!(matches!(
        BaselinePolicy::new(&dup_id, "   "),
        Err(PolicyError::InvalidBaselinePolicy { .. })
    ));
    assert!(matches!(
        PolicyBundle::new("")
            .with_baseline_forbid(&dup_id, "forbid(principal, action, resource);")?
            .with_baseline_forbid(&dup_id, "forbid(principal, action, resource);")?
            .compile(),
        Err(PolicyError::InvalidBaselinePolicy { .. })
    ));

    // 3. Deeply nested Cedar AST (> 64 parse depth) rejected fail-closed
    let open_parens = "(".repeat(80);
    let close_parens = ")".repeat(80);
    let deep_policy =
        format!("permit(principal, action, resource) when {{ {open_parens}true{close_parens} }};");
    assert!(matches!(
        PolicyBundle::new(deep_policy).compile(),
        Err(PolicyError::PolicyParse(_))
    ));

    // 4. Exact boundary checks: == limit passes, limit + 1 fails
    let exact_policy = "permit(principal, action, resource);";
    let exact_limits = EvaluationLimits {
        max_policy_bytes: exact_policy.len(),
        max_policy_count: 1,
        max_entities: 2,
        max_context_attrs: 2,
        max_context_depth: 2,
    };
    let engine = PolicyEngine::new(PolicyBundle::new(exact_policy).with_limits(exact_limits))?;

    // Entity attribute depth limit (3 > 2) must be enforced on entities, not only context
    let mut inner = BTreeMap::new();
    inner.insert("leaf".to_owned(), AttrValue::Bool(true));
    let mut outer = BTreeMap::new();
    outer.insert("inner".to_owned(), AttrValue::Record(inner));
    let deep_entity =
        EntitySpec::new("User", "u1")?.with_attr("nested", AttrValue::Record(outer))?;
    let doc = EntitySpec::new("Document", "d1")?;
    assert!(matches!(
        engine.evaluate(&PolicyRequest::new(
            deep_entity,
            ActionSpec::new("read")?,
            doc.clone()
        )),
        Err(PolicyError::LimitExceeded {
            limit: "max_context_depth",
            ..
        })
    ));

    // Exactly at max_entities (2) and max_context_attrs (2) and depth (2) succeeds
    let shallow_set = AttrValue::string_set(["a", "b"]); // depth 2
    let ok_req = PolicyRequest::new(
        EntitySpec::new("User", "u1")?,
        ActionSpec::new("read")?,
        doc,
    )
    .with_context("k1", shallow_set)?
    .with_context("k2", 7i64)?;
    assert!(engine.evaluate(&ok_req)?.is_allowed());
    Ok(())
}

#[test]
fn cuj_concurrent_hot_reload_and_shadow_evaluation_atomicity() -> TestResult {
    let baseline_id = format!("{RESERVED_BUILTIN_ID_PREFIX}cross_tenant");
    let policy_a = r#"permit(principal, action == Action::"read", resource);"#;
    let policy_b = r#"
permit(principal, action == Action::"read", resource);
permit(principal, action == Action::"write", resource);
"#;

    let engine = Arc::new(PolicyEngine::new(
        PolicyBundle::new(policy_a)
            .with_baseline_forbid(
                &baseline_id,
                "forbid(principal, action, resource) unless { principal.tenant == resource.tenant };",
            )?
            .with_schema(SIMPLE_CONCURRENT_SCHEMA),
    )?);

    let hash_a = engine.bundle_hash();
    let shadow_b = Arc::new(engine.compile_shadow(policy_b)?);
    let hash_b = shadow_b.bundle_hash().to_owned();
    assert_ne!(hash_a, hash_b);

    let valid_hashes: BTreeSet<String> = [hash_a.clone(), hash_b.clone()].into_iter().collect();
    let stop = Arc::new(AtomicBool::new(false));

    let same_req = PolicyRequest::new(
        EntitySpec::new("User", "alice")?.with_attr("tenant", "t1")?,
        ActionSpec::new("read")?,
        EntitySpec::new("Document", "d1")?.with_attr("tenant", "t1")?,
    );
    let cross_req = PolicyRequest::new(
        EntitySpec::new("User", "alice")?.with_attr("tenant", "t1")?,
        ActionSpec::new("read")?,
        EntitySpec::new("Document", "d2")?.with_attr("tenant", "t2")?,
    );

    thread::scope(|scope| -> TestResult {
        let writer_engine = Arc::clone(&engine);
        let writer_stop = Arc::clone(&stop);
        let writer = scope.spawn(move || -> Result<(), String> {
            for i in 0..40u32 {
                let target = if i % 2 == 0 { policy_b } else { policy_a };
                writer_engine
                    .reload_custom_policies(target)
                    .map_err(|e| format!("valid reload failed: {e}"))?;
                // Interleave an invalid reload that MUST fail closed without altering active hash
                if writer_engine
                    .reload_custom_policies("permit(broken")
                    .is_ok()
                {
                    return Err("invalid reload unexpectedly succeeded".to_owned());
                }
            }
            writer_stop.store(true, Ordering::Release);
            Ok(())
        });

        let mut readers = Vec::new();
        for _ in 0..4 {
            let r_engine = Arc::clone(&engine);
            let r_shadow = Arc::clone(&shadow_b);
            let r_stop = Arc::clone(&stop);
            let r_hashes = valid_hashes.clone();
            let r_same = same_req.clone();
            let r_cross = cross_req.clone();
            let r_baseline = baseline_id.clone();

            readers.push(scope.spawn(move || -> Result<(), String> {
                let mut iterations = 0u32;
                while !r_stop.load(Ordering::Acquire) || iterations < 20 {
                    iterations = iterations.saturating_add(1);
                    let dec_same = r_engine
                        .evaluate(&r_same)
                        .map_err(|e| format!("same eval failed: {e}"))?;
                    if !dec_same.is_allowed() || !r_hashes.contains(&dec_same.bundle_hash) {
                        return Err(format!("unexpected same-tenant decision: {dec_same:?}"));
                    }

                    let dec_cross = r_engine
                        .evaluate(&r_cross)
                        .map_err(|e| format!("cross eval failed: {e}"))?;
                    if !dec_cross.is_denied_by_builtin()
                        || dec_cross.matched_forbids != vec![r_baseline.clone()]
                        || !r_hashes.contains(&dec_cross.bundle_hash)
                    {
                        return Err(format!("cross-tenant invariant breached: {dec_cross:?}"));
                    }

                    let diff = r_engine
                        .evaluate_with_shadow(&r_same, &r_shadow)
                        .map_err(|e| format!("shadow eval failed: {e}"))?;
                    if !diff.primary.is_allowed() || !diff.shadow.is_allowed() {
                        return Err(format!("unexpected shadow diff: {diff:?}"));
                    }
                }
                Ok(())
            }));
        }

        writer
            .join()
            .map_err(|_| "writer thread panicked".to_owned())??;
        for reader in readers {
            reader
                .join()
                .map_err(|_| "reader thread panicked".to_owned())??;
        }
        Ok(())
    })?;

    assert!(valid_hashes.contains(&engine.bundle_hash()));
    Ok(())
}

#[test]
fn cuj_deterministic_diagnostics_hash_and_approval_normalization() -> TestResult {
    let b1 = format!("{RESERVED_BUILTIN_ID_PREFIX}zeta");
    let b2 = format!("{RESERVED_BUILTIN_ID_PREFIX}alpha");
    let src1 = r#"@require_approval("z-reason") forbid(principal, action, resource);"#;
    let src2 = r#"@require_approval("   ") forbid(principal, action, resource);"#;

    // Bundle hash must be invariant to baseline insertion order
    let compiled_12 = PolicyBundle::new("permit(principal, action, resource);")
        .with_baseline_forbid(&b1, src1)?
        .with_baseline_forbid(&b2, src2)?
        .compile()?;
    let compiled_21 = PolicyBundle::new("permit(principal, action, resource);")
        .with_baseline_forbid(&b2, src2)?
        .with_baseline_forbid(&b1, src1)?
        .compile()?;
    assert_eq!(compiled_12.bundle_hash(), compiled_21.bundle_hash());
    assert_eq!(compiled_12.policy_count(), 3);

    let engine = PolicyEngine::from_compiled(compiled_12);
    let req = PolicyRequest::new(
        EntitySpec::new("User", "u1")?,
        ActionSpec::new("read")?,
        EntitySpec::new("Document", "d1")?,
    );
    let dec = engine.evaluate(&req)?;
    assert!(dec.is_denied_by_builtin());
    assert!(dec.require_approval);
    // Matched forbids and normalized approval reasons are strictly sorted
    assert_eq!(dec.matched_forbids, vec![b2.clone(), b1]);
    assert_eq!(
        dec.approval_reasons,
        vec![
            format!("approval required by policy `{b2}`"),
            "z-reason".to_owned()
        ]
    );

    // Identical shadow produces zero divergence
    let identical_shadow = engine.compile_shadow("permit(principal, action, resource);")?;
    let diff = engine.evaluate_with_shadow(&req, &identical_shadow)?;
    assert!(!diff.has_divergence());
    assert!(!diff.effect_changed);
    assert!(!diff.approval_changed);
    assert!(diff.added_forbids.is_empty());
    assert!(diff.removed_forbids.is_empty());
    assert!(diff.added_permits.is_empty());
    assert!(diff.removed_permits.is_empty());
    Ok(())
}

#[test]
fn cuj_serde_json_round_trips_for_all_public_types() -> TestResult {
    // AttrValue covering all 6 variants including nested Set/Record/EntityRef
    let mut rec = BTreeMap::new();
    rec.insert("flag".to_owned(), AttrValue::Bool(true));
    rec.insert("count".to_owned(), AttrValue::Long(-42));
    rec.insert("label".to_owned(), AttrValue::String("alpha".to_owned()));
    rec.insert("owner".to_owned(), AttrValue::entity_ref("User", "u1")?);
    rec.insert("tags".to_owned(), AttrValue::string_set(["t1", "t2"]));
    let attr = AttrValue::Record(rec);
    let attr_json = serde_json::to_string(&attr)?;
    let attr_back: AttrValue = serde_json::from_str(&attr_json)?;
    assert_eq!(attr_back, attr);

    // PolicyBundle + BaselinePolicy + EvaluationLimits round-trip
    let bundle = PolicyBundle::new(r#"permit(principal, action == Action::"read", resource);"#)
        .with_baseline_forbid(
            format!("{RESERVED_BUILTIN_ID_PREFIX}tenant"),
            "forbid(principal, action, resource) unless { principal.tenant == resource.tenant };",
        )?
        .with_schema(JSON_SCHEMA)
        .with_limits(EvaluationLimits {
            max_policy_bytes: 65_536,
            max_policy_count: 128,
            max_entities: 512,
            max_context_attrs: 16,
            max_context_depth: 4,
        });
    let bundle_json = serde_json::to_string(&bundle)?;
    let bundle_back: PolicyBundle = serde_json::from_str(&bundle_json)?;
    assert_eq!(bundle_back, bundle);
    assert_eq!(
        bundle.compile()?.bundle_hash(),
        bundle_back.compile()?.bundle_hash()
    );

    // PolicyDecision + ShadowDiff round-trip
    let engine = PolicyEngine::new(bundle)?;
    let shadow = engine.compile_shadow("")?;
    let req = PolicyRequest::new(
        EntitySpec::new("User", "u1")?.with_attr("tenant", "t1")?,
        ActionSpec::new("read")?,
        EntitySpec::new("Document", "d1")?.with_attr("tenant", "t1")?,
    );
    let decision = engine.evaluate(&req)?;
    let dec_json = serde_json::to_string(&decision)?;
    let dec_back: PolicyDecision = serde_json::from_str(&dec_json)?;
    assert_eq!(dec_back, decision);

    let diff = engine.evaluate_with_shadow(&req, &shadow)?;
    let diff_json = serde_json::to_string(&diff)?;
    let diff_back: ShadowDiff = serde_json::from_str(&diff_json)?;
    assert_eq!(diff_back, diff);
    assert!(diff_back.effect_changed);
    Ok(())
}
