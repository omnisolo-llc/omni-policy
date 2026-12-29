// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

use std::collections::BTreeMap;

use omni_policy::packs::tenant::{
    TenantAction, TenantPolicyConfig, TenantPolicyEngine, TenantPrincipal, TenantResource,
    BUILTIN_TENANT_CROSS_APP_ID, BUILTIN_TENANT_CROSS_ORG_ID,
};
use omni_policy::{ActionSpec, AttrValue, DecisionEffect, PolicyError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn wildcard_permit_cannot_bypass_cross_app_or_cross_org_forbids() -> TestResult {
    let engine = TenantPolicyEngine::new(
        "permit(principal, action, resource);",
        TenantPolicyConfig::default(),
    )?;

    let alpha_org1_user = TenantPrincipal::new("u1", "app_alpha")?.with_org_id("org_1")?;
    let alpha_no_org_user = TenantPrincipal::new("u2", "app_alpha")?;

    let alpha_org1_res = TenantResource::new("res_1", "app_alpha")?.with_org_id("org_1")?;
    let alpha_org2_res = TenantResource::new("res_2", "app_alpha")?.with_org_id("org_2")?;
    let alpha_global_res = TenantResource::new("res_global", "app_alpha")?;
    let beta_org1_res = TenantResource::new("res_beta", "app_beta")?.with_org_id("org_1")?;

    // Same app & same org -> allowed
    let allow_same = engine.authorize(
        &alpha_org1_user,
        TenantAction::Read,
        &alpha_org1_res,
        BTreeMap::new(),
    )?;
    assert!(allow_same.is_allowed());
    assert_eq!(allow_same.effect, DecisionEffect::Allow);

    // Same app, global resource without org_id -> allowed even for user without org_id
    let allow_global = engine.authorize(
        &alpha_no_org_user,
        TenantAction::Read,
        &alpha_global_res,
        BTreeMap::new(),
    )?;
    assert!(allow_global.is_allowed());

    // Cross-app (even with identical org_id!) -> HARD FORBIDDEN
    let deny_cross_app = engine.authorize(
        &alpha_org1_user,
        TenantAction::Read,
        &beta_org1_res,
        BTreeMap::new(),
    )?;
    assert!(deny_cross_app.is_denied());
    assert!(deny_cross_app.is_denied_by_builtin());
    assert!(deny_cross_app
        .matched_forbids
        .iter()
        .any(|id| id == BUILTIN_TENANT_CROSS_APP_ID));

    // Same app, different org -> HARD FORBIDDEN
    let deny_cross_org = engine.authorize(
        &alpha_org1_user,
        TenantAction::Read,
        &alpha_org2_res,
        BTreeMap::new(),
    )?;
    assert!(deny_cross_org.is_denied());
    assert!(deny_cross_org.is_denied_by_builtin());
    assert!(deny_cross_org
        .matched_forbids
        .iter()
        .any(|id| id == BUILTIN_TENANT_CROSS_ORG_ID));

    // User without org_id accessing org-scoped resource -> HARD FORBIDDEN
    let deny_missing_org = engine.authorize(
        &alpha_no_org_user,
        TenantAction::Read,
        &alpha_org1_res,
        BTreeMap::new(),
    )?;
    assert!(deny_missing_org.is_denied_by_builtin());

    // Disabling org isolation allows same-app cross-org admin, yet cross-app STILL stays forbidden!
    let app_admin_engine = TenantPolicyEngine::new(
        "permit(principal, action, resource);",
        TenantPolicyConfig {
            enforce_org_isolation: false,
            ..TenantPolicyConfig::default()
        },
    )?;
    assert!(app_admin_engine
        .authorize(
            &alpha_org1_user,
            TenantAction::Admin,
            &alpha_org2_res,
            BTreeMap::new()
        )?
        .is_allowed());
    assert!(app_admin_engine
        .authorize(
            &alpha_org1_user,
            TenantAction::Admin,
            &beta_org1_res,
            BTreeMap::new()
        )?
        .is_denied_by_builtin());
    Ok(())
}

#[test]
fn rbac_ownership_mfa_and_custom_schema_validation() -> TestResult {
    let policies = r#"
permit(
    principal,
    action == Tenant::Action::"Read",
    resource
) when {
    resource has owner_id && resource.owner_id == principal.id
};

permit(
    principal in Tenant::Role::"admin",
    action == Tenant::Action::"Delete",
    resource
) when {
    principal.scopes.contains("resources:delete") &&
    context has mfa_verified &&
    context.mfa_verified
};
"#;

    let engine = TenantPolicyEngine::new(policies, TenantPolicyConfig::default())?;

    let bob = TenantPrincipal::new("bob", "app_alpha")?.with_org_id("org_1")?;
    let alice = TenantPrincipal::new("alice", "app_alpha")?
        .with_org_id("org_1")?
        .with_role("admin")?
        .with_scope("resources:delete")?;
    let doc = TenantResource::new("doc_1", "app_alpha")?
        .with_org_id("org_1")?
        .with_owner_id("bob")?
        .with_resource_type("Document")?;

    assert!(engine
        .authorize(&bob, TenantAction::Read, &doc, BTreeMap::new())?
        .is_allowed());
    assert!(engine
        .authorize(&bob, TenantAction::Delete, &doc, BTreeMap::new())?
        .is_denied());

    // Admin requires MFA context
    assert!(engine
        .authorize(&alice, TenantAction::Delete, &doc, BTreeMap::new())?
        .is_denied());
    let mut mfa_ctx = BTreeMap::new();
    mfa_ctx.insert("mfa_verified".to_owned(), AttrValue::Bool(true));
    assert!(engine
        .authorize(&alice, TenantAction::Delete, &doc, mfa_ctx)?
        .is_allowed());

    // Reserved attribute overwrite rejected
    assert!(matches!(
        TenantPrincipal::new("u1", "app_a")?.with_attr("app_id", "app_b"),
        Err(PolicyError::ReservedAttribute { .. })
    ));

    // Invalid schema field rejected fail-closed
    let bad = r#"
permit(principal, action == Tenant::Action::"Read", resource)
when { principal.nonexistent_attr == "x" };
"#;
    assert!(matches!(
        TenantPolicyEngine::new(bad, TenantPolicyConfig::default()),
        Err(PolicyError::SchemaValidation(_))
    ));

    // Custom schema integration (e.g. User / Document / Action::"read") preserves cross-app forbid
    let custom_schema = r#"
entity Role;
entity User in [Role] = {
    id: String,
    app_id: String,
    org_id?: String,
    roles: Set<String>,
    scopes: Set<String>,
};
entity Document = {
    id: String,
    app_id: String,
    org_id?: String,
};
action "read" appliesTo {
    principal: [User],
    resource: [Document],
};
"#;
    let custom_engine = TenantPolicyEngine::with_custom_schema(
        "permit(principal, action, resource);",
        custom_schema,
        TenantPolicyConfig::default(),
    )?;
    let custom_user = TenantPrincipal::with_entity_type("User", r#"alice"::Admin"#, "app_a")?;
    let custom_doc = TenantResource::with_entity_type("Document", r#"doc"1::x"#, "app_b")?;
    let decision = custom_engine.authorize_action(
        &custom_user,
        ActionSpec::new("read")?,
        &custom_doc,
        BTreeMap::new(),
    )?;
    assert!(decision.is_denied_by_builtin());
    Ok(())
}

#[test]
fn tenant_org_uid_escapes_slashes_without_app_org_collision() -> TestResult {
    // Even with a wildcard permit, ("a/b", "c") and ("a", "b/c") MUST NOT collide on
    // Tenant::Org UID (`a%2Fb/c` vs `a/b%2Fc`) or produce duplicate-entity conflicts.
    let engine = TenantPolicyEngine::new(
        r#"permit(principal, action == Tenant::Action::"Read", resource);"#,
        TenantPolicyConfig::default(),
    )?;
    let p = TenantPrincipal::new("user_1", "a/b")?.with_org_id("c")?;
    let r = TenantResource::new("doc_1", "a")?.with_org_id("b/c")?;
    let cross = engine.authorize(&p, TenantAction::Read, &r, BTreeMap::new())?;
    assert!(cross.is_denied_by_builtin());

    let same_r = TenantResource::new("doc_2", "a/b")?.with_org_id("c")?;
    let same = engine.authorize(&p, TenantAction::Read, &same_r, BTreeMap::new())?;
    assert!(same.is_allowed());
    Ok(())
}
