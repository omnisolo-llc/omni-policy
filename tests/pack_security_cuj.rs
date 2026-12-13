// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Cross-pack security CUJ and regression tests exercising all four domain packs (`tenant`,
//! `agent`, `trading`, `billing`) under `all-packs`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;

use omni_policy::packs::agent::{
    AgentActionContext, AgentPolicyEngine, AgentPrincipal, AgentTool, AgentWorkspace,
    BUILTIN_AGENT_DENIED_PATH_ID,
};
use omni_policy::packs::billing::{BillingPolicyEngine, BillingProduct, BillingSubject};
use omni_policy::packs::tenant::{
    TenantAction, TenantPolicyConfig, TenantPolicyEngine, TenantPrincipal, TenantResource,
};
use omni_policy::packs::trading::{
    TradingAccount, TradingAgent, TradingBroker, TradingOrder, TradingPolicyEngine,
    TradingStrategy, TradingSymbol,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn cuj_agent_path_normalization_blocks_dot_and_double_slash_bypasses() -> TestResult {
    let engine = AgentPolicyEngine::new("permit(principal, action, resource);")?;
    let agent = AgentPrincipal::new("agent_1", "tenant_a", "ws_1")?.with_delegation(0, 2);
    let ws = AgentWorkspace::new("ws_1", "tenant_a")?.with_denied_paths([
        "/etc/shadow",
        ".env",
        "secrets/",
    ]);

    // Regression vectors: leading `./`, embedded `/./`, duplicate `//`, backslashes, and NUL
    for bypass in [
        "./.env",
        ".//.env",
        r".\.env",
        "./secrets/prod.key",
        "secrets/./prod.key",
        "secrets//prod.key",
        r"secrets\prod.key",
        "//etc/shadow",
        "/etc/./shadow",
        "/etc///shadow",
        "src/../../etc/passwd",
        "src/lib.rs\0.txt",
    ] {
        assert!(
            ws.is_path_denied(bypass),
            "is_path_denied must block normalized bypass path `{bypass}`"
        );
        let dec = engine.authorize_file_access(
            &agent,
            &ws,
            false,
            bypass,
            AgentActionContext::default(),
        )?;
        assert!(
            dec.is_denied_by_builtin(),
            "Cedar baseline must deny `{bypass}`"
        );
        assert!(dec
            .matched_forbids
            .contains(&BUILTIN_AGENT_DENIED_PATH_ID.to_owned()));
    }

    // Benign sibling/prefix-similar paths must remain allowed (zero false positives)
    for safe_path in [
        "src/lib.rs",
        "./src/lib.rs",
        ".env.example",
        "secrets_backup/readme.md",
        "/etc/shadow_not_denied",
    ] {
        assert!(
            !ws.is_path_denied(safe_path),
            "safe path `{safe_path}` must not be falsely denied"
        );
        assert!(engine
            .authorize_file_access(&agent, &ws, false, safe_path, AgentActionContext::default())?
            .is_allowed());
    }

    // Denying `/` root denies all absolute paths while allowing relative paths
    let root_denied = AgentWorkspace::new("ws_1", "tenant_a")?.with_denied_paths(["/"]);
    assert!(root_denied.is_path_denied("/anything"));
    assert!(!root_denied.is_path_denied("relative/file.txt"));
    Ok(())
}

#[test]
fn cuj_agent_hot_reload_and_shadow_preserve_sandbox_invariants() -> TestResult {
    let engine = AgentPolicyEngine::new(
        r#"permit(principal, action == Agent::Action::"InvokeTool", resource);"#,
    )?;
    let agent = AgentPrincipal::new("a1", "t1", "w1")?.with_delegation(0, 2);
    let tool = AgentTool::new("tool_1", "t1", "w1", "search")?;
    let cross_ws_tool = AgentTool::new("tool_2", "t1", "w2", "search")?;

    assert!(engine
        .authorize_invoke_tool(&agent, &tool, AgentActionContext::default())?
        .is_allowed());
    assert!(engine
        .authorize_invoke_tool(&agent, &cross_ws_tool, AgentActionContext::default())?
        .is_denied_by_builtin());

    // Shadow diff tightening to disallow tool invocation
    let shadow = engine.compile_shadow("")?;
    let diff = engine.evaluate_invoke_tool_with_shadow(
        &agent,
        &tool,
        AgentActionContext::default(),
        &shadow,
    )?;
    assert!(diff.effect_changed);
    assert!(diff.primary.is_allowed());
    assert!(diff.shadow.is_denied());

    // Hot-reload to wildcard permit still cannot bypass cross-workspace forbid
    let _hash = engine.reload_custom_policies("permit(principal, action, resource);")?;
    assert!(engine
        .authorize_invoke_tool(&agent, &cross_ws_tool, AgentActionContext::default())?
        .is_denied_by_builtin());
    Ok(())
}

#[test]
fn cuj_tenant_billing_trading_concurrent_cross_tenant_isolation() -> TestResult {
    let tenant_engine = Arc::new(TenantPolicyEngine::new(
        "permit(principal, action, resource);",
        TenantPolicyConfig::default(),
    )?);
    let billing_engine = Arc::new(BillingPolicyEngine::new(
        "permit(principal, action, resource);",
    )?);
    let trading_engine = Arc::new(TradingPolicyEngine::new(
        "permit(principal, action, resource);",
    )?);

    thread::scope(|scope| -> TestResult {
        let mut handles = Vec::new();
        for idx in 0..4u32 {
            let te = Arc::clone(&tenant_engine);
            let be = Arc::clone(&billing_engine);
            let tre = Arc::clone(&trading_engine);

            handles.push(scope.spawn(move || -> Result<(), String> {
                let app_a = format!("app_a_{idx}");
                let app_b = format!("app_b_{idx}");

                let tp = TenantPrincipal::new("u1", &app_a)
                    .and_then(|p| p.with_org_id("org_1"))
                    .map_err(|e| e.to_string())?;
                let tr_ok = TenantResource::new("r1", &app_a)
                    .and_then(|r| r.with_org_id("org_1"))
                    .map_err(|e| e.to_string())?;
                let tr_bad = TenantResource::new("r2", &app_b)
                    .and_then(|r| r.with_org_id("org_1"))
                    .map_err(|e| e.to_string())?;

                if !te
                    .authorize(&tp, TenantAction::Read, &tr_ok, BTreeMap::new())
                    .map_err(|e| e.to_string())?
                    .is_allowed()
                {
                    return Err("same-tenant authorize unexpectedly denied".to_owned());
                }
                if !te
                    .authorize(&tp, TenantAction::Read, &tr_bad, BTreeMap::new())
                    .map_err(|e| e.to_string())?
                    .is_denied_by_builtin()
                {
                    return Err("cross-tenant authorize unexpectedly allowed".to_owned());
                }

                let bs = BillingSubject::new("s1", &app_a).map_err(|e| e.to_string())?;
                let bp_bad = BillingProduct::new("p1", &app_b).map_err(|e| e.to_string())?;
                if !be
                    .authorize_purchase(&bs, &bp_bad, Some(1))
                    .map_err(|e| e.to_string())?
                    .is_denied_by_builtin()
                {
                    return Err("cross-app billing purchase unexpectedly allowed".to_owned());
                }

                let acct = TradingAccount::new("acct_1", "t1")
                    .map_err(|e| e.to_string())?
                    .with_live_mode(true, true, false)
                    .with_risk_caps(1_000_000, 100, 500, 500_000);
                let strat = TradingStrategy::new("st_1", "acct_1")
                    .map_err(|e| e.to_string())?
                    .with_caps(1_000_000, 100)
                    .with_live_mode(false, true);
                let broker = TradingBroker::new("br_1", "acct_1")
                    .map_err(|e| e.to_string())?
                    .with_live_mode(true, true);
                let sym = TradingSymbol::new("AAPL").map_err(|e| e.to_string())?;
                let other_agent = TradingAgent::new("ag_other", "t1", "acct_2")
                    .map_err(|e| e.to_string())?
                    .with_live_allowed(true);
                let order = TradingOrder::new(
                    "ord_1", "acct_1", "st_1", "br_1", "AAPL", true, 10_000, 10, 10,
                )
                .map_err(|e| e.to_string())?;
                if !tre
                    .authorize_submit_order(
                        &other_agent,
                        &order,
                        &acct,
                        &strat,
                        &broker,
                        &sym,
                        true,
                    )
                    .map_err(|e| e.to_string())?
                    .is_denied_by_builtin()
                {
                    return Err("cross-account trading order unexpectedly allowed".to_owned());
                }
                Ok(())
            }));
        }

        for h in handles {
            h.join()
                .map_err(|_| "worker thread panicked".to_owned())??;
        }
        Ok(())
    })?;

    Ok(())
}
