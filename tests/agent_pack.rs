// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

use omni_policy::packs::agent::{
    AgentActionContext, AgentPolicyEngine, AgentPrincipal, AgentSecret, AgentSession, AgentTool,
    AgentWorkspace, BUILTIN_AGENT_APPROVAL_CONTEXT_ID, BUILTIN_AGENT_APPROVAL_SECRET_ID,
    BUILTIN_AGENT_APPROVAL_TOOL_ID, BUILTIN_AGENT_CROSS_TENANT_ID,
    BUILTIN_AGENT_CROSS_WORKSPACE_ID, BUILTIN_AGENT_DELEGATE_HOP_ID,
    BUILTIN_AGENT_DELEGATION_DEPTH_ID, BUILTIN_AGENT_DENIED_PATH_ID,
    BUILTIN_AGENT_DENIED_SECRET_ID, BUILTIN_AGENT_SHELL_DISABLED_ID,
    BUILTIN_AGENT_UNAUTHORIZED_EGRESS_ID,
};
use omni_policy::PolicyError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn wildcard_permit_cannot_bypass_agent_sandbox_invariants() -> TestResult {
    let engine = AgentPolicyEngine::new("permit(principal, action, resource);")?;

    let agent = AgentPrincipal::new("agent_1", "tenant_a", "ws_1")?
        .with_delegation(1, 3)
        .with_allowed_tools(["search", "deploy"])
        .with_shell_enabled(true)
        .with_network_enabled(true);

    let ws_ok = AgentWorkspace::new("ws_1", "tenant_a")?
        .with_allowed_egress_hosts(["api.example.com"])
        .with_denied_paths(["/etc/shadow", ".env", "secrets/"]);

    // 1. Cross-tenant forbidden
    let ws_other_tenant = AgentWorkspace::new("ws_1", "tenant_b")?;
    let d_tenant = engine.authorize_file_access(
        &agent,
        &ws_other_tenant,
        false,
        "src/lib.rs",
        AgentActionContext::default(),
    )?;
    assert!(d_tenant.is_denied_by_builtin());
    assert!(d_tenant
        .matched_forbids
        .contains(&BUILTIN_AGENT_CROSS_TENANT_ID.to_owned()));

    // 2. Cross-workspace forbidden
    let ws_other = AgentWorkspace::new("ws_2", "tenant_a")?;
    let d_ws = engine.authorize_file_access(
        &agent,
        &ws_other,
        false,
        "src/lib.rs",
        AgentActionContext::default(),
    )?;
    assert!(d_ws.is_denied_by_builtin());
    assert!(d_ws
        .matched_forbids
        .contains(&BUILTIN_AGENT_CROSS_WORKSPACE_ID.to_owned()));

    // 3. Denied paths (exact, prefix, traversal) forbidden; normal path allowed
    assert!(engine
        .authorize_file_access(
            &agent,
            &ws_ok,
            false,
            "src/lib.rs",
            AgentActionContext::default()
        )?
        .is_allowed());
    for bad_path in [".env", "/etc/shadow", "secrets/prod.key", "../outside.txt"] {
        let dec = engine.authorize_file_access(
            &agent,
            &ws_ok,
            true,
            bad_path,
            AgentActionContext::default(),
        )?;
        assert!(dec.is_denied_by_builtin(), "path {bad_path} must be denied");
        assert!(dec
            .matched_forbids
            .contains(&BUILTIN_AGENT_DENIED_PATH_ID.to_owned()));
    }

    // 4. Denied secret forbidden; allowed secret permitted
    let denied_secret =
        AgentSecret::new("sec_1", "tenant_a", "ws_1", "MASTER_KEY")?.with_denied(true);
    let d_sec =
        engine.authorize_access_secret(&agent, &denied_secret, AgentActionContext::default())?;
    assert!(d_sec.is_denied_by_builtin());
    assert!(d_sec
        .matched_forbids
        .contains(&BUILTIN_AGENT_DENIED_SECRET_ID.to_owned()));

    let ok_secret = AgentSecret::new("sec_2", "tenant_a", "ws_1", "PUBLIC_TOKEN")?;
    assert!(engine
        .authorize_access_secret(&agent, &ok_secret, AgentActionContext::default())?
        .is_allowed());

    // 5. Delegation depth > max_delegation_depth forbidden everywhere, and DelegateSubagent at max forbidden
    let over_depth_agent =
        AgentPrincipal::new("agent_over", "tenant_a", "ws_1")?.with_delegation(4, 3);
    let d_over = engine.authorize_file_access(
        &over_depth_agent,
        &ws_ok,
        false,
        "src/lib.rs",
        AgentActionContext::default(),
    )?;
    assert!(d_over.is_denied_by_builtin());
    assert!(d_over
        .matched_forbids
        .contains(&BUILTIN_AGENT_DELEGATION_DEPTH_ID.to_owned()));

    let session_at_limit = AgentSession::new("sess_1", "tenant_a", "ws_1", 1, 3)?;
    assert!(engine
        .authorize_delegate_subagent(&agent, &session_at_limit, 2, AgentActionContext::default())?
        .is_allowed());

    let d_hop = engine.authorize_delegate_subagent(
        &agent,
        &session_at_limit,
        4,
        AgentActionContext::default(),
    )?;
    assert!(d_hop.is_denied_by_builtin());
    assert!(d_hop
        .matched_forbids
        .contains(&BUILTIN_AGENT_DELEGATE_HOP_ID.to_owned()));

    // 6. Unauthorized egress forbidden (unlisted host or network_enabled=false); allowlisted host permitted
    assert!(engine
        .authorize_network_egress(
            &agent,
            &ws_ok,
            "api.example.com",
            Some(443),
            AgentActionContext::default(),
        )?
        .is_allowed());
    let d_egress = engine.authorize_network_egress(
        &agent,
        &ws_ok,
        "exfil.example.net",
        Some(443),
        AgentActionContext::default(),
    )?;
    assert!(d_egress.is_denied_by_builtin());
    assert!(d_egress
        .matched_forbids
        .contains(&BUILTIN_AGENT_UNAUTHORIZED_EGRESS_ID.to_owned()));

    let no_net_agent =
        AgentPrincipal::new("agent_no_net", "tenant_a", "ws_1")?.with_network_enabled(false);
    assert!(engine
        .authorize_network_egress(
            &no_net_agent,
            &ws_ok,
            "api.example.com",
            Some(443),
            AgentActionContext::default(),
        )?
        .is_denied_by_builtin());

    // 7. Shell disabled forbidden
    let no_shell_agent = AgentPrincipal::new("agent_no_shell", "tenant_a", "ws_1")?;
    let d_shell = engine.authorize_exec_shell(
        &no_shell_agent,
        &ws_ok,
        Some("ls"),
        AgentActionContext::default(),
    )?;
    assert!(d_shell.is_denied_by_builtin());
    assert!(d_shell
        .matched_forbids
        .contains(&BUILTIN_AGENT_SHELL_DISABLED_ID.to_owned()));
    Ok(())
}

#[test]
fn agent_require_approval_gates_and_schema_validation() -> TestResult {
    let engine = AgentPolicyEngine::new("permit(principal, action, resource);")?;

    let agent = AgentPrincipal::new("agent_1", "tenant_a", "ws_1")?
        .with_delegation(0, 2)
        .with_shell_enabled(true);
    let ws = AgentWorkspace::new("ws_1", "tenant_a")?;

    // Approval-gated tool
    let deploy_tool =
        AgentTool::new("tool_deploy", "tenant_a", "ws_1", "deploy")?.with_requires_approval(true);
    let d_tool =
        engine.authorize_invoke_tool(&agent, &deploy_tool, AgentActionContext::default())?;
    assert!(d_tool.is_denied());
    assert!(d_tool.require_approval);
    assert!(d_tool
        .matched_forbids
        .contains(&BUILTIN_AGENT_APPROVAL_TOOL_ID.to_owned()));
    assert!(!d_tool.approval_reasons.is_empty());

    let d_tool_approved = engine.authorize_invoke_tool(
        &agent,
        &deploy_tool,
        AgentActionContext {
            requires_approval: false,
            human_approved: true,
        },
    )?;
    assert!(d_tool_approved.is_allowed());
    assert!(!d_tool_approved.require_approval);

    // Approval-gated secret
    let gated_secret =
        AgentSecret::new("sec_prod", "tenant_a", "ws_1", "PROD_API")?.with_requires_approval(true);
    let d_sec =
        engine.authorize_access_secret(&agent, &gated_secret, AgentActionContext::default())?;
    assert!(d_sec.is_denied());
    assert!(d_sec.require_approval);
    assert!(d_sec
        .matched_forbids
        .contains(&BUILTIN_AGENT_APPROVAL_SECRET_ID.to_owned()));

    // Context-flagged shell approval
    let d_ctx = engine.authorize_exec_shell(
        &agent,
        &ws,
        Some("rm -rf build"),
        AgentActionContext {
            requires_approval: true,
            human_approved: false,
        },
    )?;
    assert!(d_ctx.is_denied());
    assert!(d_ctx.require_approval);
    assert!(d_ctx
        .matched_forbids
        .contains(&BUILTIN_AGENT_APPROVAL_CONTEXT_ID.to_owned()));

    // Invalid action fails schema validation
    assert!(matches!(
        AgentPolicyEngine::new(
            r#"permit(principal, action == Agent::Action::"NonExistent", resource);"#
        ),
        Err(PolicyError::SchemaValidation(_))
    ));
    Ok(())
}

#[test]
fn agent_entities_attach_workspace_parent_and_malformed_denied_paths_fail_closed() -> TestResult {
    // Workspace-scoped hierarchy policy uses `principal in Agent::Workspace::"ws_1"` and
    // `resource in Agent::Workspace::"ws_1"`.
    let hierarchy_policy = r#"
permit(
    principal in Agent::Workspace::"ws_1",
    action == Agent::Action::"InvokeTool",
    resource in Agent::Workspace::"ws_1"
);
permit(
    principal in Agent::Workspace::"ws_1",
    action == Agent::Action::"ReadFile",
    resource == Agent::Workspace::"ws_1"
);
"#;
    let engine = AgentPolicyEngine::new(hierarchy_policy)?;
    let agent = AgentPrincipal::new("agent_h", "tenant_a", "ws_1")?;
    let tool = AgentTool::new("tool_h", "tenant_a", "ws_1", "search")?;
    assert!(engine
        .authorize_invoke_tool(&agent, &tool, AgentActionContext::default())?
        .is_allowed());

    // Malformed denied_paths entry (traversal `..` or NUL) MUST fail closed for all paths!
    let ws_bad_traversal =
        AgentWorkspace::new("ws_1", "tenant_a")?.with_denied_paths(["/etc/../shadow"]);
    assert!(ws_bad_traversal.is_path_denied("/app/safe.txt"));
    let denied_dec = engine.authorize_file_access(
        &agent,
        &ws_bad_traversal,
        false,
        "/app/safe.txt",
        AgentActionContext::default(),
    )?;
    assert!(denied_dec.is_denied_by_builtin());

    let ws_bad_nul = AgentWorkspace::new("ws_1", "tenant_a")?.with_denied_paths(["/etc/\0passwd"]);
    assert!(ws_bad_nul.is_path_denied("/app/safe.txt"));
    Ok(())
}
