// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Agent sandbox & tool authorization domain pack (`Agent::Agent`, `Agent::Tool`,
//! `Agent::Workspace`, `Agent::Session`, `Agent::Secret`) with non-overridable `forbid`s for
//! cross-tenant/cross-workspace isolation, denied paths/secrets, delegation depth bounds,
//! unauthorized egress, disabled shell execution, and `@require_approval` gates.

mod entities;

use std::collections::BTreeMap;

use crate::bundle::{BaselinePolicy, CompiledBundle, PolicyBundle};
use crate::decision::{PolicyDecision, ShadowDiff};
use crate::engine::{ActionSpec, EntitySpec, PolicyEngine, PolicyRequest};
use crate::error::PolicyError;
use crate::limits::{AttrValue, EvaluationLimits};

pub use entities::{
    AgentActionContext, AgentPrincipal, AgentSecret, AgentSession, AgentTool, AgentWorkspace,
};

/// Embedded Cedar schema for the `Agent` domain pack.
pub const AGENT_SCHEMA: &str = include_str!("../../../schemas/agent.cedarschema");

pub const BUILTIN_AGENT_CROSS_TENANT_ID: &str = "omni_policy_builtin_agent_cross_tenant";
pub const BUILTIN_AGENT_CROSS_WORKSPACE_ID: &str = "omni_policy_builtin_agent_cross_workspace";
pub const BUILTIN_AGENT_DENIED_PATH_ID: &str = "omni_policy_builtin_agent_denied_path";
pub const BUILTIN_AGENT_DENIED_SECRET_ID: &str = "omni_policy_builtin_agent_denied_secret";
pub const BUILTIN_AGENT_DELEGATION_DEPTH_ID: &str = "omni_policy_builtin_agent_delegation_depth";
pub const BUILTIN_AGENT_DELEGATE_HOP_ID: &str = "omni_policy_builtin_agent_delegate_hop";
pub const BUILTIN_AGENT_SESSION_DEPTH_ID: &str = "omni_policy_builtin_agent_session_depth";
pub const BUILTIN_AGENT_UNAUTHORIZED_EGRESS_ID: &str =
    "omni_policy_builtin_agent_unauthorized_egress";
pub const BUILTIN_AGENT_SHELL_DISABLED_ID: &str = "omni_policy_builtin_agent_shell_disabled";
pub const BUILTIN_AGENT_APPROVAL_TOOL_ID: &str = "omni_policy_builtin_agent_approval_tool";
pub const BUILTIN_AGENT_APPROVAL_SECRET_ID: &str = "omni_policy_builtin_agent_approval_secret";
pub const BUILTIN_AGENT_APPROVAL_CONTEXT_ID: &str = "omni_policy_builtin_agent_approval_context";

const BASELINE_FORBID_SPECS: &[(&str, &str)] = &[
    (
        BUILTIN_AGENT_CROSS_TENANT_ID,
        r#"
forbid(principal, action, resource)
unless {
    principal.tenant_id == resource.tenant_id
};
"#,
    ),
    (
        BUILTIN_AGENT_CROSS_WORKSPACE_ID,
        r#"
forbid(principal, action, resource)
unless {
    principal.workspace_id == resource.workspace_id
};
"#,
    ),
    (
        BUILTIN_AGENT_DENIED_PATH_ID,
        r#"
forbid(
    principal,
    action in [Agent::Action::"ReadFile", Agent::Action::"WriteFile"],
    resource is Agent::Workspace
)
when {
    resource.denied_paths.contains(context.path) ||
    (context has is_denied_path && context.is_denied_path)
};
"#,
    ),
    (
        BUILTIN_AGENT_DENIED_SECRET_ID,
        r#"
forbid(
    principal,
    action == Agent::Action::"AccessSecret",
    resource is Agent::Secret
)
when {
    resource.denied
};
"#,
    ),
    (
        BUILTIN_AGENT_DELEGATION_DEPTH_ID,
        r#"
forbid(principal is Agent::Agent, action, resource)
when {
    principal.delegation_depth > principal.max_delegation_depth ||
    principal.delegation_depth < 0 ||
    principal.max_delegation_depth < 0
};
"#,
    ),
    (
        BUILTIN_AGENT_DELEGATE_HOP_ID,
        r#"
forbid(
    principal is Agent::Agent,
    action == Agent::Action::"DelegateSubagent",
    resource
)
when {
    principal.delegation_depth >= principal.max_delegation_depth ||
    (context has next_delegation_depth && context.next_delegation_depth > principal.max_delegation_depth)
};
"#,
    ),
    (
        BUILTIN_AGENT_SESSION_DEPTH_ID,
        r#"
forbid(
    principal is Agent::Agent,
    action == Agent::Action::"DelegateSubagent",
    resource is Agent::Session
)
when {
    resource.delegation_depth >= resource.max_delegation_depth ||
    (context has next_delegation_depth && context.next_delegation_depth > resource.max_delegation_depth)
};
"#,
    ),
    (
        BUILTIN_AGENT_UNAUTHORIZED_EGRESS_ID,
        r#"
forbid(
    principal is Agent::Agent,
    action == Agent::Action::"NetworkEgress",
    resource is Agent::Workspace
)
unless {
    principal.network_enabled &&
    resource.allowed_egress_hosts.contains(context.destination_host) &&
    !(context has egress_authorized && !context.egress_authorized)
};
"#,
    ),
    (
        BUILTIN_AGENT_SHELL_DISABLED_ID,
        r#"
forbid(
    principal is Agent::Agent,
    action == Agent::Action::"ExecShell",
    resource
)
unless {
    principal.shell_enabled
};
"#,
    ),
    (
        BUILTIN_AGENT_APPROVAL_TOOL_ID,
        r#"
@require_approval("tool invocation requires human approval")
forbid(
    principal,
    action in [Agent::Action::"InvokeTool", Agent::Action::"ExecShell"],
    resource is Agent::Tool
)
when {
    resource.requires_approval
}
unless {
    context has human_approved && context.human_approved
};
"#,
    ),
    (
        BUILTIN_AGENT_APPROVAL_SECRET_ID,
        r#"
@require_approval("secret access requires human approval")
forbid(
    principal,
    action == Agent::Action::"AccessSecret",
    resource is Agent::Secret
)
when {
    resource.requires_approval
}
unless {
    context has human_approved && context.human_approved
};
"#,
    ),
    (
        BUILTIN_AGENT_APPROVAL_CONTEXT_ID,
        r#"
@require_approval("agent action requires human approval")
forbid(principal, action, resource)
when {
    context has requires_approval && context.requires_approval
}
unless {
    context has human_approved && context.human_approved
};
"#,
    ),
];

/// Returns the immutable baseline `forbid` policies for the `agent` domain pack.
///
/// # Errors
///
/// Unreachable for built-in policy constants.
pub fn baseline_forbids() -> Result<Vec<BaselinePolicy>, PolicyError> {
    BASELINE_FORBID_SPECS
        .iter()
        .map(|(id, src)| BaselinePolicy::new(*id, *src))
        .collect()
}

/// Agent authorization policy engine enforcing non-overridable sandbox/egress/delegation/secret
/// `forbid` invariants against [`AGENT_SCHEMA`].
#[derive(Debug)]
pub struct AgentPolicyEngine {
    engine: PolicyEngine,
}

impl AgentPolicyEngine {
    /// Compiles `custom_policies` against [`AGENT_SCHEMA`] and all immutable agent baseline `forbid`s.
    ///
    /// # Errors
    ///
    /// Fails closed on syntax, limit, reserved ID, or strict schema validation errors.
    pub fn new(custom_policies: &str) -> Result<Self, PolicyError> {
        Self::with_limits(custom_policies, EvaluationLimits::default())
    }

    /// Compiles `custom_policies` with custom [`EvaluationLimits`].
    ///
    /// # Errors
    ///
    /// Fails closed on syntax, limit, reserved ID, or strict schema validation errors.
    pub fn with_limits(
        custom_policies: &str,
        limits: EvaluationLimits,
    ) -> Result<Self, PolicyError> {
        let bundle = PolicyBundle::new(custom_policies)
            .with_baseline_policies(baseline_forbids()?)
            .with_schema(AGENT_SCHEMA)
            .with_limits(limits);
        Ok(Self {
            engine: PolicyEngine::new(bundle)?,
        })
    }

    #[must_use]
    pub const fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    /// Atomically reloads custom policies while preserving immutable baseline `forbid`s and schema.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or validation fails.
    pub fn reload_custom_policies(&self, custom_policies: &str) -> Result<String, PolicyError> {
        self.engine.reload_custom_policies(custom_policies)
    }

    /// Compiles a shadow policy bundle against the same baseline `forbid`s and schema.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or validation fails.
    pub fn compile_shadow(&self, shadow_policies: &str) -> Result<CompiledBundle, PolicyError> {
        self.engine.compile_shadow(shadow_policies)
    }

    /// Evaluates `Agent::Action::"InvokeTool"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_invoke_tool(
        &self,
        agent: &AgentPrincipal,
        tool: &AgentTool,
        ctx: AgentActionContext,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = build_agent_req(agent, "InvokeTool", tool.to_entity_spec()?, base_ctx(ctx))?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Agent::Action::"ExecShell"` against a workspace.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_exec_shell(
        &self,
        agent: &AgentPrincipal,
        workspace: &AgentWorkspace,
        command: Option<&str>,
        ctx: AgentActionContext,
    ) -> Result<PolicyDecision, PolicyError> {
        let mut map = base_ctx(ctx);
        if let Some(cmd) = command {
            map.insert("command".to_owned(), AttrValue::from(cmd));
        }
        let req = build_agent_req(agent, "ExecShell", workspace.to_entity_spec()?, map)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Agent::Action::"ReadFile"` or `Agent::Action::"WriteFile"` on a workspace.
    ///
    /// Automatically checks `workspace.is_path_denied(path)` (including `..` traversal) and passes
    /// `is_denied_path` into Cedar context so baseline `forbid`s enforce prefix and traversal blocks.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_file_access(
        &self,
        agent: &AgentPrincipal,
        workspace: &AgentWorkspace,
        write: bool,
        path: &str,
        ctx: AgentActionContext,
    ) -> Result<PolicyDecision, PolicyError> {
        let action = if write { "WriteFile" } else { "ReadFile" };
        let mut map = base_ctx(ctx);
        map.insert("path".to_owned(), AttrValue::from(path));
        map.insert(
            "is_denied_path".to_owned(),
            AttrValue::from(workspace.is_path_denied(path)),
        );
        let req = build_agent_req(agent, action, workspace.to_entity_spec()?, map)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Agent::Action::"NetworkEgress"` to `destination_host` from a workspace.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_network_egress(
        &self,
        agent: &AgentPrincipal,
        workspace: &AgentWorkspace,
        destination_host: &str,
        port: Option<i64>,
        ctx: AgentActionContext,
    ) -> Result<PolicyDecision, PolicyError> {
        let mut map = base_ctx(ctx);
        map.insert(
            "destination_host".to_owned(),
            AttrValue::from(destination_host),
        );
        if let Some(p) = port {
            map.insert("port".to_owned(), AttrValue::from(p));
        }
        let req = build_agent_req(agent, "NetworkEgress", workspace.to_entity_spec()?, map)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Agent::Action::"DelegateSubagent"` on a session.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_delegate_subagent(
        &self,
        agent: &AgentPrincipal,
        session: &AgentSession,
        next_delegation_depth: i64,
        ctx: AgentActionContext,
    ) -> Result<PolicyDecision, PolicyError> {
        let mut map = base_ctx(ctx);
        map.insert(
            "next_delegation_depth".to_owned(),
            AttrValue::from(next_delegation_depth),
        );
        let req = build_agent_req(agent, "DelegateSubagent", session.to_entity_spec()?, map)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Agent::Action::"AccessSecret"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_access_secret(
        &self,
        agent: &AgentPrincipal,
        secret: &AgentSecret,
        ctx: AgentActionContext,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = build_agent_req(
            agent,
            "AccessSecret",
            secret.to_entity_spec()?,
            base_ctx(ctx),
        )?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `InvokeTool` with a shadow bundle for dry-run diffing.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on setup or limit errors.
    pub fn evaluate_invoke_tool_with_shadow(
        &self,
        agent: &AgentPrincipal,
        tool: &AgentTool,
        ctx: AgentActionContext,
        shadow: &CompiledBundle,
    ) -> Result<ShadowDiff, PolicyError> {
        let req = build_agent_req(agent, "InvokeTool", tool.to_entity_spec()?, base_ctx(ctx))?;
        self.engine.evaluate_with_shadow(&req, shadow)
    }
}

fn base_ctx(ctx: AgentActionContext) -> BTreeMap<String, AttrValue> {
    let mut map = BTreeMap::new();
    map.insert(
        "requires_approval".to_owned(),
        AttrValue::from(ctx.requires_approval),
    );
    map.insert(
        "human_approved".to_owned(),
        AttrValue::from(ctx.human_approved),
    );
    map
}

fn build_agent_req(
    agent: &AgentPrincipal,
    action_name: &str,
    resource: EntitySpec,
    context: BTreeMap<String, AttrValue>,
) -> Result<PolicyRequest, PolicyError> {
    let mut req = PolicyRequest::new(
        agent.to_entity_spec()?,
        ActionSpec::with_type("Agent::Action", action_name)?,
        resource,
    );
    for (k, v) in context {
        req = req.with_context(k, v)?;
    }
    Ok(req)
}
