// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Typed entities for the `Agent` domain pack.

use crate::engine::EntitySpec;
use crate::error::{validate_non_empty, PolicyError};
use crate::limits::AttrValue;

/// Typed `Agent::Agent` principal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPrincipal {
    pub id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub delegation_depth: i64,
    pub max_delegation_depth: i64,
    pub allowed_tools: Vec<String>,
    pub shell_enabled: bool,
    pub network_enabled: bool,
}

impl AgentPrincipal {
    /// Creates a fail-closed `Agent::Agent` (shell disabled, network disabled, max depth 0).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is empty/control-char.
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        workspace_id: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let tenant_id = tenant_id.into();
        let workspace_id = workspace_id.into();
        validate_non_empty("agent.id", &id)?;
        validate_non_empty("agent.tenant_id", &tenant_id)?;
        validate_non_empty("agent.workspace_id", &workspace_id)?;
        Ok(Self {
            id,
            tenant_id,
            workspace_id,
            delegation_depth: 0,
            max_delegation_depth: 0,
            allowed_tools: Vec::new(),
            shell_enabled: false,
            network_enabled: false,
        })
    }

    #[must_use]
    pub const fn with_delegation(mut self, depth: i64, max_depth: i64) -> Self {
        self.delegation_depth = depth;
        self.max_delegation_depth = max_depth;
        self
    }

    #[must_use]
    pub fn with_allowed_tools<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tools = tools.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub const fn with_shell_enabled(mut self, enabled: bool) -> Self {
        self.shell_enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_network_enabled(mut self, enabled: bool) -> Self {
        self.network_enabled = enabled;
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Agent::Agent", &self.id)?
            .with_parent("Agent::Workspace", &self.workspace_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("tenant_id", self.tenant_id.clone())?
            .with_attr("workspace_id", self.workspace_id.clone())?
            .with_attr("delegation_depth", self.delegation_depth)?
            .with_attr("max_delegation_depth", self.max_delegation_depth)?
            .with_attr(
                "allowed_tools",
                AttrValue::string_set(self.allowed_tools.clone()),
            )?
            .with_attr("shell_enabled", self.shell_enabled)?
            .with_attr("network_enabled", self.network_enabled)
    }
}

/// Typed `Agent::Workspace` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentWorkspace {
    pub id: String,
    pub tenant_id: String,
    pub allowed_egress_hosts: Vec<String>,
    pub denied_paths: Vec<String>,
}

impl AgentWorkspace {
    /// Creates a new `Agent::Workspace` with empty egress allowlist (fail-closed) and no denied paths.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `tenant_id` is invalid.
    pub fn new(id: impl Into<String>, tenant_id: impl Into<String>) -> Result<Self, PolicyError> {
        let id = id.into();
        let tenant_id = tenant_id.into();
        validate_non_empty("workspace.id", &id)?;
        validate_non_empty("workspace.tenant_id", &tenant_id)?;
        Ok(Self {
            id,
            tenant_id,
            allowed_egress_hosts: Vec::new(),
            denied_paths: Vec::new(),
        })
    }

    #[must_use]
    pub fn with_allowed_egress_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_egress_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_denied_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.denied_paths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Deterministically checks if `candidate_path` traverses (`..`), contains NUL, or matches
    /// any configured denied path exact/prefix entry after lexical normalization (collapsing
    /// backslashes, duplicate slashes, and `.` segments).
    #[must_use]
    pub fn is_path_denied(&self, candidate_path: &str) -> bool {
        let Some(normalized) = normalize_lexical_path(candidate_path) else {
            return true;
        };
        for denied in &self.denied_paths {
            let Some(d_norm) = normalize_lexical_path(denied) else {
                // Fail closed if any configured deny rule is malformed (e.g. contains `..` or NUL).
                return true;
            };
            if d_norm == "/" {
                if normalized.starts_with('/') {
                    return true;
                }
                continue;
            }
            if normalized == d_norm
                || (!d_norm.is_empty()
                    && normalized.starts_with(&d_norm)
                    && normalized.as_bytes().get(d_norm.len()) == Some(&b'/'))
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Agent::Workspace", &self.id)?
            .with_attr("id", self.id.clone())?
            .with_attr("tenant_id", self.tenant_id.clone())?
            .with_attr("workspace_id", self.id.clone())?
            .with_attr(
                "allowed_egress_hosts",
                AttrValue::string_set(self.allowed_egress_hosts.clone()),
            )?
            .with_attr(
                "denied_paths",
                AttrValue::string_set(self.denied_paths.clone()),
            )
    }
}

/// Typed `Agent::Tool` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentTool {
    pub id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub name: String,
    pub requires_approval: bool,
}

impl AgentTool {
    /// Creates a new `Agent::Tool`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is invalid.
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        workspace_id: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let tenant_id = tenant_id.into();
        let workspace_id = workspace_id.into();
        let name = name.into();
        validate_non_empty("tool.id", &id)?;
        validate_non_empty("tool.tenant_id", &tenant_id)?;
        validate_non_empty("tool.workspace_id", &workspace_id)?;
        validate_non_empty("tool.name", &name)?;
        Ok(Self {
            id,
            tenant_id,
            workspace_id,
            name,
            requires_approval: false,
        })
    }

    #[must_use]
    pub const fn with_requires_approval(mut self, requires_approval: bool) -> Self {
        self.requires_approval = requires_approval;
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Agent::Tool", &self.id)?
            .with_parent("Agent::Workspace", &self.workspace_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("tenant_id", self.tenant_id.clone())?
            .with_attr("workspace_id", self.workspace_id.clone())?
            .with_attr("name", self.name.clone())?
            .with_attr("requires_approval", self.requires_approval)
    }
}

/// Typed `Agent::Session` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSession {
    pub id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub delegation_depth: i64,
    pub max_delegation_depth: i64,
}

impl AgentSession {
    /// Creates a new `Agent::Session`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is invalid.
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        workspace_id: impl Into<String>,
        delegation_depth: i64,
        max_delegation_depth: i64,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let tenant_id = tenant_id.into();
        let workspace_id = workspace_id.into();
        validate_non_empty("session.id", &id)?;
        validate_non_empty("session.tenant_id", &tenant_id)?;
        validate_non_empty("session.workspace_id", &workspace_id)?;
        Ok(Self {
            id,
            tenant_id,
            workspace_id,
            delegation_depth,
            max_delegation_depth,
        })
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Agent::Session", &self.id)?
            .with_parent("Agent::Workspace", &self.workspace_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("tenant_id", self.tenant_id.clone())?
            .with_attr("workspace_id", self.workspace_id.clone())?
            .with_attr("delegation_depth", self.delegation_depth)?
            .with_attr("max_delegation_depth", self.max_delegation_depth)
    }
}

/// Typed `Agent::Secret` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSecret {
    pub id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub name: String,
    pub denied: bool,
    pub requires_approval: bool,
}

impl AgentSecret {
    /// Creates a new `Agent::Secret` (default `denied = false`, `requires_approval = false`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is invalid.
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        workspace_id: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let tenant_id = tenant_id.into();
        let workspace_id = workspace_id.into();
        let name = name.into();
        validate_non_empty("secret.id", &id)?;
        validate_non_empty("secret.tenant_id", &tenant_id)?;
        validate_non_empty("secret.workspace_id", &workspace_id)?;
        validate_non_empty("secret.name", &name)?;
        Ok(Self {
            id,
            tenant_id,
            workspace_id,
            name,
            denied: false,
            requires_approval: false,
        })
    }

    #[must_use]
    pub const fn with_denied(mut self, denied: bool) -> Self {
        self.denied = denied;
        self
    }

    #[must_use]
    pub const fn with_requires_approval(mut self, requires_approval: bool) -> Self {
        self.requires_approval = requires_approval;
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Agent::Secret", &self.id)?
            .with_parent("Agent::Workspace", &self.workspace_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("tenant_id", self.tenant_id.clone())?
            .with_attr("workspace_id", self.workspace_id.clone())?
            .with_attr("name", self.name.clone())?
            .with_attr("denied", self.denied)?
            .with_attr("requires_approval", self.requires_approval)
    }
}

/// Optional human-approval / extra context flags for agent authorization checks.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgentActionContext {
    pub requires_approval: bool,
    pub human_approved: bool,
}

/// Lexically normalizes a slash/backslash path by collapsing repeated `/` and `.` segments.
/// Returns `None` if the path contains a NUL byte or any `..` traversal segment.
fn normalize_lexical_path(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return None;
    }
    let slash = raw.replace('\\', "/");
    let is_abs = slash.starts_with('/');
    let mut parts = Vec::new();
    for seg in slash.split('/') {
        if seg == ".." {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if is_abs {
        if parts.is_empty() {
            Some("/".to_owned())
        } else {
            Some(format!("/{}", parts.join("/")))
        }
    } else {
        Some(parts.join("/"))
    }
}
