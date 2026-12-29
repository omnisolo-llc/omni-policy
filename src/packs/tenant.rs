// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Multi-tenant authorization domain pack (`Tenant::Principal`, `Tenant::Resource`, `Tenant::App`,
//! `Tenant::Org`) with non-overridable cross-app (`app_id`) and cross-org (`org_id`) `forbid`s.

use std::collections::BTreeMap;

use crate::bundle::{BaselinePolicy, CompiledBundle, PolicyBundle};
use crate::decision::{PolicyDecision, ShadowDiff};
use crate::engine::{ActionSpec, EntitySpec, PolicyEngine, PolicyRequest};
use crate::error::{validate_entity_type_name, validate_non_empty, PolicyError};
use crate::limits::{AttrValue, EvaluationLimits};

/// Embedded Cedar schema for the `Tenant` domain pack.
pub const TENANT_SCHEMA: &str = include_str!("../../schemas/tenant.cedarschema");

/// Baseline policy ID enforcing `principal.app_id == resource.app_id`.
pub const BUILTIN_TENANT_CROSS_APP_ID: &str = "omni_policy_builtin_tenant_cross_app";

/// Baseline policy ID enforcing `principal.org_id == resource.org_id` on org-scoped resources.
pub const BUILTIN_TENANT_CROSS_ORG_ID: &str = "omni_policy_builtin_tenant_cross_org";

const BUILTIN_TENANT_CROSS_APP_SRC: &str = r#"
forbid(principal, action, resource)
unless {
    principal has app_id &&
    resource has app_id &&
    principal.app_id == resource.app_id
};
"#;

const BUILTIN_TENANT_CROSS_ORG_SRC: &str = r#"
forbid(principal, action, resource)
when {
    resource has org_id
}
unless {
    principal has org_id &&
    principal.org_id == resource.org_id
};
"#;

const RESERVED_ATTR_KEYS: &[&str] = &[
    "app_id",
    "org_id",
    "id",
    "owner_id",
    "roles",
    "scopes",
    "resource_type",
];

/// Configuration for [`TenantPolicyEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TenantPolicyConfig {
    /// Enforces `principal.org_id == resource.org_id` whenever a resource carries `org_id`.
    /// Cross-app isolation is ALWAYS enforced regardless of this flag.
    pub enforce_org_isolation: bool,
    /// Forces `Deny` if Cedar reports any runtime evaluation error (default: `true`).
    pub fail_closed_on_eval_errors: bool,
    /// Bounded DoS limits enforced at compile and evaluation time.
    pub limits: EvaluationLimits,
}

impl Default for TenantPolicyConfig {
    fn default() -> Self {
        Self {
            enforce_org_isolation: true,
            fail_closed_on_eval_errors: true,
            limits: EvaluationLimits::default(),
        }
    }
}

/// Returns the immutable baseline `forbid` policies for the `tenant` pack.
///
/// # Errors
///
/// Returns [`PolicyError`] only if internal constants were malformed (unreachable).
pub fn baseline_forbids(enforce_org_isolation: bool) -> Result<Vec<BaselinePolicy>, PolicyError> {
    let mut forbids = vec![BaselinePolicy::new(
        BUILTIN_TENANT_CROSS_APP_ID,
        BUILTIN_TENANT_CROSS_APP_SRC,
    )?];
    if enforce_org_isolation {
        forbids.push(BaselinePolicy::new(
            BUILTIN_TENANT_CROSS_ORG_ID,
            BUILTIN_TENANT_CROSS_ORG_SRC,
        )?);
    }
    Ok(forbids)
}

/// Typed tenant-scoped principal (defaults to `Tenant::Principal`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantPrincipal {
    entity_type: String,
    role_type: String,
    app_type: String,
    org_type: String,
    id: String,
    app_id: String,
    org_id: Option<String>,
    roles: Vec<String>,
    scopes: Vec<String>,
    attrs: BTreeMap<String, AttrValue>,
}

impl TenantPrincipal {
    /// Creates a `Tenant::Principal` scoped to `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `app_id` is empty or has control chars.
    pub fn new(id: impl Into<String>, app_id: impl Into<String>) -> Result<Self, PolicyError> {
        Self::with_entity_type("Tenant::Principal", id, app_id)
    }

    /// Creates a principal using a custom Cedar entity type (for custom-schema callers).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is invalid.
    pub fn with_entity_type(
        entity_type: impl Into<String>,
        id: impl Into<String>,
        app_id: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let entity_type = entity_type.into();
        let id = id.into();
        let app_id = app_id.into();
        validate_entity_type_name("tenant.principal.entity_type", &entity_type)?;
        validate_non_empty("tenant.principal.id", &id)?;
        validate_non_empty("tenant.principal.app_id", &app_id)?;
        let (role_type, app_type, org_type) = if entity_type.starts_with("Tenant::") {
            (
                "Tenant::Role".to_owned(),
                "Tenant::App".to_owned(),
                "Tenant::Org".to_owned(),
            )
        } else {
            ("Role".to_owned(), "App".to_owned(), "Org".to_owned())
        };
        Ok(Self {
            entity_type,
            role_type,
            app_type,
            org_type,
            id,
            app_id,
            org_id: None,
            roles: Vec::new(),
            scopes: Vec::new(),
            attrs: BTreeMap::new(),
        })
    }

    /// Scopes this principal to an organization within `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `org_id` is invalid.
    pub fn with_org_id(mut self, org_id: impl Into<String>) -> Result<Self, PolicyError> {
        let org_id = org_id.into();
        validate_non_empty("tenant.principal.org_id", &org_id)?;
        self.org_id = Some(org_id);
        Ok(self)
    }

    /// Attaches a role (both as a parent `Role` entity and in `principal.roles`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `role` is invalid.
    pub fn with_role(mut self, role: impl Into<String>) -> Result<Self, PolicyError> {
        let role = role.into();
        validate_non_empty("tenant.principal.role", &role)?;
        self.roles.push(role);
        Ok(self)
    }

    /// Attaches a permission scope (exposed in `principal.scopes`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `scope` is invalid.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Result<Self, PolicyError> {
        let scope = scope.into();
        validate_non_empty("tenant.principal.scope", &scope)?;
        self.scopes.push(scope);
        Ok(self)
    }

    /// Attaches a custom non-reserved attribute onto the principal.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ReservedAttribute`] or [`PolicyError::InvalidIdentifier`].
    pub fn with_attr(
        mut self,
        key: impl Into<String>,
        value: impl Into<AttrValue>,
    ) -> Result<Self, PolicyError> {
        let key = key.into();
        validate_custom_attr_key(&key)?;
        self.attrs.insert(key, value.into());
        Ok(self)
    }

    /// Returns this principal's `app_id`.
    #[must_use]
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Returns this principal's optional `org_id`.
    #[must_use]
    pub fn org_id(&self) -> Option<&str> {
        self.org_id.as_deref()
    }
}

/// Typed tenant-scoped resource (defaults to `Tenant::Resource`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantResource {
    entity_type: String,
    app_type: String,
    org_type: String,
    id: String,
    app_id: String,
    org_id: Option<String>,
    owner_id: Option<String>,
    resource_type: Option<String>,
    attrs: BTreeMap<String, AttrValue>,
}

impl TenantResource {
    /// Creates a `Tenant::Resource` scoped to `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `app_id` is invalid.
    pub fn new(id: impl Into<String>, app_id: impl Into<String>) -> Result<Self, PolicyError> {
        Self::with_entity_type("Tenant::Resource", id, app_id)
    }

    /// Creates a resource using a custom Cedar entity type (for custom-schema callers).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is invalid.
    pub fn with_entity_type(
        entity_type: impl Into<String>,
        id: impl Into<String>,
        app_id: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let entity_type = entity_type.into();
        let id = id.into();
        let app_id = app_id.into();
        validate_entity_type_name("tenant.resource.entity_type", &entity_type)?;
        validate_non_empty("tenant.resource.id", &id)?;
        validate_non_empty("tenant.resource.app_id", &app_id)?;
        let (app_type, org_type) = if entity_type.starts_with("Tenant::") {
            ("Tenant::App".to_owned(), "Tenant::Org".to_owned())
        } else {
            ("App".to_owned(), "Org".to_owned())
        };
        Ok(Self {
            entity_type,
            app_type,
            org_type,
            id,
            app_id,
            org_id: None,
            owner_id: None,
            resource_type: None,
            attrs: BTreeMap::new(),
        })
    }

    /// Scopes this resource to an organization within `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `org_id` is invalid.
    pub fn with_org_id(mut self, org_id: impl Into<String>) -> Result<Self, PolicyError> {
        let org_id = org_id.into();
        validate_non_empty("tenant.resource.org_id", &org_id)?;
        self.org_id = Some(org_id);
        Ok(self)
    }

    /// Sets `resource.owner_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `owner_id` is invalid.
    pub fn with_owner_id(mut self, owner_id: impl Into<String>) -> Result<Self, PolicyError> {
        let owner_id = owner_id.into();
        validate_non_empty("tenant.resource.owner_id", &owner_id)?;
        self.owner_id = Some(owner_id);
        Ok(self)
    }

    /// Sets `resource.resource_type` (e.g. `"Document"`, `"Workspace"`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `resource_type` is invalid.
    pub fn with_resource_type(
        mut self,
        resource_type: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let resource_type = resource_type.into();
        validate_non_empty("tenant.resource.resource_type", &resource_type)?;
        self.resource_type = Some(resource_type);
        Ok(self)
    }

    /// Attaches a custom non-reserved attribute onto the resource.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ReservedAttribute`] or [`PolicyError::InvalidIdentifier`].
    pub fn with_attr(
        mut self,
        key: impl Into<String>,
        value: impl Into<AttrValue>,
    ) -> Result<Self, PolicyError> {
        let key = key.into();
        validate_custom_attr_key(&key)?;
        self.attrs.insert(key, value.into());
        Ok(self)
    }

    /// Returns this resource's `app_id`.
    #[must_use]
    pub fn app_id(&self) -> &str {
        &self.app_id
    }
}

/// Built-in actions for the `Tenant` schema pack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TenantAction {
    Read,
    Write,
    Delete,
    Admin,
}

impl TenantAction {
    /// Returns the Cedar action name within `Tenant::Action`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "Read",
            Self::Write => "Write",
            Self::Delete => "Delete",
            Self::Admin => "Admin",
        }
    }

    /// Converts to a namespaced [`ActionSpec`].
    ///
    /// # Errors
    ///
    /// Unreachable for built-in enum variants.
    pub fn to_action_spec(self) -> Result<ActionSpec, PolicyError> {
        ActionSpec::with_type("Tenant::Action", self.as_str())
    }
}

/// Multi-tenant Cedar policy engine built on [`PolicyEngine`] with non-overridable cross-app and
/// cross-org `forbid` invariants.
#[derive(Debug)]
pub struct TenantPolicyEngine {
    engine: PolicyEngine,
    config: TenantPolicyConfig,
    uses_builtin_schema: bool,
}

impl TenantPolicyEngine {
    /// Compiles `custom_policies` against the embedded [`TENANT_SCHEMA`] and baseline `forbid`s.
    ///
    /// # Errors
    ///
    /// Fails closed on syntax, reserved ID, limit, or strict schema validation errors.
    pub fn new(custom_policies: &str, config: TenantPolicyConfig) -> Result<Self, PolicyError> {
        let bundle = PolicyBundle::new(custom_policies)
            .with_baseline_policies(baseline_forbids(config.enforce_org_isolation)?)
            .with_schema(TENANT_SCHEMA)
            .with_limits(config.limits)
            .with_fail_closed_on_eval_errors(config.fail_closed_on_eval_errors);
        Ok(Self {
            engine: PolicyEngine::new(bundle)?,
            config,
            uses_builtin_schema: true,
        })
    }

    /// Compiles `custom_policies` with a caller-supplied Cedar schema while still pinning the
    /// non-overridable cross-app and cross-org baseline `forbid` invariants.
    ///
    /// # Errors
    ///
    /// Fails closed on syntax, reserved ID, limit, schema parse, or strict validation errors.
    pub fn with_custom_schema(
        custom_policies: &str,
        schema_src: &str,
        config: TenantPolicyConfig,
    ) -> Result<Self, PolicyError> {
        let bundle = PolicyBundle::new(custom_policies)
            .with_baseline_policies(baseline_forbids(config.enforce_org_isolation)?)
            .with_schema(schema_src)
            .with_limits(config.limits)
            .with_fail_closed_on_eval_errors(config.fail_closed_on_eval_errors);
        Ok(Self {
            engine: PolicyEngine::new(bundle)?,
            config,
            uses_builtin_schema: false,
        })
    }

    /// Compiles `custom_policies` without schema validation while still pinning the non-overridable
    /// cross-app and cross-org baseline `forbid` invariants.
    ///
    /// # Errors
    ///
    /// Fails closed on syntax, reserved ID, or limit errors.
    pub fn untyped(custom_policies: &str, config: TenantPolicyConfig) -> Result<Self, PolicyError> {
        let bundle = PolicyBundle::new(custom_policies)
            .with_baseline_policies(baseline_forbids(config.enforce_org_isolation)?)
            .with_limits(config.limits)
            .with_fail_closed_on_eval_errors(config.fail_closed_on_eval_errors);
        Ok(Self {
            engine: PolicyEngine::new(bundle)?,
            config,
            uses_builtin_schema: false,
        })
    }

    /// Returns the underlying [`PolicyEngine`].
    #[must_use]
    pub const fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    /// Returns the active [`TenantPolicyConfig`].
    #[must_use]
    pub const fn config(&self) -> TenantPolicyConfig {
        self.config
    }

    /// Hot-reloads custom policies while preserving immutable tenant baseline `forbid`s and schema.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or validation fails (leaving active bundle intact).
    pub fn reload_custom_policies(&self, custom_policies: &str) -> Result<String, PolicyError> {
        self.engine.reload_custom_policies(custom_policies)
    }

    /// Compiles a shadow custom policy set against the same immutable baseline `forbid`s and schema.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or validation fails.
    pub fn compile_shadow(
        &self,
        shadow_custom_policies: &str,
    ) -> Result<CompiledBundle, PolicyError> {
        self.engine.compile_shadow(shadow_custom_policies)
    }

    /// Evaluates a built-in [`TenantAction`] request.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize(
        &self,
        principal: &TenantPrincipal,
        action: TenantAction,
        resource: &TenantResource,
        context: BTreeMap<String, AttrValue>,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = self.build_request(principal, action.to_action_spec()?, resource, context)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates a custom [`ActionSpec`] request (for custom-schema or untyped tenant engines).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_action(
        &self,
        principal: &TenantPrincipal,
        action: ActionSpec,
        resource: &TenantResource,
        context: BTreeMap<String, AttrValue>,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = self.build_request(principal, action, resource, context)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates a built-in [`TenantAction`] against both active and shadow bundles.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn evaluate_with_shadow(
        &self,
        principal: &TenantPrincipal,
        action: TenantAction,
        resource: &TenantResource,
        context: BTreeMap<String, AttrValue>,
        shadow: &CompiledBundle,
    ) -> Result<ShadowDiff, PolicyError> {
        let req = self.build_request(principal, action.to_action_spec()?, resource, context)?;
        self.engine.evaluate_with_shadow(&req, shadow)
    }

    fn build_request(
        &self,
        principal: &TenantPrincipal,
        action: ActionSpec,
        resource: &TenantResource,
        context: BTreeMap<String, AttrValue>,
    ) -> Result<PolicyRequest, PolicyError> {
        let mut extra_entities = Vec::new();
        let mut principal_spec = EntitySpec::new(&principal.entity_type, &principal.id)?
            .with_attr("id", principal.id.clone())?
            .with_attr("app_id", principal.app_id.clone())?
            .with_attr("roles", AttrValue::string_set(principal.roles.clone()))?
            .with_attr("scopes", AttrValue::string_set(principal.scopes.clone()))?;

        for role in &principal.roles {
            principal_spec = principal_spec.with_parent(&principal.role_type, role)?;
            extra_entities.push(EntitySpec::new(&principal.role_type, role)?);
        }

        if self.uses_builtin_schema {
            let p_app = EntitySpec::new(&principal.app_type, &principal.app_id)?
                .with_attr("id", principal.app_id.clone())?;
            principal_spec = principal_spec.with_parent(&principal.app_type, &principal.app_id)?;
            extra_entities.push(p_app);
        }

        if let Some(ref org_id) = principal.org_id {
            principal_spec = principal_spec.with_attr("org_id", org_id.clone())?;
            if self.uses_builtin_schema {
                let scoped_org_uid = scoped_org_uid(&principal.app_id, org_id);
                let p_org = EntitySpec::new(&principal.org_type, &scoped_org_uid)?
                    .with_attr("id", org_id.clone())?
                    .with_attr("app_id", principal.app_id.clone())?
                    .with_parent(&principal.app_type, &principal.app_id)?;
                principal_spec =
                    principal_spec.with_parent(&principal.org_type, &scoped_org_uid)?;
                extra_entities.push(p_org);
            }
        }
        for (k, v) in &principal.attrs {
            principal_spec = principal_spec.with_attr(k, v.clone())?;
        }

        let mut resource_spec = EntitySpec::new(&resource.entity_type, &resource.id)?
            .with_attr("id", resource.id.clone())?
            .with_attr("app_id", resource.app_id.clone())?;

        if self.uses_builtin_schema {
            let r_app = EntitySpec::new(&resource.app_type, &resource.app_id)?
                .with_attr("id", resource.app_id.clone())?;
            resource_spec = resource_spec.with_parent(&resource.app_type, &resource.app_id)?;
            extra_entities.push(r_app);
        }

        if let Some(ref org_id) = resource.org_id {
            resource_spec = resource_spec.with_attr("org_id", org_id.clone())?;
            if self.uses_builtin_schema {
                let scoped_org_uid = scoped_org_uid(&resource.app_id, org_id);
                let r_org = EntitySpec::new(&resource.org_type, &scoped_org_uid)?
                    .with_attr("id", org_id.clone())?
                    .with_attr("app_id", resource.app_id.clone())?
                    .with_parent(&resource.app_type, &resource.app_id)?;
                resource_spec = resource_spec.with_parent(&resource.org_type, &scoped_org_uid)?;
                extra_entities.push(r_org);
            }
        }
        if let Some(ref owner_id) = resource.owner_id {
            resource_spec = resource_spec.with_attr("owner_id", owner_id.clone())?;
        }
        if let Some(ref rt) = resource.resource_type {
            resource_spec = resource_spec.with_attr("resource_type", rt.clone())?;
        }
        for (k, v) in &resource.attrs {
            resource_spec = resource_spec.with_attr(k, v.clone())?;
        }

        let mut req =
            PolicyRequest::new(principal_spec, action, resource_spec).with_entities(extra_entities);
        for (k, v) in context {
            req = req.with_context(k, v)?;
        }
        Ok(req)
    }
}

fn escape_uid_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '/' => out.push_str("%2F"),
            other => out.push(other),
        }
    }
    out
}

fn scoped_org_uid(app_id: &str, org_id: &str) -> String {
    format!(
        "{}/{}",
        escape_uid_component(app_id),
        escape_uid_component(org_id)
    )
}

fn validate_custom_attr_key(key: &str) -> Result<(), PolicyError> {
    validate_non_empty("tenant.attr.key", key)?;
    if RESERVED_ATTR_KEYS.contains(&key) {
        return Err(PolicyError::ReservedAttribute {
            key: key.to_owned(),
        });
    }
    Ok(())
}
