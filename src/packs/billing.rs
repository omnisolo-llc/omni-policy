// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Billing & entitlement authorization domain pack (`Billing::Subject`, `Billing::App`,
//! `Billing::Product`, `Billing::QuotaPool`, `Billing::PromoCode`) with non-overridable
//! baseline `forbid`s for cross-app isolation, active `abuse_hold`, trial restrictions,
//! revoked entitlements, exhausted quotas, and inactive promos.

use crate::bundle::{BaselinePolicy, CompiledBundle, PolicyBundle};
use crate::decision::{PolicyDecision, ShadowDiff};
use crate::engine::{ActionSpec, EntitySpec, PolicyEngine, PolicyRequest};
use crate::error::{validate_non_empty, PolicyError};
use crate::limits::EvaluationLimits;

/// Embedded Cedar schema for the `Billing` domain pack.
pub const BILLING_SCHEMA: &str = include_str!("../../schemas/billing.cedarschema");

pub const BUILTIN_BILLING_CROSS_APP_ID: &str = "omni_policy_builtin_billing_cross_app";
pub const BUILTIN_BILLING_ABUSE_HOLD_ID: &str = "omni_policy_builtin_billing_abuse_hold";
pub const BUILTIN_BILLING_TRIAL_RESTRICTION_ID: &str =
    "omni_policy_builtin_billing_trial_restriction";
pub const BUILTIN_BILLING_REVOKED_SUBJECT_ID: &str = "omni_policy_builtin_billing_revoked_subject";
pub const BUILTIN_BILLING_REVOKED_PRODUCT_ID: &str = "omni_policy_builtin_billing_revoked_product";
pub const BUILTIN_BILLING_QUOTA_INSUFFICIENT_ID: &str =
    "omni_policy_builtin_billing_quota_insufficient";
pub const BUILTIN_BILLING_PROMO_INACTIVE_ID: &str = "omni_policy_builtin_billing_promo_inactive";

const BASELINE_FORBID_SPECS: &[(&str, &str)] = &[
    (
        BUILTIN_BILLING_CROSS_APP_ID,
        r#"
forbid(principal is Billing::Subject, action, resource)
unless {
    principal.app_id == resource.app_id
};
"#,
    ),
    (
        BUILTIN_BILLING_ABUSE_HOLD_ID,
        r#"
forbid(principal is Billing::Subject, action, resource)
when {
    principal.abuse_hold
};
"#,
    ),
    (
        BUILTIN_BILLING_TRIAL_RESTRICTION_ID,
        r#"
forbid(principal is Billing::Subject, action, resource)
when {
    principal.is_trial && !resource.allowed_during_trial
};
"#,
    ),
    (
        BUILTIN_BILLING_REVOKED_SUBJECT_ID,
        r#"
forbid(
    principal is Billing::Subject,
    action == Billing::Action::"AccessEntitlement",
    resource
)
when {
    principal.entitlement_revoked ||
    (context has entitlement_revoked && context.entitlement_revoked)
};
"#,
    ),
    (
        BUILTIN_BILLING_REVOKED_PRODUCT_ID,
        r#"
forbid(
    principal is Billing::Subject,
    action == Billing::Action::"AccessEntitlement",
    resource is Billing::Product
)
when {
    resource.entitlement_revoked
};
"#,
    ),
    (
        BUILTIN_BILLING_QUOTA_INSUFFICIENT_ID,
        r#"
forbid(
    principal is Billing::Subject,
    action == Billing::Action::"RedeemQuota",
    resource is Billing::QuotaPool
)
when {
    context.units <= 0 || resource.remaining_units < context.units
};
"#,
    ),
    (
        BUILTIN_BILLING_PROMO_INACTIVE_ID,
        r#"
forbid(
    principal is Billing::Subject,
    action == Billing::Action::"RedeemPromo",
    resource is Billing::PromoCode
)
when {
    !resource.active
};
"#,
    ),
];

/// Returns the immutable baseline `forbid` policies for the `billing` domain pack.
///
/// # Errors
///
/// Unreachable for built-in constants.
pub fn baseline_forbids() -> Result<Vec<BaselinePolicy>, PolicyError> {
    BASELINE_FORBID_SPECS
        .iter()
        .map(|(id, src)| BaselinePolicy::new(*id, *src))
        .collect()
}

/// Typed `Billing::Subject` principal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BillingSubject {
    pub id: String,
    pub app_id: String,
    pub abuse_hold: bool,
    pub is_trial: bool,
    pub entitlement_revoked: bool,
}

impl BillingSubject {
    /// Creates a `Billing::Subject` scoped to `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `app_id` is invalid.
    pub fn new(id: impl Into<String>, app_id: impl Into<String>) -> Result<Self, PolicyError> {
        let id = id.into();
        let app_id = app_id.into();
        validate_non_empty("billing.subject.id", &id)?;
        validate_non_empty("billing.subject.app_id", &app_id)?;
        Ok(Self {
            id,
            app_id,
            abuse_hold: false,
            is_trial: false,
            entitlement_revoked: false,
        })
    }

    #[must_use]
    pub const fn with_abuse_hold(mut self, abuse_hold: bool) -> Self {
        self.abuse_hold = abuse_hold;
        self
    }

    #[must_use]
    pub const fn with_trial(mut self, is_trial: bool) -> Self {
        self.is_trial = is_trial;
        self
    }

    #[must_use]
    pub const fn with_entitlement_revoked(mut self, revoked: bool) -> Self {
        self.entitlement_revoked = revoked;
        self
    }

    fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Billing::Subject", &self.id)?
            .with_parent("Billing::App", &self.app_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("app_id", self.app_id.clone())?
            .with_attr("abuse_hold", self.abuse_hold)?
            .with_attr("is_trial", self.is_trial)?
            .with_attr("entitlement_revoked", self.entitlement_revoked)
    }
}

/// Typed `Billing::Product` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BillingProduct {
    pub id: String,
    pub app_id: String,
    pub allowed_during_trial: bool,
    pub entitlement_revoked: bool,
}

impl BillingProduct {
    /// Creates a `Billing::Product` scoped to `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `app_id` is invalid.
    pub fn new(id: impl Into<String>, app_id: impl Into<String>) -> Result<Self, PolicyError> {
        let id = id.into();
        let app_id = app_id.into();
        validate_non_empty("billing.product.id", &id)?;
        validate_non_empty("billing.product.app_id", &app_id)?;
        Ok(Self {
            id,
            app_id,
            allowed_during_trial: false,
            entitlement_revoked: false,
        })
    }

    #[must_use]
    pub const fn with_allowed_during_trial(mut self, allowed: bool) -> Self {
        self.allowed_during_trial = allowed;
        self
    }

    #[must_use]
    pub const fn with_entitlement_revoked(mut self, revoked: bool) -> Self {
        self.entitlement_revoked = revoked;
        self
    }

    fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Billing::Product", &self.id)?
            .with_parent("Billing::App", &self.app_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("app_id", self.app_id.clone())?
            .with_attr("allowed_during_trial", self.allowed_during_trial)?
            .with_attr("entitlement_revoked", self.entitlement_revoked)
    }
}

/// Typed `Billing::QuotaPool` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BillingQuotaPool {
    pub id: String,
    pub app_id: String,
    pub allowed_during_trial: bool,
    pub remaining_units: i64,
}

impl BillingQuotaPool {
    /// Creates a `Billing::QuotaPool` scoped to `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `app_id` is invalid.
    pub fn new(
        id: impl Into<String>,
        app_id: impl Into<String>,
        remaining_units: i64,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let app_id = app_id.into();
        validate_non_empty("billing.quota_pool.id", &id)?;
        validate_non_empty("billing.quota_pool.app_id", &app_id)?;
        Ok(Self {
            id,
            app_id,
            allowed_during_trial: false,
            remaining_units,
        })
    }

    #[must_use]
    pub const fn with_allowed_during_trial(mut self, allowed: bool) -> Self {
        self.allowed_during_trial = allowed;
        self
    }

    fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Billing::QuotaPool", &self.id)?
            .with_parent("Billing::App", &self.app_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("app_id", self.app_id.clone())?
            .with_attr("allowed_during_trial", self.allowed_during_trial)?
            .with_attr("remaining_units", self.remaining_units)
    }
}

/// Typed `Billing::PromoCode` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BillingPromoCode {
    pub id: String,
    pub app_id: String,
    pub allowed_during_trial: bool,
    pub active: bool,
}

impl BillingPromoCode {
    /// Creates a `Billing::PromoCode` scoped to `app_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `app_id` is invalid.
    pub fn new(
        id: impl Into<String>,
        app_id: impl Into<String>,
        active: bool,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let app_id = app_id.into();
        validate_non_empty("billing.promo_code.id", &id)?;
        validate_non_empty("billing.promo_code.app_id", &app_id)?;
        Ok(Self {
            id,
            app_id,
            allowed_during_trial: false,
            active,
        })
    }

    #[must_use]
    pub const fn with_allowed_during_trial(mut self, allowed: bool) -> Self {
        self.allowed_during_trial = allowed;
        self
    }

    fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Billing::PromoCode", &self.id)?
            .with_parent("Billing::App", &self.app_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("app_id", self.app_id.clone())?
            .with_attr("allowed_during_trial", self.allowed_during_trial)?
            .with_attr("active", self.active)
    }
}

/// Billing & entitlement authorization engine backed by [`PolicyEngine`] and [`BILLING_SCHEMA`].
#[derive(Debug)]
pub struct BillingPolicyEngine {
    engine: PolicyEngine,
}

impl BillingPolicyEngine {
    /// Compiles `custom_policies` against [`BILLING_SCHEMA`] and all immutable billing baseline `forbid`s.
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
            .with_schema(BILLING_SCHEMA)
            .with_limits(limits);
        Ok(Self {
            engine: PolicyEngine::new(bundle)?,
        })
    }

    #[must_use]
    pub const fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    /// Hot-reloads custom billing policies while preserving immutable baseline `forbid`s.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or schema validation fails.
    pub fn reload_custom_policies(&self, custom_policies: &str) -> Result<String, PolicyError> {
        self.engine.reload_custom_policies(custom_policies)
    }

    /// Compiles a shadow bundle for dry-run diffing.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or schema validation fails.
    pub fn compile_shadow(&self, shadow_policies: &str) -> Result<CompiledBundle, PolicyError> {
        self.engine.compile_shadow(shadow_policies)
    }

    /// Evaluates `Billing::Action::"Purchase"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on setup or limit errors.
    pub fn authorize_purchase(
        &self,
        subject: &BillingSubject,
        product: &BillingProduct,
        quantity: Option<i64>,
    ) -> Result<PolicyDecision, PolicyError> {
        let mut req = build_billing_req(
            subject,
            "Purchase",
            product.to_entity_spec()?,
            &product.app_id,
        )?;
        if let Some(qty) = quantity {
            req = req.with_context("quantity", qty)?;
        }
        self.engine.evaluate(&req)
    }

    /// Evaluates `Billing::Action::"RedeemQuota"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on setup or limit errors.
    pub fn authorize_redeem_quota(
        &self,
        subject: &BillingSubject,
        pool: &BillingQuotaPool,
        units: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = build_billing_req(subject, "RedeemQuota", pool.to_entity_spec()?, &pool.app_id)?
            .with_context("units", units)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Billing::Action::"RedeemPromo"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on setup or limit errors.
    pub fn authorize_redeem_promo(
        &self,
        subject: &BillingSubject,
        promo: &BillingPromoCode,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = build_billing_req(
            subject,
            "RedeemPromo",
            promo.to_entity_spec()?,
            &promo.app_id,
        )?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Billing::Action::"RequestRefund"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on setup or limit errors.
    pub fn authorize_request_refund(
        &self,
        subject: &BillingSubject,
        product: &BillingProduct,
        order_id: Option<&str>,
    ) -> Result<PolicyDecision, PolicyError> {
        let mut req = build_billing_req(
            subject,
            "RequestRefund",
            product.to_entity_spec()?,
            &product.app_id,
        )?;
        if let Some(oid) = order_id {
            req = req.with_context("order_id", oid)?;
        }
        self.engine.evaluate(&req)
    }

    /// Evaluates `Billing::Action::"AccessEntitlement"` on a product.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on setup or limit errors.
    pub fn authorize_access_entitlement(
        &self,
        subject: &BillingSubject,
        product: &BillingProduct,
        entitlement_revoked_override: bool,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = build_billing_req(
            subject,
            "AccessEntitlement",
            product.to_entity_spec()?,
            &product.app_id,
        )?
        .with_context("entitlement_revoked", entitlement_revoked_override)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Purchase` with a shadow bundle for dry-run diffing.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on setup or limit errors.
    pub fn evaluate_purchase_with_shadow(
        &self,
        subject: &BillingSubject,
        product: &BillingProduct,
        shadow: &CompiledBundle,
    ) -> Result<ShadowDiff, PolicyError> {
        let req = build_billing_req(
            subject,
            "Purchase",
            product.to_entity_spec()?,
            &product.app_id,
        )?;
        self.engine.evaluate_with_shadow(&req, shadow)
    }
}

fn app_entity(app_id: &str) -> Result<EntitySpec, PolicyError> {
    EntitySpec::new("Billing::App", app_id)?
        .with_attr("id", app_id)?
        .with_attr("app_id", app_id)
}

fn build_billing_req(
    subject: &BillingSubject,
    action_name: &str,
    resource: EntitySpec,
    resource_app_id: &str,
) -> Result<PolicyRequest, PolicyError> {
    Ok(PolicyRequest::new(
        subject.to_entity_spec()?,
        ActionSpec::with_type("Billing::Action", action_name)?,
        resource,
    )
    .with_entity(app_entity(&subject.app_id)?)
    .with_entity(app_entity(resource_app_id)?))
}
