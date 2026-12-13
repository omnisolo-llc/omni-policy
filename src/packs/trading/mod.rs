// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Trading execution & risk authorization domain pack (`Trading::Account`, `Trading::Strategy`,
//! `Trading::Agent`, `Trading::Order`, `Trading::Broker`, `Trading::Symbol`) with non-overridable
//! baseline `forbid`s for live kill switch, paper-only fence, notional/quantity/position caps,
//! symbol allow/denylists, cross-account isolation, and `@require_approval` sign-off thresholds.

mod entities;

use crate::bundle::{BaselinePolicy, CompiledBundle, PolicyBundle};
use crate::decision::{PolicyDecision, ShadowDiff};
use crate::engine::{ActionSpec, PolicyEngine, PolicyRequest};
use crate::error::PolicyError;
use crate::limits::EvaluationLimits;

pub use entities::{
    TradingAccount, TradingAgent, TradingBroker, TradingOrder, TradingStrategy, TradingSymbol,
};

/// Embedded Cedar schema for the `Trading` domain pack.
pub const TRADING_SCHEMA: &str = include_str!("../../../schemas/trading.cedarschema");

pub const BUILTIN_TRADING_CROSS_ACCOUNT_ID: &str = "omni_policy_builtin_trading_cross_account";
pub const BUILTIN_TRADING_LIVE_KILL_SWITCH_ORDER_ID: &str =
    "omni_policy_builtin_trading_live_kill_switch_order";
pub const BUILTIN_TRADING_LIVE_KILL_SWITCH_ACCOUNT_ID: &str =
    "omni_policy_builtin_trading_live_kill_switch_account";
pub const BUILTIN_TRADING_LIVE_KILL_SWITCH_BROKER_ID: &str =
    "omni_policy_builtin_trading_live_kill_switch_broker";
pub const BUILTIN_TRADING_LIVE_KILL_SWITCH_STRATEGY_ID: &str =
    "omni_policy_builtin_trading_live_kill_switch_strategy";
pub const BUILTIN_TRADING_PAPER_ONLY_FENCE_ID: &str =
    "omni_policy_builtin_trading_paper_only_fence";
pub const BUILTIN_TRADING_NOTIONAL_CAP_ID: &str = "omni_policy_builtin_trading_notional_cap";
pub const BUILTIN_TRADING_QUANTITY_CAP_ID: &str = "omni_policy_builtin_trading_quantity_cap";
pub const BUILTIN_TRADING_POSITION_CAP_ID: &str = "omni_policy_builtin_trading_position_cap";
pub const BUILTIN_TRADING_SYMBOL_DENYLIST_ID: &str = "omni_policy_builtin_trading_symbol_denylist";
pub const BUILTIN_TRADING_SYMBOL_ALLOWLIST_ID: &str =
    "omni_policy_builtin_trading_symbol_allowlist";
pub const BUILTIN_TRADING_MODIFY_RISK_GUARD_ID: &str =
    "omni_policy_builtin_trading_modify_risk_guard";
pub const BUILTIN_TRADING_APPROVAL_NOTIONAL_ID: &str =
    "omni_policy_builtin_trading_approval_notional";
pub const BUILTIN_TRADING_APPROVAL_RISK_ID: &str = "omni_policy_builtin_trading_approval_risk";

const BASELINE_FORBID_SPECS: &[(&str, &str)] = &[
    (
        BUILTIN_TRADING_CROSS_ACCOUNT_ID,
        r#"
forbid(principal is Trading::Agent, action, resource)
unless {
    principal.account_id == resource.account_id
};
"#,
    ),
    (
        BUILTIN_TRADING_LIVE_KILL_SWITCH_ORDER_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action in [Trading::Action::"SubmitOrder", Trading::Action::"LiveExecution"],
    resource is Trading::Order
)
when {
    resource.is_live
}
unless {
    resource.account.live_execution_enabled &&
    resource.strategy.live_execution_enabled &&
    resource.broker.live_execution_enabled &&
    principal.live_allowed
};
"#,
    ),
    (
        BUILTIN_TRADING_LIVE_KILL_SWITCH_ACCOUNT_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"LiveExecution",
    resource is Trading::Account
)
unless {
    resource.live_execution_enabled && !resource.paper_only && principal.live_allowed
};
"#,
    ),
    (
        BUILTIN_TRADING_LIVE_KILL_SWITCH_BROKER_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"LiveExecution",
    resource is Trading::Broker
)
unless {
    resource.live_execution_enabled && principal.live_allowed
};
"#,
    ),
    (
        BUILTIN_TRADING_LIVE_KILL_SWITCH_STRATEGY_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"LiveExecution",
    resource is Trading::Strategy
)
unless {
    resource.live_execution_enabled && !resource.paper_only && principal.live_allowed
};
"#,
    ),
    (
        BUILTIN_TRADING_PAPER_ONLY_FENCE_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action in [Trading::Action::"SubmitOrder", Trading::Action::"LiveExecution"],
    resource is Trading::Order
)
when {
    resource.is_live && (resource.account.paper_only || resource.strategy.paper_only)
};
"#,
    ),
    (
        BUILTIN_TRADING_NOTIONAL_CAP_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"SubmitOrder",
    resource is Trading::Order
)
when {
    resource.notional_cents <= 0 ||
    resource.notional_cents > resource.account.max_order_notional_cents ||
    resource.notional_cents > resource.strategy.max_order_notional_cents
};
"#,
    ),
    (
        BUILTIN_TRADING_QUANTITY_CAP_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"SubmitOrder",
    resource is Trading::Order
)
when {
    resource.quantity <= 0 ||
    resource.quantity > resource.account.max_order_quantity ||
    resource.quantity > resource.strategy.max_order_quantity
};
"#,
    ),
    (
        BUILTIN_TRADING_POSITION_CAP_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"SubmitOrder",
    resource is Trading::Order
)
when {
    resource.account.max_position_quantity < 0 ||
    resource.projected_position > resource.account.max_position_quantity ||
    resource.projected_position < (0 - resource.account.max_position_quantity)
};
"#,
    ),
    (
        BUILTIN_TRADING_SYMBOL_DENYLIST_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"SubmitOrder",
    resource is Trading::Order
)
when {
    resource.symbol_entity.blocked ||
    resource.account.denied_symbols.contains(resource.symbol)
};
"#,
    ),
    (
        BUILTIN_TRADING_SYMBOL_ALLOWLIST_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"SubmitOrder",
    resource is Trading::Order
)
when {
    resource.account.has_allowlist
}
unless {
    resource.account.allowed_symbols.contains(resource.symbol)
};
"#,
    ),
    (
        BUILTIN_TRADING_MODIFY_RISK_GUARD_ID,
        r#"
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"ModifyRiskLimit",
    resource
)
unless {
    principal.can_modify_risk
};
"#,
    ),
    (
        BUILTIN_TRADING_APPROVAL_NOTIONAL_ID,
        r#"
@require_approval("order notional exceeds human sign-off threshold")
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"SubmitOrder",
    resource is Trading::Order
)
when {
    resource.notional_cents > resource.account.human_approval_notional_cents
}
unless {
    context has human_approved && context.human_approved
};
"#,
    ),
    (
        BUILTIN_TRADING_APPROVAL_RISK_ID,
        r#"
@require_approval("risk limit modification requires human approval")
forbid(
    principal is Trading::Agent,
    action == Trading::Action::"ModifyRiskLimit",
    resource
)
unless {
    context has human_approved && context.human_approved
};
"#,
    ),
];

/// Returns the immutable baseline `forbid` policies for the `trading` domain pack.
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

/// Trading authorization policy engine backed by [`PolicyEngine`] and [`TRADING_SCHEMA`].
#[derive(Debug)]
pub struct TradingPolicyEngine {
    engine: PolicyEngine,
}

impl TradingPolicyEngine {
    /// Compiles `custom_policies` against [`TRADING_SCHEMA`] and all immutable trading baseline `forbid`s.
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
            .with_schema(TRADING_SCHEMA)
            .with_limits(limits);
        Ok(Self {
            engine: PolicyEngine::new(bundle)?,
        })
    }

    #[must_use]
    pub const fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    /// Hot-reloads custom trading policies while preserving all immutable baseline `forbid`s.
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

    /// Evaluates `Trading::Action::"SubmitOrder"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_submit_order(
        &self,
        agent: &TradingAgent,
        order: &TradingOrder,
        account: &TradingAccount,
        strategy: &TradingStrategy,
        broker: &TradingBroker,
        symbol: &TradingSymbol,
        human_approved: bool,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = build_order_request(
            "SubmitOrder",
            agent,
            order,
            account,
            strategy,
            broker,
            symbol,
            human_approved,
        )?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Trading::Action::"CancelOrder"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_cancel_order(
        &self,
        agent: &TradingAgent,
        order: &TradingOrder,
        account: &TradingAccount,
        strategy: &TradingStrategy,
        broker: &TradingBroker,
        symbol: &TradingSymbol,
        human_approved: bool,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = build_order_request(
            "CancelOrder",
            agent,
            order,
            account,
            strategy,
            broker,
            symbol,
            human_approved,
        )?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Trading::Action::"ReadPositions"` on an account.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_read_positions(
        &self,
        agent: &TradingAgent,
        account: &TradingAccount,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = PolicyRequest::new(
            agent.to_entity_spec()?,
            ActionSpec::with_type("Trading::Action", "ReadPositions")?,
            account.to_entity_spec()?,
        );
        self.engine.evaluate(&req)
    }

    /// Evaluates `Trading::Action::"LiveExecution"` on an account.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_live_execution_account(
        &self,
        agent: &TradingAgent,
        account: &TradingAccount,
        human_approved: bool,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = PolicyRequest::new(
            agent.to_entity_spec()?,
            ActionSpec::with_type("Trading::Action", "LiveExecution")?,
            account.to_entity_spec()?,
        )
        .with_context("human_approved", human_approved)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `Trading::Action::"ModifyRiskLimit"` on an account.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    pub fn authorize_modify_risk_limit(
        &self,
        agent: &TradingAgent,
        account: &TradingAccount,
        human_approved: bool,
    ) -> Result<PolicyDecision, PolicyError> {
        let req = PolicyRequest::new(
            agent.to_entity_spec()?,
            ActionSpec::with_type("Trading::Action", "ModifyRiskLimit")?,
            account.to_entity_spec()?,
        )
        .with_context("human_approved", human_approved)?;
        self.engine.evaluate(&req)
    }

    /// Evaluates `SubmitOrder` with a shadow bundle for dry-run diffing.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on entity/request setup or limit errors.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_submit_order_with_shadow(
        &self,
        agent: &TradingAgent,
        order: &TradingOrder,
        account: &TradingAccount,
        strategy: &TradingStrategy,
        broker: &TradingBroker,
        symbol: &TradingSymbol,
        human_approved: bool,
        shadow: &CompiledBundle,
    ) -> Result<ShadowDiff, PolicyError> {
        let req = build_order_request(
            "SubmitOrder",
            agent,
            order,
            account,
            strategy,
            broker,
            symbol,
            human_approved,
        )?;
        self.engine.evaluate_with_shadow(&req, shadow)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_order_request(
    action_name: &str,
    agent: &TradingAgent,
    order: &TradingOrder,
    account: &TradingAccount,
    strategy: &TradingStrategy,
    broker: &TradingBroker,
    symbol: &TradingSymbol,
    human_approved: bool,
) -> Result<PolicyRequest, PolicyError> {
    PolicyRequest::new(
        agent.to_entity_spec()?,
        ActionSpec::with_type("Trading::Action", action_name)?,
        order.to_entity_spec()?,
    )
    .with_entity(account.to_entity_spec()?)
    .with_entity(strategy.to_entity_spec()?)
    .with_entity(broker.to_entity_spec()?)
    .with_entity(symbol.to_entity_spec()?)
    .with_context("human_approved", human_approved)
}
