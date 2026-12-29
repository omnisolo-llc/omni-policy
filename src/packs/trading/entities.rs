// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Typed entities for the `Trading` domain pack.

use crate::engine::EntitySpec;
use crate::error::{validate_non_empty, PolicyError};
use crate::limits::AttrValue;

/// Typed `Trading::Account` entity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradingAccount {
    pub id: String,
    pub tenant_id: String,
    pub is_live: bool,
    pub live_execution_enabled: bool,
    pub paper_only: bool,
    pub max_order_notional_cents: i64,
    pub max_order_quantity: i64,
    pub max_position_quantity: i64,
    pub human_approval_notional_cents: i64,
    pub has_allowlist: bool,
    pub allowed_symbols: Vec<String>,
    pub denied_symbols: Vec<String>,
}

impl TradingAccount {
    /// Creates a fail-closed paper-only `Trading::Account` with live execution disabled and zero caps.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `tenant_id` is invalid.
    pub fn new(id: impl Into<String>, tenant_id: impl Into<String>) -> Result<Self, PolicyError> {
        let id = id.into();
        let tenant_id = tenant_id.into();
        validate_non_empty("trading.account.id", &id)?;
        validate_non_empty("trading.account.tenant_id", &tenant_id)?;
        Ok(Self {
            id,
            tenant_id,
            is_live: false,
            live_execution_enabled: false,
            paper_only: true,
            max_order_notional_cents: 0,
            max_order_quantity: 0,
            max_position_quantity: 0,
            human_approval_notional_cents: 0,
            has_allowlist: false,
            allowed_symbols: Vec::new(),
            denied_symbols: Vec::new(),
        })
    }

    #[must_use]
    pub const fn with_live_mode(
        mut self,
        is_live: bool,
        live_execution_enabled: bool,
        paper_only: bool,
    ) -> Self {
        self.is_live = is_live;
        self.live_execution_enabled = live_execution_enabled;
        self.paper_only = paper_only;
        self
    }

    #[must_use]
    pub const fn with_risk_caps(
        mut self,
        max_order_notional_cents: i64,
        max_order_quantity: i64,
        max_position_quantity: i64,
        human_approval_notional_cents: i64,
    ) -> Self {
        self.max_order_notional_cents = max_order_notional_cents;
        self.max_order_quantity = max_order_quantity;
        self.max_position_quantity = max_position_quantity;
        self.human_approval_notional_cents = human_approval_notional_cents;
        self
    }

    #[must_use]
    pub fn with_allowed_symbols<I, S>(mut self, symbols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.has_allowlist = true;
        self.allowed_symbols = symbols
            .into_iter()
            .map(|s| s.into().trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    #[must_use]
    pub fn with_denied_symbols<I, S>(mut self, symbols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.denied_symbols = symbols
            .into_iter()
            .map(|s| s.into().trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Trading::Account", &self.id)?
            .with_attr("id", self.id.clone())?
            .with_attr("tenant_id", self.tenant_id.clone())?
            .with_attr("account_id", self.id.clone())?
            .with_attr("is_live", self.is_live)?
            .with_attr("live_execution_enabled", self.live_execution_enabled)?
            .with_attr("paper_only", self.paper_only)?
            .with_attr("max_order_notional_cents", self.max_order_notional_cents)?
            .with_attr("max_order_quantity", self.max_order_quantity)?
            .with_attr("max_position_quantity", self.max_position_quantity)?
            .with_attr(
                "human_approval_notional_cents",
                self.human_approval_notional_cents,
            )?
            .with_attr("has_allowlist", self.has_allowlist)?
            .with_attr(
                "allowed_symbols",
                AttrValue::string_set(self.allowed_symbols.clone()),
            )?
            .with_attr(
                "denied_symbols",
                AttrValue::string_set(self.denied_symbols.clone()),
            )
    }
}

/// Typed `Trading::Strategy` entity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradingStrategy {
    pub id: String,
    pub account_id: String,
    pub max_order_notional_cents: i64,
    pub max_order_quantity: i64,
    pub paper_only: bool,
    pub live_execution_enabled: bool,
}

impl TradingStrategy {
    /// Creates a fail-closed paper-only `Trading::Strategy`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `account_id` is invalid.
    pub fn new(id: impl Into<String>, account_id: impl Into<String>) -> Result<Self, PolicyError> {
        let id = id.into();
        let account_id = account_id.into();
        validate_non_empty("trading.strategy.id", &id)?;
        validate_non_empty("trading.strategy.account_id", &account_id)?;
        Ok(Self {
            id,
            account_id,
            max_order_notional_cents: 0,
            max_order_quantity: 0,
            paper_only: true,
            live_execution_enabled: false,
        })
    }

    #[must_use]
    pub const fn with_caps(
        mut self,
        max_order_notional_cents: i64,
        max_order_quantity: i64,
    ) -> Self {
        self.max_order_notional_cents = max_order_notional_cents;
        self.max_order_quantity = max_order_quantity;
        self
    }

    #[must_use]
    pub const fn with_live_mode(mut self, paper_only: bool, live_execution_enabled: bool) -> Self {
        self.paper_only = paper_only;
        self.live_execution_enabled = live_execution_enabled;
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Trading::Strategy", &self.id)?
            .with_parent("Trading::Account", &self.account_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("account_id", self.account_id.clone())?
            .with_attr("max_order_notional_cents", self.max_order_notional_cents)?
            .with_attr("max_order_quantity", self.max_order_quantity)?
            .with_attr("paper_only", self.paper_only)?
            .with_attr("live_execution_enabled", self.live_execution_enabled)
    }
}

/// Typed `Trading::Broker` entity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradingBroker {
    pub id: String,
    pub account_id: String,
    pub is_live: bool,
    pub live_execution_enabled: bool,
}

impl TradingBroker {
    /// Creates a fail-closed `Trading::Broker` with live execution disabled.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `id` or `account_id` is invalid.
    pub fn new(id: impl Into<String>, account_id: impl Into<String>) -> Result<Self, PolicyError> {
        let id = id.into();
        let account_id = account_id.into();
        validate_non_empty("trading.broker.id", &id)?;
        validate_non_empty("trading.broker.account_id", &account_id)?;
        Ok(Self {
            id,
            account_id,
            is_live: false,
            live_execution_enabled: false,
        })
    }

    #[must_use]
    pub const fn with_live_mode(mut self, is_live: bool, live_execution_enabled: bool) -> Self {
        self.is_live = is_live;
        self.live_execution_enabled = live_execution_enabled;
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Trading::Broker", &self.id)?
            .with_parent("Trading::Account", &self.account_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("account_id", self.account_id.clone())?
            .with_attr("is_live", self.is_live)?
            .with_attr("live_execution_enabled", self.live_execution_enabled)
    }
}

/// Typed `Trading::Symbol` entity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradingSymbol {
    pub ticker: String,
    pub blocked: bool,
}

impl TradingSymbol {
    /// Creates a `Trading::Symbol` normalized to uppercase ticker.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `ticker` is invalid.
    pub fn new(ticker: impl Into<String>) -> Result<Self, PolicyError> {
        let ticker = ticker.into().trim().to_ascii_uppercase();
        validate_non_empty("trading.symbol.ticker", &ticker)?;
        Ok(Self {
            ticker,
            blocked: false,
        })
    }

    #[must_use]
    pub const fn with_blocked(mut self, blocked: bool) -> Self {
        self.blocked = blocked;
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Trading::Symbol", &self.ticker)?
            .with_attr("id", self.ticker.clone())?
            .with_attr("ticker", self.ticker.clone())?
            .with_attr("blocked", self.blocked)
    }
}

/// Typed `Trading::Agent` principal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradingAgent {
    pub id: String,
    pub tenant_id: String,
    pub account_id: String,
    pub live_allowed: bool,
    pub can_modify_risk: bool,
}

impl TradingAgent {
    /// Creates a fail-closed `Trading::Agent` (`live_allowed = false`, `can_modify_risk = false`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is invalid.
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        account_id: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let tenant_id = tenant_id.into();
        let account_id = account_id.into();
        validate_non_empty("trading.agent.id", &id)?;
        validate_non_empty("trading.agent.tenant_id", &tenant_id)?;
        validate_non_empty("trading.agent.account_id", &account_id)?;
        Ok(Self {
            id,
            tenant_id,
            account_id,
            live_allowed: false,
            can_modify_risk: false,
        })
    }

    #[must_use]
    pub const fn with_live_allowed(mut self, live_allowed: bool) -> Self {
        self.live_allowed = live_allowed;
        self
    }

    #[must_use]
    pub const fn with_can_modify_risk(mut self, can_modify_risk: bool) -> Self {
        self.can_modify_risk = can_modify_risk;
        self
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Trading::Agent", &self.id)?
            .with_parent("Trading::Account", &self.account_id)?
            .with_attr("id", self.id.clone())?
            .with_attr("tenant_id", self.tenant_id.clone())?
            .with_attr("account_id", self.account_id.clone())?
            .with_attr("live_allowed", self.live_allowed)?
            .with_attr("can_modify_risk", self.can_modify_risk)
    }
}

/// Typed `Trading::Order` resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradingOrder {
    pub id: String,
    pub account_id: String,
    pub strategy_id: String,
    pub broker_id: String,
    pub symbol: String,
    pub is_live: bool,
    pub notional_cents: i64,
    pub quantity: i64,
    pub projected_position: i64,
}

impl TradingOrder {
    /// Creates a `Trading::Order` with uppercase normalized symbol.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if any identifier is invalid.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: impl Into<String>,
        account_id: impl Into<String>,
        strategy_id: impl Into<String>,
        broker_id: impl Into<String>,
        symbol: impl Into<String>,
        is_live: bool,
        notional_cents: i64,
        quantity: i64,
        projected_position: i64,
    ) -> Result<Self, PolicyError> {
        let id = id.into();
        let account_id = account_id.into();
        let strategy_id = strategy_id.into();
        let broker_id = broker_id.into();
        let symbol = symbol.into().trim().to_ascii_uppercase();
        validate_non_empty("trading.order.id", &id)?;
        validate_non_empty("trading.order.account_id", &account_id)?;
        validate_non_empty("trading.order.strategy_id", &strategy_id)?;
        validate_non_empty("trading.order.broker_id", &broker_id)?;
        validate_non_empty("trading.order.symbol", &symbol)?;
        Ok(Self {
            id,
            account_id,
            strategy_id,
            broker_id,
            symbol,
            is_live,
            notional_cents,
            quantity,
            projected_position,
        })
    }

    pub(crate) fn to_entity_spec(&self) -> Result<EntitySpec, PolicyError> {
        EntitySpec::new("Trading::Order", &self.id)?
            .with_parent("Trading::Account", &self.account_id)?
            .with_parent("Trading::Strategy", &self.strategy_id)?
            .with_parent("Trading::Broker", &self.broker_id)?
            .with_parent("Trading::Symbol", &self.symbol)?
            .with_attr("id", self.id.clone())?
            .with_attr("account_id", self.account_id.clone())?
            .with_attr("strategy_id", self.strategy_id.clone())?
            .with_attr("broker_id", self.broker_id.clone())?
            .with_attr("symbol", self.symbol.clone())?
            .with_attr("is_live", self.is_live)?
            .with_attr("notional_cents", self.notional_cents)?
            .with_attr("quantity", self.quantity)?
            .with_attr("projected_position", self.projected_position)?
            .with_attr(
                "account",
                AttrValue::entity_ref("Trading::Account", &self.account_id)?,
            )?
            .with_attr(
                "strategy",
                AttrValue::entity_ref("Trading::Strategy", &self.strategy_id)?,
            )?
            .with_attr(
                "broker",
                AttrValue::entity_ref("Trading::Broker", &self.broker_id)?,
            )?
            .with_attr(
                "symbol_entity",
                AttrValue::entity_ref("Trading::Symbol", &self.symbol)?,
            )
    }
}
