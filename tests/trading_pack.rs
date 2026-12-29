// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

use omni_policy::packs::trading::{
    TradingAccount, TradingAgent, TradingBroker, TradingOrder, TradingPolicyEngine,
    TradingStrategy, TradingSymbol, BUILTIN_TRADING_APPROVAL_NOTIONAL_ID,
    BUILTIN_TRADING_APPROVAL_RISK_ID, BUILTIN_TRADING_CROSS_ACCOUNT_ID,
    BUILTIN_TRADING_LIVE_KILL_SWITCH_ACCOUNT_ID, BUILTIN_TRADING_LIVE_KILL_SWITCH_ORDER_ID,
    BUILTIN_TRADING_MODIFY_RISK_GUARD_ID, BUILTIN_TRADING_NOTIONAL_CAP_ID,
    BUILTIN_TRADING_PAPER_ONLY_FENCE_ID, BUILTIN_TRADING_POSITION_CAP_ID,
    BUILTIN_TRADING_QUANTITY_CAP_ID, BUILTIN_TRADING_SYMBOL_ALLOWLIST_ID,
    BUILTIN_TRADING_SYMBOL_DENYLIST_ID,
};
use omni_policy::PolicyError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn live_fixtures() -> Result<
    (
        TradingAccount,
        TradingStrategy,
        TradingBroker,
        TradingAgent,
        TradingSymbol,
    ),
    PolicyError,
> {
    let account = TradingAccount::new("acct_1", "tenant_a")?
        .with_live_mode(true, true, false)
        .with_risk_caps(10_000_000, 1_000, 5_000, 2_500_000)
        .with_allowed_symbols(["AAPL", "MSFT"])
        .with_denied_symbols(["GME"]);
    let strategy = TradingStrategy::new("strat_1", "acct_1")?
        .with_caps(5_000_000, 500)
        .with_live_mode(false, true);
    let broker = TradingBroker::new("broker_1", "acct_1")?.with_live_mode(true, true);
    let agent = TradingAgent::new("trader_1", "tenant_a", "acct_1")?
        .with_live_allowed(true)
        .with_can_modify_risk(true);
    let sym = TradingSymbol::new("AAPL")?;
    Ok((account, strategy, broker, agent, sym))
}

#[test]
fn wildcard_permit_cannot_bypass_trading_risk_and_kill_switch_invariants() -> TestResult {
    let engine = TradingPolicyEngine::new("permit(principal, action, resource);")?;
    let (account, strategy, broker, agent, aapl) = live_fixtures()?;

    // Healthy live order within caps and below human sign-off threshold -> allowed
    let good_order = TradingOrder::new(
        "ord_1", "acct_1", "strat_1", "broker_1", "AAPL", true, 1_000_000, 100, 500,
    )?;
    assert!(engine
        .authorize_submit_order(
            &agent,
            &good_order,
            &account,
            &strategy,
            &broker,
            &aapl,
            false
        )?
        .is_allowed());

    // 1. Live kill switch: account.live_execution_enabled == false -> HARD FORBIDDEN
    let killed_account = account.clone().with_live_mode(true, false, false);
    let d_kill = engine.authorize_submit_order(
        &agent,
        &good_order,
        &killed_account,
        &strategy,
        &broker,
        &aapl,
        true,
    )?;
    assert!(d_kill.is_denied_by_builtin());
    assert!(!d_kill.require_approval);
    assert!(d_kill
        .matched_forbids
        .contains(&BUILTIN_TRADING_LIVE_KILL_SWITCH_ORDER_ID.to_owned()));

    let d_live_acct = engine.authorize_live_execution_account(&agent, &killed_account, true)?;
    assert!(d_live_acct.is_denied_by_builtin());
    assert!(d_live_acct
        .matched_forbids
        .contains(&BUILTIN_TRADING_LIVE_KILL_SWITCH_ACCOUNT_ID.to_owned()));

    // 2. Paper-only fence: paper_only=true blocks live orders even when live_execution_enabled=true
    let paper_account = account.clone().with_live_mode(true, true, true);
    let d_paper = engine.authorize_submit_order(
        &agent,
        &good_order,
        &paper_account,
        &strategy,
        &broker,
        &aapl,
        true,
    )?;
    assert!(d_paper.is_denied_by_builtin());
    assert!(d_paper
        .matched_forbids
        .contains(&BUILTIN_TRADING_PAPER_ONLY_FENCE_ID.to_owned()));

    // Paper order on paper-only account IS allowed
    let paper_order = TradingOrder::new(
        "ord_paper",
        "acct_1",
        "strat_1",
        "broker_1",
        "AAPL",
        false,
        1_000_000,
        100,
        500,
    )?;
    assert!(engine
        .authorize_submit_order(
            &agent,
            &paper_order,
            &paper_account,
            &strategy,
            &broker,
            &aapl,
            false,
        )?
        .is_allowed());

    // 3. Max order notional cap (exceeds strategy cap 5_000_000) -> HARD FORBIDDEN
    let big_notional = TradingOrder::new(
        "ord_big", "acct_1", "strat_1", "broker_1", "AAPL", true, 6_000_000, 100, 500,
    )?;
    let d_notional = engine.authorize_submit_order(
        &agent,
        &big_notional,
        &account,
        &strategy,
        &broker,
        &aapl,
        true,
    )?;
    assert!(d_notional.is_denied_by_builtin());
    assert!(!d_notional.require_approval);
    assert!(d_notional
        .matched_forbids
        .contains(&BUILTIN_TRADING_NOTIONAL_CAP_ID.to_owned()));

    // 4. Max order quantity cap (exceeds strategy cap 500) -> HARD FORBIDDEN
    let big_qty = TradingOrder::new(
        "ord_qty", "acct_1", "strat_1", "broker_1", "AAPL", true, 1_000_000, 600, 500,
    )?;
    let d_qty = engine
        .authorize_submit_order(&agent, &big_qty, &account, &strategy, &broker, &aapl, true)?;
    assert!(d_qty.is_denied_by_builtin());
    assert!(d_qty
        .matched_forbids
        .contains(&BUILTIN_TRADING_QUANTITY_CAP_ID.to_owned()));

    // 5. Max position cap (both positive long and negative short!) -> HARD FORBIDDEN
    for pos in [5_001, -5_001] {
        let pos_order = TradingOrder::new(
            "ord_pos", "acct_1", "strat_1", "broker_1", "AAPL", true, 1_000_000, 100, pos,
        )?;
        let d_pos = engine.authorize_submit_order(
            &agent, &pos_order, &account, &strategy, &broker, &aapl, true,
        )?;
        assert!(d_pos.is_denied_by_builtin());
        assert!(d_pos
            .matched_forbids
            .contains(&BUILTIN_TRADING_POSITION_CAP_ID.to_owned()));
    }

    // 6. Symbol denylist & allowlist guards -> HARD FORBIDDEN
    let gme = TradingSymbol::new("GME")?;
    let gme_order = TradingOrder::new(
        "ord_gme", "acct_1", "strat_1", "broker_1", "GME", true, 500_000, 10, 10,
    )?;
    let d_deny_sym = engine
        .authorize_submit_order(&agent, &gme_order, &account, &strategy, &broker, &gme, true)?;
    assert!(d_deny_sym.is_denied_by_builtin());
    assert!(d_deny_sym
        .matched_forbids
        .contains(&BUILTIN_TRADING_SYMBOL_DENYLIST_ID.to_owned()));

    let tsla = TradingSymbol::new("TSLA")?;
    let tsla_order = TradingOrder::new(
        "ord_tsla", "acct_1", "strat_1", "broker_1", "TSLA", true, 500_000, 10, 10,
    )?;
    let d_allow_sym = engine.authorize_submit_order(
        &agent,
        &tsla_order,
        &account,
        &strategy,
        &broker,
        &tsla,
        true,
    )?;
    assert!(d_allow_sym.is_denied_by_builtin());
    assert!(d_allow_sym
        .matched_forbids
        .contains(&BUILTIN_TRADING_SYMBOL_ALLOWLIST_ID.to_owned()));

    // 7. Cross-account isolation -> HARD FORBIDDEN
    let other_agent = TradingAgent::new("trader_2", "tenant_a", "acct_2")?.with_live_allowed(true);
    let d_acct = engine.authorize_submit_order(
        &other_agent,
        &good_order,
        &account,
        &strategy,
        &broker,
        &aapl,
        true,
    )?;
    assert!(d_acct.is_denied_by_builtin());
    assert!(d_acct
        .matched_forbids
        .contains(&BUILTIN_TRADING_CROSS_ACCOUNT_ID.to_owned()));

    let d_pos_read = engine.authorize_read_positions(&other_agent, &account)?;
    assert!(d_pos_read.is_denied_by_builtin());
    assert!(engine
        .authorize_read_positions(&agent, &account)?
        .is_allowed());
    Ok(())
}

#[test]
fn trading_human_approval_threshold_and_risk_limit_modification() -> TestResult {
    let engine = TradingPolicyEngine::new("permit(principal, action, resource);")?;
    let (account, strategy, broker, agent, aapl) = live_fixtures()?;

    // Above human_approval_notional_cents (2_500_000) but below hard caps (5_000_000)
    let large_order = TradingOrder::new(
        "ord_large",
        "acct_1",
        "strat_1",
        "broker_1",
        "AAPL",
        true,
        3_000_000,
        100,
        500,
    )?;

    // Without human approval -> Deny + require_approval=true
    let d_needs_approval = engine.authorize_submit_order(
        &agent,
        &large_order,
        &account,
        &strategy,
        &broker,
        &aapl,
        false,
    )?;
    assert!(d_needs_approval.is_denied());
    assert!(d_needs_approval.require_approval);
    assert!(d_needs_approval
        .matched_forbids
        .contains(&BUILTIN_TRADING_APPROVAL_NOTIONAL_ID.to_owned()));
    assert!(!d_needs_approval.approval_reasons.is_empty());

    // With human approval -> Allow
    let d_approved = engine.authorize_submit_order(
        &agent,
        &large_order,
        &account,
        &strategy,
        &broker,
        &aapl,
        true,
    )?;
    assert!(d_approved.is_allowed());
    assert!(!d_approved.require_approval);

    // ModifyRiskLimit: requires can_modify_risk AND human_approved
    let no_risk_agent = TradingAgent::new("trader_ro", "tenant_a", "acct_1")?;
    let d_no_perm = engine.authorize_modify_risk_limit(&no_risk_agent, &account, false)?;
    assert!(d_no_perm.is_denied());
    assert!(!d_no_perm.require_approval);
    assert!(d_no_perm
        .matched_forbids
        .contains(&BUILTIN_TRADING_MODIFY_RISK_GUARD_ID.to_owned()));

    let d_risk_needs_approval = engine.authorize_modify_risk_limit(&agent, &account, false)?;
    assert!(d_risk_needs_approval.is_denied());
    assert!(d_risk_needs_approval.require_approval);
    assert!(d_risk_needs_approval
        .matched_forbids
        .contains(&BUILTIN_TRADING_APPROVAL_RISK_ID.to_owned()));

    assert!(engine
        .authorize_modify_risk_limit(&agent, &account, true)?
        .is_allowed());

    // Invalid schema action rejected
    assert!(matches!(
        TradingPolicyEngine::new(
            r#"permit(principal, action == Trading::Action::"UnknownAction", resource);"#
        ),
        Err(PolicyError::SchemaValidation(_))
    ));
    Ok(())
}

#[test]
fn trading_account_trims_allowed_and_denied_symbols() -> TestResult {
    let engine = TradingPolicyEngine::new("permit(principal, action, resource);")?;
    let account = TradingAccount::new("acct_trim", "tenant_a")?
        .with_live_mode(true, true, false)
        .with_risk_caps(5_000_000, 1_000, 2_000, 5_000_000)
        .with_allowed_symbols(["  aapl  ", "\tmsft\n", "   "])
        .with_denied_symbols(["  gme  ", "   "]);
    assert_eq!(account.allowed_symbols, vec!["AAPL", "MSFT"]);
    assert_eq!(account.denied_symbols, vec!["GME"]);

    let strategy = TradingStrategy::new("strat_trim", "acct_trim")?
        .with_caps(5_000_000, 1_000)
        .with_live_mode(false, true);
    let broker = TradingBroker::new("broker_trim", "acct_trim")?.with_live_mode(true, true);
    let agent = TradingAgent::new("agent_trim", "tenant_a", "acct_trim")?.with_live_allowed(true);

    let aapl_sym = TradingSymbol::new("aapl")?;
    let aapl_order = TradingOrder::new(
        "ord_aapl",
        "acct_trim",
        "strat_trim",
        "broker_trim",
        "aapl",
        true,
        100_000,
        10,
        10,
    )?;
    assert!(engine
        .authorize_submit_order(
            &agent,
            &aapl_order,
            &account,
            &strategy,
            &broker,
            &aapl_sym,
            true,
        )?
        .is_allowed());

    let gme_sym = TradingSymbol::new("gme")?;
    let gme_order = TradingOrder::new(
        "ord_gme",
        "acct_trim",
        "strat_trim",
        "broker_trim",
        "gme",
        true,
        100_000,
        10,
        10,
    )?;
    let denied = engine.authorize_submit_order(
        &agent, &gme_order, &account, &strategy, &broker, &gme_sym, true,
    )?;
    assert!(denied.is_denied_by_builtin());
    assert!(denied
        .matched_forbids
        .contains(&BUILTIN_TRADING_SYMBOL_DENYLIST_ID.to_owned()));
    Ok(())
}
