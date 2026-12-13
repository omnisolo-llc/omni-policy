// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

use omni_policy::packs::billing::{
    BillingPolicyEngine, BillingProduct, BillingPromoCode, BillingQuotaPool, BillingSubject,
    BUILTIN_BILLING_ABUSE_HOLD_ID, BUILTIN_BILLING_CROSS_APP_ID, BUILTIN_BILLING_PROMO_INACTIVE_ID,
    BUILTIN_BILLING_QUOTA_INSUFFICIENT_ID, BUILTIN_BILLING_REVOKED_PRODUCT_ID,
    BUILTIN_BILLING_REVOKED_SUBJECT_ID, BUILTIN_BILLING_TRIAL_RESTRICTION_ID,
};
use omni_policy::PolicyError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn wildcard_permit_cannot_bypass_billing_invariants() -> TestResult {
    let engine = BillingPolicyEngine::new("permit(principal, action, resource);")?;

    let subject = BillingSubject::new("sub_1", "app_alpha")?;
    let prod_alpha = BillingProduct::new("pro_plan", "app_alpha")?;
    let prod_beta = BillingProduct::new("pro_plan_b", "app_beta")?;
    let pool_alpha = BillingQuotaPool::new("api_credits", "app_alpha", 100)?;
    let promo_alpha = BillingPromoCode::new("SAVE20", "app_alpha", true)?;

    // Happy paths
    assert!(engine
        .authorize_purchase(&subject, &prod_alpha, Some(1))?
        .is_allowed());
    assert!(engine
        .authorize_redeem_quota(&subject, &pool_alpha, 25)?
        .is_allowed());
    assert!(engine
        .authorize_redeem_promo(&subject, &promo_alpha)?
        .is_allowed());
    assert!(engine
        .authorize_request_refund(&subject, &prod_alpha, Some("ord_99"))?
        .is_allowed());
    assert!(engine
        .authorize_access_entitlement(&subject, &prod_alpha, false)?
        .is_allowed());

    // 1. Cross-app isolation forbidden
    let d_cross_app = engine.authorize_purchase(&subject, &prod_beta, Some(1))?;
    assert!(d_cross_app.is_denied_by_builtin());
    assert!(d_cross_app
        .matched_forbids
        .contains(&BUILTIN_BILLING_CROSS_APP_ID.to_owned()));

    // 2. Active abuse_hold blocks all billing actions
    let held_subject = BillingSubject::new("sub_held", "app_alpha")?.with_abuse_hold(true);
    let d_abuse = engine.authorize_purchase(&held_subject, &prod_alpha, Some(1))?;
    assert!(d_abuse.is_denied_by_builtin());
    assert!(d_abuse
        .matched_forbids
        .contains(&BUILTIN_BILLING_ABUSE_HOLD_ID.to_owned()));
    assert!(engine
        .authorize_access_entitlement(&held_subject, &prod_alpha, false)?
        .is_denied_by_builtin());

    // 3. Trial restriction: is_trial && !allowed_during_trial forbidden; allowed_during_trial=true allowed
    let trial_subject = BillingSubject::new("sub_trial", "app_alpha")?.with_trial(true);
    let d_trial = engine.authorize_purchase(&trial_subject, &prod_alpha, Some(1))?;
    assert!(d_trial.is_denied_by_builtin());
    assert!(d_trial
        .matched_forbids
        .contains(&BUILTIN_BILLING_TRIAL_RESTRICTION_ID.to_owned()));

    let trial_ok_prod = prod_alpha.clone().with_allowed_during_trial(true);
    assert!(engine
        .authorize_purchase(&trial_subject, &trial_ok_prod, Some(1))?
        .is_allowed());

    // 4. Revoked entitlements (subject, product, and context override) forbidden
    let revoked_subject =
        BillingSubject::new("sub_rev", "app_alpha")?.with_entitlement_revoked(true);
    let d_rev_sub = engine.authorize_access_entitlement(&revoked_subject, &prod_alpha, false)?;
    assert!(d_rev_sub.is_denied_by_builtin());
    assert!(d_rev_sub
        .matched_forbids
        .contains(&BUILTIN_BILLING_REVOKED_SUBJECT_ID.to_owned()));

    let revoked_prod = prod_alpha.clone().with_entitlement_revoked(true);
    let d_rev_prod = engine.authorize_access_entitlement(&subject, &revoked_prod, false)?;
    assert!(d_rev_prod.is_denied_by_builtin());
    assert!(d_rev_prod
        .matched_forbids
        .contains(&BUILTIN_BILLING_REVOKED_PRODUCT_ID.to_owned()));

    let d_rev_ctx = engine.authorize_access_entitlement(&subject, &prod_alpha, true)?;
    assert!(d_rev_ctx.is_denied_by_builtin());

    // 5. Insufficient quota / non-positive units forbidden
    for bad_units in [0, -5, 101] {
        let d_quota = engine.authorize_redeem_quota(&subject, &pool_alpha, bad_units)?;
        assert!(d_quota.is_denied_by_builtin());
        assert!(d_quota
            .matched_forbids
            .contains(&BUILTIN_BILLING_QUOTA_INSUFFICIENT_ID.to_owned()));
    }

    // 6. Inactive promo forbidden
    let inactive_promo = BillingPromoCode::new("EXPIRED", "app_alpha", false)?;
    let d_promo = engine.authorize_redeem_promo(&subject, &inactive_promo)?;
    assert!(d_promo.is_denied_by_builtin());
    assert!(d_promo
        .matched_forbids
        .contains(&BUILTIN_BILLING_PROMO_INACTIVE_ID.to_owned()));

    // Invalid schema action fails closed
    assert!(matches!(
        BillingPolicyEngine::new(
            r#"permit(principal, action == Billing::Action::"Bogus", resource);"#
        ),
        Err(PolicyError::SchemaValidation(_))
    ));
    Ok(())
}
