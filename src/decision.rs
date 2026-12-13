// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Deterministic structured authorization decisions and shadow diffing types.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::bundle::RESERVED_BUILTIN_ID_PREFIX;

/// Final authorization outcome.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionEffect {
    Allow,
    Deny,
}

/// Deterministic structured authorization result returned by [`crate::PolicyEngine::evaluate`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PolicyDecision {
    /// Final authorization effect (`Allow` or `Deny`).
    pub effect: DecisionEffect,
    /// True when human approval is required (either via `@require_approval` on a matched `permit`,
    /// or when every matched `forbid` carries `@require_approval` and no hard `forbid` or error occurred).
    pub require_approval: bool,
    /// Deterministic sorted list of `@require_approval("...")` reasons collected from determining policies.
    pub approval_reasons: Vec<String>,
    /// Deterministic sorted list of determining `forbid` policy IDs.
    pub matched_forbids: Vec<String>,
    /// Deterministic sorted list of determining `permit` policy IDs.
    pub matched_permits: Vec<String>,
    /// SHA-256 hex digest of the compiled policy bundle used to evaluate this request.
    pub bundle_hash: String,
    /// Evaluation wall-clock duration in microseconds (`0` on `wasm32` targets).
    pub evaluation_us: u64,
    /// Deterministic sorted list of runtime Cedar evaluation errors (empty on clean evaluation).
    pub errors: Vec<String>,
}

impl PolicyDecision {
    /// Returns `true` iff `self.effect == DecisionEffect::Allow`.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self.effect, DecisionEffect::Allow)
    }

    /// Returns `true` iff `self.effect == DecisionEffect::Deny`.
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self.effect, DecisionEffect::Deny)
    }

    /// Returns `true` when at least one determining `forbid` is a non-overridable built-in invariant.
    #[must_use]
    pub fn is_denied_by_builtin(&self) -> bool {
        self.matched_forbids
            .iter()
            .any(|id| id.starts_with(RESERVED_BUILTIN_ID_PREFIX))
    }
}

/// Dry-run / shadow policy comparison returned by [`crate::PolicyEngine::evaluate_with_shadow`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShadowDiff {
    /// Authoritative decision from the active bundle.
    pub primary: PolicyDecision,
    /// Dry-run decision from the shadow bundle.
    pub shadow: PolicyDecision,
    /// True if `primary.effect != shadow.effect`.
    pub effect_changed: bool,
    /// True if `primary.require_approval != shadow.require_approval` or approval reasons diverged.
    pub approval_changed: bool,
    /// Forbid policy IDs matched in `shadow` but not in `primary`.
    pub added_forbids: Vec<String>,
    /// Forbid policy IDs matched in `primary` but not in `shadow`.
    pub removed_forbids: Vec<String>,
    /// Permit policy IDs matched in `shadow` but not in `primary`.
    pub added_permits: Vec<String>,
    /// Permit policy IDs matched in `primary` but not in `shadow`.
    pub removed_permits: Vec<String>,
}

impl ShadowDiff {
    /// Computes a deterministic [`ShadowDiff`] comparing `primary` and `shadow` decisions.
    #[must_use]
    pub fn from_decisions(primary: PolicyDecision, shadow: PolicyDecision) -> Self {
        let effect_changed = primary.effect != shadow.effect;
        let approval_changed = primary.require_approval != shadow.require_approval
            || primary.approval_reasons != shadow.approval_reasons;

        let (added_forbids, removed_forbids) =
            diff_sorted_sets(&primary.matched_forbids, &shadow.matched_forbids);
        let (added_permits, removed_permits) =
            diff_sorted_sets(&primary.matched_permits, &shadow.matched_permits);

        Self {
            primary,
            shadow,
            effect_changed,
            approval_changed,
            added_forbids,
            removed_forbids,
            added_permits,
            removed_permits,
        }
    }

    /// Returns `true` if effect, approval requirement, or matched policies diverged.
    #[must_use]
    pub fn has_divergence(&self) -> bool {
        self.effect_changed
            || self.approval_changed
            || !self.added_forbids.is_empty()
            || !self.removed_forbids.is_empty()
            || !self.added_permits.is_empty()
            || !self.removed_permits.is_empty()
    }
}

fn diff_sorted_sets(primary: &[String], shadow: &[String]) -> (Vec<String>, Vec<String>) {
    let primary_set: BTreeSet<&str> = primary.iter().map(String::as_str).collect();
    let shadow_set: BTreeSet<&str> = shadow.iter().map(String::as_str).collect();

    let added = shadow_set
        .difference(&primary_set)
        .map(|s| (*s).to_owned())
        .collect();
    let removed = primary_set
        .difference(&shadow_set)
        .map(|s| (*s).to_owned())
        .collect();

    (added, removed)
}
