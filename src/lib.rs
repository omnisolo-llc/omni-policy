// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Non-overridable AWS Cedar authorization engine with hot-reload, shadow diffing, bounded DoS
//! limits, and feature-gated domain packs (`tenant`, `agent`, `trading`, `billing`).

#![forbid(unsafe_code)]

pub mod bundle;
pub mod decision;
pub mod engine;
pub mod error;
pub mod limits;

#[cfg(any(
    feature = "tenant",
    feature = "agent",
    feature = "trading",
    feature = "billing"
))]
pub mod packs;

pub use bundle::{
    BaselinePolicy, CompiledBundle, PolicyBundle, REQUIRE_APPROVAL_ANNOTATION,
    RESERVED_BUILTIN_ID_PREFIX,
};
pub use decision::{DecisionEffect, PolicyDecision, ShadowDiff};
pub use engine::{ActionSpec, EntitySpec, PolicyEngine, PolicyRequest};
pub use error::PolicyError;
pub use limits::{AttrValue, EvaluationLimits};
