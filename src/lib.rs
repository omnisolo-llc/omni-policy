// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Non-overridable AWS Cedar authorization engine with hot-reload, shadow diffing, bounded DoS
//! limits, feature-gated domain packs (`tenant`, `agent`, `trading`, `billing`), and opt-in
//! host/agent desktop safety enforcement (`desktop-safety`).

#![forbid(unsafe_code)]

pub mod bundle;
pub mod cache;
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

#[cfg(feature = "desktop-safety")]
pub mod desktop_safety;

pub use bundle::{
    BaselinePolicy, CompiledBundle, PolicyBundle, REQUIRE_APPROVAL_ANNOTATION,
    RESERVED_BUILTIN_ID_PREFIX,
};
pub use cache::{
    compile_with_cache, global_bundle_cache, BundleCache, CompiledBundleCache,
    DEFAULT_BUNDLE_CACHE_CAPACITY,
};
pub use decision::{DecisionEffect, PolicyDecision, ShadowDiff};
pub use engine::{ActionSpec, EntitySpec, PolicyEngine, PolicyRequest};
pub use error::PolicyError;
pub use limits::{
    AttrValue, EvaluationLimits, MAX_ATTR_COLLECTION_LEN, MAX_ATTR_TOTAL_NODES, MAX_ENTITY_ATTRS,
    MAX_ENTITY_PARENTS, MAX_SCHEMA_BYTES,
};
