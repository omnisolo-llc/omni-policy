// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Two-tier Cedar `PolicyEngine` with lock-free `arc-swap` hot-reload (`native`) and shadow diffing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

#[cfg(feature = "native")]
use arc_swap::ArcSwap;
#[cfg(not(feature = "native"))]
use std::sync::RwLock;

use cedar_policy::{Authorizer, Context, Decision, Effect, Entities, Entity, EntityUid, Request};

use crate::bundle::{BaselinePolicy, CompiledBundle, PolicyBundle, REQUIRE_APPROVAL_ANNOTATION};
use crate::cache::BundleCache;
use crate::decision::{DecisionEffect, PolicyDecision, ShadowDiff};
use crate::error::{build_uid, validate_entity_type_name, validate_non_empty, PolicyError};
use crate::limits::{AttrValue, EvaluationLimits};

/// Specification of a Cedar entity for request evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntitySpec {
    pub entity_type: String,
    pub id: String,
    pub parents: Vec<(String, String)>,
    pub attrs: BTreeMap<String, AttrValue>,
}

impl EntitySpec {
    /// Creates a new [`EntitySpec`] with validated entity type and ID.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `entity_type` or `id` is invalid.
    pub fn new(entity_type: impl Into<String>, id: impl Into<String>) -> Result<Self, PolicyError> {
        let entity_type = entity_type.into();
        let id = id.into();
        validate_entity_type_name("entity.type", &entity_type)?;
        validate_non_empty("entity.id", &id)?;
        Ok(Self {
            entity_type,
            id,
            parents: Vec::new(),
            attrs: BTreeMap::new(),
        })
    }

    /// Adds a parent entity UID `(parent_type, parent_id)` to this entity's hierarchy.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `parent_type` or `parent_id` is invalid.
    pub fn with_parent(
        mut self,
        parent_type: impl Into<String>,
        parent_id: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let parent_type = parent_type.into();
        let parent_id = parent_id.into();
        validate_entity_type_name("entity.parent.type", &parent_type)?;
        validate_non_empty("entity.parent.id", &parent_id)?;
        self.parents.push((parent_type, parent_id));
        Ok(self)
    }

    /// Inserts an attribute onto this entity.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `key` is invalid.
    pub fn with_attr(
        mut self,
        key: impl Into<String>,
        value: impl Into<AttrValue>,
    ) -> Result<Self, PolicyError> {
        let key = key.into();
        validate_non_empty("entity.attr.key", &key)?;
        self.attrs.insert(key, value.into());
        Ok(self)
    }

    fn to_cedar_entity(
        &self,
        limits: &EvaluationLimits,
    ) -> Result<(EntityUid, Entity), PolicyError> {
        limits.check_entity_limits(&self.attrs, self.parents.len())?;
        let uid = build_uid(&self.entity_type, &self.id)?;

        let mut parents = HashSet::with_capacity(self.parents.len());
        for (ptype, pid) in &self.parents {
            parents.insert(build_uid(ptype, pid)?);
        }

        let mut attrs = HashMap::with_capacity(self.attrs.len());
        for (k, v) in &self.attrs {
            attrs.insert(k.clone(), v.to_restricted_expr()?);
        }

        let entity = Entity::new(uid.clone(), attrs, parents)
            .map_err(|err| PolicyError::EvaluationSetup(err.to_string()))?;
        Ok((uid, entity))
    }
}

/// Specification of a Cedar action UID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionSpec {
    pub action_type: String,
    pub name: String,
}

impl ActionSpec {
    /// Creates an action under the standard `"Action"` entity type.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `name` is invalid.
    pub fn new(name: impl Into<String>) -> Result<Self, PolicyError> {
        Self::with_type("Action", name)
    }

    /// Creates an action under a namespaced Cedar action type (e.g. `"Trading::Action"`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `action_type` or `name` is invalid.
    pub fn with_type(
        action_type: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let action_type = action_type.into();
        let name = name.into();
        validate_entity_type_name("action.type", &action_type)?;
        validate_non_empty("action.name", &name)?;
        Ok(Self { action_type, name })
    }
}

/// Complete authorization request passed into [`PolicyEngine::evaluate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyRequest {
    pub principal: EntitySpec,
    pub action: ActionSpec,
    pub resource: EntitySpec,
    pub extra_entities: Vec<EntitySpec>,
    pub context: BTreeMap<String, AttrValue>,
}

impl PolicyRequest {
    /// Creates a new authorization request for `(principal, action, resource)`.
    #[must_use]
    pub fn new(principal: EntitySpec, action: ActionSpec, resource: EntitySpec) -> Self {
        Self {
            principal,
            action,
            resource,
            extra_entities: Vec::new(),
            context: BTreeMap::new(),
        }
    }

    /// Appends a supporting entity (such as parent roles, orgs, accounts, or strategies).
    #[must_use]
    pub fn with_entity(mut self, entity: EntitySpec) -> Self {
        self.extra_entities.push(entity);
        self
    }

    /// Appends multiple supporting entities.
    #[must_use]
    pub fn with_entities<I>(mut self, entities: I) -> Self
    where
        I: IntoIterator<Item = EntitySpec>,
    {
        self.extra_entities.extend(entities);
        self
    }

    /// Inserts a request context attribute (`context.<key>`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `key` is invalid.
    pub fn with_context(
        mut self,
        key: impl Into<String>,
        value: impl Into<AttrValue>,
    ) -> Result<Self, PolicyError> {
        let key = key.into();
        validate_non_empty("context.key", &key)?;
        self.context.insert(key, value.into());
        Ok(self)
    }
}

/// Two-tier AWS Cedar policy engine with immutable baseline `forbid` invariants and hot-reloadable
/// custom policies.
pub struct PolicyEngine {
    authorizer: Authorizer,
    baseline_forbids: Vec<BaselinePolicy>,
    schema_src: Option<String>,
    limits: EvaluationLimits,
    fail_closed_on_eval_errors: bool,
    #[cfg(feature = "native")]
    active: ArcSwap<CompiledBundle>,
    #[cfg(not(feature = "native"))]
    active: RwLock<Arc<CompiledBundle>>,
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEngine")
            .field("baseline_forbids", &self.baseline_forbids.len())
            .field("has_schema", &self.schema_src.is_some())
            .field("limits", &self.limits)
            .field(
                "fail_closed_on_eval_errors",
                &self.fail_closed_on_eval_errors,
            )
            .field("bundle_hash", &self.bundle_hash())
            .finish()
    }
}

impl PolicyEngine {
    /// Compiles `bundle` and initializes a new [`PolicyEngine`].
    ///
    /// # Errors
    ///
    /// Fails closed on any policy syntax, limit, reserved-ID, or schema validation error.
    pub fn new(bundle: PolicyBundle) -> Result<Self, PolicyError> {
        let compiled = bundle.compile()?;
        Ok(Self::from_compiled(compiled))
    }

    /// Compiles `bundle` through `cache` (reusing a previously compiled bundle on hash hit)
    /// and initializes a new [`PolicyEngine`].
    ///
    /// # Errors
    ///
    /// Fails closed on any policy syntax, limit, reserved-ID, or schema validation error.
    pub fn new_cached(bundle: &PolicyBundle, cache: &dyn BundleCache) -> Result<Self, PolicyError> {
        let compiled = bundle.compile_cached(cache)?;
        Ok(Self::from_shared_compiled(compiled))
    }

    /// Constructs a [`PolicyEngine`] from an already-validated [`CompiledBundle`].
    #[must_use]
    pub fn from_compiled(compiled: CompiledBundle) -> Self {
        Self::from_shared_compiled(Arc::new(compiled))
    }

    /// Constructs a [`PolicyEngine`] from a shared `Arc<CompiledBundle>` (e.g. from a [`BundleCache`]).
    #[must_use]
    pub fn from_shared_compiled(compiled: Arc<CompiledBundle>) -> Self {
        let baseline_forbids = compiled.baseline_forbids().to_vec();
        let schema_src = compiled.schema_src().map(ToOwned::to_owned);
        let limits = compiled.limits();
        let fail_closed_on_eval_errors = compiled.fail_closed_on_eval_errors();

        Self {
            authorizer: Authorizer::new(),
            baseline_forbids,
            schema_src,
            limits,
            fail_closed_on_eval_errors,
            #[cfg(feature = "native")]
            active: ArcSwap::from(compiled),
            #[cfg(not(feature = "native"))]
            active: RwLock::new(compiled),
        }
    }

    /// Returns the SHA-256 hex digest of the currently active bundle.
    #[must_use]
    pub fn bundle_hash(&self) -> String {
        match self.load_active() {
            Ok(bundle) => bundle.bundle_hash().to_owned(),
            Err(_) => String::new(),
        }
    }

    /// Returns the immutable [`EvaluationLimits`] enforced by this engine.
    #[must_use]
    pub const fn limits(&self) -> EvaluationLimits {
        self.limits
    }

    /// Atomically hot-reloads custom policies while preserving immutable baseline `forbid`s,
    /// schema validation, and DoS limits.
    ///
    /// If the new custom policies fail validation or parsing, the active bundle remains unchanged
    /// and an error is returned.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or schema validation fails.
    pub fn reload_custom_policies(&self, custom_policies: &str) -> Result<String, PolicyError> {
        let compiled = self.compile_candidate(custom_policies)?;
        let new_hash = compiled.bundle_hash().to_owned();
        self.store_active(Arc::new(compiled))?;
        Ok(new_hash)
    }

    /// Compiles a candidate custom policy set against this engine's immutable baseline `forbid`s,
    /// schema, and limits for dry-run evaluation via [`Self::evaluate_with_shadow`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or schema validation fails.
    pub fn compile_shadow(
        &self,
        shadow_custom_policies: &str,
    ) -> Result<CompiledBundle, PolicyError> {
        self.compile_candidate(shadow_custom_policies)
    }

    /// Evaluates `request` against the active compiled bundle.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if request limits are exceeded or Cedar entity/request construction fails.
    pub fn evaluate(&self, request: &PolicyRequest) -> Result<PolicyDecision, PolicyError> {
        let active = self.load_active()?;
        self.evaluate_against(request, &active)
    }

    /// Evaluates `request` against BOTH the active bundle and `shadow`, returning a [`ShadowDiff`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if request limits are exceeded or Cedar evaluation setup fails.
    pub fn evaluate_with_shadow(
        &self,
        request: &PolicyRequest,
        shadow: &CompiledBundle,
    ) -> Result<ShadowDiff, PolicyError> {
        let active = self.load_active()?;
        let primary_decision = self.evaluate_against(request, &active)?;
        let shadow_decision = self.evaluate_against(request, shadow)?;
        Ok(ShadowDiff::from_decisions(
            primary_decision,
            shadow_decision,
        ))
    }

    /// Evaluates `request` against a specific [`CompiledBundle`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if request limits are exceeded or Cedar evaluation setup fails.
    pub fn evaluate_against(
        &self,
        request: &PolicyRequest,
        bundle: &CompiledBundle,
    ) -> Result<PolicyDecision, PolicyError> {
        let start = start_timer();
        let limits = bundle.limits();
        limits.check_context_map(&request.context)?;

        let mut deduped_entities: BTreeMap<(String, String), &EntitySpec> = BTreeMap::new();
        deduped_entities.insert(
            (
                request.principal.entity_type.clone(),
                request.principal.id.clone(),
            ),
            &request.principal,
        );
        insert_entity_dedup(&mut deduped_entities, &request.resource)?;
        for extra in &request.extra_entities {
            insert_entity_dedup(&mut deduped_entities, extra)?;
        }

        limits.check_entity_count(deduped_entities.len())?;

        let principal_uid = build_uid(&request.principal.entity_type, &request.principal.id)?;
        let action_uid = build_uid(&request.action.action_type, &request.action.name)?;
        let resource_uid = build_uid(&request.resource.entity_type, &request.resource.id)?;

        let mut cedar_entities = Vec::with_capacity(deduped_entities.len());
        for spec in deduped_entities.values() {
            let (_uid, entity) = spec.to_cedar_entity(&limits)?;
            cedar_entities.push(entity);
        }

        let entities = Entities::from_entities(cedar_entities, bundle.schema())
            .map_err(|err| PolicyError::EvaluationSetup(err.to_string()))?;

        let cedar_context = build_context(&request.context)?;
        let cedar_request = Request::new(
            principal_uid,
            action_uid,
            resource_uid,
            cedar_context,
            bundle.schema(),
        )
        .map_err(|err| PolicyError::EvaluationSetup(err.to_string()))?;

        let response =
            self.authorizer
                .is_authorized(&cedar_request, bundle.policy_set(), &entities);

        let mut matched_forbids = BTreeSet::new();
        let mut matched_permits = BTreeSet::new();
        let mut forbid_approval_reasons = BTreeSet::new();
        let mut permit_approval_reasons = BTreeSet::new();
        let mut all_forbids_are_approval_gated = true;

        for policy_id in response.diagnostics().reason() {
            let id_str = policy_id.to_string();
            if let Some(policy) = bundle.policy_set().policy(policy_id) {
                let approval_annotation = policy.annotation(REQUIRE_APPROVAL_ANNOTATION);
                match policy.effect() {
                    Effect::Forbid => {
                        matched_forbids.insert(id_str.clone());
                        if let Some(reason) = approval_annotation {
                            forbid_approval_reasons
                                .insert(normalize_approval_reason(reason, &id_str));
                        } else {
                            all_forbids_are_approval_gated = false;
                        }
                    }
                    Effect::Permit => {
                        matched_permits.insert(id_str.clone());
                        if let Some(reason) = approval_annotation {
                            permit_approval_reasons
                                .insert(normalize_approval_reason(reason, &id_str));
                        }
                    }
                }
            }
        }

        let mut errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(ToString::to_string)
            .collect();
        errors.sort();

        let raw_allowed = response.decision() == Decision::Allow;
        let allowed = raw_allowed && (!bundle.fail_closed_on_eval_errors() || errors.is_empty());
        let effect = if allowed {
            DecisionEffect::Allow
        } else {
            DecisionEffect::Deny
        };

        let (require_approval, approval_reasons) = match effect {
            DecisionEffect::Allow => {
                let reasons: Vec<String> = permit_approval_reasons.into_iter().collect();
                (!reasons.is_empty(), reasons)
            }
            DecisionEffect::Deny => {
                if !matched_forbids.is_empty()
                    && all_forbids_are_approval_gated
                    && errors.is_empty()
                {
                    let reasons: Vec<String> = forbid_approval_reasons.into_iter().collect();
                    (!reasons.is_empty(), reasons)
                } else {
                    (false, Vec::new())
                }
            }
        };

        let evaluation_us = elapsed_us(start);

        Ok(PolicyDecision {
            effect,
            require_approval,
            approval_reasons,
            matched_forbids: matched_forbids.into_iter().collect(),
            matched_permits: matched_permits.into_iter().collect(),
            bundle_hash: bundle.bundle_hash().to_owned(),
            evaluation_us,
            errors,
        })
    }

    fn compile_candidate(&self, custom_policies: &str) -> Result<CompiledBundle, PolicyError> {
        CompiledBundle::compile(
            &self.baseline_forbids,
            custom_policies,
            self.schema_src.as_deref(),
            self.limits,
            self.fail_closed_on_eval_errors,
        )
    }

    #[cfg(feature = "native")]
    fn load_active(&self) -> Result<Arc<CompiledBundle>, PolicyError> {
        Ok(self.active.load_full())
    }

    #[cfg(not(feature = "native"))]
    fn load_active(&self) -> Result<Arc<CompiledBundle>, PolicyError> {
        self.active
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_| PolicyError::LockPoisoned)
    }

    #[cfg(feature = "native")]
    fn store_active(&self, bundle: Arc<CompiledBundle>) -> Result<(), PolicyError> {
        self.active.store(bundle);
        Ok(())
    }

    #[cfg(not(feature = "native"))]
    fn store_active(&self, bundle: Arc<CompiledBundle>) -> Result<(), PolicyError> {
        let mut guard = self.active.write().map_err(|_| PolicyError::LockPoisoned)?;
        *guard = bundle;
        Ok(())
    }
}

fn insert_entity_dedup<'a>(
    map: &mut BTreeMap<(String, String), &'a EntitySpec>,
    spec: &'a EntitySpec,
) -> Result<(), PolicyError> {
    let key = (spec.entity_type.clone(), spec.id.clone());
    if let Some(existing) = map.get(&key) {
        if *existing != spec {
            return Err(PolicyError::EvaluationSetup(format!(
                "conflicting duplicate entity specification for {}::\"{}\"",
                spec.entity_type, spec.id
            )));
        }
    } else {
        map.insert(key, spec);
    }
    Ok(())
}

fn build_context(attrs: &BTreeMap<String, AttrValue>) -> Result<Context, PolicyError> {
    if attrs.is_empty() {
        return Ok(Context::empty());
    }
    let mut pairs = Vec::with_capacity(attrs.len());
    for (k, v) in attrs {
        validate_non_empty("context.key", k)?;
        pairs.push((k.clone(), v.to_restricted_expr()?));
    }
    Context::from_pairs(pairs).map_err(|err| PolicyError::EvaluationSetup(err.to_string()))
}

fn normalize_approval_reason(raw: &str, policy_id: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        format!("approval required by policy `{policy_id}`")
    } else {
        trimmed.to_owned()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn start_timer() -> std::time::Instant {
    std::time::Instant::now()
}

#[cfg(not(target_arch = "wasm32"))]
fn elapsed_us(start: std::time::Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[cfg(target_arch = "wasm32")]
const fn start_timer() {}

#[cfg(target_arch = "wasm32")]
const fn elapsed_us(_start: ()) -> u64 {
    0
}
