// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Policy bundle construction, fail-closed schema validation, and SHA-256 pinning.

use std::collections::BTreeSet;
use std::sync::Arc;

use cedar_policy::{Effect, PolicyId, PolicySet, Schema, ValidationMode, Validator};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache::BundleCache;
use crate::error::{validate_non_empty, PolicyError};
use crate::limits::EvaluationLimits;

/// Reserved prefix for immutable built-in `forbid` policy IDs.
pub const RESERVED_BUILTIN_ID_PREFIX: &str = "omni_policy_builtin_";

/// Cedar annotation key used to flag human approval requirements (`@require_approval("...")`).
pub const REQUIRE_APPROVAL_ANNOTATION: &str = "require_approval";

/// Maximum Cedar AST nesting depth enforced when parsing custom policies.
const POLICY_PARSE_DEPTH_LIMIT: usize = 64;

/// A single immutable baseline `forbid` invariant pinned into a [`PolicyBundle`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BaselinePolicy {
    pub id: String,
    pub source: String,
}

impl BaselinePolicy {
    /// Creates a named baseline `forbid` policy.
    ///
    /// The `id` MUST start with [`RESERVED_BUILTIN_ID_PREFIX`] so custom policies cannot collide
    /// with or spoof built-in invariants.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidBaselinePolicy`] if `id` lacks the reserved prefix or is empty.
    pub fn new(id: impl Into<String>, source: impl Into<String>) -> Result<Self, PolicyError> {
        let id = id.into();
        let source = source.into();
        validate_non_empty("baseline_policy.id", &id)?;
        if source.trim().is_empty() {
            return Err(PolicyError::InvalidBaselinePolicy {
                id,
                reason: "baseline policy source must not be empty".to_owned(),
            });
        }
        if !id.starts_with(RESERVED_BUILTIN_ID_PREFIX) {
            return Err(PolicyError::InvalidBaselinePolicy {
                id,
                reason: format!("baseline ID must start with `{RESERVED_BUILTIN_ID_PREFIX}`"),
            });
        }
        Ok(Self { id, source })
    }
}

/// Uncompiled two-tier policy bundle: immutable baseline `forbid`s + custom policies + optional schema.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PolicyBundle {
    baseline_forbids: Vec<BaselinePolicy>,
    custom_policies: String,
    schema_src: Option<String>,
    limits: EvaluationLimits,
    fail_closed_on_eval_errors: bool,
}

impl PolicyBundle {
    /// Creates a new [`PolicyBundle`] with custom Cedar policy text and default limits.
    #[must_use]
    pub fn new(custom_policies: impl Into<String>) -> Self {
        Self {
            baseline_forbids: Vec::new(),
            custom_policies: custom_policies.into(),
            schema_src: None,
            limits: EvaluationLimits::default(),
            fail_closed_on_eval_errors: true,
        }
    }

    /// Adds a single immutable baseline `forbid` policy.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidBaselinePolicy`] if `id` or `source` is invalid.
    pub fn with_baseline_forbid(
        mut self,
        id: impl Into<String>,
        source: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        self.baseline_forbids.push(BaselinePolicy::new(id, source)?);
        Ok(self)
    }

    /// Appends multiple immutable baseline `forbid` policies.
    #[must_use]
    pub fn with_baseline_policies(mut self, baselines: Vec<BaselinePolicy>) -> Self {
        self.baseline_forbids.extend(baselines);
        self
    }

    /// Attaches a Cedar schema (`.cedarschema` human-readable or JSON starting with `{`).
    #[must_use]
    pub fn with_schema(mut self, schema_src: impl Into<String>) -> Self {
        self.schema_src = Some(schema_src.into());
        self
    }

    /// Sets bounded DoS [`EvaluationLimits`] enforced at compile time and evaluation time.
    #[must_use]
    pub const fn with_limits(mut self, limits: EvaluationLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Configures whether runtime Cedar evaluation errors force `Deny` (default: `true`).
    #[must_use]
    pub const fn with_fail_closed_on_eval_errors(mut self, fail_closed: bool) -> Self {
        self.fail_closed_on_eval_errors = fail_closed;
        self
    }

    /// Computes the deterministic SHA-256 hex digest pinning this bundle (including baselines,
    /// custom policies, schema, limits, and `fail_closed_on_eval_errors`).
    #[must_use]
    pub fn bundle_hash(&self) -> String {
        compute_bundle_hash(
            &self.baseline_forbids,
            &self.custom_policies,
            self.schema_src.as_deref(),
            self.limits,
            self.fail_closed_on_eval_errors,
        )
    }

    /// Compiles and strictly validates this bundle into a pinned [`CompiledBundle`].
    ///
    /// # Errors
    ///
    /// Fails closed on policy byte/count limits, parse errors, non-`forbid` baselines, reserved
    /// policy ID collisions, schema parse errors, or strict schema validation failures.
    pub fn compile(&self) -> Result<CompiledBundle, PolicyError> {
        CompiledBundle::compile(
            &self.baseline_forbids,
            &self.custom_policies,
            self.schema_src.as_deref(),
            self.limits,
            self.fail_closed_on_eval_errors,
        )
    }

    /// Compiles this bundle through a content-addressed [`BundleCache`], reusing an existing
    /// compiled bundle when its deterministic SHA-256 `bundle_hash` matches.
    ///
    /// # Errors
    ///
    /// Fails closed on policy byte/count limits, parse errors, non-`forbid` baselines, reserved
    /// policy ID collisions, schema parse errors, or strict schema validation failures.
    pub fn compile_cached(
        &self,
        cache: &dyn BundleCache,
    ) -> Result<Arc<CompiledBundle>, PolicyError> {
        crate::cache::compile_with_cache(self, cache)
    }
}

/// Immutable, validated, SHA-256-pinned Cedar policy bundle ready for evaluation.
#[derive(Clone, Debug)]
pub struct CompiledBundle {
    policy_set: PolicySet,
    schema: Option<Schema>,
    limits: EvaluationLimits,
    fail_closed_on_eval_errors: bool,
    bundle_hash: String,
    baseline_forbids: Vec<BaselinePolicy>,
    schema_src: Option<String>,
    policy_count: usize,
}

impl CompiledBundle {
    /// Compiles baseline `forbid`s, custom Cedar policies, and an optional schema with fail-closed validation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if any limit, parse, reserved-ID, baseline effect, or schema check fails.
    pub fn compile(
        baseline_forbids: &[BaselinePolicy],
        custom_policies: &str,
        schema_src: Option<&str>,
        limits: EvaluationLimits,
        fail_closed_on_eval_errors: bool,
    ) -> Result<Self, PolicyError> {
        let mut total_policy_bytes = custom_policies.len();
        for baseline in baseline_forbids {
            total_policy_bytes = total_policy_bytes.saturating_add(baseline.source.len());
        }
        limits.check_policy_bytes(total_policy_bytes)?;
        if let Some(schema) = schema_src {
            limits.check_schema_bytes(schema.len())?;
        }

        let custom_set =
            PolicySet::from_str_with_depth_limit(custom_policies, POLICY_PARSE_DEPTH_LIMIT)
                .map_err(|err| PolicyError::PolicyParse(err.to_string()))?;

        if custom_set.templates().next().is_some() {
            return Err(PolicyError::PolicyParse(
                "policy templates are not supported; supply concrete policies".to_owned(),
            ));
        }

        let custom_count = custom_set.policies().count();
        let total_count = baseline_forbids.len().saturating_add(custom_count);
        limits.check_policy_count(total_count)?;

        let mut combined = PolicySet::new();
        let mut seen_baseline_ids = BTreeSet::new();

        for baseline in baseline_forbids {
            validate_non_empty("baseline_policy.id", &baseline.id)?;
            if !baseline.id.starts_with(RESERVED_BUILTIN_ID_PREFIX) {
                return Err(PolicyError::InvalidBaselinePolicy {
                    id: baseline.id.clone(),
                    reason: format!("baseline ID must start with `{RESERVED_BUILTIN_ID_PREFIX}`"),
                });
            }
            if !seen_baseline_ids.insert(baseline.id.as_str()) {
                return Err(PolicyError::InvalidBaselinePolicy {
                    id: baseline.id.clone(),
                    reason: "duplicate baseline policy ID".to_owned(),
                });
            }

            let parsed_set =
                PolicySet::from_str_with_depth_limit(&baseline.source, POLICY_PARSE_DEPTH_LIMIT)
                    .map_err(|err| PolicyError::InvalidBaselinePolicy {
                        id: baseline.id.clone(),
                        reason: err.to_string(),
                    })?;
            if parsed_set.templates().next().is_some() {
                return Err(PolicyError::InvalidBaselinePolicy {
                    id: baseline.id.clone(),
                    reason: "baseline policy templates are not supported".to_owned(),
                });
            }
            let mut policies = parsed_set.policies();
            let Some(first) = policies.next() else {
                return Err(PolicyError::InvalidBaselinePolicy {
                    id: baseline.id.clone(),
                    reason: "baseline policy source must contain exactly one policy".to_owned(),
                });
            };
            if policies.next().is_some() {
                return Err(PolicyError::InvalidBaselinePolicy {
                    id: baseline.id.clone(),
                    reason: "baseline policy source must contain exactly one policy".to_owned(),
                });
            }
            let parsed = first.new_id(PolicyId::new(&baseline.id));

            if parsed.effect() != Effect::Forbid {
                return Err(PolicyError::InvalidBaselinePolicy {
                    id: baseline.id.clone(),
                    reason: "baseline policies MUST be `forbid` invariants".to_owned(),
                });
            }

            combined
                .add(parsed)
                .map_err(|err| PolicyError::InvalidBaselinePolicy {
                    id: baseline.id.clone(),
                    reason: err.to_string(),
                })?;
        }

        for policy in custom_set.policies() {
            let pid = policy.id().to_string();
            if pid.starts_with(RESERVED_BUILTIN_ID_PREFIX) {
                return Err(PolicyError::ReservedPolicyId { id: pid });
            }
            if let Some(annotated_id) = policy.annotation("id") {
                if annotated_id.starts_with(RESERVED_BUILTIN_ID_PREFIX) {
                    return Err(PolicyError::ReservedPolicyId {
                        id: annotated_id.to_owned(),
                    });
                }
            }
            combined
                .add(policy.clone())
                .map_err(|err| PolicyError::PolicyParse(err.to_string()))?;
        }

        let schema = match schema_src {
            Some(src) => {
                let parsed_schema = parse_schema(src)?;
                let validator = Validator::new(parsed_schema.clone());
                let validation = validator.validate(&combined, ValidationMode::Strict);
                if !validation.validation_passed() {
                    let mut errs: Vec<String> = validation
                        .validation_errors()
                        .map(ToString::to_string)
                        .collect();
                    errs.sort();
                    return Err(PolicyError::SchemaValidation(errs.join("; ")));
                }
                Some(parsed_schema)
            }
            None => None,
        };

        let bundle_hash = compute_bundle_hash(
            baseline_forbids,
            custom_policies,
            schema_src,
            limits,
            fail_closed_on_eval_errors,
        );

        Ok(Self {
            policy_set: combined,
            schema,
            limits,
            fail_closed_on_eval_errors,
            bundle_hash,
            baseline_forbids: baseline_forbids.to_vec(),
            schema_src: schema_src.map(ToOwned::to_owned),
            policy_count: total_count,
        })
    }

    /// Returns the deterministic SHA-256 hex digest pinning this compiled bundle.
    #[must_use]
    pub fn bundle_hash(&self) -> &str {
        &self.bundle_hash
    }

    /// Returns total number of compiled policies (baseline + custom).
    #[must_use]
    pub const fn policy_count(&self) -> usize {
        self.policy_count
    }

    /// Returns the [`EvaluationLimits`] enforced by this bundle.
    #[must_use]
    pub const fn limits(&self) -> EvaluationLimits {
        self.limits
    }

    /// Returns whether runtime evaluation errors force `Deny`.
    #[must_use]
    pub const fn fail_closed_on_eval_errors(&self) -> bool {
        self.fail_closed_on_eval_errors
    }

    /// Returns the compiled Cedar [`PolicySet`].
    #[must_use]
    pub const fn policy_set(&self) -> &PolicySet {
        &self.policy_set
    }

    /// Returns the optional compiled Cedar [`Schema`].
    #[must_use]
    pub const fn schema(&self) -> Option<&Schema> {
        self.schema.as_ref()
    }

    /// Returns the immutable baseline `forbid` specifications pinned into this bundle.
    #[must_use]
    pub fn baseline_forbids(&self) -> &[BaselinePolicy] {
        &self.baseline_forbids
    }

    /// Returns the optional schema source string pinned into this bundle.
    #[must_use]
    pub fn schema_src(&self) -> Option<&str> {
        self.schema_src.as_deref()
    }
}

/// Parses a Cedar schema in either human-readable `.cedarschema` or JSON syntax.
///
/// Built-in domain pack schemas are served from a process-local `OnceLock` cache.
///
/// # Errors
///
/// Returns [`PolicyError::SchemaParse`] on empty or invalid schema syntax.
pub fn parse_schema(schema_src: &str) -> Result<Schema, PolicyError> {
    if let Some(cached) = crate::cache::cached_builtin_schema(schema_src) {
        return Ok(cached);
    }
    parse_schema_uncached(schema_src)
}

pub(crate) fn parse_schema_uncached(schema_src: &str) -> Result<Schema, PolicyError> {
    let trimmed = schema_src.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::SchemaParse(
            "Cedar schema source must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with('{') {
        Schema::from_json_str(trimmed).map_err(|err| PolicyError::SchemaParse(err.to_string()))
    } else {
        let (schema, _warnings) = Schema::from_cedarschema_str(trimmed)
            .map_err(|err| PolicyError::SchemaParse(err.to_string()))?;
        Ok(schema)
    }
}

fn compute_bundle_hash(
    baseline_forbids: &[BaselinePolicy],
    custom_policies: &str,
    schema_src: Option<&str>,
    limits: EvaluationLimits,
    fail_closed_on_eval_errors: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"omni-policy-bundle-v2\0");

    let mut sorted_baselines: Vec<(&str, &str)> = baseline_forbids
        .iter()
        .map(|b| (b.id.as_str(), b.source.as_str()))
        .collect();
    sorted_baselines.sort_unstable();

    hash_u64(&mut hasher, sorted_baselines.len() as u64);
    for (id, src) in sorted_baselines {
        hash_str(&mut hasher, id);
        hash_str(&mut hasher, src);
    }

    hash_str(&mut hasher, custom_policies);
    match schema_src {
        Some(schema) => {
            hasher.update([1u8]);
            hash_str(&mut hasher, schema);
        }
        None => {
            hasher.update([0u8]);
        }
    }

    hasher.update([u8::from(fail_closed_on_eval_errors)]);
    hash_u64(&mut hasher, limits.max_policy_bytes as u64);
    hash_u64(&mut hasher, limits.max_policy_count as u64);
    hash_u64(&mut hasher, limits.max_entities as u64);
    hash_u64(&mut hasher, limits.max_context_attrs as u64);
    hash_u64(&mut hasher, limits.max_context_depth as u64);

    hex::encode(hasher.finalize())
}

fn hash_u64(hasher: &mut Sha256, value: u64) {
    hasher.update(value.to_le_bytes());
}

fn hash_str(hasher: &mut Sha256, value: &str) {
    hash_u64(hasher, value.len() as u64);
    hasher.update(value.as_bytes());
}
