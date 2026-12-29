// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Input deserialization, tagged `AttrValue` depth enforcement, and non-echoing error sanitization.

use std::collections::BTreeMap;

use omni_policy::{
    ActionSpec, AttrValue, BaselinePolicy, DecisionEffect, EntitySpec, EvaluationLimits,
    PolicyBundle, PolicyDecision, PolicyError, PolicyRequest, ShadowDiff,
};
use serde::Deserialize;

pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;

pub const ERR_INPUT_TOO_LARGE: &str = "input exceeds 4 MiB byte limit";
pub const ERR_INVALID_BUNDLE_JSON: &str = "invalid bundle JSON";
pub const ERR_INVALID_REQUEST_JSON: &str = "invalid request JSON";
pub const ERR_INVALID_BATCH_JSON: &str = "invalid requests array JSON";
pub const ERR_BATCH_TOO_LARGE: &str = "batch request count exceeds maximum of 1000";
const ERR_NON_INT_NUMBER: &str = "Cedar numeric attributes must be signed 64-bit integers";
const ERR_NULL_ATTR: &str = "Cedar attributes do not support null values";
const ERR_TAGGED_ATTR: &str = "invalid tagged Cedar attribute value";
pub const ERR_ENGINE_INIT_FAILED: &str = "failed to compile Cedar policy bundle";
const ERR_RESERVED_ATTRIBUTE: &str =
    "reserved security attribute cannot be supplied as a custom attribute";
const ERR_RESERVED_POLICY_ID: &str = "custom policy attempted to use reserved built-in policy ID";
const ERR_INVALID_BASELINE_POLICY: &str = "invalid baseline policy";
const ERR_POLICY_PARSE: &str = "failed to parse Cedar policy set";
const ERR_SCHEMA_PARSE: &str = "failed to parse Cedar schema";
const ERR_SCHEMA_VALIDATION: &str = "Cedar policy validation against schema failed";
const ERR_EVALUATION_SETUP: &str = "failed to construct Cedar evaluation inputs";
const ERR_EVALUATION_RUNTIME: &str = "Cedar policy evaluation error";
const ERR_LOCK_POISONED: &str = "policy engine state lock was poisoned";

#[derive(Debug, Deserialize)]
struct WasmBundleInput {
    #[serde(default)]
    baseline_forbids: Vec<BaselinePolicy>,
    #[serde(default)]
    custom_policies: String,
    #[serde(default)]
    schema_src: Option<String>,
    #[serde(default)]
    limits: Option<EvaluationLimits>,
    #[serde(default = "default_true")]
    fail_closed_on_eval_errors: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum WasmParentInput {
    Tuple(String, String),
    Object {
        #[serde(rename = "type", alias = "entity_type")]
        entity_type: String,
        id: String,
    },
}

#[derive(Debug, Deserialize)]
struct WasmEntityInput {
    #[serde(rename = "type", alias = "entity_type")]
    entity_type: String,
    id: String,
    #[serde(default)]
    parents: Vec<WasmParentInput>,
    #[serde(default)]
    attrs: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum WasmActionInput {
    Simple(String),
    Typed {
        #[serde(
            rename = "type",
            alias = "action_type",
            default = "default_action_type"
        )]
        action_type: String,
        #[serde(alias = "id")]
        name: String,
    },
}

fn default_action_type() -> String {
    "Action".to_owned()
}

#[derive(Debug, Deserialize)]
pub struct WasmRequestInput {
    principal: WasmEntityInput,
    action: WasmActionInput,
    resource: WasmEntityInput,
    #[serde(default)]
    extra_entities: Vec<WasmEntityInput>,
    #[serde(default)]
    context: BTreeMap<String, serde_json::Value>,
}

pub fn check_input_bytes(input: &str) -> Result<(), PolicyError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(PolicyError::LimitExceeded {
            limit: "max_wasm_input_bytes",
            actual: input.len(),
            max: MAX_INPUT_BYTES,
        });
    }
    Ok(())
}

pub fn sanitize_policy_error(err: &PolicyError) -> String {
    match err {
        PolicyError::InvalidIdentifier { field, .. } => format!("invalid identifier for `{field}`"),
        PolicyError::ReservedAttribute { .. } => ERR_RESERVED_ATTRIBUTE.to_owned(),
        PolicyError::ReservedPolicyId { .. } => ERR_RESERVED_POLICY_ID.to_owned(),
        PolicyError::InvalidBaselinePolicy { .. } => ERR_INVALID_BASELINE_POLICY.to_owned(),
        PolicyError::PolicyParse(msg) => {
            if msg == ERR_INVALID_BUNDLE_JSON {
                ERR_INVALID_BUNDLE_JSON.to_owned()
            } else {
                ERR_POLICY_PARSE.to_owned()
            }
        }
        PolicyError::SchemaParse(_) => ERR_SCHEMA_PARSE.to_owned(),
        PolicyError::SchemaValidation(_) => ERR_SCHEMA_VALIDATION.to_owned(),
        PolicyError::LimitExceeded { limit, actual, max } => {
            format!("policy limit `{limit}` exceeded: actual {actual} > max {max}")
        }
        PolicyError::EvaluationSetup(msg) => match msg.as_str() {
            ERR_INVALID_REQUEST_JSON | ERR_NON_INT_NUMBER | ERR_NULL_ATTR | ERR_TAGGED_ATTR => {
                msg.clone()
            }
            _ => ERR_EVALUATION_SETUP.to_owned(),
        },
        PolicyError::LockPoisoned => ERR_LOCK_POISONED.to_owned(),
    }
}

pub fn sanitize_decision(mut decision: PolicyDecision) -> PolicyDecision {
    if !decision.errors.is_empty() {
        decision.errors = vec![ERR_EVALUATION_RUNTIME.to_owned()];
    }
    decision
}

pub fn sanitize_shadow_diff(diff: ShadowDiff) -> ShadowDiff {
    ShadowDiff {
        primary: sanitize_decision(diff.primary),
        shadow: sanitize_decision(diff.shadow),
        ..diff
    }
}

pub fn fail_closed_decision(bundle_hash: String, message: String) -> PolicyDecision {
    PolicyDecision {
        effect: DecisionEffect::Deny,
        require_approval: false,
        approval_reasons: Vec::new(),
        matched_forbids: Vec::new(),
        matched_permits: Vec::new(),
        bundle_hash,
        evaluation_us: 0,
        errors: vec![message],
    }
}

fn is_matching_tagged_attr(tag: &str, inner: &serde_json::Value) -> bool {
    match tag {
        "bool" => inner.is_boolean(),
        "long" => inner.is_number(),
        "string" => inner.is_string(),
        "entity_ref" => inner.as_object().is_some_and(|obj| {
            obj.len() == 2
                && obj
                    .get("entity_type")
                    .is_some_and(serde_json::Value::is_string)
                && obj.get("id").is_some_and(serde_json::Value::is_string)
        }),
        "set" => inner.is_array(),
        "record" => inner.is_object(),
        _ => false,
    }
}

fn convert_tagged_attr_value(
    tag: &str,
    inner: serde_json::Value,
    depth: usize,
) -> Result<AttrValue, PolicyError> {
    match tag {
        "bool" => match inner {
            serde_json::Value::Bool(b) => Ok(AttrValue::Bool(b)),
            _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
        },
        "long" => match inner {
            serde_json::Value::Number(n) => n
                .as_i64()
                .map(AttrValue::Long)
                .ok_or_else(|| PolicyError::EvaluationSetup(ERR_NON_INT_NUMBER.to_owned())),
            _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
        },
        "string" => match inner {
            serde_json::Value::String(s) => Ok(AttrValue::String(s)),
            _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
        },
        "entity_ref" => match inner {
            serde_json::Value::Object(mut obj) if obj.len() == 2 => {
                match (obj.remove("entity_type"), obj.remove("id")) {
                    (
                        Some(serde_json::Value::String(entity_type)),
                        Some(serde_json::Value::String(id)),
                    ) => AttrValue::entity_ref(entity_type, id),
                    _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
                }
            }
            _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
        },
        "set" => match inner {
            serde_json::Value::Array(items) => {
                let mut converted = Vec::with_capacity(items.len());
                for item in items {
                    converted.push(json_to_attr_value(item, depth.saturating_add(1))?);
                }
                Ok(AttrValue::Set(converted))
            }
            _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
        },
        "record" => match inner {
            serde_json::Value::Object(map) => {
                let mut record = BTreeMap::new();
                for (k, v) in map {
                    record.insert(k, json_to_attr_value(v, depth.saturating_add(1))?);
                }
                Ok(AttrValue::Record(record))
            }
            _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
        },
        _ => Err(PolicyError::EvaluationSetup(ERR_TAGGED_ATTR.to_owned())),
    }
}

fn json_to_attr_value(value: serde_json::Value, depth: usize) -> Result<AttrValue, PolicyError> {
    if depth > MAX_JSON_DEPTH {
        return Err(PolicyError::LimitExceeded {
            limit: "max_context_depth",
            actual: depth,
            max: MAX_JSON_DEPTH,
        });
    }

    match value {
        serde_json::Value::Bool(b) => Ok(AttrValue::Bool(b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(AttrValue::Long(i))
            } else {
                Err(PolicyError::EvaluationSetup(ERR_NON_INT_NUMBER.to_owned()))
            }
        }
        serde_json::Value::String(s) => Ok(AttrValue::String(s)),
        serde_json::Value::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for item in items {
                converted.push(json_to_attr_value(item, depth.saturating_add(1))?);
            }
            Ok(AttrValue::Set(converted))
        }
        serde_json::Value::Object(mut map) => {
            let is_tagged = map.len() == 2
                && match (
                    map.get("type").and_then(serde_json::Value::as_str),
                    map.get("value"),
                ) {
                    (Some(tag), Some(inner)) => is_matching_tagged_attr(tag, inner),
                    _ => false,
                };
            if is_tagged {
                if let (Some(serde_json::Value::String(tag)), Some(inner)) =
                    (map.remove("type"), map.remove("value"))
                {
                    return convert_tagged_attr_value(&tag, inner, depth);
                }
            }
            let mut record = BTreeMap::new();
            for (k, v) in map {
                record.insert(k, json_to_attr_value(v, depth.saturating_add(1))?);
            }
            Ok(AttrValue::Record(record))
        }
        serde_json::Value::Null => Err(PolicyError::EvaluationSetup(ERR_NULL_ATTR.to_owned())),
    }
}

fn build_entity_spec(input: WasmEntityInput) -> Result<EntitySpec, PolicyError> {
    let mut entity = EntitySpec::new(input.entity_type, input.id)?;
    for parent in input.parents {
        let (ptype, pid) = match parent {
            WasmParentInput::Tuple(t, id) => (t, id),
            WasmParentInput::Object { entity_type, id } => (entity_type, id),
        };
        entity = entity.with_parent(ptype, pid)?;
    }
    for (k, v) in input.attrs {
        let attr = json_to_attr_value(v, 1)?;
        entity = entity.with_attr(k, attr)?;
    }
    Ok(entity)
}

fn build_action_spec(input: WasmActionInput) -> Result<ActionSpec, PolicyError> {
    match input {
        WasmActionInput::Simple(name) => ActionSpec::new(name),
        WasmActionInput::Typed { action_type, name } => ActionSpec::with_type(action_type, name),
    }
}

pub fn build_policy_request(input: WasmRequestInput) -> Result<PolicyRequest, PolicyError> {
    let principal = build_entity_spec(input.principal)?;
    let action = build_action_spec(input.action)?;
    let resource = build_entity_spec(input.resource)?;
    let mut req = PolicyRequest::new(principal, action, resource);
    for extra in input.extra_entities {
        req = req.with_entity(build_entity_spec(extra)?);
    }
    for (k, v) in input.context {
        let attr = json_to_attr_value(v, 1)?;
        req = req.with_context(k, attr)?;
    }
    Ok(req)
}

pub fn parse_bundle_input(bundle_json: &str) -> Result<PolicyBundle, PolicyError> {
    check_input_bytes(bundle_json)?;
    let input: WasmBundleInput = serde_json::from_str(bundle_json)
        .map_err(|_| PolicyError::PolicyParse(ERR_INVALID_BUNDLE_JSON.to_owned()))?;

    let mut bundle = PolicyBundle::new(input.custom_policies)
        .with_fail_closed_on_eval_errors(input.fail_closed_on_eval_errors);
    for baseline in input.baseline_forbids {
        bundle = bundle.with_baseline_forbid(baseline.id, baseline.source)?;
    }
    if let Some(schema) = input.schema_src {
        bundle = bundle.with_schema(schema);
    }
    if let Some(mut limits) = input.limits {
        let ceiling = EvaluationLimits::default();
        limits.max_policy_bytes = limits.max_policy_bytes.min(ceiling.max_policy_bytes);
        limits.max_policy_count = limits.max_policy_count.min(ceiling.max_policy_count);
        limits.max_entities = limits.max_entities.min(ceiling.max_entities);
        limits.max_context_attrs = limits.max_context_attrs.min(ceiling.max_context_attrs);
        limits.max_context_depth = limits.max_context_depth.min(MAX_JSON_DEPTH);
        bundle = bundle.with_limits(limits);
    }
    Ok(bundle)
}
