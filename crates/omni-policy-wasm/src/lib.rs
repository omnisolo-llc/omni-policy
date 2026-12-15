// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! WebAssembly bindings for the canonical [`omni_policy`] AWS Cedar authorization engine.
//!
//! All policy parsing, baseline `forbid` pinning, strict schema validation, DoS limit checks,
//! and Cedar authorization delegate directly to `omni_policy` with zero duplicated logic.
//! Every exported evaluation function enforces a strict 4 MiB input cap, fails closed to
//! `DecisionEffect::Deny` on malformed input or runtime errors, never echoes raw JSON/secret
//! input in parse errors, and never panics.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use omni_policy::{
    ActionSpec, AttrValue, BaselinePolicy, DecisionEffect, EntitySpec, EvaluationLimits,
    PolicyBundle, PolicyDecision, PolicyEngine, PolicyError, PolicyRequest, ShadowDiff,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_BATCH_REQUESTS: usize = 1_000;
const MAX_JSON_DEPTH: usize = 32;

const ERR_INPUT_TOO_LARGE: &str = "input exceeds 4 MiB byte limit";
const ERR_INVALID_BUNDLE_JSON: &str = "invalid bundle JSON";
const ERR_INVALID_REQUEST_JSON: &str = "invalid request JSON";
const ERR_INVALID_BATCH_JSON: &str = "invalid requests array JSON";
const ERR_BATCH_TOO_LARGE: &str = "batch request count exceeds maximum of 1000";
const ERR_NON_INT_NUMBER: &str = "Cedar numeric attributes must be signed 64-bit integers";
const ERR_NULL_ATTR: &str = "Cedar attributes do not support null values";
const ERR_ENGINE_INIT_FAILED: &str = "failed to compile Cedar policy bundle";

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
struct WasmRequestInput {
    principal: WasmEntityInput,
    action: WasmActionInput,
    resource: WasmEntityInput,
    #[serde(default)]
    extra_entities: Vec<WasmEntityInput>,
    #[serde(default)]
    context: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct ValidationResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct BatchResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_hash: Option<String>,
    decisions: Vec<PolicyDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ShadowResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<ShadowDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReloadResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn check_input_bytes(input: &str) -> Result<(), PolicyError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(PolicyError::LimitExceeded {
            limit: "max_wasm_input_bytes",
            actual: input.len(),
            max: MAX_INPUT_BYTES,
        });
    }
    Ok(())
}

fn fail_closed_decision(bundle_hash: String, message: String) -> PolicyDecision {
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

fn serialize_json_or_deny<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| {
        r#"{"effect":"deny","require_approval":false,"approval_reasons":[],"matched_forbids":[],"matched_permits":[],"bundle_hash":"","evaluation_us":0,"errors":["serialization error"]}"#.to_owned()
    })
}

fn json_to_attr_value(value: serde_json::Value, depth: usize) -> Result<AttrValue, PolicyError> {
    if depth > MAX_JSON_DEPTH {
        return Err(PolicyError::LimitExceeded {
            limit: "max_context_depth",
            actual: depth,
            max: MAX_JSON_DEPTH,
        });
    }

    if let serde_json::Value::Object(ref map) = value {
        if map.len() == 2 && map.contains_key("type") && map.contains_key("value") {
            if let Ok(tagged) = serde_json::from_value::<AttrValue>(value.clone()) {
                return Ok(tagged);
            }
        }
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
        serde_json::Value::Object(map) => {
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

fn build_policy_request(input: WasmRequestInput) -> Result<PolicyRequest, PolicyError> {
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

fn parse_bundle_input(bundle_json: &str) -> Result<PolicyBundle, PolicyError> {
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
    if let Some(limits) = input.limits {
        bundle = bundle.with_limits(limits);
    }
    Ok(bundle)
}

fn evaluate_engine_request(engine: &PolicyEngine, request_json: &str) -> PolicyDecision {
    let bundle_hash = engine.bundle_hash();
    if check_input_bytes(request_json).is_err() {
        return fail_closed_decision(bundle_hash, ERR_INPUT_TOO_LARGE.to_owned());
    }
    let parsed: WasmRequestInput = match serde_json::from_str(request_json) {
        Ok(req) => req,
        Err(_) => return fail_closed_decision(bundle_hash, ERR_INVALID_REQUEST_JSON.to_owned()),
    };
    let req = match build_policy_request(parsed) {
        Ok(r) => r,
        Err(err) => return fail_closed_decision(bundle_hash, err.to_string()),
    };
    match engine.evaluate(&req) {
        Ok(decision) => decision,
        Err(err) => fail_closed_decision(bundle_hash, err.to_string()),
    }
}

fn evaluate_engine_batch(engine: &PolicyEngine, requests_json: &str) -> BatchResponse {
    let bundle_hash = engine.bundle_hash();
    if check_input_bytes(requests_json).is_err() {
        return BatchResponse {
            ok: false,
            bundle_hash: Some(bundle_hash),
            decisions: Vec::new(),
            error: Some(ERR_INPUT_TOO_LARGE.to_owned()),
        };
    }
    let raw_requests: Vec<serde_json::Value> = match serde_json::from_str(requests_json) {
        Ok(reqs) => reqs,
        Err(_) => {
            return BatchResponse {
                ok: false,
                bundle_hash: Some(bundle_hash),
                decisions: Vec::new(),
                error: Some(ERR_INVALID_BATCH_JSON.to_owned()),
            };
        }
    };
    if raw_requests.len() > MAX_BATCH_REQUESTS {
        return BatchResponse {
            ok: false,
            bundle_hash: Some(bundle_hash),
            decisions: Vec::new(),
            error: Some(ERR_BATCH_TOO_LARGE.to_owned()),
        };
    }

    let mut decisions = Vec::with_capacity(raw_requests.len());
    for raw in raw_requests {
        let decision = match serde_json::from_value::<WasmRequestInput>(raw) {
            Ok(parsed) => match build_policy_request(parsed) {
                Ok(req) => match engine.evaluate(&req) {
                    Ok(d) => d,
                    Err(err) => fail_closed_decision(bundle_hash.clone(), err.to_string()),
                },
                Err(err) => fail_closed_decision(bundle_hash.clone(), err.to_string()),
            },
            Err(_) => {
                fail_closed_decision(bundle_hash.clone(), ERR_INVALID_REQUEST_JSON.to_owned())
            }
        };
        decisions.push(decision);
    }

    BatchResponse {
        ok: true,
        bundle_hash: Some(bundle_hash),
        decisions,
        error: None,
    }
}

/// Validates and compiles a two-tier Cedar policy bundle, returning JSON `{ ok, bundle_hash, policy_count, error }`.
#[wasm_bindgen(js_name = validatePolicies)]
#[must_use]
pub fn validate_policies(bundle_json: &str) -> String {
    let response = match parse_bundle_input(bundle_json).and_then(|b| b.compile()) {
        Ok(compiled) => ValidationResponse {
            ok: true,
            bundle_hash: Some(compiled.bundle_hash().to_owned()),
            policy_count: Some(compiled.policy_count()),
            error: None,
        },
        Err(err) => ValidationResponse {
            ok: false,
            bundle_hash: None,
            policy_count: None,
            error: Some(err.to_string()),
        },
    };
    serialize_json_or_deny(&response)
}

/// Evaluates a single authorization request against a policy bundle.
/// Always fails closed to `Deny` with diagnostic `errors` on malformed input or compile/eval errors.
#[wasm_bindgen(js_name = evaluate)]
#[must_use]
pub fn evaluate(bundle_json: &str, request_json: &str) -> String {
    let decision = match parse_bundle_input(bundle_json).and_then(PolicyEngine::new) {
        Ok(engine) => evaluate_engine_request(&engine, request_json),
        Err(err) => fail_closed_decision(String::new(), err.to_string()),
    };
    serialize_json_or_deny(&decision)
}

/// Alias for [`evaluate`] matching standard Cedar `isAuthorized` naming.
#[wasm_bindgen(js_name = isAuthorized)]
#[must_use]
pub fn is_authorized(bundle_json: &str, request_json: &str) -> String {
    evaluate(bundle_json, request_json)
}

/// Compiles `bundle_json` once and evaluates an array of up to 1,000 requests in one WASM call.
#[wasm_bindgen(js_name = evaluateBatch)]
#[must_use]
pub fn evaluate_batch(bundle_json: &str, requests_json: &str) -> String {
    if check_input_bytes(requests_json).is_err() {
        return serialize_json_or_deny(&BatchResponse {
            ok: false,
            bundle_hash: None,
            decisions: Vec::new(),
            error: Some(ERR_INPUT_TOO_LARGE.to_owned()),
        });
    }
    let response = match parse_bundle_input(bundle_json).and_then(PolicyEngine::new) {
        Ok(engine) => evaluate_engine_batch(&engine, requests_json),
        Err(err) => {
            let err_msg = err.to_string();
            let count = serde_json::from_str::<Vec<serde_json::Value>>(requests_json)
                .map(|v| v.len().min(MAX_BATCH_REQUESTS))
                .unwrap_or(0);
            let decisions = (0..count)
                .map(|_| fail_closed_decision(String::new(), err_msg.clone()))
                .collect();
            BatchResponse {
                ok: false,
                bundle_hash: None,
                decisions,
                error: Some(err_msg),
            }
        }
    };
    serialize_json_or_deny(&response)
}

/// Evaluates a request against both the active bundle and candidate `shadow_custom_policies`.
#[wasm_bindgen(js_name = evaluateWithShadow)]
#[must_use]
pub fn evaluate_with_shadow(
    bundle_json: &str,
    shadow_custom_policies: &str,
    request_json: &str,
) -> String {
    let response = (|| -> Result<ShadowDiff, PolicyError> {
        check_input_bytes(shadow_custom_policies)?;
        check_input_bytes(request_json)?;
        let engine = PolicyEngine::new(parse_bundle_input(bundle_json)?)?;
        let shadow = engine.compile_shadow(shadow_custom_policies)?;
        let parsed: WasmRequestInput = serde_json::from_str(request_json)
            .map_err(|_| PolicyError::EvaluationSetup(ERR_INVALID_REQUEST_JSON.to_owned()))?;
        let req = build_policy_request(parsed)?;
        engine.evaluate_with_shadow(&req, &shadow)
    })();

    let out = match response {
        Ok(diff) => ShadowResponse {
            ok: true,
            diff: Some(diff),
            error: None,
        },
        Err(err) => ShadowResponse {
            ok: false,
            diff: None,
            error: Some(err.to_string()),
        },
    };
    serialize_json_or_deny(&out)
}

/// Reusable compiled Cedar [`PolicyEngine`] held in WASM linear memory for repeated low-latency
/// edge evaluations without recompiling policies per request.
#[wasm_bindgen]
#[derive(Debug)]
pub struct WasmPolicyEngine {
    inner: PolicyEngine,
}

#[wasm_bindgen]
impl WasmPolicyEngine {
    /// Compiles `bundle_json` into a reusable WASM engine instance.
    ///
    /// # Errors
    ///
    /// Throws a static `Error` (`JsError`) without echoing raw input if parsing or validation fails.
    #[wasm_bindgen(constructor)]
    pub fn new(bundle_json: &str) -> Result<Self, JsError> {
        if check_input_bytes(bundle_json).is_err() {
            return Err(JsError::new(ERR_INPUT_TOO_LARGE));
        }
        let bundle =
            parse_bundle_input(bundle_json).map_err(|_| JsError::new(ERR_INVALID_BUNDLE_JSON))?;
        let inner = PolicyEngine::new(bundle).map_err(|_| JsError::new(ERR_ENGINE_INIT_FAILED))?;
        Ok(Self { inner })
    }

    /// Returns the SHA-256 hex digest of the active compiled bundle.
    #[wasm_bindgen(js_name = bundleHash)]
    #[must_use]
    pub fn bundle_hash(&self) -> String {
        self.inner.bundle_hash()
    }

    /// Atomically hot-reloads custom policies while preserving immutable baseline `forbid`s and schema.
    #[wasm_bindgen(js_name = reloadCustomPolicies)]
    #[must_use]
    pub fn reload_custom_policies(&self, custom_policies: &str) -> String {
        let res = match check_input_bytes(custom_policies)
            .and_then(|()| self.inner.reload_custom_policies(custom_policies))
        {
            Ok(hash) => ReloadResponse {
                ok: true,
                bundle_hash: Some(hash),
                error: None,
            },
            Err(err) => ReloadResponse {
                ok: false,
                bundle_hash: None,
                error: Some(err.to_string()),
            },
        };
        serialize_json_or_deny(&res)
    }

    /// Evaluates a single request against the compiled engine (fail-closed `Deny` on error).
    #[wasm_bindgen(js_name = evaluate)]
    #[must_use]
    pub fn evaluate(&self, request_json: &str) -> String {
        let decision = evaluate_engine_request(&self.inner, request_json);
        serialize_json_or_deny(&decision)
    }

    /// Evaluates a batch of up to 1,000 requests against the compiled engine.
    #[wasm_bindgen(js_name = evaluateBatch)]
    #[must_use]
    pub fn evaluate_batch(&self, requests_json: &str) -> String {
        let response = evaluate_engine_batch(&self.inner, requests_json);
        serialize_json_or_deny(&response)
    }

    /// Dry-run shadow evaluation comparing active bundle vs `shadow_custom_policies`.
    #[wasm_bindgen(js_name = evaluateWithShadow)]
    #[must_use]
    pub fn evaluate_with_shadow(&self, shadow_custom_policies: &str, request_json: &str) -> String {
        let res = (|| -> Result<ShadowDiff, PolicyError> {
            check_input_bytes(shadow_custom_policies)?;
            check_input_bytes(request_json)?;
            let shadow = self.inner.compile_shadow(shadow_custom_policies)?;
            let parsed: WasmRequestInput = serde_json::from_str(request_json)
                .map_err(|_| PolicyError::EvaluationSetup(ERR_INVALID_REQUEST_JSON.to_owned()))?;
            let req = build_policy_request(parsed)?;
            self.inner.evaluate_with_shadow(&req, &shadow)
        })();
        let out = match res {
            Ok(diff) => ShadowResponse {
                ok: true,
                diff: Some(diff),
                error: None,
            },
            Err(err) => ShadowResponse {
                ok: false,
                diff: None,
                error: Some(err.to_string()),
            },
        };
        serialize_json_or_deny(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_evaluate_matches_canonical_allow_and_baseline_forbid() {
        let bundle = serde_json::json!({
            "baseline_forbids": [{
                "id": "omni_policy_builtin_cross_tenant",
                "source": "forbid(principal, action, resource) when { principal.tenant_id != resource.tenant_id };"
            }],
            "custom_policies": "permit(principal, action == Action::\"read\", resource);"
        })
        .to_string();

        let allow_req = serde_json::json!({
            "principal": { "type": "User", "id": "alice", "attrs": { "tenant_id": "acme" } },
            "action": "read",
            "resource": { "type": "Document", "id": "doc1", "attrs": { "tenant_id": "acme" } }
        })
        .to_string();

        let deny_req = serde_json::json!({
            "principal": { "type": "User", "id": "alice", "attrs": { "tenant_id": "acme" } },
            "action": "read",
            "resource": { "type": "Document", "id": "doc2", "attrs": { "tenant_id": "other" } }
        })
        .to_string();

        let allow_dec: PolicyDecision = serde_json::from_str(&evaluate(&bundle, &allow_req))
            .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(allow_dec.effect, DecisionEffect::Allow);

        let deny_dec: PolicyDecision = serde_json::from_str(&evaluate(&bundle, &deny_req))
            .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(deny_dec.effect, DecisionEffect::Deny);
        assert!(deny_dec.is_denied_by_builtin());
    }

    #[test]
    fn malformed_and_oversized_inputs_fail_closed_without_leaking_input() {
        let secret_marker = "SUPER_SECRET_CANARY_TOKEN_987654";
        let bad = format!("{{ \"secret\": \"{secret_marker}\"");
        let dec: PolicyDecision = serde_json::from_str(&evaluate(&bad, &bad))
            .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(dec.effect, DecisionEffect::Deny);
        assert!(!dec.errors.is_empty());
        assert!(dec.errors.iter().all(|e| !e.contains(secret_marker)));

        let oversized = "a".repeat(MAX_INPUT_BYTES + 1);
        let over_dec: PolicyDecision = serde_json::from_str(&evaluate(&oversized, "{}"))
            .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(over_dec.effect, DecisionEffect::Deny);
    }
}
