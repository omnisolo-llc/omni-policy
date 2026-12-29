// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! WebAssembly bindings for the canonical [`omni_policy`] AWS Cedar authorization engine.
//!
//! All policy parsing, baseline `forbid` pinning, strict schema validation, DoS limit checks,
//! and Cedar authorization delegate directly to `omni_policy` with zero duplicated logic.
//! Every exported evaluation function enforces a strict 4 MiB input cap, fails closed to
//! `DecisionEffect::Deny` on malformed input or runtime errors, never echoes raw JSON/secret
//! input in parse or runtime errors, and never panics.

#![forbid(unsafe_code)]

mod codec;

use codec::{
    build_policy_request, check_input_bytes, fail_closed_decision, parse_bundle_input,
    sanitize_decision, sanitize_policy_error, sanitize_shadow_diff, WasmRequestInput,
    ERR_BATCH_TOO_LARGE, ERR_ENGINE_INIT_FAILED, ERR_INPUT_TOO_LARGE, ERR_INVALID_BATCH_JSON,
    ERR_INVALID_BUNDLE_JSON, ERR_INVALID_REQUEST_JSON,
};
use omni_policy::{PolicyDecision, PolicyEngine, PolicyError, ShadowDiff};
use serde::Serialize;
use wasm_bindgen::prelude::*;

const MAX_BATCH_REQUESTS: usize = 1_000;

const FALLBACK_DENY_JSON: &str = r#"{"effect":"deny","require_approval":false,"approval_reasons":[],"matched_forbids":[],"matched_permits":[],"bundle_hash":"","evaluation_us":0,"errors":["serialization error"]}"#;
const FALLBACK_OBJECT_ERROR_JSON: &str = r#"{"ok":false,"error":"serialization error"}"#;
const FALLBACK_BATCH_ERROR_JSON: &str =
    r#"{"ok":false,"decisions":[],"error":"serialization error"}"#;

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

fn serialize_json_with_fallback<T: Serialize>(value: &T, fallback_json: &'static str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| fallback_json.to_owned())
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
        Err(err) => return fail_closed_decision(bundle_hash, sanitize_policy_error(&err)),
    };
    match engine.evaluate(&req) {
        Ok(decision) => sanitize_decision(decision),
        Err(err) => fail_closed_decision(bundle_hash, sanitize_policy_error(&err)),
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
                    Ok(d) => sanitize_decision(d),
                    Err(err) => {
                        fail_closed_decision(bundle_hash.clone(), sanitize_policy_error(&err))
                    }
                },
                Err(err) => fail_closed_decision(bundle_hash.clone(), sanitize_policy_error(&err)),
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
            error: Some(sanitize_policy_error(&err)),
        },
    };
    serialize_json_with_fallback(&response, FALLBACK_OBJECT_ERROR_JSON)
}

/// Evaluates a single authorization request against a policy bundle.
/// Always fails closed to `Deny` with static non-echoing `errors` on malformed input or compile/eval errors.
#[wasm_bindgen(js_name = evaluate)]
#[must_use]
pub fn evaluate(bundle_json: &str, request_json: &str) -> String {
    if check_input_bytes(request_json).is_err() {
        return serialize_json_with_fallback(
            &fail_closed_decision(String::new(), ERR_INPUT_TOO_LARGE.to_owned()),
            FALLBACK_DENY_JSON,
        );
    }
    let decision = match parse_bundle_input(bundle_json).and_then(PolicyEngine::new) {
        Ok(engine) => evaluate_engine_request(&engine, request_json),
        Err(err) => fail_closed_decision(String::new(), sanitize_policy_error(&err)),
    };
    serialize_json_with_fallback(&decision, FALLBACK_DENY_JSON)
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
        return serialize_json_with_fallback(
            &BatchResponse {
                ok: false,
                bundle_hash: None,
                decisions: Vec::new(),
                error: Some(ERR_INPUT_TOO_LARGE.to_owned()),
            },
            FALLBACK_BATCH_ERROR_JSON,
        );
    }
    let response = match parse_bundle_input(bundle_json).and_then(PolicyEngine::new) {
        Ok(engine) => evaluate_engine_batch(&engine, requests_json),
        Err(err) => BatchResponse {
            ok: false,
            bundle_hash: None,
            decisions: Vec::new(),
            error: Some(sanitize_policy_error(&err)),
        },
    };
    serialize_json_with_fallback(&response, FALLBACK_BATCH_ERROR_JSON)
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
        engine
            .evaluate_with_shadow(&req, &shadow)
            .map(sanitize_shadow_diff)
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
            error: Some(sanitize_policy_error(&err)),
        },
    };
    serialize_json_with_fallback(&out, FALLBACK_OBJECT_ERROR_JSON)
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
                error: Some(sanitize_policy_error(&err)),
            },
        };
        serialize_json_with_fallback(&res, FALLBACK_OBJECT_ERROR_JSON)
    }

    /// Evaluates a single request against the compiled engine (fail-closed `Deny` on error).
    #[wasm_bindgen(js_name = evaluate)]
    #[must_use]
    pub fn evaluate(&self, request_json: &str) -> String {
        let decision = evaluate_engine_request(&self.inner, request_json);
        serialize_json_with_fallback(&decision, FALLBACK_DENY_JSON)
    }

    /// Evaluates a batch of up to 1,000 requests against the compiled engine.
    #[wasm_bindgen(js_name = evaluateBatch)]
    #[must_use]
    pub fn evaluate_batch(&self, requests_json: &str) -> String {
        let response = evaluate_engine_batch(&self.inner, requests_json);
        serialize_json_with_fallback(&response, FALLBACK_BATCH_ERROR_JSON)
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
            self.inner
                .evaluate_with_shadow(&req, &shadow)
                .map(sanitize_shadow_diff)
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
                error: Some(sanitize_policy_error(&err)),
            },
        };
        serialize_json_with_fallback(&out, FALLBACK_OBJECT_ERROR_JSON)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::MAX_INPUT_BYTES;
    use omni_policy::DecisionEffect;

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

        let bad_cedar_bundle = serde_json::json!({
            "custom_policies": format!("permit(principal == User::\"{secret_marker}\", action,")
        })
        .to_string();
        assert!(!validate_policies(&bad_cedar_bundle).contains(secret_marker));
        assert!(!evaluate(&bad_cedar_bundle, "{}").contains(secret_marker));

        let req_missing_attr = serde_json::json!({
            "principal": { "type": "User", "id": secret_marker },
            "action": "read",
            "resource": { "type": "Document", "id": "doc1" }
        })
        .to_string();
        let bundle_missing_attr = serde_json::json!({
            "custom_policies": "permit(principal, action, resource) when { principal.secret_attr == \"ok\" };"
        })
        .to_string();
        let runtime_out = evaluate(&bundle_missing_attr, &req_missing_attr);
        assert!(!runtime_out.contains(secret_marker));
        assert!(!runtime_out.contains("secret_attr"));

        let batch_reqs =
            serde_json::to_string(&vec![serde_json::json!({}); 100]).unwrap_or_default();
        let batch_err_json = evaluate_batch(&bad_cedar_bundle, &batch_reqs);
        assert!(!batch_err_json.contains(secret_marker));
        let batch_err: serde_json::Value =
            serde_json::from_str(&batch_err_json).unwrap_or(serde_json::Value::Null);
        assert_eq!(batch_err["ok"], false);
        assert_eq!(batch_err["decisions"].as_array().map(Vec::len), Some(0));

        let oversized = "a".repeat(MAX_INPUT_BYTES + 1);
        let over_dec: PolicyDecision = serde_json::from_str(&evaluate(&oversized, "{}"))
            .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(over_dec.effect, DecisionEffect::Deny);
    }

    #[test]
    fn tagged_attr_value_respects_max_json_depth_and_limits_clamping() {
        let mut nested = serde_json::json!({ "type": "string", "value": "leaf" });
        for _ in 0..45 {
            nested = serde_json::json!({ "type": "record", "value": { "child": nested } });
        }
        let bundle = serde_json::json!({
            "custom_policies": "permit(principal, action, resource);",
            "limits": {
                "max_policy_bytes": 65536,
                "max_policy_count": 64,
                "max_entities": 64,
                "max_context_attrs": 64,
                "max_context_depth": 500
            }
        })
        .to_string();
        let req = serde_json::json!({
            "principal": { "type": "User", "id": "alice" },
            "action": "read",
            "resource": { "type": "Document", "id": "doc1" },
            "context": { "deep": nested }
        })
        .to_string();
        let dec: PolicyDecision = serde_json::from_str(&evaluate(&bundle, &req))
            .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(dec.effect, DecisionEffect::Deny);
        assert!(dec.errors.iter().any(|e| e.contains("max_context_depth")));
    }

    #[test]
    fn wasm_clamps_all_limits_and_preserves_two_key_cedar_records() {
        // 1. Two-key Cedar records with `type` + `value` keys whose value type does not match the
        // tagged AttrValue shape are treated as normal Cedar records (no false tagged collision).
        let record_bundle = serde_json::json!({
            "custom_policies": r#"
                permit(principal, action, resource) when {
                    context.meta.type == "set" &&
                    context.meta.value == "admin" &&
                    context.flag.type == "bool" &&
                    context.flag.value == "yes"
                };
            "#
        })
        .to_string();
        let record_req = serde_json::json!({
            "principal": { "type": "User", "id": "alice" },
            "action": "read",
            "resource": { "type": "Document", "id": "doc1" },
            "context": {
                "meta": { "type": "set", "value": "admin" },
                "flag": { "type": "bool", "value": "yes" }
            }
        })
        .to_string();
        let dec: PolicyDecision = serde_json::from_str(&evaluate(&record_bundle, &record_req))
            .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(dec.effect, DecisionEffect::Allow);

        // 2. All EvaluationLimits fields are clamped to safe defaults (max_context_attrs <= 64).
        let mut big_ctx = serde_json::Map::new();
        for i in 0..80 {
            big_ctx.insert(format!("k{i}"), serde_json::json!(i));
        }
        let clamped_bundle = serde_json::json!({
            "custom_policies": "permit(principal, action, resource);",
            "limits": {
                "max_policy_bytes": 99_999_999,
                "max_policy_count": 99_999,
                "max_entities": 99_999,
                "max_context_attrs": 99_999,
                "max_context_depth": 99_999
            }
        })
        .to_string();
        let big_ctx_req = serde_json::json!({
            "principal": { "type": "User", "id": "alice" },
            "action": "read",
            "resource": { "type": "Document", "id": "doc1" },
            "context": big_ctx
        })
        .to_string();
        let clamped_dec: PolicyDecision =
            serde_json::from_str(&evaluate(&clamped_bundle, &big_ctx_req))
                .unwrap_or_else(|_| fail_closed_decision(String::new(), "parse failed".to_owned()));
        assert_eq!(clamped_dec.effect, DecisionEffect::Deny);
        assert!(clamped_dec
            .errors
            .iter()
            .any(|e| e.contains("max_context_attrs")));
    }
}
