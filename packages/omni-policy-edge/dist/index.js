import initWasm, { evaluate as wasmEvaluate, evaluateBatch as wasmEvaluateBatch, evaluateWithShadow as wasmEvaluateWithShadow, initSync, isAuthorized as wasmIsAuthorized, validatePolicies as wasmValidatePolicies, WasmPolicyEngine as RawWasmPolicyEngine, } from '../pkg/web/omni_policy_wasm.js';
export * from './types.js';
export const MAX_WASM_INPUT_BYTES = 4 * 1024 * 1024;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const UTF8_ENCODER = new TextEncoder();
let initialized = false;
let initPromise = null;
function readNodeWasmBytes() {
    try {
        const proc = globalThis.process;
        if (typeof proc?.getBuiltinModule !== 'function') {
            return null;
        }
        const fs = proc.getBuiltinModule('node:fs');
        if (!fs || typeof fs.readFileSync !== 'function') {
            return null;
        }
        const wasmUrl = new URL('../pkg/web/omni_policy_wasm_bg.wasm', import.meta.url);
        return fs.readFileSync(wasmUrl);
    }
    catch {
        return null;
    }
}
/**
 * Synchronously initializes the WASM module from a compiled `WebAssembly.Module`
 * or raw bytes (recommended for Cloudflare Workers static `.wasm` imports).
 */
export function initPolicyWasmSync(module) {
    if (initialized)
        return;
    initSync({ module });
    initialized = true;
}
/**
 * Asynchronously initializes the WASM module (auto-loading from disk on Node.js
 * when `input` is omitted, or compiling/instantiating in browser/edge environments).
 */
export async function initPolicyWasm(input) {
    if (initialized)
        return;
    if (initPromise)
        return initPromise;
    initPromise = (async () => {
        if (input !== undefined) {
            await initWasm({ module_or_path: input });
            initialized = true;
            return;
        }
        const nodeBytes = readNodeWasmBytes();
        if (nodeBytes) {
            initSync({ module: nodeBytes });
            initialized = true;
            return;
        }
        await initWasm();
        initialized = true;
    })();
    try {
        await initPromise;
    }
    finally {
        initPromise = null;
    }
}
function ensureInitializedSync() {
    if (initialized)
        return;
    const nodeBytes = readNodeWasmBytes();
    if (nodeBytes) {
        initSync({ module: nodeBytes });
        initialized = true;
        return;
    }
    throw new Error('omni-policy-edge WASM is not initialized. Call initPolicyWasmSync(wasmModule) or await initPolicyWasm() first.');
}
function parseSafeJson(raw) {
    return JSON.parse(raw, (key, value) => (FORBIDDEN_PROTO_KEYS.has(key) ? undefined : value));
}
function serializeBoundedInput(value, label, expectArray = false) {
    if (value === undefined || value === null) {
        throw new TypeError(`${label} must be a non-null JSON object or string`);
    }
    let serialized;
    if (typeof value === 'string') {
        serialized = value;
    }
    else if (expectArray) {
        if (!Array.isArray(value)) {
            throw new TypeError(`${label} must be an array or JSON string`);
        }
        serialized = JSON.stringify(value);
    }
    else {
        if (typeof value !== 'object' || Array.isArray(value)) {
            throw new TypeError(`${label} must be an object or JSON string`);
        }
        serialized = JSON.stringify(value);
    }
    if (typeof serialized !== 'string') {
        throw new TypeError(`${label} must serialize to a JSON string`);
    }
    if (serialized.length > MAX_WASM_INPUT_BYTES) {
        throw new RangeError(`${label} exceeds maximum size of ${MAX_WASM_INPUT_BYTES} bytes`);
    }
    if (UTF8_ENCODER.encode(serialized).byteLength > MAX_WASM_INPUT_BYTES) {
        throw new RangeError(`${label} exceeds maximum size of ${MAX_WASM_INPUT_BYTES} bytes`);
    }
    return serialized;
}
function assertBoundedString(value, label) {
    if (typeof value !== 'string') {
        throw new TypeError(`${label} must be a string`);
    }
    if (value.length > MAX_WASM_INPUT_BYTES) {
        throw new RangeError(`${label} exceeds maximum size of ${MAX_WASM_INPUT_BYTES} bytes`);
    }
    if (UTF8_ENCODER.encode(value).byteLength > MAX_WASM_INPUT_BYTES) {
        throw new RangeError(`${label} exceeds maximum size of ${MAX_WASM_INPUT_BYTES} bytes`);
    }
    return value;
}
export function validatePolicies(bundle) {
    ensureInitializedSync();
    const bundleStr = serializeBoundedInput(bundle, 'bundle');
    return parseSafeJson(wasmValidatePolicies(bundleStr));
}
export function evaluate(bundle, request) {
    ensureInitializedSync();
    const bundleStr = serializeBoundedInput(bundle, 'bundle');
    const reqStr = serializeBoundedInput(request, 'request');
    return parseSafeJson(wasmEvaluate(bundleStr, reqStr));
}
export function isAuthorized(bundle, request) {
    ensureInitializedSync();
    const bundleStr = serializeBoundedInput(bundle, 'bundle');
    const reqStr = serializeBoundedInput(request, 'request');
    return parseSafeJson(wasmIsAuthorized(bundleStr, reqStr));
}
export function evaluateBatch(bundle, requests) {
    ensureInitializedSync();
    const bundleStr = serializeBoundedInput(bundle, 'bundle');
    const reqsStr = serializeBoundedInput(requests, 'requests', true);
    return parseSafeJson(wasmEvaluateBatch(bundleStr, reqsStr));
}
export function evaluateWithShadow(bundle, shadowCustomPolicies, request) {
    ensureInitializedSync();
    const bundleStr = serializeBoundedInput(bundle, 'bundle');
    const shadowStr = assertBoundedString(shadowCustomPolicies, 'shadowCustomPolicies');
    const reqStr = serializeBoundedInput(request, 'request');
    return parseSafeJson(wasmEvaluateWithShadow(bundleStr, shadowStr, reqStr));
}
export class EdgePolicyEngine {
    raw;
    constructor(bundle) {
        ensureInitializedSync();
        const bundleStr = serializeBoundedInput(bundle, 'bundle');
        this.raw = new RawWasmPolicyEngine(bundleStr);
    }
    bundleHash() {
        return this.raw.bundleHash();
    }
    reloadCustomPolicies(customPolicies) {
        const policyStr = assertBoundedString(customPolicies, 'customPolicies');
        return parseSafeJson(this.raw.reloadCustomPolicies(policyStr));
    }
    evaluate(request) {
        const reqStr = serializeBoundedInput(request, 'request');
        return parseSafeJson(this.raw.evaluate(reqStr));
    }
    isAuthorized(request) {
        return this.evaluate(request);
    }
    evaluateBatch(requests) {
        const reqsStr = serializeBoundedInput(requests, 'requests', true);
        return parseSafeJson(this.raw.evaluateBatch(reqsStr));
    }
    evaluateWithShadow(shadowCustomPolicies, request) {
        const shadowStr = assertBoundedString(shadowCustomPolicies, 'shadowCustomPolicies');
        const reqStr = serializeBoundedInput(request, 'request');
        return parseSafeJson(this.raw.evaluateWithShadow(shadowStr, reqStr));
    }
    free() {
        this.raw.free();
    }
}
