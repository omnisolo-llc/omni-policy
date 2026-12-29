import initWasm, {
  evaluate as wasmEvaluate,
  evaluateBatch as wasmEvaluateBatch,
  evaluateWithShadow as wasmEvaluateWithShadow,
  initSync,
  isAuthorized as wasmIsAuthorized,
  validatePolicies as wasmValidatePolicies,
  WasmPolicyEngine as RawWasmPolicyEngine,
  type InitInput,
  type SyncInitInput,
} from '../pkg/web/omni_policy_wasm.js';
import type {
  PolicyBatchResult,
  PolicyBundleInput,
  PolicyDecision,
  PolicyReloadResult,
  PolicyRequestInput,
  PolicyShadowResult,
  PolicyValidationResult,
} from './types.js';

export * from './types.js';

export const MAX_WASM_INPUT_BYTES = 4 * 1024 * 1024;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const UTF8_ENCODER = new TextEncoder();

let initialized = false;
let initPromise: Promise<void> | null = null;

function readNodeWasmBytes(): Uint8Array | null {
  try {
    const proc = (
      globalThis as {
        process?: {
          getBuiltinModule?: (id: string) => { readFileSync?: (url: URL) => Uint8Array };
        };
      }
    ).process;
    if (typeof proc?.getBuiltinModule !== 'function') {
      return null;
    }
    const fs = proc.getBuiltinModule('node:fs');
    if (!fs || typeof fs.readFileSync !== 'function') {
      return null;
    }
    const wasmUrl = new URL('../pkg/web/omni_policy_wasm_bg.wasm', import.meta.url);
    return fs.readFileSync(wasmUrl);
  } catch {
    return null;
  }
}

function callWasm<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof WebAssembly.RuntimeError) {
      initialized = false;
    }
    throw err;
  }
}

/**
 * Synchronously initializes the WASM module from a compiled `WebAssembly.Module`
 * or raw bytes (recommended for Cloudflare Workers static `.wasm` imports).
 */
export function initPolicyWasmSync(module: SyncInitInput): void {
  if (initialized) return;
  initSync({ module });
  initialized = true;
}

/**
 * Asynchronously initializes the WASM module (auto-loading from disk on Node.js
 * when `input` is omitted, or compiling/instantiating in browser/edge environments).
 */
export async function initPolicyWasm(input?: InitInput): Promise<void> {
  if (initialized) return;
  if (initPromise) return initPromise;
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
  } finally {
    initPromise = null;
  }
}

function ensureInitializedSync(): void {
  if (initialized) return;
  const nodeBytes = readNodeWasmBytes();
  if (nodeBytes) {
    initSync({ module: nodeBytes });
    initialized = true;
    return;
  }
  throw new Error(
    'omni-policy-edge WASM is not initialized. Call initPolicyWasmSync(wasmModule) or await initPolicyWasm() first.',
  );
}

function parseSafeJson<T>(raw: string): T {
  return JSON.parse(raw, (key, value) => (FORBIDDEN_PROTO_KEYS.has(key) ? undefined : value)) as T;
}

function assertUtf8ByteLimit(text: string, label: string): void {
  if (text.length > MAX_WASM_INPUT_BYTES) {
    throw new RangeError(`${label} exceeds maximum size of ${MAX_WASM_INPUT_BYTES} bytes`);
  }
  // Each UTF-16 code unit encodes to at most 3 UTF-8 bytes; only encode when near the cap.
  if (
    text.length * 3 > MAX_WASM_INPUT_BYTES &&
    UTF8_ENCODER.encode(text).byteLength > MAX_WASM_INPUT_BYTES
  ) {
    throw new RangeError(`${label} exceeds maximum size of ${MAX_WASM_INPUT_BYTES} bytes`);
  }
}

function serializeBoundedInput(value: unknown, label: string, expectArray = false): string {
  if (value === undefined || value === null) {
    throw new TypeError(`${label} must be a non-null JSON object or string`);
  }
  let serialized: string;
  if (typeof value === 'string') {
    serialized = value;
  } else if (expectArray) {
    if (!Array.isArray(value)) {
      throw new TypeError(`${label} must be an array or JSON string`);
    }
    serialized = JSON.stringify(value);
  } else {
    if (typeof value !== 'object' || Array.isArray(value)) {
      throw new TypeError(`${label} must be an object or JSON string`);
    }
    serialized = JSON.stringify(value);
  }
  if (typeof serialized !== 'string') {
    throw new TypeError(`${label} must serialize to a JSON string`);
  }
  assertUtf8ByteLimit(serialized, label);
  return serialized;
}

function assertBoundedString(value: unknown, label: string): string {
  if (typeof value !== 'string') {
    throw new TypeError(`${label} must be a string`);
  }
  assertUtf8ByteLimit(value, label);
  return value;
}

export function validatePolicies(bundle: PolicyBundleInput | string): PolicyValidationResult {
  ensureInitializedSync();
  const bundleStr = serializeBoundedInput(bundle, 'bundle');
  return parseSafeJson<PolicyValidationResult>(callWasm(() => wasmValidatePolicies(bundleStr)));
}

export function evaluate(
  bundle: PolicyBundleInput | string,
  request: PolicyRequestInput | string,
): PolicyDecision {
  ensureInitializedSync();
  const bundleStr = serializeBoundedInput(bundle, 'bundle');
  const reqStr = serializeBoundedInput(request, 'request');
  return parseSafeJson<PolicyDecision>(callWasm(() => wasmEvaluate(bundleStr, reqStr)));
}

export function isAuthorized(
  bundle: PolicyBundleInput | string,
  request: PolicyRequestInput | string,
): PolicyDecision {
  ensureInitializedSync();
  const bundleStr = serializeBoundedInput(bundle, 'bundle');
  const reqStr = serializeBoundedInput(request, 'request');
  return parseSafeJson<PolicyDecision>(callWasm(() => wasmIsAuthorized(bundleStr, reqStr)));
}

export function evaluateBatch(
  bundle: PolicyBundleInput | string,
  requests: readonly PolicyRequestInput[] | string,
): PolicyBatchResult {
  ensureInitializedSync();
  const bundleStr = serializeBoundedInput(bundle, 'bundle');
  const reqsStr = serializeBoundedInput(requests, 'requests', true);
  return parseSafeJson<PolicyBatchResult>(callWasm(() => wasmEvaluateBatch(bundleStr, reqsStr)));
}

export function evaluateWithShadow(
  bundle: PolicyBundleInput | string,
  shadowCustomPolicies: string,
  request: PolicyRequestInput | string,
): PolicyShadowResult {
  ensureInitializedSync();
  const bundleStr = serializeBoundedInput(bundle, 'bundle');
  const shadowStr = assertBoundedString(shadowCustomPolicies, 'shadowCustomPolicies');
  const reqStr = serializeBoundedInput(request, 'request');
  return parseSafeJson<PolicyShadowResult>(
    callWasm(() => wasmEvaluateWithShadow(bundleStr, shadowStr, reqStr)),
  );
}

export class EdgePolicyEngine {
  private readonly raw: RawWasmPolicyEngine;

  constructor(bundle: PolicyBundleInput | string) {
    ensureInitializedSync();
    const bundleStr = serializeBoundedInput(bundle, 'bundle');
    this.raw = callWasm(() => new RawWasmPolicyEngine(bundleStr));
  }

  bundleHash(): string {
    return callWasm(() => this.raw.bundleHash());
  }

  reloadCustomPolicies(customPolicies: string): PolicyReloadResult {
    const policyStr = assertBoundedString(customPolicies, 'customPolicies');
    return parseSafeJson<PolicyReloadResult>(
      callWasm(() => this.raw.reloadCustomPolicies(policyStr)),
    );
  }

  evaluate(request: PolicyRequestInput | string): PolicyDecision {
    const reqStr = serializeBoundedInput(request, 'request');
    return parseSafeJson<PolicyDecision>(callWasm(() => this.raw.evaluate(reqStr)));
  }

  isAuthorized(request: PolicyRequestInput | string): PolicyDecision {
    return this.evaluate(request);
  }

  evaluateBatch(requests: readonly PolicyRequestInput[] | string): PolicyBatchResult {
    const reqsStr = serializeBoundedInput(requests, 'requests', true);
    return parseSafeJson<PolicyBatchResult>(callWasm(() => this.raw.evaluateBatch(reqsStr)));
  }

  evaluateWithShadow(
    shadowCustomPolicies: string,
    request: PolicyRequestInput | string,
  ): PolicyShadowResult {
    const shadowStr = assertBoundedString(shadowCustomPolicies, 'shadowCustomPolicies');
    const reqStr = serializeBoundedInput(request, 'request');
    return parseSafeJson<PolicyShadowResult>(
      callWasm(() => this.raw.evaluateWithShadow(shadowStr, reqStr)),
    );
  }

  free(): void {
    callWasm(() => this.raw.free());
  }
}
