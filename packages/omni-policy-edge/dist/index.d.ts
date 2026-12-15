import { type InitInput, type SyncInitInput } from '../pkg/web/omni_policy_wasm.js';
import type { PolicyBatchResult, PolicyBundleInput, PolicyDecision, PolicyReloadResult, PolicyRequestInput, PolicyShadowResult, PolicyValidationResult } from './types.js';
export * from './types.js';
export declare const MAX_WASM_INPUT_BYTES: number;
/**
 * Synchronously initializes the WASM module from a compiled `WebAssembly.Module`
 * or raw bytes (recommended for Cloudflare Workers static `.wasm` imports).
 */
export declare function initPolicyWasmSync(module: SyncInitInput): void;
/**
 * Asynchronously initializes the WASM module (auto-loading from disk on Node.js
 * when `input` is omitted, or compiling/instantiating in browser/edge environments).
 */
export declare function initPolicyWasm(input?: InitInput): Promise<void>;
export declare function validatePolicies(bundle: PolicyBundleInput | string): PolicyValidationResult;
export declare function evaluate(bundle: PolicyBundleInput | string, request: PolicyRequestInput | string): PolicyDecision;
export declare function isAuthorized(bundle: PolicyBundleInput | string, request: PolicyRequestInput | string): PolicyDecision;
export declare function evaluateBatch(bundle: PolicyBundleInput | string, requests: readonly PolicyRequestInput[] | string): PolicyBatchResult;
export declare function evaluateWithShadow(bundle: PolicyBundleInput | string, shadowCustomPolicies: string, request: PolicyRequestInput | string): PolicyShadowResult;
export declare class EdgePolicyEngine {
    private readonly raw;
    constructor(bundle: PolicyBundleInput | string);
    bundleHash(): string;
    reloadCustomPolicies(customPolicies: string): PolicyReloadResult;
    evaluate(request: PolicyRequestInput | string): PolicyDecision;
    isAuthorized(request: PolicyRequestInput | string): PolicyDecision;
    evaluateBatch(requests: readonly PolicyRequestInput[] | string): PolicyBatchResult;
    evaluateWithShadow(shadowCustomPolicies: string, request: PolicyRequestInput | string): PolicyShadowResult;
    free(): void;
}
