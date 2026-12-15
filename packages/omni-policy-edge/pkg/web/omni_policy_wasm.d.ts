/* tslint:disable */
/* eslint-disable */

/**
 * Reusable compiled Cedar [`PolicyEngine`] held in WASM linear memory for repeated low-latency
 * edge evaluations without recompiling policies per request.
 */
export class WasmPolicyEngine {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Returns the SHA-256 hex digest of the active compiled bundle.
     */
    bundleHash(): string;
    /**
     * Evaluates a batch of up to 1,000 requests against the compiled engine.
     */
    evaluateBatch(requests_json: string): string;
    /**
     * Dry-run shadow evaluation comparing active bundle vs `shadow_custom_policies`.
     */
    evaluateWithShadow(shadow_custom_policies: string, request_json: string): string;
    /**
     * Evaluates a single request against the compiled engine (fail-closed `Deny` on error).
     */
    evaluate(request_json: string): string;
    /**
     * Compiles `bundle_json` into a reusable WASM engine instance.
     *
     * # Errors
     *
     * Throws a static `Error` (`JsError`) without echoing raw input if parsing or validation fails.
     */
    constructor(bundle_json: string);
    /**
     * Atomically hot-reloads custom policies while preserving immutable baseline `forbid`s and schema.
     */
    reloadCustomPolicies(custom_policies: string): string;
}

/**
 * Evaluates a single authorization request against a policy bundle.
 * Always fails closed to `Deny` with static non-echoing `errors` on malformed input or compile/eval errors.
 */
export function evaluate(bundle_json: string, request_json: string): string;

/**
 * Compiles `bundle_json` once and evaluates an array of up to 1,000 requests in one WASM call.
 */
export function evaluateBatch(bundle_json: string, requests_json: string): string;

/**
 * Evaluates a request against both the active bundle and candidate `shadow_custom_policies`.
 */
export function evaluateWithShadow(bundle_json: string, shadow_custom_policies: string, request_json: string): string;

/**
 * Alias for [`evaluate`] matching standard Cedar `isAuthorized` naming.
 */
export function isAuthorized(bundle_json: string, request_json: string): string;

/**
 * Validates and compiles a two-tier Cedar policy bundle, returning JSON `{ ok, bundle_hash, policy_count, error }`.
 */
export function validatePolicies(bundle_json: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmpolicyengine_free: (a: number, b: number) => void;
    readonly evaluate: (a: number, b: number, c: number, d: number) => [number, number];
    readonly evaluateBatch: (a: number, b: number, c: number, d: number) => [number, number];
    readonly evaluateWithShadow: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly isAuthorized: (a: number, b: number, c: number, d: number) => [number, number];
    readonly validatePolicies: (a: number, b: number) => [number, number];
    readonly wasmpolicyengine_bundleHash: (a: number) => [number, number];
    readonly wasmpolicyengine_evaluate: (a: number, b: number, c: number) => [number, number];
    readonly wasmpolicyengine_evaluateBatch: (a: number, b: number, c: number) => [number, number];
    readonly wasmpolicyengine_evaluateWithShadow: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly wasmpolicyengine_new: (a: number, b: number) => [number, number, number];
    readonly wasmpolicyengine_reloadCustomPolicies: (a: number, b: number, c: number) => [number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
