/**
 * Cloudflare Workers / ESM bundler entrypoint using static `.wasm` module import
 * + synchronous `initSync({ module })` (no `fetch`, no `fs`, no `__wbindgen_start()`).
 */
import wasmModule from '../pkg/web/omni_policy_wasm_bg.wasm';
import {
  EdgePolicyEngine,
  evaluate,
  evaluateBatch,
  evaluateWithShadow,
  initPolicyWasmSync,
  isAuthorized,
  MAX_WASM_INPUT_BYTES,
  validatePolicies,
} from './index.js';

initPolicyWasmSync(wasmModule);

export * from './types.js';
export {
  EdgePolicyEngine,
  evaluate,
  evaluateBatch,
  evaluateWithShadow,
  isAuthorized,
  MAX_WASM_INPUT_BYTES,
  validatePolicies,
};
