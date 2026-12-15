# `@omnisolo/omni-policy-edge`

WebAssembly and TypeScript edge bindings for the canonical [`omni-policy`](../../README.md) AWS Cedar authorization engine.

## Entrypoints

- **`@omnisolo/omni-policy-edge`** (`web` target): Works in Node.js (auto-loads `.wasm` from disk), browsers, and Cloudflare Workers via static `.wasm` import + `initPolicyWasmSync(wasmModule)`.
- **`@omnisolo/omni-policy-edge/bundler`** (`bundler` target): Direct ESM `.wasm` import for Wrangler / esbuild bundlers with zero `fetch` or filesystem calls.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](../../LICENSE).
