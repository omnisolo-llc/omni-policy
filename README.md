# omni-policy

Non-overridable AWS Cedar authorization engine in pure safe Rust (`#![forbid(unsafe_code)]`) with lock-free hot-reload, shadow bundle diffing, bounded DoS limits, WASM support, and feature-gated domain packs.

## Features

- **Two-tier `PolicyEngine`**: Immutable baseline `forbid` invariants combined with hot-reloadable custom Cedar policies pinned by SHA-256 `bundle_hash`. Even a custom `permit(principal, action, resource);` can never override baseline `forbid` invariants.
- **Fail-closed schema validation**: Validates combined policies against human-readable `.cedarschema` or JSON schemas using `cedar_policy::ValidationMode::Strict` at compile/reload time.
- **Bounded DoS `EvaluationLimits`**: Enforces `max_policy_bytes`, `max_policy_count`, `max_entities`, `max_context_attrs`, and `max_context_depth`.
- **Human approval gates (`@require_approval("...")`)**: Structured `PolicyDecision` exposes `effect`, `require_approval`, `approval_reasons`, `matched_forbids`, `matched_permits`, `bundle_hash`, `evaluation_us`, and `errors`.
- **Dry-run shadow diffing**: `PolicyEngine::evaluate_with_shadow` returns a deterministic `ShadowDiff` comparing active vs. candidate policy bundles.
- **WASM-compatible core**: Compiles cleanly to `wasm32-unknown-unknown` under `--no-default-features`; default `native` feature enables lock-free `arc-swap` hot-reload.

## Feature Flags

| Feature | Default | Description |
| --- | --- | --- |
| `native` | Yes | Lock-free hot-reload via `arc-swap` |
| `tenant` | No | `Tenant` pack (`Principal`, `Resource`, `App`, `Org`) with cross-app & cross-org `forbid` invariants |
| `agent` | No | `Agent` pack (`Agent`, `Tool`, `Workspace`, `Session`, `Secret`) with sandbox/egress/delegation/approval invariants |
| `trading` | No | `Trading` pack (`Account`, `Strategy`, `Agent`, `Order`, `Broker`, `Symbol`) with kill switch, paper fence, risk caps & approval thresholds |
| `billing` | No | `Billing` pack (`Subject`, `App`, `Product`, `QuotaPool`, `PromoCode`) with cross-app, abuse-hold, trial & revocation invariants |
| `all-packs` | No | Enables `tenant`, `agent`, `trading`, and `billing` |
| `desktop-safety` | No | Reusable host/agent Desktop Safety Gate (shell obfuscation hard-deny, Unicode/multilingual risk floor, 5-mode execution state machine, Double-`Esc` kill switch & takeover detector, confirmation broker trait, and bounded `0600` per-app notes store) |

## Edge WASM Package

- Rust WASM crate: [`crates/omni-policy-wasm`](crates/omni-policy-wasm) (`cdylib` + `rlib`, Apache-2.0) delegating directly to canonical `omni_policy`.
- TypeScript edge package: [`packages/omni-policy-edge`](packages/omni-policy-edge) (`@omnisolo/omni-policy-edge`, Apache-2.0) providing universal `web` initialization and Cloudflare Workers static `.wasm` import (`@omnisolo/omni-policy-edge/bundler`).

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --no-deps --locked -- -D warnings
cargo test --workspace --locked
cargo test --all-targets --all-features --locked
cargo check --no-default-features --target wasm32-unknown-unknown --locked
cd packages/omni-policy-edge && npm run build && npm run typecheck && npm test
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
