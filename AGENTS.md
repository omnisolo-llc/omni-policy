# Repository Agent Rules (`omni-policy`)

Project-specific instructions for `omni-policy`. Rules in this section extend or explicitly override the canonical baseline synced from `omnisolo-llc/agent-standards` below.

## Project-Specific Overrides & Verification
- **Build / Test**: `cargo fmt --all -- --check && cargo clippy --all-targets --all-features --locked -- -D warnings && cargo test --all-targets --all-features --locked && cargo test --no-default-features --locked && cargo check --no-default-features --target wasm32-unknown-unknown --locked`
- **Architecture Notes**: Public Apache-2.0 clean-room AWS Cedar authorization engine (`#![forbid(unsafe_code)]`, `<= 800` LOC per file, zero private repo dependencies, zero mocks). Core engine is WASM-safe under `--no-default-features`; `native` enables lock-free `arc-swap` hot-reload; domain packs are feature-gated (`tenant`, `agent`, `trading`, `billing`).
- **Overrides**: None (strictly public clean-room repository; `deny.toml` `allow-git = []`).

<!-- agent-standards:begin -->
# Canonical Engineering & Agent Standards

Shared defaults for all repositories and coding agents (`omnisolo-llc/agent-standards`). Repo-local `AGENTS.md` files add project-specific context and win on explicit overrides (for example, required remote CI gates or release branch policies). Apply any workstation-specific overrides from `host/<hostname>.md`.

## 1. VCS: Prefer `jj` Over Raw `git`
- Use colocated `jj` (`.jj/` + `.git/`) with `--no-pager` (or `PAGER=cat`). If `.jj/` is absent and safe, run `jj --no-pager git init`.
- Use `jj` for status/diff/log, isolated workspaces (`jj workspace add <scratch-root>/<workspace-name>`), authoring (`new`, `describe`, `squash`, `rebase`), bookmarks/remotes (`bookmark set`, `git fetch`, `git push`), and undo (`op log`, `undo`).
- Do not mix mutating `git` commands in a `jj` workspace; run `jj --no-pager st` (`jj workspace update-stale` if needed) after external `.git/` updates.
- Fall back to `git` only for harness worktrees (`swarm`, `invoke_subagent`), submodules, LFS/attributes, or Git hooks (`jj` skips `.git/hooks`, so push manually when post-commit hooks expect it).

## 2. PR-First Workflow & Mandatory Cleanup
- **Pre-task sweep**: Check `jj --no-pager workspace list` and `git worktree list`; delete any clean, idle secondary workspace/worktree already merged into `main` plus its merged bookmark/branch. Never delete dirty, active, or unmerged work.
- **Isolate off `origin/main`**: Work in a dedicated workspace/worktree and feature bookmark/branch off `origin/main`. Never commit or push directly to `main` (unless the repo's `AGENTS.md` explicitly requires it), and never run `git add -A` or `git checkout -- .` in a shared tree.
- **Verify locally, push PR, merge PR**: Run all relevant local checks (format, lint, typecheck, build, tests, license/secret audits) after final edits -> push branch (`jj --no-pager git push --bookmark <b>` / `git push -u origin <b>`) -> open PR (`gh pr create --base main --head <b>`) -> merge (`gh pr merge <pr> --squash --delete-branch` or repo strategy). Local verification is the default merge gate; do not wait on remote CI unless repo `AGENTS.md` or branch protection requires it.
- **Post-merge cleanup**: Immediately fast-forward `main`, remove the feature workspace/worktree and its exclusive build/scratch dirs, delete remote/local feature bookmarks/branches, and clean up finished isolated worker copies.

## 3. Rust-First & Deterministic-First
- Default to compiled **Rust** for new backend services, APIs, state stores, query/data engines, schedulers, daemons, CLIs, and tools; keep non-Rust SDKs as thin wire adapters.
- Avoid Python for new backend logic (use only for thin glue, legacy maintenance, or Python-only ecosystems; never duplicate Rust in Python).
- Prefer **deterministic compiled code over LLM calls** for math, parsing, validation, ranking, screening, risk checks, and reconciliation. Use LLMs only for unstructured qualitative work, supply verified facts, and validate outputs deterministically.

## 4. Zero Mocks, OSS Test-Matrix Benchmarking & Mandatory Regression Tests
- **Zero mocks/stubs/simulations**: Never add `Mock*`/`Fake*`/`Stub*`/`Seeded*`/`Simulated*`/`TestDouble*`, route mocking (`page.route`, `context.route`, `vi.mock`, `jest.mock`), or simulated fallbacks in production or tests. Test real models, real persistence, real loopback servers, and freshly built binaries.
- **Honest verification**: Never skip tests, weaken assertions, or fake passes; report missing prerequisites as blockers and re-run checks after edits.
- **Regression test per bug fix (merge blocker)**: Every bug or behavioral fix MUST add real (zero-mock) regression test(s) that reproduce the bug and fail if it returns.
- **Benchmark & port popular OSS test matrices**: Whenever building an in-house library, platform, or alternative to an existing ecosystem tool (for example, billing/auth/IAP, edge middleware, database transpilers, or client SDKs), survey the unit and E2E test suites of mature, popular OSS projects in that problem space (for example, `better-auth`, `@better-auth/stripe`, `openpurr`, `storekit-cloudflare-workers`, and official SDK conformance suites) and port every applicable real-world edge-case, failure-mode, and Critical User Journey (CUJ) scenario into zero-mock tests.
- **High-bar money/auth gate**: Financial, billing, entitlement, and identity-core services require independent multi-round security and ledger review, full zero-mock E2E CUJ coverage (purchase, trial, cancel/uncancel, upgrade/downgrade, payment failed, grace period, full/partial refund, refund debt clamping, refund reversal, chargeback/dispute, out-of-order/duplicate webhooks, concurrency races, and multi-tenant isolation), and line/branch coverage verification.

## 5. Config-as-Code, Modularity & Permissive OSS
- **Zero hardcoding & fail closed**: Centralize URLs, domains, ports, endpoints, plans, quotas, pricing, OAuth IDs, and flags in the repo's typed config source; fail closed on missing credentials, invalid config, or missing permissions. Never deploy, publish, spend money, or mutate live external systems without explicit authorization.
- **Modularity & deduplication**: Keep new production modules focused (`<= 800` LOC target) and monolith edits minimal (`<= 50` LOC hooks), ratcheting monoliths down. Search before writing; keep one canonical implementation and delete dead/duplicate copies in the same PR.
- **Permissive OSS only**: Reuse battle-tested libraries under `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, or `MPL-2.0` (where explicitly allowed). Forbid `GPL-*`, `AGPL-*`, `SSPL`, `BSL`/`BUSL`, `Commons Clause`, and `CC-BY-NC-*` runtime dependencies without owner approval. Enforce via `templates/deny.toml` (Rust) and lockfile license audits (JS/TS/Python).

## 6. Clean-Room Neutrality, Privacy & UI Quality
- **No unrelated company/product mentions in code**: Never mention unrelated companies, third-party/internal products, codenames, internal tools/bots/review/bug systems, or corporate domains/emails in code, comments, logs, tests, configs, commits, branch names, or PR text (except required public API/protocol integrations or lockfiles/notices). *Exception*: mentioning public tools/CLIs in `README.md` or user setup docs (e.g., installing skills into `agy`, `codex`) is fine.
- **Authorship & hygiene**: Use repo-appropriate authorship with zero AI/bot trailers (`Co-authored-by:`, `Generated-by:`, `Assisted-by:`). Never commit secrets, workstation local paths, external font CDNs, or cross-repo files; use RFC 2606 domains (`example.com`, `example.net`, `example.org`) and clearly synthetic canary tokens in fixtures. Enforce secret scanning with `templates/gitleaks.toml` and audit diffs, commits, and PR text before pushing.
- **UI / Web surfaces**: Semantic HTML5 + native controls, WCAG 2.2 AA & keyboard/ARIA support, `prefers-color-scheme` + `prefers-reduced-motion`, `tabular-nums`, zero CLS/idle re-render loops, clean timer/listener teardown, strict CSP, no unsandboxed `<iframe>` or unsafe HTML injection.

## 7. Host Build & Resource Guardrails
- **Avoid tmpfs and root-disk bloat**: Keep build artifacts, caches, and isolated workspaces out of RAM-backed tmpfs mounts (`/dev/shm`, `/run`) and small root partitions (`/tmp`, `/var/tmp`). Use repo-local `target/`, user cache directories (`~/.cache/<project>/cargo-target`), or the host's designated scratch volume (`<scratch-root>/<name>`).
- **Respect host budgets**: Cap parallel build jobs and linkers to fit available RAM and CPUs, serialize overlapping heavy Cargo or browser suites with `flock`, and apply any host-specific overrides defined in `host/<hostname>.md` (for example, `host/dell-server.md`).

## 8. Shared First-Party Platform Reuse
Search and reuse our canonical shared hubs and kits instead of re-implementing edge security, identity/billing, notifications, support mail, TTS, 3D geometry, agent orchestration, DLP, Oracle ADB, market data, or 3D asset pipelines:

| Platform | Repository | Visibility | Stack | Canonical Scope |
| --- | --- | --- | --- | --- |
| Edge Security & Embed Kit | `omnisolo-llc/cf-edge-kit` | PRIVATE | TypeScript / WinterCG | CF Access JWKS, Turnstile, HTTP security headers, crypto, multi-tenant scoping, embed tokens/bridge, WCAG AA theme presets |
| Identity & Billing Hub | `omnisolo-llc/user-hub` | PRIVATE | TypeScript / CF Workers | Multi-tenant auth/passkeys/OAuth/orgs, Stripe/App Store/Play billing, entitlements, credits, ledger & webhook sync |
| Notification Hub | `omnisolo-llc/notify-hub` | PRIVATE | TypeScript / CF Workers + Rust/TS SDKs | Multi-app push (FCM/APNs/Expo), email, webhook/Bark delivery & device registration |
| Support Email Hub | `omnisolo-llc/support` | PRIVATE | JS / CF Email Routing | Multi-tenant inbound/outbound support email routing & triage |
| TTS Service & SDKs | `ql-owo-lp/tts` | PRIVATE | TypeScript / CF Workers | Cross-platform `/v1/tts` synthesis (Edge-TTS, Workers AI, OpenAI-compatible engines) |
| 3D Geo & Shader Core | `omnisolo-llc/geo3d-core` | PRIVATE | Rust / WGSL / Three.js | Shared Slow/Fast-Path 3D LiDAR, Edge Gateway, GPU shaders, and Three.js helpers |
| Sandboxed Agent Swarm | `omnisolo-llc/agent-swarm` | PUBLIC | Rust / Protobuf | Unified orchestrator for sandboxed CLI agents with session affinity and quota pooling |
| DLP & Prompt Linter | `omnisolo-llc/omni-dlp` | PRIVATE | Rust | Secret/PII/URL/JSON redaction, entropy scanning, `SecretString`, prompt-injection linting |
| Oracle ADB Client | `omnisolo-llc/oracle-adb` | PRIVATE | Rust | Thin-mode Oracle Autonomous Database 26ai client, mTLS wallet parser, SQLite-to-Oracle SQL transpiler |
| Alpaca Client | `quant-vibe/alpaca` | PUBLIC | Rust | Async Alpaca Trading API v2, Market Data v2, Options, and Prediction Markets client |
| Market Data Client | `quant-vibe/yfinance` | PUBLIC | Rust + PyO3 | Drop-in Rust/Python `yfinance` market data port |
| 3D Model Skills | `glintair/3d-model-skills` | PRIVATE | Python / C++ / JS | 3D model photo-matching, PBR lookdev calibration, and 3D-print export verification |

- **Public-Repo Safety Invariant (merge blocker)**: **PUBLIC** repositories (and public open-core exports) MUST NOT reference or depend on any **PRIVATE** repository in build manifests, lockfiles, `deny.toml`, or Dockerfiles (`Cargo.toml`, `Cargo.lock`, `package.json`, `requirements*.txt`, `pyproject.toml`). Any private-only capability in an open-core repository MUST be cleanly fenced out of the public export and verified with an unauthenticated `GIT_TERMINAL_PROMPT=0` build/metadata check.
<!-- agent-standards:end -->
