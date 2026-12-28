# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Riftlock is a single-binary Rust security scanner (Cargo workspace, edition 2021) that proves web/BaaS exposures with evidence instead of heuristics. A scan sends active HTTP probes; the default `read` depth is safe, `normal` is passive, and `--godmode` adds destructive write probes. The authorization, scope, and evidence invariants below are the product — preserve them.

## Commands

```sh
cargo build --workspace
cargo test --workspace
cargo run -p riftlock-cli -- scan https://example.test --depth normal
cargo run -p riftlock-cli -- --help
```

Run one test or one test binary:

```sh
cargo test -p riftlock-core breaker_trips_on_tenth_consecutive_failure_and_resets_on_health
cargo test -p riftlock-cli --test no_args_help
```

- Binary name is `riftlock`; package is `riftlock-cli` (version in `crates/cli/Cargo.toml`).
- Integration tests: `crates/core/tests`, `crates/cli/tests`, `crates/scanners/generic/tests`. Most tests are `#[cfg(test)]` modules beside the code. Scanner tests use `wiremock`; do not make tests depend on the network.
- Release packaging: `./build-bundle.sh` builds x86_64 + aarch64 `*-linux-musl` binaries and a zip in `dist/`; `.github/workflows/release.yml` does the same on `v*` tags. Both need musl cross-linkers. The bundle version is read from `crates/cli/Cargo.toml`.
- There is no rustfmt/clippy config and no lint/test CI job — the release workflow is the only workflow.

## Scan pipeline

`run_scanners` in `crates/cli/src/main.rs` is the conductor:

1. Build one `ScopedClient` and `ScopeGuard`; every request goes through them (scope check, redirect boundary, per-host rate limit).
2. Discovery (`crates/discovery`): crawl the page and bundles, AST-extract endpoints, methods and parameter names (oxc/tree-sitter), and Supabase tables/RPCs/buckets. It produces `DiscoveryContext` and never emits findings.
3. Construct every selected scanner (`auto` = all providers whose `matches()` accepts the target) and spawn them concurrently in a `JoinSet` with a per-engine wall-clock budget (Normal 10 s, Read 60 s, Godmode 180 s) and a shared rate limit (5/20/50 RPS).
4. Drain results in spawn order for determinism, merge findings, then let `ChainBuilder` add attack-path chains.
5. Render reports and coverage, then exit with the code for findings/error/scope refusal.

Crate roles:

- `crates/core` — shared contract: `Scanner`/`DynamicScanner` traits, `Evidence`, proof gate, scope, depth, `ScopedClient`, payloads, sessions, coverage, severity, redaction.
- `crates/engine` — the shared intelligence layer: `router::classify_response` (Known vs Uncertain, e.g. WAF HTML), deterministic `StaticVerifier` (rejects WAF/challenge claims; no model weights), `ChainBuilder` (links only what stored evidence proves — currently a same-host source-map + auth-bypass pair).
- `crates/scanners/*` — one crate per provider, each implementing `Scanner` and optionally `DynamicScanner`.
- `crates/report` — human/JSON/NDJSON/SARIF/HTML/Markdown/PDF; the evidence variant name is the stable rule ID.
- `crates/fingerprint` — page + up to 50 bundles: Supabase key classification, JWT decoding, tech markers; shares a `FetchCache` with discovery.
- `crates/cli` — clap parsing, depth/godmode authorization, budgets, concurrency, coverage merging, checkpoints, terminal UI.

## Invariants

- **One finding path.** `Finding` has a private constructor and only `ProofGate::admit`/`admit_lab` (`crates/core/src/proof.rs`) creates one. `Evidence` (`crates/core/src/types.rs`) is the entire finding payload. Heuristic material is rejected, never reported.
- **Provenance sets confidence.** `Evidence::provenance()` classifies fingerprint / passive observation / probe-derived / actively verified; the gate maps those to `Potential` vs `Confirmed`. A new `Evidence` variant requires updating the exhaustive matches in `core/types.rs` (`is_passive_observation`, `is_actively_verified`), `core/severity.rs` (a compile error by design), and `report::rule_id`. Choose a descriptive variant name: it becomes the rule ID.
- **Lab-only evidence needs a `LabGuard`.** `WriteProof`, `IdorProof`, `BusinessLogicBypass`, `PrivilegeEscalation`, and `MassAssignment` are refused without it. A scope file authorizes destructive probes only when the host matches, `max_depth: write`, and `allow_destructive: true`. Without one, `--godmode` requires an interactive typed `yes`; non-interactive runs are refused with exit 3.
- **Scope is enforced centrally.** An empty scope list means passive-only; `ScanPolicy::ReadOnly` refuses POST/PUT/PATCH/DELETE; redirects must stay within the same host/scheme/port and hop limit; `--scope` replaces the default target origin. Never bypass the guard for a “harmless” request.
- **Secrets stay redacted.** `SecretValue` has a redacting `Debug` and `#[serde(skip)]`; reports and checkpoints carry masked values only. Checkpoints deliberately omit credentials, cookies, and session tokens — those are re-read from env on resume.
- **Coverage is first class.** Every check records tested, WAF-blocked, timed-out, auth-required, skipped, or circuit-open outcomes. Blocked/timed-out checks are `Inconclusive`, never fabricated findings; incomplete coverage exits 2 and reports the untested surface.
- **Failures stay visible.** Budget overruns, shared-transport failures, and open circuit breakers become recorded `ScanError`s, not empty successful scans. Scanners that accumulate findings should honor the `scan_until` deadline and return partial results.
- **Exit codes are fixed:** 0 clean, 1 findings, 2 error/incomplete, 3 scope/authorization refusal.

## Adding a scanner

1. Add a crate under `crates/scanners/<name>`, then add it to `[workspace] members` and `[workspace.dependencies]` in the root `Cargo.toml`.
2. Implement `riftlock_core::Scanner` (`id`, `matches`, `scan`); add `DynamicScanner` if it probes discovered endpoints × params. Give it a `coverage` field and record every check outcome.
3. Wire it in `crates/cli/src/main.rs`: import it, add it to both provider validation lists, derive `run_<name>`, construct it with the discovery inputs it needs, pass `coverage: coverage.clone()`, and call `push_scan!`. `Scanner` uses RPITIT and is not dyn-compatible, so dispatch stays on the concrete type.
4. Map any new `Evidence` variant through provenance, severity, and rule ID as above.
5. Test with `wiremock`, including a checked negative and a WAF/inconclusive path.

## Configuration and environment

- `./riftlock.toml` supplies defaults (`target`, `depth`, `format`, `wordlist`, `discovery_budget`); CLI flags override. `--config PATH` loads another file.
- Authenticated checks read `RIFTLOCK_SESSION_GUEST`, `RIFTLOCK_SESSION_USER_A`, `RIFTLOCK_SESSION_USER_B`, `RIFTLOCK_SESSION_ADMIN`; the login matrix also reads `RIFTLOCK_USER_A_EMAIL` and `RIFTLOCK_USER_A_PASS`. Missing credentials make those checks skip cleanly.
- An interrupted scan writes a checkpoint and prints a scan ID; `--resume ID` skips engines already completed. Bump `CHECKPOINT_VERSION` in `crates/cli/src/checkpoint.rs` when the layout changes.
- Reports: `human` (default), `json`, `ndjson`, `sarif`, `html`, `markdown`/`md`, `pdf`. A self-contained HTML report is written alongside other formats; `--format human --output` writes SARIF instead.
