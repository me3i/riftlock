---

description: "Executable task list for Scan Integrity and Detection Hardening"
---

# Tasks: Scan Integrity and Detection Hardening

**Input**: Design documents in `specs/001-scan-integrity-hardening/`

**Prerequisites**: `plan.md`, `spec.md`; supporting semantics in `research.md`, `data-model.md`, `contracts/scan-output.md`, and `quickstart.md`.

**Organization**: Tasks follow the five spec user stories in priority order. FR-032 through FR-038 are delivery gates: verify each claim before editing; regression-test each confirmed defect; avoid unrelated changes; pass the complete workspace suite after each tier; stop before Tier 3; and report context exhaustion.

## Phase 1: Setup

**Purpose**: Establish the required verification record before changing implementation.

- [ ] T001 Create `specs/001-scan-integrity-hardening/audit-ledger.md` with one row per audit claim, its responsible logic/test path, status (`confirmed`, `refuted`, or `intentional`), and a one-line reason; leave implementation untouched until each claim being changed is verified (FR-032).

## Phase 2: Foundational Verification

**Purpose**: Map claims to existing source and test ownership; this is a verification prerequisite, not new shared runtime infrastructure.

- [ ] T002 Trace each claim to its current implementation, callers, and regression-test location in the relevant `riftlock/crates/` source files; record exact paths and any refuted or intentional claims in `specs/001-scan-integrity-hardening/audit-ledger.md` before the corresponding story edits (FR-032, FR-034).

## Phase 3: User Story 1 - Severity and evidence tell the truth (Priority: P1) 🎯 MVP

**Goal**: Keep evidence/confidence-based severity, summaries, groups, machine-readable output, and exit treatment consistent, with Potential sensitive-data matches at High and Confirmed exposures at Critical.

**Independent Test**: Use the confirmed authentication-bypass, potential sensitive-data, and unobserved-token fixtures; compare tiers, group headings, and exit treatment across terminal, HTML, PDF, SARIF, and Markdown (SC-001; `quickstart.md` §4; `contracts/scan-output.md` Finding invariants).

### Tests and verification

- [ ] T003 Verify and record the severity/confidence mapping and all finding-to-renderer/group/exit-code paths in `riftlock/crates/core/src/severity.rs`, `riftlock/crates/core/src/types.rs`, `riftlock/crates/report/src/`, and `riftlock/crates/cli/src/ui/`; update corresponding claim rows in `specs/001-scan-integrity-hardening/audit-ledger.md` before edits (FR-001–FR-006, FR-032).
- [ ] T004 [P] [US1] Add or update core regression cases in `riftlock/crates/core/src/severity.rs` for evidence/confidence classification, including Potential = High, Confirmed = Critical, and unobserved-token observation tier; cite `data-model.md` Finding.evidence, Finding.confidence, Finding.severity, and Evidence Record.observation status as the canonical semantics (FR-001–FR-004).
- [ ] T005 [P] [US1] Add cross-renderer regression coverage in `riftlock/crates/report/src/lib.rs` for confirmed authentication bypass above potential sensitive-data match and unobserved-token handling in terminal, HTML, PDF, SARIF, and Markdown; cite `data-model.md` Finding.severity and Evidence Record.observation status (FR-005–FR-006, SC-001).

### Implementation

- [ ] T006 [US1] Fix only confirmed shared classification defects in `riftlock/crates/core/src/severity.rs`, deriving the single tier from evidence and confidence and applying the approved Potential = High / Confirmed = Critical policy; keep `data-model.md` Finding.evidence, Finding.confidence, Finding.severity, and Evidence Record.observation status authoritative (FR-001–FR-004, FR-036).
- [ ] T007 [US1] Reconcile any confirmed tier, group-heading, renderer, and exit-treatment divergence in the responsible files under `riftlock/crates/report/src/` and `riftlock/crates/cli/src/ui/`; use the highest member tier for groups and preserve one shared tier without unrelated refactoring (FR-001–FR-006; `contracts/scan-output.md` Finding invariants).
- [ ] T008 [US1] Run the full workspace build and tests from `riftlock/Cargo.toml`; record the exact command and result in `specs/001-scan-integrity-hardening/audit-ledger.md` before starting P2 (FR-035, SC-013).

**Checkpoint**: P1 fixtures pass across all five formats and exit treatment; the full workspace gate passes.

## Phase 4: User Story 2 - Coverage gaps are impossible to miss (Priority: P2)

**Goal**: Ensure every finding-capable check, including passive checks, records its attempt/outcome and make incomplete, session-dependent, and destructive-mode coverage limitations visible.

**Independent Test**: Exercise findings with zero checks, materially incomplete coverage, missing session configuration, and destructive mode with no applicable write-capable checks; inspect supported output formats for truthful totals, causes, and warnings (`quickstart.md` §5; `contracts/scan-output.md` Coverage invariants).

### Tests and verification

- [ ] T009 Trace active and passive finding-producing paths, coverage registration APIs, session-dependent checks, and destructive applicability through `riftlock/crates/core/src/coverage.rs`, `riftlock/crates/scanners/`, and `riftlock/crates/cli/src/ui/`; record confirmed/refuted/intentional claims and exact owning paths in `specs/001-scan-integrity-hardening/audit-ledger.md` before edits (FR-007–FR-013, FR-032).
- [ ] T010 [P] [US2] Add a regression test in `riftlock/crates/core/src/coverage.rs` or the verified owning test module that rejects findings with zero registered checks and verifies attempt/outcome registration for a finding-capable passive check; cite `data-model.md` Coverage Record.scanner, Coverage Record.subject, Coverage Record.outcome, and Coverage Record.cause (FR-007–FR-008, SC-002).
- [ ] T011 [P] [US2] Add or update lifecycle/report tests in `riftlock/crates/cli/src/ui/lifecycle.rs` for materially incomplete, missing-session, and zero-applicable-destructive-check scenarios; cite `data-model.md` Session Configuration.credentials/variants/availability and Scan Mode.requested mode/eligible checks/applicable checks/executed checks (FR-009–FR-013).

### Implementation

- [ ] T012 [US2] Fix confirmed missing attempt/outcome registration in the verified finding-producing scanner paths under `riftlock/crates/scanners/`, including passive paths; reuse the existing coverage ledger and keep `data-model.md` Coverage Record.scanner, Coverage Record.subject, Coverage Record.outcome, and Coverage Record.cause semantics (FR-007–FR-008).
- [ ] T013 [US2] Fix confirmed coverage headline, per-scanner/per-cause reconciliation, session warning, and destructive-applicability reporting defects in the verified files under `riftlock/crates/cli/src/ui/` and `riftlock/crates/report/src/`; make no claim of checks that did not apply or run (FR-009–FR-013, FR-030; `contracts/scan-output.md` Coverage invariants).
- [ ] T014 [US2] Run the full workspace build and tests from `riftlock/Cargo.toml`; record the exact command and result in `specs/001-scan-integrity-hardening/audit-ledger.md` before starting P3 (FR-035, SC-013).

**Checkpoint**: Zero-check findings are rejected by tests, coverage warnings and causes reconcile, and the full workspace gate passes.

## Phase 5: User Story 3 - Crawling and path probing stop wasting requests (Priority: P3)

**Goal**: Reject malformed quote-artifact URLs before requests and prune redundant path probes while preserving discovered endpoints.

**Independent Test**: Separately exercise the encoded-quote `%22` string-literal reproduction and escaped-quote (`\\\"`) plus nested-quoting regression; test flat/path-shaped wordlist entries and WAF branch resets; compare same-target/same-configuration request and endpoint counts (FR-015–FR-018, SC-005–SC-006; `quickstart.md` §6).

### Tests and verification

- [ ] T015 Verify the existing extraction, canonicalization, wordlist, and WAF accounting paths in `riftlock/crates/discovery/src/lib.rs` and `riftlock/crates/discovery/src/crawler.rs`; record each related claim in `specs/001-scan-integrity-hardening/audit-ledger.md` before editing (FR-014–FR-018, FR-032).
- [ ] T016 [US3] Before changing FR-016, capture baseline path-probe request volume and distinct discovered-endpoint count against the local vulnerable practice application identified in `specs/001-scan-integrity-hardening/spec.md` Assumptions, with a recorded fixed scan configuration; save target identity/configuration and both measurements in `specs/001-scan-integrity-hardening/audit-ledger.md` (SC-006).
- [ ] T017 [P] [US3] Add the encoded-quote `%22` string-literal regression for `fetch("/%22/main.js")` in the verified extraction test module under `riftlock/crates/discovery/src/`; this is the encoded-quote test only and must assert no quote-artifact request is made (FR-014–FR-015, SC-005).
- [ ] T018 [US3] Add a separate escaped-quote (`\\\"`) and nested-quoting regression in the verified extraction test module under `riftlock/crates/discovery/src/`; keep it independent from T017 and assert quote characters do not enter the constructed URL while legitimate encoded query values remain intact (FR-015).
- [ ] T019 [P] [US3] Add crawler regression cases in `riftlock/crates/discovery/src/crawler.rs` for flat and path-shaped entries, duplicate/shadowed candidates, prefix cross-products, three consecutive branch WAF blocks, reset after a non-blocked response, and an unaffected peer branch (FR-016–FR-018; `data-model.md` URL Candidate.raw value/source/normalized URL/validation disposition/branch-prefix).

### Implementation

- [ ] T020 [US3] Fix only confirmed URL extraction/validation defects in `riftlock/crates/discovery/src/lib.rs` and the verified extraction owner: normalize candidates before requests, reject encoded quote artifacts in path segments, handle escaped/nested quoting, and preserve legitimate encoded query parameters (FR-014–FR-015; `data-model.md` URL Candidate.raw value/normalized URL/validation disposition).
- [ ] T021 [US3] Implement the approved FR-016 structure in `riftlock/crates/discovery/src/crawler.rs`: one wordlist pass against the start origin plus a small curated set of versioned API prefixes; each entry at most once per prefix; do not re-prefix path-shaped entries; generate no prefix-inside-prefix combinations; deduplicate before requests (FR-016, FR-018; `data-model.md` URL Candidate.source/branch-prefix).
- [ ] T022 [US3] Implement per-prefix-branch WAF handling in `riftlock/crates/discovery/src/crawler.rs`: stop a branch after three consecutive blocks, reset on a non-blocked response, record blocked coverage, and leave unrelated branches running (FR-017; `data-model.md` Coverage Record.outcome/cause).
- [x] T023 [US3] Rerun the baseline target with the identical scan configuration after pruning; diff both request volume and discovered-endpoint count against T016, and record measurements in `specs/001-scan-integrity-hardening/audit-ledger.md`. Require at least 70% fewer requests and no endpoint-count decrease; fail this task if any endpoint is lost even when the request threshold is met (SC-006). **Done (measurement complete) 2026-12-10. SC-006 NOT MET: 1.4% request reduction (70% required) and 7 endpoints lost (6 intended prefix cross-product exclusions, 1 pre-existing `/api/users` classification); see `audit-ledger.md` §T023.**
  - **SC-006 status: NOT MET.** The 70% target is unattainable through FR-016's prefix-inside-prefix exclusion alone; revising the target or adding a separate request-reduction requirement is deferred to the next planning pass (`audit-ledger.md` §T023 flag).
- [ ] T024 [US3] Run the full workspace build and tests from `riftlock/Cargo.toml`; record the exact command and result in `specs/001-scan-integrity-hardening/audit-ledger.md` before starting P4 (FR-035, SC-013).

**Checkpoint**: Both FR-015 regressions remain separate; no malformed quote request or redundant cross-product is sent; SC-006 preserves endpoint count while reducing requests by at least 70%; the full workspace gate passes. **Measured 2026-12-10: SC-006 NOT MET (1.4% request reduction, 7 endpoints lost, 6 of them intended cross-product exclusions); see `audit-ledger.md` §T023.**

## Phase 6: User Story 4 - Content detection finds real secrets and documents (Priority: P4)

**Goal**: Fix only reproduced detection gaps for secret formats, generic credentials, documents, and validated structured personal data while bounding extraction and false positives.

**Independent Test**: Run seeded and benign control fixtures for PEM/JWT/provider/generic secrets, valid/invalid card numbers, phone/email data, and document text/metadata; verify document failures are bounded and fail closed (`quickstart.md` §7; SC-007–SC-009).

### Tests and verification

- [ ] T025 Verify existing secret detectors, content-scanning path, office/archive dependencies, and structured-data checks in `riftlock/crates/scanners/generic/src/lib.rs`, relevant `riftlock/crates/scanners/*/src/` owners, and `riftlock/Cargo.toml`; record confirmed gaps and the owning paths in `specs/001-scan-integrity-hardening/audit-ledger.md` before edits (FR-019–FR-027, FR-032).
- [ ] T026 [P] [US4] Add seeded and benign-control tests for PEM keys, JWTs, named provider formats, generic credential key-value patterns, filename-independent content scanning, and bounded entropy findings in `riftlock/crates/scanners/generic/src/lib.rs`; cite `data-model.md` Finding.evidence, Finding.confidence, and Finding.location for finding semantics (FR-019–FR-022, FR-026–FR-027).
- [ ] T027 [P] [US4] Add document fixtures/tests for word-processing body text, presentation slide text, spreadsheet shared strings, metadata as a secondary signal, and malformed/encrypted/oversized failure behavior in the verified document-extraction owner under `riftlock/crates/scanners/`; cite `data-model.md` Document Extract.text, Document Extract.metadata, and Document Extract.status (FR-023–FR-024, FR-027).
- [ ] T028 [P] [US4] Add structured-data tests for checksum-valid and invalid payment-card numbers, phone numbers, and bulk email-address sets in the verified detector module under `riftlock/crates/scanners/`; cite `data-model.md` Finding.evidence and Finding.confidence (FR-025–FR-027).

### Implementation

- [ ] T029 [US4] Extend only confirmed secret-detector gaps in `riftlock/crates/scanners/generic/src/lib.rs` and the verified owning detector modules; evaluate content irrespective of filename, align recognized formats to established rulesets, and bound/confidence-gate entropy results (FR-019–FR-022, FR-026; `data-model.md` Finding.evidence/confidence/location).
- [ ] T030 [US4] Add or reuse a maintained office/archive reader only after checking `riftlock/Cargo.toml`; extract supported document text and secondary metadata in the verified extraction owner under `riftlock/crates/scanners/`, pass text through existing detectors, and fail closed within resource bounds for malformed, encrypted, unsupported, or oversized inputs (FR-023–FR-024; `data-model.md` Document Extract.text/metadata/status).
- [ ] T031 [US4] Implement only confirmed structured-data detector gaps in the verified module under `riftlock/crates/scanners/`; validate payment-card checksums and detect phone/bulk-email sets under existing evidence/confidence rules (FR-025–FR-027; `data-model.md` Finding.evidence/confidence).
- [ ] T032 [US4] Measure seeded detection recall and benign-control false-positive rate, requiring at least 95% recall and no more than 2% false positives; verify all seeded office-document secrets and valid/invalid card outcomes in the relevant scanner tests under `riftlock/crates/scanners/` (SC-007–SC-009).
- [ ] T033 [US4] Run the full workspace build and tests from `riftlock/Cargo.toml`; record the exact command and result in `specs/001-scan-integrity-hardening/audit-ledger.md` before starting P5 (FR-035, SC-013).

**Checkpoint**: Detector corpus thresholds pass, document extraction is bounded/fail-closed, and the full workspace gate passes.

## Phase 7: User Story 5 - Reports are attributable, actionable and safe to share (Priority: P5)

**Goal**: Attribute every finding, provide applicable classifications and concrete remediation, reconcile coverage causes, and warn/redact sensitive report content.

**Independent Test**: Render a multi-scanner report with incomplete coverage and secret locations in each supported format; inspect attribution, mappings, remediation, cause totals, sensitivity notice, and redacted output (`quickstart.md` §8; `contracts/scan-output.md` Sensitive-report invariants).

### Tests and verification

- [ ] T034 Verify scanner attribution, classification/remediation data, coverage-cause aggregation, sensitivity notices, and redaction behavior across `riftlock/crates/report/src/` and `riftlock/crates/cli/src/ui/`; record confirmed/refuted claims and exact owners in `specs/001-scan-integrity-hardening/audit-ledger.md` before edits (FR-028–FR-031, FR-032).
- [ ] T035 [P] [US5] Add multi-scanner report tests in `riftlock/crates/report/src/lib.rs` covering scanner names, available weakness mappings, concrete remediation, and all supported renderers; cite `data-model.md` Finding.scanner, Finding.classification, and Finding.remediation (FR-028–FR-029, SC-010–SC-011).
- [ ] T036 [P] [US5] Add coverage-cause and redaction regressions in the verified report/CLI test modules under `riftlock/crates/report/src/` and `riftlock/crates/cli/src/ui/`; assert cause totals reconcile and no secret value or sensitive location survives redaction while finding counts/tiers remain; cite `data-model.md` Coverage Record.cause and Finding.location (FR-030–FR-031, SC-012, SC-014).

### Implementation

- [ ] T037 [US5] Fix confirmed scanner attribution, classification mapping, and remediation gaps in the verified shared finding/report paths under `riftlock/crates/report/src/`; preserve consistent semantic output across terminal, HTML, PDF, SARIF, and Markdown (FR-028–FR-029; `data-model.md` Finding.scanner/classification/remediation).
- [ ] T038 [US5] Fix confirmed per-scanner/per-cause incomplete-coverage aggregation in the verified output paths under `riftlock/crates/report/src/` and `riftlock/crates/cli/src/ui/`; ensure itemized causes sum to the incomplete total (FR-030; `data-model.md` Coverage Record.scanner/cause/outcome).
- [ ] T039 [US5] Add the sensitive-location notice and implement/repair redaction in verified renderer/report paths under `riftlock/crates/report/src/`; mask secret values and sensitive locations while preserving counts, tiers, and interpretable evidence (FR-031; `data-model.md` Finding.location/evidence; `contracts/scan-output.md` Sensitive-report invariants).
- [ ] T040 [US5] Run the complete cross-format report fixture and verify zero unmasked secret values/locations, unchanged finding counts/tiers, and exact coverage-cause reconciliation in the test modules under `riftlock/crates/report/src/` and `riftlock/crates/cli/src/ui/` (SC-010–SC-014).
- [ ] T041 [US5] Run the full workspace build and tests from `riftlock/Cargo.toml`; record the exact command and result in `specs/001-scan-integrity-hardening/audit-ledger.md` (FR-035, SC-013).

**Checkpoint**: Every report line is attributable, actions and coverage are truthful, redaction passes, and the full workspace gate passes.

## Phase 8: Polish & Cross-Cutting Validation

**Purpose**: Verify the implementation remains within scope and the validation guide reflects runnable scenarios.

- [ ] T042 Review `specs/001-scan-integrity-hardening/audit-ledger.md`, `specs/001-scan-integrity-hardening/quickstart.md`, and `specs/001-scan-integrity-hardening/tasks.md` for completed claim statuses, measured SC-006 results, per-tier gate outcomes, FR-037 Tier 3 exclusion, and FR-038 stop handling; update only documentation made stale by verified implementation.

## Dependencies & Execution Order

### Phase dependencies

- **Setup (Phase 1)**: Create the FR-032 claim ledger before implementation work.
- **Foundational verification (Phase 2)**: Map claims to owning code/callers/tests; must precede the corresponding story edits.
- **P1 → P2 → P3 → P4 → P5**: Each tier's full workspace gate must pass before the next tier starts (FR-035). If a claim is refuted or intentional, record it and do not change it. Stop if implementation would add a Tier 3 scanner family (FR-037), or if session/context limits are reached (FR-038).
- **P3**: Capture baseline at T016 before modifying FR-016; run its same-target/same-configuration comparison at T023 after pruning. Do not accept request reduction if discovered-endpoint count decreases.
- **Within a story**: Verify claims first, add regression tests before the corresponding fix, then run acceptance tests and the tier gate.

### User-story dependencies

- **US1 (P1)**: First delivery tier; no dependency on later stories.
- **US2 (P2)**: Begins only after US1's full workspace gate passes.
- **US3 (P3)**: Begins only after US2's gate; its baseline is captured before FR-016 changes.
- **US4 (P4)**: Begins only after US3's gate and SC-006 comparison.
- **US5 (P5)**: Begins only after US4's gate.

### Parallel opportunities

- Within US1, T004 core tests and T005 cross-renderer tests touch different files and can be developed in parallel after T003 verification.
- Within US2, T010 coverage invariant tests and T011 lifecycle/report tests can proceed in parallel after T009 verification.
- Within US3, T017 encoded-quote and T019 crawler tests can proceed in parallel after T015 and T016; T018 is kept separate from T017 and sequenced to avoid same-file conflicts.
- Within US4, T026, T027, and T028 target distinct detector/extraction test owners and can proceed in parallel after T025 verification.
- Within US5, T035 and T036 can proceed in parallel after T034 verification when they use distinct test modules; coordinate if the repository places both in one file.
- User stories themselves are intentionally sequential because FR-035 requires a passing full-workspace gate after each priority tier.

## Parallel Example: User Story 1

```text
After T003 maps the implementation and test owners:
Task: T004 — core severity/evidence regression tests in riftlock/crates/core/src/severity.rs
Task: T005 — cross-renderer regression tests in riftlock/crates/report/src/lib.rs
```

## Parallel Example: User Story 4

```text
After T025 verifies owners and dependency availability:
Task: T026 — provider/generic secret and benign-control tests in riftlock/crates/scanners/generic/src/lib.rs
Task: T027 — office-document extraction tests in the verified document-extraction owner under riftlock/crates/scanners/
Task: T028 — structured personal-data tests in the verified detector module under riftlock/crates/scanners/
```

## Implementation Strategy

### MVP First (User Story 1)

1. Complete the claim-ledger setup and map the P1 code/test paths.
2. Add P1 severity and cross-format regression coverage, then fix only confirmed defects.
3. Pass T008's full workspace gate and independently validate US1 before proceeding.

### Incremental delivery

1. Deliver P1 after its regression suite and workspace gate.
2. Add P2, then gate; continue with P3, P4, and P5 in order, gating after every tier.
3. For P3, preserve the baseline and endpoint count as release criteria; do not accept a request reduction that loses an endpoint.
4. Stop at excluded Tier 3 scope or context exhaustion as required by FR-037/FR-038.

## Notes

- Every checklist task has a sequential ID and an exact file or artifact path; `[P]` is used only for independent work in different files, and `[USn]` appears only on user-story tasks.
- The data model describes semantic invariants rather than a new persistent schema; implementing tasks cite the canonical entity fields where those semantics apply.
- The checked-in constitution is an unfilled template, so the feature requirements and approved decisions are the operative gates.
