# Implementation Plan: Scan Integrity and Detection Hardening

**Branch**: `001-scan-integrity-hardening` | **Date**: 2026-12-10 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/001-scan-integrity-hardening/spec.md`

## Summary

Verify each audit claim against implementation before changing code, record it as confirmed, refuted, or intentional, and then fix confirmed defects in specification-priority order with regression coverage. Preserve the existing evidence-first severity and scan-coverage models where they work; extend their shared sources rather than adding parallel classifications. Harden URL extraction and bounded path probing, improve content detection only where supported by a reproduced gap, and align every report surface with the authoritative finding and coverage data. Do not add Tier 3 scanner families. The approved sensitive-data policy is Potential = High and Confirmed = Critical; repeated path-branch WAF handling stops that branch after three consecutive blocks, resetting after a non-blocked response. Both decisions were approved during this planning session under FR-036.

## Technical Context

**Language/Version**: Rust (workspace version not inspected under the requested read boundary)

**Primary Dependencies**: Existing Rust workspace crates and dependencies; reuse current code and established project patterns. Do not add dependencies until the bounded audit confirms an existing archive-reading capability is unavailable and a maintained capability is needed.

**Storage**: N/A; scan records and report models are runtime data.

**Testing**: Cargo unit/integration tests in the affected crates; after each priority tier, run the full workspace build and test suite as required by FR-035.

**Target Platform**: Existing Riftlock CLI target platforms; no platform change is specified.

**Project Type**: Rust workspace with CLI, scanner/discovery crates, shared core, and report crate.

**Performance Goals**: Meet the measurable outcomes in SC-001–SC-014; in particular, reduce reference-target path-probe volume by at least 70% without losing discovered endpoints (SC-006), detect at least 95% of seeded secret fixtures with no more than 2% benign-control false positives (SC-007), and bound document extraction so malformed, encrypted, or unusually large inputs fail closed (edge case).

**Constraints**: Verify before modifying; one regression test per confirmed defect; no unrelated refactoring; preserve scope/proof gates and bounded resource use; stop before Tier 3; report context exhaustion as specified. Existing APIs and dependency details outside the four reviewed source files remain to be checked during implementation, not guessed here.

**Scale/Scope**: P1 evidence/severity, P2 coverage, P3 crawl/path probing, P4 content detection, P5 reporting; only verified defects. Tier 3 scanner families are explicitly excluded. Initial source review was deliberately limited to `riftlock/crates/core/src/severity.rs`, `riftlock/crates/scanners/misconfig/src/lib.rs`, `riftlock/crates/discovery/src/crawler.rs`, and `riftlock/crates/cli/src/ui/lifecycle.rs`.

## Constitution Check

The checked-in `.specify/memory/constitution.md` contains template placeholders rather than ratified principles or enforceable gates. No constitution-specific violation can be assessed from that file. The plan therefore uses the concrete delivery constraints in FR-032–FR-038: verify first, test each confirmed defect, keep changes scoped, run the full workspace gate after each priority tier, surface design decisions for approval, and exclude Tier 3. No new project, service, or persistence layer is proposed.

**Gate status**: No actionable constitutional gate is defined in the supplied constitution file. Feature-specific gates are planned below; the constitution must be populated separately if it is intended to govern this work.

## Audit Findings So Far (bounded review)

These are preliminary observations from the four permitted source files, not a complete audit of every claim. The implementation phase must trace all remaining claims to their actual source and callers before edits (FR-032).

| Area | Preliminary evidence | Planning disposition |
|---|---|---|
| Severity | `severity_of` is an exhaustive evidence-only mapping. `SensitiveDataExposure` is currently Critical, while XSS potential and unobserved JWT claims have conditional lower tiers. Confidence is not an input to this function. | Verify the Finding/rendering call chain and apply the approved Potential High / Confirmed Critical policy in the shared classification without duplicating tier logic. |
| Passive coverage | `MisconfigScanner` stores a shared `Coverage`, but the inspected success path returns findings without recording a successful coverage/check outcome; timeout and failure paths do record endpoint outcomes. | Trace coverage API semantics and all finding-producing passive scanners. Register attempts/outcomes consistently if confirmed; do not add a blanket passive exemption. |
| Crawl URL/path probing | `Crawler` delegates page-link resolution to `canonical_url`; the wordlist is joined flat and under three prefixes, with no pre-request deduplication visible in the inspected loops. Path-shaped words are therefore candidates for repeated/nested probes. Branch-specific repeated-WAF stopping was not visible. | Apply the approved three-consecutive-block branch threshold if reproduced; verify request counts and retained endpoint coverage on the reference target before changing the curated prefix/wordlist set. Bundle quote handling is delegated to `crate::discover` and needs its own audit. |
| CLI lifecycle/reporting | The inspected lifecycle renderer uses shared severity for critical/high endpoint groups and includes aggregate coverage rows. Its attack-surface banner maps mode names to static probe-class descriptions. | Trace terminal and report renderers, session warnings, destructive applicability, per-scanner causes, scanner attribution, and redaction before deciding which output contracts need changes. |

## Priority Gates and Delivery Sequence

1. **P1 — Evidence and severity**: audit authoritative severity, confidence, grouping, deduplication, all five renderers, and exit treatment. Apply the approved policy: Potential sensitive-data matches are High and Confirmed exposures are Critical. Add the cross-format confirmed-auth-bypass versus potential-sensitive-match regression fixture. Full workspace build and tests must pass before P2.
2. **P2 — Coverage truthfulness**: trace every finding-producing check (including passive scanners), zero-check findings, per-cause coverage, session-dependent warnings, and destructive applicability/mode claims. Reuse existing ledger/outcome types. Full workspace build and tests must pass before P3.
3. **P3 — Crawl and probe efficiency**: run two independent FR-015 regressions: (a) the encoded-quote `%22` string-literal reproduction (the already-executed case), and (b) a separate escaped-quote (`\"`) and nested-quoting regression; these are two tests, not one combined case. For FR-016, use one wordlist pass against the start origin plus a small curated set of versioned API prefixes; try each wordlist entry at most once per prefix, do not prefix path-shaped entries again, and generate no prefix-inside-prefix combinations. Apply the approved threshold of three consecutive WAF blocks per prefix branch, resetting on a non-blocked response. For SC-006, before changing FR-016, capture baseline request volume and discovered-endpoint count against the local vulnerable practice application identified in the spec Assumptions, using the same scan configuration; apply the pruned wordlist/prefix logic, rerun against that same target/configuration, and diff both measurements. Require at least a 70% request-volume reduction and no decrease in discovered-endpoint count; the task fails if endpoint count drops even when request volume meets the reduction. Full workspace build and tests must pass before P4.
4. **P4 — Content detection**: audit current secret and structured-data detectors and existing document/archive dependencies. Add only confirmed gaps; bound extraction and fail closed. Validate seeded and benign corpora against SC-007–SC-009. No new scanner family. Full workspace build and tests must pass before P5.
5. **P5 — Reporting**: audit scanner attribution, weakness mappings/remediation, per-scanner/per-cause coverage, sensitivity notice, and redaction across terminal, HTML, PDF, SARIF, and Markdown. Preserve interpretability and finding totals/tiers. Run full workspace build and tests after the tier.

At every tier: keep a claim ledger with status and one-line reason; add a test that fails before and passes after each confirmed fix; leave refuted/intentional behavior untouched. Stop and report `Tier 3 pending scope` if work would require an excluded scanner family. Stop and report `[CONTEXT EXHAUSTED]` if the specified condition occurs.

## Project Structure

### Documentation (this feature)

```text
specs/001-scan-integrity-hardening/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   └── scan-output.md
└── tasks.md                 # generated by /speckit-tasks, not this plan
```

### Relevant source areas (verify exact files as claims are traced)

```text
riftlock/crates/core/src/                 # Evidence, severity, confidence, coverage contracts
riftlock/crates/discovery/src/             # HTML and bundle URL extraction, crawl, wordlist
riftlock/crates/scanners/*/src/            # Finding-producing active and passive checks
riftlock/crates/report/src/                # Shared report data and terminal/HTML/PDF/SARIF/Markdown renderers
riftlock/crates/cli/src/ui/                # Scan lifecycle, coverage warnings, mode and summary output
```

**Structure Decision**: Keep changes within the existing workspace crates and report/CLI paths. The four files read during planning are initial investigation anchors, not a presumption that every requirement can be implemented there. Add or modify additional files only when claim tracing demonstrates the responsible logic or test belongs there.

## Complexity Tracking

No constitutional violations identified. No new abstraction, service, persistence layer, or dependency is planned by default. Any required archive dependency must be justified after checking the existing workspace capabilities; no dependency is approved silently.

## Post-Design Constitution Check

The design remains within existing crates and runtime data structures, introduces no new service or storage boundary, and makes no assumption that all audit claims are defects. All feature-specific gates remain explicit in the priority sequence. Constitution assessment remains limited because the provided constitution is an unfilled template.
