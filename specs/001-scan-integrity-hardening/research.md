# Research: Scan Integrity and Detection Hardening

**Date**: 2026-12-10

Planning research is bounded by the requested inputs: feature spec, requirements checklist, and the four source files identified for initial review. This is not a repository-wide audit. Unverified audit claims remain implementation tasks under FR-032, not assumed defects.

## Decisions

### Keep evidence and severity classification authoritative

- **Decision**: Preserve the shared severity classifier as the only severity source, and inspect the confidence/rendering/exit-code call chain before code changes. The approved policy is Potential sensitive-data match = High and Confirmed exposure = Critical (FR-036).
- **Rationale**: `severity.rs` already contains an exhaustive `Evidence` mapping and tests that enumerate its variants. The feature asks for confidence to be reflected consistently, not for parallel renderer-specific mappings.
- **Alternatives considered**: Per-renderer severity overrides (rejected because they create divergence); rebuild the classification table (rejected absent evidence that the shared table itself is defective).

### Treat coverage as ledger-backed attempt and outcome data

- **Decision**: Reuse the existing coverage/check accounting model and add registration only where the audit proves a finding-capable path is missing it. Do not exempt passive scanners by default.
- **Rationale**: The specification explicitly requires passive checks to register on the same terms as active ones and permits only an explicit, uniformly applied exception. The inspected misconfiguration scanner has coverage state and records failure outcomes, so implementation should first confirm the intended success-path API.
- **Alternatives considered**: A second passive-only counter or blanket passive exemption (rejected because it splits coverage semantics and conflicts with FR-008).

### Normalize and deduplicate probes before network I/O

- **Decision**: Reject malformed quote-artifact URL paths before requests. The FR-015 quote-extraction coverage is two independent tests: (1) the encoded-quote `%22` string-literal reproduction, and (2) a separate escaped-quote (`\"`) and nested-quoting regression; they are not combined into one case. For FR-016, perform one wordlist pass against the start origin plus a small curated set of versioned API prefixes; try each wordlist entry at most once per prefix, do not re-prefix path-shaped entries, and generate no prefix-inside-prefix combinations. Track WAF blocks by branch and stop after the approved three consecutive blocks, resetting on any non-blocked response.
- **Rationale**: This is the smallest deterministic structure answering US3/FR-016 while limiting request waste without disabling unrelated branches. Before any FR-016 change, capture baseline request volume and discovered-endpoint count on the spec's local vulnerable practice application with a fixed scan configuration; after applying the pruned logic, rerun against that same target/configuration and diff both measurements. The change must reduce request volume by at least 70% and preserve the endpoint count; any endpoint-count drop fails the task (SC-006).
- **Alternatives considered**: Continue the current broad cross-product (rejected because it wastes budget); globally stop all probing on one branch's blocks (rejected because unrelated branches may remain useful); use a different WAF threshold (rejected; three consecutive blocks was approved in planning).

### Reuse current detection and dependency surface first

- **Decision**: Before adding detectors or a document/archive dependency, inspect existing detectors and workspace dependencies in implementation. Extend current detector paths and use an already-installed maintained archive reader if one exists; otherwise document a dependency proposal before introducing it.
- **Rationale**: The spec allows a maintained archive-reading capability but explicitly says to prefer what already exists. The planning boundary did not include manifests or other scanner source, so no dependency fact is inferred here.
- **Alternatives considered**: Add a new archive dependency immediately (rejected until existing capabilities are checked); use filename-only heuristics or bespoke token guesses (rejected by FR-019, FR-022).

### Make output contract semantic and cross-format

- **Decision**: Treat output invariants as one shared semantic contract: authoritative tier, scanner attribution, coverage completeness and cause, and explicit sensitivity/redaction behavior; validate all supported renderers against shared fixtures.
- **Rationale**: FR-001–FR-005 and FR-009/FR-028–FR-031 demand cross-format agreement. Output-specific formatting can differ, but finding tier and interpreted coverage must not.
- **Alternatives considered**: Require byte-identical output formats (rejected because formats have different structures); document each renderer as independent truth (rejected because it permits drift).

## Research notes and remaining verification

- `severity.rs` has an exhaustive evidence-to-severity match and a full variant table; `SensitiveDataExposure` currently maps to Critical without a confidence parameter. This confirms a design question, not necessarily a production bug.
- The inspected `MisconfigScanner` has shared coverage state and records endpoint timeout/failure, while its success path returns findings without an obvious success registration. Verify the coverage API semantics and all other passive finding paths before concluding it violates FR-007/008.
- The crawler already has `canonical_url` for page-derived links, a wordlist, three API prefixes, and request-level scope checks. Path wordlist deduplication and WAF branch accounting are not visible in the inspected loops; confirm execution and current downstream accounting before changing.
- Bundle endpoint extraction delegates to `crate::discover`; its implementation was intentionally not opened under the bounded-review instruction. FR-015 requires two independent tests: an encoded-quote `%22` string-literal reproduction (the already-executed case), and a separate escaped-quote (`\"`) plus nested-quoting regression; do not combine these into one test.
- CLI lifecycle contains shared severity grouping, coverage calculations and static mode descriptions. This alone does not establish that every report format or scan configuration has the intended behavior; trace report renderers and config callers during audit.
- No third-party/library or external API best-practice research is required for planning: this is an internal Rust workspace change and existing project patterns are to be preferred. Workspace dependency inventory, exact crate test selectors, and reference-target setup remain implementation checks rather than unresolved design choices.
