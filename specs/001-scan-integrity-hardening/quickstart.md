# Quickstart: Validate Scan Integrity Hardening

This is a validation guide, not implementation instructions. Run tests from the Rust workspace directory (`riftlock/`). Use local fixtures and authorized reference targets only; no production target is embedded here.

## Prerequisites

- Rust toolchain supported by the workspace.
- Workspace dependencies available locally or through the configured package registry.
- Fixture tests must use in-process/mock targets; the reference-target check for path-probe volume must use an explicitly authorized test target.

## Validation sequence

1. **Audit ledger before edits**
   - For each audit claim, record the responsible logic, status (`confirmed`, `refuted`, or `intentional`), and one-line reason.
   - Confirm all caller paths and tests before applying any fix. Leave refuted and intentional behavior untouched.

2. **Run the affected crate tests during each local fix**
   - From `riftlock/`, use the relevant crate's existing test command and filter once the exact package/test names are identified during implementation.
   - Include regression tests for the reproducer, including separate encoded-quote and escaped/nested-quote extraction cases.
   - Expected: every new regression fails against the reproduced old behavior and passes with the scoped fix.

3. **Run the full tier gate after each priority tier**
   ```sh
   cargo test --workspace
   ```
   - Expected: all workspace tests pass before starting the next tier (FR-035).
   - Also ensure the workspace builds as part of its test invocation; report any compile/test failure before proceeding.

4. **Validate severity and output agreement (P1)**
   - Use one fixture set containing a confirmed authentication bypass and an unverified sensitive-data pattern match, plus an unobserved-token observation.
   - Render terminal, HTML, PDF, SARIF, and Markdown from the same findings.
   - Expected: confirmed exploit ranks above the potential match; every finding keeps the same tier; group headings use the highest member tier; the unobserved-token claim is Info/observation; exit treatment matches the shared classification.

5. **Validate coverage truthfulness (P2)**
   - Exercise finding-producing checks with recorded attempts, a finding with zero registered checks, materially incomplete coverage, no session configuration, and destructive mode with no applicable write-capable check.
   - Expected: zero-check findings are rejected by a test; shortfall and causes are visible alongside finding totals; session and destructive applicability warnings are explicit in supported outputs.

6. **Validate crawl/probe efficiency (P3)**
   - Fixture crawl pages and bundles containing encoded quotes, escaped quotes, nested quoting, template literals, and legitimate encoded query values.
   - Validate flat and path-shaped wordlist entries across the curated prefixes; simulate consecutive branch WAF blocks and a healthy peer branch.
   - Compare reference-target baseline/new request volume and discovered endpoints.
   - Expected: no quote-artifact request; no duplicated/re-prefixed path or prefix cross-product; blocked branch stops at the agreed threshold and is recorded; request volume falls by at least 70% without losing discovered endpoints (SC-005/006).

7. **Validate content detection (P4)**
   - Run seeded fixtures and benign controls for PEM keys, JWTs, provider/generic credentials, validated/invalid card numbers, phone/email data, and office document text/metadata.
   - Expected: at least 95% seeded secret detection, no more than 2% benign false positives, all seeded office-document secrets found, malformed/encrypted documents do not crash, valid cards found and invalid cards suppressed (SC-007–009).

8. **Validate reports and redaction (P5)**
   - Render multi-scanner findings and incomplete coverage in all supported formats, including per-scanner/per-cause cases and a redacted report.
   - Expected: every line has scanner attribution; mappings/remediations are present where applicable; cause totals reconcile; sensitive-location notice is present; redacted output contains no unmasked secret value/location and preserves finding counts and tiers (SC-010–014).

See [data-model.md](data-model.md) for entity invariants and [contracts/scan-output.md](contracts/scan-output.md) for cross-format semantics.
