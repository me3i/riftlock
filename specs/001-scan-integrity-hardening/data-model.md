# Data Model: Scan Integrity and Detection Hardening

This feature primarily validates and reconciles existing runtime entities; it does not require a persistent schema or new storage layer. Field names below describe the requirements-level model. Implementations should reuse existing Rust types where they carry the same meaning.

## Finding

A reported weakness or observation.

- **evidence**: Observable result or supporting record; distinguishes direct demonstration from inference.
- **confidence**: Confirmed, potential/high-confidence, or other existing confidence tier. A confirmed demonstrated exploit must not rank below a potential finding (FR-002).
- **severity**: Exactly one authoritative tier, reused by all output formats, summaries, grouping, and exit treatment (FR-001–FR-005).
- **scanner**: Producing engine identifier; required in every finding line (FR-028).
- **location**: Affected endpoint, file, or other surface; may contain sensitive information and is subject to report notice/redaction (FR-031).
- **classification**: Standard weakness mapping where one exists (FR-029).
- **remediation**: Concrete action appropriate to the finding class (FR-029).

**Validation**: severity must be derived consistently from evidence and confidence; unobserved-token claims are Info observations (FR-004); deduplication must not downgrade a confirmed copy (edge case); redaction must preserve counts, tiers, and interpretable evidence (FR-031, SC-014).

## Evidence Record

The observable basis for a finding.

- **kind/payload**: Existing typed evidence variant and its structured fields.
- **observation status**: Directly observed/demonstrated or inferred/unobserved, represented by evidence and confidence rather than a parallel report-only assertion.

**Validation**: Severity classification must remain exhaustive over evidence variants; claims stating the target never returned a token remain observations, not verified vulnerabilities (FR-004).

## Coverage Record

One attempted or planned check/endpoint and its final disposition.

- **scanner**: Responsible scanner.
- **subject**: Check or endpoint identifier.
- **outcome**: Tested/completed, blocked, timed out, failed, authentication-required, skipped, unattempted, or inconclusive as supported by existing coverage types.
- **cause**: WAF-blocked, timed out, authentication-required, other, where applicable to the cause breakdown.

**Validation**: Finding-capable checks register an attempt and outcome; passive checks use the same rules (FR-007/008). Per-scanner/per-cause incomplete totals must reconcile exactly to the overall incomplete total (FR-030, SC-012). A scan with findings and no recorded check attempts is invalid and tested (SC-002); passive observations must remain distinguishable from completed active checks.

## Session Configuration

The credentials and session variants supplied by the operator.

- **credentials/variants**: Existing authentication inputs; do not expose secret values in report output.
- **availability**: Whether meaningful session-dependent/cross-user checks can run.

**Validation**: Missing credentials or variants trigger a visible warning naming affected check families; one session variant does not imply cross-user coverage (FR-011, edge case).

## Scan Mode and Applicability

Requested assessment mode and the checks that actually applied.

- **requested mode**: Existing scan depth and destructive flag.
- **eligible checks**: Checks the mode could run.
- **applicable checks**: Eligible checks relevant to the target.
- **executed checks**: Checks that actually ran, with outcomes.

**Validation**: Banners describe executed/applicable work, not theoretical capability (FR-012/013). Destructive mode with zero applicable write/destructive checks explicitly reports zero and does not imply coverage.

## URL Candidate

A request target derived from page content, a bundle, discovered endpoint, or wordlist.

- **raw value**: Extracted candidate.
- **source**: Page link, script bundle, or wordlist.
- **normalized URL**: Candidate after resolution/canonicalization.
- **validation disposition**: Accepted or rejected with a reason before request.
- **branch/prefix**: Wordlist prefix branch for duplicate and WAF accounting.

**Validation**: Reject encoded quote artifacts in path segments; handle escaped/nested quoting without quote characters entering the URL; preserve legitimate encoded query parameters; deduplicate before requests; path-shaped entries are not prefixed again (FR-014–018).

## Document Extract

Bounded textual and metadata content from an office/archive document.

- **text**: Extracted body, slide, or shared-string content passed to the same secret detectors.
- **metadata**: Author, company, revision information as secondary signals.
- **status**: Extracted, malformed, encrypted, unsupported, or limit-exceeded observation.

**Validation**: Resource bounds apply; malformed/encrypted/oversized inputs fail closed without crash or unbounded memory; metadata does not substitute for content detection (FR-023/024, edge case).
