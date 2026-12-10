# Scan Output Contract

This is a semantic contract for supported scan output formats, not a byte-level format schema. It applies to terminal, HTML, PDF, SARIF, and Markdown.

## Finding invariants

- Each finding has exactly one tier from the authoritative classification.
- Confidence/evidence constrain severity: a confirmed demonstrated exploit cannot rank below a potential finding.
- Finding tier is consistent across renderers, grouped headings, machine-readable output, and exit treatment.
- A group tier is the maximum tier of its members.
- An unobserved-token claim is an Info observation, not an urgent verified vulnerability.
- Each rendered finding line names its producing scanner.
- Where a standard weakness classification exists, include it and actionable remediation.

## Coverage invariants

- Finding-capable checks record an attempt and terminal outcome, including passive checks.
- Findings with zero registered checks are an invalid accounting state and must be caught in automated tests.
- Incomplete coverage is presented at the same structural/visual level as finding totals, with incomplete percentage when material.
- Coverage causes are itemized by scanner and cause (blocked, timed out, authentication-required, other); cause totals reconcile to the overall incomplete total.
- Missing session configuration visibly names affected session-dependent families.
- Destructive mode reports only checks that actually applied and ran; zero applicable checks are stated explicitly.

## Crawl and path-probe invariants

- URL candidates are normalized and validated before a request; encoded quote artifacts in path segments are rejected.
- Escaped/nested quotes cannot become URL characters; legitimate encoded query parameters remain intact.
- Each wordlist entry is probed at most once per prefix; path-shaped entries are not prefixed again; prefix-inside-prefix cross-products are excluded.
- Repeated WAF blocks pause/drop that prefix branch at the approved threshold and are recorded as blocked coverage. The current plan proposes three consecutive blocks, with a reset after a non-blocked response; this policy needs approval before implementation.
- Prefix/wordlist pruning must preserve reference-target discovered endpoints while reducing requests by at least 70%.

## Sensitive-report invariants

- Reports warn that locations may be sensitive.
- Redaction masks secret values and sensitive locations while keeping counts, tiers, and the finding interpretable.
- No unmasked secret value or sensitive location remains in redacted output.

## Non-goals

- No new Tier 3 scanner family or report format is authorized by this contract.
- Format-specific layout may differ; semantic tier, evidence, and coverage meaning may not.
