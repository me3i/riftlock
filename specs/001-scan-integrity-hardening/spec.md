# Feature Specification: Scan Integrity and Detection Hardening

**Feature Branch**: `001-scan-integrity-hardening`

**Created**: 2026-12-10

**Status**: Draft

**Input**: User description: "Riftlock scan audit follow-up. Two production scans were reviewed from terminal output and a generated PDF only, producing a tiered list of suspected trust, coverage, crawl, detection and reporting defects. The work must verify every claim against the implementation before changing anything, fix confirmed defects in tier order with a regression test each, and leave non-defects untouched. Tier 3 (new scanner families) is explicitly out of scope."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Severity and evidence tell the truth (Priority: P1)

A security engineer runs a scan and reads the summary. A confirmed, actively demonstrated exploit must never appear less severe than a passive guess, and a group heading must never contradict the severity shown on the findings inside it. Claims that no token or payload was directly observed must be presented as observations, not as verified vulnerabilities.

**Why this priority**: Every other output is worthless if the report ranks speculation above proof. This is the product's central "evidence-first" promise and the highest trust risk observed.

**Independent Test**: Run detector-independent fixture scans containing (a) a confirmed authentication bypass, (b) an unverified sensitive-data pattern match, and (c) an unobserved-token claim, then compare the displayed tiers, group headings, machine-readable output and exit-code treatment.

**Acceptance Scenarios**:

1. **Given** a confirmed exploit and an unverified guess in the same report, **When** the report renders in any supported format, **Then** the confirmed exploit's tier is at least as high as the guess's tier and the group heading matches the highest tier among its members.
2. **Given** a finding whose own description says the token was never observed, **When** the report renders, **Then** it appears as an observation in the lowest tier, not under "fix these first".
3. **Given** the same set of findings, **When** terminal, HTML, PDF, SARIF and Markdown outputs are compared, **Then** every finding carries the same tier in all five.
4. **Given** a passive secret-pattern match and a confirmed secret exposure of the same class, **When** both render, **Then** the confirmed one is ranked above the passive one.

---

### User Story 2 - Coverage gaps are impossible to miss (Priority: P2)

A user needs to know how much of the intended assessment actually completed. A scanner that reports findings while recording zero checks, or a scan where roughly half the checks were blocked, timed out or inconclusive, must not present a calm "one problem" headline with the shortfall in a trailing footnote. Likewise, when the chosen mode cannot exercise whole families of checks (no session credentials, or destructive mode with no applicable destructive engine), the output must say so.

**Why this priority**: Silent degradation turns a partial scan into a false assurance of safety. It is second only to false severity because users act on both.

**Independent Test**: Produce reports from (a) a scanner that emits findings with no recorded checks, (b) a scan with a large blocked/incomplete share, (c) a scan with no session configuration, and (d) destructive mode against a target with no applicable destructive engine; inspect each output format.

**Acceptance Scenarios**:

1. **Given** any scan where findings are reported, **When** coverage is summarized, **Then** the check counts are greater than zero and every finding-producing check has a recorded attempt.
2. **Given** a scan where a material share of checks did not complete, **When** the headline renders, **Then** the completion shortfall is shown at the same visual and structural level as the finding count in every format.
3. **Given** no session credentials or session variants are supplied, **When** the scan starts or summarizes, **Then** a visible warning states that cross-user and session-dependent checks will not run and names the affected families.
4. **Given** destructive mode is requested but no destructive-capable check applies to the target, **When** the scan starts or summarizes, **Then** the output names the destructive checks that actually ran (possibly zero) and does not claim destructive coverage that did not occur.

---

### User Story 3 - Crawling and path probing stop wasting requests (Priority: P3)

An operator watching a scan sees requests to malformed URLs containing encoded quote characters, and hundreds of "actively testing" lines against nonsensical combined paths. These burn the request budget, trigger WAF blocks against nearby real endpoints, and make the scan look uncontrolled.

**Why this priority**: It degrades result quality and can cause the target to block the assessment, but it does not by itself produce a false finding.

**Independent Test**: Crawl a fixture bundle containing an encoded-quote string literal such as `fetch("/%22/main.js")` (template-literal substitution is not a reproducing case), then scan a reference target and count malformed candidates and path-probe requests.

**Acceptance Scenarios**:

1. **Given** a page or bundle containing escaped quotes and template literals, **When** candidate links are extracted, **Then** no request is made to a URL whose path begins with or is built around an encoded quote.
2. **Given** a path wordlist containing both flat and path-shaped entries and a fixed set of API prefixes, **When** path probing runs, **Then** each flat entry is tried once per prefix, path-shaped entries are not prefixed again, and no cross-product combination such as one API prefix nested inside another is requested.
3. **Given** repeated WAF blocks on one path branch, **When** probing continues, **Then** the whole branch is paused or dropped and recorded as blocked coverage, and no further requests are sent to it.

---

### User Story 4 - Content detection finds real secrets and documents (Priority: P4)

A user points the tool at exposed files. Files named for credentials must be examined for their content, not only their names; private keys, provider tokens and generic credentials must be recognised; office documents must be opened and searched; and common structured personal data beyond one identifier must be detected with validation that limits false alarms.

**Why this priority**: These are missed findings: the scan says content was tested but detects almost nothing. Important, but the report must first be trustworthy.

**Independent Test**: Serve a fixture set containing PEM keys, provider tokens, generic credential key-value pairs, Luhn-valid and invalid card numbers, phone numbers, email dumps, and office documents containing secrets; verify detection and absence of false positives on a benign control set.

**Acceptance Scenarios**:

1. **Given** a file whose name suggests credentials but whose content is an ordinary export, **When** it is scanned, **Then** its content is evaluated by the full detector set rather than inferred from the filename alone.
2. **Given** a private key, a JWT, or a recognised provider token in any scanned body, **When** detection runs, **Then** the finding is produced with the correct type and the same confidence rules as existing sensitive-data findings.
3. **Given** an office document containing a secret, **When** it is scanned, **Then** the document text is extracted and the secret is detected; document metadata is reported as a secondary signal.
4. **Given** a payment-card-shaped number that fails the checksum, **When** detection runs, **Then** no card finding is produced; a checksum-valid number produces one.
5. **Given** the benign control corpus, **When** all detectors run, **Then** the false-positive rate stays within the agreed bound.

---

### User Story 5 - Reports are attributable, actionable and safe to share (Priority: P5)

An engineer reads an interleaved parallel-scanner log and cannot tell which engine produced a line. The report gives generic advice rather than a concrete fix, does not map findings to standard weakness classifications, aggregates coverage loss without causes, and contains exact URLs where secrets were found without warning that the report itself is sensitive.

**Why this priority**: Readability and safety polish after correctness. Valuable, but nothing here changes whether a finding is true.

**Independent Test**: Render a multi-scanner report in every format and inspect attribution, classification mapping, remediation text, coverage-cause breakdown and the sensitivity notice.

**Acceptance Scenarios**:

1. **Given** findings from several scanners, **When** any format renders, **Then** every finding line names its producing scanner.
2. **Given** a finding class with a known classification, **When** it renders, **Then** the applicable standard weakness mapping and a concrete remediation step are shown.
3. **Given** incomplete coverage, **When** it is reported, **Then** the shortfall is broken down by cause (blocked, timed out, authentication-required, other).
4. **Given** a report containing secret locations, **When** the user asks for a redacted report, **Then** secret values and sensitive locations are masked while findings and counts remain interpretable, and the report carries a sensitivity notice.

---

### Edge Cases

- The same weakness is reported by both a passive and an active path: deduplication must not let the passive copy's lower tier override the confirmed copy's tier.
- A summary group contains both confirmed and unverified members: the heading must reflect the highest member tier and state that verification is pending.
- A scanner is not applicable to the target at all: it must report "not applicable", distinct from "zero checks, zero findings".
- Every check is blocked by a WAF: the headline must not read as a clean result; it must state that no conclusion is possible.
- Only one session variant is supplied: cross-user checks still cannot run, and the warning must remain visible.
- A URL candidate contains percent-encoded quotes, escaped quotes, template-literal fragments, or a quote inside a query value: rejection and normalization must be deterministic and must not discard legitimate encoded parameters.
- A wordlist entry duplicates or shadows an already discovered path: it must not produce a second probe.
- An office document is encrypted, malformed, or unusually large: extraction fails closed with an observation, never a crash or unbounded memory use.
- A binary or minified bundle contains high-entropy noise: entropy detection must not flood the report; confidence gating and bounded sampling apply.
- Redaction is requested: the evidence must remain verifiable without exposing the secret value.

## Requirements *(mandatory)*

### Functional Requirements

**Evidence and severity**

- **FR-001**: Every finding MUST carry exactly one severity tier, produced by one authoritative classification shared by every output format and by exit-code treatment.
- **FR-002**: Confidence MUST be an input to severity. A confirmed, demonstrated exploit MUST never rank below an unverified or potential finding, in any format or summary.
- **FR-003**: A group or headline tier MUST be derived from its member findings (the highest member tier) and MUST NOT contradict the tiers shown inside the group.
- **FR-004**: Claims whose own description states that nothing was directly observed MUST be presented as observations at the observation tier and MUST NOT appear in the urgent section.
- **FR-005**: Where an existing presentation intentionally differs from the machine-readable tier, the two MUST be reconciled to one tier before release; any remaining divergence MUST be documented and visible to machine consumers.
- **FR-006**: A regression fixture MUST pin the ordering of a confirmed authentication bypass above an unverified sensitive-data match across all formats.

**Coverage truthfulness**

- **FR-007**: Every check capable of producing a finding MUST register a coverage attempt and an outcome. A result with findings and zero recorded checks MUST be impossible and MUST be caught by a test.
- **FR-008**: Passive checks MUST register coverage on the same terms as active checks. No blanket exemption is presumed: some passive paths already register checks and others do not, so any exemption MUST be explicit, applied uniformly to all passive scanners, and stated in the output documentation.
- **FR-009**: The completion shortfall (blocked, failed, timed out, inconclusive, unattempted) MUST be displayed at the same visual and structural level as the finding count in terminal, HTML, PDF, SARIF and Markdown outputs.
- **FR-010**: When coverage is materially incomplete, the headline MUST state both the finding count and the incomplete percentage, and SHOULD state that conclusions are limited.
- **FR-011**: When no session credentials or session variants are configured, the scan MUST emit a visible warning naming the session-dependent check families that will not run.
- **FR-012**: When destructive mode is active, the output MUST list the destructive and write-capable checks that actually applied to the target; if none applied, it MUST say so explicitly and MUST NOT claim destructive coverage.
- **FR-013**: Mode banners and descriptions MUST reflect the checks that actually ran, not the checks the mode could run in principle.

**Crawl and path probing**

- **FR-014**: URL candidates derived from page content or bundles MUST be normalized and validated before any request; candidates containing encoded quote artifacts as path segments MUST be rejected.
- **FR-015**: Link and script-bundle endpoint extraction MUST handle escaped quotes, template literals and nested quoting without letting quote characters enter the constructed URL.
  - **FR-015 test coverage**: FR-015 requires two independent regression tests: (1) the encoded-quote string-literal case, already covered by User Story 3's Independent Test; and (2) a separate test for escaped-quote (`\"`) and nested-quoting handling, owned by FR-015 directly and not folded into User Story 3.
- **FR-016**: Path probing MUST run one wordlist pass against the start origin plus a small curated set of versioned API prefixes. Each wordlist entry MUST be tried at most once per prefix, path-shaped entries MUST NOT be prefixed again, and cross-product combinations of one prefix inside another MUST NOT be generated.
  - **FR-016 coverage check**: Removing prefix-inside-prefix combinations MUST NOT reduce real discovered-endpoint coverage (SC-006). The curated prefix set and wordlist pruning MUST be verified against a reference target to confirm that no real endpoint found by the baseline was discoverable only through a removed combination; this verification is a task in its own right, not an assumed side effect of the FR-016 fix.
- **FR-017**: Path probing MUST track repeated WAF blocks per prefix branch, and after the agreed threshold MUST pause or drop the entire branch while recording it as blocked coverage.
- **FR-018**: Duplicate or shadowed probe candidates MUST be de-duplicated before being sent.

**Content detection**

- **FR-019**: Secret detection MUST cover PEM private keys, JWTs, and recognised token formats for major providers (including AWS, GCP, Azure, Stripe, SendGrid, Slack and GitHub), aligned with established open-source secret-detection rulesets rather than bespoke guesses.
- **FR-020**: Secret detection MUST include generic high-confidence key-value patterns for passwords, client secrets and API keys.
- **FR-021**: Secret detection MUST include entropy-based detection for high-randomness strings, bounded and confidence-gated so benign bundles do not flood the report.
- **FR-022**: Detection MUST evaluate file content regardless of filename, so a credential-named file cannot be skipped.
- **FR-023**: Office and archive documents MUST be opened and their text extracted (word-processing body text, presentation slide text, spreadsheet shared strings) and passed through the same detectors.
- **FR-024**: Document metadata (author, company, revision information) MUST be extracted and reported as a secondary signal.
- **FR-025**: Structured personal data detection MUST be extended beyond the current identifier to payment card numbers validated by checksum, phone numbers, and bulk email-address sets, under the same evidence and confidence rules as existing sensitive-data findings.
- **FR-026**: Detection MUST be validated against a benign control corpus, with a documented false-positive bound.
- **FR-027**: Each detector family MUST have a regression test; any scanner crate without tests MUST gain one as part of its change.

**Reporting**

- **FR-028**: Every finding line in every supported format MUST name the scanner that produced it.
- **FR-029**: Findings MUST carry a standard weakness classification mapping where one exists, plus concrete remediation guidance.
- **FR-030**: Incomplete coverage MUST be broken down per scanner and per cause (WAF-blocked, timed out, authentication-required, other), not reported as one aggregate.
- **FR-031**: Reports MUST carry a notice that they contain sensitive locations; a redaction mode MUST be available that masks secret values and sensitive locations while preserving finding counts and interpretability.

**Delivery discipline**

- **FR-032**: Before any change, each claim in the audit MUST be traced to the responsible logic and recorded as confirmed, refuted, or intentional design with a one-line reason.
- **FR-033**: Every confirmed defect MUST receive a regression test that fails before the fix and passes after it.
- **FR-034**: Changes MUST stay scoped to the defect; unrelated refactoring MUST NOT be performed in touched files.
- **FR-035**: After each priority tier, the full workspace build and test suite MUST pass before work proceeds; any compile failure MUST be fixed immediately.
- **FR-036**: Design decisions (severity policy, new configuration fields, redaction behavior) MUST be proposed before implementation rather than chosen silently.
- **FR-037**: Tier 3 (new scanner families: enterprise console fingerprinting, general mass-assignment probing, identifier mining, CMS fingerprinting, cloud-storage discovery, out-of-band detection) is OUT OF SCOPE. No new scanner for it may be written. If work reaches it, it MUST stop and report "Tier 3 pending scope."
- **FR-038**: If the session is rate-limited or context is exhausted, work MUST stop and report "[CONTEXT EXHAUSTED]".

### Key Entities

- **Finding**: A reported weakness. Attributes: evidence, confidence (confirmed vs potential), severity tier, producing scanner, affected location, classification mapping.
- **Evidence record**: The observable basis for a finding; distinguishes directly demonstrated facts from inferred patterns.
- **Coverage record**: One endpoint or check, its outcome (tested, blocked, timed out, failed, authentication-required, skipped, unattempted) and the responsible scanner.
- **Session configuration**: The credentials and session variants supplied by the user; determines whether cross-user and session-dependent checks are meaningful.
- **Scan mode**: The requested depth and destructive setting; determines which scanner families are eligible, which is not the same as which applied.
- **URL candidate**: A normalized, validated target for a request, derived from page content, bundles or a wordlist, with its discovery source.
- **Document extract**: Text and metadata obtained from an office/archive file for content detection.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Across the severity fixture corpus, 0 outputs rank a confirmed exploit below an unverified guess, in all five formats.
- **SC-002**: 0 scans report any finding while recording zero checks; the invariant is enforced by an automated test.
- **SC-003**: 100% of scans with materially incomplete coverage display the shortfall beside the finding count in all five formats.
- **SC-004**: 100% of scans lacking session configuration, and 100% of destructive-mode scans with no applicable destructive check, display the corresponding warning.
- **SC-005**: A fixture crawl of at least 50 pages containing escaped quotes and template literals produces 0 requests to quote-artifact URLs.
- **SC-006**: On the reference target, path-probe request volume drops by at least 70% against the baseline while the number of distinct discovered endpoints does not decrease.
- **SC-007**: At least 95% of seeded secret fixtures across all supported provider and generic families are detected, with false positives at or below 2% on the benign control corpus.
- **SC-008**: 100% of seeded secrets in office documents are detected through extracted text; 0 crashes on malformed or encrypted documents.
- **SC-009**: 100% of checksum-valid payment-card fixtures are detected and 0 checksum-invalid fixtures are reported.
- **SC-010**: 100% of finding lines in all formats name their producing scanner.
- **SC-011**: At least 90% of finding classes have a standard weakness classification mapping and concrete remediation guidance.
- **SC-012**: In every report, per-cause coverage breakdowns sum exactly to the reported incomplete total.
- **SC-013**: After each tier, the full workspace build and test suite pass with 0 regressions; results are reported before the next tier begins.
- **SC-014**: A redacted report contains no unmasked secret value or sensitive location while preserving all finding counts and tiers.

## Assumptions

- The audit claims came from terminal output and a PDF only. Each claim is an observation, not an established fact; verification determines whether it is a defect, already fixed, or intentional design.
- Portions of the severity model may already be consolidated (a single classification table and an observation tier for unobserved tokens exist). The remaining work is to confirm and close divergences in presentation, grouping and machine output rather than rebuild the model.
- Default severity policy to propose before implementation: a potential (unverified) sensitive-data match is High, and becomes Critical only when confirmed. This reconciles current human display with machine-readable output; it is a design decision for the user to approve.
- Existing coverage ledger outcomes and count thresholds are reused; this work extends registration and visibility, not the outcome taxonomy.
- Tier 3 is out of scope and no new scanner families are in scope. Applicability logic is only inspected to explain the gaps, not to add scanners.
- The reference targets are the two production sites used in the audit and, for repeatable verification, a local vulnerable practice application.
- Adding a maintained archive-reading capability is acceptable if the platform or existing dependencies do not already provide one.
- A regression test is required for each confirmed defect; tests do not need to reproduce the original production scan, only the underlying logic.
- The audit's reference logs are context, not specification; where they conflict with observed behavior, the code and reproduced behavior win.
- **FR-015 test split**: User Story 3's independent test covers only the encoded-quote string-literal case (`fetch("/%22/...")`). Escaped-quote (`\"`) and nested-quoting handling is verified by a separate FR-015 regression test in the implementation task list; it is neither deferred nor folded into User Story 3.
