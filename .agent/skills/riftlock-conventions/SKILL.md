---
name: riftlock-conventions
description: Use this skill whenever adding, modifying, or reviewing a Riftlock scanner, Evidence variant, or anything touching Coverage/ProofGate/ScopeGuard. Encodes the project's architecture, invariants, and safety gates so new detection logic is wired correctly the first time instead of needing a later audit to catch missed coverage registration, missing LabGuard checks, or severity inconsistencies.
---

# Riftlock Scanner & Detection Conventions

This skill exists because three separate bugs in this codebase's history
(misconfig, SSRF, and the original severity-ranking defect) all came from
new or modified scanner code skipping a step that every *other* scanner
already did correctly. A six-scanner coverage-gap audit that followed found
the same class again — scanners emitting findings with `checks: 0/0` because
they were missing the registration step. A read-mode sweep across 14 public
test sites then exposed three FP classes with the same root cause: detectors
firing on response *shape* rather than evidence that the class is present.
This skill makes those patterns explicit and checkable, every time, rather
than relying on someone noticing them missing in review.

## Before writing any scanner code

1. Read `CLAUDE.md` at the repo root first — it has the authoritative
   architecture overview, build commands, and the exact five wiring
   points for registering a new scanner with the CLI (`push_scan!`,
   provider name list, etc.). This skill supplements it; it doesn't
   replace it. **Confirm the wiring points include the scanner's
   `coverage: Coverage` field and the `coverage: coverage.clone()`
   argument in `crates/cli/src/main.rs`; if not, that is a sixth
   wiring point — add it there before writing scan logic.**
2. Find the closest existing analogue scanner and read its full
   `scan()` implementation before writing new code. Don't design from
   the trait signature alone — copy the pattern of a working scanner
   and adapt it, since the subtlety is almost always in how it handles
   Coverage, not in the trait itself.

## The non-negotiable pattern (every scanner must follow all six)

### 1. Scope before anything else
Every request a scanner makes must go through `ScopeGuard::check`,
`check_active`, or `check_request` (method-aware) before being sent.
Never construct a raw request and bypass the scope check "just this
once" — this is what SSRF-class vulnerabilities in the scanner *itself*
would look like, and it's also how out-of-scope hosts get contacted
accidentally. **Follow-ups on redirect targets are scope-checked
against the redirect target, and credential headers are stripped on
cross-host redirects.** A 302 to a new host is still a request the
scanner made; the guard does not get to look the other way because the
first hop was in scope.

### 2. Coverage registration is mandatory, not automatic
**This is the single most common defect class in this codebase's
history.** A scanner can produce a `Finding` only if it also registered
a check for the attempt that produced it. Before any baseline, probe,
or read-back request:
- Call the project's check-registration primitive before sending the
  request. **`begin_check()` returns a `PendingCheck` for an async
  in-flight span** and must be finished with exactly one terminal
  state. **`check_attempted()` is the synchronous registration
  primitive for an already-determined verdict** (e.g. a WAF-blocked
  response with no async span to hold a `PendingCheck`) — do not use
  it to bypass `PendingCheck` for an async probe, because you lose the
  terminal-state enforcement. Check `core/src/coverage.rs` for the
  current API.
- Finish the `PendingCheck` with exactly one terminal state: Completed,
  Failed, Inconclusive, TimedOut, or Cancelled. Never leave a check
  unfinished, never finish the same check twice. **A failed request
  finishes as Failed or TimedOut — not Completed.** Swallowing a send
  error and returning `Ok(vec![])` from a helper is how a dead endpoint
  gets reported as tested; propagate the outcome back so `scan()` can
  finish the check correctly.
- If a scanner skips an endpoint deliberately (no session, no lab
  guard, out of scope), that's a **Skipped disposition with a reason**,
  not a silent no-op and not a fake "tested" check. Record it with
  `Coverage::endpoint_skipped_at(url, reason)` (or
  `out_of_scope_endpoint_at(url)`, which maps to
  `SkipReason::OutOfScope`). **The reason lives in
  `EndpointRecord.skip_reason: Option<SkipReason>` — not as a payload
  on `EndpointOutcome::Skipped`** — and is carried into
  `GenericEvent::EndpointSkipped { endpoint, reason }` and rendered as
  `({reason})` in the untested-surface report section. Use the
  existing `SkipReason` variants (`NoSession`, `ReadOnly`,
  `OutOfScope`, `HostGated`, `NonHttp`, `Duplicate`, `Other`); adding
  a new variant is a policy decision under "When a decision isn't
  covered" below. A URL that is skipped and later upgraded to Tested
  clears its `skip_reason` (`Inner::endpoint_at` removes it when
  `final_outcome != Skipped`); do not rely on manual cleanup.

**Verification rule, before calling a scanner done:** write a test
asserting that `findings.len() > 0` implies `checks_attempted >= 1`
for that scanner. If the test produces findings, also assert
`!findings.is_empty()` alongside the checks assertion, so the
implication is actually exercised rather than an unconditional lower
bound. If the evidence class is one ProofGate rejects as heuristic
(e.g. `ClientSideFlaw`), `findings` is empty by design — say so in a
comment in the test and assert coverage aggregation directly. If you
can't write that test cleanly, the coverage wiring is wrong.
(Misconfig, SSRF, and the six-scanner audit all shipped with
`findings: N, checks: 0/0` in real scan output before this was caught
— don't repeat it a fourth time.)

### 3. Evidence goes through ProofGate, never constructed directly
`Finding` has a private constructor. The only way to get one is
`ProofGate::admit`, `admit_lab`, or `admit_with_verifier`. Before adding
a new `Evidence` variant or a new probe:
- Decide which admission class it belongs to: plain `admit` for
  passively-observed or clearly-provable evidence; `admit_lab` for
  anything destructive or write-class (inserts, mutations, privilege
  escalation attempts — anything that could alter target state);
  `admit_with_verifier` for uncertain claims that need a deterministic
  verifier (WAF detection, ambiguous status codes).
- **If the probe writes anything, mutates anything, or could plausibly
  alter data on the target, it requires `LabGuard` via `admit_lab`.**
  Do not let it run unconditionally in godmode. This mirrors how
  Supabase's `WriteProof`/`MassAssignment` evidence already works —
  match that pattern, don't invent a new one.
- Adding a new `Evidence` variant is a three-file change, always:
  `core/src/types.rs` (the variant itself), `core/src/severity.rs`
  (exhaustive match — the compiler will catch a missed arm, don't
  silence it with a wildcard), and `report/src/lib.rs::rule_id` (stable
  rule ID for SARIF/report output). Grep for an existing variant's name
  across the codebase to confirm you've hit all three before calling
  it done. **Rule IDs are append-only — never rename or reuse one that
  has appeared in report output.**
- **A `confirmed` finding requires evidence that PROVES the class is
  present, not evidence that is merely CONSISTENT with it.** A response
  shape, a header tolerance, or a substring match is consistent-with;
  desync proof, an unescaped full payload, reflected database rows, or
  a timing difference is proof. See section 6 for the specific rules
  per evidence class.

### 4. Severity is derived, never hand-picked per finding
`severity_of()` in `core/src/severity.rs` is the single source of
truth. Do not assign a severity string inline in scanner code. If a
new variant needs a severity rule:
- A **Potential/unverified** match must never be rated at or above a
  **Confirmed** finding of a comparable class. If you're tempted to
  mark an unverified guess Critical because "it looks serious," don't
  — route it through the same confidence-aware logic that governs
  `SensitiveDataExposure` (Potential → High, Confirmed → Critical).
- Write the regression test for this explicitly: assert the exact
  ordering `rank(Confirmed(V)) > rank(Potential(V))` for your new
  variant, and that the Potential form is not rated at or above any
  Confirmed finding of an adjacent class. A test that passes on a tie
  is not the test. This exact invariant was the first bug fixed in
  this project's hardening pass — don't reintroduce a variant that
  violates it.
- **Confidence reflects pattern specificity, not evidence provenance.**
  `SensitiveDataExposure` with `data_type` matching a specific secret
  format (stripe_secret_key, aws_access_key_id, private_key, ssn,
  jwt_token, google_api_key, github_token, slack_token) is **Confirmed**
  even when passively observed — the pattern itself is the proof. Only
  generic `high_entropy_secret` is Potential — it's a guess. Provenance
  (`passive_observation` vs `probe_derived`) is recorded in the evidence
  JSON for traceability, but confidence should reflect the specificity
  of the detection, not whether the HTTP request was GET vs POST.

### 5. Respect depth, read-only, and session-dependent gating
- In passive/normal mode, the scanner should send nothing (or only
  passive GETs, if that's its documented behavior — check the existing
  passive scanners like `infra`/`spa` for the pattern).
- In read-only mode, **never send a state-changing method.** If the
  check is inherently a write (mass-assignment, race-condition,
  price-manipulation style), it must check the read-only flag itself
  and skip with a recorded reason, not rely on something upstream
  blocking it.
- If the check depends on `SessionMatrix` (user_a/user_b/admin tokens)
  and no credentials were supplied, it must skip cleanly **and the
  skip must be visible in coverage/reporting**, not silent. A user
  should never come away from a report believing a session-dependent
  check ran when it didn't. Record it as
  `SkipReason::NoSession` (see section 2), not a bare unit skip.

### 6. Detectors must prove the class, not match a shape
This section exists because 2026-12-28's read-mode sweep across 14
public test sites exposed three FP classes that shared the same root
cause: detectors firing on response *shape* rather than on evidence
that the class is actually present. The rule from section 3 is the
general form; this section gives the specific ones.

**HttpSmuggling requires desync proof.** Firing because the server
tolerated a malformed header is not smuggling — smuggling is a
front/back desync (CL.TE, TE.CL, H2.CL), and the only proof is a leaked
second HTTP response inside the first, or a timing/behavior difference
between payloads that demonstrates the server parsed the request
boundary differently. Witness: 5/5 non-IIS sites got CRITICAL
HttpSmuggling — including google-gruyere.appspot.com (Google App
Engine), where smuggling is not possible. Evidence attached to every
one of those findings was just `{"endpoint":"...","method":"POST"}`
with `confidence: confirmed, provenance: probe_derived` — no desync
proof. **Require one of: (a) a leaked second response inside the first
body; (b) a CL.TE vs TE.CL timing/behavior difference proving the
server parsed the request boundary differently.** If neither is
present, Info at most, or skip — no finding. Add a regression test
that a mock server tolerant of malformed headers, but with no
front/back desync, must NOT emit CRITICAL HttpSmuggling.

**ReflectedXss requires the full payload unescaped.** A substring
match ("alert(1)" inside "%3Cscript%3Ealert(1)%3C%2Fscript%3E") is not
XSS — the payload was escaped, the browser renders it as text. Witness:
public-firing-range `/escape/js/encodeURIComponent` confirmed XSS —
that endpoint is a Firing Range demonstration of CORRECT escaping
(`encodeURIComponent('<script>alert(1)</script>')` produces
`%3Cscript%3Ealert(1)%3C%2Fscript%3E`, not exploitable). **Confirmation
must require the full payload appears unescaped in the response body
(context-aware: `<`, `>`, `"`, `'` as literal characters, not
`%3C %3E %22 %27`).** Add a regression test that a response containing
`%3Cscript%3Ealert(1)%3C%2Fscript%3E` does NOT emit ReflectedXss
confirmed, and a response containing literal `<script>alert(1)</script>`
does.

**Suppression patterns for high-entropy detectors.** Detectors that
match high-entropy strings must suppress on URL patterns that
legitimately contain high-entropy non-secrets:
- form/auth flow: `/forgot-password`, `/reset-password`, `/login`,
  `/signup`, `/register`, `/token`, `/api/token`, `/auth/token`,
  `/oauth/token`, `/oidc-client`, `/api/auth/*`
- documentation: `/learn`, `/learn/*`, `/docs`, `/docs/*`, `/help`,
  `/tutorial`, `/blog`, `/blog/*`, `/about`, `/faq`, `/swagger`,
  `/swagger-json`, `/openapi.json`, `/api-docs`
- server info: `/phpinfo.php`, `/info.php`, `/server-status`,
  `/server-info`
- static assets: `*.map`, `*.js`, `*.mjs`, `*.cjs` (downgrade to
  Medium — do NOT suppress, since real secrets can end up in bundles)

A pattern-matched secret (`sk_live_*`, `sk_test_*`, `AKIA*`, `ASIA*`,
`-----BEGIN * PRIVATE KEY-----`, `ghp_*`, `github_pat_*`, `xox[baprs]-*`,
`AIza*`) overrides suppression and stays High regardless of URL.
Witness: dvaib.com/forgot-password HIGH (CSRF hidden input),
dvaib.com/learn/owasp-agentic-top-10-2026 HIGH (documentation),
vulnapi.testinvicti.com/api/token HIGH (token-issuing endpoint),
pentest-ground.com/phpinfo.php HIGH (server info page).

**Documented limitation (from earlier sessions).** `MassAssignmentScanner`
and `SsrfScanner`'s `probe_xml_post` both require POST/PUT/PATCH method
metadata in `endpoint_methods`. Sites without OpenAPI or discovered
form-POST metadata skip with `SkipReason::Other` (MassAssignment) or
silently don't run `probe_xml_post` (SSRF). This is a real gap, not a
bug — the fix (form-POST discovery in `crates/discovery`) is deferred.
A future scanner author who wants write-class probing to work on
non-OpenAPI sites should add form-POST discovery there, not widen
the probe payloads.

## Testing requirements before considering a scanner "done"

1. Unit tests for the new logic itself, in the scanner's own crate.
2. The coverage-registration regression test from step 2 above.
3. The severity-ranking regression test from step 4 above, if a new
   Evidence variant was added.
4. The false-positive regression test from step 6 above, if the new
   detector matches any of the FP classes (shape-matching evidence,
   entropy without pattern specificity, token-issuing endpoints).
5. Run the **full workspace** gate, not just the touched crate:
   `cargo build --workspace && cargo test --workspace && cargo clippy
   --workspace --all-targets`. A change to shared types (`Evidence`,
   `Coverage`, `EndpointRecord`, checkpoint serialization) can silently
   break an unrelated scanner or the CLI's report rendering; only the
   full gate catches that.
6. If the change touches checkpoint serialization (new fields on an
   `Evidence` variant, `EndpointRecord`, or anything in
   `crates/cli/src/checkpoint.rs`), bump `CHECKPOINT_VERSION` and add
   a test that an old-version checkpoint fails to load with a clear,
   actionable error message — not a silent corruption or a cryptic
   deserialization panic. If the change does **not** touch checkpoint
   serialization, say so explicitly so the rule is visibly considered.

## When a decision isn't covered by the above

Some choices are genuine policy decisions, not implementation details,
and should not be made silently by whoever is writing the code:
- A new severity *default* for an entire evidence class (not just
  "does this follow the existing rule," but "should the rule itself
  change") — including any change to the existing severity ordering.
- A new `SkipReason` variant, or a new coverage terminal state / schema
  field. These are schema, not implementation.
- A new detection class whose required aggressiveness is ambiguous
  (e.g., how many consecutive failures before backing off a path,
  whether to guess a method when discovery doesn't know it).
- Anything that would widen what godmode is allowed to do by default.
- A new detector suppression pattern beyond the list in section 6 —
  suppression is a policy choice (what's an FP vs a real finding) and
  should be presented, not silently added.
- A change to how confidence is derived for an existing evidence class
  (e.g., "should `data_type`=stripe_secret_key really be Confirmed when
  passive?"). Pattern specificity vs provenance is a rule; changing
  the rule is a policy decision.

For these, stop and present the decision explicitly — the options, the
trade-off of each, and a recommendation — rather than picking one and
proceeding. This project's history shows these are exactly the
decisions worth a second set of eyes before they're locked into code.

## What this skill does not authorize

This skill governs *how* to build a detection feature correctly within
Riftlock's existing safety model — it does not expand what that model
permits. It does not authorize:
- Removing or bypassing rate limiting, `ScopeGuard`, or `LabGuard`.
- Running destructive probes without explicit lab authorization.
- Changing the existing severity table's ordering (only adding rules
  consistent with it).
- Weakening a "confirmed" verification to be lenient (e.g., accepting
  a substring match as XSS confirmation, or a header tolerance as
  smuggling proof) — if the current detector is too lenient, tighten
  it; do not loosen further.
- An unattended, no-stopping-point implementation loop. Each scanner
  or feature should be built, tested, and reported on as its own
  checkpoint — the same discipline used throughout this project's
  hardening work — not run to completion unsupervised.

If a task description conflicts with this section, treat this section
as authoritative and flag the conflict rather than proceeding.
