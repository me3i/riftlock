---
name: riftlock-conventions
description: Use this skill whenever adding, modifying, or reviewing a Riftlock scanner, Evidence variant, or anything touching Coverage/ProofGate/ScopeGuard. Encodes the project's architecture, invariants, and safety gates so new detection logic is wired correctly the first time instead of needing a later audit to catch missed coverage registration, missing LabGuard checks, or severity inconsistencies.
---

# Riftlock Scanner & Detection Conventions

This skill exists because three separate bugs in this codebase's history
(misconfig, SSRF, and the original severity-ranking defect) all came from
new or modified scanner code skipping a step that every *other* scanner
already did correctly. This skill makes that step explicit and checkable,
every time, rather than relying on someone noticing it missing in review.

## Before writing any scanner code

1. Read `CLAUDE.md` at the repo root first — it has the authoritative
   architecture overview, build commands, and the exact five wiring
   points for registering a new scanner with the CLI (`push_scan!`,
   provider name list, etc.). This skill supplements it; it doesn't
   replace it.
2. Find the closest existing analogue scanner and read its full
   `scan()` implementation before writing new code. Don't design from
   the trait signature alone — copy the pattern of a working scanner
   and adapt it, since the subtlety is almost always in how it handles
   Coverage, not in the trait itself.

## The non-negotiable pattern (every scanner must follow all five)

### 1. Scope before anything else
Every request a scanner makes must go through `ScopeGuard::check`,
`check_active`, or `check_request` (method-aware) before being sent.
Never construct a raw request and bypass the scope check "just this
once" — this is what SSRF-class vulnerabilities in the scanner *itself*
would look like, and it's also how out-of-scope hosts get contacted
accidentally.

### 2. Coverage registration is mandatory, not automatic
**This is the single most common defect class in this codebase's
history.** A scanner can produce a `Finding` only if it also registered
a check for the attempt that produced it. Before any baseline, probe,
or read-back request:
- Call the project's check-registration primitive (`begin_check` /
  `PendingCheck` or equivalent — check `core/src/coverage.rs` for the
  current API) before sending the request.
- Finish it with exactly one terminal state: Completed, Failed,
  Inconclusive, TimedOut, or Cancelled. Never leave a check unfinished,
  never finish the same check twice.
- If a scanner skips an endpoint deliberately (no session, no lab
  guard, out of scope), that's a **Skipped disposition with a reason**,
  not a silent no-op and not a fake "tested" check.

**Verification rule, before calling a scanner done:** write a test
asserting that `findings.len() > 0` implies `checks_attempted >= 1`
for that scanner. If you can't write that test cleanly, the coverage
wiring is wrong. (Misconfig and SSRF both shipped with `findings: N,
checks: 0/0` in real scan output before this was caught — don't repeat
it a third time.)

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
  it done.

### 4. Severity is derived, never hand-picked per finding
`severity_of()` in `core/src/severity.rs` is the single source of
truth. Do not assign a severity string inline in scanner code. If a
new variant needs a severity rule:
- A **Potential/unverified** match must never be rated at or above a
  **Confirmed** finding of a comparable class. If you're tempted to
  mark an unverified guess Critical because "it looks serious," don't
  — route it through the same confidence-aware logic that governs
  `SensitiveDataExposure` (Potential → High, Confirmed → Critical).
- Write the regression test for this explicitly: assert a Confirmed
  finding of your new variant never ranks below a Potential finding of
  the same evidence type. This exact invariant was the first bug fixed
  in this project's hardening pass — don't reintroduce a variant that
  violates it.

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
  check ran when it didn't.

## Testing requirements before considering a scanner "done"

1. Unit tests for the new logic itself, in the scanner's own crate.
2. The coverage-registration regression test from step 2 above.
3. The severity-ranking regression test from step 4 above, if a new
   Evidence variant was added.
4. Run the **full workspace** gate, not just the touched crate:
   `cargo build --workspace && cargo test --workspace`. A change to
   shared types (`Evidence`, `Coverage`, checkpoint serialization) can
   silently break an unrelated scanner or the CLI's report rendering;
   only the full gate catches that.
5. If the change touches checkpoint serialization (new fields on an
   `Evidence` variant, for instance), bump `CHECKPOINT_VERSION` and add
   a test that an old-version checkpoint fails to load with a clear,
   actionable error message — not a silent corruption or a cryptic
   deserialization panic.

## When a decision isn't covered by the above

Some choices are genuine policy decisions, not implementation details,
and should not be made silently by whoever is writing the code:
- A new severity *default* for an entire evidence class (not just
  "does this follow the existing rule," but "should the rule itself
  change").
- A new detection class whose required aggressiveness is ambiguous
  (e.g., how many consecutive failures before backing off a path,
  whether to guess a method when discovery doesn't know it).
- Anything that would widen what godmode is allowed to do by default.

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
- An unattended, no-stopping-point implementation loop. Each scanner
  or feature should be built, tested, and reported on as its own
  checkpoint — the same discipline used throughout this project's
  hardening work — not run to completion unsupervised.

If a task description conflicts with this section, treat this section
as authoritative and flag the conflict rather than proceeding.
