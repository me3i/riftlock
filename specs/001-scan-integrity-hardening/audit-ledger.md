# Audit Ledger: Scan Integrity and Detection Hardening

Created 2026-12-10 to record the T016/T023 measurements. This file did not
exist when T016 was scheduled, so the T016 baseline was never recorded at the
time and was reconstructed from git HEAD before the T023 comparison below.

## T023 (US3): SC-006 measurement — complete, and not met

**Status**: measurement complete. **SC-006 NOT MET.**

### Target and fixed configuration

- Target: OWASP Juice Shop 20.5.0, operator-owned local instance at
  `http://localhost:3000` (own machine; nothing public or shared).
- Runtime: Node 22.24.0 via mise (`/tmp/juice-shop-t023/mise.toml`), with the
  SQLite native binding rebuilt for that ABI.
- Scan command (both runs):
  `riftlock scan http://localhost:3000/#/ --godmode --scope-file /tmp/t023-scope.yaml --format json`
- Scope file: target `localhost:3000`, `max_depth: write`,
  `allow_destructive: true`, `authorized_by: local-operator`.
- Request counting: Node preload (`--require=/tmp/t023-reqcount.js`) patching
  `http.Server.prototype.emit` and appending every inbound request to a log
  truncated between runs. (Patching `http.createServer` recorded nothing;
  Juice Shop constructs `new http.Server(app)`.)
- Binaries, same workspace and profile: baseline built from git HEAD `7fb7226`
  (pre-FR-016); post-fix built from the working tree after the over-pruning fix.

### Measurement runs

| Run | Inbound requests | Path-probe candidates | `endpoints_discovered` | `discovered_inventory_endpoints` | Engine checks | Findings | WAF branch stops |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline (HEAD `7fb7226`, pre-FR-016) | 982 | 216 | 292 | 334 | 220 | 7 | 0 |
| Pre-fix (FR-016 as first implemented: every `/`-containing word skipped under prefixes) | 821 | 177 | 252 | 294 | 160 | 7 | 0 |
| Post-fix (narrowed skip rule) | 968 | 210 | 285 | 327 | 220 | 7 | 0 |

Deltas against baseline:

- **Pre-fix**: requests −161 (−16.4%); path-probe candidates −39 (−18.1%);
  discovered endpoints −40 (40 lost, 0 gained).
- **Post-fix**: requests −14 (−1.4%); path-probe candidates −6 (−2.8%);
  discovered endpoints −7 (7 lost, 0 gained).

Endpoint-set diffs (tested-endpoint sets from the scan logs):

- **Pre-fix, 40 lost / 0 gained**: 39 taken from the baseline were
  multi-segment wordlist routes pruned under every prefix (they return Juice
  Shop's catch-all HTTP 500), plus `/api/users` (baseline records it as
  `auth_required`; the changed blocked-response handling does not record it).
- **Post-fix, 7 lost / 0 gained**: 6 are the intended prefix-inside-prefix
  cross-products (`/api/v1/api/v1`, `/api/v1/api/v2`, `/api/v2/api/v1`,
  `/api/v2/api/v2`, `/rest/v1/api/v1`, `/rest/v1/api/v2`), plus the same
  `/api/users` classification case. The other 33 previously lost multi-segment
  routes are restored under their prefixes.

### Over-pruning fix: correct and verified

- Change: `path_probe_branches` in
  `riftlock/crates/discovery/src/crawler.rs` now skips a wordlist entry under a
  prefixed branch only when the entry itself is a curated prefix
  (`api/v1`, `api/v2`, `rest/v1`); other multi-segment entries are tried under
  every prefix. Prefix-inside-prefix composition is still excluded.
- Verification: `cargo test -p riftlock-discovery` on 2026-12-10: **37 passed,
  0 failed**. Regression test
  `crawler::tests::path_probe_candidates_avoid_prefix_cross_products_and_deduplicate`
  asserts `/api/v1/api/v1` (and `api/v2`, `rest/v1` variants) are absent while
  `/api/v1/admin/login`, `/api/v2/users/update`, and
  `/rest/v1/internal/config` are present.
- Result: cross-products eliminated; legitimate multi-segment routes restored.

### SC-006 verdict

**NOT MET.** The post-fix measurement is a 1.4% request reduction against a
≥70% target, with 7 endpoints lost against a no-decrease target. FR-016's
specified mechanism removes only prefix-inside-prefix combinations — 6 of 210
path-probe candidates in the post-fix run — which is a structurally small
fraction of total candidate and request volume. The 70% target cannot be met
by FR-016's mechanism alone.

### Flag for the next planning pass (decision, not resolved here)

SC-006's 70% request-reduction target must either be revised downward to match
what prefix-cross-product removal alone can achieve, or be paired with a
separate, additional request-reduction mechanism specified as its own
requirement in a future iteration. This is a planning decision and was
deliberately left open on 2026-12-10.

### Claim rows

| Claim | Responsible logic / test path | Status | Reason |
|---|---|---|---|
| FR-016 prevents prefix-inside-prefix cross-products | `crates/discovery/src/crawler.rs::path_probe_branches`; `path_probe_candidates_avoid_prefix_cross_products_and_deduplicate` | `confirmed` | 6 cross-products generated pre-fix, 0 post-fix |
| FR-016 pruning must not remove legitimate multi-segment routes | same | `refuted` (fixed 2026-12-10) | Original `word.contains('/')` rule dropped 33 legitimate prefixed routes; narrowed rule restores them |
| SC-006: path-probe request volume drops ≥70% | measured, T023 | `refuted` | 1.4% measured post-fix |
| SC-006: distinct discovered endpoints do not decrease | measured, T023 | `refuted` | 7 lost (6 intended cross-products, 1 pre-existing classification) |

### Methodology deviations (recorded)

- Node version: Node 20 was requested, but Juice Shop 20.5.0 declares
  `engines.node: "22 - 26"`; the global Node 26.15.0 fails with an sqlite3
  native-binding ABI mismatch (`node-v147`). Used mise-pinned Node 22.24.0, an
  older supported LTS than the global default, for this directory only, and
  rebuilt sqlite3.
- Baseline provenance: the two supplied scan commands were identical, so a
  same-binary before/after was impossible. The baseline is git HEAD `7fb7226`
  (pre-FR-016); "after" is the working tree. Same target, scope file, and
  configuration for both.
- Godmode authorization: non-interactive `--godmode` is refused without a
  matching scope file, so the localhost-only `/tmp/t023-scope.yaml` was added;
  the supplied commands omitted it.
- Missing T016 record: this ledger did not exist when T016 ran; the baseline
  above was reconstructed from HEAD using the same method and configuration.
- Counting caveat: restored prefix routes return Juice Shop's catch-all HTTP
  500 and are counted as discovered under the existing non-404 rule. The
  endpoint-counting rule was not changed in this work.
