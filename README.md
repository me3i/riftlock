<div align="center">
  <img src="assets/riftlock-banner.png" alt="Riftlock emblem" width="420" />

  <h1>RIFTLOCK</h1>
  <p><strong>Find the gap. Prove the exposure.</strong></p>
  <p>Evidence-first security assessment for web applications and BaaS.</p>
    <p>Just copy, paste and enter the curl command and just type riftlock and press enter..</p>
      <p>Don't ask any questions, just do it yo.</p>
</div>

## Install (Linux)

The installer supports Linux x86_64 and aarch64. It downloads the latest musl release binary (Rust is not needed) and verifies it against the release checksum when available. If no release binary is available, it builds from source and may install Rust with rustup.

```sh
curl -fsSL https://raw.githubusercontent.com/me3i/riftlock/main/install.sh | bash
```

By default the installer writes to `/usr/local/bin` and may ask for `sudo`. To install to a writable directory, set `RIFTLOCK_INSTALL_DIR`, for example:

```sh
curl -fsSL https://raw.githubusercontent.com/me3i/riftlock/main/install.sh | env RIFTLOCK_INSTALL_DIR="$HOME/.local/bin" bash
```

## Manual Install

To build from a local clone instead:

```sh
git clone https://github.com/me3i/riftlock.git
cd riftlock
chmod +x install.sh
./install.sh
```

Check `install.sh` for prerequisites on other Linux distributions. The supplied release builds are Linux-only.

## Main features: active depth and godmode

Riftlock exists to go past passive recon. Two settings do the real work:

### `--depth read` — safe active checks (default)

Sends active probes for reflection, SQL injection, open redirects, and similar issues against the live target, while blocking state-changing methods and capping traffic at 20 requests/second. This is the mode to use on production systems you are authorized to assess.

```sh
riftlock scan https://your-authorized-target.example --depth read
```

> [!TIP]
> `read` is the default, so a plain `riftlock scan URL` already runs it.

### `--godmode` — full authorized penetration test

Unlocks every probe class — injection, authentication bypass, and broad parameter fuzzing — across all providers, with larger wordlists at 50 requests/second. These probes can corrupt data or break the target, so godmode requires explicit authorization: an interactive operator must type `yes` at the terminal, and non-interactive runs are refused.

```sh
riftlock scan https://your-authorized-target.example --godmode
```

> [!WARNING]
> Godmode is destructive by design. Run it only against systems you own or have written permission to test.

## Test coverage by depth

### `--depth normal` — passive

- Technology fingerprinting from the page and its JavaScript bundles
- TLS, security-header, CORS and cookie-flag checks
- Exposed infrastructure files, orchestrator APIs and bucket-style hosts

No crawl, no parameter wordlist and no payloads are used.

### `--depth read` — safe active checks (default)

Everything in normal, plus a crawl and these checks:

- **SQL injection** — error- and boolean-based; time-based only on ID-shaped parameters that do not reflect the probe
- **Injection and traversal** — reflected XSS, SSTI, path traversal/LFI, SSRF, open redirect, command injection (proven by real command output)
- **CSRF** — token presence on discovered forms
- **Source and secret disclosure** — `.git`, `.env`, backups, source maps, server-info pages (e.g. `phpinfo.php`), dependency manifests and known-vulnerable pins, plus exposed credentials such as PEM private keys, JWTs, Stripe (`sk_live_`/`sk_test_`), AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Slack (`xox[baprs]-`), Google (`AIza*`), and SSNs. Known secret formats stay `Confirmed` even on passively observed pages; generic high-entropy detection suppresses non-secret auth/form, docs, API spec, and server-info routes
- **Authorization bypass** — path normalization, JWT `alg:none`, OAuth open redirect/missing `state`, signed-URL tampering, cache deception, SSE and WebSocket auth desync
- **Unauthenticated reads** — Supabase, Firebase, Appwrite and OpenAPI endpoints
- **Client-side analysis** — DOM XSS sinks, `postMessage` handlers, secrets in web storage, SPA taint analysis
- **HTTP request smuggling** — CL.TE and TE.CL raw framing probes; findings require desync proof (leaked second HTTP response or differential hang/response), never header tolerance alone

### `--godmode` — authorized write probes

Everything in read, plus:

- **Form and JSON-body injection** — SQLi (time-based on every parameter), NoSQL, XSS, SSTI, LFI, command injection
- **Parameter mining** — hidden `debug`/`admin` switches and the larger endpoint wordlist
- **Authentication** — login bypass on auth endpoints; login/auth matrix when credentials are supplied
- **BOLA/IDOR** — mutation of another user's resource IDs
- **Framework and protocol probes** — Next.js Server Actions, GraphQL batching, gRPC reflection, LLM prompt injection, prototype pollution, race conditions
- **Supabase writes** — auth, storage, RPC and table write checks

## Quick start

Only scan systems you own or have explicit permission to assess. Start with passive discovery, then use the default `read` depth for safe active checks:

```sh
riftlock scan https://your-authorized-target.example --depth normal
riftlock scan https://your-authorized-target.example
```

## Commands

- `riftlock scan [URL]` — run selected scanners (default `--provider auto`), with configurable depth and output. URL can be omitted when `target` is set in `riftlock.toml`. Pass `--tui` to open the live terminal UI.
- `riftlock tui [URL]` — launch the live cyberpunk terminal UI (`ratatui`/`crossterm`). Running bare `riftlock` in an interactive terminal opens the TUI directly; non-interactive/piped runs still print the command summary.
- `riftlock audit URL` — run all applicable scanners and write `./riftlock-report.sarif`; read depth is the default.
- `riftlock fingerprint URL` — passively inspect the page and its bundles for Supabase key material.

## Live TUI

Launch the live terminal UI in any of three ways:

```sh
riftlock                                        # interactive launch bar in a TTY
riftlock tui https://your-authorized-target.example
riftlock scan https://your-authorized-target.example --depth read --tui
```

The TUI consumes the exact same `ScanEvent` stream as the CLI renderer and displays:

- **Top HUD header** — stylized `RIFTLOCK` wordmark with `by me3i`, target, depth, live status, and severity counters
- **Grouped provider tabs** — `[1] Findings` (default cross-cutting view sorted by severity), `[2] Auth/Session`, `[3] Injection`, `[4] Infra/Secrets`, `[5] Client-side`, `[6] Protocol`, `[7] BaaS/API`
- **Live evidence inspector** — syntax-highlighted JSON proof for the selected finding
- **Neon-green chrome (`#39FF14`) on dark background** — semantic colors are preserved for severities, statuses, and evidence values
- **Godmode safety modal** — enabling `--godmode` interactively requires typing `yes` and pressing `Enter` (non-interactive invocations are still refused with exit code `3`)

### TUI keybindings

| Key | Action |
|-----|--------|
| `1`–`7` / `Tab` / `Shift+Tab` | Switch view / provider group tabs |
| `↑` / `↓` or `j` / `k` | Select finding |
| `J` / `K` | Scroll evidence / proof panel |
| `f` | Cycle severity filter (`ALL`/`CRIT`/`HIGH`/`MED`/`LOW`/`INFO`) |
| `g` | Open godmode confirmation modal |
| `l` | Toggle live logs drawer |
| `?` / `h` | Toggle help overlay |
| `q` / `Ctrl+C` | Quit TUI |

`--provider <name>` runs a single scanner; the default `auto` runs every applicable scanner. Names: `appwrite`, `auth`, `cache`, `clerk`, `clientside`, `firebase`, `generic`, `graphql`, `grpc`, `infra`, `llm`, `misconfig`, `nextjs`, `oauth`, `openapi`, `path`, `prototype`, `race`, `signedurl`, `smuggling`, `source`, `spa`, `sse`, `ssrf`, `supabase`, `supplychain`, `websocket`.

`--bearer TOKEN` and `--cookie VALUE` send session credentials on scoped requests; both are sensitive. `--quiet` hides lifecycle progress and the final human summary, but never findings or reports.

Run `riftlock` with no arguments to print the command summary. Run `riftlock --help`, `riftlock scan --help`, `riftlock audit --help`, or `riftlock fingerprint --help` for command options.

## Scope and authorization

Requests are host-scoped. LAN/private targets are permitted when explicitly named, but local network access is not itself authorization. A non-empty `--scope` replaces the default target origin, so include the target if it should remain in scope:

```sh
riftlock scan http://192.168.1.10/
riftlock scan https://app.example.test --scope https://app.example.test,https://api.example.test
```

The default `--depth read` performs safe active checks; state-changing methods are blocked. `--depth normal` performs passive discovery and fingerprinting without active payloads, but may still send GET requests for passive observations. Rate limits are 5 requests/second for `normal`, 20 for `read`, and 50 for `--godmode`.

## Configuration and discovery

An optional `./riftlock.toml` supplies defaults for scan runs. CLI options override those defaults:

```toml
target = "https://your-authorized-target.example"
depth = 0                 # 0 = normal; any nonzero value = read
format = "sarif"
wordlist = "./parameters.txt"
discovery_budget = 300    # seconds
```

Use `--config PATH` to load another config file. `--wordlist PATH` supplies endpoint parameter names, one per line (`#` begins a comment); otherwise the built-in list is used. `--discovery-budget SECONDS` changes only the discovery wall-clock budget, not request timeouts, scope, or rate limits. Interrupted scans print a scan ID and save a checkpoint (v3); resume with `riftlock scan --resume SCAN_ID`. Scans that abort before discovery completes are marked aborted, and `--resume` refuses them with an actionable error instead of silently re-scanning from scratch. Checkpoints may contain target, scope, and scan state, so handle them as sensitive data.

Session-based checks (login matrix, BOLA/IDOR, race, cache deception) read tokens from `RIFTLOCK_SESSION_GUEST`, `RIFTLOCK_SESSION_USER_A`, `RIFTLOCK_SESSION_USER_B` and `RIFTLOCK_SESSION_ADMIN`; the login matrix also uses `RIFTLOCK_USER_A_EMAIL` and `RIFTLOCK_USER_A_PASS`. Without credentials those checks skip cleanly.

## Reports and exit status

Supported `--format` values are `human` (default), `json`, `ndjson`, `sarif`, `html`, `markdown` (`md` alias), and `pdf`. JSON is one array; NDJSON is one object per line. Completed scans save a self-contained HTML report alongside the selected format, except when `html` is itself the primary report. For HTML output, `--output` sets the path; if omitted, Riftlock chooses a timestamped filename in the current directory. For other formats, `--output` writes the primary report to the chosen path. With `--format human`, `--output` instead saves a SARIF report. PDF requires `--output`.

Severity and effective confidence come from a single source of truth (`severity_for` / `effective_confidence`) across terminal, HTML, JSON, NDJSON, and SARIF output: specific secret formats are `Confirmed` even when passively observed, while generic high-entropy matches stay `Potential` (and downgrade to `Medium` on static JS/map assets). Urgent findings group by `(rule_id, data_type)` for `SensitiveDataExposure` and by `(rule_id, root_endpoint)` for endpoint-scoped findings, and non-urgent groups expose the exact issue or observation label (plus a `See also` note when CORS wildcard and insecure cookies appear together, and end-of-life upgrade wording for `TechFingerprint`).

`--show-secrets` can reveal full credential values only in interactive human terminal output; avoid it on shared terminals.

Exit status: `0` clean, `1` findings, `2` scan error or incomplete coverage, `3` scope/authorization refusal. Treat incomplete coverage as a non-clean result. Reports itemize the surface left untested and name the scanner behind each finding.

## Build and test from source

Requires Rust and Cargo.

```sh
cargo build --workspace
cargo test --workspace
```

## License

See [LICENSE](LICENSE).
