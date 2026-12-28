//! Pure state machine for the Riftlock live TUI.
//! Keeping state transitions free of terminal I/O makes every interaction
//! (tab switching, severity filtering, event ingestion, endpoint correlation,
//! godmode confirmation sequence, help overlay) straightforward to unit test.

use riftlock_core::{Depth, Finding, ScanEvent, ScannerStatus, Severity};
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

const MAX_LOGS: usize = 500;
const MAX_ENDPOINTS: usize = 2000;

/// Logical views rendered as tabs. Default on launch is the cross-cutting
/// `Findings` tab; `Endpoints` and `Vulnerabilities` give beginners and CTF
/// players route-first and learning-first workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderGroup {
    Findings,
    Endpoints,
    Vulnerabilities,
    AuthSession,
    Injection,
    InfraSecrets,
    ClientSide,
    Protocol,
    BaasApi,
}

impl ProviderGroup {
    pub const ALL: [Self; 9] = [
        Self::Findings,
        Self::Endpoints,
        Self::Vulnerabilities,
        Self::AuthSession,
        Self::Injection,
        Self::InfraSecrets,
        Self::ClientSide,
        Self::Protocol,
        Self::BaasApi,
    ];

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|g| *g == self).unwrap_or(0)
    }

    pub fn from_digit(d: char) -> Option<Self> {
        let idx = d.to_digit(10)? as usize;
        if idx >= 1 && idx <= Self::ALL.len() {
            Some(Self::ALL[idx - 1])
        } else {
            None
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Findings => "Findings",
            Self::Endpoints => "Endpoints",
            Self::Vulnerabilities => "Vulns",
            Self::AuthSession => "Auth/Sess",
            Self::Injection => "Injection",
            Self::InfraSecrets => "Infra",
            Self::ClientSide => "Client",
            Self::Protocol => "Protocol",
            Self::BaasApi => "BaaS/API",
        }
    }

    pub fn providers(self) -> &'static [&'static str] {
        match self {
            Self::Findings | Self::Endpoints | Self::Vulnerabilities => &[],
            Self::AuthSession => &["Auth", "OAuth", "Clerk", "SignedUrl", "Path", "Race"],
            Self::Injection => &["Generic", "SSRF", "Prototype", "MassAssignment"],
            Self::InfraSecrets => &[
                "Infra",
                "Misconfig",
                "Cache",
                "SupplyChain",
                "Source",
                "Fingerprint",
            ],
            Self::ClientSide => &["ClientSide", "SPA", "SSE", "WebSocket"],
            Self::Protocol => &[
                "Next.js",
                "Next.js (dynamic)",
                "GraphQL",
                "gRPC",
                "LLM",
                "Smuggling",
            ],
            Self::BaasApi => &[
                "Supabase",
                "Supabase (dynamic)",
                "Firebase",
                "Appwrite",
                "OpenAPI",
            ],
        }
    }

    /// Map a concrete scanner engine name to its logical UI tab.
    pub fn for_provider(provider: &str) -> Self {
        match provider {
            "Auth" | "OAuth" | "Clerk" | "SignedUrl" | "Path" | "Race" => Self::AuthSession,
            "Generic" | "SSRF" | "Prototype" | "MassAssignment" => Self::Injection,
            "Infra" | "Misconfig" | "Cache" | "SupplyChain" | "Source" | "Fingerprint" => {
                Self::InfraSecrets
            }
            "ClientSide" | "SPA" | "SSE" | "WebSocket" => Self::ClientSide,
            "Next.js" | "Next.js (dynamic)" | "GraphQL" | "gRPC" | "LLM" | "Smuggling" => {
                Self::Protocol
            }
            "Supabase" | "Supabase (dynamic)" | "Firebase" | "Appwrite" | "OpenAPI" => {
                Self::BaasApi
            }
            _ => Self::Findings,
        }
    }
}

/// Optional severity filter applied to finding lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeverityFilter {
    All,
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl SeverityFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Critical,
            Self::Critical => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low => Self::Info,
            Self::Info => Self::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Critical => "CRIT",
            Self::High => "HIGH",
            Self::Medium => "MED",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }

    pub fn matches(self, sev: Severity) -> bool {
        match self {
            Self::All => true,
            Self::Critical => sev == Severity::Critical,
            Self::High => sev == Severity::High,
            Self::Medium => sev == Severity::Medium,
            Self::Low => sev == Severity::Low,
            Self::Info => sev == Severity::Info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunPhase {
    Pending,
    Running,
    Done,
    Skipped(String),
    Failed(String),
    Panicked,
}

impl RunPhase {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Running => "RUNNING",
            Self::Done => "DONE",
            Self::Skipped(_) => "SKIPPED",
            Self::Failed(_) => "FAILED",
            Self::Panicked => "PANIC",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScannerState {
    pub name: String,
    pub phase: RunPhase,
    pub pct: f32,
    pub completed: usize,
    pub total: usize,
    pub planned_endpoints: usize,
    pub budget_secs: u64,
    pub current_endpoint: Option<String>,
    pub elapsed_ms: u64,
    pub findings_count: usize,
    pub checks_completed: u64,
    pub checks_attempted: u64,
    pub endpoints_tested: u64,
    pub endpoints_planned: u64,
}

impl ScannerState {
    pub fn pending(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            phase: RunPhase::Pending,
            pct: 0.0,
            completed: 0,
            total: 0,
            planned_endpoints: 0,
            budget_secs: 0,
            current_endpoint: None,
            elapsed_ms: 0,
            findings_count: 0,
            checks_completed: 0,
            checks_attempted: 0,
            endpoints_tested: 0,
            endpoints_planned: 0,
        }
    }
}

/// Discovered endpoint tracked live for the `[2] Endpoints` tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointEntry {
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub source: String,
}

/// Stored finding paired with its emitting scanner name and derived severity.
#[derive(Debug, Clone)]
pub struct FindingEntry {
    pub provider: String,
    pub finding: Finding,
    pub severity: Severity,
    pub endpoint_ref: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    /// No target launched yet (e.g. bare `riftlock` or `riftlock tui`).
    Launch,
    /// Scan is currently executing and emitting `ScanEvent`s.
    Scanning,
    /// Scan has finished; user can continue inspecting findings/evidence.
    Done,
}

/// State of the deliberate godmode confirmation modal. Requires typing `yes`
/// and pressing Enter — never a bare Enter press.
#[derive(Debug, Clone)]
pub struct GodmodeModal {
    pub target: String,
    pub input: String,
    /// True when the modal was opened before an initial `--godmode` launch so
    /// cancelling exits with code 3 instead of continuing in read mode.
    pub exit_on_cancel: bool,
    pub error: Option<String>,
}

impl GodmodeModal {
    pub fn new(target: String, exit_on_cancel: bool) -> Self {
        Self {
            target,
            input: String::new(),
            exit_on_cancel,
            error: None,
        }
    }

    pub fn push_char(&mut self, c: char) {
        if self.input.len() < 16 {
            self.input.push(c);
            self.error = None;
        }
    }

    pub fn pop_char(&mut self) {
        self.input.pop();
        self.error = None;
    }

    /// Returns `true` only when the user deliberately typed `yes`
    /// (case-insensitive, whitespace trimmed).
    pub fn try_confirm(&mut self) -> bool {
        if self.input.trim().eq_ignore_ascii_case("yes") {
            true
        } else {
            self.error = Some(
                "Type 'yes' (exact) and press Enter to confirm, or Esc to cancel.".to_owned(),
            );
            false
        }
    }
}

pub struct AppState {
    pub mode: AppMode,
    pub active_tab: ProviderGroup,
    pub severity_filter: SeverityFilter,
    pub target_url: String,
    pub target_input: String,
    pub launch_error: Option<String>,
    pub depth: Depth,
    pub godmode_confirmed: bool,
    pub discovery_status: String,
    pub endpoints_discovered: usize,
    pub scanners: BTreeMap<String, ScannerState>,
    pub endpoints: Vec<EndpointEntry>,
    pub selected_endpoint: usize,
    pub findings: Vec<FindingEntry>,
    pub selected_finding: usize,
    pub detail_scroll: u16,
    pub logs: VecDeque<String>,
    pub log_scroll: usize,
    pub show_help: bool,
    pub show_logs: bool,
    pub godmode_modal: Option<GodmodeModal>,
    pub started_at: Option<Instant>,
    pub finished_status: Option<String>,
    pub exit_code: Option<u8>,
    pub should_quit: bool,
    /// When set, `mod.rs` exits with this status code immediately.
    pub forced_exit_code: Option<i32>,
    /// Spinner tick for animated active indicators.
    pub tick: u64,
    /// Observability counters confirming ScanEvents are drained and rendered live.
    pub events_received: u64,
    pub events_rendered: u64,
    /// Recent targets loaded from local checkpoint files for launch screen orientation.
    pub recent_targets: Vec<String>,
    pub selected_recent: usize,
    /// Transient status toast: `(message, is_error, created_at)`.
    pub status_banner: Option<(String, bool, Instant)>,
}

impl AppState {
    pub fn new(initial_target: Option<String>, depth: Depth) -> Self {
        let mut scanners = BTreeMap::new();
        for group in ProviderGroup::ALL {
            for name in group.providers() {
                scanners.insert((*name).to_owned(), ScannerState::pending(name));
            }
        }
        let target_input = initial_target.clone().unwrap_or_default();
        let target_url = initial_target.unwrap_or_default();
        Self {
            mode: AppMode::Launch,
            active_tab: ProviderGroup::Findings,
            severity_filter: SeverityFilter::All,
            target_url,
            target_input,
            launch_error: None,
            depth,
            godmode_confirmed: false,
            discovery_status: "idle".to_owned(),
            endpoints_discovered: 0,
            scanners,
            endpoints: Vec::new(),
            selected_endpoint: 0,
            findings: Vec::new(),
            selected_finding: 0,
            detail_scroll: 0,
            logs: VecDeque::new(),
            log_scroll: 0,
            show_help: false,
            show_logs: true,
            godmode_modal: None,
            started_at: None,
            finished_status: None,
            exit_code: None,
            should_quit: false,
            forced_exit_code: None,
            tick: 0,
            events_received: 0,
            events_rendered: 0,
            recent_targets: load_recent_targets(),
            selected_recent: 0,
            status_banner: None,
        }
    }

    pub fn set_banner(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status_banner = Some((msg.into(), is_error, Instant::now()));
    }

    pub fn active_banner(&self) -> Option<(&str, bool)> {
        self.status_banner.as_ref().and_then(|(msg, is_err, at)| {
            if at.elapsed().as_secs() < 10 {
                Some((msg.as_str(), *is_err))
            } else {
                None
            }
        })
    }

    pub fn cycle_depth(&mut self) {
        self.depth = match self.depth {
            Depth::Normal => Depth::Read,
            Depth::Read => Depth::Godmode,
            Depth::Godmode | _ => Depth::Normal,
        };
    }

    pub fn push_log(&mut self, line: impl Into<String>) {
        if self.logs.len() >= MAX_LOGS {
            self.logs.pop_front();
        }
        self.logs.push_back(line.into());
        self.log_scroll = self.logs.len().saturating_sub(1);
    }

    pub fn mark_scan_started(&mut self, target: &str) {
        self.mode = AppMode::Scanning;
        self.target_url = target.to_owned();
        self.started_at = Some(Instant::now());
        self.finished_status = None;
        self.exit_code = None;
        self.endpoints.clear();
        self.selected_endpoint = 0;
        self.findings.clear();
        self.selected_finding = 0;
        self.detail_scroll = 0;
        self.discovery_status = "starting".to_owned();
        self.endpoints_discovered = 0;
        self.record_endpoint(target.to_owned(), "GET".to_owned(), None, "target".to_owned());
        for state in self.scanners.values_mut() {
            *state = ScannerState::pending(&state.name);
        }
        self.push_log(format!(
            "[>] Starting {} scan against {target}",
            self.depth.label()
        ));
    }

    pub fn record_endpoint(
        &mut self,
        url: String,
        method: String,
        status: Option<u16>,
        source: String,
    ) {
        if let Some(existing) = self
            .endpoints
            .iter_mut()
            .find(|ep| ep.url == url && ep.method.eq_ignore_ascii_case(&method))
        {
            if existing.status.is_none() && status.is_some() {
                existing.status = status;
            }
            return;
        }
        if self.endpoints.len() < MAX_ENDPOINTS {
            self.endpoints.push(EndpointEntry {
                url,
                method: method.to_ascii_uppercase(),
                status,
                source,
            });
        }
    }

    pub fn apply_event(&mut self, event: ScanEvent) {
        self.events_received = self.events_received.saturating_add(1);
        match event {
            ScanEvent::Log(line) => self.push_log(line),
            ScanEvent::DiscoveryStarted { target } => {
                self.discovery_status = "running".to_owned();
                self.push_log(format!("[>] Discovery started for {target}"));
            }
            ScanEvent::DiscoveryFinished {
                endpoints_discovered,
                error,
            } => {
                self.endpoints_discovered = endpoints_discovered;
                match error {
                    Some(err) => {
                        self.discovery_status = format!("partial ({endpoints_discovered})");
                        self.push_log(format!("[!] Discovery warning: {err}"));
                    }
                    None => {
                        self.discovery_status = format!("{endpoints_discovered} endpoints");
                        self.push_log(format!(
                            "[+] Discovery finished: {endpoints_discovered} endpoints"
                        ));
                    }
                }
            }
            ScanEvent::EndpointDiscovered {
                url,
                method,
                status,
                source,
            } => {
                self.record_endpoint(url, method, status, source);
            }
            ScanEvent::ScannerStarted {
                provider,
                planned_endpoints,
                budget_secs,
            } => {
                let entry = self
                    .scanners
                    .entry(provider.clone())
                    .or_insert_with(|| ScannerState::pending(&provider));
                entry.phase = RunPhase::Running;
                entry.planned_endpoints = planned_endpoints;
                entry.budget_secs = budget_secs;
                entry.total = planned_endpoints;
                entry.pct = 0.0;
                self.push_log(format!(
                    "[>] {provider} started (budget {budget_secs}s, {planned_endpoints} planned)"
                ));
            }
            ScanEvent::ScannerProgress {
                provider,
                pct,
                completed,
                total,
                endpoint,
                found,
            } => {
                let log_msg = if found {
                    endpoint
                        .as_deref()
                        .map(|ep| format!("  [+] {provider}: finding on {ep}"))
                } else {
                    None
                };
                if let Some(ref ep) = endpoint {
                    self.record_endpoint(ep.clone(), "GET".to_owned(), None, provider.clone());
                }
                let entry = self
                    .scanners
                    .entry(provider.clone())
                    .or_insert_with(|| ScannerState::pending(&provider));
                entry.pct = pct.clamp(0.0, 1.0);
                entry.completed = completed;
                entry.total = total;
                if let Some(ep) = endpoint {
                    entry.current_endpoint = Some(ep);
                }
                if let Some(msg) = log_msg {
                    self.push_log(msg);
                }
            }
            ScanEvent::ScannerSkipped { provider, reason } => {
                let entry = self
                    .scanners
                    .entry(provider.clone())
                    .or_insert_with(|| ScannerState::pending(&provider));
                entry.phase = RunPhase::Skipped(reason.clone());
                entry.pct = 1.0;
                self.push_log(format!("[-] {provider} skipped: {reason}"));
            }
            ScanEvent::Finding { provider, finding } => {
                let severity =
                    riftlock_core::severity_for(finding.evidence(), finding.confidence());
                let (_, body) = crate::ui::final_report::evidence_parts(finding.evidence());
                let endpoint_ref =
                    crate::ui::final_report::evidence_reference(&body).map(str::to_owned);
                if let Some(ref ep) = endpoint_ref {
                    self.record_endpoint(ep.clone(), "GET".to_owned(), None, provider.clone());
                }
                let dup = self.findings.iter().any(|existing| {
                    existing.provider == provider
                        && format!("{:?}", existing.finding.evidence())
                            == format!("{:?}", finding.evidence())
                });
                if !dup {
                    self.findings.push(FindingEntry {
                        provider,
                        finding,
                        severity,
                        endpoint_ref,
                    });
                    self.findings.sort_by_key(|entry| severity_rank(entry.severity));
                }
            }
            ScanEvent::ScannerFinished {
                provider,
                status,
                elapsed_ms,
                findings_count,
                checks_completed,
                checks_attempted,
                endpoints_tested,
                endpoints_planned,
            } => {
                let entry = self
                    .scanners
                    .entry(provider.clone())
                    .or_insert_with(|| ScannerState::pending(&provider));
                entry.phase = match status {
                    ScannerStatus::Done => RunPhase::Done,
                    ScannerStatus::Skipped(reason) => RunPhase::Skipped(reason),
                    ScannerStatus::Failed(reason) => RunPhase::Failed(reason),
                    ScannerStatus::Panicked => RunPhase::Panicked,
                };
                entry.pct = 1.0;
                entry.elapsed_ms = elapsed_ms;
                entry.findings_count = findings_count;
                entry.checks_completed = checks_completed;
                entry.checks_attempted = checks_attempted;
                entry.endpoints_tested = endpoints_tested;
                entry.endpoints_planned = endpoints_planned;
                entry.current_endpoint = None;
                let phase_label = entry.phase.label();
                self.push_log(format!(
                    "[+] {provider} {phase_label} ({:.1}s) — findings: {findings_count}, checks: {checks_completed}/{checks_attempted}",
                    elapsed_ms as f64 / 1000.0
                ));
            }
            ScanEvent::ScanComplete {
                exit_code,
                findings_count,
                status_label,
            } => {
                self.mode = AppMode::Done;
                self.exit_code = Some(exit_code);
                self.finished_status = Some(status_label.clone());
                self.push_log(format!(
                    "[=] Scan complete: {status_label} ({findings_count} findings, exit {exit_code})"
                ));
            }
        }
    }

    pub fn severity_counts(&self) -> [usize; 5] {
        let mut counts = [0usize; 5];
        for f in &self.findings {
            counts[severity_rank(f.severity) as usize] += 1;
        }
        counts
    }

    /// Overall scanner completion progress `(finished_or_skipped, total)`.
    pub fn scanner_progress(&self) -> (usize, usize) {
        let total = self.scanners.len();
        let done = self
            .scanners
            .values()
            .filter(|s| {
                matches!(
                    s.phase,
                    RunPhase::Done | RunPhase::Skipped(_) | RunPhase::Failed(_) | RunPhase::Panicked
                )
            })
            .count();
        (done, total)
    }

    /// Names of scanners currently in the `Running` state.
    pub fn running_scanners(&self) -> Vec<&str> {
        self.scanners
            .values()
            .filter(|s| matches!(s.phase, RunPhase::Running))
            .map(|s| s.name.as_str())
            .collect()
    }

    /// Findings visible in the active tab after applying the severity filter.
    pub fn visible_findings(&self) -> Vec<&FindingEntry> {
        self.findings
            .iter()
            .filter(|f| self.severity_filter.matches(f.severity))
            .filter(|f| match self.active_tab {
                ProviderGroup::Findings | ProviderGroup::Vulnerabilities => true,
                ProviderGroup::Endpoints => false,
                group => ProviderGroup::for_provider(&f.provider) == group,
            })
            .collect()
    }

    /// Findings linked to a given discovered endpoint URL/path.
    pub fn findings_for_endpoint(&self, endpoint_url: &str) -> Vec<&FindingEntry> {
        self.findings
            .iter()
            .filter(|f| {
                f.endpoint_ref.as_deref().is_some_and(|r| {
                    r == endpoint_url || r.ends_with(endpoint_url) || endpoint_url.ends_with(r)
                })
            })
            .collect()
    }

    pub fn select_next(&mut self) {
        if self.active_tab == ProviderGroup::Endpoints {
            let len = self.endpoints.len();
            if len > 0 {
                self.selected_endpoint = (self.selected_endpoint + 1) % len;
                self.detail_scroll = 0;
            }
            return;
        }
        let len = self.visible_findings().len();
        if len > 0 {
            self.selected_finding = (self.selected_finding + 1) % len;
            self.detail_scroll = 0;
        }
    }

    pub fn select_prev(&mut self) {
        if self.active_tab == ProviderGroup::Endpoints {
            let len = self.endpoints.len();
            if len > 0 {
                self.selected_endpoint = if self.selected_endpoint == 0 {
                    len - 1
                } else {
                    self.selected_endpoint - 1
                };
                self.detail_scroll = 0;
            }
            return;
        }
        let len = self.visible_findings().len();
        if len > 0 {
            self.selected_finding = if self.selected_finding == 0 {
                len - 1
            } else {
                self.selected_finding - 1
            };
            self.detail_scroll = 0;
        }
    }

    pub fn select_recent_next(&mut self) {
        if !self.recent_targets.is_empty() {
            self.selected_recent = (self.selected_recent + 1) % self.recent_targets.len();
            self.target_input = self.recent_targets[self.selected_recent].clone();
            self.launch_error = None;
        }
    }

    pub fn select_recent_prev(&mut self) {
        if !self.recent_targets.is_empty() {
            self.selected_recent = if self.selected_recent == 0 {
                self.recent_targets.len() - 1
            } else {
                self.selected_recent - 1
            };
            self.target_input = self.recent_targets[self.selected_recent].clone();
            self.launch_error = None;
        }
    }

    pub fn return_to_launch(&mut self, msg: &str) {
        self.mode = AppMode::Launch;
        self.show_help = false;
        self.godmode_modal = None;
        self.godmode_confirmed = false;
        self.started_at = None;
        self.finished_status = None;
        self.exit_code = None;
        self.discovery_status = "idle".to_owned();
        self.detail_scroll = 0;
        self.selected_finding = 0;
        self.selected_endpoint = 0;
        self.launch_error = None;
        self.set_banner(msg, false);
    }

    pub fn set_tab(&mut self, tab: ProviderGroup) {
        self.active_tab = tab;
        self.selected_finding = 0;
        self.detail_scroll = 0;
    }

    pub fn cycle_filter(&mut self) {
        self.severity_filter = self.severity_filter.next();
        self.selected_finding = 0;
        self.detail_scroll = 0;
    }
}

pub fn severity_rank(sev: Severity) -> u8 {
    match sev {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

/// Best-effort scan of local `riftlock-checkpoint-*.json` files to populate
/// the launch screen's "Recent Targets" panel for orientation.
fn load_recent_targets() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(".") else {
        return Vec::new();
    };
    let mut targets: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("riftlock-checkpoint-") || !name.ends_with(".json") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(target) = val.get("target").and_then(|v| v.as_str()) {
            if !targets.iter().any(|t| t == target) {
                targets.push(target.to_owned());
            }
        }
        if targets.len() >= 6 {
            break;
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;
    use riftlock_core::{Evidence, ProofGate};

    #[test]
    fn every_scanner_maps_to_a_logical_provider_tab() {
        let all_scanners = [
            "Supabase",
            "Supabase (dynamic)",
            "Firebase",
            "Appwrite",
            "Next.js",
            "Next.js (dynamic)",
            "Clerk",
            "Cache",
            "Path",
            "GraphQL",
            "SSRF",
            "Race",
            "SignedUrl",
            "Prototype",
            "MassAssignment",
            "Smuggling",
            "WebSocket",
            "OAuth",
            "SSE",
            "ClientSide",
            "SupplyChain",
            "LLM",
            "gRPC",
            "Generic",
            "SPA",
            "OpenAPI",
            "Auth",
            "Misconfig",
            "Infra",
            "Source",
            "Fingerprint",
        ];
        for name in all_scanners {
            let group = ProviderGroup::for_provider(name);
            assert!(
                !matches!(
                    group,
                    ProviderGroup::Findings
                        | ProviderGroup::Endpoints
                        | ProviderGroup::Vulnerabilities
                ),
                "scanner {name} must map to a dedicated provider group tab"
            );
            assert!(
                group.providers().contains(&name),
                "group {group:?} provider list missing {name}"
            );
        }
    }

    #[test]
    fn scan_event_stream_updates_endpoints_findings_and_groups() {
        let mut state = AppState::new(Some("https://example.test".to_owned()), Depth::Read);
        state.mark_scan_started("https://example.test");
        assert_eq!(state.mode, AppMode::Scanning);

        state.apply_event(ScanEvent::EndpointDiscovered {
            url: "https://example.test/dashboard".to_owned(),
            method: "GET".to_owned(),
            status: Some(200),
            source: "discovery".to_owned(),
        });
        assert_eq!(state.endpoints.len(), 2);

        state.apply_event(ScanEvent::ScannerStarted {
            provider: "Generic".to_owned(),
            planned_endpoints: 4,
            budget_secs: 60,
        });
        assert_eq!(state.scanners["Generic"].phase, RunPhase::Running);

        let info_finding = ProofGate::admit(Evidence::TechFingerprint {
            technology: "nginx".to_owned(),
            version: Some("1.24".to_owned()),
            confidence: 100,
        })
        .expect("admit info");
        let high_finding = ProofGate::admit(Evidence::BrokenAccessControl {
            url: "https://example.test/dashboard".to_owned(),
            dashboard_marker: "Welcome Admin".to_owned(),
        })
        .expect("admit broken access control");

        state.apply_event(ScanEvent::Finding {
            provider: "Fingerprint".to_owned(),
            finding: info_finding,
        });
        state.apply_event(ScanEvent::Finding {
            provider: "Path".to_owned(),
            finding: high_finding,
        });

        let visible = state.visible_findings();
        assert_eq!(visible.len(), 2);
        assert!(severity_rank(visible[0].severity) <= severity_rank(visible[1].severity));

        let linked = state.findings_for_endpoint("https://example.test/dashboard");
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].provider, "Path");

        state.set_tab(ProviderGroup::Vulnerabilities);
        assert_eq!(state.visible_findings().len(), 2);

        state.set_tab(ProviderGroup::AuthSession);
        assert_eq!(state.visible_findings().len(), 1);
        assert_eq!(state.visible_findings()[0].provider, "Path");

        state.set_tab(ProviderGroup::Findings);
        state.severity_filter = SeverityFilter::Info;
        let filtered = state.visible_findings();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].provider, "Fingerprint");
    }

    #[test]
    fn godmode_modal_requires_deliberate_yes_not_bare_enter() {
        let mut modal = GodmodeModal::new("https://example.test".to_owned(), true);
        assert!(!modal.try_confirm());
        assert!(modal.error.is_some());
        modal.push_char('y');
        assert!(!modal.try_confirm());
        modal.input.clear();
        for c in "yes".chars() {
            modal.push_char(c);
        }
        assert!(modal.try_confirm());
    }

    #[test]
    fn tab_navigation_wraps_and_supports_digits_1_to_9() {
        assert_eq!(ProviderGroup::from_digit('1'), Some(ProviderGroup::Findings));
        assert_eq!(ProviderGroup::from_digit('2'), Some(ProviderGroup::Endpoints));
        assert_eq!(
            ProviderGroup::from_digit('3'),
            Some(ProviderGroup::Vulnerabilities)
        );
        assert_eq!(ProviderGroup::from_digit('9'), Some(ProviderGroup::BaasApi));
        assert_eq!(ProviderGroup::BaasApi.next(), ProviderGroup::Findings);
        assert_eq!(ProviderGroup::Findings.prev(), ProviderGroup::BaasApi);
    }
}
