//! Structured scan lifecycle events shared between CLI and TUI consumers.

use crate::proof::Finding;

/// Terminal outcome of a single scanner engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScannerStatus {
    /// Engine completed cleanly (with 0 or more admitted findings).
    Done,
    /// Engine was skipped with an operator-visible reason.
    Skipped(String),
    /// Engine failed with an error message.
    Failed(String),
    /// Engine task panicked and was isolated.
    Panicked,
}

/// Structured event emitted by the scan pipeline over an mpsc channel.
/// Both the CLI renderer and the live TUI consume this same stream so scan
/// behavior cannot diverge between presentation modes.
#[derive(Debug, Clone)]
pub enum ScanEvent {
    /// A human-readable diagnostic or lifecycle log line.
    Log(String),
    /// Target discovery phase started.
    DiscoveryStarted { target: String },
    /// Target discovery phase finished.
    DiscoveryFinished {
        endpoints_discovered: usize,
        error: Option<String>,
    },
    /// A route/endpoint was discovered during crawling or active probing.
    EndpointDiscovered {
        url: String,
        method: String,
        status: Option<u16>,
        source: String,
    },
    /// A scanner started executing.
    ScannerStarted {
        provider: String,
        planned_endpoints: usize,
        budget_secs: u64,
    },
    /// Live progress update for a running scanner (`pct` in `0.0..=1.0`).
    ScannerProgress {
        provider: String,
        pct: f32,
        completed: usize,
        total: usize,
        endpoint: Option<String>,
        found: bool,
    },
    /// A scanner was skipped before running.
    ScannerSkipped { provider: String, reason: String },
    /// A proof-gated finding was admitted during or at the end of a scanner.
    Finding { provider: String, finding: Finding },
    /// A scanner reached a terminal state.
    ScannerFinished {
        provider: String,
        status: ScannerStatus,
        elapsed_ms: u64,
        findings_count: usize,
        checks_completed: u64,
        checks_attempted: u64,
        endpoints_tested: u64,
        endpoints_planned: u64,
    },
    /// The entire scan finished with its process exit code.
    ScanComplete {
        exit_code: u8,
        findings_count: usize,
        status_label: String,
    },
}
