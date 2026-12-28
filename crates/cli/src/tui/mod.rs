//! Terminal lifecycle, async `tokio::select!` input/event loop, and live scan
//! orchestration for the Riftlock TUI.

pub mod learning;
pub mod state;
pub mod theme;
pub mod ui;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use riftlock_core::{Depth, LabGuard, ScanEvent, ScopeConfig};
use state::{AppMode, AppState, GodmodeModal, ProviderGroup};
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use url::Url;

/// Launch configuration passed from CLI arguments into the TUI.
#[derive(Clone)]
pub struct TuiLaunchConfig {
    pub url: Option<String>,
    pub provider: String,
    pub depth: Depth,
    pub godmode: bool,
    pub scope_file: Option<String>,
    pub scope: String,
    pub bearer: Option<String>,
    pub cookie: Option<String>,
    pub wordlist: Option<String>,
    pub discovery_budget: Duration,
}

/// Guard that restores terminal state even on panic or early return.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        riftlock_core::logger::set_sink(None);
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

/// Check non-interactive godmode refusal BEFORE entering raw mode / alt screen
/// so scripts and CI receive the exact same exit code 3 and error message as
/// plain CLI mode.
fn check_non_interactive_godmode(cfg: &TuiLaunchConfig) -> Result<(), i32> {
    if !(cfg.godmode || cfg.depth == Depth::Godmode) {
        return Ok(());
    }
    if let Some(path) = cfg.scope_file.as_deref() {
        let Some(url_str) = cfg.url.as_deref() else {
            return Ok(());
        };
        let parsed = Url::parse(url_str).map_err(|e| {
            eprintln!("error: invalid url: {e}");
            crate::EXIT_ERROR
        })?;
        return match ScopeConfig::load(path) {
            Ok(config) => match LabGuard::new_from_scope(&config, &parsed) {
                Ok(_) => Ok(()),
                Err(_) => {
                    eprintln!("error: scope file does not authorize destructive probes for {url_str}");
                    Err(crate::EXIT_SCOPE)
                }
            },
            Err(e) => {
                eprintln!("error: invalid scope file: {e}");
                Err(crate::EXIT_SCOPE)
            }
        };
    }
    if !io::stdin().is_terminal() {
        eprintln!(
            "error: --godmode requires --scope-file with allow_destructive: true when stdin is not a terminal"
        );
        return Err(crate::EXIT_SCOPE);
    }
    Ok(())
}

/// Spawn a dedicated OS thread for blocking `crossterm::event::poll/read` so
/// the tokio runtime and `ScanEvent` channel are never stalled by terminal I/O.
fn spawn_input_reader(stop: Arc<AtomicBool>) -> mpsc::UnboundedReceiver<KeyEvent> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if event::poll(Duration::from_millis(50)).unwrap_or(false) {
                if let Ok(Event::Key(key)) = event::read() {
                    if key.kind == KeyEventKind::Press && tx.send(key).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

/// Run the interactive `ratatui` TUI using an async `tokio::select!` loop that
/// wakes on every `ScanEvent`, every keypress, and a fixed 120ms render tick.
pub async fn run(mut cfg: TuiLaunchConfig) -> i32 {
    if let Err(code) = check_non_interactive_godmode(&cfg) {
        return code;
    }
    if cfg.godmode {
        cfg.depth = Depth::Godmode;
    }

    // Install logger redirect so discovery/scanner logln! lines route into the
    // TUI log drawer instead of corrupting the alternate screen.
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<ScanEvent>();
    let log_tx = event_tx.clone();
    riftlock_core::logger::set_sink(Some(Arc::new(move |msg: &str| {
        let _ = log_tx.send(ScanEvent::Log(msg.to_owned()));
    })));

    if let Err(e) = enable_raw_mode() {
        riftlock_core::logger::set_sink(None);
        eprintln!("error: failed to enable terminal raw mode: {e}");
        return crate::EXIT_ERROR;
    }
    let mut stdout = io::stdout();
    if let Err(e) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        riftlock_core::logger::set_sink(None);
        eprintln!("error: failed to enter alternate screen: {e}");
        return crate::EXIT_ERROR;
    }
    let _guard = TerminalGuard;

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        riftlock_core::logger::set_sink(None);
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        prev_hook(info);
    }));

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: failed to initialize terminal: {e}");
            return crate::EXIT_ERROR;
        }
    };

    let stop_input = Arc::new(AtomicBool::new(false));
    let mut key_rx = spawn_input_reader(stop_input.clone());
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut state = AppState::new(cfg.url.clone(), cfg.depth);
    let mut scan_task: Option<tokio::task::JoinHandle<()>> = None;

    // If a target URL was provided on the command line:
    // - In godmode without a scope file, open the deliberate confirmation modal
    //   first (cancelling exits with code 3).
    // - Otherwise start scanning immediately.
    if let Some(target) = cfg.url.clone() {
        if cfg.depth == Depth::Godmode && cfg.scope_file.is_none() {
            state.godmode_modal = Some(GodmodeModal::new(target, true));
        } else {
            scan_task = Some(spawn_scan(&cfg, target, event_tx.clone(), &mut state));
        }
    }

    // Initial immediate frame so the UI appears with zero delay.
    state.events_rendered = state.events_received;
    let _ = terminal.draw(|f| ui::render(f, &state));

    loop {
        tokio::select! {
            biased;

            maybe_ev = event_rx.recv() => {
                if let Some(ev) = maybe_ev {
                    state.apply_event(ev);
                    // Drain any burst of queued events before redrawing once.
                    while let Ok(next_ev) = event_rx.try_recv() {
                        state.apply_event(next_ev);
                    }
                }
            }
            maybe_key = key_rx.recv() => {
                if let Some(key) = maybe_key {
                    handle_key(
                        key.code,
                        key.modifiers,
                        &mut cfg,
                        &mut state,
                        &event_tx,
                        &mut scan_task,
                    );
                }
            }
            _ = tick.tick() => {
                state.tick = state.tick.wrapping_add(1);
            }
        }

        if state.should_quit {
            break;
        }
        if let Some(code) = state.forced_exit_code {
            stop_input.store(true, Ordering::Relaxed);
            return code;
        }

        state.events_rendered = state.events_received;
        if let Err(e) = terminal.draw(|f| ui::render(f, &state)) {
            state.push_log(format!("[!] Render error: {e}"));
        }
    }

    if state.should_quit {
        if let Some(handle) = scan_task.take() {
            handle.abort();
        }
    }
    stop_input.store(true, Ordering::Relaxed);
    state.exit_code.map(i32::from).unwrap_or(crate::EXIT_CLEAN)
}

fn handle_key(
    code: KeyCode,
    modifiers: KeyModifiers,
    cfg: &mut TuiLaunchConfig,
    state: &mut AppState,
    event_tx: &mpsc::UnboundedSender<ScanEvent>,
    scan_task: &mut Option<tokio::task::JoinHandle<()>>,
) {
    // Ctrl+C always exits cleanly.
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
        state.should_quit = true;
        return;
    }

    // Active godmode confirmation modal captures all input.
    if let Some(modal) = state.godmode_modal.as_mut() {
        match code {
            KeyCode::Esc => {
                let exit_on_cancel = modal.exit_on_cancel;
                state.godmode_modal = None;
                if exit_on_cancel {
                    state.forced_exit_code = Some(crate::EXIT_SCOPE);
                }
            }
            KeyCode::Backspace => modal.pop_char(),
            KeyCode::Enter => {
                if modal.try_confirm() {
                    let target = modal.target.clone();
                    state.godmode_modal = None;
                    state.godmode_confirmed = true;
                    state.depth = Depth::Godmode;
                    cfg.depth = Depth::Godmode;
                    cfg.godmode = true;
                    if scan_task.is_none() && !target.is_empty() {
                        *scan_task = Some(spawn_scan(cfg, target, event_tx.clone(), state));
                    } else {
                        state.push_log("[!] Godmode confirmed for next scan.".to_owned());
                    }
                }
            }
            KeyCode::Char(c) => modal.push_char(c),
            _ => {}
        }
        return;
    }

    // Active help overlay closes on ?, h, Ctrl+H, or Esc.
    if state.show_help {
        if matches!(code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('h')) {
            state.show_help = false;
        }
        return;
    }

    // Launch mode: URL input bar is focused.
    if state.mode == AppMode::Launch {
        match code {
            KeyCode::Esc => state.should_quit = true,
            KeyCode::Char('d') if modifiers.contains(KeyModifiers::CONTROL) => {
                state.cycle_depth();
            }
            KeyCode::Char('h') if modifiers.contains(KeyModifiers::CONTROL) => {
                state.show_help = true;
            }
            KeyCode::Down => state.select_recent_next(),
            KeyCode::Up => state.select_recent_prev(),
            KeyCode::Backspace => {
                state.target_input.pop();
                state.launch_error = None;
            }
            KeyCode::Enter => {
                let raw = state.target_input.trim().to_owned();
                if raw.is_empty() {
                    state.launch_error =
                        Some("Enter a target URL (e.g. https://example.com)".to_owned());
                    return;
                }
                if Url::parse(&raw).is_err() {
                    state.launch_error =
                        Some("Invalid URL — include http:// or https://".to_owned());
                    return;
                }
                state.launch_error = None;
                cfg.url = Some(raw.clone());
                cfg.depth = state.depth;
                cfg.godmode = state.depth == Depth::Godmode;
                if state.depth == Depth::Godmode
                    && cfg.scope_file.is_none()
                    && !state.godmode_confirmed
                {
                    state.godmode_modal = Some(GodmodeModal::new(raw, false));
                } else {
                    if let Some(old) = scan_task.take() {
                        old.abort();
                    }
                    *scan_task = Some(spawn_scan(cfg, raw, event_tx.clone(), state));
                }
            }
            KeyCode::Char(c) if !modifiers.contains(KeyModifiers::CONTROL) => {
                state.target_input.push(c);
                state.launch_error = None;
            }
            _ => {}
        }
        return;
    }

    // Scanning / Done mode navigation and feature toggles.
    match code {
        KeyCode::Esc => {
            let was_scanning = state.mode == AppMode::Scanning;
            if let Some(handle) = scan_task.take() {
                handle.abort();
            }
            let msg = if was_scanning {
                "Scan stopped — enter another target URL."
            } else {
                "Ready for another target URL."
            };
            state.return_to_launch(msg);
        }
        KeyCode::Char('q') => state.should_quit = true,
        KeyCode::Char('?') | KeyCode::Char('h') => state.show_help = !state.show_help,
        KeyCode::Char('l') => state.show_logs = !state.show_logs,
        KeyCode::Char('p') => export_pdf(state),
        KeyCode::Char('f') => state.cycle_filter(),
        KeyCode::Char('g') => {
            let target = state.target_url.clone();
            state.godmode_modal = Some(GodmodeModal::new(target, false));
        }
        KeyCode::Tab => state.set_tab(state.active_tab.next()),
        KeyCode::BackTab => state.set_tab(state.active_tab.prev()),
        KeyCode::Down | KeyCode::Char('j') => state.select_next(),
        KeyCode::Up | KeyCode::Char('k') => state.select_prev(),
        KeyCode::Char('J') => state.detail_scroll = state.detail_scroll.saturating_add(2),
        KeyCode::Char('K') => state.detail_scroll = state.detail_scroll.saturating_sub(2),
        KeyCode::PageDown => {
            if state.show_logs {
                state.log_scroll = state
                    .log_scroll
                    .saturating_add(5)
                    .min(state.logs.len().saturating_sub(1));
            } else {
                state.detail_scroll = state.detail_scroll.saturating_add(6);
            }
        }
        KeyCode::PageUp => {
            if state.show_logs {
                state.log_scroll = state.log_scroll.saturating_sub(5);
            } else {
                state.detail_scroll = state.detail_scroll.saturating_sub(6);
            }
        }
        KeyCode::Char(d @ '1'..='9') => {
            if let Some(tab) = ProviderGroup::from_digit(d) {
                state.set_tab(tab);
            }
        }
        _ => {}
    }
}

/// Export the current scan's findings to a timestamped A4 PDF in the current
/// directory using Riftlock's existing pure-Rust `printpdf` report generator.
/// No external tools (wkhtmltopdf, Chrome, etc.) are required.
fn export_pdf(state: &mut AppState) {
    let findings: Vec<riftlock_core::Finding> =
        state.findings.iter().map(|e| e.finding.clone()).collect();
    let host = Url::parse(&state.target_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "scan".to_owned());
    let mode = state.depth.label().to_ascii_lowercase();
    let html_name = crate::report_filename(&host, &mode, std::time::SystemTime::now());
    let pdf_name = html_name
        .strip_suffix(".html")
        .map(|s| format!("{s}.pdf"))
        .unwrap_or_else(|| format!("{html_name}.pdf"));
    let pages: Vec<String> = state
        .endpoints
        .iter()
        .filter(|e| e.method == "GET")
        .map(|e| format!("GET {}", e.url))
        .collect();
    let tested = riftlock_report::TestedSurface {
        page_count: pages.len(),
        pages,
        forms: Vec::new(),
        apis: state
            .endpoints
            .iter()
            .filter(|e| e.method != "GET")
            .map(|e| format!("{} {}", e.method, e.url))
            .collect(),
    };
    let status = state
        .finished_status
        .as_deref()
        .unwrap_or(if state.mode == AppMode::Scanning {
            "IN_PROGRESS"
        } else if findings.is_empty() {
            "CLEAN"
        } else {
            "FINDINGS"
        });
    match riftlock_report::to_pdf_with_status(&findings, &tested, status) {
        Ok(bytes) => match std::fs::write(&pdf_name, bytes) {
            Ok(()) => {
                let display = crate::saved_path_display(&pdf_name);
                state.push_log(format!("[+] PDF report exported to {display}"));
                state.set_banner(format!("[+] PDF saved: {display}"), false);
            }
            Err(e) => {
                let msg = format!("[!] PDF write failed ({pdf_name}): {e}");
                state.push_log(msg.clone());
                state.set_banner(msg, true);
            }
        },
        Err(e) => {
            let msg = format!("[!] PDF export failed: {e}");
            state.push_log(msg.clone());
            state.set_banner(msg, true);
        }
    }
}

fn spawn_scan(
    cfg: &TuiLaunchConfig,
    target: String,
    event_tx: mpsc::UnboundedSender<ScanEvent>,
    state: &mut AppState,
) -> tokio::task::JoinHandle<()> {
    state.mark_scan_started(&target);
    let cfg = cfg.clone();
    tokio::spawn(async move {
        let parsed = match Url::parse(&target) {
            Ok(u) => u,
            Err(e) => {
                let _ = event_tx.send(ScanEvent::Log(format!("[x] Invalid URL: {e}")));
                let _ = event_tx.send(ScanEvent::ScanComplete {
                    exit_code: crate::EXIT_ERROR as u8,
                    findings_count: 0,
                    status_label: "ERROR".to_owned(),
                });
                return;
            }
        };
        let rps = if cfg.depth == Depth::Normal {
            5
        } else if cfg.depth == Depth::Godmode {
            50
        } else {
            crate::DEFAULT_RPS
        };
        riftlock_core::configure_host_rate(rps);

        let lab_guard = if cfg.depth == Depth::Godmode {
            if let Some(path) = cfg.scope_file.as_deref() {
                match ScopeConfig::load(path)
                    .ok()
                    .and_then(|c| LabGuard::new_from_scope(&c, &parsed).ok())
                {
                    Some(g) => Some(g),
                    None => {
                        let _ = event_tx.send(ScanEvent::ScanComplete {
                            exit_code: crate::EXIT_SCOPE as u8,
                            findings_count: 0,
                            status_label: "REFUSED".to_owned(),
                        });
                        return;
                    }
                }
            } else {
                // Only reachable after deliberate modal confirmation on a TTY.
                Some(LabGuard::new_unsafe())
            }
        } else {
            None
        };

        let default_origin;
        let origins: Vec<&str> = if cfg.scope.is_empty() {
            default_origin = crate::scope_origin(&parsed);
            vec![default_origin.as_str()]
        } else {
            cfg.scope
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        };
        let policy = if matches!(cfg.depth, Depth::Normal | Depth::Read) {
            riftlock_core::ScanPolicy::ReadOnly
        } else {
            riftlock_core::ScanPolicy::Active
        };
        let guard = match crate::build_scope_guard(&origins) {
            Ok(g) => g.with_policy(policy),
            Err(e) => {
                let _ = event_tx.send(ScanEvent::Log(format!("[x] Scope error: {e}")));
                let _ = event_tx.send(ScanEvent::ScanComplete {
                    exit_code: crate::EXIT_ERROR as u8,
                    findings_count: 0,
                    status_label: "ERROR".to_owned(),
                });
                return;
            }
        };
        let passive = cfg.depth == Depth::Normal;
        let coverage = riftlock_core::Coverage::default();

        match crate::run_scanners_with_events(
            &parsed,
            &cfg.provider,
            cfg.depth,
            cfg.bearer.as_deref(),
            cfg.cookie.as_deref(),
            lab_guard,
            &guard,
            passive,
            true,
            cfg.wordlist.as_deref(),
            &coverage,
            None,
            cfg.discovery_budget,
            Some(event_tx.clone()),
        )
        .await
        {
            Ok((
                findings,
                failures,
                _clean,
                endpoints_discovered,
                _engines_spawned,
                discovery_error,
                planned,
                crawl_metrics,
                unreached,
            )) => {
                let denom = if planned == 0 {
                    endpoints_discovered
                } else {
                    planned
                };
                let mut snapshot = coverage.snapshot(denom as u64);
                snapshot.passive_observations = findings
                    .iter()
                    .filter(|f| f.evidence().is_passive_observation())
                    .count() as u64;
                let accounting = coverage.finalize();
                let unaccounted = if accounting.registered == 0 && !findings.is_empty() {
                    1
                } else {
                    0
                };
                let crawl_incomplete = crate::crawl_incomplete(&crawl_metrics);
                let run_state = crate::RunState::with_accounting(
                    findings.len(),
                    failures
                        + usize::from(discovery_error.is_some())
                        + usize::from(crawl_incomplete)
                        + usize::from(!unreached.is_empty()),
                    snapshot,
                    accounting,
                    unaccounted,
                );
                let code = crate::exit_code(run_state.status) as u8;
                let _ = event_tx.send(ScanEvent::ScanComplete {
                    exit_code: code,
                    findings_count: findings.len(),
                    status_label: run_state.status_label().to_owned(),
                });
            }
            Err(code) => {
                let _ = event_tx.send(ScanEvent::ScanComplete {
                    exit_code: code as u8,
                    findings_count: 0,
                    status_label: "ABORTED".to_owned(),
                });
            }
        }
    })
}
