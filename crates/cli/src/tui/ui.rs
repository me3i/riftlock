//! `ratatui` widget rendering for the Riftlock live TUI.
//! Cyberpunk HUD aesthetic: neon green (`#39FF14`) chrome on dark black
//! background, with semantic colors preserved for finding severities, status
//! badges, and evidence snippets. Consistent 1-space horizontal padding inside
//! every bordered panel keeps content legible and visually aligned across tabs.

use super::learning::LearningCard;
use super::state::{AppMode, AppState, ProviderGroup, RunPhase};
use super::theme;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, ListState, Padding, Paragraph, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Wrap,
};
use ratatui::Frame;
use riftlock_core::Severity;

/// Compact stylized RIFTLOCK wordmark (~3 lines tall — noticeably bigger than
/// normal text without being massive), paired with `by me3i` right beside it.
const WORDMARK_LINES: [&str; 3] = [
    "█▀█ █ █▀▀ ▀█▀ █   █▀█ █▀▀ █▄▀",
    "█▀▄ █ █▀   █  █   █ █ █   █▀▄",
    "▀ ▀ ▀ ▀    ▀  ▀▀▀ ▀▀▀ ▀▀▀ ▀ ▀",
];

fn panel_padding() -> Padding {
    Padding::horizontal(1)
}

pub fn render(frame: &mut Frame, state: &AppState) {
    let area = frame.area();
    frame.render_widget(Block::default().style(theme::base()), area);

    let show_logs = state.show_logs && state.mode != AppMode::Launch;
    let has_banner = state.active_banner().is_some();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // Always-visible header: bigger RIFTLOCK + by me3i
            Constraint::Length(3), // Tab bar with numbered key hints 1-9
            Constraint::Min(10),   // Main content
            if has_banner {
                Constraint::Length(1)
            } else {
                Constraint::Length(0)
            },
            if show_logs {
                Constraint::Length(8)
            } else {
                Constraint::Length(0)
            },
            Constraint::Length(2), // Single persistent keybinding footer
        ])
        .split(area);

    render_header(frame, state, root[0]);
    render_tabs(frame, state, root[1]);

    match state.mode {
        AppMode::Launch => render_launch(frame, state, root[2]),
        AppMode::Scanning | AppMode::Done => match state.active_tab {
            ProviderGroup::Findings => render_findings_view(frame, state, root[2]),
            ProviderGroup::Endpoints => render_endpoints_view(frame, state, root[2]),
            ProviderGroup::Vulnerabilities => render_vulnerabilities_view(frame, state, root[2]),
            _ => render_group_view(frame, state, root[2]),
        },
    }

    if let Some((msg, is_error)) = state.active_banner() {
        let style = if is_error {
            Style::default()
                .fg(Color::White)
                .bg(Color::Rgb(120, 20, 20))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(theme::BG)
                .bg(theme::NEON_GREEN)
                .add_modifier(Modifier::BOLD)
        };
        frame.render_widget(Paragraph::new(format!(" {msg}")).style(style), root[3]);
    }

    if show_logs {
        render_logs(frame, state, root[4]);
    }

    render_footer(frame, state, root[5]);

    if state.show_help {
        render_help_overlay(frame, area);
    }
    if let Some(modal) = &state.godmode_modal {
        render_godmode_modal(frame, area, modal);
    }
}

fn render_header(frame: &mut Frame, state: &AppState, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .style(theme::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(40), Constraint::Min(30)])
        .split(inner);

    let mut left_lines = Vec::with_capacity(3);
    for (i, line) in WORDMARK_LINES.iter().enumerate() {
        let mut spans = vec![Span::styled(*line, theme::brand_wordmark())];
        if i == 2 {
            spans.push(Span::styled("  by me3i", theme::brand_author()));
        }
        left_lines.push(Line::from(spans));
    }
    frame.render_widget(Paragraph::new(left_lines), cols[0]);

    let target = if state.target_url.is_empty() {
        "(not set)".to_owned()
    } else {
        state.target_url.clone()
    };
    let (done, total) = state.scanner_progress();
    let elapsed = state
        .started_at
        .map(|s| format!("{:.1}s", s.elapsed().as_secs_f32()))
        .unwrap_or_else(|| "0.0s".to_owned());

    let mode_badge = match state.mode {
        AppMode::Launch => Span::styled(" READY ", theme::info().add_modifier(Modifier::BOLD)),
        AppMode::Scanning => {
            let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            let ch = spinner[(state.tick as usize) % spinner.len()];
            Span::styled(
                format!(" {ch} SCANNING "),
                theme::orange().add_modifier(Modifier::BOLD),
            )
        }
        AppMode::Done => {
            let label = state.finished_status.as_deref().unwrap_or("DONE");
            let style = if state.findings.is_empty() && state.exit_code == Some(0) {
                Style::default()
                    .fg(theme::NEON_GREEN)
                    .bg(theme::BG)
                    .add_modifier(Modifier::BOLD)
            } else if state.exit_code == Some(2) {
                theme::warning()
            } else {
                theme::pink()
            };
            Span::styled(format!(" {label} "), style)
        }
    };

    let depth_style = match state.depth {
        riftlock_core::Depth::Normal => theme::info(),
        riftlock_core::Depth::Read => Style::default().fg(Color::Green).bg(theme::BG),
        riftlock_core::Depth::Godmode => theme::danger(),
        _ => theme::info(),
    };

    let counts = state.severity_counts();
    let right_lines = vec![
        Line::from(vec![
            Span::styled("TARGET: ", theme::label()),
            Span::styled(target, theme::value()),
        ])
        .alignment(Alignment::Right),
        Line::from(vec![
            Span::styled("DEPTH: ", theme::label()),
            Span::styled(state.depth.label().to_ascii_uppercase(), depth_style),
            Span::styled("  │  ", theme::chrome_dim()),
            mode_badge,
            Span::styled(format!("  {elapsed}"), theme::muted()),
        ])
        .alignment(Alignment::Right),
        Line::from(vec![
            Span::styled(format!("C:{} ", counts[0]), theme::severity_style(Severity::Critical)),
            Span::styled(format!("H:{} ", counts[1]), theme::severity_style(Severity::High)),
            Span::styled(format!("M:{} ", counts[2]), theme::severity_style(Severity::Medium)),
            Span::styled(format!("L:{} ", counts[3]), theme::severity_style(Severity::Low)),
            Span::styled(format!("I:{} ", counts[4]), theme::severity_style(Severity::Info)),
            Span::styled(
                format!("│ {} ep │ {done}/{total}", state.endpoints.len()),
                theme::muted(),
            ),
        ])
        .alignment(Alignment::Right),
    ];
    frame.render_widget(Paragraph::new(right_lines), cols[1]);
}

fn render_tabs(frame: &mut Frame, state: &AppState, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(" VIEWS [1-9 / Tab / Shift+Tab] ", theme::chrome_title()))
        .style(theme::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut spans = Vec::new();
    for (idx, group) in ProviderGroup::ALL.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled("│", theme::chrome_dim()));
        }
        let label = format!(" {} {} ", idx + 1, group.label());
        if *group == state.active_tab {
            spans.push(Span::styled(label, theme::tab_active()));
        } else {
            spans.push(Span::styled(label, theme::tab_inactive()));
        }
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), inner);
}

fn render_launch(frame: &mut Frame, state: &AppState, area: Rect) {
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(10), Constraint::Min(8)])
        .split(area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(" LAUNCH SCAN ", theme::chrome_title()))
        .style(theme::base());
    let inner = outer.inner(sections[0]);
    frame.render_widget(outer, sections[0]);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Length(3),
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(Span::styled(
            "Enter an authorized target URL to begin live scanning:",
            theme::value(),
        )),
        rows[0],
    );

    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(" Target URL ", theme::chrome_title()))
        .style(theme::base());
    let cursor = if (state.tick / 4).is_multiple_of(2) {
        "▌"
    } else {
        " "
    };
    let input_text = if state.target_input.is_empty() {
        Line::from(vec![
            Span::styled("https://example.com", theme::muted()),
            Span::styled(cursor, theme::chrome_title()),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                &state.target_input,
                theme::value().add_modifier(Modifier::BOLD),
            ),
            Span::styled(cursor, theme::chrome_title()),
        ])
    };
    frame.render_widget(Paragraph::new(input_text).block(input_block), rows[1]);

    if let Some(err) = &state.launch_error {
        frame.render_widget(
            Paragraph::new(Span::styled(format!("! {err}"), theme::danger())),
            rows[2],
        );
    }

    let action_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(38), Constraint::Length(24)])
        .split(rows[3]);

    let depth_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome_dim())
        .padding(panel_padding())
        .title(Span::styled(" Depth [Ctrl+D] ", theme::label()))
        .style(theme::base());
    let depth_line = Line::from(vec![
        depth_chip(riftlock_core::Depth::Normal, state.depth),
        Span::raw("  "),
        depth_chip(riftlock_core::Depth::Read, state.depth),
        Span::raw("  "),
        depth_chip(riftlock_core::Depth::Godmode, state.depth),
    ]);
    frame.render_widget(Paragraph::new(depth_line).block(depth_block), action_cols[0]);

    let start_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(theme::chrome())
        .style(
            Style::default()
                .bg(theme::NEON_GREEN)
                .fg(theme::BG)
                .add_modifier(Modifier::BOLD),
        );
    let start_text = Paragraph::new(Line::from("▸ [Enter] START SCAN"))
        .alignment(Alignment::Center)
        .style(
            Style::default()
                .bg(theme::NEON_GREEN)
                .fg(theme::BG)
                .add_modifier(Modifier::BOLD),
        )
        .block(start_block);
    frame.render_widget(start_text, action_cols[1]);

    let info_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(sections[1]);

    let recent_title = if state.recent_targets.is_empty() {
        " RECENT TARGETS "
    } else {
        " RECENT TARGETS [↑/↓ to pick] "
    };
    let recent_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(recent_title, theme::chrome_title()))
        .style(theme::base());
    let recent_inner = recent_block.inner(info_cols[0]);
    frame.render_widget(recent_block, info_cols[0]);

    let recent_lines: Vec<Line> = if state.recent_targets.is_empty() {
        vec![
            Line::from(Span::styled("No local checkpoints found.", theme::muted())),
            Line::from(""),
            Line::from(Span::styled("Example authorized targets:", theme::label())),
            Line::from(Span::styled("  http://127.0.0.1:3000", theme::info())),
            Line::from(Span::styled("  https://staging.your-app.test", theme::info())),
        ]
    } else {
        let mut lines = vec![Line::from(Span::styled(
            "From local riftlock-checkpoint-*.json:",
            theme::muted(),
        ))];
        for (i, target) in state.recent_targets.iter().enumerate() {
            let selected = i == state.selected_recent && state.target_input == *target;
            let prefix = if selected { "▸ " } else { "  " };
            let style = if selected {
                theme::selected_row()
            } else {
                theme::value()
            };
            lines.push(Line::from(vec![
                Span::styled(prefix, theme::chrome_title()),
                Span::styled(target.as_str(), style),
            ]));
        }
        lines
    };
    frame.render_widget(
        Paragraph::new(recent_lines).wrap(Wrap { trim: false }),
        recent_inner,
    );

    let guide_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(" QUICK GUIDE & SAFETY ", theme::chrome_title()))
        .style(theme::base());
    let guide_inner = guide_block.inner(info_cols[1]);
    frame.render_widget(guide_block, info_cols[1]);

    let guide_lines = vec![
        Line::from(vec![
            Span::styled("1. ", theme::chrome_title()),
            Span::styled("Type target URL above (include http:// or https://).", theme::value()),
        ]),
        Line::from(vec![
            Span::styled("2. ", theme::chrome_title()),
            Span::styled("Pick depth: ", theme::value()),
            Span::styled("NORMAL", theme::info()),
            Span::styled(" passive, ", theme::muted()),
            Span::styled("READ", Style::default().fg(Color::Green).bg(theme::BG)),
            Span::styled(" safe active, ", theme::muted()),
            Span::styled("GODMODE", theme::danger()),
            Span::styled(" write.", theme::muted()),
        ]),
        Line::from(vec![
            Span::styled("3. ", theme::chrome_title()),
            Span::styled("Press Enter — explore Findings, Endpoints & Vulns live.", theme::value()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[!] AUTHORIZED SECURITY TESTING ONLY",
            theme::warning(),
        )),
        Line::from(Span::styled(
            "    GODMODE enables destructive probes and requires typing 'yes'.",
            theme::muted(),
        )),
    ];
    frame.render_widget(
        Paragraph::new(guide_lines).wrap(Wrap { trim: false }),
        guide_inner,
    );
}

fn depth_chip(target: riftlock_core::Depth, current: riftlock_core::Depth) -> Span<'static> {
    let label = format!(" {} ", target.label().to_ascii_uppercase());
    if target == current {
        let bg = match target {
            riftlock_core::Depth::Normal => Color::Cyan,
            riftlock_core::Depth::Read => theme::NEON_GREEN,
            riftlock_core::Depth::Godmode => Color::Rgb(255, 55, 55),
            _ => Color::Cyan,
        };
        Span::styled(
            label,
            Style::default()
                .fg(theme::BG)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(label, theme::muted())
    }
}

fn render_findings_view(frame: &mut Frame, state: &AppState, area: Rect) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(6)])
        .split(area);

    render_live_telemetry_strip(frame, state, vertical[0]);

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(vertical[1]);

    render_findings_list(frame, state, panes[0], " FINDINGS BY SEVERITY ");
    render_learning_detail_panel(frame, state, panes[1], false);
}

fn render_endpoints_view(frame: &mut Frame, state: &AppState, area: Rect) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(6)])
        .split(area);

    render_live_telemetry_strip(frame, state, vertical[0]);

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(vertical[1]);

    let pos = if state.endpoints.is_empty() {
        "0/0".to_owned()
    } else {
        format!("{}/{}", state.selected_endpoint + 1, state.endpoints.len())
    };
    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(
            format!(" DISCOVERED ENDPOINTS [{pos}] "),
            theme::chrome_title(),
        ))
        .style(theme::base());
    let inner = list_block.inner(panes[0]);
    frame.render_widget(list_block, panes[0]);

    if state.endpoints.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "Discovering routes… endpoints appear here live.",
                theme::muted(),
            )),
            inner,
        );
    } else {
        let items: Vec<ListItem> = state
            .endpoints
            .iter()
            .enumerate()
            .map(|(i, ep)| {
                let count = state.findings_for_endpoint(&ep.url).len();
                let status_txt = ep
                    .status
                    .map(|s| format!("{s}"))
                    .unwrap_or_else(|| " - ".to_owned());
                let badge = if count > 0 {
                    Span::styled(format!("[{count} find] "), theme::pink())
                } else {
                    Span::styled("         ", theme::muted())
                };
                let row_style = if i == state.selected_endpoint {
                    theme::selected_row()
                } else {
                    theme::base()
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{:<5} ", ep.method), theme::info()),
                    Span::styled(format!("{status_txt:>3} "), theme::muted()),
                    badge,
                    Span::styled(ep.url.as_str(), row_style),
                    Span::styled(format!("  ({})", ep.source), theme::muted()),
                ]))
                .style(row_style)
            })
            .collect();
        let mut ls = ListState::default().with_selected(Some(state.selected_endpoint));
        frame.render_stateful_widget(List::new(items), inner, &mut ls);

        if state.endpoints.len() > inner.height as usize {
            let mut sb = ScrollbarState::new(state.endpoints.len()).position(state.selected_endpoint);
            frame.render_stateful_widget(
                Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .track_style(theme::chrome_dim())
                    .thumb_style(theme::chrome()),
                panes[0],
                &mut sb,
            );
        }
    }

    // Right panel: vulnerabilities tied to the selected endpoint.
    let ep_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(
            " FINDINGS ON SELECTED ENDPOINT [J/K Scroll] ",
            theme::chrome_title(),
        ))
        .style(theme::base());
    let ep_inner = ep_block.inner(panes[1]);
    frame.render_widget(ep_block, panes[1]);

    let Some(ep) = state.endpoints.get(state.selected_endpoint) else {
        frame.render_widget(
            Paragraph::new(Span::styled("Select an endpoint on the left.", theme::muted())),
            ep_inner,
        );
        return;
    };
    let linked = state.findings_for_endpoint(&ep.url);
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Endpoint: ", theme::label()),
            Span::styled(format!("{} {}", ep.method, ep.url), theme::info()),
        ]),
        Line::from(vec![
            Span::styled("Source:   ", theme::label()),
            Span::styled(&ep.source, theme::value()),
            Span::styled("   Findings: ", theme::label()),
            Span::styled(
                linked.len().to_string(),
                if linked.is_empty() {
                    theme::muted()
                } else {
                    theme::pink()
                },
            ),
        ]),
        Line::from(Span::styled(
            "────────────────────────────────────────",
            theme::chrome_dim(),
        )),
    ];
    if linked.is_empty() {
        lines.push(Line::from(Span::styled(
            "No findings linked to this endpoint yet.",
            theme::muted(),
        )));
    } else {
        for f in linked {
            let card = LearningCard::from_finding(&f.finding);
            lines.push(Line::from(vec![
                Span::styled(
                    format!("[{}] ", theme::severity_badge(f.severity)),
                    theme::severity_style(f.severity),
                ),
                Span::styled(card.title, theme::value().add_modifier(Modifier::BOLD)),
                Span::styled(format!(" ({})", f.provider), theme::info()),
            ]));
            lines.push(Line::from(Span::styled(
                format!("   Meaning: {}", card.meaning),
                theme::muted(),
            )));
            lines.push(Line::from(Span::styled(
                format!("   Proof:   {}", card.evidence.replace('\n', " | ")),
                theme::evidence_string(),
            )));
            lines.push(Line::from(""));
        }
    }
    frame.render_widget(
        Paragraph::new(lines)
            .scroll((state.detail_scroll, 0))
            .wrap(Wrap { trim: false }),
        ep_inner,
    );
}

fn render_vulnerabilities_view(frame: &mut Frame, state: &AppState, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(area);

    render_findings_list(frame, state, panes[0], " VULNERABILITIES (LEARN) ");
    render_learning_detail_panel(frame, state, panes[1], true);
}

/// Three clearly separated, labeled sub-panels for CTF players and beginners:
///   1. PAYLOAD / PROBE USED
///   2. EVIDENCE / PROOF
///   3. WHY THIS MATTERS & HOW TO FIX
fn render_learning_detail_panel(
    frame: &mut Frame,
    state: &AppState,
    area: Rect,
    expanded_learning: bool,
) {
    let visible = state.visible_findings();
    let Some(entry) = visible.get(state.selected_finding) else {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(theme::BORDER_TYPE)
            .border_style(theme::chrome())
            .padding(panel_padding())
            .title(Span::styled(" FINDING DETAILS ", theme::chrome_title()))
            .style(theme::base());
        let inner = block.inner(area);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(Span::styled(
                "Select a finding to see its payload, evidence, and plain-language explanation.",
                theme::muted(),
            )),
            inner,
        );
        return;
    };

    let card = LearningCard::from_finding(&entry.finding);
    let rule_id = riftlock_report::rule_id(entry.finding.evidence());
    let confidence = format!("{:?}", entry.finding.confidence());
    let header_title = match card.cwe {
        Some(cwe) => format!(" {} ({cwe}) ", card.title),
        None => format!(" {} ", card.title),
    };

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Summary header (class, severity, confidence, rule ID)
            Constraint::Length(5), // Sub-panel 1: PAYLOAD / PROBE USED
            Constraint::Min(6),    // Sub-panel 2: EVIDENCE / PROOF
            Constraint::Length(if expanded_learning { 8 } else { 6 }), // Sub-panel 3: WHY THIS MATTERS
        ])
        .split(area);

    let head_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(header_title, theme::chrome_title()))
        .style(theme::base());
    let head_line = Line::from(vec![
        Span::styled(
            theme::severity_label(entry.severity),
            theme::severity_style(entry.severity),
        ),
        Span::styled("  │  ", theme::chrome_dim()),
        Span::styled("Confidence: ", theme::label()),
        Span::styled(confidence, theme::value()),
        Span::styled("  │  ", theme::chrome_dim()),
        Span::styled("Scanner: ", theme::label()),
        Span::styled(&entry.provider, theme::info()),
        Span::styled("  │  ", theme::chrome_dim()),
        Span::styled(rule_id, theme::warning()),
    ]);
    frame.render_widget(Paragraph::new(head_line).block(head_block), layout[0]);

    let payload_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(
            " 1. PAYLOAD / PROBE USED ",
            theme::orange().add_modifier(Modifier::BOLD),
        ))
        .style(theme::base());
    frame.render_widget(
        Paragraph::new(card.payload)
            .style(theme::evidence_string())
            .wrap(Wrap { trim: false })
            .block(payload_block),
        layout[1],
    );

    let scroll_tag = if state.detail_scroll > 0 {
        format!(" 2. EVIDENCE / PROOF [scroll +{} | J/K] ", state.detail_scroll)
    } else {
        " 2. EVIDENCE / PROOF [J/K Scroll] ".to_owned()
    };
    let ev_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(scroll_tag, theme::info().add_modifier(Modifier::BOLD)))
        .style(theme::base());
    let ev_inner = ev_block.inner(layout[2]);
    frame.render_widget(ev_block, layout[2]);

    let mut ev_lines: Vec<Line> = card
        .evidence
        .lines()
        .map(|l| Line::from(Span::styled(l.to_owned(), theme::value())))
        .collect();
    if !expanded_learning {
        ev_lines.push(Line::from(Span::styled(
            "── Raw JSON ──",
            theme::chrome_dim(),
        )));
        let json = serde_json::to_string_pretty(entry.finding.evidence()).unwrap_or_default();
        for raw_line in json.lines() {
            ev_lines.push(highlight_json_line(raw_line));
        }
    }
    frame.render_widget(
        Paragraph::new(ev_lines)
            .scroll((state.detail_scroll, 0))
            .wrap(Wrap { trim: false }),
        ev_inner,
    );

    let explain_block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(
            " 3. WHY THIS MATTERS & HOW TO FIX ",
            theme::chrome_title(),
        ))
        .style(theme::base());
    let explain_lines = vec![
        Line::from(vec![
            Span::styled("What it is: ", theme::label()),
            Span::styled(card.meaning, theme::value()),
        ]),
        Line::from(vec![
            Span::styled("Impact:     ", theme::label()),
            Span::styled(card.impact, theme::warning()),
        ]),
        Line::from(vec![
            Span::styled("How to fix: ", theme::label()),
            Span::styled(card.fix, Style::default().fg(Color::Green).bg(theme::BG)),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(explain_lines)
            .wrap(Wrap { trim: false })
            .block(explain_block),
        layout[3],
    );
}

/// Overlay a 1-cell-per-char sprite into a fixed-width track buffer, clipping
/// safely at track bounds so total bar width never overflows or jitters.
fn overlay_sprite(
    cells: &mut [(char, Color)],
    start: isize,
    sprite: &str,
    color: Color,
) {
    for (offset, ch) in sprite.chars().enumerate() {
        let idx = start + offset as isize;
        if idx >= 0 && (idx as usize) < cells.len() {
            cells[idx as usize] = (ch, color);
        }
    }
}

/// Build a fixed-width progress bar with a smooth pulsating neon-green filled
/// portion plus 5 cycling cartoon mini-animations on the remaining track while
/// scanning (rotates every ~5s, zero RNG needed).
fn dynamic_bar_spans(
    pct: f32,
    width: usize,
    tick: u64,
    active: bool,
) -> Vec<Span<'static>> {
    let w = width.max(8);
    let filled = ((pct.clamp(0.0, 1.0) * w as f32).round() as usize).min(w);
    let rem = w - filled;

    if !active {
        return vec![
            Span::styled(
                "█".repeat(filled),
                Style::default().fg(theme::NEON_GREEN).bg(theme::BG),
            ),
            Span::styled("─".repeat(rem), theme::chrome_dim()),
        ];
    }

    // Smooth breathing wave (0.0 ..= 1.0) for the neon-green filled bar.
    let phase = (tick as f32 * 0.22).sin() * 0.5 + 0.5;
    let r = (22.0 + phase * 48.0).round() as u8;
    let g = (145.0 + phase * 110.0).round() as u8;
    let b = (12.0 + phase * 24.0).round() as u8;
    let pulse_color = Color::Rgb(r, g, b);

    let mut spans = Vec::with_capacity(rem + 2);
    if filled > 0 {
        spans.push(Span::styled(
            "█".repeat(filled),
            Style::default()
                .fg(pulse_color)
                .bg(theme::BG)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if rem == 0 {
        return spans;
    }

    // Fixed-size track buffer guarantees `filled + rem == w` on every frame.
    let mut cells: Vec<(char, Color)> = vec![('·', Color::Rgb(110, 130, 90)); rem];
    let scene = (tick / 40) % 5; // 5 Pac-Man + rocket sequences rotating every ~5s
    let cycle_tick = (tick % 40) as usize;
    let span_len = rem + 12;
    let pac_pos = ((tick as usize / 2) % span_len) as isize - 4;
    let pac = if (tick / 2).is_multiple_of(2) { "C" } else { "o" };
    let rocket = if (tick / 2).is_multiple_of(2) {
        "~=>*"
    } else {
        "-=>>"
    };
    let ghost_ch = if (tick / 3).is_multiple_of(2) { "m" } else { "w" };
    let ghost_col = if (tick / 6).is_multiple_of(2) {
        Color::Cyan
    } else {
        Color::Rgb(255, 105, 180)
    };

    // Rocket ALWAYS trails directly behind Pac-Man in every sequence.
    overlay_sprite(&mut cells, pac_pos - 6, "·", Color::Yellow);
    overlay_sprite(&mut cells, pac_pos - 5, rocket, Color::Cyan);
    overlay_sprite(&mut cells, pac_pos, pac, Color::Yellow);

    match scene {
        0 => {
            // ONLY sequence where Pac-Man catches and eats the blinking letter!
            for (i, cell) in cells.iter_mut().enumerate() {
                if (i as isize) < pac_pos - 6 {
                    *cell = (' ', theme::BG);
                }
            }
            let target_pos = (rem / 2) as isize;
            let eat_tick = 18usize;
            if cycle_tick < eat_tick {
                let blink_col = if tick.is_multiple_of(2) {
                    Color::Rgb(255, 105, 180)
                } else {
                    Color::Yellow
                };
                overlay_sprite(&mut cells, target_pos, ghost_ch, blink_col);
            } else if cycle_tick < eat_tick + 6 {
                overlay_sprite(&mut cells, target_pos, "+", Color::Rgb(57, 255, 20));
            }
        }
        1 => {
            // Close chase — ghost stays just ahead across dots.
            overlay_sprite(&mut cells, pac_pos + 4, ghost_ch, ghost_col);
        }
        2 => {
            // Boosted sprint — fast rocket flame pushing Pac-Man after a distant ghost.
            overlay_sprite(&mut cells, pac_pos - 7, "~", Color::Yellow);
            overlay_sprite(&mut cells, pac_pos + 7, ghost_ch, ghost_col);
        }
        3 => {
            // Double trouble — two tiny ghosts fleeing ahead together.
            overlay_sprite(&mut cells, pac_pos + 4, "m", Color::Cyan);
            overlay_sprite(&mut cells, pac_pos + 6, "w", Color::Rgb(255, 105, 180));
        }
        _ => {
            // Clear track cruise with a ghost peeking near the far edge.
            for (i, cell) in cells.iter_mut().enumerate() {
                if i % 2 == 1 {
                    *cell = (' ', theme::BG);
                }
            }
            if rem > 4 && (tick / 4).is_multiple_of(2) {
                overlay_sprite(&mut cells, (rem as isize) - 2, "w", Color::Rgb(255, 105, 180));
            }
        }
    }

    // Run-length encode adjacent cells with the same color to keep Span count tiny.
    let mut cur_color = cells[0].1;
    let mut cur_str = String::with_capacity(rem);
    for (ch, color) in cells {
        if color == cur_color {
            cur_str.push(ch);
        } else {
            spans.push(Span::styled(
                std::mem::take(&mut cur_str),
                Style::default()
                    .fg(cur_color)
                    .bg(theme::BG)
                    .add_modifier(Modifier::BOLD),
            ));
            cur_color = color;
            cur_str.push(ch);
        }
    }
    if !cur_str.is_empty() {
        spans.push(Span::styled(
            cur_str,
            Style::default()
                .fg(cur_color)
                .bg(theme::BG)
                .add_modifier(Modifier::BOLD),
        ));
    }
    spans
}

/// Full-width, 2-row dynamic live progress panel shown on `[1] Findings` and
/// `[2] Endpoints` so users can watch real-time scan activity cleanly.
fn render_live_telemetry_strip(frame: &mut Frame, state: &AppState, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(" LIVE PROGRESS ", theme::chrome_title()))
        .style(theme::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(inner);

    let (done, total) = state.scanner_progress();
    let ratio = if total == 0 {
        0.0
    } else {
        (done as f32 / total as f32).clamp(0.0, 1.0)
    };
    let pct = (ratio * 100.0).round() as usize;
    let is_active = state.mode == AppMode::Scanning;

    // Right-side summary reserves space so the bar stretches across the rest.
    let summary = format!("  {pct:>3}%  │  {done}/{total} engines");
    let bar_w = (inner.width as usize).saturating_sub(summary.len() + 2).max(12);
    let mut bar_line = vec![Span::styled("▕", theme::chrome_dim())];
    bar_line.extend(dynamic_bar_spans(ratio, bar_w, state.tick, is_active));
    bar_line.push(Span::styled("▏", theme::chrome_dim()));
    bar_line.push(Span::styled(summary, theme::value().add_modifier(Modifier::BOLD)));
    frame.render_widget(Paragraph::new(Line::from(bar_line)), rows[0]);

    let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let running = state.running_scanners();
    let (phase_icon, phase_text, phase_style) = match state.mode {
        AppMode::Done => ("✓", "COMPLETE".to_owned(), Style::default().fg(theme::NEON_GREEN).bg(theme::BG).add_modifier(Modifier::BOLD)),
        AppMode::Scanning if !running.is_empty() => {
            let idx = (state.tick as usize / 6) % running.len();
            let rotated = running
                .iter()
                .cycle()
                .skip(idx)
                .take(running.len().min(4))
                .copied()
                .collect::<Vec<_>>()
                .join(" · ");
            let more = running.len().saturating_sub(4);
            let label = if more > 0 {
                format!("{rotated} (+{more})")
            } else {
                rotated
            };
            (spinner[(state.tick as usize) % spinner.len()], label, theme::orange().add_modifier(Modifier::BOLD))
        }
        AppMode::Scanning => (
            spinner[(state.tick as usize) % spinner.len()],
            format!("discovering ({})", state.discovery_status),
            theme::info().add_modifier(Modifier::BOLD),
        ),
        AppMode::Launch => ("·", "idle".to_owned(), theme::muted()),
    };

    let status_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(26)])
        .split(rows[1]);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!("{phase_icon} "), phase_style),
            Span::styled("ACTIVE: ", theme::label()),
            Span::styled(phase_text, phase_style),
            Span::styled("  │  ", theme::chrome_dim()),
            Span::styled("DISCOVERY: ", theme::label()),
            Span::styled(&state.discovery_status, theme::info()),
        ])),
        status_cols[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("EVENTS ", theme::label()),
            Span::styled(
                format!("{}/{}", state.events_rendered, state.events_received),
                theme::muted(),
            ),
        ]))
        .alignment(Alignment::Right),
        status_cols[1],
    );
}

fn render_group_view(frame: &mut Frame, state: &AppState, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);

    let title = format!(
        " {} — SCANNER PROGRESS ",
        state.active_tab.label().to_ascii_uppercase()
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(title, theme::chrome_title()))
        .style(theme::base());
    let inner = block.inner(split[0]);
    frame.render_widget(block, split[0]);

    let mut lines = Vec::new();
    for provider in state.active_tab.providers() {
        let Some(s) = state.scanners.get(*provider) else {
            continue;
        };
        let status_style = match &s.phase {
            RunPhase::Pending => theme::muted(),
            RunPhase::Running => theme::orange().add_modifier(Modifier::BOLD),
            RunPhase::Done if s.findings_count > 0 => theme::pink(),
            RunPhase::Done => Style::default().fg(Color::Green).bg(theme::BG),
            RunPhase::Skipped(_) => theme::muted(),
            RunPhase::Failed(_) | RunPhase::Panicked => theme::danger(),
        };
        let pct_i = (s.pct * 100.0).round() as usize;
        let detail = match &s.phase {
            RunPhase::Running => s
                .current_endpoint
                .as_deref()
                .map(|e| format!("  {e}"))
                .unwrap_or_default(),
            RunPhase::Skipped(reason) => format!("  ({reason})"),
            RunPhase::Failed(err) => format!("  ({err})"),
            _ => String::new(),
        };
        let mut row_spans = vec![
            Span::styled(format!("{:<20}", s.name), theme::value()),
            Span::styled(format!("{:<8}", s.phase.label()), status_style),
        ];
        row_spans.extend(dynamic_bar_spans(
            s.pct,
            22,
            state.tick,
            matches!(s.phase, RunPhase::Running),
        ));
        row_spans.push(Span::styled(format!(" {:>3}% ", pct_i), theme::value()));
        row_spans.push(Span::styled(
            format!(
                "find:{}  chk:{}/{}  ep:{}/{}",
                s.findings_count,
                s.checks_completed,
                s.checks_attempted,
                s.endpoints_tested,
                s.endpoints_planned
            ),
            if s.findings_count > 0 {
                theme::pink()
            } else {
                theme::muted()
            },
        ));
        row_spans.push(Span::styled(detail, theme::muted()));
        lines.push(Line::from(row_spans));
    }
    frame.render_widget(Paragraph::new(lines), inner);

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(split[1]);
    let ftitle = format!(" {} FINDINGS ", state.active_tab.label().to_ascii_uppercase());
    render_findings_list(frame, state, panes[0], &ftitle);
    render_learning_detail_panel(frame, state, panes[1], false);
}

fn render_findings_list(frame: &mut Frame, state: &AppState, area: Rect, base_title: &str) {
    let visible = state.visible_findings();
    let pos = if visible.is_empty() {
        "0/0".to_owned()
    } else {
        format!("{}/{}", state.selected_finding + 1, visible.len())
    };
    let title = format!(
        "{base_title}[f:{}] [{pos}] ",
        state.severity_filter.label(),
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(title, theme::chrome_title()))
        .style(theme::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if visible.is_empty() {
        let msg = match state.mode {
            AppMode::Scanning => "Scanning… findings will appear here in real time.",
            _ => "No findings match the current view/filter.",
        };
        frame.render_widget(Paragraph::new(Span::styled(msg, theme::muted())), inner);
        return;
    }

    let items: Vec<ListItem> = visible
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let desc = crate::ui::findings::describe_message(entry.finding.evidence())
                .unwrap_or_else(|| {
                    serde_json::to_string(entry.finding.evidence()).unwrap_or_default()
                });
            let row_style = if i == state.selected_finding {
                theme::selected_row()
            } else {
                theme::base()
            };
            let prefix = if i == state.selected_finding { "▸ " } else { "  " };
            ListItem::new(Line::from(vec![
                Span::styled(prefix, theme::chrome_title()),
                Span::styled(
                    format!("[{}] ", theme::severity_badge(entry.severity)),
                    theme::severity_style(entry.severity),
                ),
                Span::styled(format!("{} ", entry.provider), theme::info()),
                Span::styled(desc, row_style),
            ]))
            .style(row_style)
        })
        .collect();

    let mut ls = ListState::default().with_selected(Some(state.selected_finding));
    frame.render_stateful_widget(List::new(items), inner, &mut ls);

    if visible.len() > inner.height as usize {
        let mut sb_state = ScrollbarState::new(visible.len()).position(state.selected_finding);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .track_style(theme::chrome_dim())
                .thumb_style(theme::chrome()),
            area,
            &mut sb_state,
        );
    }
}

fn highlight_json_line(line: &str) -> Line<'static> {
    if let Some((left, right)) = line.split_once(':') {
        let trimmed_right = right.trim();
        let val_style = if trimmed_right.starts_with('"') {
            theme::evidence_string()
        } else if trimmed_right.starts_with("true") || trimmed_right.starts_with("false") {
            theme::evidence_bool()
        } else if trimmed_right
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '-')
        {
            theme::evidence_number()
        } else {
            theme::value()
        };
        Line::from(vec![
            Span::styled(format!("{left}:"), theme::evidence_key()),
            Span::styled(right.to_owned(), val_style),
        ])
    } else {
        Line::from(Span::styled(line.to_owned(), theme::muted()))
    }
}

fn render_logs(frame: &mut Frame, state: &AppState, area: Rect) {
    let total = state.logs.len();
    let title = format!(" LIVE LOGS [PgUp/PgDn scroll | l hide] ({total}) ");
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(title, theme::chrome_title()))
        .style(theme::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let max_lines = inner.height as usize;
    let end = (state.log_scroll + 1).min(total);
    let start = end.saturating_sub(max_lines);
    let lines: Vec<Line> = state
        .logs
        .iter()
        .skip(start)
        .take(max_lines)
        .map(|l| Line::from(Span::styled(l.as_str(), theme::value())))
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);

    if total > max_lines {
        let mut sb = ScrollbarState::new(total).position(state.log_scroll);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .track_style(theme::chrome_dim())
                .thumb_style(theme::chrome()),
            area,
            &mut sb,
        );
    }
}

fn render_footer(frame: &mut Frame, state: &AppState, area: Rect) {
    let block = Block::default()
        .borders(Borders::TOP)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .style(theme::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let spans = if state.mode == AppMode::Launch {
        vec![
            Span::styled(" Enter ", theme::key_hint()),
            Span::styled(" Start Scan  ", theme::key_label()),
            Span::styled(" ↑↓ ", theme::key_hint()),
            Span::styled(" Recent  ", theme::key_label()),
            Span::styled(" Ctrl+D ", theme::key_hint()),
            Span::styled(" Depth  ", theme::key_label()),
            Span::styled(" Ctrl+H ", theme::key_hint()),
            Span::styled(" Help  ", theme::key_label()),
            Span::styled(" Esc ", theme::key_hint()),
            Span::styled(" Quit", theme::key_label()),
        ]
    } else {
        vec![
            Span::styled(" 1-9/Tab ", theme::key_hint()),
            Span::styled(" Tabs ", theme::key_label()),
            Span::styled(" ↑↓/jk ", theme::key_hint()),
            Span::styled(" Select ", theme::key_label()),
            Span::styled(" J/K ", theme::key_hint()),
            Span::styled(" Scroll ", theme::key_label()),
            Span::styled(" f ", theme::key_hint()),
            Span::styled(" Filter ", theme::key_label()),
            Span::styled(" p ", theme::key_hint()),
            Span::styled(" PDF ", theme::key_label()),
            Span::styled(" g ", theme::key_hint()),
            Span::styled(" Godmode ", theme::key_label()),
            Span::styled(" l ", theme::key_hint()),
            Span::styled(" Logs ", theme::key_label()),
            Span::styled(" ? ", theme::key_hint()),
            Span::styled(" Help ", theme::key_label()),
            Span::styled(" Esc ", theme::key_hint()),
            Span::styled(" Stop/Back ", theme::key_label()),
            Span::styled(" q ", theme::key_hint()),
            Span::styled(" Quit", theme::key_label()),
        ]
    };
    frame.render_widget(Paragraph::new(Line::from(spans)), inner);
}

fn render_help_overlay(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(82, 90, area);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(theme::chrome())
        .padding(panel_padding())
        .title(Span::styled(
            " RIFTLOCK TUI HELP [? / h / Esc to close] ",
            theme::chrome_title(),
        ))
        .style(Style::default().bg(theme::SURFACE).fg(Color::White));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let lines = vec![
        Line::from(Span::styled("HOW TO READ A FINDING (CTF / BEGINNER GUIDE)", theme::chrome_title())),
        Line::from(vec![
            Span::styled("  1. Payload / Probe  ", theme::orange()),
            Span::raw("What Riftlock sent (parameter, HTTP method, test string) to trigger the issue."),
        ]),
        Line::from(vec![
            Span::styled("  2. Evidence / Proof ", theme::info()),
            Span::raw("What the server returned that proves the bug is real (diff, error, marker, secret)."),
        ]),
        Line::from(vec![
            Span::styled("  3. Why It Matters   ", Style::default().fg(Color::Green).bg(theme::SURFACE)),
            Span::raw("Plain-language meaning, real-world impact, and how developers fix it."),
        ]),
        Line::from(""),
        Line::from(Span::styled("SEVERITY MODEL (what the colors mean)", theme::chrome_title())),
        Line::from(vec![
            Span::styled("  CRITICAL ", theme::severity_style(Severity::Critical)),
            Span::raw("Proven high-impact flaw (private key, SQLi/RCE, auth bypass). Fix immediately."),
        ]),
        Line::from(vec![
            Span::styled("  HIGH     ", theme::severity_style(Severity::High)),
            Span::raw("Serious risk or unverified secret/access flaw; investigate promptly."),
        ]),
        Line::from(vec![
            Span::styled("  MEDIUM   ", theme::severity_style(Severity::Medium)),
            Span::raw("Moderate weakness (entropy hit in static JS, header/CORS gap)."),
        ]),
        Line::from(vec![
            Span::styled("  LOW      ", theme::severity_style(Severity::Low)),
            Span::raw("Minor defense-in-depth issue with limited standalone impact."),
        ]),
        Line::from(vec![
            Span::styled("  INFO     ", theme::severity_style(Severity::Info)),
            Span::raw("Informational note (tech fingerprint, disclosed path status)."),
        ]),
        Line::from(""),
        Line::from(Span::styled("TABS [1-9 / Tab / Shift+Tab]", theme::chrome_title())),
        Line::from("  [1] Findings   All live findings sorted Critical -> Info + progress bar"),
        Line::from("  [2] Endpoints  Every discovered URL/method live -> findings linked to it"),
        Line::from("  [3] Vulns      CTF/learning cards: payload | evidence | plain-language guide"),
        Line::from("  [4] Auth/Sess  Auth, OAuth, Clerk, SignedUrl, Path, Race"),
        Line::from("  [5] Injection  Generic (SQLi/XSS/SSTI/LFI/CMDi), SSRF, Prototype, MassAssign"),
        Line::from("  [6] Infra      Infra, Misconfig, Cache, SupplyChain, Source, Fingerprint"),
        Line::from("  [7] Client     ClientSide, SPA, SSE, WebSocket"),
        Line::from("  [8] Protocol   Next.js, GraphQL, gRPC, LLM, Smuggling"),
        Line::from("  [9] BaaS/API   Supabase, Firebase, Appwrite, OpenAPI"),
        Line::from(""),
        Line::from(Span::styled("KEYBINDINGS", theme::chrome_title())),
        Line::from("  ↑/↓ or j/k  Move selection   │  J/K        Scroll detail / evidence"),
        Line::from("  f           Severity filter  │  p          Export PDF report (pure Rust)"),
        Line::from("  l           Toggle live logs │  PgUp/PgDn  Scroll logs / detail"),
        Line::from("  g           Godmode modal    │  Esc        Stop scan / Back"),
        Line::from("  ? / h       Toggle help      │  q / Ctrl+C Quit TUI"),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_godmode_modal(frame: &mut Frame, area: Rect, modal: &super::state::GodmodeModal) {
    let popup = centered_rect(64, 38, area);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(theme::FOCUS_BORDER_TYPE)
        .border_style(Style::default().fg(Color::Rgb(255, 55, 55)).bg(theme::SURFACE))
        .padding(panel_padding())
        .title(Span::styled(
            " [!] GODMODE AUTHORIZATION REQUIRED ",
            theme::danger(),
        ))
        .style(Style::default().bg(theme::SURFACE).fg(Color::White));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let mut lines = vec![
        Line::from(Span::styled(
            format!("Target: {}", modal.target),
            theme::value().add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "GODMODE enables DESTRUCTIVE write/mutation probes (50 RPS).",
            theme::warning(),
        )),
        Line::from("Only continue if you own this target or have WRITTEN permission."),
        Line::from(""),
        Line::from(vec![
            Span::styled("Type ", theme::value()),
            Span::styled("yes", theme::danger()),
            Span::styled(" and press Enter: ", theme::value()),
            Span::styled(
                format!("{}_", modal.input),
                Style::default()
                    .fg(theme::NEON_GREEN)
                    .bg(theme::SURFACE)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled("Press Esc to cancel.", theme::muted())),
    ];
    if let Some(err) = &modal.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(err.as_str(), theme::danger())));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_bar_keeps_exact_width_across_all_5_scenes() {
        for width in [8usize, 22, 60] {
            for pct in [0.0f32, 0.25, 0.5, 0.99, 1.0] {
                for scene in 0u64..5 {
                    let tick = scene * 40 + 7;
                    let spans = dynamic_bar_spans(pct, width, tick, true);
                    let total_chars: usize = spans.iter().map(|s| s.content.chars().count()).sum();
                    assert_eq!(
                        total_chars, width,
                        "scene={scene} pct={pct} width={width} produced {total_chars} chars"
                    );
                }
            }
        }
    }
}
