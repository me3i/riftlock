//! Cyberpunk terminal theme for the Riftlock TUI.
//! Chrome ONLY (borders, frames, tabs, dividers, scrollbars, HUD outlines) uses
//! neon green (`#39FF14`) on a dark/black background. Content text keeps its
//! semantic coloring (red/orange/yellow/blue/cyan severities, syntax-colored
//! evidence snippets, distinct provider/status colors).

use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::BorderType;
use riftlock_core::Severity;

/// Genuine neon green (`#39FF14`) used exclusively for UI chrome.
pub const NEON_GREEN: Color = Color::Rgb(57, 255, 20);
/// Dimmer green for inactive chrome / tracks (still clearly in the HUD palette).
pub const DIM_GREEN: Color = Color::Rgb(22, 110, 12);
/// Dark/black background so neon chrome and semantic colors pop.
pub const BG: Color = Color::Black;
/// Slightly lifted dark surface for modals / selected rows.
pub const SURFACE: Color = Color::Rgb(10, 16, 10);

/// Default rounded/plain border style for sharp cyberpunk HUD framing.
pub const BORDER_TYPE: BorderType = BorderType::Plain;
pub const FOCUS_BORDER_TYPE: BorderType = BorderType::Thick;

pub fn base() -> Style {
    Style::default().bg(BG).fg(Color::White)
}

pub fn chrome() -> Style {
    Style::default().fg(NEON_GREEN).bg(BG)
}

pub fn chrome_dim() -> Style {
    Style::default().fg(DIM_GREEN).bg(BG)
}

pub fn chrome_title() -> Style {
    Style::default()
        .fg(NEON_GREEN)
        .bg(BG)
        .add_modifier(Modifier::BOLD)
}

pub fn brand_wordmark() -> Style {
    Style::default()
        .fg(NEON_GREEN)
        .bg(BG)
        .add_modifier(Modifier::BOLD)
}

pub fn brand_author() -> Style {
    Style::default()
        .fg(Color::White)
        .bg(BG)
        .add_modifier(Modifier::BOLD)
}

pub fn tab_active() -> Style {
    Style::default()
        .fg(BG)
        .bg(NEON_GREEN)
        .add_modifier(Modifier::BOLD)
}

pub fn tab_inactive() -> Style {
    Style::default().fg(Color::Gray).bg(BG)
}

pub fn selected_row() -> Style {
    Style::default()
        .bg(Color::Rgb(18, 42, 18))
        .fg(Color::White)
        .add_modifier(Modifier::BOLD)
}

pub fn key_hint() -> Style {
    Style::default()
        .fg(BG)
        .bg(NEON_GREEN)
        .add_modifier(Modifier::BOLD)
}

pub fn key_label() -> Style {
    Style::default().fg(Color::Gray).bg(BG)
}

pub fn muted() -> Style {
    Style::default().fg(Color::DarkGray).bg(BG)
}

pub fn label() -> Style {
    Style::default().fg(Color::Gray).bg(BG)
}

pub fn value() -> Style {
    Style::default().fg(Color::White).bg(BG)
}

pub fn warning() -> Style {
    Style::default()
        .fg(Color::Yellow)
        .bg(BG)
        .add_modifier(Modifier::BOLD)
}

pub fn danger() -> Style {
    Style::default()
        .fg(Color::Rgb(255, 60, 60))
        .bg(BG)
        .add_modifier(Modifier::BOLD)
}

pub fn pink() -> Style {
    Style::default()
        .fg(Color::Rgb(255, 105, 180))
        .bg(BG)
        .add_modifier(Modifier::BOLD)
}

pub fn info() -> Style {
    Style::default().fg(Color::Cyan).bg(BG)
}

pub fn orange() -> Style {
    Style::default().fg(Color::Rgb(255, 165, 0)).bg(BG)
}

/// Semantic color for finding severities — never forced into neon green.
pub fn severity_color(sev: Severity) -> Color {
    match sev {
        Severity::Critical => Color::Rgb(255, 55, 55),
        Severity::High => Color::Rgb(255, 140, 0),
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Rgb(90, 160, 255),
        Severity::Info => Color::Cyan,
    }
}

pub fn severity_style(sev: Severity) -> Style {
    let style = Style::default().fg(severity_color(sev)).bg(BG);
    if matches!(sev, Severity::Critical | Severity::High) {
        style.add_modifier(Modifier::BOLD)
    } else {
        style
    }
}

pub fn severity_badge(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED ",
        Severity::Low => "LOW ",
        Severity::Info => "INFO",
    }
}

pub fn severity_label(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

/// Syntax-style coloring for JSON evidence lines.
pub fn evidence_key() -> Style {
    Style::default().fg(Color::Cyan).bg(BG)
}

pub fn evidence_string() -> Style {
    Style::default().fg(Color::Rgb(255, 215, 130)).bg(BG)
}

pub fn evidence_number() -> Style {
    Style::default().fg(Color::Rgb(200, 150, 255)).bg(BG)
}

pub fn evidence_bool() -> Style {
    Style::default().fg(Color::Rgb(255, 140, 180)).bg(BG)
}
