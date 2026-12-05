//! Human-readable tabular formatters, zero-dep ANSI color palette, and exact JSON serializers
//! for the AgentSweep CLI.

use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use cleaner_core::{
    AuditEntry, Category, CleanStrategy, DeleteMode, DoctorReport, ExecutionItemStatus,
    ExecutionReport, ItemChildrenReport, PlanManifest, PresetId, RiskTier, SafetyStatus,
    SavingsStats, ScanReport, UndoReport,
};
use serde::Serialize;

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_CYAN: &str = "\x1b[36m";
const ANSI_BOLD_RED: &str = "\x1b[1;31m";
const ANSI_BOLD_GREEN: &str = "\x1b[1;32m";
const ANSI_BOLD_CYAN: &str = "\x1b[1;36m";

const INSPECT_BAR_WIDTH: usize = 16;
const STATS_BAR_WIDTH: usize = 20;
const MAX_DAILY_TREND_DAYS: usize = 14;

/// CLI color mode selection corresponding to `--color <auto|always|never>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorMode {
    #[default]
    Auto,
    Always,
    Never,
}

/// Pure, deterministic color enablement resolver honoring CLI flags, `NO_COLOR`,
/// `CLICOLOR_FORCE`, and terminal detection.
///
/// Precedence:
/// 1. `--no-color` or `--color never` -> disabled
/// 2. `--color always` -> enabled
/// 3. `NO_COLOR` (set and non-empty, per <https://no-color.org/>) -> disabled
/// 4. `CLICOLOR_FORCE` (set, non-empty, and not `"0"`) -> enabled
/// 5. `std::io::stdout().is_terminal()`
pub fn resolve_color_enabled(
    mode: ColorMode,
    no_color_flag: bool,
    env_no_color: Option<&str>,
    env_clicolor_force: Option<&str>,
    is_terminal: bool,
) -> bool {
    if no_color_flag {
        return false;
    }
    match mode {
        ColorMode::Never => false,
        ColorMode::Always => true,
        ColorMode::Auto => {
            if env_no_color.is_some_and(|v| !v.is_empty()) {
                return false;
            }
            if env_clicolor_force.is_some_and(|v| !v.is_empty() && v != "0") {
                return true;
            }
            is_terminal
        }
    }
}

/// Zero-dependency ANSI SGR color styling helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    enabled: bool,
}

impl Palette {
    /// Creates a palette with explicit color enablement.
    pub const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Creates a plain (no-ANSI) palette.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const fn plain() -> Self {
        Self { enabled: false }
    }

    /// Creates an ANSI-colored palette.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const fn colored() -> Self {
        Self { enabled: true }
    }

    /// Resolves palette enablement from CLI flags, process environment, and stdout TTY detection.
    pub fn resolve(mode: ColorMode, no_color_flag: bool) -> Self {
        let env_no_color = std::env::var("NO_COLOR").ok();
        let env_clicolor_force = std::env::var("CLICOLOR_FORCE").ok();
        let enabled = resolve_color_enabled(
            mode,
            no_color_flag,
            env_no_color.as_deref(),
            env_clicolor_force.as_deref(),
            io::stdout().is_terminal(),
        );
        Self::new(enabled)
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.enabled && !text.is_empty() {
            format!("{code}{text}{ANSI_RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn header(self, text: &str) -> String {
        self.paint(ANSI_BOLD_CYAN, text)
    }

    pub fn bold(self, text: &str) -> String {
        self.paint(ANSI_BOLD, text)
    }

    pub fn dim(self, text: &str) -> String {
        self.paint(ANSI_DIM, text)
    }

    pub fn green(self, text: &str) -> String {
        self.paint(ANSI_GREEN, text)
    }

    pub fn bold_green(self, text: &str) -> String {
        self.paint(ANSI_BOLD_GREEN, text)
    }

    pub fn yellow(self, text: &str) -> String {
        self.paint(ANSI_YELLOW, text)
    }

    pub fn red(self, text: &str) -> String {
        self.paint(ANSI_RED, text)
    }

    pub fn bold_red(self, text: &str) -> String {
        self.paint(ANSI_BOLD_RED, text)
    }

    pub fn cyan(self, text: &str) -> String {
        self.paint(ANSI_CYAN, text)
    }

    /// Styles a `RiskTier` badge (`[T1]` green, `[T2]` yellow, `[T3]` red).
    pub fn risk_tier(self, tier: RiskTier) -> String {
        let badge = risk_tier_badge(tier);
        match tier {
            RiskTier::SafeRebuildable => self.green(badge),
            RiskTier::CautionHistory => self.yellow(badge),
            RiskTier::HighRiskExternal => self.red(badge),
        }
    }

    /// Styles a `SafetyStatus` verdict (`ALLOW` green, `WARN` yellow, `BLOCK` red).
    pub fn safety_status(self, status: SafetyStatus) -> String {
        let badge = safety_badge(status);
        match status {
            SafetyStatus::Allow => self.green(badge),
            SafetyStatus::Warn => self.yellow(badge),
            SafetyStatus::Block => self.red(badge),
        }
    }

    /// Styles an `ExecutionItemStatus` badge.
    pub fn execution_status(self, status: ExecutionItemStatus) -> String {
        let label = execution_status_label(status);
        match status {
            ExecutionItemStatus::Trashed
            | ExecutionItemStatus::Deleted
            | ExecutionItemStatus::Delegated => self.green(label),
            ExecutionItemStatus::Skipped => self.yellow(label),
            ExecutionItemStatus::Failed => self.red(label),
        }
    }

    /// Styles an audit history status string.
    pub fn history_status(self, status: &str) -> String {
        let upper = status.to_ascii_uppercase();
        match status.to_ascii_lowercase().as_str() {
            "trashed" | "deleted" | "delegated" | "restored" => self.green(&upper),
            "skipped" | "started" => self.yellow(&upper),
            "failed" => self.red(&upper),
            _ => upper,
        }
    }

    /// Styles a System Doctor tool availability status.
    pub fn doctor_tool_status(self, available: bool) -> String {
        if available {
            self.green("OK")
        } else {
            self.yellow("MISSING")
        }
    }

    /// Styles a System Doctor notice severity tag.
    pub fn doctor_severity(self, severity: &str) -> String {
        let upper = severity.to_ascii_uppercase();
        match severity.to_ascii_lowercase().as_str() {
            "error" | "critical" => self.red(&upper),
            "warn" | "warning" => self.yellow(&upper),
            _ => self.cyan(&upper),
        }
    }

    /// Renders a proportional fixed-width ASCII block bar (`███░░`) with optional ANSI styling.
    pub fn ascii_bar(self, value: u64, total: u64, width: usize) -> String {
        if width == 0 {
            return String::new();
        }
        let filled = if total == 0 || value == 0 {
            0
        } else {
            let ratio = (value as f64 / total as f64).clamp(0.0, 1.0);
            let rounded = (ratio * width as f64).round() as usize;
            rounded.clamp(1, width)
        };
        let empty = width.saturating_sub(filled);

        let mut out = String::new();
        if filled > 0 {
            let blocks = "█".repeat(filled);
            out.push_str(&self.cyan(&blocks));
        }
        if empty > 0 {
            let track = "░".repeat(empty);
            out.push_str(&self.dim(&track));
        }
        out
    }
}

/// Strips ANSI CSI (`\x1b[...<final>`) escape sequences from `input`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq_ch in chars.by_ref() {
                if ('@'..='~').contains(&seq_ch) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Returns the visible character column width of `input`, ignoring ANSI CSI escape sequences.
pub fn visible_width(input: &str) -> usize {
    let mut count = 0usize;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq_ch in chars.by_ref() {
                if ('@'..='~').contains(&seq_ch) {
                    break;
                }
            }
        } else {
            count += 1;
        }
    }
    count
}

/// JSON payload returned by `agent-sweep clean --dry-run --json`.
/// Flattens the `PlanManifest` fields alongside `"dryRun": true`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanDryRunJson<'a> {
    pub dry_run: bool,
    #[serde(flatten)]
    pub plan: &'a PlanManifest,
}

/// JSON payload returned by `agent-sweep whitelist list --json`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WhitelistJson {
    pub paths: Vec<PathBuf>,
    pub globs: Vec<String>,
}

/// JSON payload returned by `agent-sweep whitelist add|remove --json`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WhitelistMutationJson {
    pub action: &'static str,
    pub kind: &'static str,
    pub value: String,
    pub changed: bool,
}

/// Serializes any DTO or CLI payload to pretty-printed JSON.
pub fn render_json<T: Serialize>(value: &T) -> serde_json::Result<String> {
    serde_json::to_string_pretty(value)
}

/// Formats a byte count using human-readable binary-friendly units (`B`, `KB`, `MB`, `GB`, `TB`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit_idx = 0usize;
    while value >= 1024.0 && unit_idx + 1 < UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }

    let decimals = if unit_idx >= 3 {
        if value < 10.0 { 2 } else { 1 }
    } else if value >= 100.0 {
        0
    } else {
        1
    };

    format!("{value:.decimals$} {}", UNITS[unit_idx])
}

/// Formats a percentage share (`value / total`) with one decimal place.
pub fn format_share(value: u64, total: u64) -> String {
    if total == 0 {
        "0.0%".to_string()
    } else {
        format!("{:.1}%", (value as f64 / total as f64) * 100.0)
    }
}

/// Formats a duration in milliseconds as a concise human-readable string.
pub fn format_duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.1} s", ms as f64 / 1_000.0)
    } else {
        let mins = ms / 60_000;
        let secs = (ms % 60_000) / 1_000;
        format!("{mins}m {secs}s")
    }
}

/// Middle-truncates a path or string on Unicode scalar boundaries while preserving both the
/// prefix (root/home) and the leaf segment.
pub fn middle_truncate(input: &str, max_chars: usize) -> String {
    let chars: Vec<char> = input.chars().collect();
    if chars.len() <= max_chars {
        return input.to_string();
    }
    if max_chars <= 3 {
        return chars.into_iter().take(max_chars).collect();
    }

    let available = max_chars - 3;
    let tail_len = (available * 60 / 100).max(1);
    let head_len = available.saturating_sub(tail_len);

    let mut out = String::with_capacity(input.len());
    for &c in &chars[..head_len] {
        out.push(c);
    }
    out.push_str("...");
    for &c in &chars[chars.len() - tail_len..] {
        out.push(c);
    }
    out
}

/// Returns the compact CLI badge for a `RiskTier`.
pub const fn risk_tier_badge(tier: RiskTier) -> &'static str {
    match tier {
        RiskTier::SafeRebuildable => "[T1]",
        RiskTier::CautionHistory => "[T2]",
        RiskTier::HighRiskExternal => "[T3]",
    }
}

/// Returns the compact CLI badge for a `SafetyStatus`.
pub const fn safety_badge(status: SafetyStatus) -> &'static str {
    match status {
        SafetyStatus::Allow => "ALLOW",
        SafetyStatus::Warn => "WARN",
        SafetyStatus::Block => "BLOCK",
    }
}

/// Returns the display label for a `Category`.
pub const fn category_label(category: Category) -> &'static str {
    match category {
        Category::AgentData => "Agent Data",
        Category::ProjectBuilds => "Project Builds",
        Category::ToolCaches => "Tool Caches",
        Category::ModelsDocker => "Models & Docker",
    }
}

/// Returns the display label for a `DeleteMode`.
pub const fn delete_mode_label(mode: DeleteMode) -> &'static str {
    match mode {
        DeleteMode::Trash => "Trash",
        DeleteMode::Permanent => "Permanent",
    }
}

/// Returns a concise summary of a `CleanStrategy` suitable for table cells.
pub fn strategy_label(strategy: &CleanStrategy) -> String {
    match strategy {
        CleanStrategy::Trash => "Trash".to_string(),
        CleanStrategy::PermanentOptIn => "Permanent".to_string(),
        CleanStrategy::DelegateCli { preview_cmd, .. } => {
            format!("CLI: {}", middle_truncate(preview_cmd, 34))
        }
        CleanStrategy::VacuumOffline { .. } => "Offline VACUUM".to_string(),
        CleanStrategy::AdvisoryOnly { .. } => "Advisory".to_string(),
    }
}

/// Returns the display label for an `ExecutionItemStatus`.
pub const fn execution_status_label(status: ExecutionItemStatus) -> &'static str {
    match status {
        ExecutionItemStatus::Trashed => "TRASHED",
        ExecutionItemStatus::Deleted => "DELETED",
        ExecutionItemStatus::Delegated => "DELEGATED",
        ExecutionItemStatus::Skipped => "SKIPPED",
        ExecutionItemStatus::Failed => "FAILED",
    }
}

/// Renders a full human-readable `ScanReport` with category breakdown, reclaimable vs. shared
/// hardlink totals, item table, safety reasons, and permission warnings.
pub fn render_scan_report(
    report: &ScanReport,
    preset: Option<PresetId>,
    palette: Palette,
) -> String {
    let mut out = String::new();

    let _ = writeln!(out, "{}", palette.header("AgentSweep Scan Report"));
    let _ = writeln!(
        out,
        "  Scan ID:      {}  ({})",
        report.scan_id,
        format_duration(report.duration_ms)
    );
    if let Some(preset_id) = preset {
        let _ = writeln!(
            out,
            "  Preset:       {}  ({} matching item(s))",
            palette.bold(preset_id.as_slug()),
            report.items.len()
        );
    }
    let _ = writeln!(
        out,
        "  Physical:     {}{}",
        palette.bold(&format_bytes(report.totals.physical_bytes)),
        if report.totals.cow_estimated {
            "  (includes APFS/CoW estimate)"
        } else {
            ""
        }
    );
    let reclaimable_str = format_bytes(report.totals.reclaimable_now_bytes);
    let reclaimable_styled = if report.totals.reclaimable_now_bytes > 0 {
        palette.bold_green(&reclaimable_str)
    } else {
        palette.bold(&reclaimable_str)
    };
    let _ = writeln!(out, "  Reclaimable:  {reclaimable_styled}");
    let _ = writeln!(
        out,
        "  Shared Links: {}",
        format_bytes(report.totals.shared_hardlink_bytes)
    );
    if report.totals.logical_bytes != report.totals.physical_bytes {
        let _ = writeln!(
            out,
            "  Logical:      {}",
            format_bytes(report.totals.logical_bytes)
        );
    }

    let _ = writeln!(out);
    let cat_rows: Vec<Vec<String>> = report
        .categories
        .iter()
        .map(|c| {
            vec![
                category_label(c.category).to_string(),
                c.item_count.to_string(),
                format_bytes(c.physical_bytes),
                format_bytes(c.reclaimable_now_bytes),
                format_bytes(c.shared_hardlink_bytes),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &["CATEGORY", "ITEMS", "PHYSICAL", "RECLAIMABLE", "SHARED"],
        &cat_rows,
        &[false, true, true, true, true],
        palette,
    ));

    let _ = writeln!(out);
    if report.items.is_empty() {
        let _ = writeln!(out, "No cleanup candidates discovered.");
    } else {
        let item_rows: Vec<Vec<String>> = report
            .items
            .iter()
            .map(|item| {
                let shared = if item.size.shared_hardlink_bytes > 0 {
                    format_bytes(item.size.shared_hardlink_bytes)
                } else {
                    "-".to_string()
                };
                vec![
                    palette.risk_tier(item.risk_tier),
                    palette.safety_status(item.safety.status),
                    format_bytes(item.size.reclaimable_now_bytes),
                    shared,
                    strategy_label(&item.strategy),
                    middle_truncate(&item.display_path, 56),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &[
                "TIER",
                "SAFETY",
                "RECLAIMABLE",
                "SHARED",
                "STRATEGY",
                "PATH",
            ],
            &item_rows,
            &[false, false, true, true, false, false],
            palette,
        ));

        let blocked_or_warned: Vec<_> = report
            .items
            .iter()
            .filter(|i| !i.safety.reasons.is_empty())
            .collect();
        if !blocked_or_warned.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{}",
                palette.bold(&format!("Safety Notes ({}):", blocked_or_warned.len()))
            );
            for item in blocked_or_warned {
                let badge = palette.safety_status(item.safety.status);
                let path = middle_truncate(&item.display_path, 48);
                for reason in &item.safety.reasons {
                    let _ = writeln!(
                        out,
                        "  [{badge}] {path} — [{}] {}",
                        reason.code, reason.message
                    );
                }
            }
        }
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", palette.yellow("Warnings:"));
        for warning in &report.warnings {
            let _ = writeln!(out, "  - {warning}");
        }
    }

    if !report.skipped_permissions.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Skipped {} path(s) due to OS permissions (run `agent-sweep doctor` for details).",
            report.skipped_permissions.len()
        );
    }

    out
}

/// Renders a clear dry-run preview table for a `PlanManifest`.
pub fn render_dry_run_preview(plan: &PlanManifest, palette: Palette) -> String {
    let mut out = String::new();
    let mode_desc = match plan.mode {
        DeleteMode::Trash => palette.green("Trash (reversible)"),
        DeleteMode::Permanent => palette.bold_red("PERMANENT (irreversible)"),
    };

    let _ = writeln!(
        out,
        "{}",
        palette.header("AgentSweep Dry-Run Preview (NO files modified)")
    );
    let _ = writeln!(out, "  Plan ID:       {}", plan.plan_id);
    let _ = writeln!(out, "  Created At:    {}", plan.created_at);
    let _ = writeln!(out, "  Delete Mode:   {mode_desc}");
    let _ = writeln!(out, "  Items:         {}", plan.items.len());
    let _ = writeln!(
        out,
        "  Reclaimable:   {}",
        palette.bold(&format_bytes(plan.total_reclaimable_bytes))
    );
    let _ = writeln!(
        out,
        "  Shared Links:  {}",
        format_bytes(plan.total_shared_bytes)
    );
    let _ = writeln!(
        out,
        "  Safety Counts: {} blocked, {} warning(s)",
        plan.blocked_count, plan.warning_count
    );

    let _ = writeln!(out);
    if plan.items.is_empty() {
        let _ = writeln!(out, "Plan contains 0 items.");
    } else {
        let rows: Vec<Vec<String>> = plan
            .items
            .iter()
            .map(|item| {
                let shared = if item.size.shared_hardlink_bytes > 0 {
                    format_bytes(item.size.shared_hardlink_bytes)
                } else {
                    "-".to_string()
                };
                let path_str = dunce::simplified(&item.canonical_path)
                    .to_string_lossy()
                    .into_owned();
                vec![
                    palette.risk_tier(item.risk_tier),
                    palette.safety_status(item.safety.status),
                    delete_mode_label(item.mode).to_string(),
                    format_bytes(item.size.reclaimable_now_bytes),
                    shared,
                    strategy_label(&item.strategy),
                    middle_truncate(&path_str, 50),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &[
                "TIER",
                "SAFETY",
                "MODE",
                "RECLAIMABLE",
                "SHARED",
                "STRATEGY",
                "PATH",
            ],
            &rows,
            &[false, false, false, true, true, false, false],
            palette,
        ));
    }

    let delegated_cmds: Vec<&str> = plan
        .items
        .iter()
        .filter(|item| !item.safety.is_blocked())
        .filter_map(|item| match &item.strategy {
            CleanStrategy::DelegateCli { preview_cmd, .. } => Some(preview_cmd.as_str()),
            _ => None,
        })
        .collect();
    if !delegated_cmds.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            palette.bold(&format!(
                "Delegated CLI Commands ({}):",
                delegated_cmds.len()
            ))
        );
        for cmd in delegated_cmds {
            let _ = writeln!(out, "  $ {cmd}");
        }
    }

    let flagged: Vec<_> = plan
        .items
        .iter()
        .filter(|i| !i.safety.reasons.is_empty())
        .collect();
    if !flagged.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", palette.bold("Blocked / Warning Details:"));
        for item in flagged {
            let badge = palette.safety_status(item.safety.status);
            let path = middle_truncate(
                &dunce::simplified(&item.canonical_path).to_string_lossy(),
                48,
            );
            for reason in &item.safety.reasons {
                let _ = writeln!(
                    out,
                    "  [{badge}] {path} — [{}] {}",
                    reason.code, reason.message
                );
            }
        }
    }

    let _ = writeln!(out);
    match plan.mode {
        DeleteMode::Trash => {
            let _ = writeln!(
                out,
                "Dry-run only. Re-run with `--yes` to execute this plan (moves eligible items to Trash)."
            );
        }
        DeleteMode::Permanent => {
            let _ = writeln!(
                out,
                "Dry-run only. Permanent mode is irreversible; re-run with `--yes --permanent --i-understand-permanent` to execute."
            );
        }
    }

    out
}

/// Renders an `ExecutionReport` after `agent-sweep clean --yes`.
pub fn render_execution_report(report: &ExecutionReport, palette: Palette) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", palette.header("AgentSweep Clean Summary"));
    let _ = writeln!(out, "  Run ID:       {}", report.run_id);
    let _ = writeln!(out, "  Plan ID:      {}", report.plan_id);
    let _ = writeln!(out, "  Completed At: {}", report.completed_at);
    let freed_str = format_bytes(report.freed_bytes);
    let freed_styled = if report.freed_bytes > 0 {
        palette.bold_green(&freed_str)
    } else {
        palette.bold(&freed_str)
    };
    let _ = writeln!(out, "  Freed Space:  {freed_styled}");
    let _ = writeln!(
        out,
        "  Outcomes:     {} succeeded, {} skipped, {} failed",
        report.succeeded_count, report.skipped_count, report.failed_count
    );

    if !report.results.is_empty() {
        let _ = writeln!(out);
        let rows: Vec<Vec<String>> = report
            .results
            .iter()
            .map(|r| {
                let note = r
                    .error
                    .as_deref()
                    .or(r.cli_output.as_deref())
                    .map(|s| middle_truncate(s.lines().next().unwrap_or(s), 44))
                    .unwrap_or_else(|| "-".to_string());
                vec![
                    palette.execution_status(r.status),
                    format_bytes(r.freed_bytes),
                    middle_truncate(&r.path, 52),
                    note,
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["STATUS", "FREED", "PATH", "NOTE"],
            &rows,
            &[false, true, false, false],
            palette,
        ));
    }

    let trashed_any = report
        .results
        .iter()
        .any(|r| r.status == ExecutionItemStatus::Trashed);
    if trashed_any {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "To restore trashed items from this run: agent-sweep undo {}",
            report.run_id
        );
    }

    out
}

/// Renders a bounded read-only `ItemChildrenReport` with proportional ASCII bars, file counts,
/// and an explicit `Other N items` overflow/truncation breakdown.
pub fn render_inspect_report(path: &Path, report: &ItemChildrenReport, palette: Palette) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", palette.header("AgentSweep Path Inspector"));
    let _ = writeln!(out, "  Path:        {}", dunce::simplified(path).display());
    let _ = writeln!(
        out,
        "  Total Size:  {}",
        palette.bold(&format_bytes(report.total_physical_bytes))
    );
    let _ = writeln!(
        out,
        "  Children:    {}{}",
        report.total_children_count,
        if report.truncated {
            "  (truncated)"
        } else {
            ""
        }
    );

    let _ = writeln!(out);
    if report.children.is_empty() && report.other_count == 0 {
        let _ = writeln!(out, "No measurable children found.");
        return out;
    }

    let mut rows: Vec<Vec<String>> = report
        .children
        .iter()
        .map(|child| {
            let kind = if child.is_dir {
                palette.cyan("DIR")
            } else {
                palette.dim("FILE")
            };
            vec![
                kind,
                middle_truncate(&child.name, 42),
                format_bytes(child.physical_bytes),
                format_share(child.physical_bytes, report.total_physical_bytes),
                palette.ascii_bar(
                    child.physical_bytes,
                    report.total_physical_bytes,
                    INSPECT_BAR_WIDTH,
                ),
                child.file_count.to_string(),
            ]
        })
        .collect();

    if report.other_count > 0 {
        let noun = if report.other_count == 1 {
            "item"
        } else {
            "items"
        };
        let other_label = format!("Other {} {noun}", report.other_count);
        let other_size = if report.other_bytes > 0 {
            format_bytes(report.other_bytes)
        } else {
            "-".to_string()
        };
        let other_share = if report.other_bytes > 0 {
            format_share(report.other_bytes, report.total_physical_bytes)
        } else {
            "-".to_string()
        };
        rows.push(vec![
            palette.dim("..."),
            palette.dim(&other_label),
            other_size,
            other_share,
            palette.ascii_bar(
                report.other_bytes,
                report.total_physical_bytes,
                INSPECT_BAR_WIDTH,
            ),
            "-".to_string(),
        ]);
    }

    out.push_str(&render_table(
        &["TYPE", "NAME", "SIZE", "SHARE", "BAR", "FILES"],
        &rows,
        &[false, false, true, true, false, true],
        palette,
    ));

    if report.truncated {
        let _ = writeln!(out);
        if report.other_count > 0 {
            let noun = if report.other_count == 1 {
                "item"
            } else {
                "items"
            };
            let _ = writeln!(
                out,
                "{}",
                palette.dim(&format!(
                    "Showing top {} of {} entries (Other {} {noun}; pass --limit up to 50 to show more).",
                    report.children.len(),
                    report.total_children_count,
                    report.other_count
                ))
            );
        } else {
            let _ = writeln!(
                out,
                "{}",
                palette.dim(
                    "Note: Inspection reached read-only traversal bounds (depth/entry/time limit); nested subdirectories may be partial."
                )
            );
        }
    }

    out
}

/// Renders cumulative lifetime `SavingsStats` with proportional ASCII bars across all 4
/// categories and recent daily cleanup trends.
pub fn render_savings_stats(stats: &SavingsStats, palette: Palette) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", palette.header("AgentSweep Cumulative Savings"));
    let total_str = format_bytes(stats.total_freed_bytes);
    let total_styled = if stats.total_freed_bytes > 0 {
        palette.bold_green(&total_str)
    } else {
        palette.bold(&total_str)
    };
    let _ = writeln!(out, "  Total Freed:    {total_styled}");
    let _ = writeln!(
        out,
        "  Total Runs:     {}",
        palette.bold(&stats.total_runs.to_string())
    );
    let _ = writeln!(
        out,
        "  Items Cleaned:  {}",
        palette.bold(&stats.total_items_cleaned.to_string())
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "{}", palette.bold("By Category:"));
    let cat_rows: Vec<Vec<String>> = Category::all()
        .into_iter()
        .map(|cat| {
            let bytes = stats.by_category.get(&cat).copied().unwrap_or(0);
            vec![
                category_label(cat).to_string(),
                format_bytes(bytes),
                format_share(bytes, stats.total_freed_bytes),
                palette.ascii_bar(bytes, stats.total_freed_bytes, STATS_BAR_WIDTH),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &["CATEGORY", "FREED", "SHARE", "BAR"],
        &cat_rows,
        &[false, true, true, false],
        palette,
    ));

    let _ = writeln!(out);
    if stats.daily_series.is_empty() {
        let _ = writeln!(out, "{}", palette.bold("Recent Daily Trend:"));
        let _ = writeln!(out, "  (no cleanup runs recorded yet)");
    } else {
        let total_days = stats.daily_series.len();
        let start = total_days.saturating_sub(MAX_DAILY_TREND_DAYS);
        let recent = &stats.daily_series[start..];
        if total_days > MAX_DAILY_TREND_DAYS {
            let _ = writeln!(
                out,
                "{}",
                palette.bold(&format!(
                    "Recent Daily Trend (last {} of {} days):",
                    recent.len(),
                    total_days
                ))
            );
        } else {
            let _ = writeln!(out, "{}", palette.bold("Recent Daily Trend:"));
        }

        let max_day_bytes = recent.iter().map(|d| d.freed_bytes).max().unwrap_or(0);
        let day_rows: Vec<Vec<String>> = recent
            .iter()
            .map(|point| {
                vec![
                    point.date.clone(),
                    point.run_count.to_string(),
                    format_bytes(point.freed_bytes),
                    palette.ascii_bar(point.freed_bytes, max_day_bytes, STATS_BAR_WIDTH),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["DATE", "RUNS", "FREED", "TREND"],
            &day_rows,
            &[false, true, true, false],
            palette,
        ));
    }

    out
}

/// Renders the configured whitelist paths and glob patterns.
pub fn render_whitelist(paths: &[PathBuf], globs: &[String], palette: Palette) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        palette.bold(&format!("Whitelisted Paths ({}):", paths.len()))
    );
    if paths.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for p in paths {
            let _ = writeln!(out, "  - {}", dunce::simplified(p).display());
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        palette.bold(&format!("Whitelisted Globs ({}):", globs.len()))
    );
    if globs.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for g in globs {
            let _ = writeln!(out, "  - {g}");
        }
    }
    out
}

/// Renders audit journal history entries most-recent-first.
pub fn render_history(entries: &[AuditEntry], palette: Palette) -> String {
    if entries.is_empty() {
        return "No audit history recorded yet.\n".to_string();
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        palette.header(&format!(
            "AgentSweep Audit History ({} entries)",
            entries.len()
        ))
    );
    let _ = writeln!(out);

    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                middle_truncate(&e.timestamp, 24),
                e.run_id.clone(),
                e.action.clone(),
                palette.history_status(&e.status),
                format_bytes(e.freed_bytes),
                middle_truncate(&e.path, 46),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &["TIMESTAMP", "RUN ID", "ACTION", "STATUS", "FREED", "PATH"],
        &rows,
        &[false, false, false, false, true, false],
        palette,
    ));

    let with_errors: Vec<_> = entries.iter().filter(|e| e.error.is_some()).collect();
    if !with_errors.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", palette.red("Errors:"));
        for entry in with_errors {
            if let Some(ref err) = entry.error {
                let _ = writeln!(
                    out,
                    "  - [{}] {}: {err}",
                    entry.run_id,
                    middle_truncate(&entry.path, 44)
                );
            }
        }
    }

    out
}

/// Renders the outcome of `agent-sweep undo <run-id>`.
pub fn render_undo_report(run_id: &str, report: &UndoReport, palette: Palette) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", palette.header("AgentSweep Undo Report"));
    let _ = writeln!(out, "  Run ID:   {run_id}");
    let _ = writeln!(out, "  Restored: {}", report.restored_count);
    let _ = writeln!(out, "  Failed:   {}", report.failed_count);
    if !report.messages.is_empty() {
        let _ = writeln!(out);
        for msg in &report.messages {
            let _ = writeln!(out, "  - {msg}");
        }
    }
    out
}

/// Renders the `DoctorReport` diagnostics cleanly.
pub fn render_doctor_report(report: &DoctorReport, palette: Palette) -> String {
    let mut out = String::new();
    let fda_label = match report.has_full_disk_access {
        Some(true) => palette.green("Granted"),
        Some(false) => palette.yellow("Not Granted"),
        None => "N/A".to_string(),
    };

    let _ = writeln!(out, "{}", palette.header("AgentSweep System Doctor"));
    let _ = writeln!(out, "  Platform:          {} ({})", report.os, report.arch);
    let _ = writeln!(out, "  Full Disk Access:  {fda_label}");

    let _ = writeln!(out);
    let _ = writeln!(out, "{}", palette.bold("External CLI Tools:"));
    let tool_rows: Vec<Vec<String>> = report
        .available_tools
        .iter()
        .map(|tool| {
            vec![
                tool.name.clone(),
                palette.doctor_tool_status(tool.available),
                tool.version
                    .as_deref()
                    .map(|v| middle_truncate(v, 54))
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &["TOOL", "STATUS", "VERSION"],
        &tool_rows,
        &[false, false, false],
        palette,
    ));

    let _ = writeln!(out);
    let _ = writeln!(out, "{}", palette.bold("Disk Volumes:"));
    if report.disk_volumes.is_empty() {
        let _ = writeln!(out, "  (none detected)");
    } else {
        let vol_rows: Vec<Vec<String>> = report
            .disk_volumes
            .iter()
            .map(|v| {
                let used = v.total_bytes.saturating_sub(v.available_bytes);
                let pct = if v.total_bytes > 0 {
                    format!("{:.0}%", (used as f64 / v.total_bytes as f64) * 100.0)
                } else {
                    "-".to_string()
                };
                vec![
                    middle_truncate(&v.name, 22),
                    middle_truncate(&v.mount_point, 28),
                    format_bytes(v.available_bytes),
                    format_bytes(v.total_bytes),
                    pct,
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["VOLUME", "MOUNT", "AVAILABLE", "TOTAL", "USED"],
            &vol_rows,
            &[false, false, true, true, true],
            palette,
        ));
    }

    if !report.notices.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            palette.bold(&format!("Notices ({}):", report.notices.len()))
        );
        for notice in &report.notices {
            let sev = palette.doctor_severity(&notice.severity);
            let _ = writeln!(out, "  [{sev}] {} ({})", notice.title, notice.code);
            let _ = writeln!(out, "         {}", notice.detail);
        }
    }

    out
}

/// Renders a clean, dynamically-sized monospaced table with 2-space column gutters and
/// ANSI-escape-stripped visible column width calculation.
fn render_table(
    headers: &[&str],
    rows: &[Vec<String>],
    right_align: &[bool],
    palette: Palette,
) -> String {
    let col_count = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| visible_width(h)).collect();

    for row in rows {
        for (idx, cell) in row.iter().enumerate().take(col_count) {
            let len = visible_width(cell);
            if len > widths[idx] {
                widths[idx] = len;
            }
        }
    }

    let mut out = String::new();
    let styled_headers: Vec<String> = headers.iter().map(|h| palette.bold(h)).collect();
    let header_refs: Vec<&str> = styled_headers.iter().map(String::as_str).collect();
    append_table_row(&mut out, &header_refs, &widths, right_align);

    let mut sep_line = String::new();
    for (idx, &w) in widths.iter().enumerate() {
        if idx > 0 {
            sep_line.push_str("  ");
        }
        for _ in 0..w {
            sep_line.push('-');
        }
    }
    out.push_str(&palette.dim(&sep_line));
    out.push('\n');

    for row in rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        append_table_row(&mut out, &cells, &widths, right_align);
    }

    out
}

fn append_table_row(out: &mut String, cells: &[&str], widths: &[usize], right_align: &[bool]) {
    let last_idx = widths.len().saturating_sub(1);
    for (idx, &width) in widths.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        let cell = cells.get(idx).copied().unwrap_or("");
        let cell_len = visible_width(cell);
        let pad = width.saturating_sub(cell_len);
        let align_right = right_align.get(idx).copied().unwrap_or(false);

        if align_right {
            for _ in 0..pad {
                out.push(' ');
            }
            out.push_str(cell);
        } else {
            out.push_str(cell);
            if idx < last_idx {
                for _ in 0..pad {
                    out.push(' ');
                }
            }
        }
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use cleaner_core::{
        CategorySummary, ChildEntryInfo, DailySavingsPoint, SafetyDecision, SafetyReason, ScanItem,
        SizeBreakdown,
    };

    use super::*;

    #[test]
    fn format_bytes_covers_all_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(128 * 1024), "128 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
        assert_eq!(format_bytes(15 * 1024 * 1024 * 1024), "15.0 GB");
    }

    #[test]
    fn middle_truncate_preserves_utf8_boundaries_and_ends() {
        let short = "~/Projects/demo/node_modules";
        assert_eq!(middle_truncate(short, 40), short);

        let long = "/Users/dev/Projects/super-long-workspace-name/services/web-app/node_modules";
        let truncated = middle_truncate(long, 36);
        assert_eq!(truncated.chars().count(), 36);
        assert!(truncated.contains("..."));
        assert!(truncated.starts_with("/Users/dev"));
        assert!(truncated.ends_with("node_modules"));

        let unicode = "/Users/开发者/工作区/非常长的项目目录名称/node_modules";
        let truncated_u = middle_truncate(unicode, 24);
        assert_eq!(truncated_u.chars().count(), 24);
        assert!(truncated_u.ends_with("node_modules"));
    }

    #[test]
    fn color_resolution_honors_flags_env_vars_and_tty() {
        // Explicit flags win over env and TTY.
        assert!(!resolve_color_enabled(
            ColorMode::Always,
            true,
            None,
            Some("1"),
            true
        ));
        assert!(!resolve_color_enabled(
            ColorMode::Never,
            false,
            None,
            Some("1"),
            true
        ));
        assert!(resolve_color_enabled(
            ColorMode::Always,
            false,
            Some("1"),
            None,
            false
        ));

        // Auto mode: NO_COLOR (non-empty) disables even on TTY or with CLICOLOR_FORCE.
        assert!(!resolve_color_enabled(
            ColorMode::Auto,
            false,
            Some("1"),
            Some("1"),
            true
        ));
        // Empty NO_COLOR does NOT disable color per no-color.org spec.
        assert!(resolve_color_enabled(
            ColorMode::Auto,
            false,
            Some(""),
            None,
            true
        ));

        // Auto mode: CLICOLOR_FORCE (non-empty and != "0") enables even when not a TTY.
        assert!(resolve_color_enabled(
            ColorMode::Auto,
            false,
            None,
            Some("1"),
            false
        ));
        assert!(!resolve_color_enabled(
            ColorMode::Auto,
            false,
            None,
            Some("0"),
            false
        ));

        // Auto mode fallback to TTY detection.
        assert!(resolve_color_enabled(
            ColorMode::Auto,
            false,
            None,
            None,
            true
        ));
        assert!(!resolve_color_enabled(
            ColorMode::Auto,
            false,
            None,
            None,
            false
        ));
    }

    #[test]
    fn visible_width_and_table_alignment_ignore_ansi_escape_sequences() {
        let colored = Palette::colored();
        let plain = Palette::plain();

        let t1 = colored.risk_tier(RiskTier::SafeRebuildable);
        let t2 = colored.risk_tier(RiskTier::CautionHistory);
        let t3 = colored.risk_tier(RiskTier::HighRiskExternal);
        assert!(t1.contains("\x1b[32m"));
        assert!(t2.contains("\x1b[33m"));
        assert!(t3.contains("\x1b[31m"));
        assert_eq!(visible_width(&t1), 4);
        assert_eq!(visible_width(&t2), 4);
        assert_eq!(visible_width(&t3), 4);
        assert_eq!(strip_ansi(&t1), "[T1]");

        let allow = colored.safety_status(SafetyStatus::Allow);
        let warn = colored.safety_status(SafetyStatus::Warn);
        let block = colored.safety_status(SafetyStatus::Block);
        assert!(allow.contains("\x1b[32m"));
        assert!(warn.contains("\x1b[33m"));
        assert!(block.contains("\x1b[31m"));
        assert_eq!(visible_width(&allow), 5);
        assert_eq!(visible_width(&warn), 4);
        assert_eq!(visible_width(&block), 5);

        let bar = colored.ascii_bar(3, 5, 10);
        assert_eq!(visible_width(&bar), 10);
        assert_eq!(strip_ansi(&bar), "██████░░░░");

        // Table rendered with ANSI color MUST match plain table byte-for-byte after stripping ANSI.
        let headers = &["TIER", "SAFETY", "SIZE", "BAR", "PATH"];
        let align = &[false, false, true, false, false];
        let rows_colored = vec![
            vec![
                t1,
                allow,
                "128 MB".to_string(),
                colored.ascii_bar(128, 256, 10),
                "~/a".to_string(),
            ],
            vec![
                t3,
                block,
                "2.00 GB".to_string(),
                colored.ascii_bar(256, 256, 10),
                "~/b".to_string(),
            ],
        ];
        let rows_plain = vec![
            vec![
                plain.risk_tier(RiskTier::SafeRebuildable),
                plain.safety_status(SafetyStatus::Allow),
                "128 MB".to_string(),
                plain.ascii_bar(128, 256, 10),
                "~/a".to_string(),
            ],
            vec![
                plain.risk_tier(RiskTier::HighRiskExternal),
                plain.safety_status(SafetyStatus::Block),
                "2.00 GB".to_string(),
                plain.ascii_bar(256, 256, 10),
                "~/b".to_string(),
            ],
        ];
        let table_colored = render_table(headers, &rows_colored, align, colored);
        let table_plain = render_table(headers, &rows_plain, align, plain);
        assert!(table_colored.contains("\x1b["));
        assert!(!table_plain.contains("\x1b["));
        assert_eq!(strip_ansi(&table_colored), table_plain);
    }

    #[test]
    fn badges_and_scan_table_include_reclaimable_and_shared_breakdown() {
        assert_eq!(risk_tier_badge(RiskTier::SafeRebuildable), "[T1]");
        assert_eq!(risk_tier_badge(RiskTier::CautionHistory), "[T2]");
        assert_eq!(risk_tier_badge(RiskTier::HighRiskExternal), "[T3]");
        assert_eq!(safety_badge(SafetyStatus::Allow), "ALLOW");
        assert_eq!(safety_badge(SafetyStatus::Warn), "WARN");
        assert_eq!(safety_badge(SafetyStatus::Block), "BLOCK");

        let report = ScanReport {
            scan_id: "scan-1".to_string(),
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:00:01Z".to_string(),
            duration_ms: 420,
            totals: SizeBreakdown {
                physical_bytes: 3 * 1024 * 1024,
                logical_bytes: 3 * 1024 * 1024,
                reclaimable_now_bytes: 2 * 1024 * 1024,
                shared_hardlink_bytes: 1024 * 1024,
                cow_estimated: false,
                file_count: 10,
            },
            categories: vec![CategorySummary {
                category: Category::ProjectBuilds,
                item_count: 1,
                physical_bytes: 3 * 1024 * 1024,
                reclaimable_now_bytes: 2 * 1024 * 1024,
                shared_hardlink_bytes: 1024 * 1024,
            }],
            items: vec![ScanItem {
                id: "item-1".to_string(),
                rule_id: "build.js.node_modules".to_string(),
                name: "demo/node_modules".to_string(),
                category: Category::ProjectBuilds,
                risk_tier: RiskTier::SafeRebuildable,
                path: PathBuf::from("/tmp/demo/node_modules"),
                display_path: "~/Projects/demo/node_modules".to_string(),
                project_root: Some(PathBuf::from("/tmp/demo")),
                tags: vec!["js".to_string()],
                active_process_names: Vec::new(),
                size: SizeBreakdown {
                    physical_bytes: 3 * 1024 * 1024,
                    logical_bytes: 3 * 1024 * 1024,
                    reclaimable_now_bytes: 2 * 1024 * 1024,
                    shared_hardlink_bytes: 1024 * 1024,
                    cow_estimated: false,
                    file_count: 10,
                },
                last_modified_ms: 1_700_000_000_000,
                strategy: CleanStrategy::Trash,
                safety: SafetyDecision::warn(vec![SafetyReason::new(
                    "test_warn",
                    "example warning",
                )]),
                selected_by_default: false,
            }],
            skipped_permissions: vec![],
            warnings: vec![],
        };

        let rendered_plain =
            render_scan_report(&report, Some(PresetId::SafeQuick), Palette::plain());
        let rendered_colored =
            render_scan_report(&report, Some(PresetId::SafeQuick), Palette::colored());

        assert!(rendered_plain.contains("Preset:       safe-quick"));
        assert!(rendered_plain.contains("[T1]"));
        assert!(rendered_plain.contains("WARN"));
        assert!(rendered_plain.contains("2.0 MB"));
        assert!(rendered_plain.contains("1.0 MB"));
        assert!(rendered_plain.contains("Shared Links: 1.0 MB"));
        assert!(rendered_plain.contains("[test_warn] example warning"));
        assert_eq!(strip_ansi(&rendered_colored), rendered_plain);
    }

    #[test]
    fn dry_run_preview_renders_delegated_cli_shared_bytes_and_safety_counts() {
        use cleaner_core::PlanItem;

        let plan = PlanManifest {
            plan_id: "plan-42".to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            app_version: "0.1.0".to_string(),
            config_hash: "abc".to_string(),
            plan_sha256: "def".to_string(),
            mode: DeleteMode::Trash,
            items: vec![
                PlanItem {
                    item_id: "i1".to_string(),
                    canonical_path: PathBuf::from("/virtual/docker/buildkit"),
                    rule_id: "docker.buildkit".to_string(),
                    name: "Docker BuildKit Cache".to_string(),
                    category: Category::ModelsDocker,
                    risk_tier: RiskTier::SafeRebuildable,
                    project_root: None,
                    active_process_names: Vec::new(),
                    mode: DeleteMode::Trash,
                    strategy: CleanStrategy::DelegateCli {
                        program: "docker".to_string(),
                        args: vec!["builder".to_string(), "prune".to_string(), "-f".to_string()],
                        preview_cmd: "docker builder prune -f".to_string(),
                    },
                    size: SizeBreakdown {
                        physical_bytes: 512 * 1024 * 1024,
                        logical_bytes: 512 * 1024 * 1024,
                        reclaimable_now_bytes: 512 * 1024 * 1024,
                        shared_hardlink_bytes: 64 * 1024 * 1024,
                        cow_estimated: false,
                        file_count: 1,
                    },
                    expected_file_id: None,
                    expected_mtime_ms: 0,
                    safety: SafetyDecision::warn(vec![SafetyReason::new("demo_warn", "heads up")]),
                },
                PlanItem {
                    item_id: "i2".to_string(),
                    canonical_path: PathBuf::from("/tmp/blocked/node_modules"),
                    rule_id: "build.js.node_modules".to_string(),
                    name: "blocked/node_modules".to_string(),
                    category: Category::ProjectBuilds,
                    risk_tier: RiskTier::SafeRebuildable,
                    project_root: None,
                    active_process_names: Vec::new(),
                    mode: DeleteMode::Trash,
                    strategy: CleanStrategy::Trash,
                    size: SizeBreakdown::default(),
                    expected_file_id: None,
                    expected_mtime_ms: 0,
                    safety: SafetyDecision::block(vec![SafetyReason::new(
                        "active_project",
                        "modified recently",
                    )]),
                },
            ],
            total_reclaimable_bytes: 512 * 1024 * 1024,
            total_shared_bytes: 64 * 1024 * 1024,
            blocked_count: 1,
            warning_count: 1,
        };

        let preview = render_dry_run_preview(&plan, Palette::plain());
        let preview_colored = render_dry_run_preview(&plan, Palette::colored());
        assert!(preview.contains("Items:         2"));
        assert!(preview.contains("Reclaimable:   512 MB"));
        assert!(preview.contains("Shared Links:  64.0 MB"));
        assert!(preview.contains("1 blocked, 1 warning(s)"));
        assert!(preview.contains("Trash (reversible)"));
        assert!(preview.contains("$ docker builder prune -f"));
        assert!(preview.contains("[BLOCK]"));
        assert!(preview.contains("[active_project]"));
        assert_eq!(strip_ansi(&preview_colored), preview);
    }

    #[test]
    fn inspect_and_savings_stats_render_bars_and_preserve_alignment_with_ansi() {
        let inspect = ItemChildrenReport {
            total_physical_bytes: 10 * 1024 * 1024,
            total_children_count: 5,
            truncated: true,
            other_bytes: 2 * 1024 * 1024,
            other_count: 3,
            children: vec![
                ChildEntryInfo {
                    name: "target".to_string(),
                    path: PathBuf::from("/tmp/ws/target"),
                    is_dir: true,
                    physical_bytes: 6 * 1024 * 1024,
                    file_count: 420,
                },
                ChildEntryInfo {
                    name: "bundle.js".to_string(),
                    path: PathBuf::from("/tmp/ws/bundle.js"),
                    is_dir: false,
                    physical_bytes: 2 * 1024 * 1024,
                    file_count: 1,
                },
            ],
        };
        let inspect_plain = render_inspect_report(Path::new("/tmp/ws"), &inspect, Palette::plain());
        let inspect_colored =
            render_inspect_report(Path::new("/tmp/ws"), &inspect, Palette::colored());
        assert!(inspect_plain.contains("AgentSweep Path Inspector"));
        assert!(inspect_plain.contains("target"));
        assert!(inspect_plain.contains("420"));
        assert!(inspect_plain.contains("Other 3 items"));
        assert!(inspect_plain.contains('█'));
        assert!(inspect_plain.contains('░'));
        assert_eq!(strip_ansi(&inspect_colored), inspect_plain);

        let mut stats = SavingsStats::empty_with_categories();
        stats.total_freed_bytes = 10 * 1024 * 1024;
        stats.total_runs = 3;
        stats.total_items_cleaned = 7;
        stats
            .by_category
            .insert(Category::ProjectBuilds, 7 * 1024 * 1024);
        stats
            .by_category
            .insert(Category::AgentData, 3 * 1024 * 1024);
        stats.daily_series = vec![
            DailySavingsPoint {
                date: "2026-05-01".to_string(),
                freed_bytes: 4 * 1024 * 1024,
                run_count: 1,
            },
            DailySavingsPoint {
                date: "2026-05-02".to_string(),
                freed_bytes: 6 * 1024 * 1024,
                run_count: 2,
            },
        ];

        let stats_plain = render_savings_stats(&stats, Palette::plain());
        let stats_colored = render_savings_stats(&stats, Palette::colored());
        assert!(stats_plain.contains("AgentSweep Cumulative Savings"));
        assert!(stats_plain.contains("Total Freed:    10.0 MB"));
        assert!(stats_plain.contains("Total Runs:     3"));
        assert!(stats_plain.contains("Items Cleaned:  7"));
        assert!(stats_plain.contains("Project Builds"));
        assert!(stats_plain.contains("Agent Data"));
        assert!(stats_plain.contains("Tool Caches"));
        assert!(stats_plain.contains("Models & Docker"));
        assert!(stats_plain.contains("2026-05-01"));
        assert!(stats_plain.contains("2026-05-02"));
        assert!(stats_plain.contains('█'));
        assert_eq!(strip_ansi(&stats_colored), stats_plain);
    }
}
