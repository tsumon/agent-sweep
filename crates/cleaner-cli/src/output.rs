//! Human-readable tabular formatters and exact JSON serializers for the AgentSweep CLI.

use std::fmt::Write as _;
use std::path::PathBuf;

use cleaner_core::{
    AuditEntry, Category, CleanStrategy, DeleteMode, DoctorReport, ExecutionItemStatus,
    ExecutionReport, PlanManifest, RiskTier, SafetyStatus, ScanReport, UndoReport,
};
use serde::Serialize;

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
pub fn render_scan_report(report: &ScanReport) -> String {
    let mut out = String::new();

    let _ = writeln!(out, "AgentSweep Scan Report");
    let _ = writeln!(
        out,
        "  Scan ID:      {}  ({})",
        report.scan_id,
        format_duration(report.duration_ms)
    );
    let _ = writeln!(
        out,
        "  Physical:     {}{}",
        format_bytes(report.totals.physical_bytes),
        if report.totals.cow_estimated {
            "  (includes APFS/CoW estimate)"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "  Reclaimable:  {}",
        format_bytes(report.totals.reclaimable_now_bytes)
    );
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
                    risk_tier_badge(item.risk_tier).to_string(),
                    safety_badge(item.safety.status).to_string(),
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
        ));

        let blocked_or_warned: Vec<_> = report
            .items
            .iter()
            .filter(|i| !i.safety.reasons.is_empty())
            .collect();
        if !blocked_or_warned.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "Safety Notes ({}):", blocked_or_warned.len());
            for item in blocked_or_warned {
                let badge = safety_badge(item.safety.status);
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
        let _ = writeln!(out, "Warnings:");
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
pub fn render_dry_run_preview(plan: &PlanManifest) -> String {
    let mut out = String::new();
    let mode_desc = match plan.mode {
        DeleteMode::Trash => "Trash (reversible)",
        DeleteMode::Permanent => "PERMANENT (irreversible)",
    };

    let _ = writeln!(out, "AgentSweep Dry-Run Preview (NO files modified)");
    let _ = writeln!(out, "  Plan ID:       {}", plan.plan_id);
    let _ = writeln!(out, "  Created At:    {}", plan.created_at);
    let _ = writeln!(out, "  Delete Mode:   {mode_desc}");
    let _ = writeln!(out, "  Items:         {}", plan.items.len());
    let _ = writeln!(
        out,
        "  Reclaimable:   {}",
        format_bytes(plan.total_reclaimable_bytes)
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
                    risk_tier_badge(item.risk_tier).to_string(),
                    safety_badge(item.safety.status).to_string(),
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
        let _ = writeln!(out, "Delegated CLI Commands ({}):", delegated_cmds.len());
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
        let _ = writeln!(out, "Blocked / Warning Details:");
        for item in flagged {
            let badge = safety_badge(item.safety.status);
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
pub fn render_execution_report(report: &ExecutionReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "AgentSweep Clean Summary");
    let _ = writeln!(out, "  Run ID:       {}", report.run_id);
    let _ = writeln!(out, "  Plan ID:      {}", report.plan_id);
    let _ = writeln!(out, "  Completed At: {}", report.completed_at);
    let _ = writeln!(out, "  Freed Space:  {}", format_bytes(report.freed_bytes));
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
                    execution_status_label(r.status).to_string(),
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

/// Renders the configured whitelist paths and glob patterns.
pub fn render_whitelist(paths: &[PathBuf], globs: &[String]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Whitelisted Paths ({}):", paths.len());
    if paths.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for p in paths {
            let _ = writeln!(out, "  - {}", dunce::simplified(p).display());
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Whitelisted Globs ({}):", globs.len());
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
pub fn render_history(entries: &[AuditEntry]) -> String {
    if entries.is_empty() {
        return "No audit history recorded yet.\n".to_string();
    }

    let mut out = String::new();
    let _ = writeln!(out, "AgentSweep Audit History ({} entries)", entries.len());
    let _ = writeln!(out);

    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                middle_truncate(&e.timestamp, 24),
                e.run_id.clone(),
                e.action.clone(),
                e.status.to_ascii_uppercase(),
                format_bytes(e.freed_bytes),
                middle_truncate(&e.path, 46),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &["TIMESTAMP", "RUN ID", "ACTION", "STATUS", "FREED", "PATH"],
        &rows,
        &[false, false, false, false, true, false],
    ));

    let with_errors: Vec<_> = entries.iter().filter(|e| e.error.is_some()).collect();
    if !with_errors.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Errors:");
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
pub fn render_undo_report(run_id: &str, report: &UndoReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "AgentSweep Undo Report");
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
pub fn render_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    let fda_label = match report.has_full_disk_access {
        Some(true) => "Granted",
        Some(false) => "Not Granted",
        None => "N/A",
    };

    let _ = writeln!(out, "AgentSweep System Doctor");
    let _ = writeln!(out, "  Platform:          {} ({})", report.os, report.arch);
    let _ = writeln!(out, "  Full Disk Access:  {fda_label}");

    let _ = writeln!(out);
    let _ = writeln!(out, "External CLI Tools:");
    let tool_rows: Vec<Vec<String>> = report
        .available_tools
        .iter()
        .map(|tool| {
            vec![
                tool.name.clone(),
                if tool.available { "OK" } else { "MISSING" }.to_string(),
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
    ));

    let _ = writeln!(out);
    let _ = writeln!(out, "Disk Volumes:");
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
        ));
    }

    if !report.notices.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Notices ({}):", report.notices.len());
        for notice in &report.notices {
            let sev = notice.severity.to_ascii_uppercase();
            let _ = writeln!(out, "  [{sev}] {} ({})", notice.title, notice.code);
            let _ = writeln!(out, "         {}", notice.detail);
        }
    }

    out
}

/// Renders a clean, dynamically-sized monospaced table with 2-space column gutters.
fn render_table(headers: &[&str], rows: &[Vec<String>], right_align: &[bool]) -> String {
    let col_count = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();

    for row in rows {
        for (idx, cell) in row.iter().enumerate().take(col_count) {
            let len = cell.chars().count();
            if len > widths[idx] {
                widths[idx] = len;
            }
        }
    }

    let mut out = String::new();
    append_table_row(&mut out, headers, &widths, right_align);

    for (idx, &w) in widths.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        for _ in 0..w {
            out.push('-');
        }
    }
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
        let cell_len = cell.chars().count();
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
    use cleaner_core::{CategorySummary, SafetyDecision, SafetyReason, ScanItem, SizeBreakdown};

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

        let rendered = render_scan_report(&report);
        assert!(rendered.contains("[T1]"));
        assert!(rendered.contains("WARN"));
        assert!(rendered.contains("2.0 MB"));
        assert!(rendered.contains("1.0 MB"));
        assert!(rendered.contains("Shared Links: 1.0 MB"));
        assert!(rendered.contains("[test_warn] example warning"));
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

        let preview = render_dry_run_preview(&plan);
        assert!(preview.contains("Items:         2"));
        assert!(preview.contains("Reclaimable:   512 MB"));
        assert!(preview.contains("Shared Links:  64.0 MB"));
        assert!(preview.contains("1 blocked, 1 warning(s)"));
        assert!(preview.contains("Trash (reversible)"));
        assert!(preview.contains("$ docker builder prune -f"));
        assert!(preview.contains("[BLOCK]"));
        assert!(preview.contains("[active_project]"));
    }
}
