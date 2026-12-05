//! Stage 7b append-only JSONL Audit & Undo Journal (`journal.jsonl`) with automatic
//! 90-day / 20 MB rotation and OS Trash restoration support.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};

use cleaner_core::{
    AppConfig, AuditEntry, Category, CoreError, CoreResult, DailySavingsPoint, SavingsStats,
    UndoReport,
};
use jiff::Timestamp;

/// Default JSONL audit journal filename stored under `ProjectDirs::data_local_dir()`.
pub const JOURNAL_FILE_NAME: &str = "journal.jsonl";
/// Default rotation size threshold: 20 MiB.
pub const MAX_JOURNAL_BYTES: u64 = 20 * 1024 * 1024;
/// Default rotation age threshold: 90 days.
pub const MAX_JOURNAL_AGE_DAYS: i64 = 90;
/// Maximum archived rotated journal files retained alongside the active journal.
const MAX_ARCHIVED_JOURNALS: usize = 5;

/// Append-only JSONL audit journal recording pre-execution intents (`"started"`) and
/// terminal outcomes (`"trashed"`, `"deleted"`, `"delegated"`, `"skipped"`, `"failed"`,
/// `"restored"`).
#[derive(Debug, Clone)]
pub struct AuditJournal {
    path: PathBuf,
    max_bytes: u64,
    max_age_days: i64,
}

impl AuditJournal {
    /// Opens the OS-standard audit journal at `ProjectDirs::data_local_dir()/journal.jsonl`.
    pub fn open_default() -> CoreResult<Self> {
        let dirs = AppConfig::project_dirs().ok_or(CoreError::ConfigDirUnavailable)?;
        Ok(Self::from_path(
            dirs.data_local_dir().join(JOURNAL_FILE_NAME),
        ))
    }

    /// Opens an audit journal at a custom path (ideal for isolated tests and custom CLI paths).
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: MAX_JOURNAL_BYTES,
            max_age_days: MAX_JOURNAL_AGE_DAYS,
        }
    }

    /// Configures custom size/age rotation limits (used in tests and power-user settings).
    pub fn with_rotation_limits(mut self, max_bytes: u64, max_age_days: i64) -> Self {
        self.max_bytes = max_bytes;
        self.max_age_days = max_age_days;
        self
    }

    /// Returns the filesystem path to the active `journal.jsonl`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a single `AuditEntry` as a JSONL line, rotating first if the active file
    /// exceeds the configured size (20 MB) or age (90 days) limit.
    pub fn append(&self, entry: &AuditEntry) -> CoreResult<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| CoreError::io(parent, e))?;
        }

        let now = entry
            .timestamp
            .parse::<Timestamp>()
            .unwrap_or_else(|_| Timestamp::now());
        self.rotate_if_needed(now)?;

        let mut line = serde_json::to_string(entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| CoreError::io(&self.path, e))?;
        file.write_all(line.as_bytes())
            .map_err(|e| CoreError::io(&self.path, e))?;
        file.flush().map_err(|e| CoreError::io(&self.path, e))?;
        Ok(())
    }

    /// Reads every parseable raw `AuditEntry` from the active journal in chronological order
    /// (including `"started"` intent records). Corrupted/truncated lines are logged and skipped
    /// for crash resilience.
    pub fn read_raw_entries(&self) -> CoreResult<Vec<AuditEntry>> {
        read_entries_from_file(&self.path)
    }

    /// Computes cumulative lifetime savings telemetry across the active `journal.jsonl` PLUS
    /// any sibling rotated `journal.*.jsonl` archives in the same parent directory.
    ///
    /// - Counts terminal cleaned outcomes (`"trashed"`, `"deleted"`, `"delegated"`),
    ///   deduplicating duplicate terminal records for the same `(run_id, path)`.
    /// - Nets out `"restored"` undo entries by matching `(run_id, path)` (or subtracting
    ///   non-zero `freed_bytes` clamped at `0` when the original entry was already pruned)
    ///   so restored items never inflate lifetime savings or run counts.
    /// - Uses persisted `entry.category` when present and falls back to
    ///   [`infer_category_from_rule_id`] for legacy journal entries.
    pub fn compute_savings_stats(&self) -> CoreResult<SavingsStats> {
        let mut all_entries = Vec::new();
        for archive_path in self.archive_paths() {
            all_entries.extend(read_entries_from_file(&archive_path)?);
        }
        all_entries.extend(read_entries_from_file(&self.path)?);

        let mut cleaned_by_key: HashMap<(String, String), usize> = HashMap::new();
        let mut cleaned_records: Vec<Option<AuditEntry>> = Vec::new();
        let mut restore_entries: Vec<AuditEntry> = Vec::new();

        for entry in all_entries {
            if is_cleaned_status(&entry.status) {
                if !entry.run_id.is_empty() && !entry.path.is_empty() {
                    let key = (entry.run_id.clone(), entry.path.clone());
                    if let Some(&idx) = cleaned_by_key.get(&key) {
                        cleaned_records[idx] = Some(entry);
                    } else {
                        let idx = cleaned_records.len();
                        cleaned_by_key.insert(key, idx);
                        cleaned_records.push(Some(entry));
                    }
                } else {
                    cleaned_records.push(Some(entry));
                }
            } else if entry.status.eq_ignore_ascii_case("restored") {
                restore_entries.push(entry);
            }
        }

        let mut restored_keys: HashSet<(String, String)> = HashSet::new();
        let mut unmatched_restores: Vec<AuditEntry> = Vec::new();

        for restore in restore_entries {
            if !restore.run_id.is_empty() && !restore.path.is_empty() {
                let key = (restore.run_id.clone(), restore.path.clone());
                if let Some(idx) = cleaned_by_key.remove(&key) {
                    cleaned_records[idx] = None;
                    restored_keys.insert(key);
                    continue;
                }
                if !restored_keys.insert(key) {
                    continue;
                }
            }
            if restore.freed_bytes > 0 {
                unmatched_restores.push(restore);
            }
        }

        let mut stats = SavingsStats::empty_with_categories();
        let mut distinct_runs: HashSet<String> = HashSet::new();
        let mut daily_map: BTreeMap<String, (u64, HashSet<String>)> = BTreeMap::new();

        for entry in cleaned_records.into_iter().flatten() {
            let category = entry
                .category
                .unwrap_or_else(|| infer_category_from_rule_id(&entry.rule_id));

            stats.total_freed_bytes = stats.total_freed_bytes.saturating_add(entry.freed_bytes);
            stats.total_items_cleaned += 1;
            let cat_slot = stats.by_category.entry(category).or_insert(0);
            *cat_slot = cat_slot.saturating_add(entry.freed_bytes);

            if !entry.run_id.is_empty() {
                distinct_runs.insert(entry.run_id.clone());
            }

            if let Some(day) = extract_iso_date(&entry.timestamp) {
                let slot = daily_map.entry(day).or_insert_with(|| (0, HashSet::new()));
                slot.0 = slot.0.saturating_add(entry.freed_bytes);
                if !entry.run_id.is_empty() {
                    slot.1.insert(entry.run_id);
                }
            }
        }

        for restore in unmatched_restores {
            let category = restore
                .category
                .unwrap_or_else(|| infer_category_from_rule_id(&restore.rule_id));

            stats.total_freed_bytes = stats.total_freed_bytes.saturating_sub(restore.freed_bytes);
            if let Some(cat_slot) = stats.by_category.get_mut(&category) {
                *cat_slot = cat_slot.saturating_sub(restore.freed_bytes);
            }
            if let Some(day) = extract_iso_date(&restore.timestamp)
                && let Some(slot) = daily_map.get_mut(&day)
            {
                slot.0 = slot.0.saturating_sub(restore.freed_bytes);
            }
        }

        stats.total_runs = distinct_runs.len();
        stats.daily_series = daily_map
            .into_iter()
            .map(|(date, (freed_bytes, runs))| DailySavingsPoint {
                date,
                freed_bytes,
                run_count: runs.len(),
            })
            .collect();

        Ok(stats)
    }

    /// Discovers sibling rotated archive files (`{stem}.*.{ext}`) in the same directory as the
    /// active journal, sorted chronologically oldest-first.
    fn archive_paths(&self) -> Vec<PathBuf> {
        let Some(parent) = self.path.parent() else {
            return Vec::new();
        };
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let stem = self
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("journal");
        let ext = self
            .path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("jsonl");

        let prefix = format!("{stem}.");
        let suffix = format!(".{ext}");
        let Ok(read_dir) = fs::read_dir(dir) else {
            return Vec::new();
        };

        let mut archives: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p != &self.path
                    && p.file_name().and_then(|n| n.to_str()).is_some_and(|name| {
                        name.len() > prefix.len() + suffix.len()
                            && name.starts_with(&prefix)
                            && name.ends_with(&suffix)
                    })
                    && fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            })
            .collect();

        archives.sort();
        archives
    }

    /// Reads audit history most-recent-first up to `limit` entries.
    ///
    /// Pre-execution `"started"` intent records that have a corresponding terminal record
    /// (`trashed`, `deleted`, `delegated`, `skipped`, `failed`) for the same `(run_id, path)`
    /// are collapsed so the UI/CLI displays clean run summaries, while orphaned `"started"`
    /// entries from interrupted crashes remain visible.
    pub fn read_history(&self, limit: usize) -> CoreResult<Vec<AuditEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let raw = self.read_raw_entries()?;

        let mut completed_keys: HashSet<(String, String)> = HashSet::new();
        for entry in &raw {
            if !entry.status.eq_ignore_ascii_case("started") {
                completed_keys.insert((entry.run_id.clone(), entry.path.clone()));
            }
        }

        let mut filtered: Vec<AuditEntry> = raw
            .into_iter()
            .filter(|entry| {
                if entry.status.eq_ignore_ascii_case("started") {
                    !completed_keys.contains(&(entry.run_id.clone(), entry.path.clone()))
                } else {
                    true
                }
            })
            .collect();

        filtered.reverse();
        filtered.truncate(limit);
        Ok(filtered)
    }

    /// Attempts to restore all trashed items from a previous `run_id`.
    ///
    /// - On Linux and Windows: queries OS Trash via `trash::os_limited::list()`, matches by
    ///   original path (and closest deletion timestamp), restores via `restore_all()`, and
    ///   appends `"restored"` audit entries.
    /// - On macOS: `NSFileManager` does not expose `trash::os_limited` or Finder Put-Back
    ///   metadata, so reports every journaled original path with Finder `~/.Trash` recovery
    ///   instructions.
    pub fn undo_run(&self, run_id: &str) -> CoreResult<UndoReport> {
        let raw = self.read_raw_entries()?;

        let already_restored: HashSet<String> = raw
            .iter()
            .filter(|e| e.run_id == run_id && e.status.eq_ignore_ascii_case("restored"))
            .map(|e| e.path.clone())
            .collect();

        let trashed_entries: Vec<AuditEntry> = raw
            .into_iter()
            .filter(|e| {
                e.run_id == run_id
                    && e.status.eq_ignore_ascii_case("trashed")
                    && !already_restored.contains(&e.path)
            })
            .collect();

        if trashed_entries.is_empty() {
            return Ok(UndoReport {
                restored_count: 0,
                failed_count: 0,
                messages: vec![format!(
                    "No restorable trashed items found for run '{run_id}'."
                )],
            });
        }

        #[cfg(any(
            target_os = "windows",
            all(
                unix,
                not(target_os = "macos"),
                not(target_os = "ios"),
                not(target_os = "android")
            )
        ))]
        {
            self.undo_via_os_limited(run_id, &trashed_entries)
        }

        #[cfg(target_os = "macos")]
        {
            let mut messages = Vec::with_capacity(trashed_entries.len() + 1);
            messages.push(format!(
                "macOS NSFileManager Trash does not support programmatic Put Back without Full Disk Access. Open ~/.Trash in Finder to restore {} item(s) from run '{run_id}':",
                trashed_entries.len()
            ));
            for entry in &trashed_entries {
                messages.push(format!(
                    "Restore '{}' from ~/.Trash (trashed at {})",
                    entry.path, entry.timestamp
                ));
            }
            Ok(UndoReport {
                restored_count: 0,
                failed_count: 0,
                messages,
            })
        }

        #[cfg(not(any(
            target_os = "windows",
            target_os = "macos",
            all(
                unix,
                not(target_os = "macos"),
                not(target_os = "ios"),
                not(target_os = "android")
            )
        )))]
        {
            Ok(UndoReport {
                restored_count: 0,
                failed_count: trashed_entries.len(),
                messages: vec!["Trash restoration is not supported on this platform.".to_string()],
            })
        }
    }

    #[cfg(any(
        target_os = "windows",
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android")
        )
    ))]
    fn undo_via_os_limited(
        &self,
        run_id: &str,
        trashed_entries: &[AuditEntry],
    ) -> CoreResult<UndoReport> {
        let mut trash_items = match trash::os_limited::list() {
            Ok(items) => items,
            Err(err) => {
                return Ok(UndoReport {
                    restored_count: 0,
                    failed_count: trashed_entries.len(),
                    messages: vec![format!("Failed to list OS Trash items: {err}")],
                });
            }
        };

        let mut restored_count = 0usize;
        let mut failed_count = 0usize;
        let mut messages = Vec::new();

        for entry in trashed_entries {
            let target_path = PathBuf::from(&entry.path);
            let entry_epoch = entry
                .timestamp
                .parse::<Timestamp>()
                .map(|t| t.as_second())
                .unwrap_or(0);

            // Pick the closest matching TrashItem by original path + deletion timestamp.
            let matched_idx = trash_items
                .iter()
                .enumerate()
                .filter(|(_, item)| item.original_path() == target_path)
                .min_by_key(|(_, item)| (item.time_deleted - entry_epoch).abs())
                .map(|(idx, _)| idx);

            let Some(idx) = matched_idx else {
                failed_count += 1;
                messages.push(format!(
                    "Item '{}' was not found in OS Trash (may already have been restored or emptied).",
                    entry.path
                ));
                continue;
            };

            let matched = trash_items.remove(idx);
            match trash::os_limited::restore_all(vec![matched]) {
                Ok(()) => {
                    restored_count += 1;
                    messages.push(format!("Restored '{}'.", entry.path));
                    let _ = self.append(&AuditEntry {
                        run_id: run_id.to_string(),
                        timestamp: Timestamp::now().to_string(),
                        action: "undo".to_string(),
                        path: entry.path.clone(),
                        rule_id: entry.rule_id.clone(),
                        category: entry.category,
                        freed_bytes: 0,
                        status: "restored".to_string(),
                        trashed_location: None,
                        error: None,
                    });
                }
                Err(err) => {
                    failed_count += 1;
                    messages.push(format!("Failed to restore '{}': {err}", entry.path));
                }
            }
        }

        Ok(UndoReport {
            restored_count,
            failed_count,
            messages,
        })
    }

    fn rotate_if_needed(&self, now: Timestamp) -> CoreResult<()> {
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return Ok(());
        };
        if !meta.is_file() {
            return Ok(());
        }

        let exceeds_size = self.max_bytes > 0 && meta.len() >= self.max_bytes;
        let exceeds_age = self.max_age_days > 0
            && self.oldest_entry_timestamp().is_some_and(|oldest| {
                let age_secs = now.as_second().saturating_sub(oldest.as_second());
                age_secs >= self.max_age_days.saturating_mul(86_400)
            });

        if !exceeds_size && !exceeds_age {
            return Ok(());
        }

        let Some(parent) = self.path.parent() else {
            return Ok(());
        };
        let stem = self
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("journal");
        let ext = self
            .path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("jsonl");

        let epoch_ms = now.as_millisecond();
        let mut archive_path = parent.join(format!("{stem}.{epoch_ms}.{ext}"));
        let mut suffix = 1u32;
        while archive_path.exists() {
            archive_path = parent.join(format!("{stem}.{epoch_ms}.{suffix}.{ext}"));
            suffix += 1;
        }

        fs::rename(&self.path, &archive_path).map_err(|e| CoreError::io(&self.path, e))?;
        self.prune_old_archives(parent, stem, ext);
        Ok(())
    }

    fn oldest_entry_timestamp(&self) -> Option<Timestamp> {
        let file = fs::File::open(&self.path).ok()?;
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(trimmed)
                && let Ok(ts) = entry.timestamp.parse::<Timestamp>()
            {
                return Some(ts);
            }
        }
        None
    }

    fn prune_old_archives(&self, dir: &Path, stem: &str, ext: &str) {
        let prefix = format!("{stem}.");
        let suffix = format!(".{ext}");
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };

        let mut archives: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p != &self.path
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(&suffix))
            })
            .collect();

        archives.sort();
        if archives.len() > MAX_ARCHIVED_JOURNALS {
            let remove_count = archives.len() - MAX_ARCHIVED_JOURNALS;
            for old in archives.into_iter().take(remove_count) {
                let _ = fs::remove_file(old);
            }
        }
    }
}

fn read_entries_from_file(path: &Path) -> CoreResult<Vec<AuditEntry>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CoreError::io(path, err)),
    };
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = match line_res {
            Ok(l) => l,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    line = line_idx + 1,
                    error = %err,
                    "Skipping unreadable journal line"
                );
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(trimmed) {
            Ok(entry) => entries.push(entry),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    line = line_idx + 1,
                    error = %err,
                    "Skipping malformed journal JSONL entry"
                );
            }
        }
    }
    Ok(entries)
}

fn is_cleaned_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("trashed")
        || status.eq_ignore_ascii_case("deleted")
        || status.eq_ignore_ascii_case("delegated")
}

/// Extracts a validated `YYYY-MM-DD` calendar date prefix from an ISO-8601 / RFC-3339 timestamp.
fn extract_iso_date(timestamp: &str) -> Option<String> {
    let trimmed = timestamp.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    if bytes.len() > 10 && !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    let month: u8 = trimmed[5..7].parse().ok()?;
    let day: u8 = trimmed[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(trimmed[0..10].to_string())
}

/// Infers a canonical [`Category`] from a legacy `AuditEntry::rule_id` prefix when
/// `entry.category` is `None`.
pub fn infer_category_from_rule_id(rule_id: &str) -> Category {
    let lower = rule_id.trim().to_ascii_lowercase();
    let head = lower.split('.').next().unwrap_or("");

    if matches!(
        head,
        "agent"
            | "agents"
            | "antigravity"
            | "claude"
            | "cursor"
            | "windsurf"
            | "codex"
            | "opencode"
            | "cline"
            | "roo"
            | "zed"
            | "aider"
            | "copilot"
            | "goose"
            | "kiro"
            | "trae"
            | "vscode"
            | "jetbrains"
            | "gemini"
            | "gemini_cli"
            | "codeium"
    ) || head.starts_with("roo-")
        || head.starts_with("roo_")
        || head.starts_with("claude-")
        || head.starts_with("claude_")
        || head.starts_with("gemini-")
        || head.starts_with("gemini_")
    {
        Category::AgentData
    } else if matches!(
        head,
        "project"
            | "projects"
            | "build"
            | "builds"
            | "xcode"
            | "gradle"
            | "maven"
            | "go"
            | "git"
            | "cocoapods"
            | "carthage"
            | "android"
            | "rustup"
            | "cargo"
            | "rust"
            | "swift"
            | "cmake"
            | "zig"
            | "dart"
    ) {
        Category::ProjectBuilds
    } else if matches!(
        head,
        "model"
            | "models"
            | "docker"
            | "ollama"
            | "hf"
            | "huggingface"
            | "lmstudio"
            | "llama"
            | "llamacpp"
            | "vllm"
            | "vm"
            | "torch"
            | "pytorch"
            | "triton"
            | "colima"
            | "orbstack"
    ) || head.starts_with("llama")
    {
        Category::ModelsDocker
    } else {
        // Covers `cache.*`, `browser.*`, `pkg.*`, `mcp.*`, and any unknown legacy rule prefix.
        Category::ToolCaches
    }
}
