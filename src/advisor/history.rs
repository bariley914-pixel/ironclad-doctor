//! Remediation and diagnostic history log (`history.jsonl`).
//!
//! Respects `IRONCLAD_DOCTOR_HOME` via `advisor::baseline::state_dir()`, writes
//! atomically (temp file + rename), and parses line-by-line so malformed or
//! truncated lines are surfaced as warnings without losing valid records.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::advisor::baseline::{atomic_write_file, state_dir};
use crate::model::{
    FixOutcome, FixSummary, HistoryEntry, JsonValue, Situation, ToJson, current_epoch_secs,
    parse_json,
};

/// Default path for `history.jsonl` under the resolved state directory.
pub fn history_path() -> PathBuf {
    state_dir().join("history.jsonl")
}

/// Result of reading `history.jsonl`, preserving parse warnings for malformed lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryLoadResult {
    pub entries: Vec<HistoryEntry>,
    pub warnings: Vec<String>,
    pub malformed_lines: usize,
}

/// Strategy effectiveness tally for a specific `(finding_id, strategy_id)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyWin {
    pub finding_id: String,
    pub strategy_id: String,
    pub count: usize,
    pub last_epoch: u64,
}

impl ToJson for StrategyWin {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("finding_id", self.finding_id.to_json()),
            ("strategy_id", self.strategy_id.to_json()),
            ("count", self.count.to_json()),
            ("last_epoch", self.last_epoch.to_json()),
        ])
    }
}

/// Aggregated summary rendered by `ironclad-doctor history` and `history --json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistorySummary {
    pub total_entries: usize,
    pub malformed_lines: usize,
    pub warnings: Vec<String>,
    pub fault_counts: Vec<(String, usize)>,
    pub successful_fixes: usize,
    pub unsuccessful_fixes: usize,
    pub rollbacks: usize,
    pub strategy_wins: Vec<StrategyWin>,
    pub recent_entries: Vec<HistoryEntry>,
}

impl ToJson for HistorySummary {
    fn to_json(&self) -> JsonValue {
        let faults_json: Vec<JsonValue> = self
            .fault_counts
            .iter()
            .map(|(id, count)| {
                JsonValue::obj(vec![
                    ("finding_id", id.to_json()),
                    ("count", count.to_json()),
                ])
            })
            .collect();

        JsonValue::obj(vec![
            ("total_entries", self.total_entries.to_json()),
            ("malformed_lines", self.malformed_lines.to_json()),
            ("warnings", self.warnings.to_json()),
            ("fault_counts", JsonValue::Array(faults_json)),
            ("successful_fixes", self.successful_fixes.to_json()),
            ("unsuccessful_fixes", self.unsuccessful_fixes.to_json()),
            ("rollbacks", self.rollbacks.to_json()),
            ("strategy_wins", self.strategy_wins.to_json()),
            ("recent_entries", self.recent_entries.to_json()),
        ])
    }
}

/// Atomically append one `HistoryEntry` to the default `history.jsonl` path.
pub fn append_entry(entry: &HistoryEntry) -> Result<PathBuf, String> {
    let path = history_path();
    append_entry_to(&path, entry)?;
    Ok(path)
}

/// Atomically append one `HistoryEntry` to an explicit JSONL `path` via temp-file + rename.
pub fn append_entry_to(path: &Path, entry: &HistoryEntry) -> Result<(), String> {
    let line = entry.to_json_string();
    let mut combined = match fs::read_to_string(path) {
        Ok(existing) => existing,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(format!(
                "failed to read existing history '{}': {}",
                path.display(),
                e
            ))
        }
    };
    if !combined.is_empty() && !combined.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(&line);
    combined.push('\n');
    atomic_write_file(path, &combined)
}

/// Record executed/rolled-back attempts from a `FixSummary` into `history.jsonl`.
pub fn record_fix_summary(
    path: &Path,
    situation: Situation,
    summary: &FixSummary,
) -> Result<usize, String> {
    let mut written = 0usize;
    let now = current_epoch_secs();
    for attempt in &summary.attempts {
        if matches!(attempt.outcome, FixOutcome::DryRun | FixOutcome::SkippedUser) {
            continue;
        }
        let action = if attempt.reverted { "rollback" } else { "fix" };
        let entry = HistoryEntry {
            timestamp_epoch: now,
            action: action.to_string(),
            situation: Some(situation.as_str().to_string()),
            finding_id: Some(attempt.finding_id.clone()),
            strategy_id: Some(attempt.strategy_id.clone()),
            outcome: attempt.outcome.as_str().to_string(),
            reverted: attempt.reverted,
            note: attempt.note.clone(),
        };
        append_entry_to(path, &entry)?;
        written += 1;
    }
    Ok(written)
}

/// Load `history.jsonl` from the default state directory.
pub fn load_history() -> Result<HistoryLoadResult, String> {
    load_history_from(&history_path())
}

/// Load `history.jsonl` from an explicit `path`, skipping malformed/partial lines
/// while recording parse warnings (never panicking or swallowing errors silently).
pub fn load_history_from(path: &Path) -> Result<HistoryLoadResult, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HistoryLoadResult::default());
        }
        Err(e) => {
            return Err(format!(
                "failed to read history '{}': {}",
                path.display(),
                e
            ))
        }
    };

    let mut result = HistoryLoadResult::default();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        match parse_json(trimmed).map_err(|e| e.to_string()).and_then(|v| HistoryEntry::from_json(&v)) {
            Ok(entry) => result.entries.push(entry),
            Err(err) => {
                result.malformed_lines += 1;
                result
                    .warnings
                    .push(format!("line {line_no} malformed (skipped): {err}"));
            }
        }
    }

    Ok(result)
}

/// Summarize loaded history entries, resilient to out-of-order timestamps.
pub fn summarize_history(loaded: &HistoryLoadResult) -> HistorySummary {
    let mut fault_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut win_map: BTreeMap<(String, String), (usize, u64)> = BTreeMap::new();
    let mut successful_fixes = 0usize;
    let mut unsuccessful_fixes = 0usize;
    let mut rollbacks = 0usize;

    for e in &loaded.entries {
        if let Some(fid) = e.finding_id.as_deref().filter(|s| !s.is_empty()) {
            *fault_map.entry(fid.to_string()).or_insert(0) += 1;
        }

        let outcome_lower = e.outcome.to_ascii_lowercase();
        if e.reverted
            || e.action.eq_ignore_ascii_case("rollback")
            || outcome_lower == "regressed_reverted"
        {
            rollbacks += 1;
        }

        if outcome_lower == "fixed" {
            successful_fixes += 1;
            if let (Some(fid), Some(sid)) = (
                e.finding_id.as_deref().filter(|s| !s.is_empty()),
                e.strategy_id.as_deref().filter(|s| !s.is_empty()),
            ) {
                let rec = win_map
                    .entry((fid.to_string(), sid.to_string()))
                    .or_insert((0, 0));
                rec.0 += 1;
                if e.timestamp_epoch > rec.1 {
                    rec.1 = e.timestamp_epoch;
                }
            }
        } else if e.action.eq_ignore_ascii_case("fix")
            && matches!(
                outcome_lower.as_str(),
                "unchanged" | "exec_failed" | "regressed_reverted" | "regressed_revert_failed"
            )
        {
            unsuccessful_fixes += 1;
        }
    }

    let mut fault_counts: Vec<(String, usize)> = fault_map.into_iter().collect();
    fault_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut strategy_wins: Vec<StrategyWin> = win_map
        .into_iter()
        .map(|((finding_id, strategy_id), (count, last_epoch))| StrategyWin {
            finding_id,
            strategy_id,
            count,
            last_epoch,
        })
        .collect();
    strategy_wins.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.last_epoch.cmp(&a.last_epoch))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
            .then_with(|| a.strategy_id.cmp(&b.strategy_id))
    });

    // Sort newest first so out-of-order JSONL records still show accurate recency.
    let mut recent_entries = loaded.entries.clone();
    recent_entries.sort_by_key(|a| std::cmp::Reverse(a.timestamp_epoch));
    recent_entries.truncate(15);

    HistorySummary {
        total_entries: loaded.entries.len(),
        malformed_lines: loaded.malformed_lines,
        warnings: loaded.warnings.clone(),
        fault_counts,
        successful_fixes,
        unsuccessful_fixes,
        rollbacks,
        strategy_wins,
        recent_entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_history_path(tag: &str) -> (PathBuf, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ironclad-doctor-history-test-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("history.jsonl");
        (dir, file)
    }

    #[test]
    fn append_load_and_summarize_handles_corrupt_and_out_of_order_lines() {
        let (dir, path) = temp_history_path("resilient");

        let e_new = HistoryEntry {
            timestamp_epoch: 1_750_000_900,
            action: "fix".into(),
            situation: Some("home".into()),
            finding_id: Some("resolver_stuck".into()),
            strategy_id: Some("flush_caches".into()),
            outcome: "fixed".into(),
            reverted: false,
            note: "resolved in 1 step".into(),
        };
        let e_old = HistoryEntry {
            timestamp_epoch: 1_750_000_100,
            action: "rollback".into(),
            situation: Some("tailscale".into()),
            finding_id: Some("smb_stale_mount".into()),
            strategy_id: Some("remount_smb".into()),
            outcome: "regressed_reverted".into(),
            reverted: true,
            note: "reverted cleanly".into(),
        };

        // Write out-of-order entries + inject corrupt and truncated lines between them.
        append_entry_to(&path, &e_new).unwrap();
        let mut raw = fs::read_to_string(&path).unwrap();
        raw.push_str("{truncated json line\n");
        raw.push_str("not even json\n");
        raw.push_str("{\"missing_required_fields\":true}\n");
        raw.push('\n');
        fs::write(&path, raw).unwrap();
        append_entry_to(&path, &e_old).unwrap();

        let loaded = load_history_from(&path).expect("must not crash on corrupt lines");
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.malformed_lines, 3);
        assert_eq!(loaded.warnings.len(), 3);

        let summary = summarize_history(&loaded);
        assert_eq!(summary.total_entries, 2);
        assert_eq!(summary.successful_fixes, 1);
        assert_eq!(summary.rollbacks, 1);
        assert_eq!(summary.strategy_wins.len(), 1);
        assert_eq!(summary.strategy_wins[0].strategy_id, "flush_caches");
        // Recent entries must be sorted newest-first despite out-of-order file.
        assert_eq!(summary.recent_entries[0].timestamp_epoch, 1_750_000_900);
        assert_eq!(summary.recent_entries[1].timestamp_epoch, 1_750_000_100);

        // JSON output must round-trip cleanly.
        let json = summary.to_json_pretty();
        assert!(parse_json(&json).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_history_returns_empty_summary() {
        let (dir, path) = temp_history_path("missing");
        let loaded = load_history_from(&path).unwrap();
        assert!(loaded.entries.is_empty());
        assert_eq!(loaded.malformed_lines, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_revert_is_not_counted_as_successful_rollback() {
        let loaded = HistoryLoadResult {
            entries: vec![HistoryEntry {
                timestamp_epoch: 1_750_000_200,
                action: "fix".into(),
                situation: Some("home".into()),
                finding_id: Some("dns_stuck".into()),
                strategy_id: Some("s_rev".into()),
                outcome: "regressed_revert_failed".into(),
                reverted: false,
                note: "rollback command failed".into(),
            }],
            warnings: vec![],
            malformed_lines: 0,
        };
        let summary = summarize_history(&loaded);
        assert_eq!(summary.rollbacks, 0);
        assert_eq!(summary.unsuccessful_fixes, 1);
    }
}
