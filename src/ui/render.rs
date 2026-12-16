//! High-signal terminal UI rendering with ANSI/Unicode, `--plain` (7-bit ASCII),
//! and `--json` output modes.

use std::fmt::Write as _;
use std::io::IsTerminal;

use crate::advisor::history::HistorySummary;
use crate::model::{
    Baseline, DiagnosisReport, DriftItem, Finding, FixOutcome, FixSummary, JsonValue, Optimization,
    RoutePlan, SafetyTier, Severity, Situation, Snapshot, Strategy, ThermalLockStatus, ToJson,
};
use crate::safety::LockAudit;

/// Crate version string displayed in headers and `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Rendering options governing color, Unicode box-drawing, verbosity, and JSON mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderOptions {
    pub color: bool,
    pub unicode: bool,
    pub verbose: bool,
    pub json: bool,
}

impl RenderOptions {
    /// Build render options from CLI flags, honoring `NO_COLOR` and TTY detection.
    pub fn from_flags(plain: bool, verbose: bool, json: bool) -> Self {
        if plain || json {
            return Self {
                color: false,
                unicode: false,
                verbose,
                json,
            };
        }
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let is_tty = std::io::stdout().is_terminal();
        Self {
            color: !no_color && is_tty,
            unicode: true,
            verbose,
            json: false,
        }
    }

    /// Strict 7-bit ASCII, no ANSI color mode (for `--plain` and tests).
    pub fn plain(verbose: bool) -> Self {
        Self {
            color: false,
            unicode: false,
            verbose,
            json: false,
        }
    }

    /// Rich ANSI + Unicode mode (for interactive terminals and visual tests).
    pub fn rich(verbose: bool) -> Self {
        Self {
            color: true,
            unicode: true,
            verbose,
            json: false,
        }
    }

    pub fn json() -> Self {
        Self {
            color: false,
            unicode: false,
            verbose: false,
            json: true,
        }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }

    pub fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }

    pub fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }

    pub fn bold_red(&self, text: &str) -> String {
        self.paint("1;31", text)
    }

    pub fn severity_pill(&self, sev: Severity) -> String {
        match sev {
            Severity::Critical => self.paint("1;97;41", " CRIT "),
            Severity::Error => self.paint("1;31", "[ERR ]"),
            Severity::Warning => self.paint("1;33", "[WARN]"),
            Severity::Info => self.paint("36", "[INFO]"),
            Severity::Ok => self.paint("1;32", "[OK  ]"),
        }
    }

    pub fn tier_badge(&self, tier: SafetyTier) -> String {
        let badge = tier.badge();
        match tier {
            SafetyTier::ReadOnlyProbe => self.dim(badge),
            SafetyTier::AutoSafe => self.paint("1;32", badge),
            SafetyTier::ConfirmLocal => self.paint("33", badge),
            SafetyTier::ConfirmRevertable => self.paint("35", badge),
            SafetyTier::ConfirmSudo => self.paint("1;31", badge),
            SafetyTier::ManualOnly => self.paint("34", badge),
            SafetyTier::BlockedLocked => self.paint("1;97;41", badge),
        }
    }

    pub fn outcome_badge(&self, outcome: FixOutcome) -> String {
        match outcome {
            FixOutcome::Fixed => self.paint("1;32", "[FIXED]"),
            FixOutcome::Unchanged => self.paint("33", "[UNCHANGED]"),
            FixOutcome::RegressedReverted => self.paint("35", "[REVERTED]"),
            FixOutcome::RegressedRevertFailed => self.paint("1;31", "[REVERT-FAIL]"),
            FixOutcome::SkippedPolicy => self.paint("33", "[PAUSED:POLICY]"),
            FixOutcome::SkippedUser => self.dim("[SKIPPED]"),
            FixOutcome::BlockedSafety => self.paint("1;97;41", "[BLOCKED]"),
            FixOutcome::DryRun => self.paint("36", "[DRY-RUN]"),
            FixOutcome::ExecFailed => self.paint("1;31", "[EXEC-FAIL]"),
            FixOutcome::ManualRequired => self.paint("34", "[MANUAL]"),
        }
    }

    fn rule_line(&self, width: usize) -> String {
        if self.unicode {
            "─".repeat(width)
        } else {
            "-".repeat(width)
        }
    }

    fn arrow(&self) -> &'static str {
        if self.unicode { "└─►" } else { "->" }
    }

    fn branch(&self) -> &'static str {
        if self.unicode { "├─►" } else { "|->" }
    }

    fn bullet(&self) -> &'static str {
        if self.unicode { "•" } else { "*" }
    }

    fn header_box(&self, title: &str, subtitle: &str) -> String {
        let mut out = String::new();
        let inner_w = title.chars().count().max(subtitle.chars().count()).max(58);
        let pad_title = format!(
            "{}{}",
            title,
            " ".repeat(inner_w.saturating_sub(title.chars().count()))
        );
        let pad_subtitle = format!(
            "{}{}",
            subtitle,
            " ".repeat(inner_w.saturating_sub(subtitle.chars().count()))
        );
        if self.unicode {
            let bar = "─".repeat(inner_w + 2);
            let _ = writeln!(out, "{}", self.cyan(&format!("┌{bar}┐")));
            let _ = writeln!(
                out,
                "{} {} {}",
                self.cyan("│"),
                self.bold(&pad_title),
                self.cyan("│")
            );
            let _ = writeln!(
                out,
                "{} {} {}",
                self.cyan("│"),
                self.dim(&pad_subtitle),
                self.cyan("│")
            );
            let _ = writeln!(out, "{}", self.cyan(&format!("└{bar}┘")));
        } else {
            let bar = "-".repeat(inner_w + 2);
            let _ = writeln!(out, "+{bar}+");
            let _ = writeln!(out, "| {pad_title} |");
            let _ = writeln!(out, "| {pad_subtitle} |");
            let _ = writeln!(out, "+{bar}+");
        }
        out
    }

    fn section_header(&self, out: &mut String, title: &str) {
        let pad = 60usize.saturating_sub(title.len() + 2);
        let _ = writeln!(
            out,
            "\n{} {}",
            self.bold(title),
            self.dim(&self.rule_line(pad))
        );
    }
}

/// Render a full diagnosis report (`scan` or `solve`) in terminal or JSON mode.
pub fn render_diagnosis(
    report: &DiagnosisReport,
    route: Option<&RoutePlan>,
    opts: &RenderOptions,
) -> String {
    if opts.json {
        return if let Some(r) = route {
            JsonValue::obj(vec![
                ("route", r.to_json()),
                ("report", report.to_json()),
            ])
            .to_json_pretty()
        } else {
            report.to_json_pretty()
        };
    }

    let mut out = String::new();
    let title = format!("IRONCLAD-DOCTOR v{}", VERSION);
    let subtitle = format!(
        "Situation: {} | Probe: {}ms | Total: {}ms",
        report.situation.label(),
        report.snapshot.probe_ms,
        report.elapsed_ms
    );
    out.push_str(&opts.header_box(&title, &subtitle));

    // Problem router summary (when invoked via `solve`).
    if let Some(r) = route {
        let domains: Vec<&str> = r.domains.iter().map(|d| d.as_str()).collect();
        let _ = writeln!(
            out,
            "{} \"{}\" {} domains=[{}] confidence={}%",
            opts.bold("Problem Route:"),
            r.query,
            opts.arrow(),
            domains.join(", "),
            r.confidence
        );
        if !r.rationale.is_empty() {
            let _ = writeln!(out, "  {} {}", opts.bullet(), opts.dim(&r.rationale));
        }
        if let Some(warn) = r.coverage_warning() {
            let _ = writeln!(out, "  {} {}", opts.severity_pill(Severity::Warning), opts.yellow(&warn));
        }
    }

    // Situation rationale & live telemetry strip.
    if !report.situation_reasons.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            opts.dim("Context:"),
            report.situation_reasons.join("; ")
        );
    }
    render_telemetry_strip(&mut out, &report.snapshot, opts);

    // Root-cause findings & causal tree.
    let fault_count = report.findings.len();
    let suppressed_count = report.suppressed_findings.len();
    opts.section_header(
        &mut out,
        &format!(
            "ROOT-CAUSE FINDINGS ({} active, {} suppressed)",
            fault_count, suppressed_count
        ),
    );

    if report.findings.is_empty() {
        let caveat = match route {
            Some(r) if !r.unsupported_topics.is_empty() => {
                format!(" (This does not cover {}.)", r.unsupported_topics.join(", "))
            }
            Some(r) if !r.understood => " (General scan only: your problem wasn't recognized.)".to_string(),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "  {} No active faults detected across scanned domains.{}",
            opts.severity_pill(Severity::Ok),
            caveat
        );
    } else {
        for finding in &report.findings {
            render_finding_block(&mut out, finding, &report.suppressed_findings, opts);
        }
    }

    // Situational optimizations.
    if !report.optimizations.is_empty() {
        let limit = if opts.verbose {
            report.optimizations.len()
        } else {
            5.min(report.optimizations.len())
        };
        opts.section_header(
            &mut out,
            &format!(
                "SITUATIONAL OPTIMIZATIONS (showing {}/{})",
                limit,
                report.optimizations.len()
            ),
        );
        for opt in report.optimizations.iter().take(limit) {
            render_optimization_item(&mut out, opt, opts);
        }
    }

    render_probe_errors(&mut out, &report.snapshot.probe_errors, opts);
    out
}

fn render_telemetry_strip(out: &mut String, snap: &Snapshot, opts: &RenderOptions) {
    // Line 1: Net + AI-Shared
    let net_str = match (&snap.net.iface, &snap.net.ipv4_addr) {
        (Some(ifn), Some(ip)) => {
            let sig = snap
                .net
                .wifi_signal_dbm
                .map(|d| format!(" {d}dBm"))
                .unwrap_or_default();
            format!("{} ({}{})", ifn, ip, sig)
        }
        (Some(ifn), None) => format!("{} (no IPv4)", ifn),
        (None, _) => "no active iface".to_string(),
    };
    let smb_str = if snap.storage.smb_mounted {
        if snap.storage.smb_timed_out {
            "STALE/TIMEOUT"
        } else if snap.storage.smb_responsive == Some(true) {
            "mounted/ok"
        } else {
            "mounted"
        }
    } else {
        "unmounted"
    };
    let _ = writeln!(
        out,
        "{} Net: {} | WAN: {} | AI-Shared: {}",
        opts.dim("Telemetry:"),
        net_str,
        if snap.net.internet_ok() { "ok" } else { "offline" },
        smb_str
    );

    // Line 2: CPU/Power + RAM + Disk + Locks
    let temp_str = snap
        .hardware
        .cpu_temp_c
        .map(|t| format!("{t:.0}C"))
        .unwrap_or_else(|| "n/a".to_string());
    let pwr_str = match (snap.hardware.on_ac_power, snap.hardware.battery_pct) {
        (Some(true), Some(pct)) => format!("AC ({pct}%)"),
        (Some(true), None) => "AC".to_string(),
        (Some(false), Some(pct)) => format!("BAT ({pct}%)"),
        (Some(false), None) => "BAT".to_string(),
        (None, Some(pct)) => format!("{pct}%"),
        (None, None) => "n/a".to_string(),
    };
    let ram_str = if snap.system.mem_total_mb > 0 {
        format!(
            "{:.0}% ({} MiB avail)",
            snap.system.mem_used_pct, snap.system.mem_avail_mb
        )
    } else {
        "n/a".to_string()
    };
    let disk_str = snap
        .storage
        .root_used_pct
        .map(|p| format!("{p:.0}%"))
        .unwrap_or_else(|| "n/a".to_string());

    let lock_total = snap.hardware.thermal_locks.len();
    let lock_ok = snap
        .hardware
        .thermal_locks
        .iter()
        .filter(|l| !l.expected_active || l.state == "active")
        .count();
    let lock_str = if lock_total > 0 {
        format!("{lock_ok}/{lock_total} {}", opts.tier_badge(SafetyTier::BlockedLocked))
    } else {
        format!("guard active {}", opts.tier_badge(SafetyTier::BlockedLocked))
    };

    let _ = writeln!(
        out,
        "           CPU: {} {} | RAM: {} | /: {} | ThermalLock: {}",
        temp_str, pwr_str, ram_str, disk_str, lock_str
    );
}

fn render_finding_block(
    out: &mut String,
    finding: &Finding,
    suppressed: &[Finding],
    opts: &RenderOptions,
) {
    let _ = writeln!(
        out,
        "\n  {} {}  {}",
        opts.severity_pill(finding.severity),
        opts.bold(&finding.title),
        opts.dim(&format!("[{}:{}]", finding.domain.as_str(), finding.id))
    );
    if !finding.culprit.is_empty() {
        let _ = writeln!(out, "      Culprit: {}", finding.culprit);
    }

    let ev_limit = if opts.verbose {
        finding.evidence.len()
    } else {
        3.min(finding.evidence.len())
    };
    for ev in finding.evidence.iter().take(ev_limit) {
        let _ = writeln!(out, "      {} {}", opts.bullet(), opts.dim(ev));
    }
    if finding.evidence.len() > ev_limit {
        let _ = writeln!(
            out,
            "      {} {} more evidence lines (use --verbose)",
            opts.bullet(),
            finding.evidence.len() - ev_limit
        );
    }

    // Causal tree: downstream findings suppressed by this root cause.
    let children: Vec<&Finding> = suppressed
        .iter()
        .filter(|sf| {
            sf.suppressed_by.as_deref() == Some(finding.id.as_str())
                || finding.causes.iter().any(|c| c == &sf.id)
        })
        .collect();
    for (idx, child) in children.iter().enumerate() {
        let conn = if idx + 1 == children.len() {
            opts.arrow()
        } else {
            opts.branch()
        };
        let _ = writeln!(
            out,
            "      {} suppresses {} {} ({})",
            conn,
            opts.severity_pill(child.severity),
            child.title,
            child.id
        );
    }

    // Strategies.
    if !finding.strategies.is_empty() {
        let _ = writeln!(out, "      Remediation ladder:");
        for (idx, strat) in finding.strategies.iter().enumerate() {
            render_strategy_line(out, idx + 1, strat, opts);
        }
    }
}

pub fn render_strategy_line(out: &mut String, index: usize, strat: &Strategy, opts: &RenderOptions) {
    let _ = writeln!(
        out,
        "        {}. {} {} (~{}s)",
        index,
        opts.tier_badge(strat.tier),
        strat.title,
        strat.estimated_secs
    );
    if let Some(cmd) = strat.display_cmd() {
        let _ = writeln!(out, "           cmd:    {}", opts.cyan(&cmd));
    }
    if let Some(rev) = &strat.revert {
        let _ = writeln!(out, "           revert: {}", opts.dim(rev));
    }
    if opts.verbose && !strat.rationale.is_empty() {
        let _ = writeln!(out, "           why:    {}", opts.dim(&strat.rationale));
    }
}

fn render_optimization_item(out: &mut String, opt: &Optimization, opts: &RenderOptions) {
    let impact_tag = match opt.impact.to_ascii_lowercase().as_str() {
        "high" => opts.yellow("[HIGH]"),
        "medium" => opts.cyan("[MED ]"),
        _ => opts.dim("[LOW ]"),
    };
    let _ = writeln!(
        out,
        "\n  {} {}  {}",
        impact_tag,
        opts.bold(&opt.title),
        opts.dim(&format!("[{}:{}]", opt.domain.as_str(), opt.id))
    );
    let _ = writeln!(out, "      {}", opt.rationale);
    if let Some(strat) = &opt.strategy {
        let _ = writeln!(
            out,
            "      {} {}",
            opts.tier_badge(strat.tier),
            strat.title
        );
        if let Some(cmd) = strat.display_cmd() {
            let _ = writeln!(out, "      cmd: {}", opts.cyan(&cmd));
        }
    }
}

/// Render `ironclad-doctor optimize` output.
pub fn render_optimizations(
    situation: Situation,
    reasons: &[String],
    items: &[Optimization],
    probe_ms: u64,
    probe_errors: &[String],
    opts: &RenderOptions,
) -> String {
    if opts.json {
        return JsonValue::obj(vec![
            ("situation", situation.to_json()),
            ("situation_label", situation.label().to_json()),
            ("situation_reasons", reasons.to_json()),
            ("probe_ms", probe_ms.to_json()),
            ("optimizations", items.to_json()),
            ("probe_errors", probe_errors.to_json()),
        ])
        .to_json_pretty();
    }

    let mut out = String::new();
    out.push_str(&opts.header_box(
        &format!("IRONCLAD-DOCTOR OPTIMIZE v{}", VERSION),
        &format!("Situation: {} | Probe: {}ms", situation.label(), probe_ms),
    ));
    if !reasons.is_empty() {
        let _ = writeln!(out, "{} {}", opts.dim("Context:"), reasons.join("; "));
    }

    opts.section_header(
        &mut out,
        &format!("RECOMMENDED OPTIMIZATIONS ({})", items.len()),
    );
    if items.is_empty() {
        let _ = writeln!(
            out,
            "  {} System is already well-tuned for {}.",
            opts.severity_pill(Severity::Ok),
            situation.label()
        );
    } else {
        for item in items {
            render_optimization_item(&mut out, item, opts);
        }
    }

    render_probe_errors(&mut out, probe_errors, opts);
    out
}

/// Render `ironclad-doctor baseline drift` output.
pub fn render_drift(
    baseline: Option<&Baseline>,
    drift: &[DriftItem],
    probe_ms: u64,
    probe_errors: &[String],
    opts: &RenderOptions,
) -> String {
    if opts.json {
        return JsonValue::obj(vec![
            ("baseline_present", baseline.is_some().to_json()),
            ("baseline", baseline.map(ToJson::to_json).unwrap_or(JsonValue::Null)),
            ("drift_count", drift.len().to_json()),
            ("drift", drift.to_json()),
            ("probe_ms", probe_ms.to_json()),
            ("probe_errors", probe_errors.to_json()),
        ])
        .to_json_pretty();
    }

    let mut out = String::new();
    let subtitle = match baseline {
        Some(b) => format!(
            "Baseline: {} (epoch {}) | Probe: {}ms",
            b.hostname, b.saved_at_epoch, probe_ms
        ),
        None => format!("No baseline saved yet | Probe: {}ms", probe_ms),
    };
    out.push_str(&opts.header_box(&format!("IRONCLAD-DOCTOR BASELINE DRIFT v{}", VERSION), &subtitle));

    if baseline.is_none() {
        let _ = writeln!(
            out,
            "\n  {} No baseline found. Run `ironclad-doctor baseline save` on a healthy system first.",
            opts.severity_pill(Severity::Info)
        );
        render_probe_errors(&mut out, probe_errors, opts);
        return out;
    }

    opts.section_header(&mut out, &format!("DRIFT ITEMS ({})", drift.len()));
    if drift.is_empty() {
        let _ = writeln!(
            out,
            "  {} Zero drift detected compared to saved baseline.",
            opts.severity_pill(Severity::Ok)
        );
    } else {
        for item in drift {
            let _ = writeln!(
                out,
                "\n  {} {}  {}",
                opts.severity_pill(item.severity),
                opts.bold(&item.field),
                opts.dim(&format!("[{}]", item.domain.as_str()))
            );
            let _ = writeln!(
                out,
                "      baseline: {}  {}  current: {}",
                opts.dim(&item.baseline_value),
                opts.arrow(),
                opts.bold(&item.current_value)
            );
            let _ = writeln!(out, "      {}", item.detail);
        }
    }

    render_probe_errors(&mut out, probe_errors, opts);
    out
}

/// Render `ironclad-doctor history` summary output.
pub fn render_history(summary: &HistorySummary, opts: &RenderOptions) -> String {
    if opts.json {
        return summary.to_json_pretty();
    }

    let mut out = String::new();
    out.push_str(&opts.header_box(
        &format!("IRONCLAD-DOCTOR HISTORY v{}", VERSION),
        &format!(
            "Entries: {} | Fixed: {} | Rollbacks: {} | Malformed lines: {}",
            summary.total_entries,
            summary.successful_fixes,
            summary.rollbacks,
            summary.malformed_lines
        ),
    ));

    if summary.total_entries == 0 && summary.malformed_lines == 0 {
        let _ = writeln!(
            out,
            "\n  {} No remediation history recorded yet.",
            opts.severity_pill(Severity::Info)
        );
        return out;
    }

    if !summary.fault_counts.is_empty() {
        opts.section_header(&mut out, "MOST FREQUENT FAULTS");
        for (fid, count) in summary.fault_counts.iter().take(10) {
            let _ = writeln!(out, "  {} {:<32} ({}x)", opts.bullet(), fid, count);
        }
    }

    if !summary.strategy_wins.is_empty() {
        opts.section_header(&mut out, "PROVEN FIX STRATEGIES");
        for win in summary.strategy_wins.iter().take(10) {
            let _ = writeln!(
                out,
                "  {} {} {} {} ({}x, last epoch {})",
                opts.bullet(),
                opts.bold(&win.finding_id),
                opts.arrow(),
                opts.green(&win.strategy_id),
                win.count,
                win.last_epoch
            );
        }
    }

    if !summary.recent_entries.is_empty() {
        opts.section_header(&mut out, "RECENT EVENTS");
        let limit = if opts.verbose { 15 } else { 8 };
        for e in summary.recent_entries.iter().take(limit) {
            let fid = e.finding_id.as_deref().unwrap_or("-");
            let sid = e.strategy_id.as_deref().unwrap_or("-");
            let rev = if e.reverted { " [REVERTED]" } else { "" };
            let _ = writeln!(
                out,
                "  {} [{}] {} | {} -> {} | {}{}",
                opts.bullet(),
                e.timestamp_epoch,
                e.action,
                fid,
                sid,
                e.outcome,
                rev
            );
            if opts.verbose && !e.note.is_empty() {
                let _ = writeln!(out, "      {}", opts.dim(&e.note));
            }
        }
    }

    if !summary.warnings.is_empty() {
        opts.section_header(
            &mut out,
            &format!("HISTORY PARSE WARNINGS ({})", summary.warnings.len()),
        );
        for w in summary.warnings.iter().take(10) {
            let _ = writeln!(out, "  {} {}", opts.severity_pill(Severity::Warning), w);
        }
    }

    out
}

/// Render `ironclad-doctor locks` Thermal/Power Lock safety audit output.
pub fn render_locks(
    audit: &LockAudit,
    live_locks: &[ThermalLockStatus],
    probe_errors: &[String],
    opts: &RenderOptions,
) -> String {
    if opts.json {
        return JsonValue::obj(vec![
            ("audit", audit.to_json()),
            ("live_units", live_locks.to_json()),
            ("probe_errors", probe_errors.to_json()),
        ])
        .to_json_pretty();
    }

    let mut out = String::new();
    out.push_str(&opts.header_box(
        &format!("IRONCLAD-DOCTOR SAFETY & THERMAL/POWER LOCKS v{}", VERSION),
        &format!(
            "Hard Safety Gate: {} | Protected Units: {} | Protected Paths: {}",
            if audit.active { "ENFORCED" } else { "INACTIVE" },
            audit.protected_units.len(),
            audit.protected_paths.len()
        ),
    ));

    opts.section_header(&mut out, "LIVE PROTECTED THERMAL UNITS (READ-ONLY AUDIT)");
    if live_locks.is_empty() {
        for u in &audit.protected_units {
            let _ = writeln!(
                out,
                "  {} {:<30} (status not probed)",
                opts.tier_badge(SafetyTier::BlockedLocked),
                u
            );
        }
    } else {
        for lock in live_locks {
            let state_pill = if !lock.expected_active || lock.state == "active" {
                opts.severity_pill(Severity::Ok)
            } else {
                opts.severity_pill(Severity::Warning)
            };
            let _ = writeln!(
                out,
                "  {} {} {:<30} state={}",
                opts.tier_badge(SafetyTier::BlockedLocked),
                state_pill,
                lock.unit,
                lock.state
            );
        }
    }

    opts.section_header(&mut out, "PROTECTED RAPL / POWERCAP PATHS");
    for p in &audit.protected_paths {
        let _ = writeln!(
            out,
            "  {} {}",
            opts.tier_badge(SafetyTier::BlockedLocked),
            p
        );
    }

    opts.section_header(&mut out, "BLOCKED DESTRUCTIVE PATTERNS");
    for pat in &audit.blocked_destructive_patterns {
        let _ = writeln!(out, "  {} {}", opts.bullet(), pat);
    }

    opts.section_header(&mut out, "AUTO-SAFE INVARIANTS");
    for rule in &audit.auto_safe_rules {
        let _ = writeln!(out, "  {} {}", opts.bullet(), rule);
    }

    render_probe_errors(&mut out, probe_errors, opts);
    out
}

/// Render final summary of `fix` or `solve --fix` remediation pass.
pub fn render_fix_summaries(
    summaries: &[FixSummary],
    mode_label: &str,
    opts: &RenderOptions,
) -> String {
    if opts.json {
        return JsonValue::obj(vec![
            ("mode", mode_label.to_json()),
            ("summaries", summaries.to_json()),
        ])
        .to_json_pretty();
    }

    let mut out = String::new();
    let resolved = summaries.iter().filter(|s| s.resolved).count();
    let rolled_back = summaries.iter().filter(|s| s.rolled_back).count();
    opts.section_header(
        &mut out,
        &format!(
            "REMEDIATION SUMMARY [{}] ({}/{} resolved, {} rolled back)",
            mode_label,
            resolved,
            summaries.len(),
            rolled_back
        ),
    );

    if summaries.is_empty() {
        let _ = writeln!(
            out,
            "  {} Nothing to remediate.",
            opts.severity_pill(Severity::Ok)
        );
        return out;
    }

    for sum in summaries {
        let pill = if sum.resolved {
            opts.severity_pill(Severity::Ok)
        } else if sum.rolled_back {
            opts.severity_pill(Severity::Warning)
        } else {
            opts.severity_pill(Severity::Info)
        };
        let by = sum
            .resolved_by
            .as_deref()
            .map(|id| format!(" via {id}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "\n  {} {} ({}){}",
            pill,
            opts.bold(&sum.finding_title),
            sum.finding_id,
            by
        );
        for att in &sum.attempts {
            let _ = writeln!(
                out,
                "      {} {} {} ({}ms) - {}",
                opts.arrow(),
                opts.outcome_badge(att.outcome),
                att.strategy_title,
                att.elapsed_ms,
                att.note
            );
        }
    }

    out
}

fn render_probe_errors(out: &mut String, errors: &[String], opts: &RenderOptions) {
    if errors.is_empty() {
        return;
    }
    opts.section_header(out, &format!("PROBE WARNINGS / ERRORS ({})", errors.len()));
    let limit = if opts.verbose {
        errors.len()
    } else {
        5.min(errors.len())
    };
    for err in errors.iter().take(limit) {
        let _ = writeln!(out, "  {} {}", opts.severity_pill(Severity::Warning), err);
    }
    if errors.len() > limit {
        let _ = writeln!(
            out,
            "  {} {} more probe errors (use --verbose)",
            opts.bullet(),
            errors.len() - limit
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Domain, parse_json};
    use crate::safety::lock_audit_summary;

    fn sample_report() -> DiagnosisReport {
        DiagnosisReport {
            situation: Situation::HomeLan,
            situation_reasons: vec!["AC power + Deco mesh Wi-Fi".into()],
            findings: vec![Finding {
                id: "rfkill_soft".into(),
                domain: Domain::Net,
                severity: Severity::Critical,
                title: "Wi-Fi radio soft-blocked by rfkill".into(),
                culprit: "rfkill soft block".into(),
                evidence: vec!["rfkill list shows Soft blocked: yes".into()],
                causes: vec!["wan_down".into()],
                strategies: vec![Strategy {
                    id: "unblock_wifi".into(),
                    title: "Unblock Wi-Fi radio".into(),
                    rationale: "Restores local wireless interface".into(),
                    tier: SafetyTier::AutoSafe,
                    cmd: Some(vec!["rfkill".into(), "unblock".into(), "wifi".into()]),
                    revert: None,
                    requires_sudo: false,
                    verify_domain: Domain::Net,
                    estimated_secs: 2,
                }],
                suppressed_by: None,
            }],
            suppressed_findings: vec![Finding {
                id: "wan_down".into(),
                domain: Domain::Net,
                severity: Severity::Error,
                title: "Internet unreachable".into(),
                culprit: "Upstream link".into(),
                evidence: vec![],
                causes: vec![],
                strategies: vec![],
                suppressed_by: Some("rfkill_soft".into()),
            }],
            optimizations: vec![],
            snapshot: Snapshot::default(),
            elapsed_ms: 412,
        }
    }

    #[test]
    fn plain_mode_is_pure_ascii_with_zero_ansi() {
        let report = sample_report();
        let rendered = render_diagnosis(&report, None, &RenderOptions::plain(true));
        assert!(!rendered.contains('\x1b'), "plain output must have no ANSI");
        assert!(rendered.is_ascii(), "plain output must be pure 7-bit ASCII");
        assert!(rendered.contains("-> suppresses"));
        assert!(rendered.contains("[AUTO-SAFE]"));
        assert!(rendered.contains("rfkill_soft"));
    }

    #[test]
    fn rich_mode_includes_unicode_arrows_and_ansi_codes() {
        let report = sample_report();
        let rendered = render_diagnosis(&report, None, &RenderOptions::rich(false));
        assert!(rendered.contains('\x1b'));
        assert!(rendered.contains("└─►"));
        assert!(rendered.contains("[AUTO-SAFE]"));

        // Verify ANSI escapes do not skew header_box border alignment.
        let strip_ansi = |line: &str| -> String {
            let mut out = String::new();
            let mut chars = line.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\x1b' {
                    for esc in chars.by_ref() {
                        if esc == 'm' {
                            break;
                        }
                    }
                } else {
                    out.push(c);
                }
            }
            out
        };
        let box_lines: Vec<usize> = rendered
            .lines()
            .take(4)
            .map(|l| strip_ansi(l).chars().count())
            .collect();
        assert_eq!(box_lines.len(), 4);
        assert!(
            box_lines.iter().all(|&w| w == box_lines[0]),
            "header box visible widths must match: {:?}",
            box_lines
        );
    }

    #[test]
    fn json_modes_emit_valid_rfc8259_json() {
        let report = sample_report();
        let j1 = render_diagnosis(&report, None, &RenderOptions::json());
        assert!(parse_json(&j1).is_ok());

        let j2 = render_locks(&lock_audit_summary(), &[], &[], &RenderOptions::json());
        assert!(parse_json(&j2).is_ok());

        let j3 = render_drift(None, &[], 50, &[], &RenderOptions::json());
        assert!(parse_json(&j3).is_ok());

        let j4 = render_history(&HistorySummary::default(), &RenderOptions::json());
        assert!(parse_json(&j4).is_ok());
    }
}
