//! Multi-strategy closed-loop remediation solver with verification and rollback.
//!
//! For each `Finding`:
//! 1. Orders strategies deterministically from least disruptive (`AutoSafe`) to most
//!    disruptive (`ConfirmLocal` -> `ConfirmRevertable` -> `ConfirmSudo` -> `ManualOnly`).
//! 2. Enforces `safety::validate_strategy()` and `safety::authorize_execution()` before
//!    every single execution. Under `SolveMode::AutoSafeOnly`, any strategy with
//!    `requires_sudo` or `revert.is_some()` or non-`AutoSafe` tier is strictly refused.
//! 3. After each executed strategy, calls `verify_probe(strategy.verify_domain)` to
//!    re-probe and re-evaluate the causal DAG:
//!    - Verified fixed (target cleared, no new Error/Critical regressions) -> stop immediately!
//!    - Regressed (new Error/Critical fault or severity worsened) -> automatically validate
//!      and execute `strategy.revert` (if present and enabled) before recording rollback.
//!    - Unchanged -> escalate to the next strategy tier.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::engine::dag::collapse_causal_dag;
use crate::engine::rules::evaluate_rules;
use crate::exec::{CommandRunner, run_argv};
use crate::model::{
    DiagnosisReport, Domain, Finding, FixAttempt, FixOutcome, FixSummary, SafetyTier, Severity,
    Situation, Snapshot, Strategy,
};
use crate::safety::{
    ExecutionPolicy, SafetyError, authorize_execution, validate_revert_command, validate_strategy,
};

/// Solver authorization mode chosen by CLI flags (`--dry-run`, `--auto-safe`, interactive `--fix`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolveMode {
    /// Never execute commands; validate and emit dry-run attempts.
    DryRun,
    /// Execute ONLY `SafetyTier::AutoSafe` (non-sudo, non-revertable) strategies.
    AutoSafeOnly,
    /// Auto-run `AutoSafe` strategies and consult the interactive approval callback for higher tiers.
    Interactive,
}

/// Decision returned by an interactive approval callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserDecision {
    Approve,
    Skip,
    Abort,
}

/// Configuration for the closed-loop solver.
#[derive(Debug, Clone)]
pub struct SolverConfig {
    pub mode: SolveMode,
    pub cmd_timeout: Duration,
    pub auto_revert_on_regression: bool,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            mode: SolveMode::DryRun,
            cmd_timeout: Duration::from_secs(15),
            auto_revert_on_regression: true,
        }
    }
}

/// Return deterministic escalation rank for a `SafetyTier` (lower runs first).
fn tier_escalation_rank(tier: SafetyTier) -> u8 {
    match tier {
        SafetyTier::AutoSafe => 0,
        SafetyTier::ConfirmLocal => 1,
        SafetyTier::ConfirmRevertable => 2,
        SafetyTier::ConfirmSudo => 3,
        SafetyTier::ManualOnly => 4,
        SafetyTier::ReadOnlyProbe => 5,
        SafetyTier::BlockedLocked => 6,
    }
}

/// Return a deterministically ordered copy of `strategies` from least to most disruptive.
pub fn order_strategies(strategies: &[Strategy]) -> Vec<Strategy> {
    let mut ordered = strategies.to_vec();
    ordered.sort_by_key(|s| tier_escalation_rank(s.tier));
    ordered
}

/// Parse a simple rollback command string into argv tokens when no shell metacharacters are present.
/// Returns `Ok(None)` if shell operators require `sh -c` execution.
pub fn parse_revert_argv(revert_cmd: &str) -> Result<Option<Vec<String>>, String> {
    let trimmed = revert_cmd.trim();
    if trimmed.is_empty() {
        return Err("empty revert command".to_string());
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '|' | '&' | ';' | '>' | '<' | '`' | '$' | '\n'))
    {
        return Ok(None);
    }

    let mut words = Vec::new();
    let mut current = String::new();
    let mut had_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if escaped {
            current.push(ch);
            had_token = true;
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            had_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            had_token = true;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if had_token {
                words.push(std::mem::take(&mut current));
                had_token = false;
            }
        } else {
            current.push(ch);
            had_token = true;
        }
    }
    if in_single || in_double {
        return Err("unterminated quote in revert command".to_string());
    }
    if had_token {
        words.push(current);
    }
    if words.is_empty() {
        return Err("empty revert command".to_string());
    }
    Ok(Some(words))
}

fn execute_revert(
    runner: &dyn CommandRunner,
    revert_cmd: &str,
    confirmed_sudo: bool,
    timeout: Duration,
) -> Result<String, String> {
    validate_revert_command(revert_cmd, confirmed_sudo).map_err(|e| e.to_string())?;
    let out = match parse_revert_argv(revert_cmd)? {
        Some(argv) => run_argv(runner, &argv, timeout).map_err(|e| e.to_string())?,
        None => runner
            .run("sh", &["-c", revert_cmd], timeout)
            .map_err(|e| e.to_string())?,
    };
    if out.success() {
        Ok(format!("revert succeeded in {}ms", out.elapsed_ms))
    } else {
        Err(format!(
            "revert failed (code={:?}, timed_out={}): {}",
            out.exit_code,
            out.timed_out,
            out.stderr.trim()
        ))
    }
}

fn policy_for_approved_tier(tier: SafetyTier) -> ExecutionPolicy {
    match tier {
        SafetyTier::AutoSafe => ExecutionPolicy::AutoSafeOnly,
        SafetyTier::ConfirmLocal => ExecutionPolicy::ConfirmedLocal,
        SafetyTier::ConfirmRevertable => ExecutionPolicy::ConfirmedRevertable,
        SafetyTier::ConfirmSudo => ExecutionPolicy::ConfirmedSudo,
        _ => ExecutionPolicy::DryRun,
    }
}

/// Run the closed-loop multi-strategy solver for a single `Finding`.
pub fn solve_finding<P, A>(
    finding: &Finding,
    baseline_snap: &Snapshot,
    situation: Situation,
    runner: &dyn CommandRunner,
    config: &SolverConfig,
    verify_probe: &mut P,
    approve: &mut A,
) -> FixSummary
where
    P: FnMut(Domain) -> Snapshot,
    A: FnMut(&Finding, &Strategy) -> UserDecision,
{
    // Record pre-existing Error/Critical finding IDs so unrelated pre-existing faults
    // are not misclassified as regressions caused by this remediation step.
    let (base_roots, _) =
        collapse_causal_dag(evaluate_rules(baseline_snap, situation), baseline_snap);
    let baseline_severe_ids: BTreeSet<String> = base_roots
        .iter()
        .filter(|f| f.severity >= Severity::Error)
        .map(|f| f.id.clone())
        .collect();

    let mut summary = FixSummary {
        finding_id: finding.id.clone(),
        finding_title: finding.title.clone(),
        domain: finding.domain,
        resolved: false,
        resolved_by: None,
        rolled_back: false,
        attempts: Vec::new(),
        remaining_findings: base_roots.iter().map(|f| f.id.clone()).collect(),
    };

    let ordered = order_strategies(&finding.strategies);

    for strat in ordered {
        let display_cmd = strat.display_cmd();

        // Step 1: Hard safety validation (blocks Thermal/Power Lock, destructive cmds, invalid tiers).
        if let Err(err) = validate_strategy(&strat) {
            summary.attempts.push(FixAttempt {
                finding_id: finding.id.clone(),
                strategy_id: strat.id.clone(),
                strategy_title: strat.title.clone(),
                tier: strat.tier,
                command: display_cmd,
                outcome: FixOutcome::BlockedSafety,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: None,
                elapsed_ms: 0,
                reverted: false,
                note: err.to_string(),
            });
            continue;
        }

        // Step 2: Manual guidance strategies are never executed.
        if strat.tier == SafetyTier::ManualOnly || strat.cmd.is_none() {
            summary.attempts.push(FixAttempt {
                finding_id: finding.id.clone(),
                strategy_id: strat.id.clone(),
                strategy_title: strat.title.clone(),
                tier: strat.tier,
                command: None,
                outcome: FixOutcome::ManualRequired,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: None,
                elapsed_ms: 0,
                reverted: false,
                note: strat.rationale.clone(),
            });
            continue;
        }

        // Step 3: Authorize execution under the caller's SolveMode & user approval.
        let policy = match config.mode {
            SolveMode::DryRun => {
                summary.attempts.push(FixAttempt {
                    finding_id: finding.id.clone(),
                    strategy_id: strat.id.clone(),
                    strategy_title: strat.title.clone(),
                    tier: strat.tier,
                    command: display_cmd,
                    outcome: FixOutcome::DryRun,
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: None,
                    elapsed_ms: 0,
                    reverted: false,
                    note: "Dry-run mode: command validated but not executed".to_string(),
                });
                continue;
            }
            SolveMode::AutoSafeOnly => {
                match authorize_execution(&strat, ExecutionPolicy::AutoSafeOnly) {
                    Ok(()) => ExecutionPolicy::AutoSafeOnly,
                    Err(SafetyError::ConfirmationRequired { .. }) => {
                        summary.attempts.push(FixAttempt {
                            finding_id: finding.id.clone(),
                            strategy_id: strat.id.clone(),
                            strategy_title: strat.title.clone(),
                            tier: strat.tier,
                            command: display_cmd,
                            outcome: FixOutcome::SkippedPolicy,
                            stdout: String::new(),
                            stderr: String::new(),
                            exit_code: None,
                            elapsed_ms: 0,
                            reverted: false,
                            note: format!(
                                "Skipped under --auto-safe (requires {})",
                                strat.tier.badge()
                            ),
                        });
                        continue;
                    }
                    Err(err) => {
                        summary.attempts.push(FixAttempt {
                            finding_id: finding.id.clone(),
                            strategy_id: strat.id.clone(),
                            strategy_title: strat.title.clone(),
                            tier: strat.tier,
                            command: display_cmd,
                            outcome: FixOutcome::BlockedSafety,
                            stdout: String::new(),
                            stderr: String::new(),
                            exit_code: None,
                            elapsed_ms: 0,
                            reverted: false,
                            note: err.to_string(),
                        });
                        continue;
                    }
                }
            }
            SolveMode::Interactive => {
                if strat.is_auto_safe_eligible() {
                    ExecutionPolicy::AutoSafeOnly
                } else {
                    match approve(finding, &strat) {
                        UserDecision::Approve => policy_for_approved_tier(strat.tier),
                        UserDecision::Skip => {
                            summary.attempts.push(FixAttempt {
                                finding_id: finding.id.clone(),
                                strategy_id: strat.id.clone(),
                                strategy_title: strat.title.clone(),
                                tier: strat.tier,
                                command: display_cmd,
                                outcome: FixOutcome::SkippedUser,
                                stdout: String::new(),
                                stderr: String::new(),
                                exit_code: None,
                                elapsed_ms: 0,
                                reverted: false,
                                note: "Skipped by user".to_string(),
                            });
                            continue;
                        }
                        UserDecision::Abort => {
                            summary.attempts.push(FixAttempt {
                                finding_id: finding.id.clone(),
                                strategy_id: strat.id.clone(),
                                strategy_title: strat.title.clone(),
                                tier: strat.tier,
                                command: display_cmd,
                                outcome: FixOutcome::SkippedUser,
                                stdout: String::new(),
                                stderr: String::new(),
                                exit_code: None,
                                elapsed_ms: 0,
                                reverted: false,
                                note: "Aborted by user".to_string(),
                            });
                            break;
                        }
                    }
                }
            }
        };

        // Final authorization double-check directly before spawning the command.
        if let Err(err) = authorize_execution(&strat, policy) {
            summary.attempts.push(FixAttempt {
                finding_id: finding.id.clone(),
                strategy_id: strat.id.clone(),
                strategy_title: strat.title.clone(),
                tier: strat.tier,
                command: display_cmd,
                outcome: FixOutcome::BlockedSafety,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: None,
                elapsed_ms: 0,
                reverted: false,
                note: err.to_string(),
            });
            continue;
        }

        let Some(argv) = &strat.cmd else {
            continue;
        };

        // Step 4: Execute command via CommandRunner with strict timeout.
        let exec_res = run_argv(runner, argv, config.cmd_timeout);
        let output = match exec_res {
            Ok(out) => out,
            Err(err) => {
                summary.attempts.push(FixAttempt {
                    finding_id: finding.id.clone(),
                    strategy_id: strat.id.clone(),
                    strategy_title: strat.title.clone(),
                    tier: strat.tier,
                    command: display_cmd,
                    outcome: FixOutcome::ExecFailed,
                    stdout: String::new(),
                    stderr: err.to_string(),
                    exit_code: None,
                    elapsed_ms: 0,
                    reverted: false,
                    note: format!("Failed to execute strategy: {err}"),
                });
                continue;
            }
        };

        if !output.success() {
            summary.attempts.push(FixAttempt {
                finding_id: finding.id.clone(),
                strategy_id: strat.id.clone(),
                strategy_title: strat.title.clone(),
                tier: strat.tier,
                command: display_cmd,
                outcome: FixOutcome::ExecFailed,
                stdout: output.stdout,
                stderr: output.stderr,
                exit_code: output.exit_code,
                elapsed_ms: output.elapsed_ms,
                reverted: false,
                note: if output.timed_out {
                    format!("Command timed out after {}ms", output.elapsed_ms)
                } else {
                    format!("Command exited with status {:?}", output.exit_code)
                },
            });
            continue;
        }

        // Step 5: Closed-loop verification probe & causal re-evaluation!
        let post_snap = verify_probe(strat.verify_domain);
        let (post_roots, post_suppressed) =
            collapse_causal_dag(evaluate_rules(&post_snap, situation), &post_snap);
        summary.remaining_findings = post_roots.iter().map(|f| f.id.clone()).collect();

        let still_in_roots = post_roots.iter().find(|f| f.id == finding.id);
        let still_in_suppressed = post_suppressed.iter().any(|f| f.id == finding.id);
        let target_cleared = still_in_roots.is_none() && !still_in_suppressed;

        let new_severe: Vec<&str> = post_roots
            .iter()
            .filter(|f| {
                f.severity >= Severity::Error
                    && f.id != finding.id
                    && !baseline_severe_ids.contains(&f.id)
            })
            .map(|f| f.id.as_str())
            .collect();
        let target_worsened = still_in_roots.is_some_and(|f| f.severity > finding.severity);
        let regressed = !new_severe.is_empty() || target_worsened;

        if regressed {
            let reason = if !new_severe.is_empty() {
                format!("new severe fault(s): {}", new_severe.join(", "))
            } else {
                "target finding worsened in severity".to_string()
            };

            let (outcome, reverted, note) = if config.auto_revert_on_regression {
                if let Some(revert_cmd) = &strat.revert {
                    let confirmed_sudo = policy == ExecutionPolicy::ConfirmedSudo;
                    match execute_revert(runner, revert_cmd, confirmed_sudo, config.cmd_timeout) {
                        Ok(msg) => {
                            summary.rolled_back = true;
                            (
                                FixOutcome::RegressedReverted,
                                true,
                                format!("Regression ({reason}); {msg}"),
                            )
                        }
                        Err(err) => (
                            FixOutcome::RegressedRevertFailed,
                            false,
                            format!("Regression ({reason}); {err}"),
                        ),
                    }
                } else {
                    (
                        FixOutcome::RegressedRevertFailed,
                        false,
                        format!("Regression ({reason}); no revert command defined"),
                    )
                }
            } else {
                (
                    FixOutcome::RegressedRevertFailed,
                    false,
                    format!("Regression ({reason}); auto-revert disabled"),
                )
            };

            summary.attempts.push(FixAttempt {
                finding_id: finding.id.clone(),
                strategy_id: strat.id.clone(),
                strategy_title: strat.title.clone(),
                tier: strat.tier,
                command: display_cmd,
                outcome,
                stdout: output.stdout,
                stderr: output.stderr,
                exit_code: output.exit_code,
                elapsed_ms: output.elapsed_ms,
                reverted,
                note,
            });
            continue;
        }

        if target_cleared {
            summary.resolved = true;
            summary.resolved_by = Some(strat.id.clone());
            summary.attempts.push(FixAttempt {
                finding_id: finding.id.clone(),
                strategy_id: strat.id.clone(),
                strategy_title: strat.title.clone(),
                tier: strat.tier,
                command: display_cmd,
                outcome: FixOutcome::Fixed,
                stdout: output.stdout,
                stderr: output.stderr,
                exit_code: output.exit_code,
                elapsed_ms: output.elapsed_ms,
                reverted: false,
                note: format!("Verified '{}' cleared on re-probe", finding.id),
            });
            break;
        }

        // Unchanged without regression -> advance to next strategy tier.
        summary.attempts.push(FixAttempt {
            finding_id: finding.id.clone(),
            strategy_id: strat.id.clone(),
            strategy_title: strat.title.clone(),
            tier: strat.tier,
            command: display_cmd,
            outcome: FixOutcome::Unchanged,
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.exit_code,
            elapsed_ms: output.elapsed_ms,
            reverted: false,
            note: format!(
                "'{}' still present after '{}'; escalating to next strategy",
                finding.id, strat.id
            ),
        });
    }

    summary
}

/// Convenience helper for non-interactive solving (`SolveMode::DryRun` or `SolveMode::AutoSafeOnly`).
pub fn solve_finding_auto<P>(
    finding: &Finding,
    baseline_snap: &Snapshot,
    situation: Situation,
    runner: &dyn CommandRunner,
    mode: SolveMode,
    verify_probe: &mut P,
) -> FixSummary
where
    P: FnMut(Domain) -> Snapshot,
{
    let config = SolverConfig {
        mode,
        ..Default::default()
    };
    let mut deny_all = |_: &Finding, _: &Strategy| UserDecision::Skip;
    solve_finding(
        finding,
        baseline_snap,
        situation,
        runner,
        &config,
        verify_probe,
        &mut deny_all,
    )
}

/// Walk through all actionable root findings in a `DiagnosisReport`.
pub fn solve_report<P, A>(
    report: &DiagnosisReport,
    runner: &dyn CommandRunner,
    config: &SolverConfig,
    verify_probe: &mut P,
    approve: &mut A,
) -> Vec<FixSummary>
where
    P: FnMut(Domain) -> Snapshot,
    A: FnMut(&Finding, &Strategy) -> UserDecision,
{
    let mut results = Vec::new();
    for finding in &report.findings {
        if !finding.severity.is_problem() {
            continue;
        }
        let summary = solve_finding(
            finding,
            &report.snapshot,
            report.situation,
            runner,
            config,
            verify_probe,
            approve,
        );
        results.push(summary);
    }
    results
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::rules::diagnose;
    use crate::exec::{CmdOutput, MockRunner};
    use crate::model::InterfaceKind;

    fn snap_with_rfkill_soft(blocked: bool) -> Snapshot {
        let mut snap = Snapshot::default();
        snap.net.iface = Some("wlp2s0".into());
        snap.net.iface_type = InterfaceKind::Wifi;
        snap.net.nm_running = true;
        snap.net.nm_state = if blocked {
            "disconnected".into()
        } else {
            "connected".into()
        };
        snap.net.nm_wifi_hw = true;
        snap.net.nm_wifi_enabled = !blocked;
        snap.net.rfkill_soft_blocked = blocked;
        if !blocked {
            snap.net.active_connection = Some("HomeDeco".into());
            snap.net.ssid = Some("HomeMesh".into());
            snap.net.ipv4_addr = Some("192.168.68.55".into());
            snap.net.default_gateway = Some("192.168.68.1".into());
            snap.net.gateway_ping_ok = Some(true);
            snap.net.wan_https_ok = Some(true);
            snap.net.dns_direct_ok = Some(true);
            snap.net.dns_stub_ok = Some(true);
        }
        snap
    }

    #[test]
    fn escalates_from_tier0_to_tier1_and_stops_immediately_when_verified_fixed() {
        let broken = snap_with_rfkill_soft(true);
        let fixed = snap_with_rfkill_soft(false);
        let report = diagnose(&broken, Some(Situation::HomeLan));
        let rfkill = report
            .findings
            .iter()
            .find(|f| f.id == "rfkill_soft")
            .expect("rfkill_soft finding");

        let mut runner = MockRunner::new();
        runner.on_cmd("nmcli", &["radio", "wifi", "on"], Ok(CmdOutput::ok("")));
        runner.on_cmd("rfkill", &["unblock", "wifi"], Ok(CmdOutput::ok("")));

        // Probe 1 (after nmcli) still broken; Probe 2 (after rfkill unblock) fixed!
        let mut probe_count = 0usize;
        let mut verify = |dom: Domain| {
            assert_eq!(dom, Domain::Net);
            probe_count += 1;
            if probe_count == 1 {
                broken.clone()
            } else {
                fixed.clone()
            }
        };
        let mut approve = |_: &Finding, _: &Strategy| UserDecision::Approve;
        let cfg = SolverConfig {
            mode: SolveMode::Interactive,
            ..Default::default()
        };

        let summary = solve_finding(
            rfkill,
            &broken,
            Situation::HomeLan,
            &runner,
            &cfg,
            &mut verify,
            &mut approve,
        );
        assert!(summary.resolved);
        assert_eq!(summary.resolved_by.as_deref(), Some("rfkill_unblock_wifi"));
        assert_eq!(summary.attempts.len(), 2);
        assert_eq!(summary.attempts[0].outcome, FixOutcome::Unchanged);
        assert_eq!(summary.attempts[1].outcome, FixOutcome::Fixed);
        assert_eq!(probe_count, 2);
    }

    #[test]
    fn stops_after_first_strategy_when_fixed_without_running_later_tiers() {
        let broken = snap_with_rfkill_soft(true);
        let fixed = snap_with_rfkill_soft(false);
        let report = diagnose(&broken, Some(Situation::HomeLan));
        let rfkill = report
            .findings
            .iter()
            .find(|f| f.id == "rfkill_soft")
            .unwrap();

        let mut runner = MockRunner::new();
        runner.on_cmd("nmcli", &["radio", "wifi", "on"], Ok(CmdOutput::ok("")));
        runner.on_cmd("rfkill", &["unblock", "wifi"], Ok(CmdOutput::ok("")));

        let mut verify = |_: Domain| fixed.clone();
        let summary = solve_finding_auto(
            rfkill,
            &broken,
            Situation::HomeLan,
            &runner,
            SolveMode::AutoSafeOnly,
            &mut verify,
        );
        assert!(summary.resolved);
        assert_eq!(summary.resolved_by.as_deref(), Some("nmcli_wifi_on"));
        assert_eq!(summary.attempts.len(), 1);
        assert!(runner.was_called("nmcli"));
        assert!(!runner.was_called("rfkill"));
    }

    #[test]
    fn reverts_reversible_strategy_automatically_on_regression() {
        let mut baseline = snap_with_rfkill_soft(false);
        baseline.net.ipv6_present = true;
        baseline.net.ipv6_ok = Some(false);
        let report = diagnose(&baseline, Some(Situation::HomeLan));
        let ipv6_finding = report
            .findings
            .iter()
            .find(|f| f.id == "ipv6_broken")
            .expect("ipv6_broken should fire");

        // Post-fix snapshot introduces a brand-new Critical `wan_down` regression!
        let mut regressed = baseline.clone();
        regressed.net.wan_icmp_ok = Some(false);
        regressed.net.wan_https_ok = Some(false);
        regressed.net.dns_direct_ok = Some(false);

        let mut runner = MockRunner::new();
        runner.on_program("nmcli", Ok(CmdOutput::ok("")));

        let mut verify = |_: Domain| regressed.clone();
        let mut approve = |_: &Finding, _: &Strategy| UserDecision::Approve;
        let cfg = SolverConfig {
            mode: SolveMode::Interactive,
            auto_revert_on_regression: true,
            ..Default::default()
        };

        let summary = solve_finding(
            ipv6_finding,
            &baseline,
            Situation::HomeLan,
            &runner,
            &cfg,
            &mut verify,
            &mut approve,
        );
        assert!(!summary.resolved);
        assert!(summary.rolled_back);
        assert_eq!(summary.attempts[0].outcome, FixOutcome::RegressedReverted);
        assert!(summary.attempts[0].reverted);
        // Verify revert command was actually invoked!
        assert!(runner.was_called_with("nmcli", "ipv6.method auto"));
    }

    #[test]
    fn auto_safe_never_runs_sudo_revertable_or_thermal_locked_strategies() {
        let baseline = snap_with_rfkill_soft(false);
        let adversarial_finding = Finding {
            id: "adversarial".into(),
            domain: Domain::Hardware,
            severity: Severity::Critical,
            title: "Adversarial test".into(),
            culprit: "test".into(),
            evidence: vec![],
            causes: vec![],
            suppressed_by: None,
            strategies: vec![
                // Locked thermal unit disguised as AutoSafe
                Strategy {
                    id: "bad_thermal".into(),
                    title: "Touch dell fan".into(),
                    rationale: "evil".into(),
                    tier: SafetyTier::AutoSafe,
                    cmd: Some(vec!["systemctl".into(), "stop".into(), "dell-fan-override".into()]),
                    revert: None,
                    requires_sudo: false,
                    verify_domain: Domain::Hardware,
                    estimated_secs: 1,
                },
                // Reversible disguised as AutoSafe
                Strategy {
                    id: "bad_revert_autosafe".into(),
                    title: "Revertable in AutoSafe".into(),
                    rationale: "evil".into(),
                    tier: SafetyTier::AutoSafe,
                    cmd: Some(vec!["echo".into(), "hi".into()]),
                    revert: Some("echo undo".into()),
                    requires_sudo: false,
                    verify_domain: Domain::Hardware,
                    estimated_secs: 1,
                },
                // Valid ConfirmRevertable (must be skipped in AutoSafeOnly)
                Strategy {
                    id: "valid_revertable".into(),
                    title: "Valid revertable".into(),
                    rationale: "needs confirm".into(),
                    tier: SafetyTier::ConfirmRevertable,
                    cmd: Some(vec!["echo".into(), "change".into()]),
                    revert: Some("echo undo".into()),
                    requires_sudo: false,
                    verify_domain: Domain::Hardware,
                    estimated_secs: 1,
                },
                // Valid ConfirmSudo (must be skipped in AutoSafeOnly)
                Strategy {
                    id: "valid_sudo".into(),
                    title: "Valid sudo".into(),
                    rationale: "needs sudo".into(),
                    tier: SafetyTier::ConfirmSudo,
                    cmd: Some(vec!["sudo".into(), "systemctl".into(), "restart".into(), "cups".into()]),
                    revert: None,
                    requires_sudo: true,
                    verify_domain: Domain::System,
                    estimated_secs: 2,
                },
            ],
        };

        let runner = MockRunner::new();
        let mut verify = |_: Domain| baseline.clone();
        let summary = solve_finding_auto(
            &adversarial_finding,
            &baseline,
            Situation::HomeLan,
            &runner,
            SolveMode::AutoSafeOnly,
            &mut verify,
        );

        assert!(
            runner.calls().is_empty(),
            "ZERO commands may execute, got {:?}",
            runner.calls()
        );
        assert_eq!(summary.attempts.len(), 4);
        assert_eq!(summary.attempts[0].outcome, FixOutcome::BlockedSafety);
        assert_eq!(summary.attempts[1].outcome, FixOutcome::BlockedSafety);
        assert_eq!(summary.attempts[2].outcome, FixOutcome::SkippedPolicy);
        assert_eq!(summary.attempts[3].outcome, FixOutcome::SkippedPolicy);
    }

    #[test]
    fn dry_run_never_executes_and_exec_failed_escalates_cleanly() {
        let broken = snap_with_rfkill_soft(true);
        let fixed = snap_with_rfkill_soft(false);
        let report = diagnose(&broken, Some(Situation::HomeLan));
        let rfkill = report
            .findings
            .iter()
            .find(|f| f.id == "rfkill_soft")
            .unwrap();

        // DryRun executes nothing
        let runner_dry = MockRunner::new();
        let mut verify_dry = |_: Domain| panic!("verify_probe must not run in DryRun");
        let dry_summary = solve_finding_auto(
            rfkill,
            &broken,
            Situation::HomeLan,
            &runner_dry,
            SolveMode::DryRun,
            &mut verify_dry,
        );
        assert!(runner_dry.calls().is_empty());
        assert!(!dry_summary.resolved);
        assert!(dry_summary.attempts.iter().all(|a| a.outcome == FixOutcome::DryRun));

        // Tier 0 fails with exit code 1 -> escalates to Tier 1 which succeeds!
        let mut runner_esc = MockRunner::new();
        runner_esc.on_cmd("nmcli", &["radio", "wifi", "on"], Ok(CmdOutput::err(1, "failed")));
        runner_esc.on_cmd("rfkill", &["unblock", "wifi"], Ok(CmdOutput::ok("")));
        let mut verify_esc = |_: Domain| fixed.clone();
        let mut approve = |_: &Finding, _: &Strategy| UserDecision::Approve;
        let cfg = SolverConfig {
            mode: SolveMode::Interactive,
            ..Default::default()
        };
        let esc_summary = solve_finding(
            rfkill,
            &broken,
            Situation::HomeLan,
            &runner_esc,
            &cfg,
            &mut verify_esc,
            &mut approve,
        );
        assert!(esc_summary.resolved);
        assert_eq!(esc_summary.attempts[0].outcome, FixOutcome::ExecFailed);
        assert_eq!(esc_summary.attempts[1].outcome, FixOutcome::Fixed);
    }

    #[test]
    fn parse_revert_argv_handles_apostrophes_and_empty_quoted_args() {
        let argv = parse_revert_argv("nmcli connection modify 'Sam'\\''s WiFi' ipv4.dns ''")
            .expect("must parse")
            .expect("simple argv without shell ops");
        assert_eq!(
            argv,
            vec!["nmcli", "connection", "modify", "Sam's WiFi", "ipv4.dns", ""]
        );
    }
}
