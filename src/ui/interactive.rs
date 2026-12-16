//! Interactive remediation stepper with explicit `y/N` confirmation,
//! `--auto-safe` / `--dry-run` modes, closed-loop verification, and rollback prompts.

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::advisor::history;
use crate::exec::{CommandRunner, run_argv};
use crate::model::{
    Domain, Finding, FixAttempt, FixOutcome, FixSummary, SafetyTier, Severity, Situation, Strategy,
};
use crate::safety::{self, ExecutionPolicy, SafetyError};
use crate::ui::render::{RenderOptions, render_strategy_line};

/// Remediation execution mode selected by CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixMode {
    /// Prompt explicitly `[y/N]` before executing each step.
    Interactive,
    /// Automatically run strictly `SafetyTier::AutoSafe` steps and pause before anything else.
    AutoSafe,
    /// Preview candidate strategies without executing any command.
    DryRun,
}

impl FixMode {
    pub fn label(self) -> &'static str {
        match self {
            FixMode::Interactive => "interactive",
            FixMode::AutoSafe => "auto-safe",
            FixMode::DryRun => "dry-run",
        }
    }
}

/// Configuration for the interactive / semi-automated remediation stepper.
#[derive(Debug, Clone)]
pub struct StepperConfig {
    pub mode: FixMode,
    pub timeout: Duration,
    pub render: RenderOptions,
    pub situation: Situation,
    pub history_path: Option<PathBuf>,
}

enum PromptChoice {
    Yes,
    No,
    SkipFinding,
    QuitAll,
}

/// Walk through root-cause `findings` in deterministic order, applying safety
/// checks, optional user confirmation, closed-loop domain re-probing, and
/// rollback prompts on regression.
pub fn run_remediation<R, W, F>(
    findings: &[Finding],
    runner: &dyn CommandRunner,
    cfg: &StepperConfig,
    input: &mut R,
    output: &mut W,
    mut verify: F,
) -> Vec<FixSummary>
where
    R: BufRead,
    W: Write,
    F: FnMut(Domain) -> Vec<Finding>,
{
    let mut summaries = Vec::with_capacity(findings.len());
    let mut quit_all = false;
    let quiet_stdout = cfg.render.json;

    for finding in findings {
        if quit_all {
            break;
        }

        if !quiet_stdout {
            let _ = writeln!(
                output,
                "\n{} {} [{}::{}]",
                cfg.render.severity_pill(finding.severity),
                cfg.render.bold(&finding.title),
                finding.domain.as_str(),
                finding.id
            );
            if !finding.culprit.is_empty() {
                let _ = writeln!(output, "  Culprit: {}", finding.culprit);
            }
            for ev in finding.evidence.iter().take(3) {
                let _ = writeln!(output, "  * {}", ev);
            }
        }

        let mut summary = FixSummary {
            finding_id: finding.id.clone(),
            finding_title: finding.title.clone(),
            domain: finding.domain,
            resolved: false,
            resolved_by: None,
            rolled_back: false,
            attempts: Vec::new(),
            remaining_findings: vec![finding.id.clone()],
        };

        let initial_severe_ids: BTreeSet<String> = findings
            .iter()
            .filter(|f| f.domain == finding.domain && f.severity >= Severity::Error)
            .map(|f| f.id.clone())
            .collect();

        if finding.strategies.is_empty() {
            if !quiet_stdout {
                let _ = writeln!(
                    output,
                    "  {} No automated strategies defined; inspect manually.",
                    cfg.render.tier_badge(SafetyTier::ManualOnly)
                );
            }
            summaries.push(summary);
            continue;
        }

        for (idx, strat) in finding.strategies.iter().enumerate() {
            // 1. Hard safety invariant validation BEFORE any display/prompt/execution.
            if let Err(err) = safety::validate_strategy(strat) {
                if !quiet_stdout {
                    let _ = writeln!(
                        output,
                        "  {} Strategy '{}' rejected by safety gate: {}",
                        cfg.render.tier_badge(SafetyTier::BlockedLocked),
                        strat.id,
                        err
                    );
                }
                summary.attempts.push(make_attempt(
                    &finding.id,
                    strat,
                    FixOutcome::BlockedSafety,
                    0,
                    false,
                    err.to_string(),
                ));
                continue;
            }

            // 2. Manual-only guidance never executes.
            if strat.tier == SafetyTier::ManualOnly {
                if !quiet_stdout {
                    let mut buf = String::new();
                    render_strategy_line(&mut buf, idx + 1, strat, &cfg.render);
                    let _ = write!(output, "{buf}");
                }
                summary.attempts.push(make_attempt(
                    &finding.id,
                    strat,
                    FixOutcome::ManualRequired,
                    0,
                    false,
                    "manual action required".to_string(),
                ));
                continue;
            }

            // 3. Dry-run mode previews without ever executing.
            if cfg.mode == FixMode::DryRun {
                if !quiet_stdout {
                    let mut buf = String::new();
                    render_strategy_line(&mut buf, idx + 1, strat, &cfg.render);
                    let _ = write!(output, "{buf}");
                }
                summary.attempts.push(make_attempt(
                    &finding.id,
                    strat,
                    FixOutcome::DryRun,
                    0,
                    false,
                    "dry-run preview (not executed)".to_string(),
                ));
                continue;
            }

            // 4. Policy authorization & interactive confirmation.
            let policy = match cfg.mode {
                FixMode::AutoSafe => match safety::authorize_execution(strat, ExecutionPolicy::AutoSafeOnly) {
                    Ok(()) => ExecutionPolicy::AutoSafeOnly,
                    Err(SafetyError::ConfirmationRequired { tier, .. }) => {
                        if !quiet_stdout {
                            let _ = writeln!(
                                output,
                                "  {} Pausing --auto-safe before {} step '{}' (requires explicit confirmation).",
                                cfg.render.outcome_badge(FixOutcome::SkippedPolicy),
                                cfg.render.tier_badge(tier),
                                strat.title
                            );
                        }
                        summary.attempts.push(make_attempt(
                            &finding.id,
                            strat,
                            FixOutcome::SkippedPolicy,
                            0,
                            false,
                            format!(
                                "paused in --auto-safe mode: {} requires interactive confirmation",
                                tier.badge()
                            ),
                        ));
                        // Pause before escalating past AutoSafe steps.
                        break;
                    }
                    Err(err) => {
                        if !quiet_stdout {
                            let _ = writeln!(
                                output,
                                "  {} Blocked: {}",
                                cfg.render.tier_badge(SafetyTier::BlockedLocked),
                                err
                            );
                        }
                        summary.attempts.push(make_attempt(
                            &finding.id,
                            strat,
                            FixOutcome::BlockedSafety,
                            0,
                            false,
                            err.to_string(),
                        ));
                        continue;
                    }
                },
                FixMode::Interactive => {
                    if !quiet_stdout {
                        let mut buf = String::new();
                        render_strategy_line(&mut buf, idx + 1, strat, &cfg.render);
                        let _ = write!(output, "{buf}");
                        if strat.requires_sudo || strat.tier == SafetyTier::ConfirmSudo {
                            let _ = writeln!(
                                output,
                                "           {} Privileged command — verify carefully before confirming.",
                                cfg.render.tier_badge(SafetyTier::ConfirmSudo)
                            );
                        }
                    }

                    match prompt_step(input, output, quiet_stdout) {
                        PromptChoice::Yes => {
                            let p = policy_for_confirmed_tier(strat.tier);
                            if let Err(err) = safety::authorize_execution(strat, p) {
                                if !quiet_stdout {
                                    let _ = writeln!(
                                        output,
                                        "  {} Blocked: {}",
                                        cfg.render.tier_badge(SafetyTier::BlockedLocked),
                                        err
                                    );
                                }
                                summary.attempts.push(make_attempt(
                                    &finding.id,
                                    strat,
                                    FixOutcome::BlockedSafety,
                                    0,
                                    false,
                                    err.to_string(),
                                ));
                                continue;
                            }
                            p
                        }
                        PromptChoice::No => {
                            summary.attempts.push(make_attempt(
                                &finding.id,
                                strat,
                                FixOutcome::SkippedUser,
                                0,
                                false,
                                "declined by user".to_string(),
                            ));
                            continue;
                        }
                        PromptChoice::SkipFinding => {
                            summary.attempts.push(make_attempt(
                                &finding.id,
                                strat,
                                FixOutcome::SkippedUser,
                                0,
                                false,
                                "finding skipped by user".to_string(),
                            ));
                            break;
                        }
                        PromptChoice::QuitAll => {
                            summary.attempts.push(make_attempt(
                                &finding.id,
                                strat,
                                FixOutcome::SkippedUser,
                                0,
                                false,
                                "remediation aborted by user".to_string(),
                            ));
                            quit_all = true;
                            break;
                        }
                    }
                }
                FixMode::DryRun => unreachable!(),
            };

            // 5. Execute authorized command.
            let Some(argv) = strat.cmd.as_deref() else {
                continue;
            };
            if !quiet_stdout {
                let _ = writeln!(
                    output,
                    "  Running {} {} ...",
                    cfg.render.tier_badge(strat.tier),
                    strat.display_cmd().unwrap_or_default()
                );
                let _ = output.flush();
            }

            let start = Instant::now();
            let exec_res = run_argv(runner, argv, cfg.timeout);
            let elapsed_ms = start.elapsed().as_millis() as u64;

            let (cmd_ok, stdout_cap, stderr_cap, exit_code) = match exec_res {
                Ok(out) => (out.success(), out.stdout, out.stderr, out.exit_code),
                Err(err) => {
                    let msg = err.to_string();
                    if !quiet_stdout {
                        let _ = writeln!(
                            output,
                            "  {} Command failed to launch: {}",
                            cfg.render.outcome_badge(FixOutcome::ExecFailed),
                            msg
                        );
                    }
                    summary.attempts.push(FixAttempt {
                        finding_id: finding.id.clone(),
                        strategy_id: strat.id.clone(),
                        strategy_title: strat.title.clone(),
                        tier: strat.tier,
                        command: strat.display_cmd(),
                        outcome: FixOutcome::ExecFailed,
                        stdout: String::new(),
                        stderr: msg.clone(),
                        exit_code: None,
                        elapsed_ms,
                        reverted: false,
                        note: format!("spawn/exec error: {msg}"),
                    });
                    continue;
                }
            };

            // 6. Closed-loop domain verification.
            let post_findings = verify(strat.verify_domain);
            summary.remaining_findings = post_findings.iter().map(|f| f.id.clone()).collect();
            let still_present = post_findings.iter().any(|f| f.id == finding.id);
            let new_critical = post_findings.iter().any(|f| {
                f.severity == Severity::Critical
                    && f.id != finding.id
                    && !initial_severe_ids.contains(&f.id)
            });

            if !still_present && !new_critical {
                if !quiet_stdout {
                    let _ = writeln!(
                        output,
                        "  {} Verified fixed by '{}' ({}ms).",
                        cfg.render.outcome_badge(FixOutcome::Fixed),
                        strat.title,
                        elapsed_ms
                    );
                }
                summary.resolved = true;
                summary.resolved_by = Some(strat.id.clone());
                summary.attempts.push(FixAttempt {
                    finding_id: finding.id.clone(),
                    strategy_id: strat.id.clone(),
                    strategy_title: strat.title.clone(),
                    tier: strat.tier,
                    command: strat.display_cmd(),
                    outcome: FixOutcome::Fixed,
                    stdout: stdout_cap,
                    stderr: stderr_cap,
                    exit_code,
                    elapsed_ms,
                    reverted: false,
                    note: "verified cleared after domain re-probe".to_string(),
                });
                break;
            }

            // 7. Regression or failed reversible step -> offer rollback.
            let mut outcome = if cmd_ok {
                FixOutcome::Unchanged
            } else {
                FixOutcome::ExecFailed
            };
            let mut reverted = false;
            let mut note = if new_critical {
                "regression: new critical finding detected after step".to_string()
            } else if cmd_ok {
                "command succeeded but finding persists; escalating".to_string()
            } else {
                format!(
                    "command exited with code {:?}; finding persists",
                    exit_code
                )
            };

            if (new_critical || !cmd_ok || still_present) && strat.revert.is_some() {
                if let Some(rev_cmd) = strat.revert.as_deref() {
                    let should_revert = if cfg.mode == FixMode::Interactive {
                        prompt_rollback(input, output, rev_cmd, new_critical, quiet_stdout)
                    } else {
                        false
                    };
                    if should_revert {
                        let confirmed_sudo = policy == ExecutionPolicy::ConfirmedSudo;
                        match safety::validate_revert_command(rev_cmd, confirmed_sudo) {
                            Ok(()) => match runner.run("sh", &["-c", rev_cmd], cfg.timeout) {
                                Ok(rout) if rout.success() => {
                                    outcome = FixOutcome::RegressedReverted;
                                    reverted = true;
                                    summary.rolled_back = true;
                                    note = format!("rolled back via '{}'", rev_cmd);
                                    if !quiet_stdout {
                                        let _ = writeln!(
                                            output,
                                            "  {} Rollback succeeded.",
                                            cfg.render.outcome_badge(FixOutcome::RegressedReverted)
                                        );
                                    }
                                }
                                Ok(rout) => {
                                    outcome = FixOutcome::RegressedRevertFailed;
                                    note = format!(
                                        "rollback failed (exit {:?}): {}",
                                        rout.exit_code,
                                        rout.stderr.trim()
                                    );
                                    if !quiet_stdout {
                                        let _ = writeln!(
                                            output,
                                            "  {} {}",
                                            cfg.render
                                                .outcome_badge(FixOutcome::RegressedRevertFailed),
                                            note
                                        );
                                    }
                                }
                                Err(err) => {
                                    outcome = FixOutcome::RegressedRevertFailed;
                                    note = format!("rollback exec error: {err}");
                                }
                            },
                            Err(err) => {
                                outcome = FixOutcome::BlockedSafety;
                                note = format!("rollback blocked by safety gate: {err}");
                            }
                        }
                    }
                }
            } else if !quiet_stdout {
                let _ = writeln!(
                    output,
                    "  {} {}",
                    cfg.render.outcome_badge(outcome),
                    note
                );
            }

            summary.attempts.push(FixAttempt {
                finding_id: finding.id.clone(),
                strategy_id: strat.id.clone(),
                strategy_title: strat.title.clone(),
                tier: strat.tier,
                command: strat.display_cmd(),
                outcome,
                stdout: stdout_cap,
                stderr: stderr_cap,
                exit_code,
                elapsed_ms,
                reverted,
                note,
            });
        }

        if cfg.mode != FixMode::DryRun {
            if let Some(ref hpath) = cfg.history_path {
                if let Err(err) = history::record_fix_summary(hpath, cfg.situation, &summary) {
                    if !quiet_stdout {
                        let _ = writeln!(
                            output,
                            "  {} Failed to append history '{}': {}",
                            cfg.render.severity_pill(Severity::Warning),
                            hpath.display(),
                            err
                        );
                    }
                }
            }
        }

        summaries.push(summary);
    }

    summaries
}

fn policy_for_confirmed_tier(tier: SafetyTier) -> ExecutionPolicy {
    match tier {
        SafetyTier::ReadOnlyProbe | SafetyTier::AutoSafe => ExecutionPolicy::AutoSafeOnly,
        SafetyTier::ConfirmLocal => ExecutionPolicy::ConfirmedLocal,
        SafetyTier::ConfirmRevertable => ExecutionPolicy::ConfirmedRevertable,
        SafetyTier::ConfirmSudo => ExecutionPolicy::ConfirmedSudo,
        SafetyTier::ManualOnly | SafetyTier::BlockedLocked => ExecutionPolicy::DryRun,
    }
}

fn make_attempt(
    finding_id: &str,
    strat: &Strategy,
    outcome: FixOutcome,
    elapsed_ms: u64,
    reverted: bool,
    note: String,
) -> FixAttempt {
    FixAttempt {
        finding_id: finding_id.to_string(),
        strategy_id: strat.id.clone(),
        strategy_title: strat.title.clone(),
        tier: strat.tier,
        command: strat.display_cmd(),
        outcome,
        stdout: String::new(),
        stderr: String::new(),
        exit_code: None,
        elapsed_ms,
        reverted,
        note,
    }
}

fn prompt_step<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    quiet: bool,
) -> PromptChoice {
    if !quiet {
        let _ = write!(output, "  Run this step? [y/N/s(kip)/q(uit)]: ");
        let _ = output.flush();
    }
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) | Err(_) => PromptChoice::No, // EOF defaults safely to No
        Ok(_) => match line.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => PromptChoice::Yes,
            "s" | "skip" => PromptChoice::SkipFinding,
            "q" | "quit" => PromptChoice::QuitAll,
            _ => PromptChoice::No,
        },
    }
}

fn prompt_rollback<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    rev_cmd: &str,
    regressed: bool,
    quiet: bool,
) -> bool {
    if !quiet {
        let reason = if regressed {
            "Regression detected!"
        } else {
            "Step did not resolve the finding."
        };
        let _ = write!(
            output,
            "  {} Run rollback command `{}`? [y/N]: ",
            reason, rev_cmd
        );
        let _ = output.flush();
    }
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CmdOutput, MockRunner};
    use std::io::Cursor;

    fn sample_finding(strategies: Vec<Strategy>) -> Finding {
        Finding {
            id: "dns_stuck".into(),
            domain: Domain::Net,
            severity: Severity::Error,
            title: "DNS stub resolver stuck".into(),
            culprit: "systemd-resolved cache".into(),
            evidence: vec!["127.0.0.53 failed while 1.1.1.1 succeeded".into()],
            causes: vec![],
            strategies,
            suppressed_by: None,
        }
    }

    #[test]
    fn auto_safe_runs_auto_safe_and_pauses_before_sudo_or_revert() {
        let mut runner = MockRunner::new();
        runner.on_cmd("resolvectl", &["flush-caches"], Ok(CmdOutput::ok("")));

        let finding = sample_finding(vec![
            Strategy {
                id: "s1_flush".into(),
                title: "Flush DNS cache".into(),
                rationale: "Non-disruptive".into(),
                tier: SafetyTier::AutoSafe,
                cmd: Some(vec!["resolvectl".into(), "flush-caches".into()]),
                revert: None,
                requires_sudo: false,
                verify_domain: Domain::Net,
                estimated_secs: 1,
            },
            Strategy {
                id: "s2_revertable".into(),
                title: "Toggle profile DNS".into(),
                rationale: "Reversible change".into(),
                tier: SafetyTier::ConfirmRevertable,
                cmd: Some(vec!["nmcli".into(), "con".into(), "up".into(), "Home".into()]),
                revert: Some("nmcli con down Home".into()),
                requires_sudo: false,
                verify_domain: Domain::Net,
                estimated_secs: 3,
            },
            Strategy {
                id: "s3_sudo".into(),
                title: "Restart resolved".into(),
                rationale: "Privileged".into(),
                tier: SafetyTier::ConfirmSudo,
                cmd: Some(vec![
                    "sudo".into(),
                    "systemctl".into(),
                    "restart".into(),
                    "systemd-resolved".into(),
                ]),
                revert: None,
                requires_sudo: true,
                verify_domain: Domain::Net,
                estimated_secs: 2,
            },
        ]);

        let cfg = StepperConfig {
            mode: FixMode::AutoSafe,
            timeout: Duration::from_secs(2),
            render: RenderOptions::plain(false),
            situation: Situation::HomeLan,
            history_path: None,
        };

        let mut input = Cursor::new(b"" as &[u8]);
        let mut output = Vec::new();
        // Verify returns finding still present so solver tries to escalate and MUST pause!
        let f_clone = finding.clone();
        let sums = run_remediation(
            &[finding],
            &runner,
            &cfg,
            &mut input,
            &mut output,
            |_d| vec![f_clone.clone()],
        );

        assert!(runner.was_called("resolvectl"));
        assert!(!runner.was_called("nmcli"), "revertable step must NEVER run in --auto-safe");
        assert!(!runner.was_called("sudo"), "sudo step must NEVER run in --auto-safe");
        assert_eq!(sums[0].attempts.len(), 2);
        assert_eq!(sums[0].attempts[0].outcome, FixOutcome::Unchanged);
        assert_eq!(sums[0].attempts[1].outcome, FixOutcome::SkippedPolicy);
    }

    #[test]
    fn interactive_defaults_to_no_on_eof_and_executes_rollback_when_confirmed() {
        let mut runner = MockRunner::new();
        runner
            .on_cmd("nmcli", &["con", "up", "Home"], Ok(CmdOutput::ok("")))
            .on_cmd("sh", &["-c", "nmcli con down Home"], Ok(CmdOutput::ok("")));

        let finding = sample_finding(vec![Strategy {
            id: "s_rev".into(),
            title: "Bounce Home profile".into(),
            rationale: "Reversible".into(),
            tier: SafetyTier::ConfirmRevertable,
            cmd: Some(vec!["nmcli".into(), "con".into(), "up".into(), "Home".into()]),
            revert: Some("nmcli con down Home".into()),
            requires_sudo: false,
            verify_domain: Domain::Net,
            estimated_secs: 2,
        }]);

        let cfg = StepperConfig {
            mode: FixMode::Interactive,
            timeout: Duration::from_secs(2),
            render: RenderOptions::plain(false),
            situation: Situation::HomeLan,
            history_path: None,
        };

        // 1. EOF must NOT run anything.
        let mut eof_in = Cursor::new(b"" as &[u8]);
        let mut out1 = Vec::new();
        let f_keep = finding.clone();
        let s1 = run_remediation(
            std::slice::from_ref(&finding),
            &runner,
            &cfg,
            &mut eof_in,
            &mut out1,
            |_| vec![f_keep.clone()],
        );
        assert!(!runner.was_called("nmcli"));
        assert_eq!(s1[0].attempts[0].outcome, FixOutcome::SkippedUser);

        // 2. Confirm step ("y") -> regression appears -> confirm rollback ("y").
        let mut yes_in = Cursor::new(b"y\ny\n" as &[u8]);
        let mut out2 = Vec::new();
        let s2 = run_remediation(&[finding], &runner, &cfg, &mut yes_in, &mut out2, |_| {
            vec![Finding {
                id: "new_critical_outage".into(),
                domain: Domain::Net,
                severity: Severity::Critical,
                title: "Link collapsed".into(),
                culprit: "bounce".into(),
                evidence: vec![],
                causes: vec![],
                strategies: vec![],
                suppressed_by: None,
            }]
        });
        assert!(runner.was_called("nmcli"));
        assert!(runner.was_called("sh"));
        assert!(s2[0].rolled_back);
        assert_eq!(s2[0].attempts[0].outcome, FixOutcome::RegressedReverted);
    }

    #[test]
    fn blocks_thermal_lock_strategy_even_if_confirmed() {
        let runner = MockRunner::new();
        let finding = sample_finding(vec![Strategy {
            id: "evil_fan".into(),
            title: "Stop fan override".into(),
            rationale: "Should be blocked".into(),
            tier: SafetyTier::ConfirmSudo,
            cmd: Some(vec![
                "sudo".into(),
                "systemctl".into(),
                "stop".into(),
                "dell-fan-override".into(),
            ]),
            revert: None,
            requires_sudo: true,
            verify_domain: Domain::Hardware,
            estimated_secs: 1,
        }]);

        let cfg = StepperConfig {
            mode: FixMode::Interactive,
            timeout: Duration::from_secs(2),
            render: RenderOptions::plain(false),
            situation: Situation::HomeLan,
            history_path: None,
        };

        let mut yes_in = Cursor::new(b"y\n" as &[u8]);
        let mut out = Vec::new();
        let sums = run_remediation(&[finding], &runner, &cfg, &mut yes_in, &mut out, |_| vec![]);
        assert!(runner.calls().is_empty(), "blocked strategy must NEVER spawn");
        assert_eq!(sums[0].attempts[0].outcome, FixOutcome::BlockedSafety);
    }
}
