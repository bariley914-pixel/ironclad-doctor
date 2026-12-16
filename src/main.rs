//! CLI entry point for `ironclad-doctor` — zero-dependency deterministic system
//! diagnostician, causal problem solver, and situational optimizer for IRONCLAD-01.

use std::env;
use std::io;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use ironclad_doctor::advisor::{baseline, history, optimize};
use ironclad_doctor::engine::{router, rules};
use ironclad_doctor::exec::{CommandRunner, RealRunner};
use ironclad_doctor::model::{
    Domain, JsonValue, Severity, Situation, Snapshot, ToJson, current_epoch_secs,
};
use ironclad_doctor::probes;
use ironclad_doctor::safety;
use ironclad_doctor::ui::interactive::{FixMode, StepperConfig, run_remediation};
use ironclad_doctor::ui::render::{
    RenderOptions, VERSION, render_diagnosis, render_drift, render_fix_summaries, render_history,
    render_locks, render_optimizations,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Scan,
    Solve {
        problem: String,
        action: Option<FixMode>,
    },
    Fix {
        mode: FixMode,
    },
    Optimize,
    BaselineSave,
    BaselineDrift,
    History,
    Locks,
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    command: Command,
    json: bool,
    plain: bool,
    verbose: bool,
    domains: Vec<Domain>,
    situation: Option<Situation>,
    timeout_ms: Option<u64>,
    interpreted: Option<String>,
}

fn usage_text() -> String {
    format!(
        "\
ironclad-doctor v{VERSION}
Zero-dependency deterministic diagnostician, causal solver & optimizer for IRONCLAD-01.

USAGE:
    ironclad-doctor [SUBCOMMAND | \"<plain english request>\"] [FLAGS]

PLAIN ENGLISH EXAMPLES (100% offline, deterministic):
    ironclad-doctor why is my wifi slow
    ironclad-doctor fix my wifi
    ironclad-doctor fix ai-shared safely
    ironclad-doctor preview fixing dns without changing anything
    ironclad-doctor save a baseline
    ironclad-doctor what changed since baseline
    ironclad-doctor make battery last longer
    ironclad-doctor check thermal locks
    ironclad-doctor show past fixes

SUBCOMMANDS:
    scan (default)                    Parallel 6-domain probe, causal diagnosis & optimizations
    solve \"<problem>\" [FLAGS]         Route natural-language issue to focused troubleshooting tree
                                      Optional: --fix | --auto-safe | --dry-run
    fix [--auto-safe | --dry-run]     Walk root-cause findings interactively (y/N per step)
    optimize                          Situational tuning recommendations for IRONCLAD-01
    baseline save                     Capture current healthy telemetry to baseline.json
    baseline drift                    Compare live telemetry against saved baseline.json
    history                           Summarize past faults, proven strategies & rollbacks
    locks                             Audit hard-coded Thermal/Power Lock safety guard

GLOBAL FLAGS:
    --json                            Emit RFC 8259 JSON to stdout
    --plain                           Pure 7-bit ASCII output, no ANSI colors
    --domain <d>                      Filter domain (net|storage|system|hardware|serial|offline)
    --situation <s>                   Override situation (auto|home|mobile|offline|field|ai|tailscale)
    --timeout <ms>                    Per-command timeout cap in milliseconds (default: 3000)
    -v, --verbose                     Show full evidence, rationales, and all probe warnings
    -h, --help                        Print this help message
    -V, --version                     Print version

ENVIRONMENT:
    IRONCLAD_DOCTOR_HOME              Override state dir (default: ~/.local/state/ironclad-doctor)
    NO_COLOR                          Disable ANSI colors automatically
"
    )
}

fn parse_cli(raw_args: &[String]) -> Result<CliArgs, String> {
    let mut json = false;
    let mut plain = false;
    let mut verbose = false;
    let mut domains: Vec<Domain> = Vec::new();
    let mut situation: Option<Situation> = None;
    let mut timeout_ms: Option<u64> = None;

    let mut flag_fix = false;
    let mut flag_auto_safe = false;
    let mut flag_dry_run = false;
    let mut show_help = false;
    let mut show_version = false;

    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;

    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        match arg {
            "-h" | "--help" => show_help = true,
            "-V" | "--version" => show_version = true,
            "--json" => json = true,
            "--plain" => plain = true,
            "-v" | "--verbose" => verbose = true,
            "--fix" => flag_fix = true,
            "--auto-safe" => flag_auto_safe = true,
            "--dry-run" => flag_dry_run = true,
            "--domain" => {
                i += 1;
                let val = raw_args
                    .get(i)
                    .ok_or_else(|| "missing value after --domain".to_string())?;
                push_domain_arg(val, &mut domains)?;
            }
            "--situation" => {
                i += 1;
                let val = raw_args
                    .get(i)
                    .ok_or_else(|| "missing value after --situation".to_string())?;
                situation = parse_situation_arg(val)?;
            }
            "--timeout" => {
                i += 1;
                let val = raw_args
                    .get(i)
                    .ok_or_else(|| "missing value after --timeout".to_string())?;
                timeout_ms = Some(parse_timeout_arg(val)?);
            }
            "--" => {
                positionals.extend(raw_args[i + 1..].iter().cloned());
                break;
            }
            _ if arg.starts_with("--domain=") => {
                push_domain_arg(&arg["--domain=".len()..], &mut domains)?;
            }
            _ if arg.starts_with("--situation=") => {
                situation = parse_situation_arg(&arg["--situation=".len()..])?;
            }
            _ if arg.starts_with("--timeout=") => {
                timeout_ms = Some(parse_timeout_arg(&arg["--timeout=".len()..])?);
            }
            _ if arg.starts_with('-') => {
                return Err(format!("unknown flag '{arg}' (run with --help)"));
            }
            _ => positionals.push(arg.to_string()),
        }
        i += 1;
    }

    if show_help {
        return Ok(CliArgs {
            command: Command::Help,
            json,
            plain,
            verbose,
            domains,
            situation,
            timeout_ms,
            interpreted: None,
        });
    }
    if show_version {
        return Ok(CliArgs {
            command: Command::Version,
            json,
            plain,
            verbose,
            domains,
            situation,
            timeout_ms,
            interpreted: None,
        });
    }

    let mut interpreted: Option<String> = None;
    let command = if positionals.is_empty() {
        Command::Scan
    } else {
        match positionals[0].to_ascii_lowercase().as_str() {
            "scan" if positionals.len() == 1 => Command::Scan,
            "solve" => {
                if positionals.len() < 2 {
                    return Err(
                        "missing problem description: usage `ironclad-doctor solve \"<problem>\"`"
                            .to_string(),
                    );
                }
                let problem = positionals[1..].join(" ");
                let action = if flag_dry_run {
                    Some(FixMode::DryRun)
                } else if flag_auto_safe {
                    Some(FixMode::AutoSafe)
                } else if flag_fix {
                    Some(FixMode::Interactive)
                } else {
                    None
                };
                Command::Solve { problem, action }
            }
            "fix" if positionals.len() == 1 => {
                // Safest flag always takes precedence if combined.
                let mode = if flag_dry_run {
                    FixMode::DryRun
                } else if flag_auto_safe {
                    FixMode::AutoSafe
                } else {
                    FixMode::Interactive
                };
                Command::Fix { mode }
            }
            "optimize" | "opt" if positionals.len() == 1 => Command::Optimize,
            "baseline" => match positionals.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("save") if positionals.len() == 2 => Command::BaselineSave,
                Some("drift") if positionals.len() == 2 => Command::BaselineDrift,
                Some(other) => {
                    return Err(format!(
                        "unknown baseline action '{other}' (expected `baseline save` or `baseline drift`)"
                    ));
                }
                None => {
                    return Err(
                        "missing baseline subcommand (expected `baseline save` or `baseline drift`)"
                            .to_string(),
                    );
                }
            },
            "history" if positionals.len() == 1 => Command::History,
            "locks" | "lock" if positionals.len() == 1 => Command::Locks,
            "help" if positionals.len() == 1 => Command::Help,
            _ => {
                let phrase = positionals.join(" ");
                let (cmd, note) = route_natural_cli(
                    &phrase,
                    flag_fix,
                    flag_auto_safe,
                    flag_dry_run,
                    &mut domains,
                    &mut situation,
                );
                interpreted = Some(note);
                cmd
            }
        }
    };

    Ok(CliArgs {
        command,
        json,
        plain,
        verbose,
        domains,
        situation,
        timeout_ms,
        interpreted,
    })
}

fn route_natural_cli(
    phrase: &str,
    flag_fix: bool,
    flag_auto_safe: bool,
    flag_dry_run: bool,
    domains: &mut Vec<Domain>,
    situation: &mut Option<Situation>,
) -> (Command, String) {
    use router::{NaturalFixIntent, NaturalIntent};

    let merge_fix_mode = |inferred: NaturalFixIntent| -> Option<FixMode> {
        if flag_dry_run || inferred == NaturalFixIntent::DryRun {
            Some(FixMode::DryRun)
        } else if flag_auto_safe || inferred == NaturalFixIntent::AutoSafe {
            Some(FixMode::AutoSafe)
        } else if flag_fix || inferred == NaturalFixIntent::Interactive {
            Some(FixMode::Interactive)
        } else {
            None
        }
    };

    match router::parse_natural_intent(phrase) {
        NaturalIntent::BaselineSave => (
            Command::BaselineSave,
            format!("Interpreted: \"{phrase}\" -> baseline save"),
        ),
        NaturalIntent::BaselineDrift => (
            Command::BaselineDrift,
            format!("Interpreted: \"{phrase}\" -> baseline drift"),
        ),
        NaturalIntent::History => (
            Command::History,
            format!("Interpreted: \"{phrase}\" -> history"),
        ),
        NaturalIntent::Locks => (
            Command::Locks,
            format!("Interpreted: \"{phrase}\" -> locks (Thermal/Power Lock audit)"),
        ),
        NaturalIntent::Optimize {
            situation: inferred_sit,
        } => {
            if situation.is_none() {
                *situation = inferred_sit;
            }
            let sit_tag = situation
                .map(|s| format!(" [situation: {}]", s.as_str()))
                .unwrap_or_default();
            (
                Command::Optimize,
                format!("Interpreted: \"{phrase}\" -> optimize{sit_tag}"),
            )
        }
        NaturalIntent::FixAll { fix_intent } => {
            let mode = merge_fix_mode(fix_intent).unwrap_or(FixMode::Interactive);
            let mode_str = match mode {
                FixMode::DryRun => "dry-run",
                FixMode::AutoSafe => "auto-safe",
                FixMode::Interactive => "interactive",
            };
            (
                Command::Fix { mode },
                format!("Interpreted: \"{phrase}\" -> fix ({mode_str})"),
            )
        }
        NaturalIntent::Scan {
            domains: inferred_domains,
            situation: inferred_sit,
        } => {
            if domains.is_empty() {
                *domains = inferred_domains;
            }
            if situation.is_none() {
                *situation = inferred_sit;
            }
            (
                Command::Scan,
                format!("Interpreted: \"{phrase}\" -> scan"),
            )
        }
        NaturalIntent::Solve {
            problem,
            fix_intent,
            situation: inferred_sit,
        } => {
            if situation.is_none() {
                *situation = inferred_sit;
            }
            let action = merge_fix_mode(fix_intent);
            let action_str = match action {
                None => "diagnose (read-only)",
                Some(FixMode::DryRun) => "solve (dry-run)",
                Some(FixMode::AutoSafe) => "solve (auto-safe)",
                Some(FixMode::Interactive) => "solve (interactive fix)",
            };
            let plan = router::route_problem(&problem);
            let doms = plan
                .domains
                .iter()
                .map(|d| d.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            (
                Command::Solve { problem, action },
                format!("Interpreted: \"{phrase}\" -> {action_str} [{doms}]"),
            )
        }
    }
}

fn push_domain_arg(raw: &str, out: &mut Vec<Domain>) -> Result<(), String> {
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let dom = Domain::from_str_loose(trimmed).ok_or_else(|| {
            format!(
                "invalid --domain '{trimmed}' (expected net|storage|system|hardware|serial|offline)"
            )
        })?;
        if !out.contains(&dom) {
            out.push(dom);
        }
    }
    Ok(())
}

fn parse_situation_arg(raw: &str) -> Result<Option<Situation>, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    Situation::from_str_loose(trimmed)
        .map(Some)
        .ok_or_else(|| {
            format!(
                "invalid --situation '{trimmed}' (expected auto|home|mobile|offline|field|ai|tailscale)"
            )
        })
}

fn parse_timeout_arg(raw: &str) -> Result<u64, String> {
    let ms: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid --timeout '{raw}': expected positive milliseconds"))?;
    if !(100..=60_000).contains(&ms) {
        return Err(format!(
            "invalid --timeout '{ms}': expected between 100 and 60000 ms"
        ));
    }
    Ok(ms)
}

/// Probe the selected domains in parallel using bounded `std::thread::scope`
/// (at most 6 lightweight domain threads) so full system scans finish in ~1-2s.
fn probe_snapshot(runner: &dyn CommandRunner, domains: &[Domain]) -> Snapshot {
    let start = Instant::now();
    let run_net = domains.contains(&Domain::Net);
    let run_storage = domains.contains(&Domain::Storage);
    let run_system = domains.contains(&Domain::System);
    let run_hardware = domains.contains(&Domain::Hardware);
    let run_serial = domains.contains(&Domain::Serial);
    let run_offline = domains.contains(&Domain::Offline);

    let (net_res, storage_res, system_res, hardware_res, serial_res, offline_res) =
        thread::scope(|s| {
            let h_net = run_net.then(|| s.spawn(|| probes::net::probe_net(runner)));
            let h_storage = run_storage.then(|| s.spawn(|| probes::storage::probe_storage(runner)));
            let h_system = run_system.then(|| s.spawn(|| probes::system::probe_system(runner)));
            let h_hardware =
                run_hardware.then(|| s.spawn(|| probes::hardware::probe_hardware(runner)));
            let h_serial = run_serial.then(|| s.spawn(|| probes::serial::probe_serial(runner)));
            let h_offline = run_offline.then(|| s.spawn(|| probes::offline::probe_offline(runner)));

            (
                h_net.map(|h| h.join()),
                h_storage.map(|h| h.join()),
                h_system.map(|h| h.join()),
                h_hardware.map(|h| h.join()),
                h_serial.map(|h| h.join()),
                h_offline.map(|h| h.join()),
            )
        });

    let mut snap = Snapshot {
        timestamp_epoch: current_epoch_secs(),
        ..Default::default()
    };

    if let Some(res) = net_res {
        match res {
            Ok((facts, errs)) => {
                snap.net = facts;
                snap.probe_errors.extend(errs);
            }
            Err(_) => snap.probe_errors.push("net probe thread panicked".to_string()),
        }
    }
    if let Some(res) = storage_res {
        match res {
            Ok((facts, errs)) => {
                snap.storage = facts;
                snap.probe_errors.extend(errs);
            }
            Err(_) => snap
                .probe_errors
                .push("storage probe thread panicked".to_string()),
        }
    }
    if let Some(res) = system_res {
        match res {
            Ok((facts, errs)) => {
                snap.system = facts;
                snap.probe_errors.extend(errs);
            }
            Err(_) => snap
                .probe_errors
                .push("system probe thread panicked".to_string()),
        }
    }
    if let Some(res) = hardware_res {
        match res {
            Ok((facts, errs)) => {
                snap.hardware = facts;
                snap.probe_errors.extend(errs);
            }
            Err(_) => snap
                .probe_errors
                .push("hardware probe thread panicked".to_string()),
        }
    }
    if let Some(res) = serial_res {
        match res {
            Ok((facts, errs)) => {
                snap.serial = facts;
                snap.probe_errors.extend(errs);
            }
            Err(_) => snap
                .probe_errors
                .push("serial probe thread panicked".to_string()),
        }
    }
    if let Some(res) = offline_res {
        match res {
            Ok((facts, errs)) => {
                snap.offline = facts;
                snap.probe_errors.extend(errs);
            }
            Err(_) => snap
                .probe_errors
                .push("offline probe thread panicked".to_string()),
        }
    }

    snap.probe_ms = start.elapsed().as_millis() as u64;
    snap
}

/// Fast single-domain re-probe for closed-loop fix verification.
fn reprobe_domain(runner: &dyn CommandRunner, base: &Snapshot, domain: Domain) -> Snapshot {
    let mut updated = base.clone();
    updated.timestamp_epoch = current_epoch_secs();
    let start = Instant::now();
    match domain {
        Domain::Net => {
            let (f, e) = probes::net::probe_net(runner);
            updated.net = f;
            updated.probe_errors.extend(e);
        }
        Domain::Storage => {
            let (f, e) = probes::storage::probe_storage(runner);
            updated.storage = f;
            updated.probe_errors.extend(e);
        }
        Domain::System => {
            let (f, e) = probes::system::probe_system(runner);
            updated.system = f;
            updated.probe_errors.extend(e);
        }
        Domain::Hardware => {
            let (f, e) = probes::hardware::probe_hardware(runner);
            updated.hardware = f;
            updated.probe_errors.extend(e);
        }
        Domain::Serial => {
            let (f, e) = probes::serial::probe_serial(runner);
            updated.serial = f;
            updated.probe_errors.extend(e);
        }
        Domain::Offline => {
            let (f, e) = probes::offline::probe_offline(runner);
            updated.offline = f;
            updated.probe_errors.extend(e);
        }
    }
    updated.probe_ms = start.elapsed().as_millis() as u64;
    updated
}

fn run_cli(args: CliArgs) -> Result<(), String> {
    match args.command {
        Command::Help => {
            print!("{}", usage_text());
            return Ok(());
        }
        Command::Version => {
            println!("ironclad-doctor {VERSION}");
            return Ok(());
        }
        _ => {}
    }

    let render = RenderOptions::from_flags(args.plain, args.verbose, args.json);
    if !args.json {
        if let Some(ref note) = args.interpreted {
            println!("{note}");
        }
    }
    let probe_timeout = Duration::from_millis(args.timeout_ms.unwrap_or(3000));
    let fix_timeout = Duration::from_millis(args.timeout_ms.unwrap_or(15_000));
    let runner = RealRunner::with_max_timeout(probe_timeout);
    let fix_runner = RealRunner::with_max_timeout(fix_timeout);

    let active_domains: Vec<Domain> = if args.domains.is_empty() {
        Domain::ALL.to_vec()
    } else {
        args.domains.clone()
    };

    match args.command {
        Command::Scan => {
            let total_start = Instant::now();
            let snap = probe_snapshot(&runner, &active_domains);
            let mut report = rules::diagnose_domains(&snap, args.situation, &active_domains);
            let mut opts_list = optimize::recommend_optimizations(&snap, report.situation);
            if !args.domains.is_empty() {
                opts_list.retain(|o| active_domains.contains(&o.domain));
            }
            report.optimizations = opts_list;
            report.elapsed_ms = total_start.elapsed().as_millis() as u64;
            println!("{}", render_diagnosis(&report, None, &render));
            Ok(())
        }

        Command::Solve { problem, action } => {
            let total_start = Instant::now();
            let plan = router::route_problem(&problem);
            // Probe all 6 domains in parallel (same ~1-2s latency) so cross-domain
            // causal suppression and situation classification remain 100% accurate.
            let probe_domains = if args.domains.is_empty() {
                Domain::ALL.to_vec()
            } else {
                args.domains.clone()
            };
            let snap = probe_snapshot(&runner, &probe_domains);
            let inferred_offline = args.situation.is_none()
                && plan.suggested_situation == Some(Situation::OfflineAirgapped);
            let sit_override = args.situation.or(if inferred_offline {
                Some(Situation::OfflineAirgapped)
            } else {
                None
            });
            let mut base_report = rules::diagnose_domains(&snap, sit_override, &probe_domains);
            if inferred_offline {
                base_report.situation_reasons =
                    vec!["Inferred Offline / Air-Gapped context from problem query".to_string()];
            }
            let mut focused = router::focus_report(&plan, &base_report);
            focused.optimizations = optimize::recommend_optimizations(&snap, focused.situation)
                .into_iter()
                .filter(|o| plan.domains.contains(&o.domain))
                .collect();
            focused.elapsed_ms = total_start.elapsed().as_millis() as u64;

            if let Some(mode) = action {
                let actionable: Vec<_> = focused
                    .findings
                    .iter()
                    .filter(|f| f.severity.is_problem())
                    .cloned()
                    .collect();

                let cfg = StepperConfig {
                    mode,
                    timeout: fix_timeout,
                    render,
                    situation: focused.situation,
                    history_path: Some(history::history_path()),
                };

                if !render.json {
                    println!("{}", render_diagnosis(&focused, Some(&plan), &render));
                }

                let mut stdin = io::stdin().lock();
                let mut stdout = io::stdout().lock();
                let mut current_snap = snap.clone();
                let sit = focused.situation;
                let summaries = run_remediation(
                    &actionable,
                    &fix_runner,
                    &cfg,
                    &mut stdin,
                    &mut stdout,
                    |dom| {
                        current_snap = reprobe_domain(&runner, &current_snap, dom);
                        rules::diagnose(&current_snap, Some(sit)).findings
                    },
                );
                drop(stdout);

                if render.json {
                    let payload = JsonValue::obj(vec![
                        ("route", plan.to_json()),
                        ("report", focused.to_json()),
                        ("mode", mode.label().to_json()),
                        ("summaries", summaries.to_json()),
                    ]);
                    println!("{}", payload.to_json_pretty());
                } else {
                    println!("{}", render_fix_summaries(&summaries, mode.label(), &render));
                }
            } else {
                println!("{}", render_diagnosis(&focused, Some(&plan), &render));
            }
            Ok(())
        }

        Command::Fix { mode } => {
            let snap = probe_snapshot(&runner, &active_domains);
            let report = rules::diagnose_domains(&snap, args.situation, &active_domains);
            let actionable: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.severity.is_problem())
                .cloned()
                .collect();

            let cfg = StepperConfig {
                mode,
                timeout: fix_timeout,
                render,
                situation: report.situation,
                history_path: Some(history::history_path()),
            };

            let mut stdin = io::stdin().lock();
            let mut stdout = io::stdout().lock();
            let mut current_snap = snap.clone();
            let sit = report.situation;
            let summaries = run_remediation(
                &actionable,
                &fix_runner,
                &cfg,
                &mut stdin,
                &mut stdout,
                |dom| {
                    current_snap = reprobe_domain(&runner, &current_snap, dom);
                    rules::diagnose_domains(&current_snap, Some(sit), &active_domains).findings
                },
            );
            drop(stdout);

            if render.json {
                let payload = JsonValue::obj(vec![
                    ("situation", report.situation.to_json()),
                    ("mode", mode.label().to_json()),
                    ("findings", actionable.to_json()),
                    ("summaries", summaries.to_json()),
                    ("probe_ms", snap.probe_ms.to_json()),
                    ("probe_errors", snap.probe_errors.to_json()),
                ]);
                println!("{}", payload.to_json_pretty());
            } else {
                println!("{}", render_fix_summaries(&summaries, mode.label(), &render));
            }
            Ok(())
        }

        Command::Optimize => {
            let snap = probe_snapshot(&runner, &active_domains);
            let (situation, reasons) = rules::classify_situation(&snap, args.situation);
            let mut items = optimize::recommend_optimizations(&snap, situation);
            if !args.domains.is_empty() {
                items.retain(|o| active_domains.contains(&o.domain));
            }
            println!(
                "{}",
                render_optimizations(
                    situation,
                    &reasons,
                    &items,
                    snap.probe_ms,
                    &snap.probe_errors,
                    &render
                )
            );
            Ok(())
        }

        Command::BaselineSave => {
            let snap = probe_snapshot(&runner, &Domain::ALL);
            let (saved, path) = baseline::save_baseline(&snap)?;
            if render.json {
                let payload = JsonValue::obj(vec![
                    ("saved", true.to_json()),
                    ("path", path.display().to_string().to_json()),
                    ("baseline", saved.to_json()),
                    ("probe_ms", snap.probe_ms.to_json()),
                    ("probe_errors", snap.probe_errors.to_json()),
                ]);
                println!("{}", payload.to_json_pretty());
            } else {
                println!(
                    "{} Saved healthy baseline for '{}' to {} ({}ms).",
                    render.severity_pill(Severity::Ok),
                    saved.hostname,
                    path.display(),
                    snap.probe_ms
                );
                if !snap.probe_errors.is_empty() {
                    println!(
                        "{} {} probe warning(s) noted during capture (use --verbose or scan to review).",
                        render.severity_pill(Severity::Warning),
                        snap.probe_errors.len()
                    );
                }
            }
            Ok(())
        }

        Command::BaselineDrift => {
            let loaded = baseline::load_baseline()?;
            let Some(base) = loaded else {
                println!("{}", render_drift(None, &[], 0, &[], &render));
                return Ok(());
            };
            let snap = probe_snapshot(&runner, &Domain::ALL);
            let drift = baseline::compute_drift(&base, &snap);
            println!(
                "{}",
                render_drift(
                    Some(&base),
                    &drift,
                    snap.probe_ms,
                    &snap.probe_errors,
                    &render
                )
            );
            Ok(())
        }

        Command::History => {
            let loaded = history::load_history()?;
            let summary = history::summarize_history(&loaded);
            println!("{}", render_history(&summary, &render));
            Ok(())
        }

        Command::Locks => {
            let audit = safety::lock_audit_summary();
            let (hw_facts, probe_errors) = probes::hardware::probe_hardware(&runner);
            println!(
                "{}",
                render_locks(&audit, &hw_facts.thermal_locks, &probe_errors, &render)
            );
            Ok(())
        }

        Command::Help | Command::Version => unreachable!(),
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    let parsed = match parse_cli(&raw) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let want_json = parsed.json;
    match run_cli(parsed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if want_json {
                let obj = JsonValue::obj(vec![("error", err.to_json())]);
                println!("{}", obj.to_json_pretty());
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironclad_doctor::exec::MockRunner;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cli_parser_supports_all_subcommands_and_global_flags_anywhere() {
        let def = parse_cli(&[]).unwrap();
        assert_eq!(def.command, Command::Scan);

        let solve = parse_cli(&vec_s(&[
            "--json",
            "solve",
            "wifi",
            "keeps",
            "dropping",
            "--dry-run",
            "--timeout",
            "1500",
        ]))
        .unwrap();
        assert_eq!(
            solve.command,
            Command::Solve {
                problem: "wifi keeps dropping".into(),
                action: Some(FixMode::DryRun),
            }
        );
        assert!(solve.json);
        assert_eq!(solve.timeout_ms, Some(1500));

        let fix = parse_cli(&vec_s(&[
            "fix",
            "--auto-safe",
            "--domain",
            "net,storage",
            "--plain",
        ]))
        .unwrap();
        assert_eq!(fix.command, Command::Fix { mode: FixMode::AutoSafe });
        assert_eq!(fix.domains, vec![Domain::Net, Domain::Storage]);
        assert!(fix.plain);

        // --dry-run overrides --auto-safe as the safer mode.
        let both = parse_cli(&vec_s(&["fix", "--auto-safe", "--dry-run"])).unwrap();
        assert_eq!(both.command, Command::Fix { mode: FixMode::DryRun });

        let opt = parse_cli(&vec_s(&["optimize", "--situation=offline"])).unwrap();
        assert_eq!(opt.command, Command::Optimize);
        assert_eq!(opt.situation, Some(Situation::OfflineAirgapped));

        let opt_auto = parse_cli(&vec_s(&["optimize", "--situation", "auto"])).unwrap();
        assert_eq!(opt_auto.situation, None);

        assert_eq!(
            parse_cli(&vec_s(&["baseline", "save"])).unwrap().command,
            Command::BaselineSave
        );
        assert_eq!(
            parse_cli(&vec_s(&["baseline", "drift", "--json"]))
                .unwrap()
                .command,
            Command::BaselineDrift
        );
        assert_eq!(
            parse_cli(&vec_s(&["history"])).unwrap().command,
            Command::History
        );
        assert_eq!(
            parse_cli(&vec_s(&["locks"])).unwrap().command,
            Command::Locks
        );
    }

    #[test]
    fn cli_parser_rejects_invalid_inputs_cleanly() {
        assert!(parse_cli(&vec_s(&["solve"])).is_err());
        assert!(parse_cli(&vec_s(&["baseline"])).is_err());
        assert!(parse_cli(&vec_s(&["baseline", "nope"])).is_err());
        assert!(parse_cli(&vec_s(&["--domain", "invalid"])).is_err());
        assert!(parse_cli(&vec_s(&["--situation", "mars"])).is_err());
        assert!(parse_cli(&vec_s(&["--timeout", "10"])).is_err());
        assert!(parse_cli(&vec_s(&["--unknown-flag"])).is_err());
    }

    #[test]
    fn cli_parser_understands_plain_english_top_level_commands() {
        let wifi = parse_cli(&vec_s(&["why", "is", "my", "wifi", "slow"])).unwrap();
        assert_eq!(
            wifi.command,
            Command::Solve {
                problem: "why is my wifi slow".into(),
                action: None,
            }
        );
        assert!(wifi.interpreted.is_some());

        let fix_wifi = parse_cli(&vec_s(&["fix", "my", "wifi"])).unwrap();
        assert_eq!(
            fix_wifi.command,
            Command::Solve {
                problem: "fix my wifi".into(),
                action: Some(FixMode::Interactive),
            }
        );

        let safe_smb = parse_cli(&vec_s(&["fix", "ai-shared", "safely", "--dry-run"])).unwrap();
        // Explicit --dry-run overrides auto-safe as the safer mode.
        assert_eq!(
            safe_smb.command,
            Command::Solve {
                problem: "fix ai-shared safely".into(),
                action: Some(FixMode::DryRun),
            }
        );

        let opt = parse_cli(&vec_s(&["make", "battery", "last", "longer"])).unwrap();
        assert_eq!(opt.command, Command::Optimize);
        assert_eq!(opt.situation, Some(Situation::MobileBattery));

        assert_eq!(
            parse_cli(&vec_s(&["save", "a", "baseline"])).unwrap().command,
            Command::BaselineSave
        );
        assert_eq!(
            parse_cli(&vec_s(&["what", "changed", "since", "baseline"]))
                .unwrap()
                .command,
            Command::BaselineDrift
        );
        assert_eq!(
            parse_cli(&vec_s(&["check", "thermal", "locks"]))
                .unwrap()
                .command,
            Command::Locks
        );
        assert_eq!(
            parse_cli(&vec_s(&["show", "past", "fixes"])).unwrap().command,
            Command::History
        );
    }

    #[test]
    fn parallel_probe_snapshot_completes_under_mock_runner() {
        let runner = MockRunner::new();
        let snap = probe_snapshot(&runner, &Domain::ALL);
        // Empty mock yields recorded probe errors rather than panicking!
        assert!(!snap.probe_errors.is_empty());
        assert!(snap.timestamp_epoch > 0);
    }
}
