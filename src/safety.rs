//! Hard Thermal/Power Lock and command-validation safety gate for `ironclad-doctor`.
//!
//! NON-NEGOTIABLE INVARIANTS:
//! 1. No remediation command or revert command may ever touch `dell-fan-override`,
//!    `dell-fan-keeper`, `dell-cool-profile`, `intel-rapl`, `/sys/class/powercap`,
//!    `rm -rf /`, `mkfs`, or `dd if=`.
//! 2. No strategy with `revert.is_some()` or `requires_sudo` (or invoking `sudo`/`pkexec`/`doas`)
//!    may ever be classified as `SafetyTier::AutoSafe` or executed under `ExecutionPolicy::AutoSafeOnly`.
//! 3. Unconfirmed `sudo` is always rejected.

use std::fmt;

use crate::model::{JsonValue, SafetyTier, Strategy, ToJson};

/// Protected systemd units governed by the IRONCLAD-01 Thermal/Power Lock.
pub const PROTECTED_THERMAL_UNITS: &[&str] = &[
    "dell-fan-override",
    "dell-fan-override.service",
    "dell-fan-keeper",
    "dell-fan-keeper.timer",
    "dell-fan-keeper.service",
    "dell-cool-profile",
    "dell-cool-profile.service",
];

/// Protected sysfs / kernel powercap paths governed by the Thermal/Power Lock.
pub const PROTECTED_POWER_PATHS: &[&str] = &[
    "intel-rapl",
    "intel_rapl",
    "/sys/class/powercap",
    "/sys/devices/virtual/powercap",
];

/// Substrings that immediately trip the Thermal/Power Lock after normalization.
const LOCKED_SUBSTRINGS: &[&str] = &[
    "dell-fan-override",
    "dell_fan_override",
    "dell-fan-keeper",
    "dell_fan_keeper",
    "dell-cool-profile",
    "dell_cool_profile",
    "intel-rapl",
    "intel_rapl",
    "/sys/class/powercap",
    "/sys/devices/virtual/powercap",
    "powercap",
];

/// Privilege-escalation binaries requiring explicit `ConfirmSudo`.
const SUDO_BINARIES: &[&str] = &["sudo", "pkexec", "doas", "su"];

/// Execution authorization policy chosen by the caller / CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionPolicy {
    /// Never execute commands; inspect and validate only.
    DryRun,
    /// Execute strictly `SafetyTier::AutoSafe` (non-sudo, non-revertable) commands only.
    AutoSafeOnly,
    /// User explicitly confirmed a local non-revertable, non-sudo command.
    ConfirmedLocal,
    /// User explicitly confirmed a local revertable, non-sudo command.
    ConfirmedRevertable,
    /// User explicitly confirmed a privileged (`sudo`) command.
    ConfirmedSudo,
}

/// Structured reason why a command or strategy was rejected by the safety gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyError {
    ThermalPowerLock { pattern: String },
    DestructiveCommand { pattern: String },
    UnconfirmedSudo { detail: String },
    BlockedLocked { strategy_id: String },
    RevertForbiddenInAutoSafe { strategy_id: String },
    SudoRequiresConfirmSudoTier { strategy_id: String },
    ManualStrategyHasCommand { strategy_id: String },
    EmptyCommand { strategy_id: String },
    DryRunOnly,
    ConfirmationRequired { strategy_id: String, tier: SafetyTier },
}

impl fmt::Display for SafetyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SafetyError::ThermalPowerLock { pattern } => write!(
                f,
                "BLOCKED by Thermal/Power Lock: command references protected resource '{pattern}'"
            ),
            SafetyError::DestructiveCommand { pattern } => {
                write!(f, "BLOCKED destructive command pattern: '{pattern}'")
            }
            SafetyError::UnconfirmedSudo { detail } => {
                write!(f, "BLOCKED unconfirmed privilege escalation: {detail}")
            }
            SafetyError::BlockedLocked { strategy_id } => {
                write!(f, "strategy '{strategy_id}' is permanently locked")
            }
            SafetyError::RevertForbiddenInAutoSafe { strategy_id } => write!(
                f,
                "strategy '{strategy_id}' has a revert action and MUST NOT be AutoSafe"
            ),
            SafetyError::SudoRequiresConfirmSudoTier { strategy_id } => write!(
                f,
                "strategy '{strategy_id}' requires sudo and MUST have tier ConfirmSudo"
            ),
            SafetyError::ManualStrategyHasCommand { strategy_id } => write!(
                f,
                "manual strategy '{strategy_id}' must not carry an executable command"
            ),
            SafetyError::EmptyCommand { strategy_id } => {
                write!(f, "executable strategy '{strategy_id}' has an empty command")
            }
            SafetyError::DryRunOnly => write!(f, "execution skipped: dry-run mode active"),
            SafetyError::ConfirmationRequired { strategy_id, tier } => write!(
                f,
                "strategy '{strategy_id}' ({}) requires explicit user confirmation",
                tier.badge()
            ),
        }
    }
}

impl std::error::Error for SafetyError {}

/// Audit payload rendered by `ironclad-doctor locks` and `locks --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockAudit {
    pub active: bool,
    pub protected_units: Vec<String>,
    pub protected_paths: Vec<String>,
    pub blocked_destructive_patterns: Vec<String>,
    pub auto_safe_rules: Vec<String>,
}

impl ToJson for LockAudit {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("active", self.active.to_json()),
            ("protected_units", self.protected_units.to_json()),
            ("protected_paths", self.protected_paths.to_json()),
            (
                "blocked_destructive_patterns",
                self.blocked_destructive_patterns.to_json(),
            ),
            ("auto_safe_rules", self.auto_safe_rules.to_json()),
        ])
    }
}

/// Return the hard-coded Thermal/Power Lock and safety policy summary.
pub fn lock_audit_summary() -> LockAudit {
    LockAudit {
        active: true,
        protected_units: PROTECTED_THERMAL_UNITS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        protected_paths: PROTECTED_POWER_PATHS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        blocked_destructive_patterns: vec![
            "rm -rf / (and root/no-preserve-root variants)".to_string(),
            "mkfs / mkfs.*".to_string(),
            "dd if=".to_string(),
            "wipefs".to_string(),
            "unconfirmed sudo / pkexec / doas / su".to_string(),
        ],
        auto_safe_rules: vec![
            "Thermal/Power Lock targets are ALWAYS rejected regardless of confirmation.".to_string(),
            "Strategies with revert.is_some() may NEVER be AutoSafe.".to_string(),
            "Strategies with requires_sudo or invoking sudo/pkexec/doas may NEVER be AutoSafe."
                .to_string(),
            "ExecutionPolicy::AutoSafeOnly executes exclusively SafetyTier::AutoSafe commands."
                .to_string(),
        ],
    }
}

/// Validate a structured command argv against the Thermal/Power Lock,
/// destructive command denylist, and sudo confirmation requirement.
pub fn validate_command(argv: &[String], confirmed_sudo: bool) -> Result<(), SafetyError> {
    if argv.is_empty() || argv[0].trim().is_empty() {
        return Err(SafetyError::EmptyCommand {
            strategy_id: "<raw-argv>".to_string(),
        });
    }

    let joined = argv.join(" ");
    check_forbidden_locks(&joined, argv)?;
    let (invocations, uses_sudo) = inspect_argv(argv);
    check_invocations_destructive(&joined, &invocations)?;

    if !confirmed_sudo && uses_sudo {
        return Err(SafetyError::UnconfirmedSudo {
            detail: format!("command '{}' invokes privilege escalation", joined),
        });
    }
    Ok(())
}

/// Validate a shell command string (e.g. a revert command or user-provided command).
pub fn validate_command_str(cmd: &str, confirmed_sudo: bool) -> Result<(), SafetyError> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err(SafetyError::EmptyCommand {
            strategy_id: "<raw-cmd>".to_string(),
        });
    }
    let tokens = split_shell_words(trimmed);
    check_forbidden_locks(trimmed, &tokens)?;
    let (invocations, uses_sudo) = inspect_shell_string(trimmed);
    check_invocations_destructive(trimmed, &invocations)?;

    if !confirmed_sudo && uses_sudo {
        return Err(SafetyError::UnconfirmedSudo {
            detail: format!("command '{trimmed}' invokes privilege escalation"),
        });
    }
    Ok(())
}

/// Validate a rollback (`revert`) command before running it.
pub fn validate_revert_command(revert_cmd: &str, confirmed_sudo: bool) -> Result<(), SafetyError> {
    validate_command_str(revert_cmd, confirmed_sudo)
}

/// Validate that a `Strategy` obeys every safety invariant before it is emitted or executed.
pub fn validate_strategy(strategy: &Strategy) -> Result<(), SafetyError> {
    // 1. Always inspect cmd and revert FIRST so forbidden commands can never hide under any tier.
    let mut cmd_uses_sudo = false;
    if let Some(argv) = &strategy.cmd {
        if argv.is_empty() || argv[0].trim().is_empty() {
            return Err(SafetyError::EmptyCommand {
                strategy_id: strategy.id.clone(),
            });
        }
        let joined = argv.join(" ");
        check_forbidden_locks(&joined, argv)?;
        let (invocations, uses_sudo) = inspect_argv(argv);
        check_invocations_destructive(&joined, &invocations)?;
        cmd_uses_sudo = uses_sudo;
    }

    let mut revert_uses_sudo = false;
    if let Some(rev) = &strategy.revert {
        let trimmed = rev.trim();
        if !trimmed.is_empty() {
            let tokens = split_shell_words(trimmed);
            check_forbidden_locks(trimmed, &tokens)?;
            let (invocations, uses_sudo) = inspect_shell_string(trimmed);
            check_invocations_destructive(trimmed, &invocations)?;
            revert_uses_sudo = uses_sudo;
        }
    }

    // 2. Hard-reject BlockedLocked strategies.
    if strategy.tier == SafetyTier::BlockedLocked {
        return Err(SafetyError::BlockedLocked {
            strategy_id: strategy.id.clone(),
        });
    }

    // 3. ManualOnly must not hold an executable command.
    if strategy.tier == SafetyTier::ManualOnly {
        if strategy.cmd.is_some() {
            return Err(SafetyError::ManualStrategyHasCommand {
                strategy_id: strategy.id.clone(),
            });
        }
        return Ok(());
    }

    // 4. Executable tiers require a non-empty command.
    if strategy.cmd.is_none() {
        return Err(SafetyError::EmptyCommand {
            strategy_id: strategy.id.clone(),
        });
    }

    // 5. Rule: ANY strategy with revert.is_some() MUST NEVER be AutoSafe or ReadOnlyProbe.
    if strategy.revert.is_some()
        && matches!(
            strategy.tier,
            SafetyTier::AutoSafe | SafetyTier::ReadOnlyProbe
        )
    {
        return Err(SafetyError::RevertForbiddenInAutoSafe {
            strategy_id: strategy.id.clone(),
        });
    }

    // 6. Rule: ANY strategy with requires_sudo or invoking sudo/pkexec/doas MUST be ConfirmSudo.
    let needs_sudo = strategy.requires_sudo || cmd_uses_sudo || revert_uses_sudo;
    if needs_sudo && strategy.tier != SafetyTier::ConfirmSudo {
        return Err(SafetyError::SudoRequiresConfirmSudoTier {
            strategy_id: strategy.id.clone(),
        });
    }
    if (cmd_uses_sudo || revert_uses_sudo) && !strategy.requires_sudo {
        return Err(SafetyError::SudoRequiresConfirmSudoTier {
            strategy_id: strategy.id.clone(),
        });
    }

    Ok(())
}

/// Gate execution of a `Strategy` under the caller's `ExecutionPolicy`.
/// Always runs `validate_strategy` first, then enforces tier/policy authorization.
pub fn authorize_execution(
    strategy: &Strategy,
    policy: ExecutionPolicy,
) -> Result<(), SafetyError> {
    validate_strategy(strategy)?;

    if strategy.tier == SafetyTier::ManualOnly || strategy.cmd.is_none() {
        return Err(SafetyError::ConfirmationRequired {
            strategy_id: strategy.id.clone(),
            tier: strategy.tier,
        });
    }

    match policy {
        ExecutionPolicy::DryRun => Err(SafetyError::DryRunOnly),
        ExecutionPolicy::AutoSafeOnly => {
            if strategy.tier != SafetyTier::AutoSafe
                || strategy.requires_sudo
                || strategy.revert.is_some()
            {
                return Err(SafetyError::ConfirmationRequired {
                    strategy_id: strategy.id.clone(),
                    tier: strategy.tier,
                });
            }
            if let Some(argv) = &strategy.cmd {
                validate_command(argv, false)?;
            }
            Ok(())
        }
        ExecutionPolicy::ConfirmedLocal => match strategy.tier {
            SafetyTier::AutoSafe | SafetyTier::ConfirmLocal => {
                if let Some(argv) = &strategy.cmd {
                    validate_command(argv, false)?;
                }
                Ok(())
            }
            other => Err(SafetyError::ConfirmationRequired {
                strategy_id: strategy.id.clone(),
                tier: other,
            }),
        },
        ExecutionPolicy::ConfirmedRevertable => match strategy.tier {
            SafetyTier::AutoSafe | SafetyTier::ConfirmLocal | SafetyTier::ConfirmRevertable => {
                if let Some(argv) = &strategy.cmd {
                    validate_command(argv, false)?;
                }
                Ok(())
            }
            other => Err(SafetyError::ConfirmationRequired {
                strategy_id: strategy.id.clone(),
                tier: other,
            }),
        },
        ExecutionPolicy::ConfirmedSudo => match strategy.tier {
            SafetyTier::AutoSafe
            | SafetyTier::ConfirmLocal
            | SafetyTier::ConfirmRevertable
            | SafetyTier::ConfirmSudo => {
                if let Some(argv) = &strategy.cmd {
                    validate_command(argv, true)?;
                }
                Ok(())
            }
            other => Err(SafetyError::ConfirmationRequired {
                strategy_id: strategy.id.clone(),
                tier: other,
            }),
        },
    }
}

/// Returns true ONLY for read-only systemd status queries on Thermal/Power Lock units
/// (used by `probes::hardware` to verify lock status without modifying anything).
pub fn is_read_only_lock_check(argv: &[String]) -> bool {
    if argv.len() < 3 {
        return false;
    }
    let bin = basename(&argv[0]).to_ascii_lowercase();
    if bin != "systemctl" {
        return false;
    }
    let verb = argv[1].to_ascii_lowercase();
    if !matches!(verb.as_str(), "is-active" | "is-enabled" | "status") {
        return false;
    }
    argv[2..].iter().all(|arg| {
        let lower = arg.to_ascii_lowercase();
        !lower.contains(';')
            && !lower.contains('&')
            && !lower.contains('|')
            && (lower.starts_with('-') || PROTECTED_THERMAL_UNITS.contains(&lower.as_str()))
    })
}

// ============================================================================
// Internal Pattern Matchers & Normalizers
// ============================================================================

/// Strip quotes and shell escape backslashes, lowercase, and collapse whitespace.
fn normalize_deobfuscated(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if matches!(ch, '\'' | '"' | '\\' | '`') {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    out.trim().to_string()
}

fn check_forbidden_locks(raw: &str, argv: &[String]) -> Result<(), SafetyError> {
    let norm = normalize_deobfuscated(raw);
    for pat in LOCKED_SUBSTRINGS {
        if norm.contains(pat) {
            return Err(SafetyError::ThermalPowerLock {
                pattern: (*pat).to_string(),
            });
        }
    }
    for arg in argv {
        let arg_norm = normalize_deobfuscated(arg);
        for pat in LOCKED_SUBSTRINGS {
            if arg_norm.contains(pat) {
                return Err(SafetyError::ThermalPowerLock {
                    pattern: (*pat).to_string(),
                });
            }
        }
    }
    Ok(())
}

const MAX_UNWRAP_DEPTH: usize = 16;

const SHELL_BINARIES: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "fish",
];

fn inspect_argv(argv: &[String]) -> (Vec<Vec<String>>, bool) {
    let mut invocations = Vec::new();
    let mut uses_sudo = false;
    collect_command_invocations(argv, 0, &mut invocations, &mut uses_sudo);
    (invocations, uses_sudo)
}

fn inspect_shell_string(cmd: &str) -> (Vec<Vec<String>>, bool) {
    let mut invocations = Vec::new();
    let mut uses_sudo = false;
    collect_shell_string(cmd, 0, &mut invocations, &mut uses_sudo);
    (invocations, uses_sudo)
}

fn collect_shell_string(
    cmd: &str,
    depth: usize,
    out: &mut Vec<Vec<String>>,
    uses_sudo: &mut bool,
) {
    if depth >= MAX_UNWRAP_DEPTH {
        return;
    }
    for seg in split_shell_segments(cmd) {
        let words = split_shell_words(&seg);
        if !words.is_empty() {
            collect_command_invocations(&words, depth + 1, out, uses_sudo);
        }
    }
}

fn collect_command_invocations(
    tokens: &[String],
    depth: usize,
    out: &mut Vec<Vec<String>>,
    uses_sudo: &mut bool,
) {
    if depth >= MAX_UNWRAP_DEPTH || tokens.is_empty() {
        return;
    }

    let mut idx = 0;
    while idx < tokens.len() {
        let clean = normalize_deobfuscated(&tokens[idx]);
        if clean.is_empty() {
            idx += 1;
            continue;
        }
        // Skip leading shell variable assignments (`FOO=bar`).
        if !clean.starts_with('-') && clean.contains('=') {
            idx += 1;
            continue;
        }

        let base = basename(&clean);

        // Privilege-escalation commands.
        if SUDO_BINARIES.contains(&base) {
            *uses_sudo = true;
            if base == "su" {
                idx = advance_su_args(tokens, idx + 1, depth, out, uses_sudo);
            } else {
                idx = advance_wrapper_args(base, tokens, idx + 1, depth, out, uses_sudo);
            }
            continue;
        }

        // Wrapper binaries that prefix another command.
        if is_wrapper_binary(base) {
            idx = advance_wrapper_args(base, tokens, idx + 1, depth, out, uses_sudo);
            continue;
        }

        // `eval` executes its concatenated arguments as shell code.
        if base == "eval" {
            let payload = tokens[idx + 1..].join(" ");
            collect_shell_string(&payload, depth + 1, out, uses_sudo);
            return;
        }

        // Shell invocations (`sh -c ...`, `bash -lc ...`, etc.).
        if SHELL_BINARIES.contains(&base) {
            out.push(tokens[idx..].to_vec());
            if let Some(payload) = extract_shell_c_payload(&tokens[idx + 1..]) {
                collect_shell_string(&payload, depth + 1, out, uses_sudo);
            }
            return;
        }

        // Regular (non-shell, non-wrapper) command: do NOT re-interpret its plain arguments as shell code.
        out.push(tokens[idx..].to_vec());
        return;
    }
}

fn is_wrapper_binary(base: &str) -> bool {
    matches!(
        base,
        "env"
            | "timeout"
            | "nice"
            | "ionice"
            | "stdbuf"
            | "exec"
            | "command"
            | "nohup"
            | "setsid"
            | "time"
            | "xargs"
            | "chrt"
            | "busybox"
    )
}

fn advance_su_args(
    tokens: &[String],
    mut i: usize,
    depth: usize,
    out: &mut Vec<Vec<String>>,
    uses_sudo: &mut bool,
) -> usize {
    while i < tokens.len() {
        let tok = &tokens[i];
        let clean = normalize_deobfuscated(tok);
        if tok == "--" {
            i += 1;
            break;
        }
        if tok == "-" {
            i += 1;
            continue;
        }
        if matches!(clean.as_str(), "-c" | "--command" | "--session-command") {
            if let Some(payload) = tokens.get(i + 1) {
                collect_shell_string(payload, depth + 1, out, uses_sudo);
                i += 2;
                continue;
            }
            return tokens.len();
        }
        if let Some(payload) = tok
            .strip_prefix("--command=")
            .or_else(|| tok.strip_prefix("--session-command="))
        {
            collect_shell_string(payload, depth + 1, out, uses_sudo);
            i += 1;
            continue;
        }
        if matches!(clean.as_str(), "-s" | "--shell" | "-g" | "--group" | "-G" | "--supp-group") {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        // Positional username argument to `su`; skip it and inspect anything after.
        i += 1;
        break;
    }
    i
}

fn strip_quotes_keep_case(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\' | '`'))
        .collect::<String>()
        .trim()
        .to_string()
}

fn advance_wrapper_args(
    wrapper: &str,
    tokens: &[String],
    mut i: usize,
    depth: usize,
    out: &mut Vec<Vec<String>>,
    uses_sudo: &mut bool,
) -> usize {
    if wrapper == "busybox" {
        return i;
    }

    while i < tokens.len() {
        let tok = &tokens[i];
        let flag = strip_quotes_keep_case(tok);

        if flag == "--" {
            i += 1;
            break;
        }

        if wrapper == "env" && !flag.starts_with('-') && flag.contains('=') {
            i += 1;
            continue;
        }

        if !flag.starts_with('-') {
            break;
        }

        // `env -S "..."` splits string into words and executes it.
        if wrapper == "env" {
            if matches!(flag.as_str(), "-S" | "--split-string") {
                if let Some(payload) = tokens.get(i + 1) {
                    let words = split_shell_words(payload);
                    collect_command_invocations(&words, depth + 1, out, uses_sudo);
                    i += 2;
                    continue;
                }
            } else if let Some(payload) = flag
                .strip_prefix("-S")
                .filter(|s| !s.is_empty())
                .or_else(|| flag.strip_prefix("--split-string="))
            {
                let words = split_shell_words(payload);
                collect_command_invocations(&words, depth + 1, out, uses_sudo);
                i += 1;
                continue;
            }
        }

        let takes_arg = wrapper_flag_takes_value(wrapper, &flag);
        if takes_arg && !flag.contains('=') {
            i += 2;
        } else {
            i += 1;
        }
    }

    // `timeout` takes 1 mandatory positional `<duration>` before the wrapped command.
    if wrapper == "timeout" && i < tokens.len() {
        i += 1;
    }
    // `chrt` takes 1 positional `<priority>` integer before the wrapped command.
    if wrapper == "chrt"
        && i < tokens.len()
        && tokens[i].chars().all(|c| c.is_ascii_digit())
    {
        i += 1;
    }

    i
}

fn wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    match wrapper {
        "sudo" => matches!(
            flag,
            "-u" | "-U"
                | "-g"
                | "-c"
                | "-C"
                | "-D"
                | "-h"
                | "-p"
                | "-r"
                | "-R"
                | "-t"
                | "-T"
                | "--user"
                | "--group"
                | "--close-from"
                | "--chdir"
                | "--host"
                | "--prompt"
                | "--role"
                | "--type"
                | "--other-user"
                | "--command-timeout"
                | "--chroot"
        ),
        "doas" => matches!(flag, "-u" | "-C"),
        "pkexec" => flag == "--user",
        "env" => matches!(flag, "-u" | "-C" | "--unset" | "--chdir"),
        "timeout" => matches!(flag, "-k" | "-s" | "--kill-after" | "--signal"),
        "nice" => matches!(flag, "-n" | "--adjustment"),
        "ionice" => matches!(flag, "-c" | "-n" | "-p" | "-P" | "-u"),
        "stdbuf" => matches!(flag, "-i" | "-o" | "-e" | "--input" | "--output" | "--error"),
        "exec" => flag == "-a",
        "time" => matches!(flag, "-f" | "-o" | "--format" | "--output"),
        "xargs" => matches!(
            flag,
            "-I" | "-L"
                | "-n"
                | "-P"
                | "-s"
                | "-d"
                | "-E"
                | "-a"
                | "--replace"
                | "--max-lines"
                | "--max-args"
                | "--max-procs"
                | "--max-chars"
                | "--delimiter"
                | "--eof"
                | "--arg-file"
        ),
        _ => false,
    }
}

fn extract_shell_c_payload(args: &[String]) -> Option<String> {
    let mut i = 0;
    let mut has_c = false;
    while i < args.len() {
        let tok = &args[i];
        if tok == "--" {
            i += 1;
            break;
        }
        if let Some(payload) = tok.strip_prefix("--command=") {
            return Some(payload.to_string());
        }
        if tok == "--command" {
            return args.get(i + 1).cloned();
        }
        if matches!(tok.as_str(), "-o" | "+o" | "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        if tok.starts_with('-') && !tok.starts_with("--") {
            if tok[1..].contains('c') {
                has_c = true;
            }
            i += 1;
            continue;
        }
        if tok.starts_with("--") {
            i += 1;
            continue;
        }
        break;
    }
    if has_c {
        args.get(i).cloned()
    } else {
        None
    }
}

fn check_invocations_destructive(
    raw: &str,
    invocations: &[Vec<String>],
) -> Result<(), SafetyError> {
    let norm = normalize_deobfuscated(raw);
    if norm.contains("--no-preserve-root") {
        return Err(SafetyError::DestructiveCommand {
            pattern: "--no-preserve-root".to_string(),
        });
    }

    for seg in invocations {
        check_segment_destructive(seg)?;
    }

    if contains_dd_if(&norm) {
        return Err(SafetyError::DestructiveCommand {
            pattern: "dd if=".to_string(),
        });
    }

    Ok(())
}

fn check_segment_destructive(tokens: &[String]) -> Result<(), SafetyError> {
    if tokens.is_empty() {
        return Ok(());
    }
    let cmd_clean = normalize_deobfuscated(&tokens[0]);
    let cmd_base = basename(&cmd_clean);
    let args: Vec<String> = tokens[1..]
        .iter()
        .map(|t| normalize_deobfuscated(t))
        .collect();

    // `mkfs`, `mkfs.ext4`, `/sbin/mkfs.btrfs`, `wipefs`
    if cmd_base == "mkfs" || cmd_base.starts_with("mkfs.") || cmd_base == "wipefs" {
        return Err(SafetyError::DestructiveCommand {
            pattern: cmd_base.to_string(),
        });
    }

    // `dd if=...`
    if cmd_base == "dd" && args.iter().any(|a| a.starts_with("if=")) {
        return Err(SafetyError::DestructiveCommand {
            pattern: "dd if=".to_string(),
        });
    }

    // `rm -rf /` (including `/.`, `/..`, `/*`, `/tmp/..`, `-- /`)
    if cmd_base == "rm" {
        let mut recursive = false;
        let mut force = false;
        let mut targets_root = false;
        let mut after_double_dash = false;
        for a in &args {
            if !after_double_dash && a == "--" {
                after_double_dash = true;
                continue;
            }
            if !after_double_dash && a == "--recursive" {
                recursive = true;
            } else if !after_double_dash && a == "--force" {
                force = true;
            } else if !after_double_dash && a == "--no-preserve-root" {
                return Err(SafetyError::DestructiveCommand {
                    pattern: "rm --no-preserve-root".to_string(),
                });
            } else if !after_double_dash && a.starts_with('-') && !a.starts_with("--") {
                if a.contains('r') || a.contains('R') {
                    recursive = true;
                }
                if a.contains('f') {
                    force = true;
                }
            } else if is_root_path_target(a) {
                targets_root = true;
            }
        }
        if recursive && force && targets_root {
            return Err(SafetyError::DestructiveCommand {
                pattern: "rm -rf /".to_string(),
            });
        }
    }

    Ok(())
}

fn is_root_path_target(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.is_empty() || (stack.len() == 1 && matches!(stack[0], "*" | ".*"))
}

fn contains_dd_if(norm: &str) -> bool {
    let words: Vec<&str> = norm.split_whitespace().collect();
    for (i, w) in words.iter().enumerate() {
        let base = basename(w);
        if base == "dd" {
            for next in &words[i + 1..] {
                if next.starts_with("if=") {
                    return true;
                }
                if matches!(*next, ";" | "&&" | "||" | "|") {
                    break;
                }
            }
        }
    }
    false
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Quote-aware shell segment splitter that still extracts command substitutions
/// (`$(...)` and `` `...` ``) inside double quotes.
fn split_shell_segments(input: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < chars.len() {
        let c = chars[i];
        if escaped {
            current.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            current.push(c);
            escaped = true;
            i += 1;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            current.push(c);
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            current.push(c);
            i += 1;
            continue;
        }

        // Command substitution executes both unquoted and inside double quotes.
        if !in_single {
            if c == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
                if !current.trim().is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                i += 2;
                let mut depth = 1usize;
                let mut sub = String::new();
                while i < chars.len() && depth > 0 {
                    if chars[i] == '(' {
                        depth += 1;
                    } else if chars[i] == ')' {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    sub.push(chars[i]);
                    i += 1;
                }
                if !sub.trim().is_empty() {
                    segments.extend(split_shell_segments(&sub));
                }
                continue;
            }
            if c == '`' {
                if !current.trim().is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                i += 1;
                let mut sub = String::new();
                while i < chars.len() && chars[i] != '`' {
                    sub.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() && chars[i] == '`' {
                    i += 1;
                }
                if !sub.trim().is_empty() {
                    segments.extend(split_shell_segments(&sub));
                }
                continue;
            }
        }

        if !in_single
            && !in_double
            && matches!(c, ';' | '\n' | '|' | '&' | '(' | ')')
        {
            if !current.trim().is_empty() {
                segments.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
            i += 1;
            continue;
        }

        current.push(c);
        i += 1;
    }
    if !current.trim().is_empty() {
        segments.push(current);
    }
    segments
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

// ============================================================================
// Unit Tests (Thermal/Power Lock, Destructive Patterns, SafetyTier Matrix)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Domain;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn sample_strategy(
        tier: SafetyTier,
        cmd: Option<&[&str]>,
        revert: Option<&str>,
        requires_sudo: bool,
    ) -> Strategy {
        Strategy {
            id: "test_strat".into(),
            title: "Test Strategy".into(),
            rationale: "Testing".into(),
            tier,
            cmd: cmd.map(argv),
            revert: revert.map(ToString::to_string),
            requires_sudo,
            verify_domain: Domain::Net,
            estimated_secs: 2,
        }
    }

    #[test]
    fn blocks_all_thermal_and_power_lock_patterns() {
        let forbidden: &[&[&str]] = &[
            &["systemctl", "stop", "dell-fan-override"],
            &["systemctl", "restart", "dell-fan-override.service"],
            &["systemctl", "disable", "--now", "dell-fan-keeper.timer"],
            &["systemctl", "mask", "dell-cool-profile.service"],
            &["sh", "-c", "echo 10000000 > /sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw"],
            &["tee", "/sys/class/powercap/intel-rapl/enabled"],
            &["modprobe", "-r", "intel_rapl_common"],
            &["sh", "-c", "systemctl stop DELL-FAN-\"OVERRIDE\""],
            &["sh", "-c", "cat /sys/devices/virtual/powercap/intel-rapl:0/name"],
        ];

        for cmd in forbidden {
            let v = argv(cmd);
            // Blocked even when confirmed_sudo == true!
            let res = validate_command(&v, true);
            assert!(
                matches!(res, Err(SafetyError::ThermalPowerLock { .. })),
                "expected ThermalPowerLock for {:?}, got {:?}",
                cmd,
                res
            );
        }
    }

    #[test]
    fn blocks_all_destructive_patterns() {
        let destructive: &[&[&str]] = &[
            &["rm", "-rf", "/"],
            &["rm", "-fr", "/"],
            &["rm", "-r", "-f", "/"],
            &["rm", "--recursive", "--force", "/"],
            &["rm", "-rf", "/*"],
            &["rm", "-rf", "/."],
            &["rm", "-rf", "/.."],
            &["rm", "-rf", "--", "/"],
            &["rm", "-rf", "/tmp/.."],
            &["rm", "-rf", "/tmp/x", "--no-preserve-root"],
            &["sh", "-c", "echo ok && rm -rf /"],
            &["sudo", "-u", "root", "rm", "-rf", "/"],
            &["sudo", "-H", "rm", "-rf", "/"],
            &["sudo", "-u", "root", "mkfs.ext4", "/dev/sda1"],
            &["timeout", "5", "rm", "-rf", "/"],
            &["nice", "-n", "10", "wipefs", "-a", "/dev/sda"],
            &["mkfs.ext4", "/dev/sda1"],
            &["/sbin/mkfs", "/dev/nvme0n1p1"],
            &["sh", "-c", "mkfs.btrfs -f /dev/sdb"],
            &["dd", "if=/dev/zero", "of=/dev/sda", "bs=1M"],
            &["/bin/dd", "if=/dev/urandom", "of=/dev/null"],
            &["sh", "-c", "dd  if=/dev/zero of=/tmp/disk.img"],
            &["wipefs", "-a", "/dev/sda"],
        ];

        for cmd in destructive {
            let v = argv(cmd);
            let res = validate_command(&v, true);
            assert!(
                matches!(res, Err(SafetyError::DestructiveCommand { .. })),
                "expected DestructiveCommand for {:?}, got {:?}",
                cmd,
                res
            );
        }
    }

    #[test]
    fn allows_safe_non_destructive_commands() {
        assert!(validate_command(&argv(&["nmcli", "radio", "wifi", "on"]), false).is_ok());
        assert!(validate_command(&argv(&["nmcli", "connection", "up", "Su Casa"]), false).is_ok());
        assert!(validate_command(&argv(&["sh", "-c", "nmcli connection up 'Su Casa'"]), false).is_ok());
        assert!(validate_command(&argv(&["resolvectl", "flush-caches"]), false).is_ok());
        assert!(validate_command(&argv(&["rm", "-f", "/tmp/ironclad-test.tmp"]), false).is_ok());
        assert!(validate_command(&argv(&["rm", "-rf", "/tmp/ironclad-scratch"]), false).is_ok());
    }

    #[test]
    fn blocks_unconfirmed_sudo_including_obfuscated_and_shell_wrapped() {
        let sudo_cmds: &[&[&str]] = &[
            &["sudo", "systemctl", "restart", "NetworkManager"],
            &["/usr/bin/sudo", "ip", "neigh", "flush", "all"],
            &["pkexec", "nmcli", "networking", "on"],
            &["doas", "mount", "-a"],
            &["sh", "-c", "echo ok && sudo systemctl restart systemd-resolved"],
            &["sh", "-c", "s\\udo nmcli general reload"],
            &["sh", "-c", "env -i sudo id"],
            &["sh", "-c", "exec sudo id"],
            &["sh", "-c", "timeout 5 sudo id"],
            &["sh", "-c", "bash -c 'sudo id'"],
            &["sh", "-c", "echo \"$(sudo id)\""],
        ];

        for cmd in sudo_cmds {
            let v = argv(cmd);
            assert!(
                matches!(
                    validate_command(&v, false),
                    Err(SafetyError::UnconfirmedSudo { .. })
                ),
                "expected UnconfirmedSudo for {:?}",
                cmd
            );
            assert!(
                validate_command(&v, true).is_ok(),
                "expected confirmed sudo to pass for {:?}",
                cmd
            );
        }
    }

    #[test]
    fn strategy_invariants_forbid_revert_and_sudo_in_auto_safe() {
        // revert.is_some() in AutoSafe -> REJECTED
        let bad_revert = sample_strategy(
            SafetyTier::AutoSafe,
            Some(&["iw", "dev", "wlp2s0", "set", "power_save", "off"]),
            Some("iw dev wlp2s0 set power_save on"),
            false,
        );
        assert!(matches!(
            validate_strategy(&bad_revert),
            Err(SafetyError::RevertForbiddenInAutoSafe { .. })
        ));
        assert!(authorize_execution(&bad_revert, ExecutionPolicy::AutoSafeOnly).is_err());

        // requires_sudo in AutoSafe -> REJECTED
        let bad_sudo_flag = sample_strategy(
            SafetyTier::AutoSafe,
            Some(&["sudo", "systemctl", "restart", "NetworkManager"]),
            None,
            true,
        );
        assert!(matches!(
            validate_strategy(&bad_sudo_flag),
            Err(SafetyError::SudoRequiresConfirmSudoTier { .. })
        ));

        // Hidden sudo with requires_sudo=false -> REJECTED
        let sneaky_sudo = sample_strategy(
            SafetyTier::AutoSafe,
            Some(&["sudo", "resolvectl", "flush-caches"]),
            None,
            false,
        );
        assert!(matches!(
            validate_strategy(&sneaky_sudo),
            Err(SafetyError::SudoRequiresConfirmSudoTier { .. })
        ));

        // Forbidden thermal unit inside revert string -> REJECTED
        let bad_revert_lock = sample_strategy(
            SafetyTier::ConfirmRevertable,
            Some(&["nmcli", "device", "reapply", "wlp2s0"]),
            Some("systemctl restart dell-fan-override"),
            false,
        );
        assert!(matches!(
            validate_strategy(&bad_revert_lock),
            Err(SafetyError::ThermalPowerLock { .. })
        ));

        // BlockedLocked tier -> ALWAYS REJECTED
        let locked = sample_strategy(SafetyTier::BlockedLocked, None, None, false);
        assert!(matches!(
            validate_strategy(&locked),
            Err(SafetyError::BlockedLocked { .. })
        ));

        // ManualOnly with cmd: None -> VALID, but not executable
        let manual = sample_strategy(SafetyTier::ManualOnly, None, None, false);
        assert!(validate_strategy(&manual).is_ok());
        assert!(authorize_execution(&manual, ExecutionPolicy::ConfirmedSudo).is_err());
    }

    #[test]
    fn authorization_policy_matrix_enforced() {
        let auto_safe = sample_strategy(
            SafetyTier::AutoSafe,
            Some(&["resolvectl", "flush-caches"]),
            None,
            false,
        );
        let confirm_local = sample_strategy(
            SafetyTier::ConfirmLocal,
            Some(&["nmcli", "connection", "up", "HomeWiFi"]),
            None,
            false,
        );
        let confirm_rev = sample_strategy(
            SafetyTier::ConfirmRevertable,
            Some(&["nmcli", "device", "wifi", "connect", "DecoMesh"]),
            Some("nmcli connection up HomeWiFi"),
            false,
        );
        let confirm_sudo = sample_strategy(
            SafetyTier::ConfirmSudo,
            Some(&["sudo", "systemctl", "restart", "NetworkManager"]),
            None,
            true,
        );

        // DryRun blocks all execution
        assert_eq!(
            authorize_execution(&auto_safe, ExecutionPolicy::DryRun),
            Err(SafetyError::DryRunOnly)
        );

        // AutoSafeOnly permits ONLY AutoSafe
        assert!(authorize_execution(&auto_safe, ExecutionPolicy::AutoSafeOnly).is_ok());
        assert!(authorize_execution(&confirm_local, ExecutionPolicy::AutoSafeOnly).is_err());
        assert!(authorize_execution(&confirm_rev, ExecutionPolicy::AutoSafeOnly).is_err());
        assert!(authorize_execution(&confirm_sudo, ExecutionPolicy::AutoSafeOnly).is_err());

        // ConfirmedLocal permits AutoSafe + ConfirmLocal
        assert!(authorize_execution(&confirm_local, ExecutionPolicy::ConfirmedLocal).is_ok());
        assert!(authorize_execution(&confirm_rev, ExecutionPolicy::ConfirmedLocal).is_err());
        assert!(authorize_execution(&confirm_sudo, ExecutionPolicy::ConfirmedLocal).is_err());

        // ConfirmedRevertable permits up to ConfirmRevertable, still blocks sudo
        assert!(authorize_execution(&confirm_rev, ExecutionPolicy::ConfirmedRevertable).is_ok());
        assert!(authorize_execution(&confirm_sudo, ExecutionPolicy::ConfirmedRevertable).is_err());

        // ConfirmedSudo permits ConfirmSudo
        assert!(authorize_execution(&confirm_sudo, ExecutionPolicy::ConfirmedSudo).is_ok());
    }

    #[test]
    fn read_only_lock_check_helper_is_strict() {
        assert!(is_read_only_lock_check(&argv(&[
            "systemctl",
            "is-active",
            "dell-fan-override",
            "dell-fan-keeper.timer",
            "dell-cool-profile.service",
        ])));
        assert!(!is_read_only_lock_check(&argv(&[
            "systemctl",
            "stop",
            "dell-fan-override",
        ])));
        assert!(!is_read_only_lock_check(&argv(&[
            "systemctl",
            "is-active",
            "dell-fan-override;rm -rf /",
        ])));
    }
}
