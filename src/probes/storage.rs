//! Storage, filesystem, swap, log/cache bloat, and hang-proof SMB (`~/AI-Shared`) probes.
//!
//! All remote SMB checks run through `CommandRunner` with a strict 2-second timeout,
//! and `df` is invoked with `-l` (local filesystems only) so a stale CIFS mount over
//! Tailscale can never stall local disk checks or freeze `ironclad-doctor`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::exec::CommandRunner;
use crate::model::{MountUsage, StorageFacts};

const CMD_TIMEOUT: Duration = Duration::from_secs(2);
const CACHE_DU_TIMEOUT: Duration = Duration::from_millis(1500);
const SMB_STAT_TIMEOUT: Duration = Duration::from_secs(2);

/// Directory names that cause severe slow-I/O latency if stored directly on the
/// Tailscale SMB share (`~/AI-Shared`).
const HEAVY_SMB_CACHE_NAMES: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".cache",
    ".npm",
    ".cargo",
];

/// Parsed entry from `/proc/mounts` or `/etc/fstab`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcMountEntry {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
}

impl ProcMountEntry {
    pub fn is_read_only(&self) -> bool {
        self.options.iter().any(|o| o == "ro")
    }
}

/// Collect live storage, swap, journal/cache, and hang-proof SMB telemetry.
pub fn probe_storage(runner: &dyn CommandRunner) -> (StorageFacts, Vec<String>) {
    let mut facts = StorageFacts::default();
    let mut errors = Vec::new();

    let home = runner
        .env_var("HOME")
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| "/root".to_string());
    // The SMB share to watch: $IRONCLAD_SMB_PATH, else ~/AI-Shared.
    let default_smb_path = runner
        .env_var("IRONCLAD_SMB_PATH")
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| format!("{}/AI-Shared", home.trim_end_matches('/')));
    facts.smb_mount_path = default_smb_path.clone();

    // 1. Parse /proc/mounts for read-only mount detection and active CIFS/SMB mounts.
    let proc_mounts = match runner.read_file("/proc/mounts") {
        Ok(content) => {
            let (entries, bad_lines) = parse_proc_mounts(&content);
            if bad_lines > 0 {
                errors.push(format!(
                    "storage: /proc/mounts had {bad_lines} malformed line(s)"
                ));
            }
            entries
        }
        Err(e) => {
            errors.push(format!("storage: failed to read /proc/mounts: {e}"));
            Vec::new()
        }
    };

    let mut ro_map: BTreeMap<String, bool> = BTreeMap::new();
    let mut ro_mounts_set: BTreeSet<String> = BTreeSet::new();
    for entry in &proc_mounts {
        let ro = entry.is_read_only();
        ro_map.insert(entry.mount_point.clone(), ro);
        if ro && is_writable_storage_fs(&entry.fs_type, &entry.mount_point) {
            ro_mounts_set.insert(entry.mount_point.clone());
        }
    }
    facts.read_only_mounts = ro_mounts_set.into_iter().collect();

    // 2. Local disk space (`df -PTl`) — `-l` prevents hanging on stale CIFS/NFS mounts.
    let mut mounts: Vec<MountUsage> = match runner.run("df", &["-PTl"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("storage: `df -PTl` timed out".to_string());
            Vec::new()
        }
        Ok(out) if out.success() => {
            let (parsed, bad_lines) = parse_df_pt(&out.stdout);
            if bad_lines > 0 {
                errors.push(format!(
                    "storage: `df -PTl` had {bad_lines} malformed line(s)"
                ));
            }
            parsed
        }
        Ok(out) => {
            // Even on partial failure, parse any valid lines while logging the error.
            let msg = out.stderr.trim();
            errors.push(format!(
                "storage: `df -PTl` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
            let (parsed, _) = parse_df_pt(&out.stdout);
            parsed
        }
        Err(e) => {
            errors.push(format!("storage: `df -PTl` failed: {e}"));
            Vec::new()
        }
    };

    // 3. Local inode usage (`df -Pil`).
    let inode_map: BTreeMap<String, f64> = match runner.run("df", &["-Pil"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("storage: `df -Pil` timed out".to_string());
            BTreeMap::new()
        }
        Ok(out) if out.success() => {
            let (map, bad_lines) = parse_df_pi(&out.stdout);
            if bad_lines > 0 {
                errors.push(format!(
                    "storage: `df -Pil` had {bad_lines} malformed line(s)"
                ));
            }
            map
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            errors.push(format!(
                "storage: `df -Pil` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
            let (map, _) = parse_df_pi(&out.stdout);
            map
        }
        Err(e) => {
            errors.push(format!("storage: `df -Pil` failed: {e}"));
            BTreeMap::new()
        }
    };

    let mut max_inode: Option<f64> = None;
    for m in &mut mounts {
        if let Some(&ro) = ro_map.get(&m.mount_point) {
            m.read_only = ro;
        }
        if let Some(&inode_pct) = inode_map.get(&m.mount_point) {
            m.inodes_used_pct = Some(inode_pct);
            max_inode = Some(match max_inode {
                Some(prev) => prev.max(inode_pct),
                None => inode_pct,
            });
        }
        if m.mount_point == "/" {
            facts.root_used_pct = Some(m.used_pct);
        } else if m.mount_point == "/home" {
            facts.home_used_pct = Some(m.used_pct);
        }
    }
    facts.max_inode_pct = max_inode;
    facts.mounts = mounts;

    // 4. Swap usage from `/proc/meminfo`.
    match runner.read_file("/proc/meminfo") {
        Ok(content) => match parse_swap_from_meminfo(&content) {
            Some((total_kb, free_kb)) => {
                let used_kb = total_kb.saturating_sub(free_kb);
                facts.swap_total_mb = total_kb / 1024;
                facts.swap_used_mb = used_kb / 1024;
                facts.swap_used_pct = if total_kb > 0 {
                    (used_kb as f64 / total_kb as f64) * 100.0
                } else {
                    0.0
                };
            }
            None => {
                errors.push("storage: failed to parse SwapTotal/SwapFree in /proc/meminfo".into());
            }
        },
        Err(e) => {
            errors.push(format!("storage: failed to read /proc/meminfo: {e}"));
        }
    }

    // 5. Systemd journal disk usage (`journalctl --disk-usage`).
    match runner.run("journalctl", &["--disk-usage"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("storage: `journalctl --disk-usage` timed out".to_string());
        }
        Ok(out) if out.success() => match parse_journal_disk_usage_mb(&out.stdout) {
            Some(mb) => facts.journal_disk_mb = Some(mb),
            None => errors.push(format!(
                "storage: could not parse journalctl --disk-usage output: '{}'",
                out.stdout.trim()
            )),
        },
        Ok(out) => {
            let msg = out.stderr.trim();
            errors.push(format!(
                "storage: `journalctl --disk-usage` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
        }
        Err(e) => {
            errors.push(format!("storage: `journalctl --disk-usage` failed: {e}"));
        }
    }

    // 6. Bounded fast `~/.cache` size check (`du -sk ~/.cache`).
    let cache_dir = format!("{}/.cache", home.trim_end_matches('/'));
    if runner.path_exists(&cache_dir) {
        match runner.run("du", &["-sk", &cache_dir], CACHE_DU_TIMEOUT) {
            Ok(out) if out.timed_out => {
                errors.push(format!(
                    "storage: `du -sk {cache_dir}` timed out after {}ms",
                    out.elapsed_ms
                ));
            }
            Ok(out) => {
                if let Some(mb) = parse_du_sk_mb(&out.stdout) {
                    facts.home_cache_mb = Some(mb);
                } else if !out.stdout.trim().is_empty() {
                    errors.push(format!(
                        "storage: could not parse `du -sk` output: '{}'",
                        out.stdout.trim()
                    ));
                }
                if !out.success() {
                    let msg = out.stderr.trim();
                    errors.push(format!(
                        "storage: `du -sk {cache_dir}` exited {:?}: {}",
                        out.exit_code,
                        if msg.is_empty() { "partial read error" } else { msg }
                    ));
                }
            }
            Err(e) => {
                errors.push(format!("storage: `du -sk {cache_dir}` failed: {e}"));
            }
        }
    }

    // 7. Hang-proof SMB (`~/AI-Shared`) check.
    probe_smb(runner, &proc_mounts, &default_smb_path, &mut facts, &mut errors);

    (facts, errors)
}

fn probe_smb(
    runner: &dyn CommandRunner,
    proc_mounts: &[ProcMountEntry],
    default_smb_path: &str,
    facts: &mut StorageFacts,
    errors: &mut Vec<String>,
) {
    // With $IRONCLAD_SMB_PATH set, watch exactly that mount. Otherwise prefer a CIFS mount at
    // `default_smb_path` or any `.../AI-Shared`, else any CIFS mount.
    let explicit = runner
        .env_var("IRONCLAD_SMB_PATH")
        .is_some_and(|p| !p.trim().is_empty());
    let cifs_entry = proc_mounts
        .iter()
        .find(|m| is_smb_fs(&m.fs_type) && m.mount_point == default_smb_path)
        .or_else(|| {
            if explicit {
                return None;
            }
            proc_mounts
                .iter()
                .find(|m| is_smb_fs(&m.fs_type) && m.mount_point.ends_with("/AI-Shared"))
        })
        .or_else(|| {
            if explicit {
                None
            } else {
                proc_mounts.iter().find(|m| is_smb_fs(&m.fs_type))
            }
        });

    if let Some(entry) = cifs_entry {
        facts.smb_mounted = true;
        facts.smb_mount_path = entry.mount_point.clone();
        facts.smb_remote = Some(entry.device.clone());
        facts.smb_over_tailscale = is_tailscale_smb(&entry.device, &entry.options);

        // Strict 2-second timeout probe so a stale CIFS mount over Tailscale NEVER hangs the CLI.
        match runner.run("stat", &["-t", &facts.smb_mount_path], SMB_STAT_TIMEOUT) {
            Ok(out) if out.timed_out => {
                facts.smb_timed_out = true;
                facts.smb_responsive = Some(false);
                facts.smb_latency_ms = Some(out.elapsed_ms);
                errors.push(format!(
                    "storage: SMB mount '{}' timed out after {}ms (stale CIFS mount)",
                    facts.smb_mount_path, out.elapsed_ms
                ));
            }
            Ok(out) if out.success() => {
                facts.smb_timed_out = false;
                facts.smb_responsive = Some(true);
                facts.smb_latency_ms = Some(out.elapsed_ms);

                // Single non-recursive top-level listing to detect slow-I/O caches on SMB.
                match runner.list_dir(&facts.smb_mount_path) {
                    Ok(entries) => {
                        facts.smb_heavy_caches_detected = entries
                            .into_iter()
                            .filter(|name| HEAVY_SMB_CACHE_NAMES.contains(&name.as_str()))
                            .collect();
                    }
                    Err(e) => {
                        errors.push(format!(
                            "storage: failed to list SMB mount '{}': {e}",
                            facts.smb_mount_path
                        ));
                    }
                }
            }
            Ok(out) => {
                facts.smb_timed_out = false;
                facts.smb_responsive = Some(false);
                facts.smb_latency_ms = Some(out.elapsed_ms);
                let msg = out.stderr.trim();
                errors.push(format!(
                    "storage: SMB mount '{}' unresponsive (exit {:?}): {}",
                    facts.smb_mount_path,
                    out.exit_code,
                    if msg.is_empty() { "stat failed" } else { msg }
                ));
            }
            Err(e) => {
                facts.smb_timed_out = false;
                facts.smb_responsive = Some(false);
                errors.push(format!(
                    "storage: failed to run `stat -t {}`: {e}",
                    facts.smb_mount_path
                ));
            }
        }
    } else {
        facts.smb_mounted = false;
        facts.smb_responsive = None;
        facts.smb_timed_out = false;

        // Optional read-only enrichment from /etc/fstab so causal DAG still knows if
        // the configured SMB share routes over Tailscale (100.64.0.0/10) even when unmounted.
        if let Ok(fstab) = runner.read_file("/etc/fstab") {
            let entry = if explicit {
                let (entries, _) = parse_proc_mounts(&fstab);
                entries
                    .into_iter()
                    .find(|e| is_smb_fs(&e.fs_type) && e.mount_point == default_smb_path)
            } else {
                parse_fstab_smb(&fstab, default_smb_path)
            };
            if let Some(entry) = entry {
                facts.smb_mount_path = entry.mount_point;
                facts.smb_over_tailscale = is_tailscale_smb(&entry.device, &entry.options);
                facts.smb_remote = Some(entry.device);
            }
        }
    }
}

/// Parse `/proc/mounts` lines into structured entries, returning `(entries, malformed_line_count)`.
pub fn parse_proc_mounts(content: &str) -> (Vec<ProcMountEntry>, usize) {
    let mut entries = Vec::new();
    let mut bad = 0usize;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            bad += 1;
            continue;
        }
        let device = unescape_mount_field(parts[0]);
        let mount_point = unescape_mount_field(parts[1]);
        let fs_type = parts[2].to_string();
        let options = parts[3]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        entries.push(ProcMountEntry {
            device,
            mount_point,
            fs_type,
            options,
        });
    }

    (entries, bad)
}

/// Parse `/etc/fstab` for a configured CIFS/SMB mount matching `default_smb_path` or `AI-Shared`.
pub fn parse_fstab_smb(content: &str, default_smb_path: &str) -> Option<ProcMountEntry> {
    let (entries, _) = parse_proc_mounts(content);
    entries
        .iter()
        .find(|e| is_smb_fs(&e.fs_type) && e.mount_point == default_smb_path)
        .or_else(|| {
            entries
                .iter()
                .find(|e| is_smb_fs(&e.fs_type) && e.mount_point.ends_with("/AI-Shared"))
        })
        .or_else(|| entries.iter().find(|e| is_smb_fs(&e.fs_type)))
        .cloned()
}

/// Unescape octal escape sequences used by the kernel in `/proc/mounts` (`\040`, `\011`, `\012`, `\134`).
pub fn unescape_mount_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Parse `df -PT` / `df -PTl` output into real storage `MountUsage` entries.
pub fn parse_df_pt(output: &str) -> (Vec<MountUsage>, usize) {
    let mut mounts = Vec::new();
    let mut bad = 0usize;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Filesystem") {
            continue;
        }
        let Some((device, rest)) = split_next_token(line) else {
            bad += 1;
            continue;
        };
        let Some((fs_type, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((total_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((used_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((avail_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((cap_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let mount_point = rest.trim();
        if mount_point.is_empty() {
            bad += 1;
            continue;
        }

        if !is_real_df_mount(fs_type, mount_point) {
            continue;
        }

        let (Ok(total_kb), Ok(used_kb), Ok(avail_kb)) = (
            total_s.parse::<u64>(),
            used_s.parse::<u64>(),
            avail_s.parse::<u64>(),
        ) else {
            bad += 1;
            continue;
        };

        let used_pct = if cap_s == "-" {
            if total_kb > 0 {
                (used_kb as f64 / total_kb as f64) * 100.0
            } else {
                0.0
            }
        } else if let Some(num) = cap_s.strip_suffix('%').and_then(|s| s.parse::<f64>().ok()) {
            if num.is_finite() && num >= 0.0 {
                num
            } else {
                bad += 1;
                continue;
            }
        } else {
            bad += 1;
            continue;
        };

        mounts.push(MountUsage {
            mount_point: mount_point.to_string(),
            device: device.to_string(),
            fs_type: fs_type.to_string(),
            total_kb,
            used_kb,
            avail_kb,
            used_pct,
            inodes_used_pct: None,
            read_only: false,
        });
    }

    (mounts, bad)
}

/// Parse `df -Pi` / `df -Pil` output into `mount_point -> inode_used_pct`.
pub fn parse_df_pi(output: &str) -> (BTreeMap<String, f64>, usize) {
    let mut map = BTreeMap::new();
    let mut bad = 0usize;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Filesystem") {
            continue;
        }
        let Some((_device, rest)) = split_next_token(line) else {
            bad += 1;
            continue;
        };
        let Some((inodes_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((_iused_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((_ifree_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((iuse_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let mount_point = rest.trim();
        if mount_point.is_empty() {
            bad += 1;
            continue;
        }
        if inodes_s == "-" || iuse_s == "-" {
            continue;
        }
        let Ok(inodes) = inodes_s.parse::<u64>() else {
            bad += 1;
            continue;
        };
        if inodes == 0 {
            continue;
        }
        if let Some(pct) = iuse_s.strip_suffix('%').and_then(|s| s.parse::<f64>().ok()) {
            if pct.is_finite() && pct >= 0.0 {
                map.insert(mount_point.to_string(), pct);
            } else {
                bad += 1;
            }
        } else {
            bad += 1;
        }
    }

    (map, bad)
}

/// Extract `(SwapTotal_kB, SwapFree_kB)` from `/proc/meminfo`.
pub fn parse_swap_from_meminfo(content: &str) -> Option<(u64, u64)> {
    let mut total: Option<u64> = None;
    let mut free: Option<u64> = None;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val_s) = parts.next() else { continue };
        match key {
            "SwapTotal:" => total = val_s.parse::<u64>().ok(),
            "SwapFree:" => free = val_s.parse::<u64>().ok(),
            _ => {}
        }
    }

    match (total, free) {
        (Some(t), Some(f)) => Some((t, f)),
        _ => None,
    }
}

/// Parse `journalctl --disk-usage` output (e.g. `... take up 80.7M in the file system.`) into MB.
pub fn parse_journal_disk_usage_mb(output: &str) -> Option<u64> {
    // Look after "take up " first, then fall back to scanning all tokens for a size literal.
    let search_slice = output
        .find("take up ")
        .map(|idx| &output[idx + "take up ".len()..])
        .unwrap_or(output);

    let tokens: Vec<&str> = search_slice.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        let cleaned = tok.trim_end_matches(['.', ',', ';']);
        if let Some(mb) = parse_human_size_mb(cleaned) {
            return Some(mb);
        }
        // Handle split unit format like "80.7 MiB"
        if let (Ok(val), Some(next)) = (cleaned.parse::<f64>(), tokens.get(idx + 1)) {
            let unit = next.trim_end_matches(['.', ',', ';']);
            if let Some(mb) = scale_size_to_mb(val, unit) {
                return Some(mb);
            }
        }
    }
    None
}

fn parse_human_size_mb(tok: &str) -> Option<u64> {
    if tok.is_empty() {
        return None;
    }
    let split_idx = tok
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(tok.len());
    if split_idx == 0 || split_idx == tok.len() {
        return None;
    }
    let num: f64 = tok[..split_idx].parse().ok()?;
    let unit = &tok[split_idx..];
    scale_size_to_mb(num, unit)
}

fn scale_size_to_mb(num: f64, unit: &str) -> Option<u64> {
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let mb = match unit.to_ascii_uppercase().as_str() {
        "B" => num / (1024.0 * 1024.0),
        "K" | "KB" | "KIB" => num / 1024.0,
        "M" | "MB" | "MIB" => num,
        "G" | "GB" | "GIB" => num * 1024.0,
        "T" | "TB" | "TIB" => num * 1024.0 * 1024.0,
        _ => return None,
    };
    Some(mb.round() as u64)
}

/// Parse `du -sk <path>` output (`<kb>\t<path>`) into MB.
pub fn parse_du_sk_mb(output: &str) -> Option<u64> {
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(first) = trimmed.split_whitespace().next() {
            if let Ok(kb) = first.parse::<u64>() {
                return Some(kb / 1024);
            }
        }
    }
    None
}

/// Returns true if an SMB remote path or mount option targets a Tailscale CGNAT IP
/// (`100.64.0.0/10`) or MagicDNS `.ts.net` host.
pub fn is_tailscale_smb(device: &str, options: &[String]) -> bool {
    let trimmed = device.trim_start_matches('/').trim_start_matches('\\');
    let host = trimmed
        .split(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if is_tailscale_host(&host) {
        return true;
    }
    for opt in options {
        if let Some(addr) = opt.strip_prefix("addr=") {
            if is_tailscale_host(&addr.to_ascii_lowercase()) {
                return true;
            }
        }
    }
    false
}

fn is_tailscale_host(host: &str) -> bool {
    if host.ends_with(".ts.net") {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 {
        if let (Ok(a), Ok(b), Ok(_c), Ok(_d)) = (
            parts[0].parse::<u8>(),
            parts[1].parse::<u8>(),
            parts[2].parse::<u8>(),
            parts[3].parse::<u8>(),
        ) {
            return a == 100 && (64..=127).contains(&b);
        }
    }
    false
}

fn is_smb_fs(fs_type: &str) -> bool {
    matches!(fs_type, "cifs" | "smb3" | "smb")
}

fn is_real_df_mount(fs_type: &str, mount_point: &str) -> bool {
    if mount_point == "/" || mount_point == "/home" {
        return true;
    }
    !matches!(
        fs_type,
        "tmpfs"
            | "devtmpfs"
            | "efivarfs"
            | "squashfs"
            | "overlay"
            | "proc"
            | "sysfs"
            | "ramfs"
            | "autofs"
            | "cgroup"
            | "cgroup2"
            | "debugfs"
            | "tracefs"
            | "securityfs"
            | "pstore"
            | "configfs"
            | "hugetlbfs"
            | "mqueue"
            | "bpf"
            | "nsfs"
            | "devpts"
            | "fusectl"
    )
}

fn is_writable_storage_fs(fs_type: &str, mount_point: &str) -> bool {
    if mount_point == "/" || mount_point == "/home" {
        return !matches!(fs_type, "squashfs" | "iso9660" | "erofs");
    }
    matches!(
        fs_type,
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "f2fs"
            | "zfs"
            | "vfat"
            | "exfat"
            | "ntfs"
            | "ntfs3"
            | "cifs"
            | "smb3"
            | "nfs"
            | "nfs4"
    )
}

fn split_next_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx..])),
        None => Some((trimmed, "")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CmdOutput, ExecError, MockRunner};

    const SAMPLE_DF_PT: &str = "\
Filesystem     Type     1024-blocks      Used Available Capacity Mounted on
tmpfs          tmpfs        3275056      1984   3273072       1% /run
efivarfs       efivarfs         384       157       223      42% /sys/firmware/efi/efivars
/dev/sda3      ext4       479077064 344274688 110393084      76% /
/dev/sda2      vfat          524252      6288    517964       2% /boot/efi
";

    const SAMPLE_DF_PI: &str = "\
Filesystem       Inodes   IUsed    IFree IUse% Mounted on
tmpfs           4093817    1189  4092628    1% /run
efivarfs              0       0        0     - /sys/firmware/efi/efivars
/dev/sda3      30498816 1451959 29046857    5% /
/dev/sda2             0       0        0     - /boot/efi
";

    const SAMPLE_MOUNTS_HEALTHY: &str = "\
/dev/sda3 / ext4 rw,relatime,errors=remount-ro 0 0
systemd-1 /home/user/AI-Shared autofs rw,relatime,fd=46 0 0
/dev/sda2 /boot/efi vfat rw,relatime 0 0
//100.101.102.103/AI-Shared /home/user/AI-Shared cifs rw,relatime,vers=3.1.1,addr=100.101.102.103 0 0
/dev/loop0 /snap/core22 squashfs ro,nodev,relatime 0 0
";

    const SAMPLE_MEMINFO: &str = "\
MemTotal:       32750536 kB
MemFree:        24664260 kB
MemAvailable:   28690288 kB
SwapTotal:      18471928 kB
SwapFree:        9235964 kB
";

    #[test]
    fn healthy_ironclad_storage_probe_parses_all_fields() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file("/proc/mounts", SAMPLE_MOUNTS_HEALTHY)
            .with_file("/proc/meminfo", SAMPLE_MEMINFO)
            .with_dir("/home/user/.cache", &["pip"])
            .with_dir("/home/user/AI-Shared", &["AGENTS.md", "node_modules", "my-project"])
            .on_cmd("df", &["-PTl"], Ok(CmdOutput::ok(SAMPLE_DF_PT)))
            .on_cmd("df", &["-Pil"], Ok(CmdOutput::ok(SAMPLE_DF_PI)))
            .on_cmd(
                "journalctl",
                &["--disk-usage"],
                Ok(CmdOutput::ok(
                    "Archived and active journals take up 80.7M in the file system.\n",
                )),
            )
            .on_cmd(
                "du",
                &["-sk", "/home/user/.cache"],
                Ok(CmdOutput::ok("4194304\t/home/user/.cache\n")),
            )
            .on_cmd(
                "stat",
                &["-t", "/home/user/AI-Shared"],
                Ok(CmdOutput::ok("/home/user/AI-Shared 4096 8 41fd\n")),
            );

        let (facts, errors) = probe_storage(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(facts.root_used_pct, Some(76.0));
        assert_eq!(facts.home_used_pct, None);
        assert_eq!(facts.max_inode_pct, Some(5.0));
        assert!(facts.read_only_mounts.is_empty(), "squashfs snap must not flag ro");
        assert_eq!(facts.mounts.len(), 2);
        assert_eq!(facts.swap_total_mb, 18038);
        assert_eq!(facts.swap_used_mb, 9019);
        assert!((facts.swap_used_pct - 50.0).abs() < 0.01);
        assert_eq!(facts.journal_disk_mb, Some(81));
        assert_eq!(facts.home_cache_mb, Some(4096));
        assert!(facts.smb_mounted);
        assert_eq!(facts.smb_responsive, Some(true));
        assert!(!facts.smb_timed_out);
        assert!(facts.smb_over_tailscale);
        assert_eq!(
            facts.smb_remote.as_deref(),
            Some("//100.101.102.103/AI-Shared")
        );
        assert_eq!(facts.smb_heavy_caches_detected, vec!["node_modules"]);
    }

    #[test]
    fn stale_timed_out_smb_mount_never_hangs_and_skips_list_dir() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file("/proc/mounts", SAMPLE_MOUNTS_HEALTHY)
            .with_file("/proc/meminfo", SAMPLE_MEMINFO)
            .on_cmd("df", &["-PTl"], Ok(CmdOutput::ok(SAMPLE_DF_PT)))
            .on_cmd("df", &["-Pil"], Ok(CmdOutput::ok(SAMPLE_DF_PI)))
            .on_cmd(
                "journalctl",
                &["--disk-usage"],
                Ok(CmdOutput::ok(
                    "Archived and active journals take up 1.5G in the file system.\n",
                )),
            )
            .on_cmd(
                "stat",
                &["-t", "/home/user/AI-Shared"],
                Ok(CmdOutput::timeout(2002)),
            );

        let (facts, errors) = probe_storage(&mock);
        assert!(facts.smb_mounted);
        assert!(facts.smb_timed_out);
        assert_eq!(facts.smb_responsive, Some(false));
        assert_eq!(facts.smb_latency_ms, Some(2002));
        assert!(facts.smb_over_tailscale);
        assert!(facts.smb_heavy_caches_detected.is_empty());
        assert_eq!(facts.journal_disk_mb, Some(1536));
        assert!(
            errors.iter().any(|e| e.contains("timed out")),
            "timeout must be logged in probe_errors: {errors:?}"
        );
    }

    #[test]
    fn configured_smb_path_is_watched_instead_of_other_mounts() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_env("IRONCLAD_SMB_PATH", "/mnt/projects")
            .with_file("/proc/mounts", SAMPLE_MOUNTS_HEALTHY)
            .with_file(
                "/etc/fstab",
                "//100.101.102.103/AI-Shared /home/user/AI-Shared cifs credentials=/x,_netdev 0 0\n",
            )
            .with_file("/proc/meminfo", SAMPLE_MEMINFO)
            .on_cmd("df", &["-PTl"], Ok(CmdOutput::ok(SAMPLE_DF_PT)))
            .on_cmd("df", &["-Pil"], Ok(CmdOutput::ok(SAMPLE_DF_PI)));

        let (facts, _) = probe_storage(&mock);
        // ~/AI-Shared is mounted (and in fstab), but the user asked to watch /mnt/projects.
        assert!(!facts.smb_mounted);
        assert_eq!(facts.smb_mount_path, "/mnt/projects");
        assert!(!mock
            .calls()
            .iter()
            .any(|c| c.program == "stat" && c.args.iter().any(|a| a.contains("AI-Shared"))));
    }

    #[test]
    fn detects_read_only_root_and_separate_home_mount() {
        let df_pt = "\
Filesystem     Type     1024-blocks      Used Available Capacity Mounted on
/dev/sda3      ext4       100000000  92000000   8000000      92% /
/dev/sda4      ext4       200000000 110000000  90000000      55% /home
/dev/sdb1      vfat        10000000   2000000   8000000      20% /media/user/Field USB
";
        let mounts = "\
/dev/sda3 / ext4 ro,relatime,errors=remount-ro 0 0
/dev/sda4 /home ext4 rw,relatime 0 0
/dev/sdb1 /media/user/Field\\040USB vfat rw,relatime 0 0
";
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file("/proc/mounts", mounts)
            .with_file("/proc/meminfo", "SwapTotal: 0 kB\nSwapFree: 0 kB\n")
            .with_file(
                "/etc/fstab",
                "//100.101.102.103/AI-Shared /home/user/AI-Shared cifs noauto,x-systemd.automount 0 0\n",
            )
            .on_cmd("df", &["-PTl"], Ok(CmdOutput::ok(df_pt)))
            .on_cmd("df", &["-Pil"], Ok(CmdOutput::ok(SAMPLE_DF_PI)))
            .on_cmd(
                "journalctl",
                &["--disk-usage"],
                Ok(CmdOutput::ok("Archived and active journals take up 0B in the file system.")),
            );

        let (facts, errors) = probe_storage(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(facts.root_used_pct, Some(92.0));
        assert_eq!(facts.home_used_pct, Some(55.0));
        assert_eq!(facts.read_only_mounts, vec!["/"]);
        assert!(facts.mounts.iter().any(|m| m.mount_point == "/media/user/Field USB"));
        assert!(facts.mounts.iter().find(|m| m.mount_point == "/").unwrap().read_only);
        assert_eq!(facts.swap_used_pct, 0.0);
        assert_eq!(facts.journal_disk_mb, Some(0));
        assert!(!facts.smb_mounted);
        assert!(facts.smb_over_tailscale);
        assert!(!mock.was_called("stat"), "unmounted autofs must not trigger blocking stat");
    }

    #[test]
    fn handles_malformed_df_mounts_and_command_failures_without_panic() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file("/proc/mounts", "broken_only_two_cols /\n")
            .with_file("/proc/meminfo", "corrupt meminfo without swap\n")
            .on_cmd(
                "df",
                &["-PTl"],
                Ok(CmdOutput::ok(
                    "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n\
                     /dev/sda3 ext4 NOT_A_NUM 1 1 50% /\n\
                     /dev/sda4 ext4 100 50 50 badpct /home\n",
                )),
            )
            .on_cmd(
                "df",
                &["-Pil"],
                Ok(CmdOutput::ok("Filesystem Inodes IUsed IFree IUse% Mounted on\nshort line\n")),
            )
            .on_cmd(
                "journalctl",
                &["--disk-usage"],
                Ok(CmdOutput::ok("unexpected output format")),
            );

        let (facts, errors) = probe_storage(&mock);
        assert!(facts.mounts.is_empty());
        assert_eq!(facts.journal_disk_mb, None);
        assert!(errors.len() >= 4, "expected parse errors to be logged: {errors:?}");
    }

    #[test]
    fn tailscale_smb_detection_respects_cgnat_range_and_ts_net() {
        assert!(is_tailscale_smb("//100.101.102.103/AI-Shared", &[]));
        assert!(is_tailscale_smb("//100.64.0.1/share", &[]));
        assert!(is_tailscale_smb("//100.127.255.254/share", &[]));
        assert!(is_tailscale_smb("//nas.tail9999.ts.net/share", &[]));
        assert!(is_tailscale_smb(
            "//nas-local/share",
            &["addr=100.100.5.5".to_string()]
        ));
        assert!(!is_tailscale_smb("//100.63.1.1/share", &[]));
        assert!(!is_tailscale_smb("//100.128.0.1/share", &[]));
        assert!(!is_tailscale_smb("//192.168.68.10/share", &[]));
    }

    #[test]
    fn parse_df_pi_ignores_dash_inode_columns_without_error() {
        let df_pi = "\
Filesystem       Inodes   IUsed    IFree IUse% Mounted on
/dev/sda3      30498816 1451959 29046857    5% /
/dev/sda2             -       -        -     - /boot/efi
portal                -       -        -     - /run/user/1000/doc
/dev/nvme0n1p2        0       0        0     - /mnt/btrfs
";
        let (map, bad) = parse_df_pi(df_pi);
        assert_eq!(bad, 0, "dash/zero inode columns must not count as malformed");
        assert_eq!(map.get("/"), Some(&5.0));
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn handles_missing_binaries_gracefully() {
        let mut mock = MockRunner::new();
        mock.on_program("df", Err(ExecError::NotFound("df missing".into())))
            .on_program("journalctl", Err(ExecError::NotFound("journalctl missing".into())));
        let (_facts, errors) = probe_storage(&mock);
        assert!(errors.len() >= 4);
    }
}
