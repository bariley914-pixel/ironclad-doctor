//! System, OS, memory/PSI pressure, systemd unit health, process hogs, and recent
//! kernel error probes for IRONCLAD-01.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::exec::CommandRunner;
use crate::model::{KernelErrorEvent, ProcessInfo, SystemFacts};

const CMD_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_TOP_PROCS: usize = 8;
const MAX_SAMPLE_CHARS: usize = 180;
/// Window over which per-process CPU is measured from `/proc/<pid>/stat` deltas.
const CPU_SAMPLE_WINDOW: Duration = Duration::from_millis(400);
/// Kernel clock ticks per second (`getconf CLK_TCK`); 100 on every x86/x86_64 Linux build.
const CLK_TCK: f64 = 100.0;

/// Collect live OS/system health telemetry via read-only `/proc` reads and bounded commands.
pub fn probe_system(runner: &dyn CommandRunner) -> (SystemFacts, Vec<String>) {
    let mut facts = SystemFacts::default();
    let mut errors = Vec::new();

    // 1. Load average from `/proc/loadavg`.
    match runner.read_file("/proc/loadavg") {
        Ok(content) => match parse_loadavg(&content) {
            Some((l1, l5, l15)) => {
                facts.load_avg_1m = l1;
                facts.load_avg_5m = l5;
                facts.load_avg_15m = l15;
            }
            None => errors.push(format!(
                "system: malformed /proc/loadavg: '{}'",
                content.trim()
            )),
        },
        Err(e) => errors.push(format!("system: failed to read /proc/loadavg: {e}")),
    }

    // 2. CPU core count from `/proc/cpuinfo` (fallback to `nproc`).
    match runner.read_file("/proc/cpuinfo") {
        Ok(content) => {
            let cores = parse_cpu_cores(&content);
            if cores > 0 {
                facts.cpu_cores = cores;
            } else {
                probe_nproc_fallback(runner, &mut facts, &mut errors);
            }
        }
        Err(_) => probe_nproc_fallback(runner, &mut facts, &mut errors),
    }

    // 3. Uptime from `/proc/uptime`.
    match runner.read_file("/proc/uptime") {
        Ok(content) => match parse_uptime_secs(&content) {
            Some(secs) => facts.uptime_secs = Some(secs),
            None => errors.push(format!(
                "system: malformed /proc/uptime: '{}'",
                content.trim()
            )),
        },
        Err(e) => errors.push(format!("system: failed to read /proc/uptime: {e}")),
    }

    // 4. Memory usage from `/proc/meminfo`.
    match runner.read_file("/proc/meminfo") {
        Ok(content) => match parse_meminfo(&content) {
            Some((total_kb, avail_kb)) => {
                facts.mem_total_mb = total_kb / 1024;
                facts.mem_avail_mb = avail_kb / 1024;
                facts.mem_used_pct = if total_kb > 0 {
                    (total_kb.saturating_sub(avail_kb) as f64 / total_kb as f64) * 100.0
                } else {
                    0.0
                };
            }
            None => {
                errors.push("system: failed to parse MemTotal/MemAvailable in /proc/meminfo".into())
            }
        },
        Err(e) => errors.push(format!("system: failed to read /proc/meminfo: {e}")),
    }

    // 5. Pressure Stall Information (`/proc/pressure/{cpu,memory,io}`).
    facts.psi_cpu_some_avg10 = read_psi(runner, "/proc/pressure/cpu", &mut errors);
    facts.psi_mem_some_avg10 = read_psi(runner, "/proc/pressure/memory", &mut errors);
    facts.psi_io_some_avg10 = read_psi(runner, "/proc/pressure/io", &mut errors);

    // 6. Failed systemd units (`systemctl --failed --no-legend --plain --no-pager`).
    match runner.run(
        "systemctl",
        &["--failed", "--no-legend", "--plain", "--no-pager"],
        CMD_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => {
            errors.push("system: `systemctl --failed` timed out".to_string());
        }
        Ok(out) if out.success() => {
            facts.failed_units = parse_failed_units(&out.stdout);
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            errors.push(format!(
                "system: `systemctl --failed` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
        }
        Err(e) => errors.push(format!("system: `systemctl --failed` failed: {e}")),
    }

    // 7. Zombies & top CPU/RAM hogs in a single `ps` invocation.
    match runner.run(
        "ps",
        &["-eo", "pid,pcpu,pmem,stat,comm", "--no-headers"],
        CMD_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => {
            errors.push("system: `ps` timed out".to_string());
        }
        Ok(out) if out.success() => {
            let (zombies, mut rows, bad_lines) = parse_ps_rows(&out.stdout);
            facts.zombie_count = zombies;
            if bad_lines > 0 {
                errors.push(format!("system: `ps` output had {bad_lines} malformed line(s)"));
            }
            // `ps` %CPU is a lifetime average, so a process that is a fraction of a second old
            // (including this tool's own probe helpers) can show 100-200%. Replace it with CPU
            // actually used during a short window, and drop this process and its children.
            match sample_cpu_window(runner, CPU_SAMPLE_WINDOW) {
                Ok((cpu, own)) => {
                    rows.retain(|p| !own.contains(&p.pid));
                    for p in rows.iter_mut() {
                        // Not present in both samples = started during the window: no data, not 100%.
                        p.cpu_pct = cpu.get(&p.pid).copied().unwrap_or(0.0);
                    }
                }
                Err(e) => errors.push(format!(
                    "system: could not sample per-process CPU ({e}); CPU figures are lifetime averages"
                )),
            }
            facts.top_procs = select_top_procs(rows);
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            errors.push(format!(
                "system: `ps` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
        }
        Err(e) => errors.push(format!("system: `ps` failed: {e}")),
    }

    // 8. Recent kernel errors via `journalctl -k` (non-root safe on Linux Mint 22.3 where
    //    `dmesg` requires root). Window is 30 minutes to capture active faults without
    //    re-alerting on transient boot-time mount races.
    match runner.run(
        "journalctl",
        &[
            "-k",
            "-p",
            "err",
            "-n",
            "100",
            "--no-pager",
            "--since",
            "30 minutes ago",
        ],
        CMD_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => {
            errors.push("system: `journalctl -k` timed out".to_string());
        }
        Ok(out) if out.success() => {
            facts.kernel_errors = parse_kernel_errors(&out.stdout);
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            errors.push(format!(
                "system: `journalctl -k` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
        }
        Err(e) => errors.push(format!("system: `journalctl -k` failed: {e}")),
    }

    // 9. Pending reboot check.
    facts.reboot_required =
        runner.path_exists("/var/run/reboot-required") || runner.path_exists("/run/reboot-required");

    (facts, errors)
}

fn probe_nproc_fallback(
    runner: &dyn CommandRunner,
    facts: &mut SystemFacts,
    errors: &mut Vec<String>,
) {
    match runner.run("nproc", &[], Duration::from_secs(1)) {
        Ok(out) if out.success() => {
            if let Ok(n) = out.stdout.trim().parse::<u32>() {
                if n > 0 {
                    facts.cpu_cores = n;
                    return;
                }
            }
            errors.push(format!(
                "system: malformed `nproc` output: '{}'",
                out.stdout.trim()
            ));
        }
        Ok(out) if out.timed_out => errors.push("system: `nproc` timed out".to_string()),
        Ok(out) => errors.push(format!("system: `nproc` exited {:?}", out.exit_code)),
        Err(e) => errors.push(format!(
            "system: failed to determine cpu_cores via /proc/cpuinfo or nproc: {e}"
        )),
    }
}

fn read_psi(runner: &dyn CommandRunner, path: &str, errors: &mut Vec<String>) -> Option<f64> {
    match runner.read_file(path) {
        Ok(content) => match parse_psi_some_avg10(&content) {
            Some(v) => Some(v),
            None => {
                errors.push(format!("system: malformed PSI file {path}"));
                None
            }
        },
        Err(e) => {
            errors.push(format!("system: failed to read {path}: {e}"));
            None
        }
    }
}

/// Parse `/proc/loadavg` (`1m 5m 15m ...`) into `(f64, f64, f64)`.
pub fn parse_loadavg(content: &str) -> Option<(f64, f64, f64)> {
    let mut parts = content.split_whitespace();
    let l1 = parts.next()?.parse::<f64>().ok()?;
    let l5 = parts.next()?.parse::<f64>().ok()?;
    let l15 = parts.next()?.parse::<f64>().ok()?;
    if l1.is_finite() && l5.is_finite() && l15.is_finite() && l1 >= 0.0 && l5 >= 0.0 && l15 >= 0.0 {
        Some((l1, l5, l15))
    } else {
        None
    }
}

/// Count logical CPU cores from `/proc/cpuinfo`.
pub fn parse_cpu_cores(content: &str) -> u32 {
    content
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            trimmed.starts_with("processor")
                && trimmed["processor".len()..]
                    .trim_start()
                    .starts_with(':')
        })
        .count() as u32
}

/// Parse `/proc/uptime` into whole uptime seconds.
pub fn parse_uptime_secs(content: &str) -> Option<u64> {
    let first = content.split_whitespace().next()?;
    let val = first.parse::<f64>().ok()?;
    if val.is_finite() && val >= 0.0 {
        Some(val as u64)
    } else {
        None
    }
}

/// Parse `(MemTotal_kB, MemAvailable_kB)` from `/proc/meminfo`.
/// Falls back to `MemFree + Buffers + Cached` when `MemAvailable` is absent.
pub fn parse_meminfo(content: &str) -> Option<(u64, u64)> {
    let mut total: Option<u64> = None;
    let mut avail: Option<u64> = None;
    let mut free: Option<u64> = None;
    let mut buffers: u64 = 0;
    let mut cached: u64 = 0;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val_s) = parts.next() else { continue };
        let Ok(val) = val_s.parse::<u64>() else {
            continue;
        };
        match key {
            "MemTotal:" => total = Some(val),
            "MemAvailable:" => avail = Some(val),
            "MemFree:" => free = Some(val),
            "Buffers:" => buffers = val,
            "Cached:" => cached = val,
            _ => {}
        }
    }

    let total_kb = total.filter(|&t| t > 0)?;
    let avail_kb = avail
        .or_else(|| free.map(|f| f.saturating_add(buffers).saturating_add(cached)))
        .map(|a| a.min(total_kb))?;
    Some((total_kb, avail_kb))
}

/// Parse `some avg10=<f64>` from a `/proc/pressure/*` file.
pub fn parse_psi_some_avg10(content: &str) -> Option<f64> {
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("some ") {
            continue;
        }
        for tok in trimmed.split_whitespace().skip(1) {
            if let Some(val_s) = tok.strip_prefix("avg10=") {
                let v = val_s.parse::<f64>().ok()?;
                if v.is_finite() && v >= 0.0 {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Parse failed systemd unit names from `systemctl --failed --no-legend [--plain]`.
pub fn parse_failed_units(output: &str) -> Vec<String> {
    let mut units = Vec::new();
    for raw_line in output.lines() {
        let trimmed = raw_line
            .trim()
            .trim_start_matches(['●', '*', '×'])
            .trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let Some(unit) = trimmed.split_whitespace().next() else {
            continue;
        };
        // Skip header or footer lines if `--no-legend` was omitted in mock output.
        if unit == "UNIT"
            || unit.chars().all(|c| c.is_ascii_digit())
            || trimmed.starts_with("0 loaded units")
        {
            continue;
        }
        if unit.contains('.') {
            units.push(unit.to_string());
        }
    }
    units
}

/// Parse `ps -eo pid,pcpu,pmem,stat,comm --no-headers` into `(zombie_count, top_procs, bad_lines)`.
///
/// Combines top CPU and top RAM processes (deduplicated by PID) while excluding
/// transient `ps` self-samples.
pub fn parse_ps_output(output: &str) -> (u32, Vec<ProcessInfo>, usize) {
    let (zombies, all, bad) = parse_ps_rows(output);
    (zombies, select_top_procs(all), bad)
}

/// Parse every `ps -eo pid,pcpu,pmem,stat,comm --no-headers` row (minus `ps` itself) into
/// `(zombie_count, rows, bad_lines)`.
pub fn parse_ps_rows(output: &str) -> (u32, Vec<ProcessInfo>, usize) {
    let mut all = Vec::new();
    let mut zombies = 0u32;
    let mut bad = 0usize;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("PID ") || line.starts_with("PID\t") {
            continue;
        }
        let Some((pid_s, rest)) = split_next_token(line) else {
            bad += 1;
            continue;
        };
        let Some((cpu_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((mem_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let Some((stat_s, rest)) = split_next_token(rest) else {
            bad += 1;
            continue;
        };
        let comm = rest.trim();
        if comm.is_empty() {
            bad += 1;
            continue;
        }

        let (Ok(pid), Ok(cpu_pct), Ok(mem_pct)) = (
            pid_s.parse::<u32>(),
            cpu_s.parse::<f64>(),
            mem_s.parse::<f64>(),
        ) else {
            bad += 1;
            continue;
        };

        if !cpu_pct.is_finite() || !mem_pct.is_finite() || cpu_pct < 0.0 || mem_pct < 0.0 {
            bad += 1;
            continue;
        }

        if stat_s.contains('Z') {
            zombies += 1;
        }

        // Filter out `ps` itself, which frequently reports 100% CPU during its own snapshot.
        if comm == "ps" {
            continue;
        }

        all.push(ProcessInfo {
            pid,
            cpu_pct,
            mem_pct,
            stat: stat_s.to_string(),
            comm: comm.to_string(),
        });
    }

    (zombies, all, bad)
}

/// Pick the top CPU and top RAM processes (deduplicated by PID), worst first.
pub fn select_top_procs(all: Vec<ProcessInfo>) -> Vec<ProcessInfo> {
    let mut by_cpu = all.clone();
    by_cpu.sort_by(|a, b| {
        b.cpu_pct
            .total_cmp(&a.cpu_pct)
            .then_with(|| b.mem_pct.total_cmp(&a.mem_pct))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    let mut by_mem = all;
    by_mem.sort_by(|a, b| {
        b.mem_pct
            .total_cmp(&a.mem_pct)
            .then_with(|| b.cpu_pct.total_cmp(&a.cpu_pct))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    let mut top = Vec::new();
    for p in by_cpu.into_iter().take(5) {
        top.push(p);
    }
    for p in by_mem.into_iter().take(5) {
        if !top.iter().any(|existing| existing.pid == p.pid) {
            top.push(p);
        }
    }
    top.sort_by(|a, b| {
        b.cpu_pct
            .max(b.mem_pct)
            .total_cmp(&a.cpu_pct.max(a.mem_pct))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    top.truncate(MAX_TOP_PROCS);
    top
}

/// CPU counters for one process from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcTicks {
    pub ppid: u32,
    /// utime + stime, in clock ticks.
    pub ticks: u64,
}

/// Parse `/proc/<pid>/stat` into `(pid, ProcTicks)`. The command name may contain spaces and
/// parentheses, so fields are counted from the last `)`.
pub fn parse_proc_stat(content: &str) -> Option<(u32, ProcTicks)> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close < open {
        return None;
    }
    let pid = content[..open].trim().parse::<u32>().ok()?;
    // After ")": state(3) ppid(4) pgrp(5) session(6) tty_nr(7) tpgid(8) flags(9) minflt(10)
    // cminflt(11) majflt(12) cmajflt(13) utime(14) stime(15) ...
    let rest: Vec<&str> = content[close + 1..].split_whitespace().collect();
    let ppid = rest.get(1)?.parse::<u32>().ok()?;
    let utime = rest.get(11)?.parse::<u64>().ok()?;
    let stime = rest.get(12)?.parse::<u64>().ok()?;
    Some((pid, ProcTicks { ppid, ticks: utime.saturating_add(stime) }))
}

/// Read `/proc/<pid>/stat` for every process. Processes that exit mid-read are skipped.
fn read_proc_ticks(runner: &dyn CommandRunner) -> Result<HashMap<u32, ProcTicks>, String> {
    let names = runner.list_dir("/proc").map_err(|e| e.to_string())?;
    let mut out = HashMap::new();
    for name in names.iter().filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
        if let Ok(content) = runner.read_file(&format!("/proc/{name}/stat")) {
            if let Some((pid, t)) = parse_proc_stat(&content) {
                out.insert(pid, t);
            }
        }
    }
    if out.is_empty() {
        return Err("no readable /proc/<pid>/stat entries".to_string());
    }
    Ok(out)
}

/// Percent of one core used by each process between two samples taken `elapsed_secs` apart.
/// Only processes present in both samples get a value.
pub fn cpu_from_samples(
    before: &HashMap<u32, ProcTicks>,
    after: &HashMap<u32, ProcTicks>,
    elapsed_secs: f64,
    clk_tck: f64,
) -> HashMap<u32, f64> {
    let mut out = HashMap::new();
    if elapsed_secs <= 0.0 || clk_tck <= 0.0 {
        return out;
    }
    for (pid, b) in after {
        if let Some(a) = before.get(pid) {
            let delta = b.ticks.saturating_sub(a.ticks) as f64;
            out.insert(*pid, delta / clk_tck / elapsed_secs * 100.0);
        }
    }
    out
}

/// `root` plus every process whose parent chain leads to it.
pub fn descendants_of(root: u32, procs: &HashMap<u32, ProcTicks>) -> HashSet<u32> {
    let mut own = HashSet::new();
    own.insert(root);
    for &pid in procs.keys() {
        let mut cur = pid;
        let mut chain = Vec::new();
        for _ in 0..64 {
            if own.contains(&cur) {
                own.extend(chain.iter().copied());
                break;
            }
            chain.push(cur);
            match procs.get(&cur) {
                Some(t) if t.ppid != 0 && t.ppid != cur => cur = t.ppid,
                _ => break,
            }
        }
    }
    own
}

/// Measure per-process CPU over `window`. Returns `(cpu_pct_by_pid, this_process_and_children)`.
fn sample_cpu_window(
    runner: &dyn CommandRunner,
    window: Duration,
) -> Result<(HashMap<u32, f64>, HashSet<u32>), String> {
    let t0 = Instant::now();
    let before = read_proc_ticks(runner)?;
    std::thread::sleep(window);
    let t1 = Instant::now();
    let after = read_proc_ticks(runner)?;
    let elapsed = t1.duration_since(t0).as_secs_f64();
    let mut all = before.clone();
    all.extend(after.iter().map(|(k, v)| (*k, *v)));
    let own = descendants_of(std::process::id(), &all);
    Ok((cpu_from_samples(&before, &after, elapsed, CLK_TCK), own))
}

/// Categorize recent kernel error lines into `iwlwifi`, `cifs`, `usb`, `oom-killer`, and `ext4`.
pub fn parse_kernel_errors(output: &str) -> Vec<KernelErrorEvent> {
    let mut grouped: BTreeMap<&'static str, (u32, String)> = BTreeMap::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line == "-- No entries --" {
            continue;
        }
        if let Some(cat) = classify_kernel_error_line(line) {
            let sample = truncate_chars(line, MAX_SAMPLE_CHARS);
            let entry = grouped.entry(cat).or_insert_with(|| (0, sample.clone()));
            entry.0 += 1;
            entry.1 = sample;
        }
    }

    grouped
        .into_iter()
        .map(|(cat, (count, sample))| KernelErrorEvent {
            category: cat.to_string(),
            count,
            sample,
        })
        .collect()
}

fn classify_kernel_error_line(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("oom-killer")
        || lower.contains("out of memory")
        || lower.contains("oom_kill_process")
        || lower.contains("killed process")
    {
        return Some("oom-killer");
    }
    if lower.contains("ext4-fs")
        || lower.contains("ext4 ")
        || lower.contains("blk_update_request")
        || lower.contains("i/o error, dev")
    {
        return Some("ext4");
    }
    if lower.contains("iwlwifi")
        || lower.contains("mac80211")
        || lower.contains("cfg80211")
    {
        return Some("iwlwifi");
    }
    if lower.contains("cifs:") || lower.contains("cifs_") || lower.contains("smb3") {
        return Some("cifs");
    }
    if contains_boundary(&lower, "usb ")
        || contains_boundary(&lower, "usb:")
        || lower.contains("xhci_hcd")
        || lower.contains("ehci")
        || lower.contains("ttyusb")
        || lower.contains("ttyacm")
        || lower.contains("ftdi_sio")
        || lower.contains("cp210x")
        || lower.contains("ch341")
    {
        return Some("usb");
    }
    None
}

fn contains_boundary(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let ok_before = idx == 0
            || !matches!(
                haystack.as_bytes()[idx - 1],
                b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'
            );
        if ok_before {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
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
    use crate::exec::{CmdOutput, MockRunner};

    const SAMPLE_CPUINFO: &str = "\
processor\t: 0
model name\t: Intel(R) Core(TM) i7-6600U CPU @ 2.60GHz
processor\t: 1
processor\t: 2
processor\t: 3
";

    #[test]
    fn probes_high_memory_and_psi_pressure_and_zombies() {
        let mut mock = MockRunner::new();
        mock.with_file("/proc/loadavg", "5.40 4.10 3.25 4/712 9876\n")
            .with_file("/proc/cpuinfo", SAMPLE_CPUINFO)
            .with_file("/proc/uptime", "12345.67 45678.90\n")
            .with_file(
                "/proc/meminfo",
                "MemTotal:       32750536 kB\n\
                 MemFree:          200000 kB\n\
                 MemAvailable:    1637526 kB\n",
            )
            .with_file(
                "/proc/pressure/cpu",
                "some avg10=42.50 avg60=30.00 avg300=15.00 total=999999\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            )
            .with_file(
                "/proc/pressure/memory",
                "some avg10=68.25 avg60=55.00 avg300=20.00 total=888888\nfull avg10=12.00 avg60=8.00 avg300=2.00 total=77777\n",
            )
            .with_file(
                "/proc/pressure/io",
                "some avg10=14.10 avg60=9.00 avg300=4.00 total=55555\n",
            )
            .with_file("/var/run/reboot-required", "*** System restart required ***\n")
            .with_dir("/proc", &["101", "303", "self", "cpuinfo"])
            .with_file("/proc/101/stat", "101 (ollama_llama_se) R 1 101 101 0 -1 0 0 0 0 0 5000 700 0 0 20 0 8 0 100")
            .with_file("/proc/303/stat", "303 (Web Content) S 1 303 303 0 -1 0 0 0 0 0 90 10 0 0 20 0 30 0 200")
            .on_cmd(
                "systemctl",
                &["--failed", "--no-legend", "--plain", "--no-pager"],
                Ok(CmdOutput::ok(
                    "● ollama.service loaded failed failed Ollama Service\n\
                     backup.timer loaded failed failed Nightly Backup\n",
                )),
            )
            .on_cmd(
                "ps",
                &["-eo", "pid,pcpu,pmem,stat,comm", "--no-headers"],
                Ok(CmdOutput::ok(
                    " 9999 100.0  0.0 R+   ps\n\
                      101  88.5 62.3 Rl   ollama_llama_se\n\
                      202   0.0  0.0 Z    defunct-helper\n\
                      203   0.0  0.0 Z+   stale-child\n\
                      303   2.5 21.4 Sl   Web Content\n",
                )),
            )
            .on_cmd(
                "journalctl",
                &[
                    "-k",
                    "-p",
                    "err",
                    "-n",
                    "100",
                    "--no-pager",
                    "--since",
                    "30 minutes ago",
                ],
                Ok(CmdOutput::ok(
                    "Dec 14 21:00:01 host kernel: Out of memory: Killed process 444 (python)\n\
                     Dec 14 21:00:02 host kernel: iwlwifi 0000:02:00.0: Microcode SW error detected\n\
                     Dec 14 21:00:03 host kernel: iwlwifi 0000:02:00.0: Start IWL Error Dump\n\
                     Dec 14 21:00:04 host kernel: CIFS: VFS: Server 100.101.102.103 has not responded\n\
                     Dec 14 21:00:05 host kernel: EXT4-fs error (device sda3): ext4_lookup\n\
                     Dec 14 21:00:06 host kernel: usb 1-2: device descriptor read/64, error -71\n",
                )),
            );

        let (facts, errors) = probe_system(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(facts.cpu_cores, 4);
        assert_eq!(facts.uptime_secs, Some(12345));
        assert!((facts.load_avg_1m - 5.40).abs() < 0.001);
        assert!(facts.mem_used_pct > 94.9 && facts.mem_used_pct < 95.1);
        assert_eq!(facts.psi_cpu_some_avg10, Some(42.50));
        assert_eq!(facts.psi_mem_some_avg10, Some(68.25));
        assert_eq!(facts.psi_io_some_avg10, Some(14.10));
        assert_eq!(facts.failed_units, vec!["ollama.service", "backup.timer"]);
        assert_eq!(facts.zombie_count, 2);
        assert!(!facts.top_procs.iter().any(|p| p.comm == "ps"));
        assert_eq!(facts.top_procs[0].comm, "ollama_llama_se");
        assert!(facts.top_procs.iter().any(|p| p.comm == "Web Content"));
        assert!(facts.reboot_required);
        assert_eq!(facts.kernel_errors.len(), 5);
        assert_eq!(
            facts
                .kernel_errors
                .iter()
                .find(|k| k.category == "iwlwifi")
                .unwrap()
                .count,
            2
        );
    }

    #[test]
    fn proc_stat_parsing_handles_spaces_and_parens_in_names() {
        let (pid, t) =
            parse_proc_stat("4242 (Web (Content) x) S 17 4242 4242 0 -1 0 0 0 0 0 150 50 0 0 20 0 1 0 9")
                .unwrap();
        assert_eq!(pid, 4242);
        assert_eq!(t, ProcTicks { ppid: 17, ticks: 200 });
        assert!(parse_proc_stat("garbage").is_none());
        assert!(parse_proc_stat("12 (short) S 1").is_none());
    }

    #[test]
    fn cpu_is_measured_over_the_window_not_lifetime() {
        let mut before = HashMap::new();
        let mut after = HashMap::new();
        // Busy process: 40 ticks in 0.4 s = one full core.
        before.insert(10, ProcTicks { ppid: 1, ticks: 1000 });
        after.insert(10, ProcTicks { ppid: 1, ticks: 1040 });
        // Idle long-running process.
        before.insert(11, ProcTicks { ppid: 1, ticks: 9_000_000 });
        after.insert(11, ProcTicks { ppid: 1, ticks: 9_000_000 });
        // Brand-new process (only in the second sample): `ps` would show it at 100%+.
        after.insert(12, ProcTicks { ppid: 1, ticks: 3 });
        let cpu = cpu_from_samples(&before, &after, 0.4, 100.0);
        assert!((cpu[&10] - 100.0).abs() < 0.01);
        assert_eq!(cpu[&11], 0.0);
        assert!(!cpu.contains_key(&12));
        assert!(cpu_from_samples(&before, &after, 0.0, 100.0).is_empty());
    }

    #[test]
    fn own_probe_children_and_grandchildren_are_excluded() {
        let mut procs = HashMap::new();
        procs.insert(1, ProcTicks { ppid: 0, ticks: 0 });
        procs.insert(500, ProcTicks { ppid: 1, ticks: 0 }); // shell
        procs.insert(600, ProcTicks { ppid: 500, ticks: 0 }); // ironclad-doctor (self)
        procs.insert(601, ProcTicks { ppid: 600, ticks: 0 }); // du probe
        procs.insert(602, ProcTicks { ppid: 601, ticks: 0 }); // grandchild
        procs.insert(700, ProcTicks { ppid: 1, ticks: 0 }); // unrelated
        let own = descendants_of(600, &procs);
        assert!(own.contains(&600) && own.contains(&601) && own.contains(&602));
        assert!(!own.contains(&500) && !own.contains(&700) && !own.contains(&1));
    }

    #[test]
    fn handles_malformed_proc_and_systemctl_outputs_without_panicking() {
        let mut mock = MockRunner::new();
        mock.with_file("/proc/loadavg", "bad load avg")
            .with_file("/proc/cpuinfo", "no processor lines here")
            .with_file("/proc/uptime", "not-a-float")
            .with_file("/proc/meminfo", "MemTotal: 0 kB\nMemAvailable: abc\n")
            .with_file("/proc/pressure/cpu", "corrupt psi")
            .on_cmd("nproc", &[], Ok(CmdOutput::ok("notanumber")))
            .on_cmd(
                "systemctl",
                &["--failed", "--no-legend", "--plain", "--no-pager"],
                Ok(CmdOutput::err(1, "systemd bus unavailable")),
            )
            .on_cmd(
                "ps",
                &["-eo", "pid,pcpu,pmem,stat,comm", "--no-headers"],
                Ok(CmdOutput::ok("garbage line\n123 NaN 1.0 S broken\n")),
            )
            .on_cmd(
                "journalctl",
                &[
                    "-k",
                    "-p",
                    "err",
                    "-n",
                    "100",
                    "--no-pager",
                    "--since",
                    "30 minutes ago",
                ],
                Ok(CmdOutput::ok("-- No entries --\n")),
            );

        let (facts, errors) = probe_system(&mock);
        assert_eq!(facts.cpu_cores, 0);
        assert_eq!(facts.mem_used_pct, 0.0);
        assert_eq!(facts.psi_cpu_some_avg10, None);
        assert!(facts.kernel_errors.is_empty());
        assert!(!facts.reboot_required);
        assert!(
            errors.len() >= 7,
            "every malformed/failed probe must be logged: {errors:?}"
        );
    }

    #[test]
    fn legacy_meminfo_without_memavailable_falls_back_cleanly() {
        let content = "\
MemTotal:       8000000 kB
MemFree:        1000000 kB
Buffers:         500000 kB
Cached:         1500000 kB
";
        let (total, avail) = parse_meminfo(content).expect("should parse fallback");
        assert_eq!(total, 8_000_000);
        assert_eq!(avail, 3_000_000);
    }
}
