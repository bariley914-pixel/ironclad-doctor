//! Offline AI and local utility stack probe (`probes::offline`) for `ironclad-doctor`.
//!
//! Pure Rust `std`-only probe covering:
//! - `ollama` daemon process, HTTP `/api/ps` responsiveness, loaded models, and RAM footprint
//! - `kiwix-serve` process, local HTTP readiness, and `.zim` / `library.xml` catalog count
//! - `tailscaled` daemon state
//! - `netdoctor` installation & open fault tracking in `~/.config/netdoctor/events.log`
//! - `wifi-walkmap` and `offline-ask` installation readiness

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::exec::{CommandRunner, ExecError};
use crate::model::{JsonValue, OfflineFacts, parse_json};

const CMD_TIMEOUT: Duration = Duration::from_secs(2);
const HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434/api/ps";
const DEFAULT_KIWIX_PORT: u16 = 8080;

// ============================================================================
// Pure Parsers
// ============================================================================

/// Matched process entry from `pgrep -a <pattern>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgrepMatch {
    pub pid: u32,
    pub cmdline: String,
}

/// Parse `pgrep -a` output lines (`<pid> <cmdline...>`), ignoring empty or malformed lines.
pub fn parse_pgrep_a(stdout: &str) -> Vec<PgrepMatch> {
    let mut out = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let cmdline = parts.next().unwrap_or("").trim().to_string();
        if !cmdline.is_empty() {
            out.push(PgrepMatch { pid, cmdline });
        }
    }
    out
}

/// Filter `pgrep -a ollama` matches to genuine `ollama` server/daemon processes.
pub fn find_ollama_daemon(matches: &[PgrepMatch]) -> Option<&PgrepMatch> {
    matches
        .iter()
        .find(|m| is_binary_match(&m.cmdline, "ollama") && m.cmdline.contains("serve"))
        .or_else(|| {
            matches
                .iter()
                .find(|m| is_binary_match(&m.cmdline, "ollama"))
        })
}

/// Filter `pgrep -a kiwix` matches to genuine `kiwix-serve` processes.
pub fn find_kiwix_serve(matches: &[PgrepMatch]) -> Option<&PgrepMatch> {
    matches
        .iter()
        .find(|m| is_binary_match(&m.cmdline, "kiwix-serve"))
}

fn is_binary_match(cmdline: &str, expected_bin: &str) -> bool {
    let Some(first) = cmdline.split_whitespace().next() else {
        return false;
    };
    let basename = first.rsplit('/').next().unwrap_or(first);
    basename == expected_bin
}

/// Extract `--port` and `--library` arguments from a `kiwix-serve` command line.
pub fn parse_kiwix_cmdline_args(cmdline: &str) -> (u16, Option<String>) {
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let mut port = DEFAULT_KIWIX_PORT;
    let mut library: Option<String> = None;

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if let Some(val) = tok.strip_prefix("--port=") {
            if let Ok(p) = val.parse::<u16>() {
                port = p;
            }
        } else if (tok == "--port" || tok == "-p") && i + 1 < tokens.len() {
            if let Ok(p) = tokens[i + 1].parse::<u16>() {
                port = p;
            }
            i += 1;
        } else if let Some(val) = tok.strip_prefix("--library=") {
            if !val.is_empty() {
                library = Some(val.to_string());
            }
        } else if tok == "--library" && i + 1 < tokens.len() {
            library = Some(tokens[i + 1].to_string());
            i += 1;
        }
        i += 1;
    }

    (port, library)
}

/// Parsed result of Ollama `GET /api/ps`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OllamaPsInfo {
    pub loaded_models: Vec<String>,
    pub models_mem_mb: Option<u64>,
}

/// Parse Ollama `/api/ps` JSON response using zero-dep `parse_json`.
pub fn parse_ollama_ps_json(body: &str) -> Result<OllamaPsInfo, String> {
    let val = parse_json(body).map_err(|e| e.to_string())?;
    let models = val
        .get("models")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "ollama /api/ps missing 'models' array".to_string())?;

    let mut loaded_models = Vec::new();
    let mut total_bytes = 0u64;

    for item in models {
        let name = item
            .get("name")
            .and_then(JsonValue::as_str)
            .or_else(|| item.get("model").and_then(JsonValue::as_str));
        if let Some(n) = name {
            if !n.is_empty() {
                loaded_models.push(n.to_string());
            }
        }
        let size = item
            .get("size")
            .and_then(JsonValue::as_u64)
            .or_else(|| item.get("size_vram").and_then(JsonValue::as_u64))
            .unwrap_or(0);
        total_bytes = total_bytes.saturating_add(size);
    }

    let models_mem_mb = if total_bytes > 0 {
        Some(total_bytes / (1024 * 1024))
    } else {
        None
    };

    Ok(OllamaPsInfo {
        loaded_models,
        models_mem_mb,
    })
}

/// Parse `VmRSS:` in MiB from Linux `/proc/<pid>/status`.
pub fn parse_proc_status_rss_mb(status_text: &str) -> Option<u64> {
    for raw_line in status_text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

/// Count `<book ` entries in a Kiwix `library.xml` catalog.
pub fn count_library_xml_books(xml: &str) -> u32 {
    xml.match_indices("<book ").count() as u32
}

/// Parse `~/.config/netdoctor/events.log` for an unclosed `FAULT` (matching `netdoctor.py`).
///
/// Scans up to the last 400 lines in reverse:
/// - If the most recent `FAULT`/`RECOVERED`/`FIXED` entry is `FAULT`, returns `Some(detail)`.
/// - If the most recent is `RECOVERED` or `FIXED` (or none exist), returns `None`.
pub fn parse_netdoctor_open_fault(log_text: &str) -> Option<String> {
    let lines: Vec<&str> = log_text.lines().collect();
    let start = lines.len().saturating_sub(400);

    for raw_line in lines[start..].iter().rev() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // Format: `2026-12-14T20:30:56  FAULT no_route: Connected but no default route -> This laptop`
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(_ts) = parts.next() else {
            continue;
        };
        let rest = parts.next().unwrap_or("").trim_start();
        if let Some(detail) = rest.strip_prefix("FAULT ") {
            let trimmed = detail.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        } else if rest.starts_with("RECOVERED ")
            || rest == "RECOVERED"
            || rest.starts_with("FIXED ")
            || rest == "FIXED"
        {
            return None;
        }
    }
    None
}

fn is_mock_unmocked_err(err: &ExecError) -> bool {
    matches!(err, ExecError::NotFound(msg) if msg.starts_with("unmocked command:"))
}

fn check_binary_present(runner: &dyn CommandRunner, candidate_paths: &[String], bin_name: &str) -> bool {
    if candidate_paths.iter().any(|p| runner.path_exists(p)) {
        return true;
    }
    match runner.run("which", &[bin_name], CMD_TIMEOUT) {
        Ok(out) => out.success() && !out.stdout.trim().is_empty(),
        Err(_) => false,
    }
}

/// Pure-Rust localhost HTTP GET fallback if `curl` is genuinely missing on a minimal Linux install.
fn localhost_http_get(port: u16, path: &str, timeout: Duration) -> Result<(u16, String), String> {
    let addr: SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .map_err(|e| format!("invalid addr: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect 127.0.0.1:{port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("http write failed: {e}"))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let max_bytes: usize = 256 * 1024;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let rem = max_bytes.saturating_sub(raw.len());
                if rem == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n.min(rem)]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(format!("http read failed: {e}")),
        }
    }

    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status line".to_string())?;
    Ok((status, body.to_string()))
}

// ============================================================================
// Main Offline Stack Probe Entry Point
// ============================================================================

/// Probe live offline AI & local utility stack telemetry without touching host state on `MockRunner`.
pub fn probe_offline(runner: &dyn CommandRunner) -> (OfflineFacts, Vec<String>) {
    let mut facts = OfflineFacts::default();
    let mut errors: Vec<String> = Vec::new();
    let home = runner.env_var("HOME");

    // 1. Ollama installation, daemon process, HTTP /api/ps responsiveness & RAM.
    let mut ollama_paths = vec![
        "/usr/local/bin/ollama".to_string(),
        "/usr/bin/ollama".to_string(),
    ];
    if let Some(ref h) = home {
        ollama_paths.insert(0, format!("{h}/.local/bin/ollama"));
    }
    facts.ollama_installed = check_binary_present(runner, &ollama_paths, "ollama");

    let mut ollama_pid: Option<u32> = None;
    let mut pgrep_ollama_failed = false;
    match runner.run("pgrep", &["-a", "ollama"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            pgrep_ollama_failed = true;
            errors.push("offline: pgrep -a ollama timed out".to_string());
        }
        Ok(out) if out.success() => {
            let matches = parse_pgrep_a(&out.stdout);
            if let Some(daemon) = find_ollama_daemon(&matches) {
                facts.ollama_running = true;
                ollama_pid = Some(daemon.pid);
            }
        }
        Ok(out) if out.exit_code == Some(1) => {
            // Exit code 1 from pgrep simply means no matching process.
            facts.ollama_running = false;
        }
        Ok(out) => {
            pgrep_ollama_failed = true;
            errors.push(format!(
                "offline: pgrep -a ollama failed (exit {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        Err(e) => {
            pgrep_ollama_failed = true;
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("offline: pgrep -a ollama error: {e}"));
            }
        }
    }

    if pgrep_ollama_failed {
        // Fallback to user systemd service check if pgrep failed.
        if let Ok(out) = runner.run("systemctl", &["--user", "is-active", "ollama"], CMD_TIMEOUT) {
            if !out.timed_out && out.stdout.trim() == "active" {
                facts.ollama_running = true;
            }
        }
    }

    // If Ollama is running, check HTTP /api/ps responsiveness, loaded models, and memory usage.
    if facts.ollama_running {
        let proc_rss_mb = ollama_pid
            .and_then(|pid| runner.read_file(&format!("/proc/{pid}/status")).ok())
            .and_then(|txt| parse_proc_status_rss_mb(&txt));

        match runner.run(
            "curl",
            &["-fsS", "--max-time", "2", DEFAULT_OLLAMA_URL],
            HTTP_TIMEOUT,
        ) {
            Ok(out) if out.timed_out => {
                facts.ollama_responsive = Some(false);
                facts.ollama_mem_mb = proc_rss_mb;
                errors.push("offline: ollama /api/ps HTTP probe timed out".to_string());
            }
            Ok(out) if out.success() => match parse_ollama_ps_json(&out.stdout) {
                Ok(ps) => {
                    facts.ollama_responsive = Some(true);
                    facts.ollama_loaded_models = ps.loaded_models;
                    facts.ollama_mem_mb = match (ps.models_mem_mb, proc_rss_mb) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                }
                Err(e) => {
                    facts.ollama_responsive = Some(false);
                    facts.ollama_mem_mb = proc_rss_mb;
                    errors.push(format!("offline: malformed ollama /api/ps JSON: {e}"));
                }
            },
            Ok(out) => {
                facts.ollama_responsive = Some(false);
                facts.ollama_mem_mb = proc_rss_mb;
                errors.push(format!(
                    "offline: ollama /api/ps HTTP probe failed (exit {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            Err(e) => {
                facts.ollama_mem_mb = proc_rss_mb;
                if is_mock_unmocked_err(&e) {
                    // Isolated mock without curl configured: leave responsive as None.
                } else if matches!(e, ExecError::NotFound(_)) {
                    match localhost_http_get(11434, "/api/ps", HTTP_TIMEOUT) {
                        Ok((200, body)) => match parse_ollama_ps_json(&body) {
                            Ok(ps) => {
                                facts.ollama_responsive = Some(true);
                                facts.ollama_loaded_models = ps.loaded_models;
                                facts.ollama_mem_mb = match (ps.models_mem_mb, proc_rss_mb) {
                                    (Some(a), Some(b)) => Some(a.max(b)),
                                    (Some(a), None) => Some(a),
                                    (None, Some(b)) => Some(b),
                                    (None, None) => None,
                                };
                            }
                            Err(pe) => {
                                facts.ollama_responsive = Some(false);
                                errors.push(format!("offline: malformed ollama /api/ps JSON: {pe}"));
                            }
                        },
                        Ok((code, _)) => {
                            facts.ollama_responsive = Some(false);
                            errors.push(format!("offline: ollama /api/ps returned HTTP {code}"));
                        }
                        Err(he) => {
                            facts.ollama_responsive = Some(false);
                            errors.push(format!("offline: ollama HTTP fallback error: {he}"));
                        }
                    }
                } else {
                    facts.ollama_responsive = Some(false);
                    errors.push(format!("offline: ollama HTTP probe error: {e}"));
                }
            }
        }
    }

    // 2. Kiwix-serve installation, daemon process, HTTP check, and ZIM library count.
    let mut kiwix_paths = vec![
        "/usr/local/bin/kiwix-serve".to_string(),
        "/usr/bin/kiwix-serve".to_string(),
    ];
    if let Some(ref h) = home {
        kiwix_paths.insert(0, format!("{h}/.local/bin/kiwix-serve"));
    }
    facts.kiwix_installed = check_binary_present(runner, &kiwix_paths, "kiwix-serve");

    let mut kiwix_port = DEFAULT_KIWIX_PORT;
    let mut kiwix_library_xml: Option<String> = None;

    match runner.run("pgrep", &["-a", "kiwix"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("offline: pgrep -a kiwix timed out".to_string());
        }
        Ok(out) if out.success() => {
            let matches = parse_pgrep_a(&out.stdout);
            if let Some(proc_info) = find_kiwix_serve(&matches) {
                facts.kiwix_running = true;
                let (port, lib) = parse_kiwix_cmdline_args(&proc_info.cmdline);
                kiwix_port = port;
                kiwix_library_xml = lib;
            }
        }
        Ok(out) if out.exit_code == Some(1) => {
            facts.kiwix_running = false;
        }
        Ok(out) => {
            errors.push(format!(
                "offline: pgrep -a kiwix failed (exit {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("offline: pgrep -a kiwix error: {e}"));
            }
        }
    }

    if facts.kiwix_running {
        let kiwix_url = format!("http://127.0.0.1:{kiwix_port}/");
        match runner.run("curl", &["-fsS", "-I", "--max-time", "2", &kiwix_url], HTTP_TIMEOUT) {
            Ok(out) if out.timed_out => {
                facts.kiwix_running = false;
                errors.push(format!("offline: kiwix-serve HTTP probe ({kiwix_url}) timed out"));
            }
            Ok(out) if out.success() => {
                facts.kiwix_running = true;
            }
            Ok(out) => {
                facts.kiwix_running = false;
                errors.push(format!(
                    "offline: kiwix-serve process present but HTTP probe ({kiwix_url}) failed (exit {:?})",
                    out.exit_code
                ));
            }
            Err(e) => {
                if !is_mock_unmocked_err(&e) && !matches!(e, ExecError::NotFound(_)) {
                    errors.push(format!("offline: kiwix-serve HTTP probe error: {e}"));
                } else if matches!(e, ExecError::NotFound(_)) && !is_mock_unmocked_err(&e) {
                    match localhost_http_get(kiwix_port, "/", HTTP_TIMEOUT) {
                        Ok((code, _)) if (200..400).contains(&code) => {}
                        Ok((code, _)) => {
                            facts.kiwix_running = false;
                            errors.push(format!("offline: kiwix-serve HTTP returned {code}"));
                        }
                        Err(he) => {
                            facts.kiwix_running = false;
                            errors.push(format!("offline: kiwix-serve HTTP fallback failed: {he}"));
                        }
                    }
                }
            }
        }
    }

    facts.kiwix_zim_count = count_local_zims(runner, home.as_deref(), kiwix_library_xml.as_deref());

    // 3. Tailscaled installation and active service state.
    let tailscale_paths = vec![
        "/usr/bin/tailscale".to_string(),
        "/usr/sbin/tailscaled".to_string(),
        "/usr/local/bin/tailscale".to_string(),
    ];
    facts.tailscale_installed = check_binary_present(runner, &tailscale_paths, "tailscale");

    match runner.run("systemctl", &["is-active", "tailscaled"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("offline: systemctl is-active tailscaled timed out".to_string());
        }
        Ok(out) => {
            facts.tailscaled_active = out.stdout.trim() == "active";
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("offline: systemctl is-active tailscaled error: {e}"));
            }
            // Fallback to pgrep if systemctl is absent/unavailable.
            if let Ok(pg) = runner.run("pgrep", &["-a", "tailscaled"], CMD_TIMEOUT) {
                if !pg.timed_out && pg.success() {
                    facts.tailscaled_active = !parse_pgrep_a(&pg.stdout).is_empty();
                }
            }
        }
    }

    // 4. Netdoctor install presence & open fault in ~/.config/netdoctor/events.log.
    let mut netdoctor_paths = vec!["/usr/local/bin/netdoctor".to_string()];
    if let Some(ref h) = home {
        netdoctor_paths.insert(0, format!("{h}/.local/bin/netdoctor"));
        netdoctor_paths.insert(1, format!("{h}/.local/share/netdoctor/netdoctor.py"));
    }
    facts.netdoctor_present = check_binary_present(runner, &netdoctor_paths, "netdoctor");

    if let Some(ref h) = home {
        let log_path = format!("{h}/.config/netdoctor/events.log");
        if let Ok(log_txt) = runner.read_file(&log_path) {
            facts.netdoctor_open_fault = parse_netdoctor_open_fault(&log_txt);
        }
    }

    // 5. wifi-walkmap install presence.
    let mut walkmap_paths = vec!["/usr/local/bin/wifi-walkmap".to_string()];
    if let Some(ref h) = home {
        walkmap_paths.insert(0, format!("{h}/.local/bin/wifi-walkmap"));
        walkmap_paths.insert(1, format!("{h}/.local/share/wifi-walkmap/wifi-walkmap"));
    }
    facts.wifi_walkmap_installed = check_binary_present(runner, &walkmap_paths, "wifi-walkmap");

    // 6. offline-ask availability (checks wrapper + venv integrity when wrapper points to venv).
    let mut offline_ask_paths = vec!["/usr/local/bin/offline-ask".to_string()];
    if let Some(ref h) = home {
        offline_ask_paths.insert(0, format!("{h}/.local/bin/offline-ask"));
    }
    let wrapper_present = check_binary_present(runner, &offline_ask_paths, "offline-ask");
    if wrapper_present {
        let mut venv_broken = false;
        if let Some(ref h) = home {
            let wrapper_path = format!("{h}/.local/bin/offline-ask");
            if let Ok(script) = runner.read_file(&wrapper_path) {
                if script.contains(".local/share/offline-ask/venv") {
                    let venv_py = format!("{h}/.local/share/offline-ask/venv/bin/python");
                    if !runner.path_exists(&venv_py) {
                        venv_broken = true;
                        errors.push(format!(
                            "offline: offline-ask wrapper present but venv python missing at {venv_py}"
                        ));
                    }
                }
            }
        }
        facts.offline_ask_installed = !venv_broken;
    }

    (facts, errors)
}

fn count_local_zims(
    runner: &dyn CommandRunner,
    home: Option<&str>,
    library_xml_from_cmd: Option<&str>,
) -> u32 {
    let mut candidate_dirs = Vec::new();
    if let Some(h) = home {
        candidate_dirs.push(format!("{h}/OfflineLibrary/zim"));
        candidate_dirs.push(format!("{h}/OfflineLibrary"));
    }
    candidate_dirs.push("/var/lib/kiwix".to_string());

    for dir in &candidate_dirs {
        if let Ok(entries) = runner.list_dir(dir) {
            let count = entries
                .iter()
                .filter(|name| name.to_ascii_lowercase().ends_with(".zim"))
                .count() as u32;
            if count > 0 {
                return count;
            }
        }
    }

    // Fallback: count `<book ` entries in Kiwix `library.xml`.
    let mut candidate_xmls = Vec::new();
    if let Some(p) = library_xml_from_cmd {
        candidate_xmls.push(p.to_string());
    }
    if let Some(h) = home {
        candidate_xmls.push(format!("{h}/OfflineLibrary/library.xml"));
    }
    for xml_path in &candidate_xmls {
        if let Ok(xml) = runner.read_file(xml_path) {
            let count = count_library_xml_books(&xml);
            if count > 0 {
                return count;
            }
        }
    }

    0
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CmdOutput, MockRunner};

    #[test]
    fn parses_netdoctor_events_open_and_closed_faults() {
        let closed_log = "\
2026-12-12T11:20:24  monitor on
2026-12-14T20:30:56  FAULT no_route: Connected but no default route -> This laptop
2026-12-14T20:31:16  STEP 'Drop and rejoin Wi-Fi' -> Fixed
2026-12-14T20:31:16  FIXED no_route by step 1
";
        assert_eq!(parse_netdoctor_open_fault(closed_log), None);

        let recovered_log = "\
2026-12-14T20:30:56  FAULT dns_fail: DNS unreachable -> Router
2026-12-14T20:35:00  RECOVERED from dns_fail
";
        assert_eq!(parse_netdoctor_open_fault(recovered_log), None);

        let open_log = "\
2026-12-14T20:30:56  FAULT no_route: Connected but no default route -> This laptop
2026-12-14T20:31:16  FIXED no_route by step 1
2026-12-14T21:00:00  FAULT gateway_dead: Gateway 192.168.68.1 unreachable -> Router
2026-12-14T21:01:00  STATE router: DOWN  internet: DOWN
";
        assert_eq!(
            parse_netdoctor_open_fault(open_log).as_deref(),
            Some("gateway_dead: Gateway 192.168.68.1 unreachable -> Router")
        );
    }

    #[test]
    fn parses_ollama_ps_loaded_models_and_memory() {
        let json = r#"{
  "models": [
    {"name": "llama3.1:8b", "model": "llama3.1:8b", "size": 4920753328, "size_vram": 0},
    {"name": "qwen2.5-coder:7b", "size": 2147483648}
  ]
}"#;
        let ps = parse_ollama_ps_json(json).expect("valid ollama /api/ps JSON");
        assert_eq!(ps.loaded_models, vec!["llama3.1:8b", "qwen2.5-coder:7b"]);
        assert_eq!(ps.models_mem_mb, Some((4920753328 + 2147483648) / (1024 * 1024)));

        let empty = parse_ollama_ps_json(r#"{"models":[]}"#).expect("empty models list");
        assert!(empty.loaded_models.is_empty());
        assert_eq!(empty.models_mem_mb, None);

        assert!(parse_ollama_ps_json("{corrupt").is_err());
        assert!(parse_ollama_ps_json(r#"{"unexpected":true}"#).is_err());
    }

    #[test]
    fn probe_offline_healthy_ironclad_stack() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file("/home/user/.local/bin/ollama", "")
            .with_file("/home/user/.local/bin/kiwix-serve", "")
            .with_file("/usr/bin/tailscale", "")
            .with_file("/home/user/.local/bin/netdoctor", "")
            .with_file("/home/user/.local/bin/wifi-walkmap", "")
            .with_file(
                "/home/user/.local/bin/offline-ask",
                "#!/usr/bin/env bash\nVENV=\"${HOME}/.local/share/offline-ask/venv\"\n",
            )
            .with_file("/home/user/.local/share/offline-ask/venv/bin/python", "")
            .with_file("/proc/2129/status", "Name:\tollama\nVmRSS:\t   36184 kB\n")
            .with_file(
                "/home/user/.config/netdoctor/events.log",
                "2026-12-14T20:30:56  FAULT no_route: down\n2026-12-14T20:31:16  FIXED no_route by step 1\n",
            )
            .with_dir(
                "/home/user/OfflineLibrary/zim",
                &[
                    "wikipedia_en_medicine_maxi_2026-10.zim",
                    "diy.stackexchange.com_en_all_2026-10.zim",
                    "README.txt",
                ],
            )
            .on_cmd(
                "pgrep",
                &["-a", "ollama"],
                Ok(CmdOutput::ok("2129 /home/user/.local/bin/ollama serve\n")),
            )
            .on_cmd(
                "curl",
                &["-fsS", "--max-time", "2", DEFAULT_OLLAMA_URL],
                Ok(CmdOutput::ok(
                    r#"{"models":[{"name":"llama3.1:8b","size":4920753328}]}"#,
                )),
            )
            .on_cmd(
                "pgrep",
                &["-a", "kiwix"],
                Ok(CmdOutput::ok(
                    "2140 /home/user/.local/bin/kiwix-serve --address=127.0.0.1 --port=8080 --library /home/user/OfflineLibrary/library.xml\n",
                )),
            )
            .on_cmd(
                "curl",
                &["-fsS", "-I", "--max-time", "2", "http://127.0.0.1:8080/"],
                Ok(CmdOutput::ok("HTTP/1.1 200 OK\r\n")),
            )
            .on_cmd("systemctl", &["is-active", "tailscaled"], Ok(CmdOutput::ok("active\n")));

        let (facts, errors) = probe_offline(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert!(facts.ollama_installed);
        assert!(facts.ollama_running);
        assert_eq!(facts.ollama_responsive, Some(true));
        assert_eq!(facts.ollama_loaded_models, vec!["llama3.1:8b"]);
        assert_eq!(facts.ollama_mem_mb, Some(4920753328 / (1024 * 1024)));
        assert!(facts.kiwix_installed);
        assert!(facts.kiwix_running);
        assert_eq!(facts.kiwix_zim_count, 2);
        assert!(facts.tailscale_installed);
        assert!(facts.tailscaled_active);
        assert!(facts.netdoctor_present);
        assert_eq!(facts.netdoctor_open_fault, None);
        assert!(facts.wifi_walkmap_installed);
        assert!(facts.offline_ask_installed);
    }

    #[test]
    fn probe_offline_handles_missing_stack_hung_ollama_and_open_fault() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file("/home/user/.local/bin/ollama", "")
            .with_file(
                "/home/user/.local/bin/offline-ask",
                "#!/usr/bin/env bash\nVENV=\"${HOME}/.local/share/offline-ask/venv\"\n",
            )
            // Note: offline-ask venv python intentionally missing!
            .with_file(
                "/home/user/.config/netdoctor/events.log",
                "2026-12-14T22:00:00  FAULT dns_stuck: DNS stub failed -> This laptop\n",
            )
            .on_cmd(
                "pgrep",
                &["-a", "ollama"],
                Ok(CmdOutput::ok("3001 /home/user/.local/bin/ollama serve\n")),
            )
            .on_cmd(
                "curl",
                &["-fsS", "--max-time", "2", DEFAULT_OLLAMA_URL],
                Ok(CmdOutput::timeout(2000)),
            )
            .on_cmd("pgrep", &["-a", "kiwix"], Ok(CmdOutput::err(1, "")))
            .on_cmd(
                "systemctl",
                &["is-active", "tailscaled"],
                Ok(CmdOutput {
                    stdout: "inactive\n".into(),
                    stderr: String::new(),
                    exit_code: Some(3),
                    timed_out: false,
                    elapsed_ms: 5,
                }),
            );

        let (facts, errors) = probe_offline(&mock);
        assert!(facts.ollama_installed);
        assert!(facts.ollama_running);
        assert_eq!(facts.ollama_responsive, Some(false));
        assert!(!facts.kiwix_installed);
        assert!(!facts.kiwix_running);
        assert_eq!(facts.kiwix_zim_count, 0);
        assert!(!facts.tailscale_installed);
        assert!(!facts.tailscaled_active);
        assert!(!facts.offline_ask_installed, "broken offline-ask venv must report false");
        assert_eq!(
            facts.netdoctor_open_fault.as_deref(),
            Some("dns_stuck: DNS stub failed -> This laptop")
        );
        assert!(errors.iter().any(|e| e.contains("ollama /api/ps HTTP probe timed out")));
        assert!(errors.iter().any(|e| e.contains("offline-ask")));
    }

    #[test]
    fn probe_offline_handles_hung_tailscaled_and_kiwix_xml_fallback() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file(
                "/home/user/OfflineLibrary/library.xml",
                "<library><book id=\"1\" /><book id=\"2\" /><book id=\"3\" /></library>",
            )
            .on_cmd("pgrep", &["-a", "ollama"], Ok(CmdOutput::err(1, "")))
            .on_cmd("pgrep", &["-a", "kiwix"], Ok(CmdOutput::err(1, "")))
            .on_cmd("systemctl", &["is-active", "tailscaled"], Ok(CmdOutput::timeout(2000)));

        let (facts, errors) = probe_offline(&mock);
        assert!(!facts.ollama_running);
        assert_eq!(facts.ollama_responsive, None);
        assert_eq!(facts.kiwix_zim_count, 3);
        assert!(!facts.tailscaled_active);
        assert!(errors.iter().any(|e| e.contains("tailscaled timed out")));
    }

    #[test]
    fn parses_kiwix_cmdline_port_and_library_variants() {
        assert_eq!(
            parse_kiwix_cmdline_args("/home/user/.local/bin/kiwix-serve --port=9090 --library /tmp/lib.xml"),
            (9090, Some("/tmp/lib.xml".to_string()))
        );
        assert_eq!(
            parse_kiwix_cmdline_args("kiwix-serve -p 8081 --library=/srv/kiwix/library.xml"),
            (8081, Some("/srv/kiwix/library.xml".to_string()))
        );
        assert_eq!(
            parse_kiwix_cmdline_args("kiwix-serve --address=127.0.0.1"),
            (8080, None)
        );
    }
}
