//! Healthy system baseline persistence (`baseline.json`) and structured drift detection.
//!
//! State directory honors `IRONCLAD_DOCTOR_HOME` (defaulting to
//! `~/.local/state/ironclad-doctor`) so tests never pollute real user state.
//! All disk writes use atomic sibling temp-file + `fs::rename`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::{Baseline, Domain, DriftItem, Severity, Snapshot, ToJson, parse_json};

/// Environment variable overriding the persistent state directory (`baseline.json`, `history.jsonl`).
pub const ENV_STATE_HOME: &str = "IRONCLAD_DOCTOR_HOME";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolve the state directory, honoring `IRONCLAD_DOCTOR_HOME` first.
pub fn state_dir() -> PathBuf {
    if let Ok(custom) = std::env::var(ENV_STATE_HOME) {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("state")
                .join("ironclad-doctor");
        }
    }
    std::env::temp_dir().join("ironclad-doctor")
}

/// Default path for `baseline.json` under the resolved state directory.
pub fn baseline_path() -> PathBuf {
    state_dir().join("baseline.json")
}

/// Atomically write UTF-8 `content` to `path` via a unique sibling temp file + `rename`.
pub fn atomic_write_file(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create state dir '{}': {}", parent.display(), e))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{seq}"));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp file '{}': {}", tmp_path.display(), e))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write temp file '{}': {}", tmp_path.display(), e))?;
        let _ = f.sync_all();
        drop(f);
        fs::rename(&tmp_path, path).map_err(|e| {
            format!(
                "failed to atomically rename '{}' -> '{}': {}",
                tmp_path.display(),
                path.display(),
                e
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Read local hostname for baseline metadata without spawning a subprocess.
pub fn detect_hostname() -> String {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "IRONCLAD-01".to_string()
}

/// Capture a `Baseline` from `snap` and atomically persist it to `baseline_path()`.
pub fn save_baseline(snap: &Snapshot) -> Result<(Baseline, PathBuf), String> {
    let path = baseline_path();
    let hostname = detect_hostname();
    let baseline = save_baseline_to(&path, snap, &hostname)?;
    Ok((baseline, path))
}

/// Capture a `Baseline` from `snap` and atomically persist it to an explicit `path`.
pub fn save_baseline_to(path: &Path, snap: &Snapshot, hostname: &str) -> Result<Baseline, String> {
    let baseline = Baseline::from_snapshot(snap, hostname);
    let mut pretty = baseline.to_json_pretty();
    pretty.push('\n');
    atomic_write_file(path, &pretty)?;
    Ok(baseline)
}

/// Load `baseline.json` from `baseline_path()`.
/// Returns `Ok(None)` if no baseline exists yet; returns `Err` on corrupt JSON or I/O errors.
pub fn load_baseline() -> Result<Option<Baseline>, String> {
    load_baseline_from(&baseline_path())
}

/// Load a baseline file from an explicit `path`.
pub fn load_baseline_from(path: &Path) -> Result<Option<Baseline>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed to read baseline '{}': {}",
                path.display(),
                e
            ))
        }
    };

    if raw.trim().is_empty() {
        return Err(format!(
            "corrupt baseline '{}': file is empty",
            path.display()
        ));
    }

    let val = parse_json(&raw)
        .map_err(|e| format!("corrupt baseline '{}': {}", path.display(), e))?;
    let baseline = Baseline::from_json(&val)
        .map_err(|e| format!("invalid baseline schema in '{}': {}", path.display(), e))?;
    Ok(Some(baseline))
}

/// Compute structured drift between a saved `Baseline` and a live `Snapshot`.
pub fn compute_drift(baseline: &Baseline, current: &Snapshot) -> Vec<DriftItem> {
    let mut drift = Vec::new();

    // 1. Gateway MAC address drift (router swap, ARP change, or different network).
    let base_mac = normalize_opt_lower(baseline.gateway_mac.as_deref());
    let curr_mac = normalize_opt_lower(current.net.gateway_mac.as_deref());
    if base_mac != curr_mac {
        let (severity, detail) = match (&base_mac, &curr_mac) {
            (Some(_), Some(_)) => (
                Severity::Warning,
                "Default gateway MAC address changed since baseline (different router/AP or ARP change)."
                    .to_string(),
            ),
            (Some(_), None) => (
                Severity::Warning,
                "Default gateway MAC address is no longer present in the ARP table.".to_string(),
            ),
            (None, Some(_)) => (
                Severity::Info,
                "Default gateway MAC address is now resolved.".to_string(),
            ),
            (None, None) => unreachable!(),
        };
        drift.push(DriftItem {
            domain: Domain::Net,
            field: "gateway_mac".to_string(),
            severity,
            baseline_value: base_mac.unwrap_or_else(|| "<none>".to_string()),
            current_value: curr_mac.unwrap_or_else(|| "<none>".to_string()),
            detail,
        });
    }

    // 2. Gateway IP / active interface drift.
    if baseline.gateway_ip != current.net.default_gateway {
        let severity = if baseline.gateway_ip.is_some() && current.net.default_gateway.is_none() {
            Severity::Warning
        } else {
            Severity::Info
        };
        drift.push(DriftItem {
            domain: Domain::Net,
            field: "gateway_ip".to_string(),
            severity,
            baseline_value: baseline
                .gateway_ip
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            current_value: current
                .net
                .default_gateway
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            detail: "Default gateway IP changed compared to saved baseline.".to_string(),
        });
    }

    if baseline.iface != current.net.iface {
        let severity = if baseline.iface.is_some() && current.net.iface.is_none() {
            Severity::Warning
        } else {
            Severity::Info
        };
        drift.push(DriftItem {
            domain: Domain::Net,
            field: "iface".to_string(),
            severity,
            baseline_value: baseline
                .iface
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            current_value: current
                .net
                .iface
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            detail: "Active network interface changed since baseline.".to_string(),
        });
    }

    // 3. DNS servers drift.
    let base_dns = normalize_dns(&baseline.dns_servers);
    let curr_dns = normalize_dns(&current.net.dns_servers);
    if base_dns != curr_dns {
        let severity = if !base_dns.is_empty() && curr_dns.is_empty() {
            Severity::Error
        } else {
            Severity::Warning
        };
        drift.push(DriftItem {
            domain: Domain::Net,
            field: "dns_servers".to_string(),
            severity,
            baseline_value: join_or_none(&base_dns),
            current_value: join_or_none(&curr_dns),
            detail: "Configured DNS resolver list changed since baseline.".to_string(),
        });
    }

    // 4. Disk growth > 5% on root or home filesystems.
    check_disk_drift(
        "root_used_pct",
        "/",
        baseline.root_used_pct,
        current.storage.root_used_pct,
        &mut drift,
    );
    check_disk_drift(
        "home_used_pct",
        "/home",
        baseline.home_used_pct,
        current.storage.home_used_pct,
        &mut drift,
    );

    // 5. New failed systemd units (and recovery info).
    let base_failed: BTreeSet<&str> = baseline.failed_units.iter().map(String::as_str).collect();
    let curr_failed: BTreeSet<&str> = current
        .system
        .failed_units
        .iter()
        .map(String::as_str)
        .collect();
    let newly_failed: Vec<String> = curr_failed
        .difference(&base_failed)
        .map(|s| (*s).to_string())
        .collect();
    if !newly_failed.is_empty() {
        drift.push(DriftItem {
            domain: Domain::System,
            field: "failed_units".to_string(),
            severity: Severity::Error,
            baseline_value: join_or_none(&baseline.failed_units),
            current_value: join_or_none(&current.system.failed_units),
            detail: format!(
                "{} newly failed systemd unit(s) since baseline: {}",
                newly_failed.len(),
                newly_failed.join(", ")
            ),
        });
    }

    // 6. Thermal/Power Lock status changes (read-only audit alert!).
    let base_locks: BTreeMap<&str, &str> = baseline
        .thermal_locks
        .iter()
        .map(|l| (l.unit.as_str(), l.state.as_str()))
        .collect();
    let curr_locks: BTreeMap<&str, (&str, bool)> = current
        .hardware
        .thermal_locks
        .iter()
        .map(|l| (l.unit.as_str(), (l.state.as_str(), l.expected_active)))
        .collect();

    let mut all_lock_units: BTreeSet<&str> = BTreeSet::new();
    all_lock_units.extend(base_locks.keys().copied());
    all_lock_units.extend(curr_locks.keys().copied());

    for unit in all_lock_units {
        let b_state = base_locks.get(unit).copied().unwrap_or("<missing>");
        let (c_state, expected_active) = curr_locks
            .get(unit)
            .copied()
            .unwrap_or(("<missing>", true));
        if b_state != c_state {
            let degraded = expected_active && c_state != "active";
            let severity = if degraded {
                Severity::Critical
            } else {
                Severity::Warning
            };
            drift.push(DriftItem {
                domain: Domain::Hardware,
                field: format!("thermal_lock:{unit}"),
                severity,
                baseline_value: b_state.to_string(),
                current_value: c_state.to_string(),
                detail: format!(
                    "Protected Thermal/Power Lock unit '{}' changed state ('{}' -> '{}'). Read-only audit: inspect manually; ironclad-doctor never modifies thermal locks.",
                    unit, b_state, c_state
                ),
            });
        }
    }

    // 7. AI-Shared SMB mount state & responsiveness changes.
    if baseline.smb_mounted != current.storage.smb_mounted {
        let (severity, detail) = if baseline.smb_mounted && !current.storage.smb_mounted {
            (
                Severity::Warning,
                "AI-Shared SMB mount was active in baseline but is currently unmounted."
                    .to_string(),
            )
        } else {
            (
                Severity::Info,
                "AI-Shared SMB mount is now mounted (was unmounted in baseline).".to_string(),
            )
        };
        drift.push(DriftItem {
            domain: Domain::Storage,
            field: "smb_mounted".to_string(),
            severity,
            baseline_value: baseline.smb_mounted.to_string(),
            current_value: current.storage.smb_mounted.to_string(),
            detail,
        });
    } else if current.storage.smb_mounted
        && baseline.smb_responsive == Some(true)
        && (current.storage.smb_responsive == Some(false) || current.storage.smb_timed_out)
    {
        drift.push(DriftItem {
            domain: Domain::Storage,
            field: "smb_responsive".to_string(),
            severity: Severity::Error,
            baseline_value: "responsive".to_string(),
            current_value: if current.storage.smb_timed_out {
                "timed_out".to_string()
            } else {
                "unresponsive".to_string()
            },
            detail: "AI-Shared SMB mount became unresponsive/stale compared to healthy baseline."
                .to_string(),
        });
    }

    // 8. Core background services & CPU governor.
    if baseline.tailscaled_active && !current.offline.tailscaled_active {
        drift.push(DriftItem {
            domain: Domain::Offline,
            field: "tailscaled_active".to_string(),
            severity: Severity::Warning,
            baseline_value: "active".to_string(),
            current_value: "inactive".to_string(),
            detail: "tailscaled daemon was active in baseline but is currently inactive."
                .to_string(),
        });
    }

    if let (Some(bg), Some(cg)) = (&baseline.cpu_governor, &current.hardware.cpu_governor) {
        if bg != cg {
            drift.push(DriftItem {
                domain: Domain::Hardware,
                field: "cpu_governor".to_string(),
                severity: Severity::Info,
                baseline_value: bg.clone(),
                current_value: cg.clone(),
                detail: "CPU frequency scaling governor changed since baseline.".to_string(),
            });
        }
    }

    // Sort highest severity first, then domain, then field name.
    drift.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.field.cmp(&b.field))
    });

    drift
}

fn check_disk_drift(
    field: &str,
    label: &str,
    base_pct: Option<f64>,
    curr_pct: Option<f64>,
    out: &mut Vec<DriftItem>,
) {
    if let (Some(b), Some(c)) = (base_pct, curr_pct) {
        let delta = c - b;
        if delta > 5.0 {
            let severity = if c >= 90.0 {
                Severity::Error
            } else {
                Severity::Warning
            };
            out.push(DriftItem {
                domain: Domain::Storage,
                field: field.to_string(),
                severity,
                baseline_value: format!("{b:.1}%"),
                current_value: format!("{c:.1}%"),
                detail: format!(
                    "Filesystem '{label}' usage grew by +{delta:.1}% ({b:.1}% -> {c:.1}%, threshold >5%)."
                ),
            });
        }
    }
}

fn normalize_opt_lower(val: Option<&str>) -> Option<String> {
    val.map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn normalize_dns(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn join_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "<none>".to_string()
    } else {
        items.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ThermalLockStatus;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ironclad-doctor-baseline-test-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn healthy_snapshot() -> Snapshot {
        let mut s = Snapshot {
            timestamp_epoch: 1_750_000_000,
            probe_ms: 210,
            ..Default::default()
        };
        s.net.iface = Some("wlp2s0".into());
        s.net.default_gateway = Some("192.168.68.1".into());
        s.net.gateway_mac = Some("aa:bb:cc:dd:ee:ff".into());
        s.net.dns_servers = vec!["1.1.1.1".into(), "9.9.9.9".into()];
        s.storage.root_used_pct = Some(40.0);
        s.storage.smb_mounted = true;
        s.storage.smb_responsive = Some(true);
        s.hardware.cpu_governor = Some("schedutil".into());
        s.hardware.thermal_locks = vec![ThermalLockStatus {
            unit: "dell-fan-override".into(),
            state: "active".into(),
            expected_active: true,
            locked: true,
        }];
        s.offline.tailscaled_active = true;
        s
    }

    #[test]
    fn atomic_save_and_load_roundtrip() {
        let dir = temp_test_dir("roundtrip");
        let path = dir.join("baseline.json");
        let snap = healthy_snapshot();

        let saved = save_baseline_to(&path, &snap, "IRONCLAD-01").expect("save must succeed");
        let loaded = load_baseline_from(&path)
            .expect("load must succeed")
            .expect("baseline must exist");
        assert_eq!(saved, loaded);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_baseline_returns_explicit_error_not_panic() {
        let dir = temp_test_dir("corrupt");
        let path = dir.join("baseline.json");
        fs::write(&path, "{not valid json!!!").unwrap();

        let err = load_baseline_from(&path).unwrap_err();
        assert!(err.contains("corrupt baseline"));

        // Empty file is also reported as corrupt.
        fs::write(&path, "   \n").unwrap();
        let err2 = load_baseline_from(&path).unwrap_err();
        assert!(err2.contains("empty"));

        // Missing file returns Ok(None).
        let missing = dir.join("does-not-exist.json");
        assert_eq!(load_baseline_from(&missing).unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compute_drift_detects_all_required_regressions() {
        let base_snap = healthy_snapshot();
        let baseline = Baseline::from_snapshot(&base_snap, "IRONCLAD-01");

        // Identical snapshot produces zero drift.
        assert!(compute_drift(&baseline, &base_snap).is_empty());

        // Mutate all tracked dimensions.
        let mut drifted = base_snap.clone();
        drifted.net.gateway_mac = Some("11:22:33:44:55:66".into());
        drifted.net.dns_servers = vec!["8.8.8.8".into()];
        drifted.storage.root_used_pct = Some(46.2); // +6.2% (>5%)
        drifted.system.failed_units = vec!["cups.service".into()];
        drifted.hardware.thermal_locks[0].state = "inactive".into();
        drifted.storage.smb_mounted = false;

        let items = compute_drift(&baseline, &drifted);
        let fields: Vec<&str> = items.iter().map(|d| d.field.as_str()).collect();
        assert!(fields.contains(&"gateway_mac"));
        assert!(fields.contains(&"dns_servers"));
        assert!(fields.contains(&"root_used_pct"));
        assert!(fields.contains(&"failed_units"));
        assert!(fields.contains(&"thermal_lock:dell-fan-override"));
        assert!(fields.contains(&"smb_mounted"));

        // Thermal lock degradation must be sorted first as Critical.
        assert_eq!(items[0].field, "thermal_lock:dell-fan-override");
        assert_eq!(items[0].severity, Severity::Critical);
    }
}
