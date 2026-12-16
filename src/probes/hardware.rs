//! Hardware, thermal zones, battery/AC power, CPU frequency governor, and STRICTLY
//! READ-ONLY Thermal/Power Lock status probes for IRONCLAD-01.
//!
//! INVARIANT: This module NEVER writes to sysfs, NEVER modifies RAPL powercap, and
//! ONLY runs read-only `systemctl is-active` / `systemctl is-enabled` checks on the
//! Thermal/Power Lock units (verified by `crate::safety::is_read_only_lock_check`).

use std::time::Duration;

use crate::exec::CommandRunner;
use crate::model::{HardwareFacts, ThermalLockStatus, ThermalZone};
use crate::safety::is_read_only_lock_check;

const CMD_TIMEOUT: Duration = Duration::from_secs(2);
const THROTTLE_TEMP_C: f64 = 90.0;

/// Canonical IRONCLAD-01 Thermal/Power Lock units inspected read-only.
pub const THERMAL_LOCK_PROBE_UNITS: &[&str] = &[
    "dell-fan-override",
    "dell-fan-keeper.timer",
    "dell-cool-profile.service",
];

/// Collect live thermal, battery/AC, governor, and read-only Thermal/Power Lock status.
pub fn probe_hardware(runner: &dyn CommandRunner) -> (HardwareFacts, Vec<String>) {
    let mut facts = HardwareFacts::default();
    let mut errors = Vec::new();

    probe_thermals(runner, &mut facts, &mut errors);
    probe_power_supply(runner, &mut facts, &mut errors);
    probe_cpu_governor(runner, &mut facts, &mut errors);
    probe_thermal_locks_readonly(runner, &mut facts, &mut errors);

    (facts, errors)
}

fn probe_thermals(
    runner: &dyn CommandRunner,
    facts: &mut HardwareFacts,
    errors: &mut Vec<String>,
) {
    let entries = match runner.list_dir("/sys/class/thermal") {
        Ok(list) => list,
        Err(e) => {
            errors.push(format!("hardware: failed to list /sys/class/thermal: {e}"));
            return;
        }
    };

    for entry in entries {
        if !entry.starts_with("thermal_zone") {
            continue;
        }
        let zone_dir = format!("/sys/class/thermal/{entry}");
        let name = match runner.read_file(&format!("{zone_dir}/type")) {
            Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
            Ok(_) => entry.clone(),
            Err(e) => {
                errors.push(format!("hardware: failed to read {zone_dir}/type: {e}"));
                entry.clone()
            }
        };

        match runner.read_file(&format!("{zone_dir}/temp")) {
            Ok(raw) => match parse_millidegrees_c(&raw) {
                Some(temp_c) => facts.thermal_zones.push(ThermalZone { name, temp_c }),
                None => errors.push(format!(
                    "hardware: invalid temperature in {zone_dir}/temp: '{}'",
                    raw.trim()
                )),
            },
            Err(e) => errors.push(format!("hardware: failed to read {zone_dir}/temp: {e}")),
        }
    }

    facts.cpu_temp_c = select_cpu_temp(&facts.thermal_zones);
    facts.thermal_throttling = facts.cpu_temp_c.is_some_and(|t| t >= THROTTLE_TEMP_C)
        || facts.thermal_zones.iter().any(|z| {
            let l = z.name.to_ascii_lowercase();
            (l == "x86_pkg_temp" || l.contains("coretemp") || l.contains("cpu"))
                && z.temp_c >= THROTTLE_TEMP_C
        });
}

fn probe_power_supply(
    runner: &dyn CommandRunner,
    facts: &mut HardwareFacts,
    errors: &mut Vec<String>,
) {
    let entries = match runner.list_dir("/sys/class/power_supply") {
        Ok(list) => list,
        Err(e) => {
            errors.push(format!(
                "hardware: failed to list /sys/class/power_supply: {e}"
            ));
            return;
        }
    };

    for entry in entries {
        let ps_dir = format!("/sys/class/power_supply/{entry}");
        let ps_type = match runner.read_file(&format!("{ps_dir}/type")) {
            Ok(s) => s.trim().to_string(),
            Err(e) => {
                errors.push(format!("hardware: failed to read {ps_dir}/type: {e}"));
                continue;
            }
        };

        if ps_type.eq_ignore_ascii_case("Mains") {
            match runner.read_file(&format!("{ps_dir}/online")) {
                Ok(raw) => match raw.trim() {
                    "1" => facts.on_ac_power = Some(true),
                    "0" => {
                        if facts.on_ac_power != Some(true) {
                            facts.on_ac_power = Some(false);
                        }
                    }
                    other => errors.push(format!(
                        "hardware: unexpected value in {ps_dir}/online: '{other}'"
                    )),
                },
                Err(e) => errors.push(format!("hardware: failed to read {ps_dir}/online: {e}")),
            }
        } else if ps_type.eq_ignore_ascii_case("Battery") {
            // Skip wireless peripheral batteries (e.g. Logitech mice reporting scope=Device).
            if let Ok(scope) = runner.read_file(&format!("{ps_dir}/scope")) {
                if scope.trim().eq_ignore_ascii_case("Device") {
                    continue;
                }
            }

            // Record the first system battery encountered (e.g. BAT0).
            if facts.battery_present {
                continue;
            }
            facts.battery_present = true;

            match runner.read_file(&format!("{ps_dir}/status")) {
                Ok(s) if !s.trim().is_empty() => {
                    facts.battery_status = Some(s.trim().to_string());
                }
                Ok(_) => {}
                Err(e) => errors.push(format!("hardware: failed to read {ps_dir}/status: {e}")),
            }

            match runner.read_file(&format!("{ps_dir}/capacity")) {
                Ok(raw) => match parse_battery_pct(&raw) {
                    Some(pct) => facts.battery_pct = Some(pct),
                    None => errors.push(format!(
                        "hardware: invalid battery capacity in {ps_dir}/capacity: '{}'",
                        raw.trim()
                    )),
                },
                Err(e) => errors.push(format!("hardware: failed to read {ps_dir}/capacity: {e}")),
            }

            facts.battery_health_pct = read_battery_health(runner, &ps_dir, errors);
        }
    }

    // If no Mains device existed, infer AC status from battery status if available.
    if facts.on_ac_power.is_none() {
        if let Some(status) = facts.battery_status.as_deref() {
            match status {
                "Charging" | "Full" | "Not charging" => facts.on_ac_power = Some(true),
                "Discharging" => facts.on_ac_power = Some(false),
                _ => {}
            }
        }
    }
}

fn read_battery_health(
    runner: &dyn CommandRunner,
    ps_dir: &str,
    errors: &mut Vec<String>,
) -> Option<u8> {
    // Support both energy_full/energy_full_design and charge_full/charge_full_design
    // (IRONCLAD-01's BAT0 exposes charge_full and charge_full_design).
    let pairs = [
        ("energy_full", "energy_full_design"),
        ("charge_full", "charge_full_design"),
    ];
    for (full_name, design_name) in pairs {
        let full_path = format!("{ps_dir}/{full_name}");
        let design_path = format!("{ps_dir}/{design_name}");
        if let (Ok(full_raw), Ok(design_raw)) =
            (runner.read_file(&full_path), runner.read_file(&design_path))
        {
            match (
                full_raw.trim().parse::<u64>(),
                design_raw.trim().parse::<u64>(),
            ) {
                (Ok(full), Ok(design)) if design > 0 => {
                    let pct = ((full as f64 / design as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u8;
                    return Some(pct);
                }
                (Ok(_), Ok(0)) => {
                    errors.push(format!("hardware: {design_path} reported 0"));
                    return None;
                }
                _ => {
                    errors.push(format!(
                        "hardware: malformed battery health values in {full_path}/{design_path}"
                    ));
                    return None;
                }
            }
        }
    }
    None
}

fn probe_cpu_governor(
    runner: &dyn CommandRunner,
    facts: &mut HardwareFacts,
    errors: &mut Vec<String>,
) {
    const GOV_PATH: &str = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor";
    match runner.read_file(GOV_PATH) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                facts.cpu_governor = Some(trimmed.to_string());
            } else {
                errors.push(format!("hardware: empty {GOV_PATH}"));
            }
        }
        Err(e) => errors.push(format!("hardware: failed to read {GOV_PATH}: {e}")),
    }
}

fn probe_thermal_locks_readonly(
    runner: &dyn CommandRunner,
    facts: &mut HardwareFacts,
    errors: &mut Vec<String>,
) {
    for &unit in THERMAL_LOCK_PROBE_UNITS {
        let active_argv = vec![
            "systemctl".to_string(),
            "is-active".to_string(),
            unit.to_string(),
        ];
        if !is_read_only_lock_check(&active_argv) {
            errors.push(format!(
                "hardware: internal safety check refused non-read-only lock query for {unit}"
            ));
            continue;
        }

        let mut state = match runner.run("systemctl", &["is-active", unit], CMD_TIMEOUT) {
            Ok(out) if out.timed_out => {
                errors.push(format!("hardware: `systemctl is-active {unit}` timed out"));
                "timeout".to_string()
            }
            Ok(out) => {
                // `systemctl is-active` returns exit code 3 for inactive/failed/unknown.
                parse_systemctl_state(&out.stdout, &out.stderr)
            }
            Err(e) => {
                errors.push(format!("hardware: `systemctl is-active {unit}` failed: {e}"));
                "unknown".to_string()
            }
        };

        let enabled_argv = vec![
            "systemctl".to_string(),
            "is-enabled".to_string(),
            unit.to_string(),
        ];
        let enabled_state = if is_read_only_lock_check(&enabled_argv) {
            match runner.run("systemctl", &["is-enabled", unit], CMD_TIMEOUT) {
                Ok(out) if !out.timed_out => {
                    Some(parse_systemctl_state(&out.stdout, &out.stderr))
                }
                _ => None,
            }
        } else {
            None
        };

        // Determine expected_active truthfully from systemd's own enablement state so
        // disabled timers or CLI-script locks (like `/usr/local/sbin/dell-fan-override`)
        // never cause false alarms while enabled units that stop DO trigger drift.
        let expected_active = match enabled_state.as_deref() {
            Some("enabled" | "enabled-runtime") => true,
            Some("disabled" | "static" | "indirect" | "masked" | "not-found") => false,
            _ => {
                // Fallback when `is-enabled` isn't available (e.g. minimal mock tests).
                state == "active" || state == "activating" || unit == "dell-cool-profile.service"
            }
        };

        // On IRONCLAD-01, `dell-fan-override` is an executable helper in `/usr/local/sbin`
        // rather than a systemd service unit; report that accurately when detected.
        if unit == "dell-fan-override"
            && state == "inactive"
            && matches!(enabled_state.as_deref(), Some("not-found") | None)
            && (runner.path_exists("/usr/local/sbin/dell-fan-override")
                || runner.path_exists("/usr/local/bin/dell-fan-override"))
        {
            state = "script-present".to_string();
        }

        facts.thermal_locks.push(ThermalLockStatus {
            unit: unit.to_string(),
            state,
            expected_active,
            locked: true,
        });
    }
}

/// Safely parse Linux sysfs thermal millidegrees Celsius (e.g. `43000` -> `43.0`).
pub fn parse_millidegrees_c(raw: &str) -> Option<f64> {
    let val = raw.trim().parse::<i64>().ok()?;
    if !(-50_000..=200_000).contains(&val) {
        return None;
    }
    Some(val as f64 / 1000.0)
}

/// Parse battery percentage `0..=100` (clamping minor ACPI 101–105 quirks, rejecting garbage).
pub fn parse_battery_pct(raw: &str) -> Option<u8> {
    let val = raw.trim().parse::<u16>().ok()?;
    if val > 105 {
        return None;
    }
    Some(val.min(100) as u8)
}

/// Choose the most representative CPU package temperature from Linux thermal zones.
pub fn select_cpu_temp(zones: &[ThermalZone]) -> Option<f64> {
    if zones.is_empty() {
        return None;
    }
    if let Some(z) = zones.iter().find(|z| z.name == "x86_pkg_temp") {
        return Some(z.temp_c);
    }
    if let Some(z) = zones.iter().find(|z| {
        let l = z.name.to_ascii_lowercase();
        l.contains("coretemp") || l.contains("package") || l.contains("tctl") || l.contains("cpu")
    }) {
        return Some(z.temp_c);
    }
    if let Some(z) = zones.iter().find(|z| z.name == "acpitz") {
        return Some(z.temp_c);
    }
    zones
        .iter()
        .map(|z| z.temp_c)
        .reduce(f64::max)
}

/// Extract the normalized state token from `systemctl is-active` / `is-enabled`.
pub fn parse_systemctl_state(stdout: &str, stderr: &str) -> String {
    if let Some(tok) = stdout.lines().next().map(str::trim).filter(|s| !s.is_empty()) {
        return tok.to_ascii_lowercase();
    }
    let err_lower = stderr.to_ascii_lowercase();
    if err_lower.contains("no such file") || err_lower.contains("not found") {
        return "not-found".to_string();
    }
    "unknown".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CmdOutput, MockRunner};

    #[test]
    fn probes_ironclad_thermals_charge_battery_governor_and_locked_units() {
        let mut mock = MockRunner::new();
        mock.with_dir(
            "/sys/class/thermal",
            &[
                "thermal_zone0",
                "thermal_zone1",
                "thermal_zone2",
                "thermal_zone3",
                "cooling_device0",
            ],
        )
        .with_file("/sys/class/thermal/thermal_zone0/type", "acpitz\n")
        .with_file("/sys/class/thermal/thermal_zone0/temp", "25000\n")
        .with_file("/sys/class/thermal/thermal_zone1/type", "pch_skylake\n")
        .with_file("/sys/class/thermal/thermal_zone1/temp", "33000\n")
        .with_file("/sys/class/thermal/thermal_zone2/type", "iwlwifi_1\n")
        .with_file("/sys/class/thermal/thermal_zone2/temp", "41000\n")
        .with_file("/sys/class/thermal/thermal_zone3/type", "x86_pkg_temp\n")
        .with_file("/sys/class/thermal/thermal_zone3/temp", "43000\n")
        .with_dir("/sys/class/power_supply", &["AC", "BAT0", "hidpp_battery_0"])
        .with_file("/sys/class/power_supply/AC/type", "Mains\n")
        .with_file("/sys/class/power_supply/AC/online", "1\n")
        .with_file("/sys/class/power_supply/BAT0/type", "Battery\n")
        .with_file("/sys/class/power_supply/BAT0/status", "Charging\n")
        .with_file("/sys/class/power_supply/BAT0/capacity", "95\n")
        .with_file("/sys/class/power_supply/BAT0/charge_full", "8062000\n")
        .with_file("/sys/class/power_supply/BAT0/charge_full_design", "7800000\n")
        .with_file("/sys/class/power_supply/hidpp_battery_0/type", "Battery\n")
        .with_file("/sys/class/power_supply/hidpp_battery_0/scope", "Device\n")
        .with_file("/sys/class/power_supply/hidpp_battery_0/capacity", "12\n")
        .with_file(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
            "powersave\n",
        )
        .with_file("/usr/local/sbin/dell-fan-override", "#!/bin/sh\n")
        .on_cmd(
            "systemctl",
            &["is-active", "dell-fan-override"],
            Ok(CmdOutput {
                stdout: "inactive\n".into(),
                stderr: String::new(),
                exit_code: Some(3),
                timed_out: false,
                elapsed_ms: 2,
            }),
        )
        .on_cmd(
            "systemctl",
            &["is-enabled", "dell-fan-override"],
            Ok(CmdOutput {
                stdout: "not-found\n".into(),
                stderr: String::new(),
                exit_code: Some(4),
                timed_out: false,
                elapsed_ms: 2,
            }),
        )
        .on_cmd(
            "systemctl",
            &["is-active", "dell-fan-keeper.timer"],
            Ok(CmdOutput {
                stdout: "inactive\n".into(),
                stderr: String::new(),
                exit_code: Some(3),
                timed_out: false,
                elapsed_ms: 2,
            }),
        )
        .on_cmd(
            "systemctl",
            &["is-enabled", "dell-fan-keeper.timer"],
            Ok(CmdOutput {
                stdout: "disabled\n".into(),
                stderr: String::new(),
                exit_code: Some(1),
                timed_out: false,
                elapsed_ms: 2,
            }),
        )
        .on_cmd(
            "systemctl",
            &["is-active", "dell-cool-profile.service"],
            Ok(CmdOutput::ok("active\n")),
        )
        .on_cmd(
            "systemctl",
            &["is-enabled", "dell-cool-profile.service"],
            Ok(CmdOutput::ok("enabled\n")),
        );

        let (facts, errors) = probe_hardware(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(facts.thermal_zones.len(), 4);
        assert_eq!(facts.cpu_temp_c, Some(43.0));
        assert!(!facts.thermal_throttling);
        assert_eq!(facts.on_ac_power, Some(true));
        assert!(facts.battery_present);
        assert_eq!(facts.battery_status.as_deref(), Some("Charging"));
        assert_eq!(facts.battery_pct, Some(95));
        assert_eq!(facts.battery_health_pct, Some(100));
        assert_eq!(facts.cpu_governor.as_deref(), Some("powersave"));

        assert_eq!(facts.thermal_locks.len(), 3);
        assert!(facts.thermal_locks.iter().all(|l| l.locked));
        assert_eq!(facts.thermal_locks[0].unit, "dell-fan-override");
        assert_eq!(facts.thermal_locks[0].state, "script-present");
        assert!(!facts.thermal_locks[0].expected_active);
        assert_eq!(facts.thermal_locks[1].unit, "dell-fan-keeper.timer");
        assert_eq!(facts.thermal_locks[1].state, "inactive");
        assert!(!facts.thermal_locks[1].expected_active);
        assert_eq!(facts.thermal_locks[2].unit, "dell-cool-profile.service");
        assert_eq!(facts.thermal_locks[2].state, "active");
        assert!(facts.thermal_locks[2].expected_active);

        // Verify EVERY systemctl command invoked was strictly read-only.
        for call in mock.calls() {
            let mut argv = vec![call.program];
            argv.extend(call.args);
            assert!(
                is_read_only_lock_check(&argv),
                "non-read-only thermal command invoked: {argv:?}"
            );
        }
    }

    #[test]
    fn handles_missing_battery_ac_only_and_high_temp_throttling() {
        let mut mock = MockRunner::new();
        mock.with_dir("/sys/class/thermal", &["thermal_zone0"])
            .with_file("/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n")
            .with_file("/sys/class/thermal/thermal_zone0/temp", "94500\n")
            .with_dir("/sys/class/power_supply", &["AC"])
            .with_file("/sys/class/power_supply/AC/type", "Mains\n")
            .with_file("/sys/class/power_supply/AC/online", "1\n")
            .with_file(
                "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
                "performance\n",
            )
            .on_prefix("systemctl", &["is-active"], Ok(CmdOutput::ok("active\n")))
            .on_prefix("systemctl", &["is-enabled"], Ok(CmdOutput::ok("enabled\n")));

        let (facts, errors) = probe_hardware(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(facts.cpu_temp_c, Some(94.5));
        assert!(facts.thermal_throttling);
        assert_eq!(facts.on_ac_power, Some(true));
        assert!(!facts.battery_present);
        assert_eq!(facts.battery_status, None);
        assert_eq!(facts.battery_pct, None);
        assert_eq!(facts.battery_health_pct, None);
    }

    #[test]
    fn handles_missing_power_supply_and_malformed_sysfs_values() {
        let mut mock = MockRunner::new();
        mock.with_dir("/sys/class/thermal", &["thermal_zone0", "thermal_zone1"])
            .with_file("/sys/class/thermal/thermal_zone0/type", "acpitz\n")
            .with_file("/sys/class/thermal/thermal_zone0/temp", "not-a-temp\n")
            .with_file("/sys/class/thermal/thermal_zone1/type", "x86_pkg_temp\n")
            .with_file("/sys/class/thermal/thermal_zone1/temp", "999999999\n")
            .on_prefix("systemctl", &["is-active"], Ok(CmdOutput::timeout(2000)));

        let (facts, errors) = probe_hardware(&mock);
        assert!(facts.thermal_zones.is_empty());
        assert_eq!(facts.cpu_temp_c, None);
        assert!(!facts.battery_present);
        assert_eq!(facts.on_ac_power, None);
        assert_eq!(facts.cpu_governor, None);
        assert!(facts.thermal_locks.iter().all(|l| l.locked && l.state == "timeout"));
        assert!(errors.len() >= 6, "expected logged sysfs/timeout errors: {errors:?}");
    }

    #[test]
    fn parses_energy_full_battery_health_and_guards_div_by_zero() {
        let mut mock = MockRunner::new();
        mock.with_dir("/sys/class/thermal", &[])
            .with_dir("/sys/class/power_supply", &["BAT0"])
            .with_file("/sys/class/power_supply/BAT0/type", "Battery\n")
            .with_file("/sys/class/power_supply/BAT0/status", "Discharging\n")
            .with_file("/sys/class/power_supply/BAT0/capacity", "42\n")
            .with_file("/sys/class/power_supply/BAT0/energy_full", "36000000\n")
            .with_file("/sys/class/power_supply/BAT0/energy_full_design", "45000000\n")
            .with_file(
                "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
                "powersave\n",
            )
            .on_prefix("systemctl", &["is-active"], Ok(CmdOutput::ok("active\n")))
            .on_prefix("systemctl", &["is-enabled"], Ok(CmdOutput::ok("enabled\n")));

        let (facts, errors) = probe_hardware(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(facts.on_ac_power, Some(false));
        assert_eq!(facts.battery_pct, Some(42));
        assert_eq!(facts.battery_health_pct, Some(80));

        // Zero design capacity must not panic.
        mock.with_file("/sys/class/power_supply/BAT0/energy_full_design", "0\n");
        let (facts2, errors2) = probe_hardware(&mock);
        assert_eq!(facts2.battery_health_pct, None);
        assert!(errors2.iter().any(|e| e.contains("reported 0")));
    }
}
