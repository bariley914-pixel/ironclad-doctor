//! Serial / field-bench probe for `/dev/ttyUSB*` & `/dev/ttyACM*`, `dialout`/`plugdev`
//! group permissions, `ModemManager` port contention, and USB/serial kernel errors.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::exec::CommandRunner;
use crate::model::{SerialDevice, SerialFacts};

const CMD_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_USB_ERRORS: usize = 20;

/// Collect live serial device, permission, ModemManager, and USB kernel error telemetry.
pub fn probe_serial(runner: &dyn CommandRunner) -> (SerialFacts, Vec<String>) {
    let mut facts = SerialFacts::default();
    let mut errors = Vec::new();

    let current_user = runner
        .env_var("USER")
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| "user".to_string());

    // 1. User group memberships (`id -Gn`) -> `dialout` / `plugdev`.
    match runner.run("id", &["-Gn"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("serial: `id -Gn` timed out".to_string());
        }
        Ok(out) if out.success() => {
            facts.user_groups = parse_user_groups(&out.stdout);
            facts.in_dialout = facts.user_groups.iter().any(|g| g == "dialout");
            facts.in_plugdev = facts.user_groups.iter().any(|g| g == "plugdev");
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            errors.push(format!(
                "serial: `id -Gn` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
        }
        Err(e) => errors.push(format!("serial: `id -Gn` failed: {e}")),
    }

    // 2. Discover `/dev/ttyUSB*` and `/dev/ttyACM*` via `/dev` directory listing.
    let dev_paths: Vec<String> = match runner.list_dir("/dev") {
        Ok(entries) => entries
            .into_iter()
            .filter(|name| is_field_serial_dev(name))
            .map(|name| format!("/dev/{name}"))
            .collect(),
        Err(e) => {
            errors.push(format!("serial: failed to list /dev: {e}"));
            Vec::new()
        }
    };

    if !dev_paths.is_empty() {
        let mut args: Vec<&str> = Vec::with_capacity(dev_paths.len() + 1);
        args.push("-l");
        for p in &dev_paths {
            args.push(p.as_str());
        }

        let ls_map = match runner.run("ls", &args, CMD_TIMEOUT) {
            Ok(out) if out.timed_out => {
                errors.push("serial: `ls -l /dev/tty*` timed out".to_string());
                BTreeMap::new()
            }
            Ok(out) => {
                if !out.success() {
                    let msg = out.stderr.trim();
                    errors.push(format!(
                        "serial: `ls -l` exited {:?}: {}",
                        out.exit_code,
                        if msg.is_empty() { "permission/access error" } else { msg }
                    ));
                }
                let (parsed, bad_lines) =
                    parse_ls_serial_devices(&out.stdout, &current_user, &facts.user_groups);
                if bad_lines > 0 {
                    errors.push(format!(
                        "serial: `ls -l` had {bad_lines} malformed line(s)"
                    ));
                }
                parsed
            }
            Err(e) => {
                errors.push(format!("serial: `ls -l` failed: {e}"));
                BTreeMap::new()
            }
        };

        for path in dev_paths {
            if let Some(dev) = ls_map.get(&path) {
                facts.devices.push(dev.clone());
            } else {
                facts.devices.push(SerialDevice {
                    path,
                    readable: false,
                    writable: false,
                    group: None,
                });
            }
        }
    }

    // 3. `ModemManager` active check (notorious for grabbing ESP32/Heltec/PLC serial ports).
    match runner.run("systemctl", &["is-active", "ModemManager"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("serial: `systemctl is-active ModemManager` timed out".to_string());
        }
        Ok(out) => {
            // Note: exit code 3 (`inactive`) or 4 (`not-found`) is healthy, not an error.
            let state = out
                .stdout
                .lines()
                .next()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            facts.modem_manager_active =
                matches!(state.as_str(), "active" | "activating" | "reloading");
        }
        Err(e) => {
            errors.push(format!(
                "serial: `systemctl is-active ModemManager` failed: {e}"
            ));
        }
    }

    // 4. Recent USB/serial kernel errors via `journalctl -k`.
    match runner.run(
        "journalctl",
        &[
            "-k",
            "-p",
            "err",
            "-n",
            "50",
            "--no-pager",
            "--since",
            "30 minutes ago",
        ],
        CMD_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => {
            errors.push("serial: `journalctl -k` timed out".to_string());
        }
        Ok(out) if out.success() => {
            facts.usb_serial_errors = parse_usb_serial_errors(&out.stdout);
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            errors.push(format!(
                "serial: `journalctl -k` exited {:?}: {}",
                out.exit_code,
                if msg.is_empty() { "unknown error" } else { msg }
            ));
        }
        Err(e) => errors.push(format!("serial: `journalctl -k` failed: {e}")),
    }

    (facts, errors)
}

/// Returns true for USB-serial device node names (`ttyUSB*`, `ttyACM*`).
pub fn is_field_serial_dev(name: &str) -> bool {
    (name.starts_with("ttyUSB") && name.len() > "ttyUSB".len())
        || (name.starts_with("ttyACM") && name.len() > "ttyACM".len())
}

/// Parse whitespace-separated group list from `id -Gn`.
pub fn parse_user_groups(output: &str) -> Vec<String> {
    output.split_whitespace().map(ToString::to_string).collect()
}

/// Parse `ls -l /dev/tty*` output into `path -> SerialDevice` along with malformed line count.
///
/// Expected character-device format:
/// `crw-rw---- 1 root dialout 188, 0 Dec 14 21:00 /dev/ttyUSB0`
pub fn parse_ls_serial_devices(
    output: &str,
    current_user: &str,
    user_groups: &[String],
) -> (BTreeMap<String, SerialDevice>, usize) {
    let mut map = BTreeMap::new();
    let mut bad = 0usize;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("total ") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 8 {
            bad += 1;
            continue;
        }
        let mode = tokens[0];
        let owner = tokens[2];
        let group = tokens[3];

        // Locate the `/dev/tty...` path token (handles optional symlink arrows `->`).
        let path = match tokens.iter().find(|t| t.starts_with("/dev/")) {
            Some(p) => (*p).to_string(),
            None => {
                bad += 1;
                continue;
            }
        };

        let mode_chars: Vec<char> = mode.chars().collect();
        if mode_chars.len() < 10 {
            bad += 1;
            continue;
        }

        let is_owner = owner == current_user || current_user == "root";
        let in_group = user_groups.iter().any(|g| g == group);

        let readable = current_user == "root"
            || (is_owner && mode_chars[1] == 'r')
            || (in_group && mode_chars[4] == 'r')
            || mode_chars[7] == 'r';
        let writable = current_user == "root"
            || (is_owner && mode_chars[2] == 'w')
            || (in_group && mode_chars[5] == 'w')
            || mode_chars[8] == 'w';

        map.insert(
            path.clone(),
            SerialDevice {
                path,
                readable,
                writable,
                group: Some(group.to_string()),
            },
        );
    }

    (map, bad)
}

/// Filter kernel log output for USB / serial driver errors, deduplicated and bounded.
pub fn parse_usb_serial_errors(output: &str) -> Vec<String> {
    let mut results = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line == "-- No entries --" {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let is_usb_serial = contains_boundary(&lower, "usb ")
            || contains_boundary(&lower, "usb:")
            || lower.contains("xhci")
            || lower.contains("ehci")
            || lower.contains("ttyusb")
            || lower.contains("ttyacm")
            || lower.contains("ftdi")
            || lower.contains("cp210")
            || lower.contains("ch341")
            || lower.contains("ch340")
            || lower.contains("pl2303")
            || lower.contains("cdc_acm")
            || lower.contains("over-current")
            || lower.contains("device descriptor read")
            || lower.contains("unable to enumerate");
        if is_usb_serial && !results.iter().any(|s| s == line) {
            results.push(line.to_string());
            if results.len() >= MAX_USB_ERRORS {
                break;
            }
        }
    }
    results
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CmdOutput, MockRunner};

    #[test]
    fn handles_no_serial_devices_cleanly() {
        let mut mock = MockRunner::new();
        mock.with_env("USER", "user")
            .with_dir("/dev", &["null", "zero", "tty0", "ttyS0", "sda3"])
            .on_cmd(
                "id",
                &["-Gn"],
                Ok(CmdOutput::ok("user adm dialout plugdev sudo\n")),
            )
            .on_cmd(
                "systemctl",
                &["is-active", "ModemManager"],
                Ok(CmdOutput {
                    stdout: "inactive\n".into(),
                    stderr: String::new(),
                    exit_code: Some(3),
                    timed_out: false,
                    elapsed_ms: 2,
                }),
            )
            .on_cmd(
                "journalctl",
                &[
                    "-k",
                    "-p",
                    "err",
                    "-n",
                    "50",
                    "--no-pager",
                    "--since",
                    "30 minutes ago",
                ],
                Ok(CmdOutput::ok("-- No entries --\n")),
            );

        let (facts, errors) = probe_serial(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert!(facts.devices.is_empty());
        assert!(facts.in_dialout);
        assert!(facts.in_plugdev);
        assert!(!facts.modem_manager_active);
        assert!(facts.usb_serial_errors.is_empty());
        assert!(!mock.was_called("ls"), "no serial devices -> skip ls");
    }

    #[test]
    fn detects_devices_missing_dialout_and_modem_manager_contention() {
        let mut mock = MockRunner::new();
        mock.with_env("USER", "fielduser")
            .with_dir("/dev", &["ttyUSB0", "ttyACM0", "null"])
            .on_cmd("id", &["-Gn"], Ok(CmdOutput::ok("fielduser users\n")))
            .on_cmd(
                "ls",
                &["-l", "/dev/ttyACM0", "/dev/ttyUSB0"],
                Ok(CmdOutput::ok(
                    "crw-rw----+ 1 root dialout 166, 0 Dec 14 21:00 /dev/ttyACM0\n\
                     crw-rw-rw- 1 root dialout 188, 0 Dec 14 21:00 /dev/ttyUSB0\n",
                )),
            )
            .on_cmd(
                "systemctl",
                &["is-active", "ModemManager"],
                Ok(CmdOutput::ok("active\n")),
            )
            .on_cmd(
                "journalctl",
                &[
                    "-k",
                    "-p",
                    "err",
                    "-n",
                    "50",
                    "--no-pager",
                    "--since",
                    "30 minutes ago",
                ],
                Ok(CmdOutput::ok(
                    "Dec 14 21:01:00 host kernel: cp210x ttyUSB0: failed set request 0x7\n\
                     Dec 14 21:01:02 host kernel: CIFS: VFS: ignored non-usb error\n\
                     Dec 14 21:01:05 host kernel: usb 1-1: over-current condition on port 1\n",
                )),
            );

        let (facts, errors) = probe_serial(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert!(!facts.in_dialout);
        assert!(!facts.in_plugdev);
        assert!(facts.modem_manager_active);
        assert_eq!(facts.devices.len(), 2);

        let acm = facts
            .devices
            .iter()
            .find(|d| d.path == "/dev/ttyACM0")
            .unwrap();
        assert!(!acm.readable);
        assert!(!acm.writable);
        assert_eq!(acm.group.as_deref(), Some("dialout"));

        let usb = facts
            .devices
            .iter()
            .find(|d| d.path == "/dev/ttyUSB0")
            .unwrap();
        assert!(usb.readable);
        assert!(usb.writable);

        assert_eq!(facts.usb_serial_errors.len(), 2);
        assert!(facts.usb_serial_errors[0].contains("cp210x"));
        assert!(facts.usb_serial_errors[1].contains("over-current"));
    }

    #[test]
    fn dialout_member_gets_rw_access_on_group_owned_tty() {
        let mut mock = MockRunner::new();
        mock.with_env("USER", "user")
            .with_dir("/dev", &["ttyUSB0"])
            .on_cmd("id", &["-Gn"], Ok(CmdOutput::ok("user dialout plugdev\n")))
            .on_cmd(
                "ls",
                &["-l", "/dev/ttyUSB0"],
                Ok(CmdOutput::ok(
                    "crw-rw---- 1 root dialout 188, 0 Dec 14 21:00 /dev/ttyUSB0\n",
                )),
            )
            .on_cmd(
                "systemctl",
                &["is-active", "ModemManager"],
                Ok(CmdOutput::err(3, "")),
            )
            .on_cmd(
                "journalctl",
                &[
                    "-k",
                    "-p",
                    "err",
                    "-n",
                    "50",
                    "--no-pager",
                    "--since",
                    "30 minutes ago",
                ],
                Ok(CmdOutput::ok("")),
            );

        let (facts, errors) = probe_serial(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert!(facts.in_dialout);
        assert!(facts.in_plugdev);
        assert!(!facts.modem_manager_active);
        assert_eq!(facts.devices.len(), 1);
        assert!(facts.devices[0].readable);
        assert!(facts.devices[0].writable);
    }

    #[test]
    fn logs_malformed_ls_and_timeouts_without_panicking() {
        let mut mock = MockRunner::new();
        mock.with_dir("/dev", &["ttyUSB0"])
            .on_cmd("id", &["-Gn"], Ok(CmdOutput::timeout(2000)))
            .on_cmd(
                "ls",
                &["-l", "/dev/ttyUSB0"],
                Ok(CmdOutput::ok("broken ls line\n")),
            )
            .on_cmd(
                "systemctl",
                &["is-active", "ModemManager"],
                Ok(CmdOutput::timeout(2000)),
            )
            .on_cmd(
                "journalctl",
                &[
                    "-k",
                    "-p",
                    "err",
                    "-n",
                    "50",
                    "--no-pager",
                    "--since",
                    "30 minutes ago",
                ],
                Ok(CmdOutput::err(1, "journal unreadable")),
            );

        let (facts, errors) = probe_serial(&mock);
        assert_eq!(facts.devices.len(), 1);
        assert!(!facts.devices[0].readable);
        assert!(!facts.modem_manager_active);
        assert!(errors.len() >= 4, "expected logged errors: {errors:?}");
    }
}
