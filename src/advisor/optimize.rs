//! Situational optimization engine tailored for IRONCLAD-01.
//!
//! Recommends proactive, hardware-aware improvements based on live telemetry
//! and the active/simulated `Situation`. Every emitted executable strategy is
//! validated against `safety::validate_strategy()` and NEVER touches
//! `dell-fan-*` units or RAPL powercap limits.

use crate::model::{Domain, Optimization, SafetyTier, Situation, Snapshot, Strategy};
use crate::safety;

/// Compute ranked situational optimizations for the given telemetry snapshot
/// and active (or simulated) operating situation.
pub fn recommend_optimizations(snap: &Snapshot, situation: Situation) -> Vec<Optimization> {
    let mut items: Vec<Optimization> = Vec::new();

    check_wifi_power_save(snap, situation, &mut items);
    check_better_mesh_bssid(snap, &mut items);
    check_journal_bloat(snap, &mut items);
    check_idle_ollama_ram(snap, situation, &mut items);
    check_dns_spof(snap, situation, &mut items);
    check_ai_shared_cache_hygiene(snap, &mut items);
    check_serial_readiness(snap, situation, &mut items);
    check_cpu_governor_hint(snap, situation, &mut items);
    check_offline_stack_readiness(snap, situation, &mut items);

    // Belt-and-suspenders safety gate: strip any command that fails `validate_strategy`.
    for opt in &mut items {
        if let Some(strat) = &opt.strategy {
            if safety::validate_strategy(strat).is_err() {
                opt.strategy = None;
            }
        }
    }

    // Rank: applicable to current situation first, then impact severity, then deterministic id.
    items.sort_by(|a, b| {
        let a_matches = a.applicable_situations.is_empty()
            || a.applicable_situations.contains(&situation);
        let b_matches = b.applicable_situations.is_empty()
            || b.applicable_situations.contains(&situation);
        b_matches
            .cmp(&a_matches)
            .then_with(|| impact_rank(&b.impact).cmp(&impact_rank(&a.impact)))
            .then_with(|| a.id.cmp(&b.id))
    });

    items
}

fn impact_rank(impact: &str) -> u8 {
    match impact.trim().to_ascii_lowercase().as_str() {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn check_wifi_power_save(snap: &Snapshot, situation: Situation, out: &mut Vec<Optimization>) {
    if !snap.net.is_wifi() {
        return;
    }
    let Some(iface) = snap.net.iface.as_deref() else {
        return;
    };

    // Case 1: On AC power with Wi-Fi power_save enabled -> latency spikes / jitter on Deco mesh.
    if snap.net.wifi_power_save == Some(true)
        && snap.hardware.on_ac_power == Some(true)
        && !matches!(
            situation,
            Situation::MobileBattery | Situation::OfflineAirgapped
        )
    {
        let gw_ms = snap.net.gateway_latency_ms.unwrap_or(0.0);
        let wan_ms = snap.net.wan_icmp_latency_ms.unwrap_or(0.0);
        let loss = snap.net.gateway_loss_pct.unwrap_or(0.0);
        let elevated_latency = gw_ms >= 15.0 || wan_ms >= 40.0 || loss > 0.0;

        let impact = if elevated_latency { "High" } else { "Medium" };
        let rationale = if elevated_latency {
            format!(
                "Wi-Fi power_save is ON on '{}' while on AC power with elevated latency (gw {:.1}ms, wan {:.1}ms, loss {:.1}%). Disabling power_save eliminates beacon-sleep latency spikes.",
                iface, gw_ms, wan_ms, loss
            )
        } else {
            format!(
                "Wi-Fi power_save is ON on '{}' while on AC power. Disabling power_save keeps Deco mesh latency consistent during interactive and Tailscale sessions.",
                iface
            )
        };

        out.push(Optimization {
            id: "opt_wifi_power_save_off".to_string(),
            domain: Domain::Net,
            title: format!("Disable Wi-Fi power_save on {} while on AC power", iface),
            impact: impact.to_string(),
            rationale,
            applicable_situations: vec![
                Situation::HomeLan,
                Situation::TailscaleRemote,
                Situation::HighLoadAi,
            ],
            strategy: Some(Strategy {
                id: "strat_wifi_power_save_off".to_string(),
                title: format!("Turn off Wi-Fi power_save on {}", iface),
                rationale: "Reduces Wi-Fi wakeup jitter on AC power; easily reversible.".to_string(),
                tier: SafetyTier::ConfirmSudo,
                cmd: Some(vec![
                    "sudo".to_string(),
                    "iw".to_string(),
                    "dev".to_string(),
                    iface.to_string(),
                    "set".to_string(),
                    "power_save".to_string(),
                    "off".to_string(),
                ]),
                revert: Some(format!("sudo iw dev {} set power_save on", iface)),
                requires_sudo: true,
                verify_domain: Domain::Net,
                estimated_secs: 2,
            }),
        });
    }

    // Case 2: On battery with Wi-Fi power_save disabled -> power savings opportunity.
    if snap.net.wifi_power_save == Some(false)
        && (snap.hardware.on_ac_power == Some(false) || situation == Situation::MobileBattery)
    {
        out.push(Optimization {
            id: "opt_wifi_power_save_on_battery".to_string(),
            domain: Domain::Net,
            title: format!("Enable Wi-Fi power_save on {} to save battery", iface),
            impact: "Low".to_string(),
            rationale: format!(
                "Wi-Fi power_save is OFF on '{}' while operating on battery. Enabling it lowers wireless radio draw when idle.",
                iface
            ),
            applicable_situations: vec![Situation::MobileBattery],
            strategy: Some(Strategy {
                id: "strat_wifi_power_save_on".to_string(),
                title: format!("Turn on Wi-Fi power_save on {}", iface),
                rationale: "Lowers Wi-Fi radio power consumption while unplugged.".to_string(),
                tier: SafetyTier::ConfirmSudo,
                cmd: Some(vec![
                    "sudo".to_string(),
                    "iw".to_string(),
                    "dev".to_string(),
                    iface.to_string(),
                    "set".to_string(),
                    "power_save".to_string(),
                    "on".to_string(),
                ]),
                revert: Some(format!("sudo iw dev {} set power_save off", iface)),
                requires_sudo: true,
                verify_domain: Domain::Net,
                estimated_secs: 2,
            }),
        });
    }
}

fn check_better_mesh_bssid(snap: &Snapshot, out: &mut Vec<Optimization>) {
    if !snap.net.is_wifi() {
        return;
    }
    let Some(cand) = &snap.net.better_bssid else {
        return;
    };

    // Ensure same-band comparison when both frequencies are known.
    if let (Some(cur_f), Some(cand_f)) = (snap.net.wifi_freq_mhz, cand.freq_mhz) {
        let cur_5g = cur_f >= 4900;
        let cand_5g = cand_f >= 4900;
        if cur_5g != cand_5g {
            return;
        }
    }

    let dbm_gain = match (snap.net.wifi_signal_dbm, cand.signal_dbm) {
        (Some(cur), Some(better)) => Some(better - cur),
        _ => None,
    };
    if let Some(gain) = dbm_gain {
        if gain < 8 {
            return;
        }
    }

    let node_desc = cand
        .node_name
        .as_deref()
        .map(|n| format!("{} ({})", n, cand.bssid))
        .unwrap_or_else(|| cand.bssid.clone());
    let cur_desc = snap
        .net
        .mesh_node_name
        .as_deref()
        .or(snap.net.bssid.as_deref())
        .unwrap_or("current AP");

    let gain_text = match (snap.net.wifi_signal_dbm, cand.signal_dbm) {
        (Some(cur), Some(better)) => format!("{} dBm -> {} dBm (+{} dB)", cur, better, better - cur),
        _ => "stronger same-band signal".to_string(),
    };

    let strategy = snap.net.iface.as_ref().map(|iface| Strategy {
        id: "strat_wifi_rescan_roam".to_string(),
        title: format!("Trigger Wi-Fi rescan on {} to encourage mesh roam", iface),
        rationale: "Prompts NetworkManager/wpa_supplicant to re-evaluate stronger same-band BSSIDs without tearing down credentials.".to_string(),
        tier: SafetyTier::ConfirmLocal,
        cmd: Some(vec![
            "nmcli".to_string(),
            "device".to_string(),
            "wifi".to_string(),
            "rescan".to_string(),
            "ifname".to_string(),
            iface.clone(),
        ]),
        revert: None,
        requires_sudo: false,
        verify_domain: Domain::Net,
        estimated_secs: 4,
    });

    out.push(Optimization {
        id: "opt_better_mesh_bssid".to_string(),
        domain: Domain::Net,
        title: format!("Stronger same-band mesh AP available: {}", node_desc),
        impact: if dbm_gain.unwrap_or(10) >= 15 {
            "High".to_string()
        } else {
            "Medium".to_string()
        },
        rationale: format!(
            "Currently associated with {} but Deco mesh candidate {} offers {} on the same band.",
            cur_desc, node_desc, gain_text
        ),
        applicable_situations: vec![Situation::HomeLan, Situation::TailscaleRemote],
        strategy,
    });
}

fn check_journal_bloat(snap: &Snapshot, out: &mut Vec<Optimization>) {
    let Some(mb) = snap.storage.journal_disk_mb else {
        return;
    };
    if mb <= 500 {
        return;
    }

    let impact = if mb >= 1024 { "High" } else { "Medium" };
    out.push(Optimization {
        id: "opt_journal_vacuum".to_string(),
        domain: Domain::Storage,
        title: format!("Vacuum systemd journal ({} MiB -> 200 MiB)", mb),
        impact: impact.to_string(),
        rationale: format!(
            "systemd journal currently consumes {} MiB (>500 MiB threshold). Trimming old logs reclaims fast local disk space safely.",
            mb
        ),
        applicable_situations: vec![
            Situation::HomeLan,
            Situation::MobileBattery,
            Situation::OfflineAirgapped,
            Situation::HighLoadAi,
        ],
        strategy: Some(Strategy {
            id: "strat_journal_vacuum_200m".to_string(),
            title: "Vacuum journald logs to 200 MiB".to_string(),
            rationale: "Removes archived journal segments while preserving recent active logs."
                .to_string(),
            tier: SafetyTier::ConfirmSudo,
            cmd: Some(vec![
                "sudo".to_string(),
                "journalctl".to_string(),
                "--vacuum-size=200M".to_string(),
            ]),
            revert: None,
            requires_sudo: true,
            verify_domain: Domain::Storage,
            estimated_secs: 3,
        }),
    });
}

fn check_idle_ollama_ram(snap: &Snapshot, situation: Situation, out: &mut Vec<Optimization>) {
    if snap.offline.ollama_loaded_models.is_empty() {
        return;
    }

    let mem_pressure = snap.system.mem_used_pct >= 70.0
        || (snap.system.mem_total_mb > 0 && snap.system.mem_avail_mb < 4096)
        || snap.system.psi_mem_some_avg10.unwrap_or(0.0) >= 5.0;
    let battery_heavy = situation == Situation::MobileBattery
        && snap.offline.ollama_mem_mb.unwrap_or(0) >= 1024;

    if !mem_pressure && !battery_heavy {
        return;
    }

    // During HighLoadAi, only recommend unloading when RAM pressure is genuinely tight.
    if situation == Situation::HighLoadAi
        && snap.system.mem_used_pct < 85.0
        && snap.system.psi_mem_some_avg10.unwrap_or(0.0) < 10.0
    {
        return;
    }

    let first_model = snap.offline.ollama_loaded_models[0].clone();
    let models_list = snap.offline.ollama_loaded_models.join(", ");
    let mem_note = snap
        .offline
        .ollama_mem_mb
        .map(|mb| format!(" (~{} MiB RSS)", mb))
        .unwrap_or_default();

    let impact = if snap.system.mem_used_pct >= 85.0
        || snap.system.psi_mem_some_avg10.unwrap_or(0.0) >= 10.0
    {
        "High"
    } else {
        "Medium"
    };

    out.push(Optimization {
        id: "opt_ollama_unload_idle".to_string(),
        domain: Domain::Offline,
        title: format!("Unload idle Ollama model '{}' to free RAM", first_model),
        impact: impact.to_string(),
        rationale: format!(
            "Ollama has model(s) loaded in RAM [{}]{} while system memory is {:.1}% used ({} MiB available). Stopping unused models frees memory immediately without restarting the daemon.",
            models_list, mem_note, snap.system.mem_used_pct, snap.system.mem_avail_mb
        ),
        applicable_situations: vec![
            Situation::HomeLan,
            Situation::MobileBattery,
            Situation::TailscaleRemote,
            Situation::FieldSerial,
        ],
        strategy: Some(Strategy {
            id: "strat_ollama_stop_model".to_string(),
            title: format!("Stop loaded Ollama model '{}'", first_model),
            rationale: "Releases model weights from RAM cleanly; reloads automatically on next prompt.".to_string(),
            tier: SafetyTier::ConfirmLocal,
            cmd: Some(vec![
                "ollama".to_string(),
                "stop".to_string(),
                first_model,
            ]),
            revert: None,
            requires_sudo: false,
            verify_domain: Domain::Offline,
            estimated_secs: 3,
        }),
    });
}

fn check_dns_spof(snap: &Snapshot, situation: Situation, out: &mut Vec<Optimization>) {
    if situation == Situation::OfflineAirgapped
        || snap.net.dns_servers.iter().any(|s| s == "100.100.100.100")
    {
        return;
    }
    if snap.net.dns_servers.len() != 1 {
        return;
    }
    let only_dns = &snap.net.dns_servers[0];
    // Ignore local stub address alone if it's just systemd-resolved's loopback placeholder.
    if only_dns == "127.0.0.53" {
        return;
    }

    out.push(Optimization {
        id: "opt_dns_secondary_spof".to_string(),
        domain: Domain::Net,
        title: format!("Single upstream DNS server ({}) is a SPOF", only_dns),
        impact: "Low".to_string(),
        rationale: format!(
            "Only one upstream resolver ('{}') is configured. Adding a secondary fallback (e.g., 1.1.1.1 or 9.9.9.9) in NetworkManager or Deco DHCP prevents total DNS failure if that resolver stalls.",
            only_dns
        ),
        applicable_situations: vec![
            Situation::HomeLan,
            Situation::TailscaleRemote,
            Situation::MobileBattery,
        ],
        strategy: Some(Strategy {
            id: "strat_dns_secondary_manual".to_string(),
            title: "Configure secondary DNS resolver in NetworkManager or router DHCP".to_string(),
            rationale: "Manual configuration avoids unintended profile changes across networks."
                .to_string(),
            tier: SafetyTier::ManualOnly,
            cmd: None,
            revert: None,
            requires_sudo: false,
            verify_domain: Domain::Net,
            estimated_secs: 30,
        }),
    });
}

fn check_ai_shared_cache_hygiene(snap: &Snapshot, out: &mut Vec<Optimization>) {
    if !snap.storage.smb_mounted {
        return;
    }
    let has_caches = !snap.storage.smb_heavy_caches_detected.is_empty();
    let slow_smb = snap.storage.smb_latency_ms.is_some_and(|ms| ms >= 150);
    if !has_caches && !slow_smb {
        return;
    }

    let impact = if has_caches { "High" } else { "Medium" };
    let detail = if has_caches {
        format!(
            "Heavy build/dependency directories detected on Tailscale SMB mount ({}): {}. Moving venvs to ~/.venvs/<project> and build caches to local disk dramatically improves I/O.",
            snap.storage.smb_mount_path,
            snap.storage.smb_heavy_caches_detected.join(", ")
        )
    } else {
        format!(
            "SMB mount '{}' latency is {} ms over Tailscale. Keep node_modules, Python venvs (~/.venvs/<project>), and cargo target/ caches on local SSD.",
            snap.storage.smb_mount_path,
            snap.storage.smb_latency_ms.unwrap_or(0)
        )
    };

    out.push(Optimization {
        id: "opt_ai_shared_cache_hygiene".to_string(),
        domain: Domain::Storage,
        title: "Keep heavy caches & venvs off Tailscale SMB (AI-Shared)".to_string(),
        impact: impact.to_string(),
        rationale: detail,
        applicable_situations: vec![
            Situation::HomeLan,
            Situation::TailscaleRemote,
            Situation::HighLoadAi,
        ],
        strategy: Some(Strategy {
            id: "strat_ai_shared_cache_manual".to_string(),
            title: "Relocate venvs/node_modules/target caches to local SSD (~/.venvs/)".to_string(),
            rationale: "Manual relocation prevents breaking active project paths or open builds."
                .to_string(),
            tier: SafetyTier::ManualOnly,
            cmd: None,
            revert: None,
            requires_sudo: false,
            verify_domain: Domain::Storage,
            estimated_secs: 60,
        }),
    });
}

fn check_serial_readiness(snap: &Snapshot, situation: Situation, out: &mut Vec<Optimization>) {
    // Proactive dialout readiness when in FieldSerial mode (or no device connected yet).
    if !snap.serial.in_dialout
        && (situation == Situation::FieldSerial || !snap.serial.devices.is_empty())
    {
        out.push(Optimization {
            id: "opt_serial_dialout_readiness".to_string(),
            domain: Domain::Serial,
            title: "Add user to 'dialout' group for passwordless serial access".to_string(),
            impact: "Medium".to_string(),
            rationale: "Current user is not in the 'dialout' group; /dev/ttyUSB* and /dev/ttyACM* field devices (ESP32/FTDI/console cables) will fail with Permission Denied until added and re-logged in.".to_string(),
            applicable_situations: vec![Situation::FieldSerial],
            strategy: Some(Strategy {
                id: "strat_serial_dialout_manual".to_string(),
                title: "Run: sudo usermod -aG dialout $USER (then log out & back in)".to_string(),
                rationale: "Group membership changes require confirmation and a fresh login session."
                    .to_string(),
                tier: SafetyTier::ManualOnly,
                cmd: None,
                revert: None,
                requires_sudo: false,
                verify_domain: Domain::Serial,
                estimated_secs: 15,
            }),
        });
    }

    if situation == Situation::FieldSerial && snap.serial.modem_manager_active {
        out.push(Optimization {
            id: "opt_serial_modemmanager_advisory".to_string(),
            domain: Domain::Serial,
            title: "ModemManager is active during field serial work".to_string(),
            impact: "Low".to_string(),
            rationale: "ModemManager probes newly attached USB-CDC/ACM serial adapters with AT commands for several seconds. Consider udev ID_MM_DEVICE_IGNORE rules for bench boards.".to_string(),
            applicable_situations: vec![Situation::FieldSerial],
            strategy: Some(Strategy {
                id: "strat_serial_mm_manual".to_string(),
                title: "Add udev ID_MM_DEVICE_IGNORE rule or stop ModemManager during bench flashes"
                    .to_string(),
                rationale: "Preserves cellular WWAN functionality when not flashing microcontrollers."
                    .to_string(),
                tier: SafetyTier::ManualOnly,
                cmd: None,
                revert: None,
                requires_sudo: false,
                verify_domain: Domain::Serial,
                estimated_secs: 30,
            }),
        });
    }
}

fn check_cpu_governor_hint(snap: &Snapshot, situation: Situation, out: &mut Vec<Optimization>) {
    let Some(gov) = snap.hardware.cpu_governor.as_deref() else {
        return;
    };

    // Advisory ONLY — NEVER touch dell-fan-* units or RAPL powercap limits.
    if snap.hardware.on_ac_power == Some(true)
        && gov == "powersave"
        && !snap.hardware.thermal_throttling
        && snap.hardware.cpu_temp_c.unwrap_or(0.0) < 78.0
        && matches!(situation, Situation::HighLoadAi | Situation::HomeLan)
    {
        out.push(Optimization {
            id: "opt_cpu_governor_ac_hint".to_string(),
            domain: Domain::Hardware,
            title: "CPU governor is 'powersave' while on AC and thermally cool".to_string(),
            impact: "Low".to_string(),
            rationale: format!(
                "CPU is on AC power at {:.1}C using '{}' governor. For heavier interactive/AI bursts, 'schedutil' or 'performance' can reduce latency (Thermal/Power Lock units and RAPL remain untouched).",
                snap.hardware.cpu_temp_c.unwrap_or(0.0),
                gov
            ),
            applicable_situations: vec![Situation::HighLoadAi, Situation::HomeLan],
            strategy: Some(Strategy {
                id: "strat_cpu_governor_ac_manual".to_string(),
                title: "Inspect governor with: cpupower frequency-info (never alter dell-fan-* or RAPL)"
                    .to_string(),
                rationale: "Advisory hint only; power/thermal profiles remain user-controlled."
                    .to_string(),
                tier: SafetyTier::ManualOnly,
                cmd: None,
                revert: None,
                requires_sudo: false,
                verify_domain: Domain::Hardware,
                estimated_secs: 10,
            }),
        });
    } else if (snap.hardware.on_ac_power == Some(false) || situation == Situation::MobileBattery)
        && gov == "performance"
    {
        out.push(Optimization {
            id: "opt_cpu_governor_battery_hint".to_string(),
            domain: Domain::Hardware,
            title: "CPU governor is 'performance' while on battery".to_string(),
            impact: "Medium".to_string(),
            rationale: "Running the 'performance' governor unplugged increases idle clocks and battery drain on the i7-6600U. Consider 'powersave' or 'schedutil' (Thermal/Power Lock and RAPL remain untouched).".to_string(),
            applicable_situations: vec![Situation::MobileBattery, Situation::OfflineAirgapped],
            strategy: Some(Strategy {
                id: "strat_cpu_governor_bat_manual".to_string(),
                title: "Inspect/adjust CPU governor via cpupower (never alter dell-fan-* or RAPL)"
                    .to_string(),
                rationale: "Advisory hint only; avoids altering system power services automatically."
                    .to_string(),
                tier: SafetyTier::ManualOnly,
                cmd: None,
                revert: None,
                requires_sudo: false,
                verify_domain: Domain::Hardware,
                estimated_secs: 10,
            }),
        });
    }
}

fn check_offline_stack_readiness(
    snap: &Snapshot,
    situation: Situation,
    out: &mut Vec<Optimization>,
) {
    if situation == Situation::OfflineAirgapped
        && snap.offline.kiwix_installed
        && !snap.offline.kiwix_running
        && snap.offline.kiwix_zim_count > 0
    {
        out.push(Optimization {
            id: "opt_offline_start_kiwix".to_string(),
            domain: Domain::Offline,
            title: format!(
                "Start kiwix-serve ({} local ZIM archive(s) ready)",
                snap.offline.kiwix_zim_count
            ),
            impact: "Medium".to_string(),
            rationale: "Air-gapped/offline mode is active with local ZIM libraries present, but kiwix-serve is not running.".to_string(),
            applicable_situations: vec![Situation::OfflineAirgapped],
            strategy: Some(Strategy {
                id: "strat_kiwix_manual".to_string(),
                title: "Start local kiwix-serve against your ZIM directory".to_string(),
                rationale: "Port and ZIM library path depend on local launcher configuration."
                    .to_string(),
                tier: SafetyTier::ManualOnly,
                cmd: None,
                revert: None,
                requires_sudo: false,
                verify_domain: Domain::Offline,
                estimated_secs: 10,
            }),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InterfaceKind, MeshCandidate};

    #[test]
    fn emits_ironclad_optimizations_and_passes_safety_gate() {
        let mut snap = Snapshot::default();
        snap.net.iface = Some("wlp2s0".into());
        snap.net.iface_type = InterfaceKind::Wifi;
        snap.net.wifi_power_save = Some(true);
        snap.net.gateway_latency_ms = Some(32.5);
        snap.net.wifi_signal_dbm = Some(-74);
        snap.net.wifi_freq_mhz = Some(5180);
        snap.net.better_bssid = Some(MeshCandidate {
            bssid: "aa:bb:cc:dd:ee:01".into(),
            node_name: Some("Deco-Office".into()),
            signal_dbm: Some(-52),
            signal_pct: Some(85),
            freq_mhz: Some(5240),
        });
        snap.net.dns_servers = vec!["1.1.1.1".into()];

        snap.storage.journal_disk_mb = Some(1200);
        snap.storage.smb_mounted = true;
        snap.storage.smb_mount_path = "/home/user/AI-Shared".into();
        snap.storage.smb_heavy_caches_detected = vec!["proj/node_modules".into()];

        snap.system.mem_total_mb = 31000;
        snap.system.mem_avail_mb = 3000;
        snap.system.mem_used_pct = 90.0;

        snap.hardware.on_ac_power = Some(true);
        snap.hardware.cpu_temp_c = Some(58.0);
        snap.hardware.cpu_governor = Some("powersave".into());

        snap.offline.ollama_loaded_models = vec!["qwen2.5:7b".into()];
        snap.offline.ollama_mem_mb = Some(4800);

        snap.serial.in_dialout = false;

        let opts = recommend_optimizations(&snap, Situation::HomeLan);
        let ids: Vec<&str> = opts.iter().map(|o| o.id.as_str()).collect();
        assert!(ids.contains(&"opt_wifi_power_save_off"));
        assert!(ids.contains(&"opt_better_mesh_bssid"));
        assert!(ids.contains(&"opt_journal_vacuum"));
        assert!(ids.contains(&"opt_ollama_unload_idle"));
        assert!(ids.contains(&"opt_dns_secondary_spof"));
        assert!(ids.contains(&"opt_ai_shared_cache_hygiene"));
        assert!(ids.contains(&"opt_cpu_governor_ac_hint"));

        // Every strategy must pass safety validation and never touch thermal/power locks!
        for opt in &opts {
            if let Some(strat) = &opt.strategy {
                safety::validate_strategy(strat)
                    .unwrap_or_else(|e| panic!("strategy {} failed safety gate: {}", strat.id, e));
                if let Some(cmd) = strat.display_cmd() {
                    let lower = cmd.to_ascii_lowercase();
                    assert!(!lower.contains("dell-fan"));
                    assert!(!lower.contains("powercap"));
                    assert!(!lower.contains("rapl"));
                }
            }
        }
    }

    #[test]
    fn suppresses_dns_spof_when_magic_dns_or_offline() {
        let mut snap = Snapshot::default();
        snap.net.dns_servers = vec!["100.100.100.100".into()];
        snap.net.tailscale_magic_dns = true;

        let opts = recommend_optimizations(&snap, Situation::TailscaleRemote);
        assert!(!opts.iter().any(|o| o.id == "opt_dns_secondary_spof"));

        // Split-DNS tailscale0 (-DefaultRoute) with a single regular upstream still flags SPOF.
        snap.net.dns_servers = vec!["192.168.68.1".into()];
        snap.net.tailscale_magic_dns = true;
        let split_opts = recommend_optimizations(&snap, Situation::HomeLan);
        assert!(split_opts.iter().any(|o| o.id == "opt_dns_secondary_spof"));

        snap.net.tailscale_magic_dns = false;
        snap.net.dns_servers = vec!["1.1.1.1".into()];
        let offline_opts = recommend_optimizations(&snap, Situation::OfflineAirgapped);
        assert!(!offline_opts.iter().any(|o| o.id == "opt_dns_secondary_spof"));
    }

    #[test]
    fn battery_mode_suggests_power_saving_not_ac_tuning() {
        let mut snap = Snapshot::default();
        snap.net.iface = Some("wlp2s0".into());
        snap.net.iface_type = InterfaceKind::Wifi;
        snap.net.wifi_power_save = Some(false);
        snap.hardware.on_ac_power = Some(false);
        snap.hardware.cpu_governor = Some("performance".into());

        let opts = recommend_optimizations(&snap, Situation::MobileBattery);
        assert!(opts.iter().any(|o| o.id == "opt_wifi_power_save_on_battery"));
        assert!(opts.iter().any(|o| o.id == "opt_cpu_governor_battery_hint"));
        assert!(!opts.iter().any(|o| o.id == "opt_wifi_power_save_off"));
    }

    #[test]
    fn field_serial_situation_surfaces_dialout_and_modemmanager() {
        let mut snap = Snapshot::default();
        snap.serial.in_dialout = false;
        snap.serial.modem_manager_active = true;

        let opts = recommend_optimizations(&snap, Situation::FieldSerial);
        assert!(opts.iter().any(|o| o.id == "opt_serial_dialout_readiness"));
        assert!(opts.iter().any(|o| o.id == "opt_serial_modemmanager_advisory"));
    }
}
