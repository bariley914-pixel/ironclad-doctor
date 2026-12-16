//! Situational Context Classifier and Deterministic Multi-Signal Rule Engine
//! covering all 6 IRONCLAD-01 diagnostic domains:
//! `Net`, `Storage`, `System`, `Hardware`, `Serial`, and `Offline`.

use std::time::Instant;

use crate::engine::dag::{collapse_causal_dag, smb_targets_tailscale};
use crate::model::{
    DiagnosisReport, Domain, Finding, HardwareFacts, InterfaceKind, MountUsage, NetFacts,
    OfflineFacts, SafetyTier, SerialFacts, Severity, Situation, Snapshot, StorageFacts, Strategy,
    SystemFacts,
};
use crate::safety::{PROTECTED_THERMAL_UNITS, validate_strategy};

// ============================================================================
// Top-level Diagnosis Entry Points
// ============================================================================

/// Classify situation, evaluate all 6 domains, and collapse causal cascades into a `DiagnosisReport`.
pub fn diagnose(snap: &Snapshot, override_situation: Option<Situation>) -> DiagnosisReport {
    diagnose_domains(snap, override_situation, &Domain::ALL)
}

/// Classify situation, evaluate only the specified `domains`, and collapse causal cascades.
pub fn diagnose_domains(
    snap: &Snapshot,
    override_situation: Option<Situation>,
    domains: &[Domain],
) -> DiagnosisReport {
    let start = Instant::now();
    let (situation, situation_reasons) = classify_situation(snap, override_situation);
    let raw = evaluate_domains(snap, situation, domains);
    let (findings, suppressed_findings) = collapse_causal_dag(raw, snap);
    DiagnosisReport {
        situation,
        situation_reasons,
        findings,
        suppressed_findings,
        optimizations: Vec::new(),
        snapshot: snap.clone(),
        elapsed_ms: start.elapsed().as_millis() as u64,
    }
}

/// Evaluate deterministic rules across all 6 domains for a given `Situation`.
pub fn evaluate_rules(snap: &Snapshot, situation: Situation) -> Vec<Finding> {
    evaluate_domains(snap, situation, &Domain::ALL)
}

/// Evaluate deterministic rules for a single `Domain`.
pub fn evaluate_domain(snap: &Snapshot, situation: Situation, domain: Domain) -> Vec<Finding> {
    let mut out = Vec::new();
    match domain {
        Domain::Net => evaluate_net(snap, situation, &mut out),
        Domain::Storage => evaluate_storage(snap, situation, &mut out),
        Domain::System => evaluate_system(snap, situation, &mut out),
        Domain::Hardware => evaluate_hardware(snap, situation, &mut out),
        Domain::Serial => evaluate_serial(snap, situation, &mut out),
        Domain::Offline => evaluate_offline(snap, situation, &mut out),
    }
    out
}

/// Evaluate deterministic rules across a subset of domains.
pub fn evaluate_domains(
    snap: &Snapshot,
    situation: Situation,
    domains: &[Domain],
) -> Vec<Finding> {
    let mut out = Vec::new();
    for &dom in domains {
        match dom {
            Domain::Net => evaluate_net(snap, situation, &mut out),
            Domain::Storage => evaluate_storage(snap, situation, &mut out),
            Domain::System => evaluate_system(snap, situation, &mut out),
            Domain::Hardware => evaluate_hardware(snap, situation, &mut out),
            Domain::Serial => evaluate_serial(snap, situation, &mut out),
            Domain::Offline => evaluate_offline(snap, situation, &mut out),
        }
    }
    out
}

// ============================================================================
// 1. Situational Context Classifier
// ============================================================================

/// Infer the active operating `Situation` from live telemetry (or apply an explicit override).
pub fn classify_situation(
    snap: &Snapshot,
    override_situation: Option<Situation>,
) -> (Situation, Vec<String>) {
    if let Some(sit) = override_situation {
        return (
            sit,
            vec![format!("Explicit --situation {} override", sit.as_str())],
        );
    }

    let net = &snap.net;
    let hw = &snap.hardware;
    let sys = &snap.system;
    let ser = &snap.serial;
    let off = &snap.offline;

    // 1. Intentional Offline / Air-gapped mode:
    //    - NetworkManager explicitly asleep without Ethernet, OR
    //    - Wi-Fi intentionally disabled in NM (without accidental rfkill fault) + no Ethernet + offline stack active.
    let nm_asleep = net.nm_running && net.nm_state.eq_ignore_ascii_case("asleep") && !net.is_ethernet();
    let intentional_radio_off_stack = net.nm_running
        && !net.nm_wifi_enabled
        && !net.rfkill_soft_blocked
        && !net.rfkill_hard_blocked
        && !net.is_ethernet()
        && !net.internet_ok()
        && (off.ollama_running || off.kiwix_running);
    if nm_asleep || intentional_radio_off_stack {
        let mut reasons = Vec::new();
        if nm_asleep {
            reasons.push("NetworkManager state is asleep with no wired uplink".to_string());
        } else {
            reasons.push("Wi-Fi radio intentionally disabled with local offline stack active".to_string());
        }
        if off.ollama_running {
            reasons.push("Ollama local AI daemon active".to_string());
        }
        if off.kiwix_running {
            reasons.push("Kiwix offline reference server active".to_string());
        }
        return (Situation::OfflineAirgapped, reasons);
    }

    // 2. High-Load Local AI workload:
    let ai_proc_hot = sys.top_procs.iter().any(|p| {
        let c = p.comm.to_ascii_lowercase();
        (c.contains("ollama") || c.contains("llama") || c.contains("whisper") || c.contains("vllm"))
            && (p.cpu_pct >= 50.0 || p.mem_pct >= 20.0)
    });
    // An idle Ollama daemon plus load from *other* programs is not an AI workload: only a
    // loaded model or an AI process that is itself busy counts.
    if !off.ollama_loaded_models.is_empty() || ai_proc_hot {
        let mut reasons = Vec::new();
        if !off.ollama_loaded_models.is_empty() {
            reasons.push(format!(
                "Ollama loaded models: {}",
                off.ollama_loaded_models.join(", ")
            ));
        }
        if ai_proc_hot {
            reasons.push("Local AI inference process actively consuming CPU/RAM".to_string());
        }
        return (Situation::HighLoadAi, reasons);
    }

    // 3. Field Serial / Hardware Bench:
    if !ser.devices.is_empty() || !ser.usb_serial_errors.is_empty() {
        let mut reasons = Vec::new();
        if !ser.devices.is_empty() {
            let paths: Vec<&str> = ser.devices.iter().map(|d| d.path.as_str()).collect();
            reasons.push(format!("USB/serial devices attached: {}", paths.join(", ")));
        }
        if !ser.usb_serial_errors.is_empty() {
            reasons.push(format!(
                "{} USB serial kernel event(s) detected",
                ser.usb_serial_errors.len()
            ));
        }
        return (Situation::FieldSerial, reasons);
    }

    // 4. Tailscale Remote:
    //    Active Tailscale exit node, WAN routing via tailscale0, or mobile away from Deco home mesh with Tailscale up.
    let wan_via_tailscale = net
        .route_to_wan_dev
        .as_deref()
        .is_some_and(|d| d.starts_with("tailscale"));
    let away_with_tailscale = net.tailscale_connected
        && net.mesh_node_name.is_none()
        && hw.on_ac_power == Some(false)
        && !net.is_ethernet();
    if net.tailscale_exit_node.is_some() || wan_via_tailscale || away_with_tailscale {
        let mut reasons = Vec::new();
        if let Some(node) = &net.tailscale_exit_node {
            reasons.push(format!("Tailscale exit node active ({node})"));
        }
        if wan_via_tailscale {
            reasons.push("WAN traffic routed via tailscale0".to_string());
        }
        if away_with_tailscale {
            reasons.push("Tailscale connected on battery away from home Deco mesh".to_string());
        }
        return (Situation::TailscaleRemote, reasons);
    }

    // 5. Mobile on Battery:
    let discharging = hw
        .battery_status
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("discharging"));
    if hw.on_ac_power == Some(false) || discharging {
        let mut reasons = vec!["Running on battery power".to_string()];
        if let Some(pct) = hw.battery_pct {
            reasons.push(format!("Battery charge: {pct}%"));
        }
        return (Situation::MobileBattery, reasons);
    }

    // 6. Default: Home LAN
    let mut reasons = Vec::new();
    if hw.on_ac_power == Some(true) {
        reasons.push("Connected to AC power".to_string());
    }
    if let Some(node) = &net.mesh_node_name {
        reasons.push(format!("Associated with Deco mesh node '{node}'"));
    } else if net.is_ethernet() {
        reasons.push("Wired Ethernet uplink active".to_string());
    } else if let Some(ssid) = &net.ssid {
        reasons.push(format!("Connected to Wi-Fi '{ssid}'"));
    }
    if reasons.is_empty() {
        reasons.push("Default Home LAN operating profile".to_string());
    }
    (Situation::HomeLan, reasons)
}

// ============================================================================
// Strategy Builder & Hard Safety Gate
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn strat(
    id: impl Into<String>,
    title: impl Into<String>,
    rationale: impl Into<String>,
    tier: SafetyTier,
    cmd: Option<Vec<String>>,
    revert: Option<String>,
    requires_sudo: bool,
    verify_domain: Domain,
    estimated_secs: u16,
) -> Option<Strategy> {
    let s = Strategy {
        id: id.into(),
        title: title.into(),
        rationale: rationale.into(),
        tier,
        cmd,
        revert,
        requires_sudo,
        verify_domain,
        estimated_secs,
    };
    if validate_strategy(&s).is_ok() {
        Some(s)
    } else {
        None
    }
}

fn manual_strat(
    id: impl Into<String>,
    title: impl Into<String>,
    rationale: impl Into<String>,
    verify_domain: Domain,
) -> Option<Strategy> {
    strat(
        id,
        title,
        rationale,
        SafetyTier::ManualOnly,
        None,
        None,
        false,
        verify_domain,
        0,
    )
}

fn argv(items: &[&str]) -> Option<Vec<String>> {
    Some(items.iter().map(|s| (*s).to_string()).collect())
}

fn push_strat(list: &mut Vec<Strategy>, maybe: Option<Strategy>) {
    if let Some(s) = maybe {
        list.push(s);
    }
}

fn shell_quote(s: &str) -> String {
    if s.is_empty()
        || s.chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\' | '$' | '&' | '|' | ';'))
    {
        format!("'{}'", s.replace('\'', "'\\''"))
    } else {
        s.to_string()
    }
}

fn current_username() -> String {
    let raw = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect();
    if clean.is_empty() {
        "user".to_string()
    } else {
        clean
    }
}

// ============================================================================
// 2. Network Domain Rules (22 deterministic rules)
// ============================================================================

fn is_public_or_stub_dns(server: &str) -> bool {
    matches!(
        server.trim(),
        "127.0.0.53"
            | "127.0.0.1"
            | "::1"
            | "1.1.1.1"
            | "1.0.0.1"
            | "8.8.8.8"
            | "8.8.4.4"
            | "9.9.9.9"
            | "149.112.112.112"
            | "2606:4700:4700::1111"
            | "2001:4860:4860::8888"
    )
}

fn is_vpn_device(dev: &str) -> bool {
    let d = dev.to_ascii_lowercase();
    d.starts_with("tailscale")
        || d.starts_with("tun")
        || d.starts_with("tap")
        || d.starts_with("wg")
        || d.starts_with("ppp")
        || d.starts_with("nordlynx")
        || d.starts_with("mullvad")
}

fn is_main_mesh_node(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("main") || lower.contains("primary") || lower.contains("gateway")
}

fn is_valid_ipv4(net: &NetFacts) -> bool {
    match &net.ipv4_addr {
        Some(ip) => !ip.is_empty() && !net.is_link_local && !ip.starts_with("169.254."),
        None => false,
    }
}

fn evaluate_net(snap: &Snapshot, situation: Situation, out: &mut Vec<Finding>) {
    let net = &snap.net;
    // Skip completely unprobed default struct (e.g. when `--domain storage` skipped net probes).
    if *net == NetFacts::default() {
        return;
    }

    let offline_mode = situation == Situation::OfflineAirgapped;
    let is_eth = net.is_ethernet();
    let is_wifi = net.is_wifi()
        || (!is_eth
            && net.iface.is_none()
            && net.all_interfaces.iter().any(|i| i.kind == InterfaceKind::Wifi));
    let has_usable_iface = net.iface.is_some()
        || net
            .all_interfaces
            .iter()
            .any(|i| i.kind != InterfaceKind::Loopback);
    let iface_name = net
        .iface
        .as_deref()
        .unwrap_or(if is_eth { "eth0" } else { "wlp2s0" });
    let active_profile = net.active_connection.as_deref();
    let has_valid_ipv4 = is_valid_ipv4(net);
    let has_default_route = net.default_gateway.is_some();
    let internet_ok = net.internet_ok();
    let gateway_arp_failed = net.gateway_arp_state.as_deref().is_some_and(|s| {
        matches!(
            s.to_ascii_uppercase().as_str(),
            "FAILED" | "INCOMPLETE" | "NONE"
        )
    });
    let gateway_arp_resolved = net.gateway_arp_state.as_deref().is_some_and(|s| {
        matches!(
            s.to_ascii_uppercase().as_str(),
            "REACHABLE" | "STALE" | "DELAY" | "PROBE" | "PERMANENT"
        )
    });
    let is_magic_dns = net.dns_servers.iter().any(|s| s == "100.100.100.100")
        || (net.tailscale_magic_dns && net.dns_servers.is_empty());

    // 1. no_interface: only when interface discovery ran and found no non-loopback NIC
    //    (guard against partial synthetic snapshots that only populate WAN/DNS fields).
    let only_higher_layer_fields = net.rfkill_soft_blocked
        || net.rfkill_hard_blocked
        || net.ipv4_addr.is_some()
        || net.default_gateway.is_some()
        || net.wan_icmp_ok.is_some()
        || net.wan_https_ok.is_some()
        || net.dns_direct_ok.is_some()
        || net.dns_stub_ok.is_some()
        || net.captive_portal_suspected
        || net.tailscale_magic_dns
        || net.ipv6_present;
    if !has_usable_iface && !only_higher_layer_fields {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "net_udev_trigger",
                "Trigger udev network subsystem rediscovery",
                "Prompts the kernel/udev to re-enumerate PCI/USB network adapters.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "udevadm", "trigger", "--subsystem-match=net"]),
                None,
                true,
                Domain::Net,
                3,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "net_check_hardware",
                "Check NIC hardware, BIOS wireless setting, and kernel driver (`lspci -k`)",
                "No non-loopback Ethernet or Wi-Fi device was reported by `ip -br addr`.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "no_interface".into(),
            domain: Domain::Net,
            severity: if offline_mode {
                Severity::Info
            } else {
                Severity::Critical
            },
            title: "No usable network interface detected".into(),
            culprit: "Missing NIC / kernel driver".into(),
            evidence: vec![format!(
                "all_interfaces count={} (non-loopback=0)",
                net.all_interfaces.len()
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 2. rfkill_hard
    if net.rfkill_hard_blocked && !is_eth {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "rfkill_hard_switch",
                "Toggle physical Wi-Fi radio switch on chassis or BIOS Wireless Switch",
                "Hardware RFKILL cannot be overridden in software.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "rfkill_hard".into(),
            domain: Domain::Net,
            severity: if offline_mode {
                Severity::Info
            } else {
                Severity::Critical
            },
            title: if offline_mode {
                "Wi-Fi hardware kill switch is OFF (air-gapped mode)".into()
            } else {
                "Wi-Fi blocked by hardware RFKILL switch".into()
            },
            culprit: "Physical chassis RFKILL switch / BIOS".into(),
            evidence: vec!["rfkill reports hard-blocked wireless radio".into()],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 3. rfkill_soft
    if net.rfkill_soft_blocked && !is_eth {
        let mut strategies = Vec::new();
        if offline_mode {
            push_strat(
                &mut strategies,
                manual_strat(
                    "rfkill_soft_offline_info",
                    "Wi-Fi radio is soft-blocked (suppressed in Offline/Air-Gapped mode)",
                    "Run `nmcli radio wifi on` when ready to leave air-gapped mode.",
                    Domain::Net,
                ),
            );
        } else {
            push_strat(
                &mut strategies,
                strat(
                    "nmcli_wifi_on",
                    "Enable Wi-Fi radio via NetworkManager",
                    "Clears software RFKILL cleanly via NetworkManager without sudo.",
                    SafetyTier::AutoSafe,
                    argv(&["nmcli", "radio", "wifi", "on"]),
                    None,
                    false,
                    Domain::Net,
                    3,
                ),
            );
            push_strat(
                &mut strategies,
                strat(
                    "rfkill_unblock_wifi",
                    "Unblock Wi-Fi via `rfkill unblock wifi`",
                    "Direct fallback if NetworkManager radio toggle did not clear soft-block.",
                    SafetyTier::ConfirmLocal,
                    argv(&["rfkill", "unblock", "wifi"]),
                    None,
                    false,
                    Domain::Net,
                    2,
                ),
            );
        }
        out.push(Finding {
            id: "rfkill_soft".into(),
            domain: Domain::Net,
            severity: if offline_mode {
                Severity::Info
            } else {
                Severity::Error
            },
            title: if offline_mode {
                "Wi-Fi radio soft-blocked (expected in Offline/Air-Gapped mode)".into()
            } else {
                "Wi-Fi radio is soft-blocked (RFKILL)".into()
            },
            culprit: "Software RFKILL / Airplane mode".into(),
            evidence: vec!["rfkill reports soft-blocked wireless radio".into()],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 4. nm_down: only fire when NM probe actually populated `nm_state` and reported not running.
    if !net.nm_running && !net.nm_state.is_empty() {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "restart_nm",
                "Restart NetworkManager daemon",
                "Restores interface management, Wi-Fi association, and DHCP handling.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "systemctl", "restart", "NetworkManager"]),
                None,
                true,
                Domain::Net,
                5,
            ),
        );
        out.push(Finding {
            id: "nm_down".into(),
            domain: Domain::Net,
            severity: if offline_mode || (internet_ok && has_valid_ipv4) {
                Severity::Warning
            } else {
                Severity::Critical
            },
            title: "NetworkManager service is not running".into(),
            culprit: "NetworkManager daemon".into(),
            evidence: vec![format!("nm_running=false, nm_state='{}'", net.nm_state)],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // In OfflineAirgapped mode, suppress internet-outage noise beyond radio/NIC state!
    if offline_mode {
        return;
    }

    // 5. not_associated (Wi-Fi unassociated OR Ethernet no carrier)
    let wifi_not_associated = is_wifi
        && has_usable_iface
        && !net.rfkill_hard_blocked
        && !net.rfkill_soft_blocked
        && net.ssid.is_none()
        && net.bssid.is_none()
        && !has_valid_ipv4
        && !has_default_route
        && (net.nm_state.eq_ignore_ascii_case("disconnected")
            || net.iface_operstate.as_deref().is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "down" | "dormant" | "no-carrier"
                )
            })
            || (net.nm_running && net.active_connection.is_none()));

    let eth_no_carrier = is_eth
        && has_usable_iface
        && !has_valid_ipv4
        && !has_default_route
        && (net.iface_operstate.as_deref().is_some_and(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "down" | "lowerlayerdown" | "no-carrier"
            )
        }) || net.nm_state.eq_ignore_ascii_case("disconnected"));

    if wifi_not_associated || eth_no_carrier {
        let mut strategies = Vec::new();
        if is_eth {
            if let Some(profile) = active_profile {
                push_strat(
                    &mut strategies,
                    strat(
                        "eth_conn_up",
                        format!("Bring up Ethernet profile '{profile}'"),
                        "Re-activates the configured NetworkManager wired connection profile.",
                        SafetyTier::ConfirmLocal,
                        argv(&["nmcli", "connection", "up", profile]),
                        None,
                        false,
                        Domain::Net,
                        5,
                    ),
                );
            }
            push_strat(
                &mut strategies,
                manual_strat(
                    "eth_check_cable",
                    "Inspect Ethernet cable, RJ45 latch, and switch/router port LED",
                    "Wired Ethernet link reports no carrier or disconnected state.",
                    Domain::Net,
                ),
            );
            out.push(Finding {
                id: "not_associated".into(),
                domain: Domain::Net,
                severity: Severity::Error,
                title: format!("Ethernet interface '{iface_name}' has no carrier / disconnected"),
                culprit: "Wired Ethernet physical link".into(),
                evidence: vec![format!(
                    "iface={iface_name} (ethernet), operstate={:?}, nm_state='{}'",
                    net.iface_operstate, net.nm_state
                )],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        } else {
            push_strat(
                &mut strategies,
                strat(
                    "wifi_rescan",
                    "Rescan visible Wi-Fi access points",
                    "Refreshes AP/Deco mesh visibility without disturbing existing state.",
                    SafetyTier::AutoSafe,
                    argv(&["nmcli", "device", "wifi", "rescan"]),
                    None,
                    false,
                    Domain::Net,
                    3,
                ),
            );
            if let Some(profile) = active_profile {
                push_strat(
                    &mut strategies,
                    strat(
                        "wifi_conn_up",
                        format!("Connect NetworkManager profile '{profile}'"),
                        "Uses the exact NM connection profile name to re-associate.",
                        SafetyTier::ConfirmLocal,
                        argv(&["nmcli", "connection", "up", profile]),
                        None,
                        false,
                        Domain::Net,
                        6,
                    ),
                );
            } else {
                push_strat(
                    &mut strategies,
                    strat(
                        "wifi_dev_connect",
                        format!("Auto-connect Wi-Fi device '{iface_name}'"),
                        "Prompts NetworkManager to connect to the highest-priority known SSID.",
                        SafetyTier::ConfirmLocal,
                        argv(&["nmcli", "device", "connect", iface_name]),
                        None,
                        false,
                        Domain::Net,
                        6,
                    ),
                );
            }
            out.push(Finding {
                id: "not_associated".into(),
                domain: Domain::Net,
                severity: Severity::Error,
                title: format!("Wi-Fi interface '{iface_name}' is not associated with any AP"),
                culprit: "Wi-Fi association / link state".into(),
                evidence: vec![format!(
                    "iface={iface_name} (wifi), ssid=None, operstate={:?}, nm_state='{}'",
                    net.iface_operstate, net.nm_state
                )],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    }

    // 6. no_dhcp (APIPA 169.254.x.x or associated/UP link with no IPv4)
    let link_up_for_dhcp = net.ssid.is_some()
        || net.active_connection.is_some()
        || (is_eth
            && net
                .iface_operstate
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("up")));
    let apipa = net.is_link_local
        || net
            .ipv4_addr
            .as_deref()
            .is_some_and(|ip| ip.starts_with("169.254."));
    if has_usable_iface
        && !net.rfkill_hard_blocked
        && !net.rfkill_soft_blocked
        && (apipa || (link_up_for_dhcp && net.ipv4_addr.is_none() && !internet_ok))
    {
        let mut strategies = Vec::new();
        if let Some(profile) = active_profile {
            push_strat(
                &mut strategies,
                strat(
                    "dhcp_conn_up",
                    format!("Renew DHCP lease via profile '{profile}'"),
                    "Re-activating the NM profile triggers a clean DHCP DISCOVER/REQUEST.",
                    SafetyTier::ConfirmLocal,
                    argv(&["nmcli", "connection", "up", profile]),
                    None,
                    false,
                    Domain::Net,
                    5,
                ),
            );
        }
        push_strat(
            &mut strategies,
            strat(
                "dhcp_reapply",
                format!("Reapply NetworkManager config on '{iface_name}'"),
                "Forces NetworkManager to renew IPv4 DHCP without full daemon restart.",
                SafetyTier::ConfirmLocal,
                argv(&["nmcli", "device", "reapply", iface_name]),
                None,
                false,
                Domain::Net,
                4,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "dhcp_router_check",
                if is_eth {
                    "Verify router/switch DHCP server and Ethernet VLAN/port assignment"
                } else {
                    "Verify Deco router DHCP server pool has free leases"
                },
                "Link is associated at Layer 2 but did not obtain a valid IPv4 DHCP lease.",
                Domain::Net,
            ),
        );

        let mut evidence = vec![format!(
            "iface={iface_name} ({}), ipv4={:?}, is_link_local={}",
            net.iface_type.as_str(),
            net.ipv4_addr,
            net.is_link_local
        )];
        if let Some(profile) = active_profile {
            evidence.push(format!("active_connection='{profile}'"));
        }

        out.push(Finding {
            id: "no_dhcp".into(),
            domain: Domain::Net,
            severity: Severity::Error,
            title: if apipa {
                format!(
                    "Link-local APIPA address ({}) on {} — DHCP failed",
                    net.ipv4_addr.as_deref().unwrap_or("169.254.x.x"),
                    iface_name
                )
            } else {
                format!("No IPv4 DHCP lease obtained on '{iface_name}'")
            },
            culprit: if is_eth {
                "Ethernet DHCP lease / router DHCP server".into()
            } else {
                "Wi-Fi DHCP lease / router DHCP server".into()
            },
            evidence,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 7. no_route (valid IPv4, NO default gateway — NEVER blame modem/router!)
    if has_valid_ipv4 && !has_default_route && !internet_ok {
        let mut strategies = Vec::new();
        if let Some(profile) = active_profile {
            push_strat(
                &mut strategies,
                strat(
                    "route_conn_up",
                    format!("Re-apply profile '{profile}' to restore default route"),
                    "Re-runs NetworkManager IPv4 route installation from DHCP lease.",
                    SafetyTier::ConfirmLocal,
                    argv(&["nmcli", "connection", "up", profile]),
                    None,
                    false,
                    Domain::Net,
                    4,
                ),
            );
        }
        push_strat(
            &mut strategies,
            strat(
                "route_reapply",
                format!("Reapply NetworkManager routes on '{iface_name}'"),
                "Refreshes kernel routing table for the active interface.",
                SafetyTier::ConfirmLocal,
                argv(&["nmcli", "device", "reapply", iface_name]),
                None,
                false,
                Domain::Net,
                3,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "route_check_never_default",
                "Verify `ipv4.never-default` is not enabled on the NM profile",
                "Laptop has a local IPv4 address but no default route; modem/ISP is NOT the culprit.",
                Domain::Net,
            ),
        );

        out.push(Finding {
            id: "no_route".into(),
            domain: Domain::Net,
            severity: Severity::Error,
            title: format!("No default IPv4 route installed on '{iface_name}'"),
            culprit: "Local laptop routing table (not router/modem)".into(),
            evidence: vec![format!(
                "ipv4={}, default_gateway=None",
                net.ipv4_addr.as_deref().unwrap_or("?")
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 8. vpn_hijack (Tailscale exit node or OpenVPN/WireGuard capturing WAN route while broken)
    let wan_route_hijacked = net.route_to_wan_dev.as_deref().is_some_and(|rdev| {
        is_vpn_device(rdev) && net.default_route_iface.as_deref() != Some(rdev)
    });
    let exit_node_broken = net.tailscale_exit_node.is_some()
        && (!internet_ok || net.wan_https_ok == Some(false) || net.dns_direct_ok == Some(false));
    let vpn_broken = (wan_route_hijacked || (net.vpn_active && net.route_to_wan_dev.as_deref().is_some_and(is_vpn_device)))
        && (!internet_ok || net.wan_https_ok == Some(false) || net.dns_stub_ok == Some(false));
    if exit_node_broken || vpn_broken {
        let mut strategies = Vec::new();
        if let Some(exit_node) = &net.tailscale_exit_node {
            push_strat(
                &mut strategies,
                strat(
                    "disable_tailscale_exit_node",
                    "Disable Tailscale exit node routing",
                    "Restores direct LAN/ISP WAN egress while keeping Tailscale mesh up.",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "tailscale", "set", "--exit-node="]),
                    Some(format!(
                        "sudo tailscale set --exit-node={}",
                        shell_quote(exit_node)
                    )),
                    true,
                    Domain::Net,
                    4,
                ),
            );
        } else if let Some(vpn_name) = &net.vpn_name {
            push_strat(
                &mut strategies,
                strat(
                    "vpn_conn_down",
                    format!("Disconnect VPN profile '{vpn_name}' (revertable)"),
                    "Tests whether the VPN tunnel is blackholing WAN/DNS traffic.",
                    SafetyTier::ConfirmRevertable,
                    argv(&["nmcli", "connection", "down", vpn_name]),
                    Some(format!("nmcli connection up {}", shell_quote(vpn_name))),
                    false,
                    Domain::Net,
                    4,
                ),
            );
        }
        push_strat(
            &mut strategies,
            manual_strat(
                "vpn_inspect_routes",
                "Inspect `ip route get 1.1.1.1` and VPN tunnel status",
                "WAN packets are being steered into a VPN/exit-node tunnel that is not forwarding.",
                Domain::Net,
            ),
        );

        let mut evidence = Vec::new();
        if let Some(rdev) = &net.route_to_wan_dev {
            evidence.push(format!("route_to_wan_dev='{rdev}' (via {:?})", net.route_to_wan_via));
        }
        if let Some(exit) = &net.tailscale_exit_node {
            evidence.push(format!("tailscale_exit_node='{exit}'"));
        }
        if let Some(vname) = &net.vpn_name {
            evidence.push(format!("vpn_name='{vname}'"));
        }

        out.push(Finding {
            id: "vpn_hijack".into(),
            domain: Domain::Net,
            severity: Severity::Error,
            title: "VPN / Tailscale exit node is hijacking WAN route".into(),
            culprit: if net.tailscale_exit_node.is_some() {
                "Tailscale exit node".into()
            } else {
                "VPN tunnel route hijack".into()
            },
            evidence,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 9. satellite_backhaul (Deco mesh satellite with strong local RSSI but broken/degraded backhaul to gateway)
    let is_deco_satellite = is_wifi
        && net
            .mesh_node_name
            .as_deref()
            .is_some_and(|n| !n.is_empty() && !is_main_mesh_node(n));
    let good_local_signal = net.wifi_signal_dbm.is_some_and(|s| s >= -72);
    let backhaul_degraded = net.gateway_ping_ok == Some(false)
        || net.gateway_loss_pct.is_some_and(|l| l >= 20.0)
        || net.gateway_latency_ms.is_some_and(|ms| ms >= 120.0);
    let satellite_backhaul_fired = is_deco_satellite && good_local_signal && backhaul_degraded;

    if satellite_backhaul_fired {
        let node = net.mesh_node_name.as_deref().unwrap_or("satellite");
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "mesh_rescan",
                "Rescan Deco mesh BSSIDs",
                "Updates visible AP candidates before attempting a roam.",
                SafetyTier::AutoSafe,
                argv(&["nmcli", "device", "wifi", "rescan"]),
                None,
                false,
                Domain::Net,
                3,
            ),
        );
        if let Some(profile) = active_profile {
            push_strat(
                &mut strategies,
                strat(
                    "mesh_reconnect_profile",
                    format!("Re-associate profile '{profile}' to refresh mesh node"),
                    "Prompts Wi-Fi roam away from a degraded Deco satellite backhaul.",
                    SafetyTier::ConfirmLocal,
                    argv(&["nmcli", "connection", "up", profile]),
                    None,
                    false,
                    Domain::Net,
                    5,
                ),
            );
        }
        push_strat(
            &mut strategies,
            strat(
                "satellite_arp_flush",
                format!("Flush ARP neighbor cache on '{iface_name}'"),
                "Clears stale L2 gateway neighbor entry before rebooting any mesh node.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "ip", "neigh", "flush", "dev", iface_name]),
                None,
                true,
                Domain::Net,
                2,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "satellite_backhaul_manual",
                format!("Check Deco satellite '{node}' backhaul link before power-cycling"),
                "Strong local Wi-Fi signal to the satellite paired with gateway loss indicates satellite-to-main backhaul degradation.",
                Domain::Net,
            ),
        );

        let mut evidence = vec![format!(
            "mesh_node='{node}', wifi_signal_dbm={:?}, gateway_ping_ok={:?}",
            net.wifi_signal_dbm, net.gateway_ping_ok
        )];
        if let Some(loss) = net.gateway_loss_pct {
            evidence.push(format!("gateway_loss_pct={loss:.1}%"));
        }
        if let Some(ms) = net.gateway_latency_ms {
            evidence.push(format!("gateway_latency_ms={ms:.1}ms"));
        }
        if let Some(better) = &net.better_bssid {
            evidence.push(format!(
                "better_bssid={} ({:?}, {:?} dBm)",
                better.bssid, better.node_name, better.signal_dbm
            ));
        }

        out.push(Finding {
            id: "satellite_backhaul".into(),
            domain: Domain::Net,
            severity: if net.gateway_ping_ok == Some(false) {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: format!("Deco mesh satellite '{node}' backhaul is degraded"),
            culprit: format!("Deco mesh satellite '{node}' backhaul"),
            evidence,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 10 & 11. gateway_dead vs router_hung (ARP flush BEFORE router power-cycle!)
    if has_default_route && net.gateway_ping_ok == Some(false) && !internet_ok && !satellite_backhaul_fired {
        let gw = net.default_gateway.as_deref().unwrap_or("gateway");
        let mut strategies = Vec::new();
        // Always offer non-disruptive local reconnect + ARP flush BEFORE manual router power-cycle!
        if let Some(profile) = active_profile {
            push_strat(
                &mut strategies,
                strat(
                    "gw_reconnect_profile",
                    format!("Re-activate NM profile '{profile}' to refresh link & ARP"),
                    "Resets local interface association and refreshes gateway neighbor state.",
                    SafetyTier::ConfirmLocal,
                    argv(&["nmcli", "connection", "up", profile]),
                    None,
                    false,
                    Domain::Net,
                    5,
                ),
            );
        }
        push_strat(
            &mut strategies,
            strat(
                "gw_arp_flush",
                format!("Flush stale ARP neighbor table on '{iface_name}'"),
                "Always flush stale ARP entries before suspecting or power-cycling the router.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "ip", "neigh", "flush", "dev", iface_name]),
                None,
                true,
                Domain::Net,
                2,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "gw_power_cycle_last",
                format!("Power-cycle gateway/router ({gw}) ONLY if ARP flush & reconnect fail"),
                "Physical reboot is the last resort after clearing local ARP and link state.",
                Domain::Net,
            ),
        );

        let evidence = vec![
            format!("default_gateway={gw}, gateway_ping_ok=false"),
            format!(
                "gateway_arp_state={:?}, gateway_mac={:?}",
                net.gateway_arp_state, net.gateway_mac
            ),
        ];

        if gateway_arp_resolved {
            out.push(Finding {
                id: "router_hung".into(),
                domain: Domain::Net,
                severity: Severity::Critical,
                title: format!("Router/gateway ({gw}) resolves ARP but drops traffic"),
                culprit: format!("Local router / gateway ({gw}) hung"),
                evidence,
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        } else if gateway_arp_failed || net.gateway_arp_state.is_none() {
            out.push(Finding {
                id: "gateway_dead".into(),
                domain: Domain::Net,
                severity: Severity::Critical,
                title: format!("Default gateway ({gw}) is unreachable (no ARP / no ICMP)"),
                culprit: format!("Local LAN gateway ({gw}) unreachable"),
                evidence,
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    }

    // 12. bad_signal (Wi-Fi ONLY — never on Ethernet!)
    if is_wifi {
        let weak_dbm = net.wifi_signal_dbm.is_some_and(|dbm| dbm <= -78);
        let weak_pct = net.wifi_signal_dbm.is_none() && net.wifi_signal_pct.is_some_and(|p| p <= 30);
        if weak_dbm || weak_pct {
            let severe = net.wifi_signal_dbm.is_some_and(|dbm| dbm <= -84)
                || net.wifi_signal_pct.is_some_and(|p| p <= 15);
            let mut strategies = Vec::new();
            push_strat(
                &mut strategies,
                strat(
                    "signal_rescan",
                    "Rescan Wi-Fi to discover stronger Deco mesh BSSIDs",
                    "Checks for a closer same-band Deco node with stronger signal.",
                    SafetyTier::AutoSafe,
                    argv(&["nmcli", "device", "wifi", "rescan"]),
                    None,
                    false,
                    Domain::Net,
                    3,
                ),
            );
            if let (Some(better), Some(profile)) = (&net.better_bssid, active_profile) {
                push_strat(
                    &mut strategies,
                    strat(
                        "signal_reassociate",
                        format!(
                            "Re-associate '{profile}' to roam toward stronger AP {}",
                            better.node_name.as_deref().unwrap_or(&better.bssid)
                        ),
                        "Forces roaming away from a sticky weak access point.",
                        SafetyTier::ConfirmLocal,
                        argv(&["nmcli", "connection", "up", profile]),
                        None,
                        false,
                        Domain::Net,
                        5,
                    ),
                );
            }
            push_strat(
                &mut strategies,
                manual_strat(
                    "signal_reposition",
                    "Move closer to a Deco mesh node or plug into wired Ethernet",
                    "Weak Wi-Fi RSSI causes retransmissions, high jitter, and stalls.",
                    Domain::Net,
                ),
            );

            let mut evidence = vec![format!(
                "wifi_signal_dbm={:?}, wifi_signal_pct={:?}, bssid={:?}, mesh_node={:?}",
                net.wifi_signal_dbm, net.wifi_signal_pct, net.bssid, net.mesh_node_name
            )];
            if let Some(better) = &net.better_bssid {
                evidence.push(format!(
                    "stronger candidate: {} ({:?}, {:?} dBm)",
                    better.bssid, better.node_name, better.signal_dbm
                ));
            }

            out.push(Finding {
                id: "bad_signal".into(),
                domain: Domain::Net,
                severity: if severe {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                title: match net.wifi_signal_dbm {
                    Some(dbm) => format!("Weak Wi-Fi signal ({dbm} dBm)"),
                    None => format!(
                        "Weak Wi-Fi signal ({}%)",
                        net.wifi_signal_pct.unwrap_or(0)
                    ),
                },
                culprit: "Wi-Fi RF signal strength / sticky mesh AP".into(),
                evidence,
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    }

    // 13. wan_down (STRICT MULTI-SIGNAL! Never fire if HTTPS or direct DNS works, or if no default route!)
    let failed_wan_signals = [net.wan_icmp_ok, net.wan_https_ok, net.dns_direct_ok]
        .iter()
        .filter(|&&sig| sig == Some(false))
        .count();
    if has_default_route
        && net.gateway_ping_ok != Some(false)
        && !internet_ok
        && failed_wan_signals >= 2
    {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "wan_check_modem",
                "Inspect cable/fiber modem WAN status LED and ISP outage status",
                "Local LAN gateway is reachable, but multiple independent WAN probes (ICMP/HTTPS/direct DNS) all failed.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "wan_down".into(),
            domain: Domain::Net,
            severity: Severity::Critical,
            title: "Upstream WAN / Internet connectivity is down".into(),
            culprit: "ISP / Modem WAN link (local gateway reachable)".into(),
            evidence: vec![format!(
                "gateway_ping_ok={:?}, wan_icmp_ok={:?}, wan_https_ok={:?}, dns_direct_ok={:?}",
                net.gateway_ping_ok, net.wan_icmp_ok, net.wan_https_ok, net.dns_direct_ok
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 14. icmp_filtered (Info advisory ONLY — NEVER treat filtered ICMP as WAN down!)
    if net.wan_icmp_ok == Some(false)
        && (net.wan_https_ok == Some(true) || net.dns_direct_ok == Some(true))
    {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "icmp_filtered_info",
                "No action required — internet traffic works via HTTPS/DNS",
                "Upstream firewall, ISP, or sandbox blocks ICMP echo while TCP/443 or UDP/53 succeeds.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "icmp_filtered".into(),
            domain: Domain::Net,
            severity: Severity::Info,
            title: "WAN ICMP echo is filtered (HTTPS/DNS connectivity is healthy)".into(),
            culprit: "Upstream ICMP filter / firewall policy".into(),
            evidence: vec![format!(
                "wan_icmp_ok=false, wan_https_ok={:?}, dns_direct_ok={:?}",
                net.wan_https_ok, net.dns_direct_ok
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 15. captive_portal
    if net.captive_portal_suspected || net.nm_connectivity.eq_ignore_ascii_case("portal") {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "captive_portal_login",
                "Open a web browser manually to complete captive portal sign-in",
                "NetworkManager or HTTP probe detected captive portal interception.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "captive_portal".into(),
            domain: Domain::Net,
            severity: Severity::Warning,
            title: "Captive portal sign-in required".into(),
            culprit: "Upstream Wi-Fi captive portal".into(),
            evidence: vec![format!(
                "nm_connectivity='{}', captive_portal_suspected={}",
                net.nm_connectivity, net.captive_portal_suspected
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 16. tailscale_dns (MagicDNS 100.100.100.100 — NEVER blame LAN router!)
    if is_magic_dns
        && (net.dns_stub_ok == Some(false)
            || (!net.tailscale_connected && net.dns_direct_ok == Some(true))
            || (snap.offline.tailscale_installed && !snap.offline.tailscaled_active))
    {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "ts_dns_flush",
                "Flush local systemd-resolved DNS cache",
                "Clears stale negative MagicDNS entries non-disruptively.",
                SafetyTier::AutoSafe,
                argv(&["resolvectl", "flush-caches"]),
                None,
                false,
                Domain::Net,
                2,
            ),
        );
        push_strat(
            &mut strategies,
            strat(
                "ts_dns_disable_accept",
                "Temporarily disable Tailscale MagicDNS (`--accept-dns=false`)",
                "Bypasses 100.100.100.100 without touching LAN router settings; revertable.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "tailscale", "set", "--accept-dns=false"]),
                Some("sudo tailscale set --accept-dns=true".to_string()),
                true,
                Domain::Net,
                3,
            ),
        );
        push_strat(
            &mut strategies,
            strat(
                "ts_dns_restart_daemon",
                "Restart `tailscaled` service",
                "Recovers a wedged MagicDNS responder on 100.100.100.100.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "systemctl", "restart", "tailscaled"]),
                None,
                true,
                Domain::Net,
                5,
            ),
        );

        out.push(Finding {
            id: "tailscale_dns".into(),
            domain: Domain::Net,
            severity: Severity::Error,
            title: "Tailscale MagicDNS (100.100.100.100) resolution is failing".into(),
            culprit: "Tailscale MagicDNS (100.100.100.100) — not the local LAN router".into(),
            evidence: vec![format!(
                "dns_servers={:?}, tailscale_magic_dns={}, tailscale_connected={}, dns_stub_ok={:?}, dns_direct_ok={:?}",
                net.dns_servers,
                net.tailscale_magic_dns,
                net.tailscale_connected,
                net.dns_stub_ok,
                net.dns_direct_ok
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 17. dns_blocked (HTTPS works, direct UDP/53 fails)
    if net.wan_https_ok == Some(true) && net.dns_direct_ok == Some(false) {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "dns_blocked_flush",
                "Flush systemd-resolved cache",
                "Clears cached DNS timeouts before retrying resolution.",
                SafetyTier::AutoSafe,
                argv(&["resolvectl", "flush-caches"]),
                None,
                false,
                Domain::Net,
                2,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "dns_blocked_dot",
                "Upstream blocks UDP/53 — enable DNS-over-TLS or use trusted VPN/portal",
                "TCP/443 succeeded while direct UDP/53 queries to public resolvers failed.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "dns_blocked".into(),
            domain: Domain::Net,
            severity: Severity::Error,
            title: "Direct UDP/53 DNS queries appear blocked upstream".into(),
            culprit: "Upstream firewall / ISP blocking port 53".into(),
            evidence: vec![format!(
                "wan_https_ok=true, dns_direct_ok=false, dns_stub_ok={:?}",
                net.dns_stub_ok
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 18 & 19. dns_server_down vs resolver_stuck (non-MagicDNS)
    if !is_magic_dns && internet_ok && net.dns_direct_ok == Some(true) {
        let has_public_or_stub = net.dns_servers.iter().any(|s| is_public_or_stub_dns(s));
        let non_public_upstream_failing =
            net.dns_stub_ok == Some(false) && (net.dns_servers.is_empty() || !has_public_or_stub);
        let stub_stuck = (net.dns_stub_ok == Some(false) && has_public_or_stub)
            || net.dns_latency_ms.is_some_and(|ms| ms >= 1500.0);

        if non_public_upstream_failing {
            let mut strategies = Vec::new();
            push_strat(
                &mut strategies,
                strat(
                    "dns_flush_first",
                    "Flush systemd-resolved cache",
                    "Low-impact first attempt before altering upstream DNS settings.",
                    SafetyTier::AutoSafe,
                    argv(&["resolvectl", "flush-caches"]),
                    None,
                    false,
                    Domain::Net,
                    2,
                ),
            );
            if let Some(profile) = active_profile {
                push_strat(
                    &mut strategies,
                    strat(
                        "dns_fallback_cloudflare_quad9",
                        format!("Set fallback DNS (1.1.1.1, 9.9.9.9) on '{profile}' (revertable)"),
                        "Bypasses unresponsive upstream/router DNS using reliable public resolvers.",
                        SafetyTier::ConfirmRevertable,
                        argv(&[
                            "nmcli",
                            "connection",
                            "modify",
                            profile,
                            "ipv4.dns",
                            "1.1.1.1 9.9.9.9",
                        ]),
                        Some(format!(
                            "nmcli connection modify {} ipv4.dns ''",
                            shell_quote(profile)
                        )),
                        false,
                        Domain::Net,
                        3,
                    ),
                );
            }
            push_strat(
                &mut strategies,
                strat(
                    "dns_restart_resolved",
                    "Restart `systemd-resolved` daemon",
                    "Recovers local DNS forwarding state after upstream server issues.",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "systemctl", "restart", "systemd-resolved"]),
                    None,
                    true,
                    Domain::Net,
                    3,
                ),
            );

            out.push(Finding {
                id: "dns_server_down".into(),
                domain: Domain::Net,
                severity: Severity::Error,
                title: if net.dns_servers.is_empty() {
                    "No upstream DNS servers configured".into()
                } else {
                    format!(
                        "Configured upstream DNS server ({}) is failing",
                        net.dns_servers.join(", ")
                    )
                },
                culprit: "Configured upstream / router DNS server".into(),
                evidence: vec![format!(
                    "dns_servers={:?}, dns_stub_ok=false, dns_direct_ok=true",
                    net.dns_servers
                )],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        } else if stub_stuck {
            let mut strategies = Vec::new();
            push_strat(
                &mut strategies,
                strat(
                    "resolved_flush_caches",
                    "Flush `systemd-resolved` cache",
                    "Clears stale or negative entries in the 127.0.0.53 stub resolver.",
                    SafetyTier::AutoSafe,
                    argv(&["resolvectl", "flush-caches"]),
                    None,
                    false,
                    Domain::Net,
                    2,
                ),
            );
            push_strat(
                &mut strategies,
                strat(
                    "resolved_restart",
                    "Restart `systemd-resolved` service",
                    "Restarts the local 127.0.0.53 DNS stub if flushing caches did not clear it.",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "systemctl", "restart", "systemd-resolved"]),
                    None,
                    true,
                    Domain::Net,
                    4,
                ),
            );

            out.push(Finding {
                id: "resolver_stuck".into(),
                domain: Domain::Net,
                severity: if net.dns_stub_ok == Some(false) {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                title: "Local `systemd-resolved` stub (127.0.0.53) is stuck or slow".into(),
                culprit: "Local systemd-resolved stub".into(),
                evidence: vec![format!(
                    "dns_stub_ok={:?}, dns_direct_ok=true, dns_latency_ms={:?}, dns_servers={:?}",
                    net.dns_stub_ok, net.dns_latency_ms, net.dns_servers
                )],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    }

    // 20. wifi_loss vs eth_loss (strictly separated by interface type!)
    //     Only count WAN ICMP loss when `wan_icmp_ok == Some(true)` (partial loss on live ICMP),
    //     so filtered ICMP (`wan_icmp_ok == Some(false)`, `loss == 100%`) or `wan_down` never
    //     falsely trigger `wifi_loss` / `eth_loss`!
    if is_wifi && net.gateway_ping_ok != Some(false) {
        let gw_loss = net.gateway_loss_pct.unwrap_or(0.0);
        let wan_loss = if net.wan_icmp_ok == Some(true) {
            net.wan_icmp_loss_pct.unwrap_or(0.0)
        } else {
            0.0
        };
        if gw_loss >= 10.0 || wan_loss >= 15.0 {
            let mut strategies = Vec::new();
            push_strat(
                &mut strategies,
                strat(
                    "wifi_loss_rescan",
                    "Rescan Wi-Fi channels and Deco mesh APs",
                    "Checks for a less congested AP before re-associating.",
                    SafetyTier::AutoSafe,
                    argv(&["nmcli", "device", "wifi", "rescan"]),
                    None,
                    false,
                    Domain::Net,
                    3,
                ),
            );
            if let Some(profile) = active_profile {
                push_strat(
                    &mut strategies,
                    strat(
                        "wifi_loss_reconnect",
                        format!("Re-associate Wi-Fi profile '{profile}'"),
                        "Renegotiates Wi-Fi association and MCS rate control.",
                        SafetyTier::ConfirmLocal,
                        argv(&["nmcli", "connection", "up", profile]),
                        None,
                        false,
                        Domain::Net,
                        5,
                    ),
                );
            }
            if net.wifi_power_save == Some(true) {
                push_strat(
                    &mut strategies,
                    strat(
                        "wifi_disable_powersave",
                        format!("Disable Wi-Fi power_save on '{iface_name}' (revertable)"),
                        "Intel iwlwifi power-save sleep cycles frequently cause packet loss and spikes.",
                        SafetyTier::ConfirmSudo,
                        argv(&["sudo", "iw", "dev", iface_name, "set", "power_save", "off"]),
                        Some(format!(
                            "sudo iw dev {} set power_save on",
                            shell_quote(iface_name)
                        )),
                        true,
                        Domain::Net,
                        2,
                    ),
                );
            }
            out.push(Finding {
                id: "wifi_loss".into(),
                domain: Domain::Net,
                severity: if gw_loss >= 30.0 || wan_loss >= 40.0 {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                title: format!(
                    "Wi-Fi packet loss detected on '{iface_name}' (gw={gw_loss:.0}%, wan={wan_loss:.0}%)"
                ),
                culprit: "Wi-Fi RF interference / power-save / mesh link".into(),
                evidence: vec![format!(
                    "iface={iface_name} (wifi), gateway_loss_pct={:?}, wan_icmp_loss_pct={:?}, power_save={:?}",
                    net.gateway_loss_pct, net.wan_icmp_loss_pct, net.wifi_power_save
                )],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    } else if is_eth && net.gateway_ping_ok != Some(false) {
        let gw_loss = net.gateway_loss_pct.unwrap_or(0.0);
        let wan_loss = if net.wan_icmp_ok == Some(true) {
            net.wan_icmp_loss_pct.unwrap_or(0.0)
        } else {
            0.0
        };
        if gw_loss >= 5.0 || wan_loss >= 10.0 {
            let mut strategies = Vec::new();
            if let Some(profile) = active_profile {
                push_strat(
                    &mut strategies,
                    strat(
                        "eth_loss_reconnect",
                        format!("Bounce Ethernet profile '{profile}'"),
                        "Triggers fresh Ethernet PHY auto-negotiation on the wired link.",
                        SafetyTier::ConfirmLocal,
                        argv(&["nmcli", "connection", "up", profile]),
                        None,
                        false,
                        Domain::Net,
                        4,
                    ),
                );
            }
            push_strat(
                &mut strategies,
                manual_strat(
                    "eth_loss_inspect",
                    format!("Inspect cable, switch port, and `ethtool -S {iface_name}` RX/TX errors"),
                    "Packet loss on wired Ethernet typically indicates a damaged patch cable, duplex mismatch, or faulty switch port.",
                    Domain::Net,
                ),
            );
            out.push(Finding {
                id: "eth_loss".into(),
                domain: Domain::Net,
                severity: if gw_loss >= 20.0 || wan_loss >= 30.0 {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                title: format!(
                    "Wired Ethernet packet loss on '{iface_name}' (gw={gw_loss:.0}%, wan={wan_loss:.0}%)"
                ),
                culprit: "Ethernet cable / PHY duplex / switch port".into(),
                evidence: vec![format!(
                    "iface={iface_name} (ethernet), gateway_loss_pct={:?}, wan_icmp_loss_pct={:?}",
                    net.gateway_loss_pct, net.wan_icmp_loss_pct
                )],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    }

    // 21. https_blocked (TCP/443 fails while ICMP or direct DNS succeeds)
    if net.wan_https_ok == Some(false)
        && (net.wan_icmp_ok == Some(true) || net.dns_direct_ok == Some(true))
        && !net.captive_portal_suspected
    {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "https_check_proxy_clock",
                "Check firewall/proxy env vars, VPN split-tunnel, and system clock (`timedatectl`)",
                "ICMP or DNS works, so the link is up, but outbound TCP/443 HTTPS failed.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "https_blocked".into(),
            domain: Domain::Net,
            severity: Severity::Error,
            title: "Outbound HTTPS (TCP/443) is blocked or failing".into(),
            culprit: "Firewall / HTTP proxy / TLS interception".into(),
            evidence: vec![format!(
                "wan_https_ok=false, wan_icmp_ok={:?}, dns_direct_ok={:?}",
                net.wan_icmp_ok, net.dns_direct_ok
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 22. ipv6_broken (uses internet_ok() — IPv4 works, IPv6 blackholed)
    if net.ipv6_present && net.ipv6_ok == Some(false) && internet_ok {
        let mut strategies = Vec::new();
        if let Some(profile) = active_profile {
            push_strat(
                &mut strategies,
                strat(
                    "ipv6_disable_profile",
                    format!("Temporarily disable IPv6 on '{profile}' (revertable)"),
                    "Eliminates Happy-Eyeballs connection delays while broken IPv6 RA is unresolved.",
                    SafetyTier::ConfirmRevertable,
                    argv(&[
                        "nmcli",
                        "connection",
                        "modify",
                        profile,
                        "ipv6.method",
                        "disabled",
                    ]),
                    Some(format!(
                        "nmcli connection modify {} ipv6.method auto",
                        shell_quote(profile)
                    )),
                    false,
                    Domain::Net,
                    3,
                ),
            );
        }
        push_strat(
            &mut strategies,
            manual_strat(
                "ipv6_check_ra",
                "Inspect router IPv6 prefix delegation and Router Advertisements",
                "IPv4 internet works normally (`internet_ok=true`), so WAN is NOT down.",
                Domain::Net,
            ),
        );
        out.push(Finding {
            id: "ipv6_broken".into(),
            domain: Domain::Net,
            severity: Severity::Warning,
            title: "IPv6 address configured but IPv6 egress is broken (IPv4 works)".into(),
            culprit: "Stale IPv6 RA / router IPv6 delegation".into(),
            evidence: vec!["ipv6_present=true, ipv6_ok=false, internet_ok=true".into()],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }
}

// ============================================================================
// 3. Storage & SMB Domain Rules (9 deterministic rules)
// ============================================================================

fn is_pseudo_or_network_fs(m: &MountUsage) -> bool {
    let fs = m.fs_type.to_ascii_lowercase();
    matches!(
        fs.as_str(),
        "tmpfs"
            | "devtmpfs"
            | "squashfs"
            | "overlay"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "cifs"
            | "smb3"
            | "nfs"
            | "nfs4"
            | "fuse.gvfsd-fuse"
    ) || m.device.starts_with("/dev/loop")
        || m.mount_point.starts_with("/snap/")
}

fn evaluate_storage(snap: &Snapshot, situation: Situation, out: &mut Vec<Finding>) {
    let st: &StorageFacts = &snap.storage;
    let offline_mode = situation == Situation::OfflineAirgapped;
    let smb_path = if st.smb_mount_path.is_empty() {
        "~/AI-Shared"
    } else {
        st.smb_mount_path.as_str()
    };
    let smb_via_ts = smb_targets_tailscale(snap);

    // 1. smb_stale_mount (suppressed in OfflineAirgapped)
    if !offline_mode && st.smb_mounted && (st.smb_timed_out || st.smb_responsive == Some(false)) {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "smb_lazy_umount",
                format!("Lazy-unmount hung SMB share '{smb_path}'"),
                "Detaches a D-state/stale CIFS mount safely without blocking the shell.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "umount", "-l", smb_path]),
                None,
                true,
                Domain::Storage,
                4,
            ),
        );
        push_strat(
            &mut strategies,
            strat(
                "smb_remount",
                format!("Remount SMB share '{smb_path}'"),
                "Re-establishes a clean SMB/CIFS session after detaching the stale mount.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "mount", smb_path]),
                None,
                true,
                Domain::Storage,
                5,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "smb_check_peer",
                "Verify remote SMB host is awake and reachable over Tailscale before remounting",
                "Repeated CIFS hangs occur if the Windows host suspended or Tailscale peer dropped.",
                Domain::Storage,
            ),
        );
        out.push(Finding {
            id: "smb_stale_mount".into(),
            domain: Domain::Storage,
            severity: Severity::Error,
            title: format!("SMB share '{smb_path}' is stale or timed out"),
            culprit: "Hung CIFS / AI-Shared SMB mount".into(),
            evidence: vec![format!(
                "smb_mounted=true, smb_timed_out={}, smb_responsive={:?}, smb_remote={:?}",
                st.smb_timed_out, st.smb_responsive, st.smb_remote
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 2. smb_tailscale_down (SMB over Tailscale broken while Tailscale disconnected/inactive)
    let ts_down_for_smb = !snap.net.tailscale_connected
        || (snap.offline.tailscale_installed && !snap.offline.tailscaled_active);
    let smb_not_healthy = !st.smb_mounted || st.smb_timed_out || st.smb_responsive == Some(false);
    if !offline_mode && smb_via_ts && smb_not_healthy && ts_down_for_smb {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "smb_start_tailscaled",
                "Start `tailscaled` to restore SMB overlay route",
                "AI-Shared targets a Tailscale CGNAT address (100.64.0.0/10) and requires tailscaled.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "systemctl", "start", "tailscaled"]),
                None,
                true,
                Domain::Offline,
                4,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "smb_tailscale_ping",
                "Verify Tailscale authentication & peer reachability (`tailscale status`)",
                "Ensure both IRONCLAD-01 and the SMB host peer are online on the tailnet.",
                Domain::Storage,
            ),
        );
        out.push(Finding {
            id: "smb_tailscale_down".into(),
            domain: Domain::Storage,
            severity: Severity::Error,
            title: "Tailscale link required for SMB share is down".into(),
            culprit: format!(
                "Tailscale overlay to SMB peer ({})",
                st.smb_remote.as_deref().unwrap_or("unknown")
            ),
            evidence: vec![format!(
                "smb_remote={:?}, smb_over_tailscale={}, tailscale_connected={}, tailscaled_active={}",
                st.smb_remote,
                st.smb_over_tailscale,
                snap.net.tailscale_connected,
                snap.offline.tailscaled_active
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 3. smb_unmounted (only if an SMB remote or Tailscale SMB target is actually configured)
    let smb_configured = st.smb_remote.is_some() || st.smb_over_tailscale;
    if !offline_mode && smb_configured && !st.smb_mounted {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "smb_mount_user",
                format!("Mount '{smb_path}' via fstab"),
                "Attempts user-level mount first if configured with `user` in /etc/fstab.",
                SafetyTier::ConfirmLocal,
                argv(&["mount", smb_path]),
                None,
                false,
                Domain::Storage,
                5,
            ),
        );
        push_strat(
            &mut strategies,
            strat(
                "smb_mount_sudo",
                format!("Mount '{smb_path}' with sudo"),
                "Mounts the configured CIFS share via `/etc/fstab`.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "mount", smb_path]),
                None,
                true,
                Domain::Storage,
                5,
            ),
        );
        out.push(Finding {
            id: "smb_unmounted".into(),
            domain: Domain::Storage,
            severity: Severity::Warning,
            title: format!("SMB share '{smb_path}' is not mounted"),
            culprit: "Unmounted AI-Shared CIFS share".into(),
            evidence: vec![format!(
                "smb_mount_path='{smb_path}', smb_remote={:?}, smb_mounted=false",
                st.smb_remote
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 4. ro_filesystem
    let mut ro_targets: Vec<String> = st.read_only_mounts.clone();
    for m in &st.mounts {
        if m.read_only && !is_pseudo_or_network_fs(m) && !ro_targets.contains(&m.mount_point) {
            ro_targets.push(m.mount_point.clone());
        }
    }
    if !ro_targets.is_empty() {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "ro_fs_manual",
                "Inspect `dmesg` for disk I/O errors, back up data, and run `fsck` from recovery media",
                "Linux remounts local filesystems read-only to prevent further corruption.",
                Domain::Storage,
            ),
        );
        out.push(Finding {
            id: "ro_filesystem".into(),
            domain: Domain::Storage,
            severity: Severity::Critical,
            title: format!("Local filesystem mounted read-only: {}", ro_targets.join(", ")),
            culprit: "Filesystem corruption / storage I/O error".into(),
            evidence: vec![format!("read_only_mounts={:?}", ro_targets)],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 5 & 6. disk_critical (>= 90%) vs disk_warning (80..90%)
    let mut max_disk_pct: Option<(f64, String)> = None;
    let mut consider_disk = |pct: f64, label: String| {
        if max_disk_pct.as_ref().is_none_or(|(cur, _)| pct > *cur) {
            max_disk_pct = Some((pct, label));
        }
    };
    if let Some(p) = st.root_used_pct {
        consider_disk(p, "/".to_string());
    }
    if let Some(p) = st.home_used_pct {
        consider_disk(p, "/home".to_string());
    }
    for m in &st.mounts {
        if !is_pseudo_or_network_fs(m) {
            consider_disk(m.used_pct, m.mount_point.clone());
        }
    }

    if let Some((pct, mount_label)) = max_disk_pct {
        if pct >= 90.0 {
            let mut strategies = Vec::new();
            push_strat(
                &mut strategies,
                strat(
                    "disk_vacuum_journal",
                    "Vacuum systemd journal logs to 200M",
                    "Reclaims disk space safely without touching user data.",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "journalctl", "--vacuum-size=200M"]),
                    None,
                    true,
                    Domain::Storage,
                    4,
                ),
            );
            push_strat(
                &mut strategies,
                strat(
                    "disk_apt_clean",
                    "Clear downloaded APT package archives (`apt-get clean`)",
                    "Removes cached `.deb` files under `/var/cache/apt/archives`.",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "apt-get", "clean"]),
                    None,
                    true,
                    Domain::Storage,
                    4,
                ),
            );
            push_strat(
                &mut strategies,
                manual_strat(
                    "disk_inspect_large",
                    "Inspect largest directories (`du -xhd 1 / ~`) and prune old caches/build artifacts",
                    "Disk usage >= 90% risks ENOSPC service failures and journal/SQLite corruption.",
                    Domain::Storage,
                ),
            );
            out.push(Finding {
                id: "disk_critical".into(),
                domain: Domain::Storage,
                severity: Severity::Critical,
                title: format!("Disk space critically low on '{mount_label}' ({pct:.1}% used)"),
                culprit: format!("Local filesystem '{mount_label}' nearly full"),
                evidence: vec![format!("mount='{mount_label}', used_pct={pct:.1}%")],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        } else if pct >= 80.0 {
            let mut strategies = Vec::new();
            push_strat(
                &mut strategies,
                strat(
                    "disk_warn_vacuum_journal",
                    "Vacuum systemd journal logs to 200M",
                    "Reclaims log space before disk fills further.",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "journalctl", "--vacuum-size=200M"]),
                    None,
                    true,
                    Domain::Storage,
                    4,
                ),
            );
            push_strat(
                &mut strategies,
                manual_strat(
                    "disk_warn_inspect",
                    "Review disk usage (`du -xhd 1 ~`) and clean old caches or `/target` folders",
                    if offline_mode {
                        "Offline mode benefits from free storage headroom for ZIM archives and local models."
                    } else {
                        "Disk usage above 80% reduces SSD headroom and build/cache room."
                    },
                    Domain::Storage,
                ),
            );
            out.push(Finding {
                id: "disk_warning".into(),
                domain: Domain::Storage,
                severity: Severity::Warning,
                title: format!("Disk space high on '{mount_label}' ({pct:.1}% used)"),
                culprit: format!("Local filesystem '{mount_label}' filling up"),
                evidence: vec![format!("mount='{mount_label}', used_pct={pct:.1}%")],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    }

    // 7. inode_exhausted
    let mut max_inode = st.max_inode_pct.unwrap_or(0.0);
    let mut inode_mount = "/".to_string();
    for m in &st.mounts {
        if !is_pseudo_or_network_fs(m) {
            if let Some(ip) = m.inodes_used_pct {
                if ip >= max_inode {
                    max_inode = ip;
                    inode_mount = m.mount_point.clone();
                }
            }
        }
    }
    if max_inode >= 90.0 {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "inode_find_culprit",
                "Locate directories holding excessive small files (`find /var /tmp ~ -xdev ...`)",
                "Exhausted inodes prevent file creation even when free disk blocks remain.",
                Domain::Storage,
            ),
        );
        out.push(Finding {
            id: "inode_exhausted".into(),
            domain: Domain::Storage,
            severity: if max_inode >= 95.0 {
                Severity::Critical
            } else {
                Severity::Error
            },
            title: format!("Inode exhaustion on '{inode_mount}' ({max_inode:.1}% used)"),
            culprit: format!("Excessive small files on '{inode_mount}'"),
            evidence: vec![format!("mount='{inode_mount}', inodes_used_pct={max_inode:.1}%")],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 8. journal_bloat
    if let Some(mb) = st.journal_disk_mb {
        if mb >= 500 {
            let mut strategies = Vec::new();
            push_strat(
                &mut strategies,
                strat(
                    "journal_vacuum_200m",
                    "Vacuum systemd journal to 200M",
                    "Reclaims excess `/var/log/journal` disk consumption safely.",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "journalctl", "--vacuum-size=200M"]),
                    None,
                    true,
                    Domain::Storage,
                    4,
                ),
            );
            out.push(Finding {
                id: "journal_bloat".into(),
                domain: Domain::Storage,
                severity: if mb >= 1500 {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                title: format!("Systemd journal disk usage is bloated ({mb} MiB)"),
                culprit: "Unbounded systemd-journald log growth".into(),
                evidence: vec![format!("journal_disk_mb={mb} MiB (threshold=500 MiB)")],
                causes: Vec::new(),
                strategies,
                suppressed_by: None,
            });
        }
    }

    // 9. swap_thrashing
    let mem_tight = snap.system.mem_total_mb == 0
        || snap.system.mem_used_pct >= 80.0
        || snap.system.psi_mem_some_avg10.is_some_and(|p| p >= 10.0);
    if st.swap_total_mb > 0 && st.swap_used_pct >= 70.0 && mem_tight {
        let mut strategies = Vec::new();
        if let Some(model) = snap.offline.ollama_loaded_models.first() {
            push_strat(
                &mut strategies,
                strat(
                    "swap_unload_ollama",
                    format!("Unload Ollama model '{model}' to free RAM"),
                    "Reclaims gigabytes of active RAM without sudo.",
                    SafetyTier::ConfirmLocal,
                    argv(&["ollama", "stop", model]),
                    None,
                    false,
                    Domain::System,
                    3,
                ),
            );
        }
        push_strat(
            &mut strategies,
            manual_strat(
                "swap_reduce_footprint",
                "Close heavy browser tabs/builds or reduce parallel build jobs (`-j 2`)",
                "Heavy swap utilization alongside high RAM usage degrades interactive latency.",
                Domain::Storage,
            ),
        );
        out.push(Finding {
            id: "swap_thrashing".into(),
            domain: Domain::Storage,
            severity: if st.swap_used_pct >= 85.0 {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: format!(
                "High swap utilization ({:.1}% / {} of {} MiB)",
                st.swap_used_pct, st.swap_used_mb, st.swap_total_mb
            ),
            culprit: "Memory overcommit / swap thrashing".into(),
            evidence: vec![format!(
                "swap_used_mb={}, swap_total_mb={}, swap_used_pct={:.1}%, mem_used_pct={:.1}%",
                st.swap_used_mb, st.swap_total_mb, st.swap_used_pct, snap.system.mem_used_pct
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }
}

// ============================================================================
// 4. System Domain Rules (6 deterministic rules)
// ============================================================================

fn is_protected_thermal_unit(unit: &str) -> bool {
    let lower = unit.trim().to_ascii_lowercase();
    PROTECTED_THERMAL_UNITS.iter().any(|p| *p == lower)
        || lower.contains("dell-fan")
        || lower.contains("dell_fan")
        || lower.contains("dell-cool-profile")
        || lower.contains("dell_cool_profile")
}

fn evaluate_system(snap: &Snapshot, _situation: Situation, out: &mut Vec<Finding>) {
    let sys: &SystemFacts = &snap.system;

    // 1. systemd_failed_units (NEVER include protected dell-fan-* units in restart strategies!)
    let non_protected_failed: Vec<&String> = sys
        .failed_units
        .iter()
        .filter(|u| !is_protected_thermal_unit(u))
        .collect();
    if !non_protected_failed.is_empty() {
        let mut strategies = Vec::new();
        if let Some(first_unit) = non_protected_failed.first() {
            push_strat(
                &mut strategies,
                strat(
                    "restart_failed_unit",
                    format!("Restart failed systemd unit '{first_unit}'"),
                    "Attempts clean recovery of the failed service (protected thermal units excluded).",
                    SafetyTier::ConfirmSudo,
                    argv(&["sudo", "systemctl", "restart", first_unit]),
                    None,
                    true,
                    Domain::System,
                    4,
                ),
            );
        }
        push_strat(
            &mut strategies,
            manual_strat(
                "inspect_failed_unit_logs",
                "Inspect logs via `journalctl -u <unit> -n 40 --no-pager`",
                "Review crash trace before repeating restarts.",
                Domain::System,
            ),
        );
        let list: Vec<&str> = non_protected_failed.iter().map(|s| s.as_str()).collect();
        out.push(Finding {
            id: "systemd_failed_units".into(),
            domain: Domain::System,
            severity: Severity::Error,
            title: format!("{} failed systemd unit(s): {}", list.len(), list.join(", ")),
            culprit: "Failed systemd service(s)".into(),
            evidence: vec![format!("failed_units={:?}", list)],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 2. memory_pressure (PSI or critically low available RAM)
    let psi_mem = sys.psi_mem_some_avg10.unwrap_or(0.0);
    let low_ram = sys.mem_total_mb > 0 && (sys.mem_used_pct >= 90.0 || sys.mem_avail_mb <= 512);
    if psi_mem >= 15.0 || low_ram {
        let critical = psi_mem >= 40.0
            || (sys.mem_total_mb > 0 && (sys.mem_used_pct >= 95.0 || sys.mem_avail_mb <= 256));
        let mut strategies = Vec::new();
        if let Some(model) = snap.offline.ollama_loaded_models.first() {
            push_strat(
                &mut strategies,
                strat(
                    "mem_unload_ollama",
                    format!("Unload Ollama model '{model}'"),
                    "Immediately frees resident model weights from RAM.",
                    SafetyTier::ConfirmLocal,
                    argv(&["ollama", "stop", model]),
                    None,
                    false,
                    Domain::System,
                    3,
                ),
            );
        }
        push_strat(
            &mut strategies,
            manual_strat(
                "mem_inspect_top",
                "Close top RAM consumers (`ps -eo pid,pmem,comm --sort=-pmem | head`)",
                "Prevents OOM-killer from terminating active desktop or agent processes.",
                Domain::System,
            ),
        );

        let mut evidence = vec![format!(
            "mem_avail_mb={} MiB, mem_total_mb={} MiB ({:.1}% used)",
            sys.mem_avail_mb, sys.mem_total_mb, sys.mem_used_pct
        )];
        if let Some(p) = sys.psi_mem_some_avg10 {
            evidence.push(format!("psi_mem_some_avg10={p:.1}%"));
        }

        out.push(Finding {
            id: "memory_pressure".into(),
            domain: Domain::System,
            severity: if critical {
                Severity::Critical
            } else {
                Severity::Error
            },
            title: "High memory pressure / low available RAM".into(),
            culprit: "RAM exhaustion / PSI memory stall".into(),
            evidence,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 3. zombie_buildup
    if sys.zombie_count >= 10 {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "zombie_inspect_parent",
                "Find parent PIDs (`ps -eo pid,ppid,stat,comm | awk '$3 ~ /^Z/'`) and restart leaking parent",
                "Zombie processes cannot be killed directly; their parent must reap them or be restarted.",
                Domain::System,
            ),
        );
        out.push(Finding {
            id: "zombie_buildup".into(),
            domain: Domain::System,
            severity: if sys.zombie_count >= 50 {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: format!("Excessive zombie processes detected ({})", sys.zombie_count),
            culprit: "Unreaped child processes (buggy parent)".into(),
            evidence: vec![format!("zombie_count={} (threshold=10)", sys.zombie_count)],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 4. cpu_runaway
    let cores = sys.cpu_cores.max(1) as f64;
    let runaway_proc = sys.top_procs.iter().find(|p| {
        p.cpu_pct >= 95.0 && p.pid > 1 && !p.comm.starts_with('[') && !p.comm.starts_with("kworker")
    });
    let load_saturated = sys.cpu_cores > 0 && sys.load_avg_1m >= cores * 2.5;
    let psi_cpu_high = sys.psi_cpu_some_avg10.is_some_and(|p| p >= 25.0);
    let runaway_detected = load_saturated
        || runaway_proc.is_some_and(|p| {
            p.cpu_pct >= 150.0 || sys.load_avg_1m >= cores * 1.5 || psi_cpu_high
        });
    if runaway_detected {
        let mut strategies = Vec::new();
        if let Some(proc_info) = runaway_proc {
            let pid_str = proc_info.pid.to_string();
            push_strat(
                &mut strategies,
                strat(
                    "cpu_renice_runaway",
                    format!(
                        "Lower CPU priority of '{}' (PID {}) via `renice +10`",
                        proc_info.comm, proc_info.pid
                    ),
                    "Restores interactive responsiveness without terminating the process.",
                    SafetyTier::ConfirmLocal,
                    argv(&["renice", "+10", "-p", &pid_str]),
                    None,
                    false,
                    Domain::System,
                    2,
                ),
            );
        }
        push_strat(
            &mut strategies,
            manual_strat(
                "cpu_inspect_runaway",
                "Inspect runaway tasks (`top` / `ps`) and cap parallel builds to `-j 2` on i7-6600U",
                "Sustained CPU saturation drives thermal throttling and UI freezes.",
                Domain::System,
            ),
        );

        let mut evidence = vec![format!(
            "load_avg=({:.2}, {:.2}, {:.2}), cpu_cores={}",
            sys.load_avg_1m, sys.load_avg_5m, sys.load_avg_15m, sys.cpu_cores
        )];
        if let Some(p) = runaway_proc {
            evidence.push(format!(
                "top_proc='{}' pid={} cpu={:.1}% mem={:.1}%",
                p.comm, p.pid, p.cpu_pct, p.mem_pct
            ));
        }

        out.push(Finding {
            id: "cpu_runaway".into(),
            domain: Domain::System,
            severity: if sys.cpu_cores > 0 && sys.load_avg_1m >= cores * 4.0 {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: match runaway_proc {
                Some(p) => format!(
                    "Runaway CPU load: '{}' (PID {}) at {:.0}% CPU (load {:.2})",
                    p.comm, p.pid, p.cpu_pct, sys.load_avg_1m
                ),
                None => format!(
                    "Sustained high CPU load ({:.2} on {} cores)",
                    sys.load_avg_1m, sys.cpu_cores
                ),
            },
            culprit: "CPU-bound runaway process / oversubscribed workload".into(),
            evidence,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 5. kernel_hw_errors (`iwlwifi`, `cifs`, `usb`, `oom`, storage I/O)
    if !sys.kernel_errors.is_empty() {
        let mut total_count: u32 = 0;
        let mut severe_oom_or_io = false;
        let mut categories = Vec::new();
        let mut evidence = Vec::new();
        for ev in &sys.kernel_errors {
            total_count = total_count.saturating_add(ev.count.max(1));
            let cat_lower = ev.category.to_ascii_lowercase();
            if cat_lower.contains("oom")
                || cat_lower.contains("nvme")
                || cat_lower.contains("ext4")
                || cat_lower.contains("io")
            {
                severe_oom_or_io = true;
            }
            categories.push(ev.category.as_str());
            evidence.push(format!("[{} x{}] {}", ev.category, ev.count, ev.sample));
        }
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "kernel_inspect_dmesg",
                "Review kernel errors (`dmesg -T --level=err,crit | tail -n 30`)",
                "Correlate hardware/driver faults (iwlwifi/cifs/usb/oom) with active symptoms.",
                Domain::System,
            ),
        );
        out.push(Finding {
            id: "kernel_hw_errors".into(),
            domain: Domain::System,
            severity: if severe_oom_or_io {
                Severity::Critical
            } else if total_count >= 5 {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: format!("Kernel / hardware error events detected ({})", categories.join(", ")),
            culprit: format!("Kernel subsystem(s): {}", categories.join(", ")),
            evidence,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 6. reboot_required
    if sys.reboot_required {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "reboot_when_convenient",
                "Reboot IRONCLAD-01 when convenient to activate pending kernel/system updates",
                "Unattended reboots are never triggered automatically.",
                Domain::System,
            ),
        );
        out.push(Finding {
            id: "reboot_required".into(),
            domain: Domain::System,
            severity: Severity::Info,
            title: "System reboot pending (`/var/run/reboot-required`)".into(),
            culprit: "Pending kernel / core library update".into(),
            evidence: vec!["/var/run/reboot-required is present".into()],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }
}

// ============================================================================
// 5. Hardware Domain Rules (3 deterministic rules — Thermal/Power Lock strict!)
// ============================================================================

fn evaluate_hardware(snap: &Snapshot, situation: Situation, out: &mut Vec<Finding>) {
    let hw: &HardwareFacts = &snap.hardware;

    // 1. thermal_throttling (NEVER touch dell-fan-* or intel-rapl!)
    let hot_temp = hw.cpu_temp_c.is_some_and(|t| t >= 85.0);
    if hw.thermal_throttling || hot_temp {
        let critical = hw.cpu_temp_c.is_some_and(|t| t >= 95.0)
            || (hw.thermal_throttling && hw.cpu_temp_c.is_some_and(|t| t >= 88.0));
        let mut strategies = Vec::new();
        if let Some(model) = snap.offline.ollama_loaded_models.first() {
            push_strat(
                &mut strategies,
                strat(
                    "thermal_stop_ollama_model",
                    format!("Unload Ollama model '{model}' to shed CPU heat"),
                    "Reduces sustained CPU package heat without touching protected fan/RAPL locks.",
                    SafetyTier::ConfirmLocal,
                    argv(&["ollama", "stop", model]),
                    None,
                    false,
                    Domain::Hardware,
                    3,
                ),
            );
        }
        if let Some(proc_info) = snap
            .system
            .top_procs
            .iter()
            .find(|p| p.cpu_pct >= 80.0 && p.pid > 1 && !p.comm.starts_with('['))
        {
            let pid_str = proc_info.pid.to_string();
            push_strat(
                &mut strategies,
                strat(
                    "thermal_renice_hot_proc",
                    format!(
                        "Renice hot process '{}' (PID {}) to +10",
                        proc_info.comm, proc_info.pid
                    ),
                    "Throttles the heavy user task rather than altering hardware thermal locks.",
                    SafetyTier::ConfirmLocal,
                    argv(&["renice", "+10", "-p", &pid_str]),
                    None,
                    false,
                    Domain::Hardware,
                    2,
                ),
            );
        }
        push_strat(
            &mut strategies,
            manual_strat(
                "thermal_reduce_load",
                "Reduce heavy workloads (`cargo -j 1`) and verify Rugged chassis airflow vents",
                "Protected Dell fan/cool units and RAPL limits are hard-locked and never modified.",
                Domain::Hardware,
            ),
        );

        let mut evidence = Vec::new();
        if let Some(t) = hw.cpu_temp_c {
            evidence.push(format!("cpu_temp_c={t:.1}°C"));
        }
        if hw.thermal_throttling {
            evidence.push("thermal_throttling=true".into());
        }

        out.push(Finding {
            id: "thermal_throttling".into(),
            domain: Domain::Hardware,
            severity: if critical {
                Severity::Critical
            } else {
                Severity::Warning
            },
            title: match hw.cpu_temp_c {
                Some(t) => format!("High CPU temperature / thermal throttling ({t:.1}°C)"),
                None => "CPU thermal throttling active".into(),
            },
            culprit: "Sustained CPU heat load (Thermal/Power Lock preserved)".into(),
            evidence,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 2. battery_critical
    let on_battery = hw.on_ac_power == Some(false)
        || hw
            .battery_status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("discharging"));
    if hw.battery_present && on_battery {
        if let Some(pct) = hw.battery_pct {
            if pct <= 20 {
                let mut strategies = Vec::new();
                if let Some(model) = snap.offline.ollama_loaded_models.first() {
                    push_strat(
                        &mut strategies,
                        strat(
                            "battery_stop_ollama",
                            format!("Unload Ollama model '{model}' to extend battery life"),
                            "Stops high-wattage local inference immediately.",
                            SafetyTier::ConfirmLocal,
                            argv(&["ollama", "stop", model]),
                            None,
                            false,
                            Domain::Hardware,
                            2,
                        ),
                    );
                }
                push_strat(
                    &mut strategies,
                    manual_strat(
                        "battery_plug_in",
                        "Connect AC power adapter and save open work immediately",
                        "Prevents sudden power-off and filesystem dirty shutdown.",
                        Domain::Hardware,
                    ),
                );
                let offline_or_mobile = matches!(
                    situation,
                    Situation::OfflineAirgapped | Situation::MobileBattery
                );
                let sev = if pct <= 10 || (offline_or_mobile && pct <= 15) {
                    Severity::Critical
                } else if pct <= 15 {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                out.push(Finding {
                    id: "battery_critical".into(),
                    domain: Domain::Hardware,
                    severity: sev,
                    title: format!("Battery critically low ({pct}% discharging)"),
                    culprit: "Low battery charge on DC power".into(),
                    evidence: vec![format!(
                        "battery_pct={pct}%, battery_status={:?}, on_ac_power={:?}",
                        hw.battery_status, hw.on_ac_power
                    )],
                    causes: Vec::new(),
                    strategies,
                    suppressed_by: None,
                });
            }
        }
    }

    // 3. thermal_lock_drift — STRICTLY READ-ONLY ManualOnly alert (cmd: None, revert: None)!
    let drifted: Vec<String> = hw
        .thermal_locks
        .iter()
        .filter(|lock| {
            lock.expected_active
                && !matches!(
                    lock.state.to_ascii_lowercase().as_str(),
                    "active" | "activating" | "running" | "waiting" | "script-present"
                )
        })
        .map(|lock| format!("{}={}", lock.unit, lock.state))
        .collect();
    if !drifted.is_empty() {
        let any_failed = hw
            .thermal_locks
            .iter()
            .any(|l| l.expected_active && l.state.eq_ignore_ascii_case("failed"));
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "thermal_lock_manual_audit",
                "READ-ONLY ALERT: inspect protected thermal units manually",
                "Thermal/Power Lock policy forbids automated start/stop/restart of protected Dell fan/cool units.",
                Domain::Hardware,
            ),
        );
        out.push(Finding {
            id: "thermal_lock_drift".into(),
            domain: Domain::Hardware,
            severity: if any_failed {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: format!(
                "Protected Thermal/Power Lock unit drift detected ({})",
                drifted.join(", ")
            ),
            culprit: "Protected thermal unit stopped (LOCKED — read-only alert)".into(),
            evidence: drifted,
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }
}

// ============================================================================
// 6. Serial / Field Domain Rules (3 deterministic rules)
// ============================================================================

fn evaluate_serial(snap: &Snapshot, situation: Situation, out: &mut Vec<Finding>) {
    let ser: &SerialFacts = &snap.serial;

    // 1. serial_no_dialout
    let unreadable_device = ser.devices.iter().any(|d| !d.readable || !d.writable);
    let missing_dialout_with_devs = !ser.devices.is_empty() && (!ser.in_dialout || unreadable_device);
    let missing_dialout_field =
        situation == Situation::FieldSerial && !ser.user_groups.is_empty() && !ser.in_dialout;

    if missing_dialout_with_devs || missing_dialout_field {
        let user = current_username();
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "serial_add_dialout",
                format!("Add user '{user}' to `dialout` group"),
                "Grants read/write access to `/dev/ttyUSB*` and `/dev/ttyACM*` serial ports.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "usermod", "-aG", "dialout", &user]),
                None,
                true,
                Domain::Serial,
                2,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "serial_relogin_note",
                "Log out and back in (or run `newgrp dialout`) to activate new group membership",
                "Linux group additions take effect in newly authenticated sessions.",
                Domain::Serial,
            ),
        );

        let paths: Vec<&str> = ser.devices.iter().map(|d| d.path.as_str()).collect();
        out.push(Finding {
            id: "serial_no_dialout".into(),
            domain: Domain::Serial,
            severity: if !ser.devices.is_empty() {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: "Serial port access blocked (user missing `dialout` group or port rw)".into(),
            culprit: "Missing `dialout` group / serial device permissions".into(),
            evidence: vec![format!(
                "in_dialout={}, devices={:?}, user_groups={:?}",
                ser.in_dialout, paths, ser.user_groups
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 2. serial_modemmanager_grab
    if !ser.devices.is_empty() && ser.modem_manager_active {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "serial_stop_modemmanager",
                "Temporarily stop `ModemManager` (revertable)",
                "Prevents ModemManager from probing and locking ESP32/LoRa/u-blox USB-serial adapters.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "systemctl", "stop", "ModemManager"]),
                Some("sudo systemctl start ModemManager".to_string()),
                true,
                Domain::Serial,
                2,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "serial_mm_udev_rule",
                "Add a udev rule (`ID_MM_DEVICE_IGNORE=1`) for permanent USB-serial exclusion",
                "Keeps cellular modems working while stopping ModemManager from probing dev boards.",
                Domain::Serial,
            ),
        );
        let paths: Vec<&str> = ser.devices.iter().map(|d| d.path.as_str()).collect();
        out.push(Finding {
            id: "serial_modemmanager_grab".into(),
            domain: Domain::Serial,
            severity: if situation == Situation::FieldSerial {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: "ModemManager is active alongside attached USB-serial device(s)".into(),
            culprit: "ModemManager port-probing contention".into(),
            evidence: vec![format!(
                "modem_manager_active=true, devices={:?}",
                paths
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 3. serial_usb_errors
    if !ser.usb_serial_errors.is_empty() {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "serial_usb_check_cable",
                "Reseat USB cable, switch to a direct chassis USB port, and check power draw",
                "USB-serial disconnects or over-current events indicate a flaky cable, noisy hub, or brownout.",
                Domain::Serial,
            ),
        );
        out.push(Finding {
            id: "serial_usb_errors".into(),
            domain: Domain::Serial,
            severity: Severity::Error,
            title: format!(
                "USB / serial kernel errors detected ({} event(s))",
                ser.usb_serial_errors.len()
            ),
            culprit: "USB-serial adapter / cable / bus error".into(),
            evidence: ser.usb_serial_errors.iter().take(5).cloned().collect(),
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }
}

// ============================================================================
// 7. Offline Stack Domain Rules (4 deterministic rules)
// ============================================================================

fn evaluate_offline(snap: &Snapshot, situation: Situation, out: &mut Vec<Finding>) {
    let off: &OfflineFacts = &snap.offline;
    let offline_mode = situation == Situation::OfflineAirgapped;
    let ai_mode = situation == Situation::HighLoadAi;

    // 1. ollama_down
    let ollama_expected = off.ollama_installed || offline_mode || ai_mode;
    let ollama_broken = !off.ollama_running || off.ollama_responsive == Some(false);
    if ollama_expected && ollama_broken {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "ollama_start",
                "Start `ollama` daemon",
                "Brings up the local offline LLM server on 127.0.0.1:11434.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "systemctl", "start", "ollama"]),
                None,
                true,
                Domain::Offline,
                4,
            ),
        );
        push_strat(
            &mut strategies,
            strat(
                "ollama_restart",
                "Restart `ollama` daemon",
                "Recovers an unresponsive Ollama HTTP endpoint.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "systemctl", "restart", "ollama"]),
                None,
                true,
                Domain::Offline,
                5,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "ollama_check_logs",
                "Check Ollama logs (`journalctl -u ollama -n 30 --no-pager`)",
                "Verify port 11434 binding and model directory permissions.",
                Domain::Offline,
            ),
        );
        out.push(Finding {
            id: "ollama_down".into(),
            domain: Domain::Offline,
            severity: if offline_mode || ai_mode {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: if off.ollama_running {
                "Ollama daemon is running but not responding on API".into()
            } else {
                "Ollama local AI daemon is not running".into()
            },
            culprit: "Ollama local LLM service".into(),
            evidence: vec![format!(
                "ollama_installed={}, ollama_running={}, ollama_responsive={:?}",
                off.ollama_installed, off.ollama_running, off.ollama_responsive
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 2. tailscaled_down (suppressed in OfflineAirgapped mode)
    if !offline_mode && off.tailscale_installed && !off.tailscaled_active {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            strat(
                "tailscaled_start",
                "Start `tailscaled` service",
                "Restores the Tailscale overlay and any shares reached through it.",
                SafetyTier::ConfirmSudo,
                argv(&["sudo", "systemctl", "start", "tailscaled"]),
                None,
                true,
                Domain::Offline,
                4,
            ),
        );
        push_strat(
            &mut strategies,
            manual_strat(
                "tailscale_check_status",
                "Run `tailscale status` after daemon startup to confirm node login",
                "Expired Tailscale node keys require re-authentication.",
                Domain::Offline,
            ),
        );
        let critical_for_smb =
            smb_targets_tailscale(snap) || situation == Situation::TailscaleRemote;
        out.push(Finding {
            id: "tailscaled_down".into(),
            domain: Domain::Offline,
            severity: if critical_for_smb {
                Severity::Error
            } else {
                Severity::Warning
            },
            title: "Tailscale daemon (`tailscaled`) is inactive".into(),
            culprit: "tailscaled systemd service".into(),
            evidence: vec!["tailscale_installed=true, tailscaled_active=false".into()],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 3. netdoctor_open_fault
    if let Some(fault) = &off.netdoctor_open_fault {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "netdoctor_correlate",
                "Correlate open netdoctor fault with live scan findings",
                "If live network probes are green, netdoctor will close this fault on its next check.",
                Domain::Offline,
            ),
        );
        out.push(Finding {
            id: "netdoctor_open_fault".into(),
            domain: Domain::Offline,
            severity: if offline_mode {
                Severity::Info
            } else {
                Severity::Warning
            },
            title: format!("`netdoctor` has an open fault recorded: {fault}"),
            culprit: "Unresolved netdoctor event log entry".into(),
            evidence: vec![format!("netdoctor_open_fault='{fault}'")],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }

    // 4. kiwix_missing (elevated to Warning in OfflineAirgapped!)
    let kiwix_problem_offline = offline_mode && (!off.kiwix_running || off.kiwix_zim_count == 0);
    let kiwix_installed_idle = off.kiwix_installed && off.kiwix_zim_count > 0 && !off.kiwix_running;
    if kiwix_problem_offline || kiwix_installed_idle {
        let mut strategies = Vec::new();
        push_strat(
            &mut strategies,
            manual_strat(
                "kiwix_start_manual",
                "Start `kiwix-serve` with local `.zim` archive(s) for offline documentation",
                "Ensures Wikipedia/dev docs remain accessible without internet.",
                Domain::Offline,
            ),
        );
        out.push(Finding {
            id: "kiwix_missing".into(),
            domain: Domain::Offline,
            severity: if offline_mode {
                Severity::Warning
            } else {
                Severity::Info
            },
            title: if off.kiwix_zim_count == 0 {
                "No offline Kiwix `.zim` archives found".into()
            } else {
                "Kiwix offline documentation server (`kiwix-serve`) is not running".into()
            },
            culprit: "Offline Kiwix documentation stack".into(),
            evidence: vec![format!(
                "kiwix_installed={}, kiwix_running={}, kiwix_zim_count={}",
                off.kiwix_installed, off.kiwix_running, off.kiwix_zim_count
            )],
            causes: Vec::new(),
            strategies,
            suppressed_by: None,
        });
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        KernelErrorEvent, MeshCandidate, ProcessInfo, SerialDevice, ThermalLockStatus,
    };

    fn healthy_home_snapshot() -> Snapshot {
        let mut snap = Snapshot::default();
        snap.net.iface = Some("wlp2s0".into());
        snap.net.iface_type = InterfaceKind::Wifi;
        snap.net.iface_operstate = Some("UP".into());
        snap.net.nm_running = true;
        snap.net.nm_state = "connected".into();
        snap.net.nm_connectivity = "full".into();
        snap.net.nm_wifi_hw = true;
        snap.net.nm_wifi_enabled = true;
        snap.net.active_connection = Some("HomeDecoProfile".into());
        snap.net.ipv4_addr = Some("192.168.68.55".into());
        snap.net.default_gateway = Some("192.168.68.1".into());
        snap.net.default_route_iface = Some("wlp2s0".into());
        snap.net.route_to_wan_dev = Some("wlp2s0".into());
        snap.net.gateway_ping_ok = Some(true);
        snap.net.gateway_arp_state = Some("REACHABLE".into());
        snap.net.ssid = Some("HomeMesh".into());
        snap.net.bssid = Some("aa:bb:cc:dd:ee:01".into());
        snap.net.wifi_signal_dbm = Some(-55);
        snap.net.mesh_node_name = Some("Office".into());
        snap.net.wan_icmp_ok = Some(true);
        snap.net.wan_https_ok = Some(true);
        snap.net.dns_servers = vec!["1.1.1.1".into(), "9.9.9.9".into()];
        snap.net.dns_stub_ok = Some(true);
        snap.net.dns_direct_ok = Some(true);
        snap.net.tailscale_connected = true;

        snap.storage.root_used_pct = Some(42.0);
        snap.storage.home_used_pct = Some(50.0);
        snap.storage.smb_mount_path = "/home/user/AI-Shared".into();
        snap.storage.smb_remote = Some("//100.101.102.103/AI-Shared".into());
        snap.storage.smb_mounted = true;
        snap.storage.smb_responsive = Some(true);
        snap.storage.smb_over_tailscale = true;

        snap.system.cpu_cores = 4;
        snap.system.load_avg_1m = 0.6;
        snap.system.mem_total_mb = 31_000;
        snap.system.mem_avail_mb = 20_000;
        snap.system.mem_used_pct = 35.0;

        snap.hardware.on_ac_power = Some(true);
        snap.hardware.cpu_temp_c = Some(52.0);
        snap.hardware.thermal_locks.push(ThermalLockStatus {
            unit: "dell-fan-override".into(),
            state: "active".into(),
            expected_active: true,
            locked: true,
        });

        snap.offline.ollama_installed = true;
        snap.offline.ollama_running = true;
        snap.offline.ollama_responsive = Some(true);
        snap.offline.tailscale_installed = true;
        snap.offline.tailscaled_active = true;
        snap
    }

    #[test]
    fn healthy_home_snapshot_emits_zero_problems() {
        let snap = healthy_home_snapshot();
        let report = diagnose(&snap, None);
        assert_eq!(report.situation, Situation::HomeLan);
        assert!(
            report.findings.is_empty(),
            "healthy host should have 0 findings, got {:?}",
            report.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn filtered_icmp_with_working_https_never_calls_wan_down() {
        let mut snap = healthy_home_snapshot();
        snap.net.wan_icmp_ok = Some(false);
        snap.net.wan_https_ok = Some(true);
        let report = diagnose(&snap, None);
        assert!(!report.findings.iter().any(|f| f.id == "wan_down"));
        let info = report
            .findings
            .iter()
            .find(|f| f.id == "icmp_filtered")
            .expect("icmp_filtered advisory should fire");
        assert_eq!(info.severity, Severity::Info);
    }

    #[test]
    fn no_default_route_emits_no_route_and_never_blames_modem() {
        let mut snap = healthy_home_snapshot();
        snap.net.default_gateway = None;
        snap.net.gateway_ping_ok = None;
        snap.net.wan_icmp_ok = Some(false);
        snap.net.wan_https_ok = Some(false);
        snap.net.dns_direct_ok = Some(false);
        let report = diagnose(&snap, None);
        assert!(report.findings.iter().any(|f| f.id == "no_route"));
        assert!(!report.findings.iter().any(|f| f.id == "wan_down"));
    }

    #[test]
    fn magic_dns_failure_blames_tailscale_not_lan_router() {
        let mut snap = healthy_home_snapshot();
        snap.net.dns_servers = vec!["100.100.100.100".into()];
        snap.net.tailscale_magic_dns = true;
        snap.net.dns_stub_ok = Some(false);
        snap.net.dns_direct_ok = Some(true);
        let report = diagnose(&snap, None);
        let f = report
            .findings
            .iter()
            .find(|f| f.id == "tailscale_dns")
            .expect("tailscale_dns should fire");
        assert!(f.culprit.contains("100.100.100.100"));
        assert!(!report.findings.iter().any(|f| f.id == "dns_server_down"));
    }

    #[test]
    fn ethernet_loss_never_emits_wifi_commands() {
        let mut snap = healthy_home_snapshot();
        snap.net.iface = Some("enp0s31f6".into());
        snap.net.iface_type = InterfaceKind::Ethernet;
        snap.net.gateway_loss_pct = Some(15.0);
        snap.net.wifi_signal_dbm = None;
        let report = diagnose(&snap, None);
        let f = report
            .findings
            .iter()
            .find(|f| f.id == "eth_loss")
            .expect("eth_loss should fire");
        assert!(!report.findings.iter().any(|f| f.id == "wifi_loss"));
        for s in &f.strategies {
            if let Some(cmd) = s.display_cmd() {
                assert!(!cmd.contains("wifi"), "Ethernet strategy must not run wifi cmds: {cmd}");
            }
        }
    }

    #[test]
    fn offline_airgapped_suppresses_wan_noise_and_elevates_local_stack() {
        let mut snap = healthy_home_snapshot();
        snap.net.wan_icmp_ok = Some(false);
        snap.net.wan_https_ok = Some(false);
        snap.net.dns_direct_ok = Some(false);
        snap.storage.smb_mounted = false;
        snap.offline.ollama_running = false;
        snap.offline.kiwix_running = false;
        snap.offline.kiwix_zim_count = 0;

        let report = diagnose(&snap, Some(Situation::OfflineAirgapped));
        assert_eq!(report.situation, Situation::OfflineAirgapped);
        assert!(!report.findings.iter().any(|f| f.id == "wan_down"));
        assert!(!report.findings.iter().any(|f| f.id == "smb_unmounted"));
        let ollama = report
            .findings
            .iter()
            .find(|f| f.id == "ollama_down")
            .expect("ollama_down must be elevated in OfflineAirgapped");
        assert_eq!(ollama.severity, Severity::Error);
        let kiwix = report
            .findings
            .iter()
            .find(|f| f.id == "kiwix_missing")
            .expect("kiwix_missing must fire in OfflineAirgapped");
        assert_eq!(kiwix.severity, Severity::Warning);
    }

    #[test]
    fn thermal_lock_drift_is_strictly_read_only_manual_only() {
        let mut snap = healthy_home_snapshot();
        snap.hardware.thermal_locks[0].state = "inactive".into();
        snap.system.failed_units.push("dell-fan-override.service".into());

        let report = diagnose(&snap, None);
        let drift = report
            .findings
            .iter()
            .find(|f| f.id == "thermal_lock_drift")
            .expect("thermal_lock_drift should fire");
        for s in &drift.strategies {
            assert_eq!(s.tier, SafetyTier::ManualOnly);
            assert!(s.cmd.is_none());
            assert!(s.revert.is_none());
        }
        // Protected dell-fan unit must NOT generate a restart command in systemd_failed_units!
        assert!(!report.findings.iter().any(|f| f.id == "systemd_failed_units"));
    }

    #[test]
    fn every_emitted_strategy_across_all_rules_passes_safety_validation() {
        // Construct a maximally faulted snapshot to exercise rules across all 6 domains.
        let mut snap = healthy_home_snapshot();
        snap.net.rfkill_soft_blocked = true;
        snap.net.wifi_signal_dbm = Some(-86);
        snap.net.wifi_power_save = Some(true);
        snap.net.gateway_loss_pct = Some(25.0);
        snap.net.better_bssid = Some(MeshCandidate {
            bssid: "aa:bb:cc:dd:ee:02".into(),
            node_name: Some("Hallway".into()),
            signal_dbm: Some(-52),
            signal_pct: Some(88),
            freq_mhz: Some(5180),
        });
        snap.net.ipv6_present = true;
        snap.net.ipv6_ok = Some(false);
        snap.net.captive_portal_suspected = true;
        snap.net.tailscale_exit_node = Some("exit-1".into());

        snap.storage.root_used_pct = Some(94.0);
        snap.storage.max_inode_pct = Some(92.0);
        snap.storage.journal_disk_mb = Some(900);
        snap.storage.swap_total_mb = 4096;
        snap.storage.swap_used_mb = 3500;
        snap.storage.swap_used_pct = 85.4;
        snap.storage.smb_timed_out = true;
        snap.storage.read_only_mounts.push("/".into());

        snap.system.failed_units.push("cups.service".into());
        snap.system.mem_used_pct = 96.0;
        snap.system.mem_avail_mb = 200;
        snap.system.zombie_count = 15;
        snap.system.load_avg_1m = 12.0;
        snap.system.top_procs.push(ProcessInfo {
            pid: 4242,
            cpu_pct: 180.0,
            mem_pct: 40.0,
            stat: "R".into(),
            comm: "rustc".into(),
        });
        snap.system.kernel_errors.push(KernelErrorEvent {
            category: "iwlwifi".into(),
            count: 6,
            sample: "Microcode SW error detected".into(),
        });
        snap.system.reboot_required = true;

        snap.hardware.cpu_temp_c = Some(92.0);
        snap.hardware.thermal_throttling = true;
        snap.hardware.battery_present = true;
        snap.hardware.on_ac_power = Some(false);
        snap.hardware.battery_pct = Some(9);
        snap.hardware.thermal_locks[0].state = "failed".into();

        snap.serial.devices.push(SerialDevice {
            path: "/dev/ttyUSB0".into(),
            readable: false,
            writable: false,
            group: Some("dialout".into()),
        });
        snap.serial.in_dialout = false;
        snap.serial.modem_manager_active = true;
        snap.serial
            .usb_serial_errors
            .push("usb 1-2: cp210x disconnect".into());

        snap.offline.ollama_running = false;
        snap.offline.ollama_loaded_models.push("qwen2.5:7b".into());
        snap.offline.tailscaled_active = false;
        snap.offline.netdoctor_open_fault = Some("gw_unreachable".into());
        snap.offline.kiwix_installed = true;
        snap.offline.kiwix_zim_count = 2;
        snap.offline.kiwix_running = false;

        let findings = evaluate_rules(&snap, Situation::HomeLan);
        assert!(findings.len() >= 15, "expected rich rule coverage");
        for f in &findings {
            for s in &f.strategies {
                assert!(
                    validate_strategy(s).is_ok(),
                    "finding '{}' emitted invalid strategy '{}'",
                    f.id,
                    s.id
                );
                if s.revert.is_some() || s.requires_sudo {
                    assert_ne!(
                        s.tier,
                        SafetyTier::AutoSafe,
                        "strategy '{}' with revert/sudo must NEVER be AutoSafe",
                        s.id
                    );
                }
            }
        }
    }

    #[test]
    fn gateway_dead_orders_arp_flush_before_router_power_cycle() {
        let mut snap = healthy_home_snapshot();
        snap.net.gateway_ping_ok = Some(false);
        snap.net.gateway_arp_state = Some("FAILED".into());
        snap.net.wan_icmp_ok = Some(false);
        snap.net.wan_https_ok = Some(false);
        snap.net.dns_direct_ok = Some(false);
        snap.net.mesh_node_name = None;

        let report = diagnose(&snap, None);
        let gw = report
            .findings
            .iter()
            .find(|f| f.id == "gateway_dead")
            .expect("gateway_dead should fire");
        let arp_pos = gw
            .strategies
            .iter()
            .position(|s| s.id == "gw_arp_flush")
            .expect("gw_arp_flush strategy expected");
        let power_pos = gw
            .strategies
            .iter()
            .position(|s| s.id == "gw_power_cycle_last")
            .expect("gw_power_cycle_last strategy expected");
        assert!(arp_pos < power_pos, "ARP flush must precede router power-cycle");
    }

    #[test]
    fn classifies_all_six_situations_deterministically() {
        let home = healthy_home_snapshot();
        assert_eq!(classify_situation(&home, None).0, Situation::HomeLan);

        let mut mobile = home.clone();
        mobile.hardware.on_ac_power = Some(false);
        mobile.hardware.battery_status = Some("Discharging".into());
        mobile.net.tailscale_connected = false;
        assert_eq!(classify_situation(&mobile, None).0, Situation::MobileBattery);

        let mut ts_remote = home.clone();
        ts_remote.net.tailscale_exit_node = Some("home-exit".into());
        assert_eq!(classify_situation(&ts_remote, None).0, Situation::TailscaleRemote);

        let mut field = home.clone();
        field.serial.devices.push(SerialDevice {
            path: "/dev/ttyACM0".into(),
            readable: true,
            writable: true,
            group: Some("dialout".into()),
        });
        assert_eq!(classify_situation(&field, None).0, Situation::FieldSerial);

        let mut ai = home.clone();
        ai.offline.ollama_loaded_models.push("qwen2.5:14b".into());
        assert_eq!(classify_situation(&ai, None).0, Situation::HighLoadAi);

        // Idle Ollama daemon (no model loaded) while other programs load the CPU: not AI.
        let mut busy_idle_ollama = home.clone();
        busy_idle_ollama.offline.ollama_running = true;
        busy_idle_ollama.system.cpu_cores = 4;
        busy_idle_ollama.system.load_avg_1m = 3.8;
        busy_idle_ollama.system.mem_used_pct = 70.0;
        assert_ne!(classify_situation(&busy_idle_ollama, None).0, Situation::HighLoadAi);

        let mut airgap = home.clone();
        airgap.net.nm_state = "asleep".into();
        airgap.net.wan_icmp_ok = Some(false);
        airgap.net.wan_https_ok = Some(false);
        airgap.net.dns_direct_ok = Some(false);
        assert_eq!(
            classify_situation(&airgap, None).0,
            Situation::OfflineAirgapped
        );
    }

    #[test]
    fn triggers_core_net_and_storage_failure_rules_accurately() {
        // 1. no_interface
        let mut s = Snapshot::default();
        s.net.nm_running = true;
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "no_interface"));

        // 2. rfkill_hard & nm_down
        let mut s = healthy_home_snapshot();
        s.net.rfkill_hard_blocked = true;
        s.net.nm_running = false;
        s.net.nm_state = "not-running".into();
        let net_f = evaluate_domain(&s, Situation::HomeLan, Domain::Net);
        assert!(net_f.iter().any(|f| f.id == "rfkill_hard"));
        assert!(net_f.iter().any(|f| f.id == "nm_down"));

        // 3. not_associated & no_dhcp (APIPA)
        let mut s = healthy_home_snapshot();
        s.net.ssid = None;
        s.net.bssid = None;
        s.net.ipv4_addr = None;
        s.net.default_gateway = None;
        s.net.nm_state = "disconnected".into();
        s.net.wan_icmp_ok = Some(false);
        s.net.wan_https_ok = Some(false);
        s.net.dns_direct_ok = Some(false);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "not_associated"));

        let mut s = healthy_home_snapshot();
        s.net.ipv4_addr = Some("169.254.12.34".into());
        s.net.is_link_local = true;
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "no_dhcp"));

        // 4. router_hung (ARP REACHABLE + gateway ping failed)
        let mut s = healthy_home_snapshot();
        s.net.mesh_node_name = None;
        s.net.gateway_ping_ok = Some(false);
        s.net.gateway_arp_state = Some("REACHABLE".into());
        s.net.wan_icmp_ok = Some(false);
        s.net.wan_https_ok = Some(false);
        s.net.dns_direct_ok = Some(false);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "router_hung"));

        // 5. satellite_backhaul (Deco satellite with strong RSSI + gateway loss)
        let mut s = healthy_home_snapshot();
        s.net.mesh_node_name = Some("Garage".into());
        s.net.wifi_signal_dbm = Some(-58);
        s.net.gateway_loss_pct = Some(35.0);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "satellite_backhaul"));

        // 6. wan_down (multi-signal failure with healthy gateway)
        let mut s = healthy_home_snapshot();
        s.net.gateway_ping_ok = Some(true);
        s.net.wan_icmp_ok = Some(false);
        s.net.wan_https_ok = Some(false);
        s.net.dns_direct_ok = Some(false);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "wan_down"));

        // 7. dns_blocked, dns_server_down, resolver_stuck, https_blocked
        let mut s = healthy_home_snapshot();
        s.net.wan_https_ok = Some(true);
        s.net.dns_direct_ok = Some(false);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "dns_blocked"));

        let mut s = healthy_home_snapshot();
        s.net.dns_servers = vec!["192.168.68.1".into()];
        s.net.dns_direct_ok = Some(true);
        s.net.dns_stub_ok = Some(false);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "dns_server_down"));

        let mut s = healthy_home_snapshot();
        s.net.dns_servers = vec!["1.1.1.1".into()];
        s.net.dns_direct_ok = Some(true);
        s.net.dns_stub_ok = Some(false);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "resolver_stuck"));

        let mut s = healthy_home_snapshot();
        s.net.wan_https_ok = Some(false);
        s.net.wan_icmp_ok = Some(true);
        assert!(evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .iter()
            .any(|f| f.id == "https_blocked"));

        // 8. smb_tailscale_down & disk_warning
        let mut s = healthy_home_snapshot();
        s.net.tailscale_connected = false;
        s.offline.tailscaled_active = false;
        s.storage.smb_mounted = false;
        s.storage.root_used_pct = Some(84.0);
        let st_f = evaluate_domain(&s, Situation::HomeLan, Domain::Storage);
        assert!(st_f.iter().any(|f| f.id == "smb_tailscale_down"));
        assert!(st_f.iter().any(|f| f.id == "smb_unmounted"));
        assert!(st_f.iter().any(|f| f.id == "disk_warning"));
        // And causal DAG collapses smb_tailscale_down & smb_unmounted under tailscaled_down!
        let full = diagnose(&s, Some(Situation::HomeLan));
        assert!(full.findings.iter().any(|f| f.id == "tailscaled_down"));
        assert!(!full.findings.iter().any(|f| f.id == "smb_unmounted"));
        assert!(full
            .suppressed_findings
            .iter()
            .any(|f| f.id == "smb_unmounted" && f.suppressed_by.as_deref() == Some("tailscaled_down")));
    }

    #[test]
    fn filtered_icmp_100pct_loss_never_fires_wifi_loss_or_eth_loss() {
        // Wi-Fi case: filtered ICMP (100% loss, ok=false) + working HTTPS + 0% gateway loss
        let mut s = healthy_home_snapshot();
        s.net.gateway_loss_pct = Some(0.0);
        s.net.wan_icmp_ok = Some(false);
        s.net.wan_icmp_loss_pct = Some(100.0);
        s.net.wan_https_ok = Some(true);
        let report = diagnose(&s, Some(Situation::HomeLan));
        assert!(!report.findings.iter().any(|f| f.id == "wifi_loss"));
        assert!(!report.findings.iter().any(|f| f.id == "wan_down"));
        assert!(report.findings.iter().any(|f| f.id == "icmp_filtered"));

        // Ethernet case: same filtered ICMP should NOT fire eth_loss either
        s.net.iface = Some("enp0s31f6".into());
        s.net.iface_type = InterfaceKind::Ethernet;
        let report_eth = diagnose(&s, Some(Situation::HomeLan));
        assert!(!report_eth.findings.iter().any(|f| f.id == "eth_loss"));
        assert!(report_eth.findings.iter().any(|f| f.id == "icmp_filtered"));
    }

    #[test]
    fn unconfigured_smb_default_path_never_fires_false_smb_unmounted() {
        let mut s = healthy_home_snapshot();
        s.storage.smb_mount_path = "/home/user/AI-Shared".into();
        s.storage.smb_remote = None;
        s.storage.smb_over_tailscale = false;
        s.storage.smb_mounted = false;
        s.storage.smb_responsive = None;
        let report = diagnose(&s, Some(Situation::HomeLan));
        assert!(
            !report.findings.iter().any(|f| f.id == "smb_unmounted"),
            "default smb_mount_path without configured remote must not trigger smb_unmounted"
        );
    }

    #[test]
    fn tailscale_split_dns_does_not_falsely_blame_tailscale_dns() {
        let mut s = healthy_home_snapshot();
        // Real IRONCLAD-01 `-DefaultRoute` split-DNS (`~ts.net`) with LAN/ISP primary DNS
        s.net.tailscale_magic_dns = true;
        s.net.dns_servers = vec!["192.168.68.52".into(), "75.75.75.75".into()];
        s.net.dns_stub_ok = Some(false);
        s.net.dns_direct_ok = Some(true);
        let report = diagnose(&s, Some(Situation::HomeLan));
        assert!(
            report.findings.iter().any(|f| f.id == "dns_server_down"),
            "expected dns_server_down for failing LAN/ISP DNS under split-DNS"
        );
        assert!(
            !report.findings.iter().any(|f| f.id == "tailscale_dns"),
            "must not blame tailscale_dns when 100.100.100.100 is not the default resolver"
        );
    }

    #[test]
    fn apostrophe_in_profile_name_produces_valid_escaped_revert_argv() {
        let mut s = healthy_home_snapshot();
        s.net.active_connection = Some("Sam's WiFi".into());
        s.net.ipv6_present = true;
        s.net.ipv6_ok = Some(false);
        let f = evaluate_domain(&s, Situation::HomeLan, Domain::Net)
            .into_iter()
            .find(|f| f.id == "ipv6_broken")
            .unwrap();
        let rev = f.strategies[0].revert.as_deref().unwrap();
        let parsed = crate::engine::solver::parse_revert_argv(rev)
            .expect("revert must parse without unterminated quote")
            .expect("revert must parse directly into argv");
        assert_eq!(
            parsed,
            vec!["nmcli", "connection", "modify", "Sam's WiFi", "ipv6.method", "auto"]
        );
    }
}
