//! Causal dependency graph (DAG) that collapses cascading downstream symptoms
//! onto their true upstream root cause while preserving full causal chains.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Domain, Finding, Severity, Snapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeContext {
    Always,
    /// Wi-Fi radio faults only suppress network/SMB symptoms when Ethernet is not the active link.
    NotEthernet,
    /// Tailscale/WAN outages suppress SMB faults only when the SMB target traverses Tailscale.
    SmbOverTailscale,
}

#[derive(Debug, Clone, Copy)]
struct CausalEdge {
    parent: &'static str,
    child: &'static str,
    context: EdgeContext,
}

/// Static directed causal suppression edges (`parent -> child`).
///
/// Transitive suppression is computed automatically: e.g. `rfkill_soft -> no_route -> wan_down`
/// collapses both `no_route` and `wan_down` directly onto the ultimate root `rfkill_soft`.
const CAUSAL_EDGES: &[CausalEdge] = &[
    // Layer 0: No interface at all
    CausalEdge { parent: "no_interface", child: "not_associated", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "no_dhcp", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "no_route", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "gateway_dead", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "router_hung", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "satellite_backhaul", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "captive_portal", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "ipv6_broken", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "no_interface", child: "smb_tailscale_down", context: EdgeContext::Always },

    // Layer 1: Hardware / software RFKILL (Wi-Fi only — never suppresses active Ethernet)
    CausalEdge { parent: "rfkill_hard", child: "rfkill_soft", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "not_associated", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "no_dhcp", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "no_route", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "gateway_dead", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "router_hung", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "satellite_backhaul", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "bad_signal", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "wifi_loss", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "wan_down", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "dns_server_down", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "dns_blocked", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "resolver_stuck", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "tailscale_dns", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "https_blocked", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "captive_portal", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "ipv6_broken", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "smb_stale_mount", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "smb_unmounted", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_hard", child: "smb_tailscale_down", context: EdgeContext::NotEthernet },

    CausalEdge { parent: "rfkill_soft", child: "not_associated", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "no_dhcp", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "no_route", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "gateway_dead", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "router_hung", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "satellite_backhaul", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "bad_signal", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "wifi_loss", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "wan_down", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "dns_server_down", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "dns_blocked", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "resolver_stuck", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "tailscale_dns", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "https_blocked", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "captive_portal", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "ipv6_broken", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "smb_stale_mount", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "smb_unmounted", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "rfkill_soft", child: "smb_tailscale_down", context: EdgeContext::NotEthernet },

    // Layer 2: NetworkManager daemon down
    CausalEdge { parent: "nm_down", child: "not_associated", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "no_dhcp", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "no_route", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "gateway_dead", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "router_hung", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "captive_portal", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "ipv6_broken", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "nm_down", child: "smb_tailscale_down", context: EdgeContext::Always },

    // Layer 3: Link association / DHCP / Routing
    CausalEdge { parent: "not_associated", child: "no_dhcp", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "no_route", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "gateway_dead", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "router_hung", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "satellite_backhaul", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "captive_portal", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "ipv6_broken", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "not_associated", child: "smb_tailscale_down", context: EdgeContext::Always },

    CausalEdge { parent: "no_dhcp", child: "no_route", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "gateway_dead", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "router_hung", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "captive_portal", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "ipv6_broken", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "no_dhcp", child: "smb_tailscale_down", context: EdgeContext::Always },

    CausalEdge { parent: "no_route", child: "gateway_dead", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "router_hung", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "captive_portal", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "ipv6_broken", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "no_route", child: "smb_tailscale_down", context: EdgeContext::Always },

    // Layer 4: VPN / Exit-node hijack & local gateway / mesh backhaul
    CausalEdge { parent: "vpn_hijack", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "vpn_hijack", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "vpn_hijack", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "vpn_hijack", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "vpn_hijack", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "vpn_hijack", child: "smb_tailscale_down", context: EdgeContext::Always },

    CausalEdge { parent: "gateway_dead", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "captive_portal", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "ipv6_broken", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "gateway_dead", child: "smb_tailscale_down", context: EdgeContext::Always },

    CausalEdge { parent: "router_hung", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "router_hung", child: "smb_tailscale_down", context: EdgeContext::Always },

    CausalEdge { parent: "satellite_backhaul", child: "wan_down", context: EdgeContext::Always },
    CausalEdge { parent: "satellite_backhaul", child: "wifi_loss", context: EdgeContext::NotEthernet },
    CausalEdge { parent: "satellite_backhaul", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "satellite_backhaul", child: "smb_stale_mount", context: EdgeContext::Always },
    CausalEdge { parent: "satellite_backhaul", child: "smb_unmounted", context: EdgeContext::Always },
    CausalEdge { parent: "satellite_backhaul", child: "smb_tailscale_down", context: EdgeContext::Always },

    CausalEdge { parent: "bad_signal", child: "wifi_loss", context: EdgeContext::NotEthernet },

    // Layer 5: WAN / Tailscale / Captive Portal / DNS
    CausalEdge { parent: "wan_down", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "wan_down", child: "dns_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "wan_down", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "wan_down", child: "captive_portal", context: EdgeContext::Always },
    CausalEdge { parent: "wan_down", child: "ipv6_broken", context: EdgeContext::Always },
    CausalEdge { parent: "wan_down", child: "smb_tailscale_down", context: EdgeContext::Always },
    CausalEdge { parent: "wan_down", child: "smb_stale_mount", context: EdgeContext::SmbOverTailscale },
    CausalEdge { parent: "wan_down", child: "smb_unmounted", context: EdgeContext::SmbOverTailscale },

    CausalEdge { parent: "tailscaled_down", child: "tailscale_dns", context: EdgeContext::Always },
    CausalEdge { parent: "tailscaled_down", child: "smb_tailscale_down", context: EdgeContext::Always },
    CausalEdge { parent: "tailscaled_down", child: "smb_stale_mount", context: EdgeContext::SmbOverTailscale },
    CausalEdge { parent: "tailscaled_down", child: "smb_unmounted", context: EdgeContext::SmbOverTailscale },

    CausalEdge { parent: "smb_tailscale_down", child: "smb_stale_mount", context: EdgeContext::SmbOverTailscale },
    CausalEdge { parent: "smb_tailscale_down", child: "smb_unmounted", context: EdgeContext::SmbOverTailscale },

    CausalEdge { parent: "captive_portal", child: "https_blocked", context: EdgeContext::Always },
    CausalEdge { parent: "captive_portal", child: "dns_blocked", context: EdgeContext::Always },

    CausalEdge { parent: "tailscale_dns", child: "dns_server_down", context: EdgeContext::Always },
    CausalEdge { parent: "tailscale_dns", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "dns_blocked", child: "resolver_stuck", context: EdgeContext::Always },
    CausalEdge { parent: "dns_server_down", child: "resolver_stuck", context: EdgeContext::Always },

    // Storage / System cross-domain cascades
    CausalEdge { parent: "ro_filesystem", child: "systemd_failed_units", context: EdgeContext::Always },
    CausalEdge { parent: "disk_critical", child: "systemd_failed_units", context: EdgeContext::Always },
    CausalEdge { parent: "inode_exhausted", child: "systemd_failed_units", context: EdgeContext::Always },
    CausalEdge { parent: "memory_pressure", child: "swap_thrashing", context: EdgeContext::Always },
];

/// Deterministic upstream layer precedence (lower = closer to physical/root cause).
pub fn causal_rank(id: &str) -> u16 {
    match id {
        "no_interface" => 10,
        "rfkill_hard" => 20,
        "rfkill_soft" => 25,
        "nm_down" => 30,
        "not_associated" => 40,
        "no_dhcp" => 50,
        "no_route" => 60,
        "vpn_hijack" => 70,
        "gateway_dead" => 80,
        "router_hung" => 85,
        "satellite_backhaul" => 90,
        "bad_signal" => 95,
        "wan_down" => 100,
        "tailscaled_down" => 110,
        "smb_tailscale_down" => 115,
        "captive_portal" => 120,
        "tailscale_dns" => 125,
        "dns_blocked" => 130,
        "dns_server_down" => 135,
        "resolver_stuck" => 140,
        "https_blocked" => 145,
        "wifi_loss" | "eth_loss" => 150,
        "ipv6_broken" => 155,
        "icmp_filtered" => 160,
        "ro_filesystem" => 200,
        "disk_critical" => 205,
        "inode_exhausted" => 210,
        "disk_warning" => 215,
        "journal_bloat" => 220,
        "smb_stale_mount" => 230,
        "smb_unmounted" => 235,
        "memory_pressure" => 300,
        "swap_thrashing" => 305,
        "kernel_hw_errors" => 310,
        "cpu_runaway" => 315,
        "systemd_failed_units" => 320,
        "zombie_buildup" => 325,
        "reboot_required" => 330,
        "thermal_lock_drift" => 400,
        "thermal_throttling" => 405,
        "battery_critical" => 410,
        "serial_usb_errors" => 500,
        "serial_no_dialout" => 505,
        "serial_modemmanager_grab" => 510,
        "ollama_down" => 600,
        "kiwix_missing" => 605,
        "netdoctor_open_fault" => 690,
        _ => 900,
    }
}

/// Returns true if the configured SMB share traverses Tailscale CGNAT (`100.64.0.0/10`).
pub fn smb_targets_tailscale(snap: &Snapshot) -> bool {
    if snap.storage.smb_over_tailscale {
        return true;
    }
    if let Some(remote) = &snap.storage.smb_remote {
        return is_tailscale_cgnat_host(remote);
    }
    false
}

/// Check if an address or UNC path (`//100.101.102.103/AI-Shared` or `*.ts.net`) targets Tailscale.
pub fn is_tailscale_cgnat_host(target: &str) -> bool {
    let trimmed = target.trim().trim_start_matches('/').trim_start_matches('\\');
    let host = trimmed
        .split(['/', '\\', ':'])
        .next()
        .unwrap_or(trimmed);
    if host.to_ascii_lowercase().ends_with(".ts.net") {
        return true;
    }
    let mut parts = host.split('.');
    let (Some(a), Some(b), Some(c), Some(d), None) = (
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next(),
    ) else {
        return false;
    };
    let _ = (c, d);
    a == 100 && (64..=127).contains(&b)
}

fn edge_active(edge: &CausalEdge, snap: &Snapshot) -> bool {
    match edge.context {
        EdgeContext::Always => true,
        EdgeContext::NotEthernet => !snap.net.is_ethernet(),
        EdgeContext::SmbOverTailscale => smb_targets_tailscale(snap),
    }
}

/// Collapse cascading findings into `(root_findings, suppressed_findings)`.
///
/// - Each root finding's `causes` list contains the deduplicated, topologically
///   ordered IDs of every downstream finding it suppressed.
/// - Each suppressed finding carries `suppressed_by = Some(root_id)`.
/// - Independent co-occurring faults across domains remain top-level roots.
pub fn collapse_causal_dag(
    findings: Vec<Finding>,
    snap: &Snapshot,
) -> (Vec<Finding>, Vec<Finding>) {
    if findings.is_empty() {
        return (Vec::new(), Vec::new());
    }

    // Deduplicate by finding ID (keep highest severity if duplicate ever occurred).
    let mut by_id: BTreeMap<String, Finding> = BTreeMap::new();
    for mut f in findings {
        f.causes.clear();
        f.suppressed_by = None;
        match by_id.get(&f.id) {
            Some(existing) if existing.severity >= f.severity => {}
            _ => {
                by_id.insert(f.id.clone(), f);
            }
        }
    }

    let present: BTreeSet<String> = by_id.keys().cloned().collect();

    // Map each child -> best direct parent (lowest causal_rank among present parents).
    let mut direct_parent: BTreeMap<String, String> = BTreeMap::new();
    for edge in CAUSAL_EDGES {
        if !edge_active(edge, snap) {
            continue;
        }
        if present.contains(edge.parent) && present.contains(edge.child) && edge.parent != edge.child
        {
            let replace = match direct_parent.get(edge.child) {
                None => true,
                Some(cur) => {
                    (causal_rank(edge.parent), edge.parent) < (causal_rank(cur), cur.as_str())
                }
            };
            if replace {
                direct_parent.insert(edge.child.to_string(), edge.parent.to_string());
            }
        }
    }

    // Dynamic causal link: correlate historical `netdoctor_open_fault` under any live Net Error/Critical root.
    if present.contains("netdoctor_open_fault") && !direct_parent.contains_key("netdoctor_open_fault")
    {
        let best_net_parent = by_id
            .values()
            .filter(|f| {
                f.domain == Domain::Net
                    && f.severity >= Severity::Error
                    && f.id != "netdoctor_open_fault"
            })
            .min_by_key(|f| (causal_rank(&f.id), f.id.as_str()));
        if let Some(parent) = best_net_parent {
            direct_parent.insert("netdoctor_open_fault".to_string(), parent.id.clone());
        }
    }

    // Resolve each suppressed node transitively to its ultimate unsuppressed root (cycle-safe).
    let mut ultimate_root: BTreeMap<String, String> = BTreeMap::new();
    for id in &present {
        if !direct_parent.contains_key(id) {
            continue;
        }
        let mut cur = id.as_str();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        visited.insert(cur);
        let mut root_candidate: Option<&str> = None;

        while let Some(parent) = direct_parent.get(cur) {
            if !visited.insert(parent.as_str()) {
                // Defensive cycle breaker: pick lowest causal_rank in visited set.
                let min_node = visited
                    .iter()
                    .copied()
                    .min_by_key(|n| (causal_rank(n), *n));
                if min_node == Some(id.as_str()) {
                    root_candidate = None;
                } else {
                    root_candidate = min_node;
                }
                break;
            }
            cur = parent.as_str();
            root_candidate = Some(cur);
        }

        if let Some(root) = root_candidate {
            if root != id.as_str() {
                ultimate_root.insert(id.clone(), root.to_string());
            }
        }
    }

    // Gather downstream causes per root.
    let mut root_causes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (child, root) in &ultimate_root {
        root_causes
            .entry(root.clone())
            .or_default()
            .push(child.clone());
    }
    for children in root_causes.values_mut() {
        children.sort_by(|a, b| (causal_rank(a), a.as_str()).cmp(&(causal_rank(b), b.as_str())));
        children.dedup();
    }

    let mut roots = Vec::new();
    let mut suppressed = Vec::new();
    for (id, mut finding) in by_id {
        if let Some(root_id) = ultimate_root.get(&id) {
            finding.suppressed_by = Some(root_id.clone());
            suppressed.push(finding);
        } else {
            if let Some(children) = root_causes.remove(&id) {
                finding.causes = children;
            }
            roots.push(finding);
        }
    }

    roots.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| causal_rank(&a.id).cmp(&causal_rank(&b.id)))
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.id.cmp(&b.id))
    });

    suppressed.sort_by(|a, b| {
        a.suppressed_by
            .cmp(&b.suppressed_by)
            .then_with(|| causal_rank(&a.id).cmp(&causal_rank(&b.id)))
            .then_with(|| a.id.cmp(&b.id))
    });

    (roots, suppressed)
}

/// Return the ordered causal chain starting at `root_id` followed by all downstream
/// findings suppressed by `root_id` (ordered from nearest to furthest downstream).
pub fn causal_chain(root_id: &str, suppressed: &[Finding]) -> Vec<String> {
    let mut downstream: Vec<&str> = suppressed
        .iter()
        .filter(|f| f.suppressed_by.as_deref() == Some(root_id))
        .map(|f| f.id.as_str())
        .collect();
    downstream.sort_by_key(|id| (causal_rank(id), *id));
    downstream.dedup();

    let mut chain = Vec::with_capacity(1 + downstream.len());
    chain.push(root_id.to_string());
    for id in downstream {
        chain.push(id.to_string());
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::InterfaceKind;

    fn mk_finding(id: &str, domain: Domain, severity: Severity) -> Finding {
        Finding {
            id: id.to_string(),
            domain,
            severity,
            title: id.to_string(),
            culprit: "test".to_string(),
            evidence: vec![],
            causes: vec![],
            strategies: vec![],
            suppressed_by: None,
        }
    }

    #[test]
    fn rfkill_soft_transitively_collapses_net_and_smb_cascade() {
        let mut snap = Snapshot::default();
        snap.net.iface_type = InterfaceKind::Wifi;
        snap.storage.smb_over_tailscale = true;

        let raw = vec![
            mk_finding("smb_stale_mount", Domain::Storage, Severity::Error),
            mk_finding("wan_down", Domain::Net, Severity::Critical),
            mk_finding("dns_server_down", Domain::Net, Severity::Error),
            mk_finding("no_route", Domain::Net, Severity::Error),
            mk_finding("rfkill_soft", Domain::Net, Severity::Error),
        ];

        let (roots, suppressed) = collapse_causal_dag(raw, &snap);
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].id, "rfkill_soft");
        assert_eq!(
            roots[0].causes,
            vec!["no_route", "wan_down", "dns_server_down", "smb_stale_mount"]
        );
        assert_eq!(suppressed.len(), 4);
        for s in &suppressed {
            assert_eq!(s.suppressed_by.as_deref(), Some("rfkill_soft"));
        }

        let chain = causal_chain("rfkill_soft", &suppressed);
        assert_eq!(
            chain,
            vec![
                "rfkill_soft",
                "no_route",
                "wan_down",
                "dns_server_down",
                "smb_stale_mount"
            ]
        );
    }

    #[test]
    fn rfkill_soft_does_not_suppress_active_ethernet_faults() {
        let mut snap = Snapshot::default();
        snap.net.iface_type = InterfaceKind::Ethernet;

        let raw = vec![
            mk_finding("rfkill_soft", Domain::Net, Severity::Warning),
            mk_finding("wan_down", Domain::Net, Severity::Critical),
        ];
        let (roots, suppressed) = collapse_causal_dag(raw, &snap);
        assert_eq!(roots.len(), 2);
        assert!(suppressed.is_empty());
    }

    #[test]
    fn tailscaled_down_suppresses_tailscale_smb_only() {
        let mut snap_ts = Snapshot::default();
        snap_ts.storage.smb_remote = Some("//100.101.102.103/AI-Shared".into());
        let raw = vec![
            mk_finding("tailscaled_down", Domain::Offline, Severity::Error),
            mk_finding("smb_stale_mount", Domain::Storage, Severity::Error),
            mk_finding("smb_unmounted", Domain::Storage, Severity::Warning),
        ];
        let (roots, suppressed) = collapse_causal_dag(raw.clone(), &snap_ts);
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].id, "tailscaled_down");
        assert_eq!(suppressed.len(), 2);

        // Local LAN SMB is NOT suppressed by tailscaled_down.
        let mut snap_lan = Snapshot::default();
        snap_lan.storage.smb_remote = Some("//192.168.68.10/Share".into());
        let (roots_lan, suppressed_lan) = collapse_causal_dag(raw, &snap_lan);
        assert_eq!(roots_lan.len(), 3);
        assert!(suppressed_lan.is_empty());
    }

    #[test]
    fn disk_critical_suppresses_systemd_failed_units_while_preserving_independent_faults() {
        let snap = Snapshot::default();
        let raw = vec![
            mk_finding("disk_critical", Domain::Storage, Severity::Critical),
            mk_finding("systemd_failed_units", Domain::System, Severity::Error),
            mk_finding("serial_no_dialout", Domain::Serial, Severity::Error),
        ];
        let (roots, suppressed) = collapse_causal_dag(raw, &snap);
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].id, "disk_critical");
        assert_eq!(roots[0].causes, vec!["systemd_failed_units"]);
        assert_eq!(roots[1].id, "serial_no_dialout");
        assert_eq!(suppressed.len(), 1);
        assert_eq!(suppressed[0].id, "systemd_failed_units");
        assert_eq!(suppressed[0].suppressed_by.as_deref(), Some("disk_critical"));
    }

    #[test]
    fn tailscale_cgnat_detection_checks_100_64_slash_10() {
        assert!(is_tailscale_cgnat_host("//100.101.102.103/AI-Shared"));
        assert!(is_tailscale_cgnat_host("100.64.0.1"));
        assert!(is_tailscale_cgnat_host("100.127.255.254"));
        assert!(!is_tailscale_cgnat_host("100.63.0.1"));
        assert!(!is_tailscale_cgnat_host("100.128.0.1"));
        assert!(!is_tailscale_cgnat_host("//192.168.68.10/AI-Shared"));
    }
}
