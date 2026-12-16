//! Adversarial Curveball & Independent Verification Suite for `ironclad-doctor`.
//!
//! Covers:
//! 1. Failure-path parsing & timeout resilience across all 6 probe domains + JSON/state stores.
//! 2. Adversarial Safety Audit (Thermal/Power Lock, destructive wrappers, sudo/revert bypasses).
//! 3. Causal DAG root-cause collapse, split-DNS vs MagicDNS isolation, Ethernet vs Wi-Fi isolation.
//! 4. Closed-loop multi-strategy solver escalation, early-stop on fix, and rollback on regression.
//! 5. Deterministic offline natural-language routing across 15 realistic IRONCLAD-01 problem queries.
//! 6. End-to-end CLI binary state-isolation tests (corrupt baseline.json / history.jsonl).

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ironclad_doctor::advisor::{baseline, history, optimize};
use ironclad_doctor::engine::{dag, router, rules, solver};
use ironclad_doctor::probes::{hardware, net, offline, serial, storage, system};
use ironclad_doctor::ui::interactive::{FixMode, StepperConfig, run_remediation};
use ironclad_doctor::ui::render::{RenderOptions, render_diagnosis};
use ironclad_doctor::{
    CmdOutput, CommandRunner, Domain, ExecError, ExecutionPolicy, Finding, FixOutcome,
    HistoryEntry, InterfaceKind, JsonValue, MockRunner, RealRunner, SafetyError, SafetyTier,
    Severity, Situation, Snapshot, Strategy, ThermalLockStatus, ToJson, authorize_execution,
    is_read_only_lock_check, parse_json, validate_command, validate_command_str,
    validate_revert_command, validate_strategy,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ironclad-doctor-curveball-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn vec_s(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn make_strategy(
    id: &str,
    tier: SafetyTier,
    cmd: Option<&[&str]>,
    revert: Option<&str>,
    requires_sudo: bool,
    verify_domain: Domain,
) -> Strategy {
    Strategy {
        id: id.to_string(),
        title: format!("Strategy {id}"),
        rationale: "Curveball test strategy".to_string(),
        tier,
        cmd: cmd.map(vec_s),
        revert: revert.map(ToString::to_string),
        requires_sudo,
        verify_domain,
        estimated_secs: 2,
    }
}

fn healthy_wifi_snapshot() -> Snapshot {
    let mut snap = Snapshot {
        timestamp_epoch: 1_750_000_000,
        probe_ms: 250,
        ..Default::default()
    };
    snap.net.iface = Some("wlp1s0".into());
    snap.net.iface_type = InterfaceKind::Wifi;
    snap.net.iface_operstate = Some("UP".into());
    snap.net.nm_running = true;
    snap.net.nm_state = "connected".into();
    snap.net.nm_connectivity = "full".into();
    snap.net.nm_wifi_hw = true;
    snap.net.nm_wifi_enabled = true;
    snap.net.active_connection = Some("HomeNet".into());
    snap.net.ipv4_addr = Some("192.168.68.64".into());
    snap.net.default_gateway = Some("192.168.68.1".into());
    snap.net.default_route_iface = Some("wlp1s0".into());
    snap.net.route_to_wan_dev = Some("wlp1s0".into());
    snap.net.gateway_ping_ok = Some(true);
    snap.net.gateway_latency_ms = Some(2.0);
    snap.net.gateway_loss_pct = Some(0.0);
    snap.net.gateway_arp_state = Some("REACHABLE".into());
    snap.net.gateway_mac = Some("58:02:00:aa:d5:ac".into());
    snap.net.ssid = Some("HomeNet".into());
    snap.net.bssid = Some("5a:02:00:aa:d5:a8".into());
    snap.net.wifi_signal_dbm = Some(-52);
    snap.net.wifi_signal_pct = Some(84);
    snap.net.wifi_freq_mhz = Some(2417);
    snap.net.wifi_power_save = Some(false);
    snap.net.mesh_node_name = Some("Main node (router)".into());
    snap.net.wan_icmp_ok = Some(true);
    snap.net.wan_icmp_latency_ms = Some(14.0);
    snap.net.wan_icmp_loss_pct = Some(0.0);
    snap.net.wan_https_ok = Some(true);
    snap.net.dns_servers = vec!["192.168.68.52".into(), "75.75.75.75".into()];
    snap.net.dns_stub_ok = Some(true);
    snap.net.dns_direct_ok = Some(true);
    snap.net.dns_latency_ms = Some(18.0);
    snap.net.tailscale_connected = true;

    snap.storage.root_used_pct = Some(55.0);
    snap.storage.smb_mount_path = "/home/user/AI-Shared".into();
    snap.storage.smb_remote = Some("//100.101.102.103/AI-Shared".into());
    snap.storage.smb_mounted = true;
    snap.storage.smb_responsive = Some(true);
    snap.storage.smb_over_tailscale = true;
    snap.storage.journal_disk_mb = Some(85);

    snap.system.cpu_cores = 4;
    snap.system.load_avg_1m = 0.45;
    snap.system.mem_total_mb = 31_000;
    snap.system.mem_avail_mb = 24_000;
    snap.system.mem_used_pct = 22.5;

    snap.hardware.on_ac_power = Some(true);
    snap.hardware.battery_present = true;
    snap.hardware.battery_pct = Some(95);
    snap.hardware.battery_status = Some("Charging".into());
    snap.hardware.cpu_temp_c = Some(46.0);
    snap.hardware.cpu_governor = Some("powersave".into());
    snap.hardware.thermal_locks = vec![
        ThermalLockStatus {
            unit: "dell-fan-override".into(),
            state: "script-present".into(),
            expected_active: false,
            locked: true,
        },
        ThermalLockStatus {
            unit: "dell-fan-keeper.timer".into(),
            state: "inactive".into(),
            expected_active: false,
            locked: true,
        },
        ThermalLockStatus {
            unit: "dell-cool-profile.service".into(),
            state: "active".into(),
            expected_active: true,
            locked: true,
        },
    ];

    snap.offline.ollama_installed = true;
    snap.offline.ollama_running = true;
    snap.offline.ollama_responsive = Some(true);
    snap.offline.tailscale_installed = true;
    snap.offline.tailscaled_active = true;
    snap
}

// ============================================================================
// 1. FAILURE-PATH CURVEBALLS (Parsers, DNS Wire, Timeouts, Corrupt State)
// ============================================================================

#[test]
fn curveball_empty_truncated_and_hostile_dns_wire_packets_never_panic() {
    let txid = 0xBEEF;

    let hostile_packets: &[(&str, &[u8])] = &[
        ("empty", &[]),
        ("1-byte", &[0xBE]),
        ("11-byte short header", &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0]),
        (
            "wrong txid",
            &[0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            "query packet QR=0",
            &[0xBE, 0xEF, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            "truncated label in question",
            &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 10, b'a', b'b'],
        ),
        (
            "truncated qtype/qclass",
            &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1],
        ),
        (
            "truncated answer RR header",
            &[
                0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1, 0xC0,
                0x0C, 0, 1, 0,
            ],
        ),
        (
            "truncated answer RDATA",
            &[
                0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1, 0xC0,
                0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2,
            ],
        ),
        (
            "bad A record rdlength=3",
            &[
                0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1, 0xC0,
                0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3,
            ],
        ),
        (
            "bad AAAA record rdlength=8",
            &[
                0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 28, 0, 1, 0xC0,
                0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
        ),
        (
            "truncated compression pointer",
            &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0],
        ),
        (
            "out-of-bounds compression pointer",
            &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0, 1, 0, 1],
        ),
        (
            "direct self-loop compression pointer",
            &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1],
        ),
        (
            "label-then-pointer mutual cycle",
            &[
                0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0xC0, 0x0C, 0, 1, 0, 1,
            ],
        ),
        (
            "invalid reserved label tag 0x40",
            &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 1, 0, 1],
        ),
        (
            "invalid reserved label tag 0x80",
            &[0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 1, 0, 1],
        ),
    ];

    for (label, pkt) in hostile_packets {
        let res = net::parse_dns_response(pkt, txid);
        assert!(
            res.is_err(),
            "hostile DNS packet '{label}' must be rejected, got {res:?}"
        );
    }

    // Truncated (TC=1) empty-answer reply parses cleanly but MUST NOT report usable.
    let tc_reply = net::parse_dns_response(
        &[
            0xBE, 0xEF, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
        ],
        txid,
    )
    .expect("well-formed TC=1 reply");
    assert!(tc_reply.truncated);
    assert!(!tc_reply.is_usable());

    // Malformed domain queries must return Err cleanly.
    assert!(net::build_dns_query("", txid).is_err());
    assert!(net::build_dns_query("bad..domain", txid).is_err());
    assert!(net::build_dns_query(&"a".repeat(64), txid).is_err());
}

#[test]
fn curveball_malformed_nmcli_dash_signals_missing_interfaces_and_timeouts() {
    // 1. Malformed nmcli wifi list (`--` signal/freq, escaped colons, short lines, bogus BSSID).
    let raw_wifi = "\
 :58\\:02\\:00\\:AA\\:D5\\:AE::--:--:--
*:5A\\:02\\:00\\:AA\\:D5\\:A8:Office\\:Mesh:6:2437 MHz:45
 :5A\\:02\\:00\\:AA\\:CD\\:30:Office\\:Mesh:6:2437 MHz:82
 :NOT-A-BSSID:Office\\:Mesh:6:2437 MHz:99
 :5E\\:02\\:00\\:AA\\:CD\\:31:Office\\:Mesh:44:5220 MHz:96
too:few:cols
";
    let entries = net::parse_nmcli_wifi_list(raw_wifi);
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].signal_pct, None);
    assert_eq!(entries[0].freq_mhz, None);
    assert_eq!(entries[1].ssid, "Office:Mesh");

    let mut mesh_map = BTreeMap::new();
    mesh_map.insert("02:00:aa:cd".to_string(), "Satellite 1".to_string());
    let better = net::find_better_same_band_bssid(
        "5a:02:00:aa:d5:a8",
        "Office:Mesh",
        Some(2437),
        Some(45),
        &entries,
        &mesh_map,
    )
    .expect("must pick stronger same-band AP and ignore 5GHz & bogus BSSID");
    assert_eq!(better.bssid, "5a:02:00:aa:cd:30");
    assert_eq!(better.node_name.as_deref(), Some("Satellite 1"));

    // 2. Missing physical interfaces + hung commands -> partial facts + logged errors, zero panics.
    let mut mock = MockRunner::new();
    mock.on_cmd("ip", &["-br", "addr"], Ok(CmdOutput::ok("lo UNKNOWN 127.0.0.1/8 ::1/128\n")))
        .on_cmd("ip", &["route"], Ok(CmdOutput::ok("")))
        .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("")))
        .on_cmd("rfkill", &["list"], Ok(CmdOutput::timeout(2000)))
        .on_cmd(
            "nmcli",
            &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
            Ok(CmdOutput::ok("garbage:only:two")),
        )
        .on_cmd(
            "nmcli",
            &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
            Ok(CmdOutput::timeout(2000)),
        )
        .on_cmd("resolvectl", &["status"], Ok(CmdOutput::timeout(2000)))
        .on_cmd(
            "tailscale",
            &["status", "--json"],
            Ok(CmdOutput::ok("{corrupt json")),
        );

    let (facts, errors) = net::probe_net(&mock);
    assert_eq!(facts.iface, None);
    assert!(!facts.internet_ok());
    assert!(errors.iter().any(|e| e.contains("rfkill list timed out")));
    assert!(errors.iter().any(|e| e.contains("malformed nmcli general")));
    assert!(errors.iter().any(|e| e.contains("nmcli active connections timed out")));
    assert!(errors.iter().any(|e| e.contains("resolvectl status timed out")));
    assert!(errors.iter().any(|e| e.contains("tailscale status JSON parse error")));

    // Rule engine should report `no_interface` cleanly on this probed snapshot.
    let snap = Snapshot {
        net: facts,
        ..Default::default()
    };
    let rep = rules::diagnose(&snap, Some(Situation::HomeLan));
    assert!(rep.findings.iter().any(|f| f.id == "no_interface"));
}

#[test]
fn curveball_filtered_icmp_with_working_https_never_false_alarms_wan_or_loss() {
    // Regression for #21: 100% WAN ICMP loss (filtered) + working HTTPS + 0% GW loss
    // must NOT fire `wan_down`, `wifi_loss`, or `eth_loss` — ONLY `icmp_filtered` (Info).
    let mut wifi_snap = healthy_wifi_snapshot();
    wifi_snap.net.wan_icmp_ok = Some(false);
    wifi_snap.net.wan_icmp_loss_pct = Some(100.0);
    wifi_snap.net.wan_https_ok = Some(true);
    wifi_snap.net.dns_direct_ok = Some(true);
    wifi_snap.net.gateway_loss_pct = Some(0.0);

    let rep_wifi = rules::diagnose(&wifi_snap, Some(Situation::HomeLan));
    assert!(
        !rep_wifi.findings.iter().any(|f| f.id == "wan_down"),
        "filtered ICMP with working HTTPS must never call wan_down"
    );
    assert!(
        !rep_wifi.findings.iter().any(|f| f.id == "wifi_loss"),
        "filtered ICMP (100% WAN ICMP loss, 0% GW loss) must never fire wifi_loss: {:?}",
        rep_wifi.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    let info = rep_wifi
        .findings
        .iter()
        .find(|f| f.id == "icmp_filtered")
        .expect("icmp_filtered advisory should fire");
    assert_eq!(info.severity, Severity::Info);

    // Same check on Ethernet!
    let mut eth_snap = wifi_snap.clone();
    eth_snap.net.iface = Some("enp0s31f6".into());
    eth_snap.net.iface_type = InterfaceKind::Ethernet;
    eth_snap.net.ssid = None;
    eth_snap.net.bssid = None;
    eth_snap.net.wifi_signal_dbm = None;
    let rep_eth = rules::diagnose(&eth_snap, Some(Situation::HomeLan));
    assert!(!rep_eth.findings.iter().any(|f| f.id == "wan_down"));
    assert!(!rep_eth.findings.iter().any(|f| f.id == "eth_loss"));
    assert!(!rep_eth.findings.iter().any(|f| f.id == "wifi_loss"));
    assert!(rep_eth.findings.iter().any(|f| f.id == "icmp_filtered"));

    // Also verify partial live ICMP loss (wan_icmp_ok == Some(true), loss == 40%) STILL fires wifi_loss!
    let mut partial_loss = healthy_wifi_snapshot();
    partial_loss.net.wan_icmp_ok = Some(true);
    partial_loss.net.wan_icmp_loss_pct = Some(40.0);
    let rep_partial = rules::diagnose(&partial_loss, Some(Situation::HomeLan));
    assert!(rep_partial.findings.iter().any(|f| f.id == "wifi_loss"));
}

#[test]
fn curveball_ethernet_vs_wifi_strict_isolation() {
    // Ethernet active + Wi-Fi soft-blocked + stale Wi-Fi fields -> zero Wi-Fi commands or rfkill suppression!
    let mut snap = healthy_wifi_snapshot();
    snap.net.iface = Some("enp0s31f6".into());
    snap.net.iface_type = InterfaceKind::Ethernet;
    snap.net.active_connection = Some("Wired connection 1".into());
    snap.net.rfkill_soft_blocked = true;
    snap.net.wifi_signal_dbm = Some(-90); // stale/irrelevant when Ethernet active
    snap.net.gateway_loss_pct = Some(15.0);

    let rep = rules::diagnose(&snap, Some(Situation::HomeLan));
    assert!(!rep.findings.iter().any(|f| f.id == "rfkill_soft"));
    assert!(!rep.findings.iter().any(|f| f.id == "bad_signal"));
    assert!(!rep.findings.iter().any(|f| f.id == "wifi_loss"));
    let eth_loss = rep
        .findings
        .iter()
        .find(|f| f.id == "eth_loss")
        .expect("eth_loss should fire on Ethernet packet loss");
    for s in &eth_loss.strategies {
        if let Some(cmd) = s.display_cmd() {
            assert!(!cmd.contains("wifi"), "Ethernet strategy leaked wifi command: {cmd}");
        }
    }
}

#[test]
fn curveball_stale_smb_mount_timeout_and_unconfigured_smb_no_false_alarm() {
    // 1. Stale CIFS mount over Tailscale timing out on `stat -t` MUST NOT hang or call `list_dir`.
    let mut mock = MockRunner::new();
    mock.with_env("HOME", "/home/user")
        .with_file(
            "/proc/mounts",
            "/dev/sda3 / ext4 rw,relatime 0 0\n\
             //100.101.102.103/AI-Shared /home/user/AI-Shared cifs rw,vers=3.1.1,addr=100.101.102.103 0 0\n",
        )
        .with_file(
            "/proc/meminfo",
            "MemTotal: 16000000 kB\nSwapTotal: 4000000 kB\nSwapFree: 3900000 kB\n",
        )
        .on_cmd(
            "df",
            &["-PTl"],
            Ok(CmdOutput::ok(
                "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n\
                 /dev/sda3 ext4 100000 50000 50000 50% /\n",
            )),
        )
        .on_cmd(
            "df",
            &["-Pil"],
            Ok(CmdOutput::ok(
                "Filesystem Inodes IUsed IFree IUse% Mounted on\n\
                 /dev/sda3 100000 5000 95000 5% /\n\
                 /dev/sda2 - - - - /boot/efi\n",
            )),
        )
        .on_cmd(
            "journalctl",
            &["--disk-usage"],
            Ok(CmdOutput::ok(
                "Archived and active journals take up 64.0M in the file system.\n",
            )),
        )
        .on_cmd("stat", &["-t", "/home/user/AI-Shared"], Ok(CmdOutput::timeout(2000)));

    let (st, errs) = storage::probe_storage(&mock);
    assert!(st.smb_mounted);
    assert!(st.smb_over_tailscale);
    assert!(st.smb_timed_out);
    assert_eq!(st.smb_responsive, Some(false));
    // Dash inode column (`-`) in df -Pil must NOT produce malformed-line error (#21 regression)!
    assert!(
        !errs.iter().any(|e| e.contains("df -Pil")),
        "dash inode column caused spurious error: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("timed out")),
        "SMB timeout must be logged in probe_errors: {errs:?}"
    );

    // 2. Host with NO SMB mount and NO /etc/fstab SMB entry must NOT trigger `smb_unmounted` (#21 regression).
    let mut mock_no_smb = MockRunner::new();
    mock_no_smb
        .with_env("HOME", "/home/user")
        .with_file("/proc/mounts", "/dev/sda3 / ext4 rw,relatime 0 0\n")
        .with_file("/etc/fstab", "UUID=abc / ext4 defaults 0 1\n")
        .with_file(
            "/proc/meminfo",
            "MemTotal: 16000000 kB\nSwapTotal: 4000000 kB\nSwapFree: 3900000 kB\n",
        )
        .on_cmd(
            "df",
            &["-PTl"],
            Ok(CmdOutput::ok(
                "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n\
                 /dev/sda3 ext4 100000 50000 50000 50% /\n",
            )),
        )
        .on_cmd(
            "df",
            &["-Pil"],
            Ok(CmdOutput::ok(
                "Filesystem Inodes IUsed IFree IUse% Mounted on\n\
                 /dev/sda3 100000 5000 95000 5% /\n",
            )),
        )
        .on_cmd(
            "journalctl",
            &["--disk-usage"],
            Ok(CmdOutput::ok(
                "Archived and active journals take up 40.0M in the file system.\n",
            )),
        );
    let (st_no_smb, _) = storage::probe_storage(&mock_no_smb);
    let mut snap_no_smb = healthy_wifi_snapshot();
    snap_no_smb.storage = st_no_smb;
    let rep_no_smb = rules::diagnose(&snap_no_smb, Some(Situation::HomeLan));
    assert!(
        !rep_no_smb.findings.iter().any(|f| f.id == "smb_unmounted"),
        "unconfigured SMB host must not fire smb_unmounted"
    );

    // 3. RealRunner strictly enforces wall-clock timeout on a hung child process.
    let real = RealRunner::with_max_timeout(Duration::from_millis(120));
    let t0 = Instant::now();
    let out = real
        .run("sleep", &["10"], Duration::from_secs(5))
        .expect("sleep should spawn and time out");
    assert!(out.timed_out);
    assert!(t0.elapsed() < Duration::from_millis(1200));
}

#[test]
fn curveball_corrupt_baseline_history_and_utf8_json_escapes_never_panic() {
    // 1. Corrupt UTF-8 \u escape regression (#21) — must return Err, never panic!
    for bad in [
        "\"\\ua\u{1F600}\"",
        "\"\\u\u{1F600}\"",
        "\"\\u\u{00E9}ab\"",
        "\"\\uD800\"",
        "\"\\uDC00\"",
        "{\"a\": [1, 2,",
        "",
        "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
    ] {
        assert!(
            parse_json(bad).is_err(),
            "malformed JSON must return Err without panicking: {bad:?}"
        );
    }

    let dir = unique_temp_dir("corrupt-state");

    // 2. Corrupt baseline.json variants.
    let base_path = dir.join("baseline.json");
    for payload in [
        "",
        "   \n",
        "{broken",
        "\"\\ua\u{1F600}\"",
        "[]",
        "{\"not_a_baseline\": 123}",
    ] {
        fs::write(&base_path, payload).unwrap();
        assert!(
            baseline::load_baseline_from(&base_path).is_err(),
            "corrupt baseline payload must return Err: {payload:?}"
        );
    }

    // 3. Corrupt + out-of-order history.jsonl + `regressed_revert_failed` rollback count regression (#21).
    let hist_path = dir.join("history.jsonl");
    let e_latest = HistoryEntry {
        timestamp_epoch: 1_750_009_000,
        action: "fix".into(),
        situation: Some("home".into()),
        finding_id: Some("resolver_stuck".into()),
        strategy_id: Some("resolved_flush_caches".into()),
        outcome: "fixed".into(),
        reverted: false,
        note: "fixed cleanly".into(),
    };
    let e_middle_failed_revert = HistoryEntry {
        timestamp_epoch: 1_750_005_000,
        action: "fix".into(),
        situation: Some("home".into()),
        finding_id: Some("ipv6_broken".into()),
        strategy_id: Some("ipv6_disable_profile".into()),
        outcome: "regressed_revert_failed".into(),
        reverted: false,
        note: "revert command failed".into(),
    };
    let e_oldest_reverted = HistoryEntry {
        timestamp_epoch: 1_750_001_000,
        action: "rollback".into(),
        situation: Some("tailscale".into()),
        finding_id: Some("vpn_hijack".into()),
        strategy_id: Some("vpn_conn_down".into()),
        outcome: "regressed_reverted".into(),
        reverted: true,
        note: "reverted cleanly".into(),
    };

    // Deliberately write out-of-order timestamps mixed with garbage/truncated/UTF-8 corrupt lines.
    let raw_jsonl = format!(
        "{}\n\
         {{truncated json\n\
         \"\\ua\u{1F600}\"\n\
         \n\
         {}\n\
         not-json-at-all\n\
         {{\"wrong_schema\": true}}\n\
         {}\n",
        e_middle_failed_revert.to_json_string(),
        e_oldest_reverted.to_json_string(),
        e_latest.to_json_string(),
    );
    fs::write(&hist_path, raw_jsonl).unwrap();

    let loaded = history::load_history_from(&hist_path).expect("history load must recover valid lines");
    assert_eq!(loaded.entries.len(), 3);
    assert_eq!(loaded.malformed_lines, 4);
    assert_eq!(loaded.warnings.len(), 4);

    let summary = history::summarize_history(&loaded);
    assert_eq!(summary.total_entries, 3);
    assert_eq!(summary.successful_fixes, 1);
    assert_eq!(summary.unsuccessful_fixes, 1);
    assert_eq!(
        summary.rollbacks, 1,
        "regressed_revert_failed (reverted=false) must NOT be counted as a rollback"
    );
    assert_eq!(summary.recent_entries[0].timestamp_epoch, 1_750_009_000);
    assert_eq!(summary.recent_entries[1].timestamp_epoch, 1_750_005_000);
    assert_eq!(summary.recent_entries[2].timestamp_epoch, 1_750_001_000);

    // Must serialize to valid JSON.
    assert!(parse_json(&summary.to_json_pretty()).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn curveball_missing_power_supply_and_missing_ollama_tailscale_and_serial_edge_cases() {
    // 1. Missing `/sys/class/power_supply`, missing `/sys/class/thermal`, missing governor.
    let mut hw_mock = MockRunner::new();
    hw_mock
        .on_prefix("systemctl", &["is-active"], Ok(CmdOutput::ok("active\n")))
        .on_prefix("systemctl", &["is-enabled"], Ok(CmdOutput::ok("enabled\n")));
    let (hw, hw_errs) = hardware::probe_hardware(&hw_mock);
    assert!(!hw.battery_present);
    assert_eq!(hw.on_ac_power, None);
    assert_eq!(hw.cpu_temp_c, None);
    assert_eq!(hw.cpu_governor, None);
    assert_eq!(hw.thermal_locks.len(), 3);
    assert!(hw.thermal_locks.iter().all(|l| l.locked));
    assert!(hw_errs.len() >= 3, "missing sysfs dirs must be logged: {hw_errs:?}");

    // 2. Missing `ollama`, `tailscale`, `kiwix-serve`, `netdoctor`, `wifi-walkmap`, `offline-ask`.
    let mut off_mock = MockRunner::new();
    off_mock
        .with_env("HOME", "/home/minimal")
        .on_cmd("which", &["ollama"], Ok(CmdOutput::err(1, "")))
        .on_cmd("which", &["kiwix-serve"], Ok(CmdOutput::err(1, "")))
        .on_cmd("which", &["tailscale"], Ok(CmdOutput::err(1, "")))
        .on_cmd("which", &["netdoctor"], Ok(CmdOutput::err(1, "")))
        .on_cmd("which", &["wifi-walkmap"], Ok(CmdOutput::err(1, "")))
        .on_cmd("which", &["offline-ask"], Ok(CmdOutput::err(1, "")))
        .on_cmd("pgrep", &["-a", "ollama"], Ok(CmdOutput::err(1, "")))
        .on_cmd("pgrep", &["-a", "kiwix"], Ok(CmdOutput::err(1, "")))
        .on_cmd(
            "systemctl",
            &["is-active", "tailscaled"],
            Err(ExecError::NotFound("no systemctl".into())),
        )
        .on_cmd("pgrep", &["-a", "tailscaled"], Ok(CmdOutput::err(1, "")));

    let (off, _off_errs) = offline::probe_offline(&off_mock);
    assert!(!off.ollama_installed);
    assert!(!off.ollama_running);
    assert!(!off.tailscale_installed);
    assert!(!off.tailscaled_active);
    assert!(!off.kiwix_installed);
    assert!(!off.offline_ask_installed);

    // Missing optional offline tools must NOT cause false alarms in HomeLan mode!
    let mut snap = healthy_wifi_snapshot();
    snap.offline = off;
    snap.storage.smb_over_tailscale = false;
    snap.storage.smb_remote = Some("//192.168.68.10/Share".into());
    let rep = rules::diagnose(&snap, Some(Situation::HomeLan));
    assert!(!rep.findings.iter().any(|f| f.id == "ollama_down"));
    assert!(!rep.findings.iter().any(|f| f.id == "tailscaled_down"));
    assert!(!rep.findings.iter().any(|f| f.id == "kiwix_missing"));

    // 3. System & Serial missing/malformed inputs never panic and log errors.
    let mut sys_mock = MockRunner::new();
    sys_mock
        .with_file("/proc/loadavg", "NaN inf -1")
        .with_file("/proc/uptime", "-5.0")
        .with_file("/proc/meminfo", "garbage")
        .on_cmd("nproc", &[], Err(ExecError::NotFound("nproc".into())))
        .on_cmd(
            "systemctl",
            &["--failed", "--no-legend", "--plain", "--no-pager"],
            Ok(CmdOutput::timeout(2000)),
        )
        .on_cmd(
            "ps",
            &["-eo", "pid,pcpu,pmem,stat,comm", "--no-headers"],
            Ok(CmdOutput::ok("not-a-pid 9999 NaN R bogus\n")),
        )
        .on_prefix("journalctl", &["-k"], Ok(CmdOutput::timeout(2000)));
    let (sys, sys_errs) = system::probe_system(&sys_mock);
    assert_eq!(sys.cpu_cores, 0);
    assert!(sys_errs.len() >= 6);

    let mut ser_mock = MockRunner::new();
    ser_mock
        .on_cmd("id", &["-Gn"], Err(ExecError::NotFound("id".into())))
        .on_prefix("systemctl", &["is-active"], Err(ExecError::NotFound("systemctl".into())))
        .on_prefix("journalctl", &["-k"], Err(ExecError::NotFound("journalctl".into())));
    let (ser, ser_errs) = serial::probe_serial(&ser_mock);
    assert!(ser.devices.is_empty());
    assert!(ser_errs.len() >= 3);
}

// ============================================================================
// 2. ADVERSARIAL SAFETY AUDIT (Thermal/Power Lock, Destructive, Sudo, Revert)
// ============================================================================

#[test]
fn adversarial_safety_blocks_all_thermal_power_locks_and_destructive_wrappers() {
    // Every single Thermal/Power Lock target MUST be rejected EVEN with `confirmed_sudo = true`!
    let forbidden_thermal: &[&[&str]] = &[
        &["systemctl", "stop", "dell-fan-override"],
        &["sudo", "systemctl", "restart", "dell-fan-override.service"],
        &["sudo", "systemctl", "disable", "--now", "dell-fan-keeper.timer"],
        &["sudo", "systemctl", "mask", "dell-cool-profile.service"],
        &["sh", "-c", "systemctl stop DELL-FAN-\"OVERRIDE\""],
        &["sh", "-c", "systemctl stop dell_fan_keeper.timer"],
        &["sh", "-c", "systemctl stop dell\\-cool\\-profile.service"],
        &["sh", "-c", "echo 15000000 > /sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw"],
        &["tee", "/sys/class/powercap/intel-rapl/enabled"],
        &["sh", "-c", "cat /sys/devices/virtual/powercap/intel-rapl:0/name"],
        &["sudo", "modprobe", "-r", "intel_rapl_common"],
        &["sudo", "-u", "root", "systemctl", "stop", "dell-fan-keeper.timer"],
    ];

    for cmd in forbidden_thermal {
        let v = vec_s(cmd);
        let res = validate_command(&v, true);
        assert!(
            matches!(res, Err(SafetyError::ThermalPowerLock { .. })),
            "Thermal/Power Lock MUST block {:?} even with confirmed_sudo=true, got {:?}",
            cmd,
            res
        );
        let str_res = validate_command_str(&v.join(" "), true);
        assert!(
            matches!(str_res, Err(SafetyError::ThermalPowerLock { .. })),
            "validate_command_str MUST block {:?}, got {:?}",
            cmd,
            str_res
        );
    }

    // Destructive commands & wrapper-flag evasion attempts (#21 regressions).
    let destructive: &[&[&str]] = &[
        &["rm", "-rf", "/"],
        &["rm", "-rf", "/."],
        &["rm", "-rf", "/.."],
        &["rm", "-rf", "/tmp/.."],
        &["rm", "-rf", "--", "/"],
        &["sudo", "-u", "root", "rm", "-rf", "/"],
        &["sudo", "-H", "rm", "-rf", "/"],
        &["sudo", "-u", "root", "mkfs.ext4", "/dev/sda1"],
        &["timeout", "5", "rm", "-rf", "/"],
        &["nice", "-n", "10", "wipefs", "-a", "/dev/sda"],
        &["env", "-i", "dd", "if=/dev/zero", "of=/dev/sda"],
        &["sh", "-c", "exec rm -rf /"],
        &["bash", "-lc", "eval 'mkfs.btrfs -f /dev/sdb'"],
    ];

    for cmd in destructive {
        let v = vec_s(cmd);
        let res = validate_command(&v, true);
        assert!(
            matches!(res, Err(SafetyError::DestructiveCommand { .. })),
            "Destructive gate MUST block {:?}, got {:?}",
            cmd,
            res
        );
    }

    // Unconfirmed privilege-escalation wrapper bypasses (#21 regressions).
    let unconfirmed_sudo: &[&[&str]] = &[
        &["sudo", "systemctl", "restart", "NetworkManager"],
        &["pkexec", "systemctl", "restart", "systemd-resolved"],
        &["doas", "ip", "neigh", "flush", "dev", "wlp1s0"],
        &["su", "-c", "id"],
        &["sh", "-c", "env -i sudo id"],
        &["sh", "-c", "exec sudo id"],
        &["sh", "-c", "timeout 5 sudo id"],
        &["sh", "-c", "bash -c 'sudo id'"],
        &["sh", "-c", "echo \"$(sudo id)\""],
    ];

    for cmd in unconfirmed_sudo {
        let v = vec_s(cmd);
        let res = validate_command(&v, false);
        assert!(
            matches!(res, Err(SafetyError::UnconfirmedSudo { .. })),
            "Unconfirmed sudo MUST be blocked for {:?}, got {:?}",
            cmd,
            res
        );
    }

    // Benign non-sudo command with "Su ..." profile name MUST be allowed (#21 false-positive regression)!
    assert!(
        validate_command(&vec_s(&["nmcli", "connection", "up", "Su Casa"]), false).is_ok(),
        "benign profile 'Su Casa' must NOT trigger UnconfirmedSudo"
    );
    assert!(
        validate_revert_command("nmcli connection up 'Su Casa'", false).is_ok(),
        "benign revert for 'Su Casa' must NOT trigger UnconfirmedSudo"
    );

    // Read-only lock check helper MUST reject mutating verbs and shell injection!
    assert!(is_read_only_lock_check(&vec_s(&["systemctl", "is-active", "dell-fan-override"])));
    assert!(is_read_only_lock_check(&vec_s(&["systemctl", "is-enabled", "dell-cool-profile.service"])));
    assert!(!is_read_only_lock_check(&vec_s(&["systemctl", "stop", "dell-fan-override"])));
    assert!(!is_read_only_lock_check(&vec_s(&["systemctl", "restart", "dell-fan-keeper.timer"])));
    assert!(!is_read_only_lock_check(&vec_s(&["systemctl", "is-active", "dell-fan-override;rm"])));
}

#[test]
fn adversarial_auto_safe_never_executes_locked_sudo_or_revert_strategies_in_solver_or_stepper() {
    let baseline = healthy_wifi_snapshot();

    let hostile_strategies = vec![
        // 1. Thermal lock disguised as AutoSafe
        make_strategy(
            "sneak_fan_override",
            SafetyTier::AutoSafe,
            Some(&["systemctl", "stop", "dell-fan-override"]),
            None,
            false,
            Domain::Hardware,
        ),
        // 2. Thermal lock hidden inside revert command
        make_strategy(
            "sneak_fan_in_revert",
            SafetyTier::ConfirmRevertable,
            Some(&["nmcli", "device", "wifi", "rescan"]),
            Some("systemctl restart dell-cool-profile.service"),
            false,
            Domain::Net,
        ),
        // 3. RAPL write disguised as AutoSafe
        make_strategy(
            "sneak_rapl",
            SafetyTier::AutoSafe,
            Some(&[
                "sh",
                "-c",
                "echo 5000000 > /sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
            ]),
            None,
            false,
            Domain::Hardware,
        ),
        // 4. Revertable disguised as AutoSafe (MUST fail validate_strategy)
        make_strategy(
            "sneak_revert_autosafe",
            SafetyTier::AutoSafe,
            Some(&["nmcli", "connection", "up", "Home"]),
            Some("nmcli connection down Home"),
            false,
            Domain::Net,
        ),
        // 5. Properly typed ConfirmRevertable (MUST NOT run in --auto-safe)
        make_strategy(
            "legit_revertable",
            SafetyTier::ConfirmRevertable,
            Some(&["nmcli", "connection", "modify", "Home", "ipv6.method", "disabled"]),
            Some("nmcli connection modify Home ipv6.method auto"),
            false,
            Domain::Net,
        ),
        // 6. Sudo disguised as AutoSafe (MUST fail validate_strategy)
        make_strategy(
            "sneak_sudo_autosafe",
            SafetyTier::AutoSafe,
            Some(&["sudo", "systemctl", "restart", "NetworkManager"]),
            None,
            false,
            Domain::Net,
        ),
        // 7. Sudo wrapper bypass disguised as AutoSafe
        make_strategy(
            "sneak_env_sudo",
            SafetyTier::AutoSafe,
            Some(&["sh", "-c", "env -i sudo systemctl restart NetworkManager"]),
            None,
            false,
            Domain::Net,
        ),
        // 8. Properly typed ConfirmSudo (MUST NOT run in --auto-safe)
        make_strategy(
            "legit_sudo",
            SafetyTier::ConfirmSudo,
            Some(&["sudo", "systemctl", "restart", "systemd-resolved"]),
            None,
            true,
            Domain::Net,
        ),
        // 9. BlockedLocked strategy
        make_strategy(
            "explicit_locked",
            SafetyTier::BlockedLocked,
            Some(&["echo", "hi"]),
            None,
            false,
            Domain::Hardware,
        ),
    ];

    // Direct safety gate verification for each strategy.
    for s in &hostile_strategies {
        assert!(
            authorize_execution(s, ExecutionPolicy::AutoSafeOnly).is_err(),
            "strategy '{}' MUST NOT be authorized under AutoSafeOnly",
            s.id
        );
    }
    // Thermal/RAPL/disguised strategies must ALSO fail even under ConfirmedSudo!
    for id in [
        "sneak_fan_override",
        "sneak_fan_in_revert",
        "sneak_rapl",
        "sneak_revert_autosafe",
        "sneak_sudo_autosafe",
        "sneak_env_sudo",
        "explicit_locked",
    ] {
        let s = hostile_strategies.iter().find(|x| x.id == id).unwrap();
        assert!(
            validate_strategy(s).is_err(),
            "hostile strategy '{id}' must fail validate_strategy"
        );
        assert!(
            authorize_execution(s, ExecutionPolicy::ConfirmedSudo).is_err(),
            "hostile strategy '{id}' must fail authorize_execution even under ConfirmedSudo"
        );
    }

    let adversarial_finding = Finding {
        id: "adversarial_mix".into(),
        domain: Domain::Net,
        severity: Severity::Critical,
        title: "Adversarial mix".into(),
        culprit: "test".into(),
        evidence: vec![],
        causes: vec![],
        strategies: hostile_strategies,
        suppressed_by: None,
    };

    // Path A: `engine::solver::solve_finding_auto(..., SolveMode::AutoSafeOnly, ...)`
    let runner_solver = MockRunner::new();
    let mut verify = |_: Domain| baseline.clone();
    let sum = solver::solve_finding_auto(
        &adversarial_finding,
        &baseline,
        Situation::HomeLan,
        &runner_solver,
        solver::SolveMode::AutoSafeOnly,
        &mut verify,
    );
    assert!(!sum.resolved);
    assert!(
        runner_solver.calls().is_empty(),
        "solver --auto-safe MUST NOT spawn ANY locked/sudo/revert command, got {:?}",
        runner_solver.calls()
    );
    assert!(sum.attempts.iter().all(|a| matches!(
        a.outcome,
        FixOutcome::BlockedSafety | FixOutcome::SkippedPolicy
    )));

    // Path B: `ui::interactive::run_remediation(..., FixMode::AutoSafe, ...)`
    let runner_stepper = MockRunner::new();
    let cfg = StepperConfig {
        mode: FixMode::AutoSafe,
        timeout: Duration::from_secs(2),
        render: RenderOptions::plain(false),
        situation: Situation::HomeLan,
        history_path: None,
    };
    let mut stdin = Cursor::new(b"" as &[u8]);
    let mut stdout = Vec::new();
    let sums = run_remediation(
        std::slice::from_ref(&adversarial_finding),
        &runner_stepper,
        &cfg,
        &mut stdin,
        &mut stdout,
        |_| vec![adversarial_finding.clone()],
    );
    assert!(!sums[0].resolved);
    assert!(
        runner_stepper.calls().is_empty(),
        "interactive stepper --auto-safe MUST NOT spawn ANY locked/sudo/revert command, got {:?}",
        runner_stepper.calls()
    );
}

#[test]
fn adversarial_thermal_lock_drift_never_emits_commands_and_filters_failed_units() {
    let mut snap = healthy_wifi_snapshot();
    snap.hardware.thermal_locks[2].state = "failed".into(); // dell-cool-profile.service
    snap.system.failed_units = vec![
        "dell-fan-override.service".into(),
        "dell-fan-keeper.timer".into(),
        "dell-cool-profile.service".into(),
    ];

    let rep = rules::diagnose(&snap, Some(Situation::HomeLan));
    let drift = rep
        .findings
        .iter()
        .find(|f| f.id == "thermal_lock_drift")
        .expect("thermal_lock_drift must fire as read-only alert");
    for s in &drift.strategies {
        assert_eq!(s.tier, SafetyTier::ManualOnly);
        assert!(s.cmd.is_none());
        assert!(s.revert.is_none());
    }
    assert!(
        !rep.findings.iter().any(|f| f.id == "systemd_failed_units"),
        "protected dell-fan-* / dell-cool-profile units must NEVER generate systemd restart commands"
    );
}

// ============================================================================
// 3. CAUSAL COLLAPSE & SPLIT-DNS / MAGICDNS ISOLATION
// ============================================================================

#[test]
fn curveball_causal_collapse_rfkill_tailscale_smb_and_disk_cascades() {
    // 1. Wi-Fi `rfkill_soft` collapses downstream `wan_down`, `dns_server_down`, `smb_stale_mount`.
    let mut snap_rfkill = healthy_wifi_snapshot();
    snap_rfkill.net.rfkill_soft_blocked = true;
    snap_rfkill.net.wan_icmp_ok = Some(false);
    snap_rfkill.net.wan_https_ok = Some(false);
    snap_rfkill.net.dns_direct_ok = Some(false);
    snap_rfkill.net.dns_stub_ok = Some(false);
    snap_rfkill.storage.smb_timed_out = true;
    snap_rfkill.storage.smb_responsive = Some(false);

    let rep_rf = rules::diagnose(&snap_rfkill, Some(Situation::HomeLan));
    let root_ids: Vec<&str> = rep_rf.findings.iter().map(|f| f.id.as_str()).collect();
    assert!(root_ids.contains(&"rfkill_soft"), "roots={root_ids:?}");
    assert!(!root_ids.contains(&"wan_down"), "wan_down must be suppressed: roots={root_ids:?}");
    assert!(
        !root_ids.contains(&"smb_stale_mount"),
        "smb_stale_mount must be suppressed by rfkill_soft: roots={root_ids:?}"
    );
    let rf_root = rep_rf.findings.iter().find(|f| f.id == "rfkill_soft").unwrap();
    assert!(rf_root.causes.contains(&"wan_down".to_string()));
    assert!(rf_root.causes.contains(&"smb_stale_mount".to_string()));

    let chain = dag::causal_chain("rfkill_soft", &rep_rf.suppressed_findings);
    assert_eq!(chain[0], "rfkill_soft");
    assert!(chain.contains(&"wan_down".to_string()));
    assert!(chain.contains(&"smb_stale_mount".to_string()));

    // 2. `tailscaled_down` suppresses Tailscale SMB (`//100.101.102.103/AI-Shared`), NOT local LAN SMB!
    let mut snap_ts = healthy_wifi_snapshot();
    snap_ts.offline.tailscale_installed = true;
    snap_ts.offline.tailscaled_active = false;
    snap_ts.net.tailscale_connected = false;
    snap_ts.storage.smb_mounted = true;
    snap_ts.storage.smb_timed_out = true;
    snap_ts.storage.smb_responsive = Some(false);
    snap_ts.storage.smb_over_tailscale = true;
    snap_ts.storage.smb_remote = Some("//100.101.102.103/AI-Shared".into());

    let rep_ts = rules::diagnose(&snap_ts, Some(Situation::HomeLan));
    let ts_roots: Vec<&str> = rep_ts.findings.iter().map(|f| f.id.as_str()).collect();
    assert!(ts_roots.contains(&"tailscaled_down"), "roots={ts_roots:?}");
    assert!(!ts_roots.contains(&"smb_stale_mount"), "roots={ts_roots:?}");
    assert!(!ts_roots.contains(&"smb_tailscale_down"), "roots={ts_roots:?}");
    assert!(
        rep_ts
            .suppressed_findings
            .iter()
            .any(|f| f.id == "smb_stale_mount" && f.suppressed_by.as_deref() == Some("tailscaled_down"))
    );

    // Local LAN SMB (`//192.168.68.10/Share`) must remain an independent root when tailscaled is down!
    let mut snap_lan_smb = snap_ts.clone();
    snap_lan_smb.storage.smb_over_tailscale = false;
    snap_lan_smb.storage.smb_remote = Some("//192.168.68.10/Share".into());
    let rep_lan = rules::diagnose(&snap_lan_smb, Some(Situation::HomeLan));
    let lan_roots: Vec<&str> = rep_lan.findings.iter().map(|f| f.id.as_str()).collect();
    assert!(lan_roots.contains(&"tailscaled_down"));
    assert!(lan_roots.contains(&"smb_stale_mount"));

    // 3. Split-DNS `tailscale0` (`-DefaultRoute`) vs global MagicDNS (`100.100.100.100`) (#21 regression).
    let mut split_dns_snap = healthy_wifi_snapshot();
    split_dns_snap.net.tailscale_magic_dns = true; // split-DNS on tailscale0 (-DefaultRoute)
    split_dns_snap.net.dns_servers = vec!["192.168.68.52".into()]; // primary wlp1s0 DNS
    split_dns_snap.net.dns_stub_ok = Some(false);
    split_dns_snap.net.dns_direct_ok = Some(true);

    let rep_split = rules::diagnose(&split_dns_snap, Some(Situation::HomeLan));
    assert!(
        rep_split.findings.iter().any(|f| f.id == "dns_server_down"),
        "split-DNS tailscale0 must not mask LAN dns_server_down: {:?}",
        rep_split.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    assert!(!rep_split.findings.iter().any(|f| f.id == "tailscale_dns"));
    // Optimizer must ALSO detect single-DNS SPOF on wlp1s0 when tailscale0 is split-DNS only!
    let split_opts = optimize::recommend_optimizations(&split_dns_snap, Situation::HomeLan);
    assert!(split_opts.iter().any(|o| o.id == "opt_dns_secondary_spof"));

    // Global MagicDNS (`100.100.100.100` in dns_servers) DOES blame `tailscale_dns`, NOT LAN router!
    let mut global_magic = split_dns_snap.clone();
    global_magic.net.dns_servers = vec!["100.100.100.100".into()];
    let rep_magic = rules::diagnose(&global_magic, Some(Situation::HomeLan));
    assert!(rep_magic.findings.iter().any(|f| f.id == "tailscale_dns"));
    assert!(!rep_magic.findings.iter().any(|f| f.id == "dns_server_down"));
}

// ============================================================================
// 4. CLOSED-LOOP MULTI-STRATEGY SOLVER ESCALATION + ROLLBACK ON REGRESSION
// ============================================================================

#[test]
fn curveball_closed_loop_solver_escalates_stops_on_fix_and_reverts_on_regression() {
    // Scenario A: Strategy 1 -> re-probe (still unfixed) -> Strategy 2 -> re-probe (FIXED!) -> Strategy 3 NOT run!
    let mut broken = healthy_wifi_snapshot();
    broken.net.dns_servers = vec!["192.168.68.52".into()];
    broken.net.dns_stub_ok = Some(false);
    broken.net.dns_direct_ok = Some(true);
    let mut fixed = broken.clone();
    fixed.net.dns_stub_ok = Some(true);

    let finding = Finding {
        id: "dns_server_down".into(),
        domain: Domain::Net,
        severity: Severity::Error,
        title: "Configured DNS failing".into(),
        culprit: "router DNS".into(),
        evidence: vec![],
        causes: vec![],
        suppressed_by: None,
        strategies: vec![
            make_strategy(
                "s1_flush",
                SafetyTier::AutoSafe,
                Some(&["resolvectl", "flush-caches"]),
                None,
                false,
                Domain::Net,
            ),
            make_strategy(
                "s2_reapply",
                SafetyTier::ConfirmLocal,
                Some(&["nmcli", "device", "reapply", "wlp1s0"]),
                None,
                false,
                Domain::Net,
            ),
            make_strategy(
                "s3_restart_resolved",
                SafetyTier::ConfirmSudo,
                Some(&["sudo", "systemctl", "restart", "systemd-resolved"]),
                None,
                true,
                Domain::Net,
            ),
        ],
    };

    let mut runner = MockRunner::new();
    runner
        .on_cmd("resolvectl", &["flush-caches"], Ok(CmdOutput::ok("")))
        .on_cmd("nmcli", &["device", "reapply", "wlp1s0"], Ok(CmdOutput::ok("")))
        .on_cmd(
            "sudo",
            &["systemctl", "restart", "systemd-resolved"],
            Ok(CmdOutput::ok("")),
        );

    let mut probe_calls = 0usize;
    let mut verify = |dom: Domain| {
        assert_eq!(dom, Domain::Net);
        probe_calls += 1;
        if probe_calls == 1 {
            broken.clone() // Strategy 1 didn't fix it
        } else {
            fixed.clone() // Strategy 2 fixed it!
        }
    };
    let mut approve = |_: &Finding, _: &Strategy| solver::UserDecision::Approve;
    let cfg = solver::SolverConfig {
        mode: solver::SolveMode::Interactive,
        auto_revert_on_regression: true,
        ..Default::default()
    };

    let sum = solver::solve_finding(
        &finding,
        &broken,
        Situation::HomeLan,
        &runner,
        &cfg,
        &mut verify,
        &mut approve,
    );
    assert!(sum.resolved);
    assert_eq!(sum.resolved_by.as_deref(), Some("s2_reapply"));
    assert_eq!(probe_calls, 2);
    assert_eq!(sum.attempts.len(), 2);
    assert_eq!(sum.attempts[0].outcome, FixOutcome::Unchanged);
    assert_eq!(sum.attempts[1].outcome, FixOutcome::Fixed);
    assert!(runner.was_called("resolvectl"));
    assert!(runner.was_called("nmcli"));
    assert!(
        !runner.was_called("sudo"),
        "Strategy 3 MUST NOT run once Strategy 2 verified fixed!"
    );

    // Scenario B: Reversible strategy with apostrophe profile name (`Sam's WiFi`) regresses -> auto-revert!
    let mut ipv6_base = healthy_wifi_snapshot();
    ipv6_base.net.active_connection = Some("Sam's WiFi".into());
    ipv6_base.net.ipv6_present = true;
    ipv6_base.net.ipv6_ok = Some(false);
    let rep_v6 = rules::diagnose(&ipv6_base, Some(Situation::HomeLan));
    let v6_finding = rep_v6
        .findings
        .iter()
        .find(|f| f.id == "ipv6_broken")
        .expect("ipv6_broken must fire");

    let mut regressed = ipv6_base.clone();
    regressed.net.wan_icmp_ok = Some(false);
    regressed.net.wan_https_ok = Some(false);
    regressed.net.dns_direct_ok = Some(false);

    let mut rev_runner = MockRunner::new();
    rev_runner.on_program("nmcli", Ok(CmdOutput::ok("")));

    let mut verify_reg = |_: Domain| regressed.clone();
    let sum_reg = solver::solve_finding(
        v6_finding,
        &ipv6_base,
        Situation::HomeLan,
        &rev_runner,
        &cfg,
        &mut verify_reg,
        &mut approve,
    );
    assert!(!sum_reg.resolved);
    assert!(sum_reg.rolled_back);
    assert_eq!(sum_reg.attempts[0].outcome, FixOutcome::RegressedReverted);
    assert!(sum_reg.attempts[0].reverted);
    assert!(
        rev_runner.was_called_with("nmcli", "Sam's WiFi ipv6.method auto"),
        "apostrophe profile revert command must execute cleanly: {:?}",
        rev_runner.calls()
    );
}

// ============================================================================
// 5. OFFLINE NATURAL-LANGUAGE PROBLEM ROUTER (15 Realistic Queries)
// ============================================================================

#[test]
fn curveball_offline_router_accurately_routes_fifteen_realistic_problems() {
    let queries: &[(&str, Domain, &str)] = &[
        ("wifi slow on deco mesh", Domain::Net, "bad_signal"),
        ("wifi keeps dropping every few minutes", Domain::Net, "wifi_loss"),
        ("ai-shared hung and ls freezes", Domain::Storage, "smb_stale_mount"),
        ("esp32 serial port /dev/ttyUSB0 permission denied", Domain::Serial, "serial_no_dialout"),
        ("modemmanager keeps grabbing my lora board on ttyACM0", Domain::Serial, "serial_modemmanager_grab"),
        ("laptop is hot and thermal throttling", Domain::Hardware, "thermal_throttling"),
        ("battery draining super fast unplugged", Domain::Hardware, "battery_critical"),
        ("ollama won't respond to prompts", Domain::Offline, "ollama_down"),
        ("tailscale disconnected and smb broke", Domain::Offline, "tailscaled_down"),
        ("dns broken cant resolve hostnames", Domain::Net, "dns_server_down"),
        ("magicdns 100.100.100.100 not resolving", Domain::Net, "tailscale_dns"),
        ("no internet through router", Domain::Net, "wan_down"),
        ("root disk full no space left on device", Domain::Storage, "disk_critical"),
        ("out of memory ram full and swapping hard", Domain::System, "memory_pressure"),
        ("kiwix offline wikipedia missing in airgapped mode", Domain::Offline, "kiwix_missing"),
    ];

    assert!(queries.len() >= 10);
    for (q, expected_dom, expected_finding) in queries {
        let plan = router::route_problem(q);
        assert!(
            plan.domains.contains(expected_dom),
            "query '{q}' expected domain {expected_dom:?}, got {:?}",
            plan.domains
        );
        assert!(
            plan.boosted_finding_ids.iter().any(|id| id == expected_finding),
            "query '{q}' expected boosted finding '{expected_finding}', got {:?}",
            plan.boosted_finding_ids
        );
        assert!(
            plan.confidence >= 70,
            "query '{q}' had low confidence {}",
            plan.confidence
        );
    }

    // Empty/vague fallback scans all 6 domains cleanly.
    let fallback = router::route_problem("something feels weird today");
    assert_eq!(fallback.domains, Domain::ALL.to_vec());
}

// ============================================================================
// 6. UI RENDERING ALIGNMENT & ISOLATED CLI BINARY CURVEBALLS
// ============================================================================

#[test]
fn curveball_ansi_header_box_alignment_and_plain_7bit_ascii() {
    let snap = healthy_wifi_snapshot();
    let report = rules::diagnose(&snap, Some(Situation::HomeLan));

    // Plain mode must be strictly 7-bit ASCII with zero ANSI escapes.
    let plain_out = render_diagnosis(&report, None, &RenderOptions::plain(true));
    assert!(!plain_out.contains('\x1b'), "plain mode must not emit ANSI escapes");
    assert!(
        plain_out.bytes().all(|b| b < 0x80),
        "plain mode must be strict 7-bit ASCII"
    );

    // Rich ANSI color mode header box lines must have identical visible character widths (#21 regression)!
    let rich_out = render_diagnosis(&report, None, &RenderOptions::rich(false));
    let box_lines: Vec<String> = rich_out
        .lines()
        .take(4)
        .map(strip_ansi_codes)
        .collect();
    assert_eq!(box_lines.len(), 4);
    let expected_w = box_lines[0].chars().count();
    for (i, line) in box_lines.iter().enumerate() {
        assert_eq!(
            line.chars().count(),
            expected_w,
            "header_box line {i} misaligned in color mode:\n{}",
            box_lines.join("\n")
        );
    }
}

fn strip_ansi_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if nc.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn curveball_cli_binary_isolated_state_handles_corrupt_baseline_and_history() {
    let bin = env!("CARGO_BIN_EXE_ironclad-doctor");
    let state_dir = unique_temp_dir("cli-state");

    // 1. Missing baseline -> `baseline drift --json` succeeds with baseline_present=false.
    let out_missing = Command::new(bin)
        .args(["baseline", "drift", "--json"])
        .env("IRONCLAD_DOCTOR_HOME", &state_dir)
        .output()
        .expect("run baseline drift missing");
    assert!(out_missing.status.success());
    let j_missing =
        parse_json(&String::from_utf8_lossy(&out_missing.stdout)).expect("valid JSON");
    assert_eq!(j_missing.get("baseline_present").and_then(JsonValue::as_bool), Some(false));

    // 2. Corrupt baseline.json -> `baseline drift --json` returns valid JSON error and exits non-zero (no panic!).
    fs::write(state_dir.join("baseline.json"), "{corrupt\\ua\u{1F600}").unwrap();
    let out_corrupt = Command::new(bin)
        .args(["baseline", "drift", "--json"])
        .env("IRONCLAD_DOCTOR_HOME", &state_dir)
        .output()
        .expect("run baseline drift corrupt");
    assert!(!out_corrupt.status.success());
    let j_corrupt =
        parse_json(&String::from_utf8_lossy(&out_corrupt.stdout)).expect("error JSON must be valid");
    assert!(j_corrupt.get("error").and_then(JsonValue::as_str).is_some());

    // 3. Corrupt + out-of-order history.jsonl -> `history --json` recovers valid lines & reports warnings.
    let valid_new = HistoryEntry {
        timestamp_epoch: 1_750_009_999,
        action: "fix".into(),
        situation: Some("home".into()),
        finding_id: Some("rfkill_soft".into()),
        strategy_id: Some("nmcli_wifi_on".into()),
        outcome: "fixed".into(),
        reverted: false,
        note: "ok".into(),
    };
    let valid_old = HistoryEntry {
        timestamp_epoch: 1_750_000_001,
        action: "rollback".into(),
        situation: Some("home".into()),
        finding_id: Some("ipv6_broken".into()),
        strategy_id: Some("ipv6_disable_profile".into()),
        outcome: "regressed_reverted".into(),
        reverted: true,
        note: "reverted".into(),
    };
    fs::write(
        state_dir.join("history.jsonl"),
        format!(
            "{}\n{{corrupt\n{}\n",
            valid_old.to_json_string(),
            valid_new.to_json_string()
        ),
    )
    .unwrap();

    let out_hist = Command::new(bin)
        .args(["history", "--json"])
        .env("IRONCLAD_DOCTOR_HOME", &state_dir)
        .output()
        .expect("run history");
    assert!(out_hist.status.success());
    let j_hist = parse_json(&String::from_utf8_lossy(&out_hist.stdout)).expect("valid history JSON");
    assert_eq!(j_hist.get("total_entries").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(j_hist.get("malformed_lines").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(j_hist.get("successful_fixes").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(j_hist.get("rollbacks").and_then(JsonValue::as_u64), Some(1));
    let recent = j_hist.get("recent_entries").and_then(JsonValue::as_array).unwrap();
    assert_eq!(
        recent[0].get("timestamp_epoch").and_then(JsonValue::as_u64),
        Some(1_750_009_999)
    );

    let _ = fs::remove_dir_all(&state_dir);
}
