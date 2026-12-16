//! Deterministic 100%-offline natural-language problem router.
//!
//! Maps arbitrary user problem descriptions (e.g. `"wifi keeps dropping"`,
//! `"ai-shared froze"`, `"esp32 port permission denied"`, `"laptop is hot and slow"`)
//! into prioritized diagnostic `Domain`s, boosted finding IDs, and optional
//! `Situation` hints with zero external dependencies or network calls.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{DiagnosisReport, Domain, Finding, RoutePlan, Situation};

#[derive(Debug, Clone, Copy)]
struct RouteRule {
    /// Phrase triggers matched against normalized space-separated query text.
    phrases: &'static [&'static str],
    /// Exact token or unambiguous stem triggers matched against tokenized words.
    tokens: &'static [&'static str],
    /// Domains weighted by this rule.
    domains: &'static [(Domain, u16)],
    /// Finding IDs boosted by this rule.
    findings: &'static [(&'static str, u16)],
    /// Optional situation hint contributed by this rule.
    situation: Option<(Situation, u16)>,
}

const ROUTE_RULES: &[RouteRule] = &[
    // --- Wi-Fi / Deco mesh / wireless drops ---
    RouteRule {
        phrases: &["wi fi", "wifi drop", "keeps dropping", "dropping out", "signal weak", "power save"],
        tokens: &["wifi", "wlan", "wireless", "ssid", "bssid", "deco", "mesh", "iwlwifi", "rfkill", "rssi", "roam", "roaming"],
        domains: &[(Domain::Net, 40)],
        findings: &[
            ("wifi_loss", 35),
            ("bad_signal", 35),
            ("satellite_backhaul", 30),
            ("not_associated", 25),
            ("rfkill_soft", 25),
            ("rfkill_hard", 20),
        ],
        situation: None,
    },
    // --- Ethernet / wired LAN ---
    RouteRule {
        phrases: &["wired network", "no carrier", "ethernet cable", "lan cable"],
        tokens: &["ethernet", "eth", "eth0", "enp", "wired", "rj45", "duplex", "cable"],
        domains: &[(Domain::Net, 40)],
        findings: &[
            ("eth_loss", 35),
            ("not_associated", 30),
            ("no_dhcp", 25),
            ("no_route", 25),
            ("no_interface", 20),
            ("gateway_dead", 20),
        ],
        situation: Some((Situation::HomeLan, 15)),
    },
    // --- DNS / MagicDNS / hostname resolution ---
    RouteRule {
        phrases: &["magic dns", "dns broken", "name resolution", "cant resolve", "cannot resolve", "systemd resolved", "100 100 100 100", "127 0 0 53"],
        tokens: &["dns", "magicdns", "resolvectl", "resolved", "resolver", "nameserver", "hostname", "hostnames", "nxdomain", "lookup"],
        domains: &[(Domain::Net, 45)],
        findings: &[
            ("tailscale_dns", 40),
            ("dns_server_down", 38),
            ("resolver_stuck", 36),
            ("dns_blocked", 34),
        ],
        situation: None,
    },
    // --- General internet / WAN / gateway / captive portal / IPv6 ---
    RouteRule {
        phrases: &["no internet", "internet down", "cant connect", "cannot connect", "network down", "captive portal", "no route", "default route", "default gateway", "packet loss"],
        tokens: &["internet", "wan", "gateway", "router", "modem", "dhcp", "apipa", "portal", "https", "tls", "ipv6", "ping", "icmp", "networkmanager", "nmcli"],
        domains: &[(Domain::Net, 35)],
        findings: &[
            ("wan_down", 30),
            ("gateway_dead", 28),
            ("router_hung", 26),
            ("no_route", 26),
            ("no_dhcp", 24),
            ("nm_down", 24),
            ("rfkill_soft", 22),
            ("captive_portal", 22),
            ("https_blocked", 20),
            ("ipv6_broken", 18),
            ("vpn_hijack", 20),
        ],
        situation: None,
    },
    // --- Tailscale / VPN / Exit node ---
    RouteRule {
        phrases: &["exit node", "tailscale down", "vpn broke", "vpn hijack"],
        tokens: &["tailscale", "tailscaled", "vpn", "wireguard", "openvpn", "wg0", "tun0"],
        domains: &[(Domain::Offline, 32), (Domain::Net, 32)],
        findings: &[
            ("tailscaled_down", 40),
            ("vpn_hijack", 36),
            ("tailscale_dns", 32),
            ("smb_tailscale_down", 30),
        ],
        situation: Some((Situation::TailscaleRemote, 30)),
    },
    // --- AI-Shared / SMB / CIFS mount hangs ---
    RouteRule {
        phrases: &["ai shared", "smb mount", "cifs mount", "network share", "file share", "stale mount", "mount froze", "mount hung"],
        tokens: &["aishared", "smb", "cifs", "samba", "share", "unmount", "umount", "mount", "mounted"],
        domains: &[(Domain::Storage, 45), (Domain::Offline, 20), (Domain::Net, 20)],
        findings: &[
            ("smb_stale_mount", 45),
            ("smb_tailscale_down", 40),
            ("smb_unmounted", 36),
            ("tailscaled_down", 28),
        ],
        situation: None,
    },
    // --- Disk space / inodes / read-only FS / journal ---
    RouteRule {
        phrases: &["disk full", "out of space", "no space", "read only", "journal big", "logs huge"],
        tokens: &["disk", "storage", "space", "enospc", "inode", "inodes", "filesystem", "fsck", "journal", "journald", "journalctl", "nvme", "ssd", "df"],
        domains: &[(Domain::Storage, 45), (Domain::System, 15)],
        findings: &[
            ("disk_critical", 40),
            ("disk_warning", 35),
            ("inode_exhausted", 35),
            ("ro_filesystem", 35),
            ("journal_bloat", 30),
        ],
        situation: None,
    },
    // --- Serial / ESP32 / LoRa / ttyUSB / dialout / ModemManager ---
    RouteRule {
        phrases: &["permission denied", "serial port", "port busy", "device busy", "modem manager", "usb serial"],
        tokens: &["esp32", "esp", "arduino", "lora", "meshtastic", "ublox", "gps", "serial", "tty", "ttyusb", "ttyusb0", "ttyacm", "ttyacm0", "dialout", "plugdev", "modemmanager", "uart", "cp210x", "ch341", "ftdi", "baud", "flash", "flashing"],
        domains: &[(Domain::Serial, 50)],
        findings: &[
            ("serial_no_dialout", 42),
            ("serial_modemmanager_grab", 40),
            ("serial_usb_errors", 35),
        ],
        situation: Some((Situation::FieldSerial, 40)),
    },
    // --- Thermal / overheating / fans / battery / power ---
    RouteRule {
        phrases: &["is hot", "running hot", "too hot", "thermal throttle", "fan stopped", "fan service", "dell fan", "low battery", "battery drain"],
        tokens: &["hot", "heat", "overheat", "overheating", "thermal", "temp", "temperature", "throttle", "throttling", "fan", "fans", "battery", "power", "charging", "discharging", "ac", "governor"],
        domains: &[(Domain::Hardware, 45), (Domain::System, 20)],
        findings: &[
            ("thermal_throttling", 42),
            ("thermal_lock_drift", 34),
            ("battery_critical", 34),
            ("cpu_runaway", 28),
        ],
        situation: None,
    },
    // --- Explicit battery / mobile hint ---
    RouteRule {
        phrases: &["on battery", "battery life", "battery draining", "battery low", "battery critical"],
        tokens: &["battery", "unplugged", "mobile"],
        domains: &[(Domain::Hardware, 35)],
        findings: &[("battery_critical", 45), ("thermal_throttling", 20)],
        situation: Some((Situation::MobileBattery, 35)),
    },
    // --- Memory / OOM / Swap / Slow / CPU runaway / Systemd / Zombies ---
    RouteRule {
        phrases: &["out of memory", "ram full", "memory leak", "high cpu", "failed unit", "failed units", "service failed", "need reboot"],
        tokens: &["memory", "ram", "oom", "swap", "swapping", "thrashing", "psi", "cpu", "load", "runaway", "zombie", "zombies", "systemd", "systemctl", "unit", "units", "daemon", "reboot", "dmesg", "kernel"],
        domains: &[(Domain::System, 42), (Domain::Storage, 15)],
        findings: &[
            ("memory_pressure", 36),
            ("cpu_runaway", 34),
            ("swap_thrashing", 32),
            ("systemd_failed_units", 32),
            ("kernel_hw_errors", 30),
            ("zombie_buildup", 26),
            ("reboot_required", 20),
        ],
        situation: None,
    },
    // --- Generic symptom qualifiers (`slow`, `froze`, `hung`, `lag`) ---
    RouteRule {
        phrases: &["acting slow", "very slow", "really slow", "keeps freezing"],
        tokens: &["slow", "lag", "laggy", "sluggish", "freeze", "froze", "frozen", "hung", "hang", "hanging", "stuck", "unresponsive", "timeout", "timed"],
        domains: &[(Domain::System, 14), (Domain::Net, 12), (Domain::Storage, 12), (Domain::Hardware, 10)],
        findings: &[
            ("cpu_runaway", 16),
            ("memory_pressure", 16),
            ("thermal_throttling", 16),
            ("smb_stale_mount", 16),
            ("wifi_loss", 14),
            ("resolver_stuck", 14),
        ],
        situation: None,
    },
    // --- Ollama / Local AI ---
    RouteRule {
        phrases: &["local ai", "local llm", "ollama down", "wont respond", "not responding", "model stuck"],
        tokens: &["ollama", "llm", "llama", "qwen", "mistral", "ai", "inference", "offlineask"],
        domains: &[(Domain::Offline, 45), (Domain::System, 18)],
        findings: &[
            ("ollama_down", 45),
            ("memory_pressure", 26),
            ("cpu_runaway", 22),
            ("thermal_throttling", 18),
        ],
        situation: Some((Situation::HighLoadAi, 35)),
    },
    // --- Kiwix / Air-gapped / Offline reference stack ---
    RouteRule {
        phrases: &["air gapped", "offline mode", "offline docs", "offline wiki", "kiwix serve", "no wifi mode"],
        tokens: &["kiwix", "zim", "wikipedia", "airgap", "airgapped", "offline", "netdoctor", "walkmap"],
        domains: &[(Domain::Offline, 45), (Domain::Storage, 15)],
        findings: &[
            ("kiwix_missing", 40),
            ("ollama_down", 32),
            ("netdoctor_open_fault", 28),
        ],
        situation: Some((Situation::OfflineAirgapped, 35)),
    },
];

/// Normalize free-form user text into lowercase alphanumeric words separated by single spaces.
/// Topics people ask about that no probe covers: (label, exact tokens, phrases).
/// Matching one never changes which domains are scanned; it makes the answer say
/// "I can't check that" instead of implying "healthy".
const UNSUPPORTED_TOPICS: &[(&str, &[&str], &[&str])] = &[
    ("Bluetooth", &["bluetooth", "bt", "airpods", "earbuds", "pair", "pairing", "paired"], &[]),
    (
        "sound and audio",
        &["sound", "audio", "speaker", "speakers", "volume", "mic", "microphone", "headphone",
          "headphones", "headset", "mute", "muted", "pipewire", "pulseaudio", "alsa"],
        &[],
    ),
    (
        "the screen and display",
        &["screen", "display", "monitor", "brightness", "dim", "resolution", "hdmi", "flicker",
          "flickering", "backlight"],
        &[],
    ),
    ("printers and scanners", &["printer", "printers", "print", "printing", "cups", "scanner"], &[]),
    ("the camera", &["camera", "webcam"], &[]),
    ("keyboard, touchpad and mouse", &["keyboard", "touchpad", "trackpad", "mouse", "typing"], &[]),
    (
        "USB drives and SD cards",
        &["sd", "sdcard", "microsd", "thumbdrive"],
        &["sd card", "usb drive", "usb stick", "flash drive", "thumb drive"],
    ),
    (
        "other devices on your network (netdoctor can check those)",
        &["pi", "raspberry", "raspberrypi", "phone", "tv", "chromecast", "nas"],
        &[],
    ),
];

fn detect_unsupported_topics(padded: &str, tokens: &[String]) -> Vec<String> {
    UNSUPPORTED_TOPICS
        .iter()
        .filter(|(_, toks, phrases)| {
            toks.iter().any(|t| tokens.iter().any(|q| q == t))
                || phrases.iter().any(|p| padded.contains(&format!(" {p} ")))
        })
        .map(|(label, _, _)| (*label).to_string())
        .collect()
}

fn normalize_query(query: &str) -> (String, Vec<String>) {
    let mut normalized = String::with_capacity(query.len());
    let mut prev_space = true;
    for ch in query.chars() {
        if ch.is_ascii_alphanumeric() {
            normalized.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if ch == '\'' {
            // Collapse contractions: `won't` -> `wont`, `can't` -> `cant`
            continue;
        } else if !prev_space {
            normalized.push(' ');
            prev_space = true;
        }
    }
    let norm = normalized.trim().to_string();
    let tokens: Vec<String> = norm.split_whitespace().map(ToString::to_string).collect();
    (norm, tokens)
}

fn token_matches(query_tok: &str, rule_tok: &str) -> bool {
    if query_tok == rule_tok {
        return true;
    }
    // Safe prefix stem match for longer domain terms (e.g. `ttyusb1` -> `ttyusb`, `throttled` -> `throttl`)
    if rule_tok.len() >= 5 && query_tok.starts_with(rule_tok) {
        return true;
    }
    false
}

/// Deterministically map a natural-language problem string to a `RoutePlan` 100% offline.
pub fn route_problem(query: &str) -> RoutePlan {
    let (norm, tokens) = normalize_query(query);
    let mut domain_scores: BTreeMap<Domain, u16> = BTreeMap::new();
    let mut finding_scores: BTreeMap<&'static str, u16> = BTreeMap::new();
    let mut situation_scores: BTreeMap<Situation, u16> = BTreeMap::new();
    let mut matched_keywords: BTreeSet<String> = BTreeSet::new();
    let mut total_hits: u16 = 0;
    let unsupported_topics = detect_unsupported_topics(&format!(" {norm} "), &tokens);

    if !norm.is_empty() {
        let padded = format!(" {norm} ");
        for rule in ROUTE_RULES {
            let mut rule_hits: u16 = 0;
            for phrase in rule.phrases {
                let needle = format!(" {phrase} ");
                if padded.contains(&needle) {
                    rule_hits = rule_hits.saturating_add(2);
                    matched_keywords.insert((*phrase).to_string());
                }
            }
            for rtok in rule.tokens {
                if tokens.iter().any(|qt| token_matches(qt, rtok)) {
                    rule_hits = rule_hits.saturating_add(1);
                    matched_keywords.insert((*rtok).to_string());
                }
            }

            if rule_hits > 0 {
                // Cap per-rule multiplier so repeated synonyms don't drown out secondary domains.
                let mult = rule_hits.min(3);
                total_hits = total_hits.saturating_add(mult);

                for &(dom, weight) in rule.domains {
                    let entry = domain_scores.entry(dom).or_insert(0);
                    *entry = entry.saturating_add(weight.saturating_mul(mult));
                }
                for &(fid, weight) in rule.findings {
                    let entry = finding_scores.entry(fid).or_insert(0);
                    *entry = entry.saturating_add(weight.saturating_mul(mult));
                }
                if let Some((sit, weight)) = rule.situation {
                    let entry = situation_scores.entry(sit).or_insert(0);
                    *entry = entry.saturating_add(weight.saturating_mul(mult));
                }
            }
        }
    }

    // Fallback when query is empty or completely generic.
    if domain_scores.is_empty() {
        return RoutePlan {
            query: query.to_string(),
            domains: Domain::ALL.to_vec(),
            boosted_finding_ids: Vec::new(),
            suggested_situation: None,
            matched_keywords: Vec::new(),
            confidence: 20,
            rationale: "No specific domain keywords matched; scanning all 6 domains.".to_string(),
            understood: false,
            unsupported_topics,
        };
    }

    // Rank domains descending by score; include any domain scoring >= 35% of the top domain.
    let mut ranked_domains: Vec<(Domain, u16)> = domain_scores.into_iter().collect();
    ranked_domains.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top_domain_score = ranked_domains[0].1;
    let threshold = ((u32::from(top_domain_score) * 35) / 100) as u16;
    let domains: Vec<Domain> = ranked_domains
        .iter()
        .filter(|(_, score)| *score >= threshold.max(1))
        .map(|(d, _)| *d)
        .collect();

    // Rank boosted finding IDs descending by score (keep top 10).
    let mut ranked_findings: Vec<(&'static str, u16)> = finding_scores.into_iter().collect();
    ranked_findings.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let boosted_finding_ids: Vec<String> = ranked_findings
        .into_iter()
        .take(10)
        .map(|(id, _)| id.to_string())
        .collect();

    // Pick strongest situation hint (if any scored >= 25).
    let suggested_situation = situation_scores
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .filter(|(_, score)| *score >= 25)
        .map(|(sit, _)| sit);

    let confidence: u8 = match top_domain_score {
        0..=20 => 45,
        21..=45 => 75,
        46..=80 => 88,
        81..=120 => 94,
        _ => 98,
    };

    let matched_vec: Vec<String> = matched_keywords.into_iter().collect();
    let domain_list: Vec<&str> = domains.iter().map(|d| d.as_str()).collect();
    let rationale = format!(
        "Matched [{}] (hits={}) -> prioritized domains [{}]",
        matched_vec.join(", "),
        total_hits,
        domain_list.join(", ")
    );

    RoutePlan {
        query: query.to_string(),
        domains,
        boosted_finding_ids,
        suggested_situation,
        matched_keywords: matched_vec,
        confidence,
        rationale,
        understood: true,
        unsupported_topics,
    }
}

/// Rank active findings by relevance to `plan`, preserving causal roots whose
/// suppressed downstream symptoms match the user's reported problem.
pub fn prioritize_findings(
    plan: &RoutePlan,
    findings: &[Finding],
    suppressed: &[Finding],
) -> Vec<Finding> {
    let boosted_rank: BTreeMap<&str, usize> = plan
        .boosted_finding_ids
        .iter()
        .enumerate()
        .map(|(idx, id)| (id.as_str(), idx))
        .collect();
    let domain_rank: BTreeMap<Domain, usize> = plan
        .domains
        .iter()
        .enumerate()
        .map(|(idx, d)| (*d, idx))
        .collect();

    // Roots that explain a boosted suppressed symptom inherit its boost!
    let mut causal_boost: BTreeMap<&str, usize> = BTreeMap::new();
    for s in suppressed {
        if let (Some(root_id), Some(&b_rank)) =
            (s.suppressed_by.as_deref(), boosted_rank.get(s.id.as_str()))
        {
            causal_boost
                .entry(root_id)
                .and_modify(|cur| *cur = (*cur).min(b_rank))
                .or_insert(b_rank);
        }
    }

    let mut ordered = findings.to_vec();
    ordered.sort_by(|a, b| {
        let score = |f: &Finding| -> (u8, usize, usize, u8) {
            if let Some(&idx) = boosted_rank.get(f.id.as_str()) {
                (0, idx, 0, u8::MAX - f.severity.rank())
            } else if let Some(&idx) = causal_boost.get(f.id.as_str()) {
                (1, idx, 0, u8::MAX - f.severity.rank())
            } else if let Some(&d_idx) = domain_rank.get(&f.domain) {
                (2, d_idx, 0, u8::MAX - f.severity.rank())
            } else {
                (3, usize::MAX, 0, u8::MAX - f.severity.rank())
            }
        };
        score(a).cmp(&score(b)).then_with(|| a.id.cmp(&b.id))
    });
    ordered
}

/// Return a focused copy of `report` whose active findings are ordered by `plan`.
pub fn focus_report(plan: &RoutePlan, report: &DiagnosisReport) -> DiagnosisReport {
    let mut focused = report.clone();
    focused.findings = prioritize_findings(plan, &report.findings, &report.suppressed_findings);
    focused
}

/// Desired remediation posture inferred from a plain-English CLI request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NaturalFixIntent {
    /// Read-only diagnosis (default whenever no fix/repair verb is requested).
    None,
    /// Preview fix plan without executing commands.
    DryRun,
    /// Automatically execute only `AutoSafe` steps (never sudo/revert).
    AutoSafe,
    /// Interactive stepper (shows each command and asks y/N).
    Interactive,
}

/// High-level CLI action inferred deterministically from plain-English input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NaturalIntent {
    Scan {
        domains: Vec<Domain>,
        situation: Option<Situation>,
    },
    Solve {
        problem: String,
        fix_intent: NaturalFixIntent,
        situation: Option<Situation>,
    },
    FixAll {
        fix_intent: NaturalFixIntent,
    },
    Optimize {
        situation: Option<Situation>,
    },
    BaselineSave,
    BaselineDrift,
    History,
    Locks,
}

fn contains_any_phrase(padded: &str, phrases: &[&str]) -> bool {
    phrases.iter().any(|p| padded.contains(&format!(" {p} ")))
}

fn contains_any_token(tokens: &[String], needles: &[&str]) -> bool {
    tokens.iter().any(|t| needles.contains(&t.as_str()))
}

fn infer_situation_from_text(padded: &str, tokens: &[String]) -> Option<Situation> {
    if contains_any_phrase(padded, &["air gapped", "no wifi", "airplane mode"])
        || contains_any_token(tokens, &["offline", "airgapped", "airplane"])
    {
        return Some(Situation::OfflineAirgapped);
    }
    if contains_any_phrase(padded, &["on battery", "battery life", "save battery", "on the go"])
        || contains_any_token(tokens, &["mobile", "battery", "traveling", "travelling"])
    {
        return Some(Situation::MobileBattery);
    }
    if contains_any_phrase(padded, &["field lab", "serial port"])
        || contains_any_token(tokens, &["field", "serial", "esp32", "heltec", "meshtastic", "plc"])
    {
        return Some(Situation::FieldSerial);
    }
    if contains_any_phrase(padded, &["high load", "local ai"])
        || contains_any_token(tokens, &["ollama", "llm"])
        || (contains_any_token(tokens, &["ai"]) && !contains_any_phrase(padded, &["ai shared"]))
    {
        return Some(Situation::HighLoadAi);
    }
    if contains_any_token(tokens, &["tailscale", "remote"]) {
        return Some(Situation::TailscaleRemote);
    }
    if contains_any_phrase(padded, &["at home", "home lan", "on ac", "plugged in"])
        || contains_any_token(tokens, &["docked"])
    {
        return Some(Situation::HomeLan);
    }
    None
}

/// Deterministically interpret a plain-English CLI request (e.g. `"fix my wifi"`,
/// `"what changed since baseline"`, `"make battery last longer"`, `"check fan locks"`)
/// into a concrete `NaturalIntent` without any LLM or network call.
pub fn parse_natural_intent(query: &str) -> NaturalIntent {
    let (norm, tokens) = normalize_query(query);
    if norm.is_empty() {
        return NaturalIntent::Scan {
            domains: Vec::new(),
            situation: None,
        };
    }
    let padded = format!(" {norm} ");
    let situation = infer_situation_from_text(&padded, &tokens);

    // 1. Determine remediation posture (strictest / safest wins).
    let wants_dry_run = contains_any_phrase(
        &padded,
        &[
            "dry run",
            "without changing",
            "dont change",
            "do not change",
            "without fixing",
            "dont fix",
            "do not fix",
            "just show",
            "read only",
        ],
    ) || contains_any_token(&tokens, &["dryrun", "preview", "simulate", "readonly"]);

    let wants_read_only_check = contains_any_phrase(
        &padded,
        &["just check", "only check", "read only", "dont touch", "do not touch"],
    );

    let wants_fix = !wants_read_only_check
        && contains_any_token(
            &tokens,
            &[
                "fix",
                "repair",
                "heal",
                "resolve",
                "unstick",
                "remount",
                "reconnect",
                "restart",
                "flush",
                "unblock",
            ],
        );

    let wants_auto_safe = contains_any_phrase(
        &padded,
        &[
            "auto safe",
            "auto fix",
            "safely fix",
            "fix safely",
            "automatically fix",
            "auto heal",
            "heal safely",
            "fix automatically",
        ],
    ) || contains_any_token(&tokens, &["autosafe", "autofix"])
        || (wants_fix && contains_any_token(&tokens, &["safely", "automatically"]));

    let fix_intent = if wants_dry_run {
        NaturalFixIntent::DryRun
    } else if wants_auto_safe {
        NaturalFixIntent::AutoSafe
    } else if wants_fix {
        NaturalFixIntent::Interactive
    } else {
        NaturalFixIntent::None
    };

    // 2. Thermal / safety lock audit.
    let mentions_lock = contains_any_phrase(
        &padded,
        &[
            "thermal lock",
            "thermal locks",
            "fan lock",
            "fan locks",
            "safety lock",
            "safety locks",
            "rapl lock",
            "rapl locks",
            "power lock",
            "power locks",
            "check locks",
            "show locks",
            "verify locks",
            "protected units",
            "dell fan",
        ],
    );
    if mentions_lock
        && !contains_any_token(&tokens, &["hot", "overheating", "throttling", "temp", "temperature"])
    {
        return NaturalIntent::Locks;
    }

    // 3. Baseline save vs drift.
    let mentions_baseline = contains_any_token(&tokens, &["baseline", "drift"]);
    let save_verbs = contains_any_token(
        &tokens,
        &["save", "record", "capture", "snapshot", "create", "update", "remember", "take"],
    );
    if (mentions_baseline && save_verbs)
        || contains_any_phrase(&padded, &["remember healthy", "save healthy"])
    {
        return NaturalIntent::BaselineSave;
    }
    if contains_any_phrase(
        &padded,
        &[
            "what changed",
            "anything changed",
            "has anything changed",
            "compare baseline",
            "since baseline",
            "diff baseline",
            "check drift",
            "show drift",
            "baseline drift",
            "system drift",
        ],
    ) || contains_any_token(&tokens, &["drift"])
    {
        return NaturalIntent::BaselineDrift;
    }

    // 4. Past faults / fix history.
    if contains_any_phrase(
        &padded,
        &[
            "show history",
            "fix history",
            "outage history",
            "past fixes",
            "past faults",
            "previous fixes",
            "previous faults",
            "recent fixes",
            "what broke",
            "what worked",
            "what happened",
        ],
    ) || (contains_any_token(&tokens, &["history"]) && tokens.len() <= 4)
    {
        return NaturalIntent::History;
    }

    // 5. Proactive optimization / tuning (only when no active fault symptom is described).
    let has_fault_symptom = contains_any_token(
        &tokens,
        &[
            "broken",
            "down",
            "hung",
            "hang",
            "hanging",
            "froze",
            "frozen",
            "dead",
            "failed",
            "failing",
            "denied",
            "stuck",
            "unreachable",
            "dropping",
            "dropped",
            "cant",
            "cannot",
            "wont",
            "error",
            "errors",
            "crash",
            "crashed",
            "crashing",
            "timeout",
        ],
    );
    let wants_optimize = contains_any_phrase(
        &padded,
        &[
            "suggest improvements",
            "what can i improve",
            "speed up",
            "make faster",
            "make this faster",
            "make it faster",
            "save battery",
            "battery life",
            "last longer",
            "look around",
            "any optimizations",
            "tune system",
            "tune this",
            "tune for",
        ],
    ) || contains_any_token(&tokens, &["optimize", "optimise", "optimizations", "improvements", "tune"]);

    if wants_optimize && !has_fault_symptom {
        return NaturalIntent::Optimize { situation };
    }

    // 6. Generic "fix everything / fix my laptop" vs domain-specific fix/solve.
    let plan = route_problem(query);
    let has_specific_domain = !plan.matched_keywords.is_empty();

    if fix_intent != NaturalFixIntent::None
        && !has_specific_domain
        && (contains_any_phrase(
            &padded,
            &[
                "fix everything",
                "fix all",
                "fix it",
                "fix my laptop",
                "fix this",
                "fix system",
                "fix problems",
                "fix issues",
                "auto fix",
                "fix safely",
            ],
        ) || tokens.len() <= 3)
    {
        return NaturalIntent::FixAll { fix_intent };
    }

    // 7. Generic whole-system health scan (e.g., "check everything", "how is my laptop").
    if fix_intent == NaturalFixIntent::None
        && !has_specific_domain
        && (contains_any_phrase(
            &padded,
            &[
                "check everything",
                "check system",
                "check my laptop",
                "health check",
                "full scan",
                "scan everything",
                "how is my laptop",
                "is everything ok",
                "system status",
            ],
        ) || contains_any_token(&tokens, &["status", "health"]))
    {
        return NaturalIntent::Scan {
            domains: Vec::new(),
            situation,
        };
    }

    // 8. Default: route as a focused problem diagnosis (with optional fix intent).
    NaturalIntent::Solve {
        problem: query.trim().to_string(),
        fix_intent,
        situation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    #[test]
    fn routes_ten_plus_realistic_ironclad_problems_offline() {
        let cases: &[(&str, Domain, &str)] = &[
            ("wifi keeps dropping", Domain::Net, "wifi_loss"),
            ("wifi slow on deco mesh", Domain::Net, "bad_signal"),
            ("ai-shared froze", Domain::Storage, "smb_stale_mount"),
            ("esp32 port permission denied", Domain::Serial, "serial_no_dialout"),
            ("laptop is hot and slow", Domain::Hardware, "thermal_throttling"),
            ("ollama won't respond", Domain::Offline, "ollama_down"),
            ("dns broken on magicdns", Domain::Net, "tailscale_dns"),
            ("no internet at all", Domain::Net, "wan_down"),
            ("disk full no space left on device", Domain::Storage, "disk_critical"),
            ("out of memory ram swapping", Domain::System, "memory_pressure"),
            ("tailscale disconnected vpn broke internet", Domain::Offline, "tailscaled_down"),
            ("battery draining fast", Domain::Hardware, "battery_critical"),
            ("kiwix offline docs missing", Domain::Offline, "kiwix_missing"),
            ("ethernet cable packet loss", Domain::Net, "eth_loss"),
            ("systemd service failed", Domain::System, "systemd_failed_units"),
        ];

        for (query, expected_domain, expected_finding) in cases {
            let plan = route_problem(query);
            assert!(
                plan.domains.contains(expected_domain),
                "query '{query}' expected domain {:?}, got {:?}",
                expected_domain,
                plan.domains
            );
            assert!(
                plan.boosted_finding_ids.iter().any(|f| f == expected_finding),
                "query '{query}' expected boosted finding '{expected_finding}', got {:?}",
                plan.boosted_finding_ids
            );
            assert!(
                plan.confidence >= 70,
                "query '{query}' had unexpectedly low confidence {}",
                plan.confidence
            );
        }
    }

    #[test]
    fn uncovered_topics_are_named_instead_of_implying_healthy() {
        let bt = route_problem("bluetooth headphones won't connect");
        assert!(bt.unsupported_topics.iter().any(|t| t == "Bluetooth"));
        assert!(bt.unsupported_topics.iter().any(|t| t.starts_with("sound")));
        assert!(bt.coverage_warning().unwrap().contains("no checks for"));

        let pi = route_problem("can't reach my pi");
        assert!(pi.unsupported_topics.iter().any(|t| t.contains("netdoctor")));

        assert!(route_problem("screen is dim").coverage_warning().is_some());
        assert!(route_problem("printer not working").coverage_warning().is_some());

        let sd = route_problem("sd card wont mount");
        assert!(sd.understood, "mount is still routed to storage");
        assert!(sd.unsupported_topics.iter().any(|t| t.starts_with("USB drives")));

        // Covered problems carry no warning, and covered words aren't mistaken for gaps.
        for q in ["my wifi keeps dropping", "laptop is hot", "ai-shared froze", "battery dies fast"] {
            let p = route_problem(q);
            assert!(p.unsupported_topics.is_empty(), "{q}: {:?}", p.unsupported_topics);
            assert!(p.coverage_warning().is_none(), "{q}");
        }

        let vague = route_problem("something is acting weird");
        assert!(!vague.understood);
        assert!(vague.coverage_warning().unwrap().contains("general scan"));
    }

    #[test]
    fn generic_or_empty_query_falls_back_to_all_domains() {
        for q in ["", "   ", "something is acting weird"] {
            let plan = route_problem(q);
            assert_eq!(plan.domains, Domain::ALL.to_vec());
            assert!(plan.confidence <= 30);
        }
    }

    #[test]
    fn prioritize_findings_elevates_causal_root_of_boosted_symptom() {
        let plan = route_problem("ai-shared froze");
        let findings = vec![
            Finding {
                id: "disk_warning".into(),
                domain: Domain::Storage,
                severity: Severity::Warning,
                title: "Disk 82%".into(),
                culprit: "disk".into(),
                evidence: vec![],
                causes: vec![],
                strategies: vec![],
                suppressed_by: None,
            },
            Finding {
                id: "tailscaled_down".into(),
                domain: Domain::Offline,
                severity: Severity::Error,
                title: "tailscaled inactive".into(),
                culprit: "tailscaled".into(),
                evidence: vec![],
                causes: vec!["smb_stale_mount".into()],
                strategies: vec![],
                suppressed_by: None,
            },
        ];
        let suppressed = vec![Finding {
            id: "smb_stale_mount".into(),
            domain: Domain::Storage,
            severity: Severity::Error,
            title: "AI-Shared stale".into(),
            culprit: "cifs".into(),
            evidence: vec![],
            causes: vec![],
            strategies: vec![],
            suppressed_by: Some("tailscaled_down".into()),
        }];

        let ranked = prioritize_findings(&plan, &findings, &suppressed);
        assert_eq!(ranked[0].id, "tailscaled_down");
    }

    #[test]
    fn natural_intent_parses_plain_english_commands_and_safety_posture() {
        assert_eq!(
            parse_natural_intent("save a baseline"),
            NaturalIntent::BaselineSave
        );
        assert_eq!(
            parse_natural_intent("what changed since baseline"),
            NaturalIntent::BaselineDrift
        );
        assert_eq!(
            parse_natural_intent("show past fixes"),
            NaturalIntent::History
        );
        assert_eq!(
            parse_natural_intent("check my thermal locks"),
            NaturalIntent::Locks
        );
        assert_eq!(
            parse_natural_intent("make battery last longer"),
            NaturalIntent::Optimize {
                situation: Some(Situation::MobileBattery)
            }
        );
        assert_eq!(
            parse_natural_intent("look around and suggest improvements"),
            NaturalIntent::Optimize { situation: None }
        );
        assert_eq!(
            parse_natural_intent("fix everything safely"),
            NaturalIntent::FixAll {
                fix_intent: NaturalFixIntent::AutoSafe
            }
        );
        assert_eq!(
            parse_natural_intent("how is my laptop"),
            NaturalIntent::Scan {
                domains: Vec::new(),
                situation: None
            }
        );

        // Specific problem diagnosis (read-only) vs interactive fix vs auto-safe vs dry-run
        assert_eq!(
            parse_natural_intent("why is ai-shared frozen"),
            NaturalIntent::Solve {
                problem: "why is ai-shared frozen".into(),
                fix_intent: NaturalFixIntent::None,
                situation: None,
            }
        );
        assert_eq!(
            parse_natural_intent("fix my wifi"),
            NaturalIntent::Solve {
                problem: "fix my wifi".into(),
                fix_intent: NaturalFixIntent::Interactive,
                situation: None,
            }
        );
        assert_eq!(
            parse_natural_intent("fix dns safely"),
            NaturalIntent::Solve {
                problem: "fix dns safely".into(),
                fix_intent: NaturalFixIntent::AutoSafe,
                situation: None,
            }
        );
        assert_eq!(
            parse_natural_intent("don't fix my wifi, just check"),
            NaturalIntent::Solve {
                problem: "don't fix my wifi, just check".into(),
                fix_intent: NaturalFixIntent::DryRun,
                situation: None,
            }
        );
    }
}
