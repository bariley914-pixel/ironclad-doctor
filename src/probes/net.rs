//! Network domain probe (`probes::net`) for `ironclad-doctor`.
//!
//! Pure Rust `std`-only implementation tailored to Linux Mint 22.3 / kernel 7.0
//! and IRONCLAD-01 (Deco `/22` Wi-Fi mesh, NetworkManager, `systemd-resolved`,
//! Tailscale MagicDNS). Every external parser is a pure function so failure
//! paths can be unit-tested deterministically without touching live interfaces.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use crate::exec::{CommandRunner, ExecError};
use crate::model::{InterfaceKind, InterfaceSummary, JsonValue, MeshCandidate, NetFacts, parse_json};

const CMD_TIMEOUT: Duration = Duration::from_secs(2);
const NET_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// 10 packets 0.2 s apart plus a 1 s wait for the last reply.
const PING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(4);
const DEFAULT_WAN_IP: &str = "1.1.1.1";
const DEFAULT_PUBLIC_DNS: &str = "1.1.1.1";
const DEFAULT_TEST_DOMAIN: &str = "example.com";
const DEFAULT_IPV6_TARGET: &str = "2606:4700:4700::1111";
const STUB_DNS_IP: &str = "127.0.0.53";
const TAILSCALE_MAGIC_DNS_IP: &str = "100.100.100.100";
const ROAM_MIN_DELTA_PCT: u8 = 12;

// ============================================================================
// Pure-Rust Socket Prober Abstraction (TCP/443 + Raw RFC 1035 UDP DNS)
// ============================================================================

/// Parsed DNS wire-protocol response returned by `parse_dns_response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsReply {
    pub txid: u16,
    pub rcode: u8,
    pub truncated: bool,
    pub answers_a: Vec<String>,
    pub answers_aaaa: Vec<String>,
}

impl DnsReply {
    /// True when RCODE is NOERROR (0), not truncated-without-answers, and at least one address arrived.
    pub fn is_usable(&self) -> bool {
        self.rcode == 0 && (!self.answers_a.is_empty() || !self.answers_aaaa.is_empty())
    }
}

/// Optional direct socket prober for zero-subprocess TCP/443 and RFC 1035 UDP DNS checks.
pub trait NetSocketProber: Send + Sync {
    fn tcp_connect(&self, addr: &str, timeout: Duration) -> Result<f64, String>;
    fn udp_dns(&self, server_ip: &str, domain: &str, timeout: Duration) -> Result<(DnsReply, f64), String>;
}

/// Production pure-Rust `std::net` socket prober (zero external crates or binaries).
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSocketProber;

impl NetSocketProber for RealSocketProber {
    fn tcp_connect(&self, addr: &str, timeout: Duration) -> Result<f64, String> {
        tcp_connect_check(addr, timeout)
    }

    fn udp_dns(
        &self,
        server_ip: &str,
        domain: &str,
        timeout: Duration,
    ) -> Result<(DnsReply, f64), String> {
        udp_dns_query(server_ip, domain, timeout)
    }
}

/// Perform a bounded TCP connect probe (e.g., `1.1.1.1:443`) using `std::net::TcpStream`.
pub fn tcp_connect_check(addr: &str, timeout: Duration) -> Result<f64, String> {
    let sock: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid socket address '{addr}': {e}"))?;
    let start = Instant::now();
    let _stream = TcpStream::connect_timeout(&sock, timeout)
        .map_err(|e| format!("tcp connect {addr} failed: {e}"))?;
    Ok(start.elapsed().as_secs_f64() * 1000.0)
}

/// Build an RFC 1035 UDP DNS A-record query packet (RD=1).
pub fn build_dns_query(domain: &str, txid: u16) -> Result<Vec<u8>, String> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("invalid DNS domain '{domain}'"));
    }

    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&txid.to_be_bytes()); // ID
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags: standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("invalid DNS label '{label}' in '{domain}'"));
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0); // Root label terminator
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

/// Parse an RFC 1035 UDP DNS response safely, rejecting truncated/malformed packets without panicking.
pub fn parse_dns_response(pkt: &[u8], expected_txid: u16) -> Result<DnsReply, String> {
    if pkt.len() < 12 {
        return Err(format!(
            "truncated DNS header: got {} bytes, need at least 12",
            pkt.len()
        ));
    }

    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return Err(format!(
            "DNS txid mismatch: expected 0x{expected_txid:04x}, got 0x{txid:04x}"
        ));
    }

    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is a query (QR=0), expected response (QR=1)".to_string());
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err("truncated DNS question section".to_string());
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut answers_a = Vec::new();
    let mut answers_aaaa = Vec::new();

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err("truncated DNS answer RR header".to_string());
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let _rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;

        if pos + rdlength > pkt.len() {
            return Err(format!(
                "truncated DNS answer RDATA: declared {rdlength} bytes at offset {pos}, packet len {}",
                pkt.len()
            ));
        }
        let rdata = &pkt[pos..pos + rdlength];
        pos += rdlength;

        match rtype {
            1 => {
                if rdlength != 4 {
                    return Err(format!("invalid DNS A record length: {rdlength}"));
                }
                answers_a.push(format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3]));
            }
            28 => {
                if rdlength != 16 {
                    return Err(format!("invalid DNS AAAA record length: {rdlength}"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                answers_aaaa.push(std::net::Ipv6Addr::from(octets).to_string());
            }
            _ => {}
        }
    }

    Ok(DnsReply {
        txid,
        rcode,
        truncated,
        answers_a,
        answers_aaaa,
    })
}

fn skip_dns_name(pkt: &[u8], start: usize) -> Result<usize, String> {
    let mut pos = start;
    let mut steps = 0usize;
    loop {
        if pos >= pkt.len() {
            return Err(format!("truncated DNS name at offset {pos}"));
        }
        steps += 1;
        if steps > 128 {
            return Err("DNS name exceeded max label count".to_string());
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        let tag = len & 0xC0;
        if tag == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err("truncated DNS compression pointer".to_string());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return Err(format!("out-of-bounds DNS compression pointer {ptr}"));
            }
            // Validate pointer target isn't self-looping without moving caller past the 2-byte pointer.
            validate_dns_pointer_chain(pkt, ptr)?;
            return Ok(pos + 2);
        }
        if tag != 0 {
            return Err(format!("invalid DNS label tag 0x{len:02x}"));
        }
        let next = pos + 1 + (len as usize);
        if next > pkt.len() {
            return Err(format!("truncated DNS label at offset {pos}"));
        }
        pos = next;
    }
}

fn validate_dns_pointer_chain(pkt: &[u8], mut ptr: usize) -> Result<(), String> {
    let mut jumps = 0usize;
    loop {
        if ptr >= pkt.len() {
            return Err(format!("out-of-bounds DNS pointer target {ptr}"));
        }
        let len = pkt[ptr];
        if len == 0 {
            return Ok(());
        }
        let tag = len & 0xC0;
        if tag == 0xC0 {
            jumps += 1;
            if jumps > 16 {
                return Err("DNS compression pointer loop detected".to_string());
            }
            if ptr + 1 >= pkt.len() {
                return Err("truncated DNS compression pointer in target".to_string());
            }
            ptr = (((len & 0x3F) as usize) << 8) | (pkt[ptr + 1] as usize);
        } else if tag == 0 {
            let next = ptr + 1 + (len as usize);
            if next > pkt.len() {
                return Err("truncated DNS label in pointer target".to_string());
            }
            ptr = next;
        } else {
            return Err(format!("invalid DNS label tag 0x{len:02x} in pointer target"));
        }
    }
}

/// Send a direct RFC 1035 UDP DNS A-record query to `server_ip:53` with strict timeout.
pub fn udp_dns_query(
    server_ip: &str,
    domain: &str,
    timeout: Duration,
) -> Result<(DnsReply, f64), String> {
    let ip: IpAddr = server_ip
        .parse()
        .map_err(|e| format!("invalid DNS server IP '{server_ip}': {e}"))?;
    let bind_addr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let sock = UdpSocket::bind(bind_addr)
        .map_err(|e| format!("failed to bind UDP socket for DNS probe: {e}"))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| format!("failed to set UDP read timeout: {e}"))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| format!("failed to set UDP write timeout: {e}"))?;

    let txid = ((Instant::now().elapsed().subsec_nanos() ^ std::process::id()) & 0xFFFF) as u16;
    let txid = if txid == 0 { 0x4242 } else { txid };
    let query = build_dns_query(domain, txid)?;
    let target = SocketAddr::new(ip, 53);

    let start = Instant::now();
    sock.send_to(&query, target)
        .map_err(|e| format!("UDP DNS send to {target} failed: {e}"))?;

    let mut buf = [0u8; 512];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("UDP DNS recv from {target} failed: {e}"))?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let reply = parse_dns_response(&buf[..n], txid)?;
    Ok((reply, elapsed_ms))
}

// ============================================================================
// Pure Configuration & Command Output Parsers
// ============================================================================

/// Subset of `~/.config/netdoctor/netdoctor.ini` used for mesh node naming and probe targets.
/// Note: `[general] interface` is NEVER copied into live `NetFacts.iface`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetdoctorConfig {
    pub public_ips: Vec<String>,
    pub public_dns: Vec<String>,
    pub test_domains: Vec<String>,
    pub home_ssid: Option<String>,
    /// Maps 4-octet BSSID radio group (`bytes[1..5]`, lowercase `xx:xx:xx:xx`) -> friendly node name.
    pub mesh_nodes: BTreeMap<String, String>,
}

/// Parse `~/.config/netdoctor/netdoctor.ini` cleanly without external INI crates.
pub fn parse_netdoctor_ini(text: &str) -> NetdoctorConfig {
    let mut cfg = NetdoctorConfig::default();
    let mut section = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        match section.as_str() {
            "general" => match key.to_ascii_lowercase().as_str() {
                "public_ips" => cfg.public_ips = split_csv(val),
                "public_dns" => cfg.public_dns = split_csv(val),
                "test_domains" => cfg.test_domains = split_csv(val),
                "home_ssid" => cfg.home_ssid = Some(val.to_string()),
                _ => {}
            },
            "mesh" => {
                let norm_key = key.to_ascii_lowercase().replace('-', ":");
                if is_valid_4octet_group(&norm_key) {
                    cfg.mesh_nodes.insert(norm_key, val.to_string());
                }
            }
            _ => {}
        }
    }
    cfg
}

fn split_csv(val: &str) -> Vec<String> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn is_valid_4octet_group(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Extract the 4-octet Deco/mesh radio group (bytes 2..5, 0-indexed `1..5`) from a MAC/BSSID.
/// Example: `"5A:02:00:AA:D5:A8"` -> `Some("02:00:aa:d5")`.
pub fn bssid_radio_group(bssid: &str) -> Option<String> {
    let cleaned = bssid.trim().replace("\\:", ":").replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    if !parts
        .iter()
        .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(
        format!("{}:{}:{}:{}", parts[1], parts[2], parts[3], parts[4]).to_ascii_lowercase(),
    )
}

/// Normalize a BSSID string to lowercase colon-separated hex if valid.
pub fn normalize_bssid(raw: &str) -> Option<String> {
    let cleaned = raw.trim().replace("\\:", ":").replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(cleaned.to_ascii_lowercase())
}

/// Infer `InterfaceKind` from Linux interface naming conventions.
pub fn classify_iface_name(name: &str) -> InterfaceKind {
    let lower = name.to_ascii_lowercase();
    if lower == "lo" {
        return InterfaceKind::Loopback;
    }
    if lower.starts_with("wl") || lower.starts_with("wlan") || lower.starts_with("wifi") {
        return InterfaceKind::Wifi;
    }
    if lower.starts_with("en")
        || lower.starts_with("eth")
        || lower.starts_with("em")
        || lower.starts_with("usb")
    {
        return InterfaceKind::Ethernet;
    }
    if lower.starts_with("tailscale")
        || lower.starts_with("wg")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("utun")
        || lower.starts_with("ppp")
        || lower.starts_with("nordlynx")
        || lower.starts_with("mullvad")
        || lower.starts_with("proton")
        || lower.starts_with("cscotun")
        || lower.starts_with("vpn")
    {
        return InterfaceKind::Vpn;
    }
    InterfaceKind::Unknown
}

/// Parse `ip -br addr` output into structured `InterfaceSummary` items.
pub fn parse_ip_br_addr(stdout: &str) -> Vec<InterfaceSummary> {
    let mut out = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        let name = raw_name.split('@').next().unwrap_or(raw_name).to_string();
        let kind = classify_iface_name(&name);
        let mut ipv4s = Vec::new();
        let mut ipv6s = Vec::new();
        for tok in parts {
            if tok.contains(':') {
                ipv6s.push(tok.to_string());
            } else if tok.contains('.') {
                ipv4s.push(tok.to_string());
            }
        }
        out.push(InterfaceSummary {
            name,
            kind,
            state: state.to_string(),
            ipv4s,
            ipv6s,
        });
    }
    out
}

/// Return true if an IPv6 address (with optional `/prefix`) is global unicast (`2000::/3`).
pub fn is_global_unicast_ipv6(addr_or_cidr: &str) -> bool {
    let bare = addr_or_cidr.split('/').next().unwrap_or(addr_or_cidr).trim();
    let Ok(v6) = bare.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    let seg0 = v6.segments()[0];
    (0x2000..=0x3fff).contains(&seg0)
}

/// Parsed default IPv4 route entry from `ip route`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub via: Option<String>,
    pub dev: Option<String>,
    pub src: Option<String>,
    pub metric: u32,
}

/// Parse default routes from `ip route` output, sorted by ascending metric.
pub fn parse_ip_route_defaults(stdout: &str) -> Vec<DefaultRoute> {
    let mut routes = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if !line.starts_with("default ") && line != "default" {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut via = None;
        let mut dev = None;
        let mut src = None;
        let mut metric = 0u32;
        let mut i = 1usize;
        while i < tokens.len() {
            match tokens[i] {
                "via" if i + 1 < tokens.len() => {
                    via = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "dev" if i + 1 < tokens.len() => {
                    dev = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "src" if i + 1 < tokens.len() => {
                    src = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "metric" if i + 1 < tokens.len() => {
                    if let Ok(m) = tokens[i + 1].parse::<u32>() {
                        metric = m;
                    }
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }
        routes.push(DefaultRoute {
            via,
            dev,
            src,
            metric,
        });
    }
    routes.sort_by_key(|r| r.metric);
    routes
}

/// Return true if `ip -6 route` contains an IPv6 default route.
pub fn parse_ip6_has_default_route(stdout: &str) -> bool {
    stdout
        .lines()
        .map(str::trim)
        .any(|l| l.starts_with("default ") || l == "default")
}

/// Parsed result of `ip route get <ip>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteGetInfo {
    pub via: Option<String>,
    pub dev: Option<String>,
    pub src: Option<String>,
}

/// Parse `ip route get 1.1.1.1` output (handles both `via <gw> dev <if>` and direct `dev <tun>`).
pub fn parse_ip_route_get(stdout: &str) -> RouteGetInfo {
    let mut info = RouteGetInfo::default();
    let Some(first_line) = stdout.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return info;
    };
    let tokens: Vec<&str> = first_line.split_whitespace().collect();
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            "via" if i + 1 < tokens.len() => {
                info.via = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "dev" if i + 1 < tokens.len() => {
                info.dev = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "src" if i + 1 < tokens.len() => {
                info.src = Some(tokens[i + 1].to_string());
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    info
}

/// Parsed ARP / neighbor table row from `ip neigh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighEntry {
    pub ip: String,
    pub dev: Option<String>,
    pub mac: Option<String>,
    pub state: String,
}

/// Parse `ip neigh` output (handles both `lladdr <mac> REACHABLE` and `FAILED`/`INCOMPLETE` without `lladdr`).
pub fn parse_ip_neigh(stdout: &str) -> Vec<NeighEntry> {
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let ip = tokens[0].to_string();
        let mut dev = None;
        let mut mac = None;
        let mut i = 1usize;
        while i < tokens.len() {
            match tokens[i] {
                "dev" if i + 1 < tokens.len() => {
                    dev = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "lladdr" if i + 1 < tokens.len() => {
                    mac = Some(tokens[i + 1].to_ascii_lowercase());
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }
        // State is the trailing uppercase keyword (REACHABLE, STALE, DELAY, PROBE, FAILED, INCOMPLETE, PERMANENT, NOARP).
        let state = tokens
            .iter()
            .rev()
            .find(|t| {
                matches!(
                    **t,
                    "REACHABLE"
                        | "STALE"
                        | "DELAY"
                        | "PROBE"
                        | "FAILED"
                        | "INCOMPLETE"
                        | "PERMANENT"
                        | "NOARP"
                        | "NONE"
                )
            })
            .map(|s| (*s).to_string())
            .unwrap_or_else(|| tokens.last().copied().unwrap_or("UNKNOWN").to_string());

        entries.push(NeighEntry { ip, dev, mac, state });
    }
    entries
}

/// Parse `rfkill list` output for Wi-Fi / Wireless LAN only (ignoring Bluetooth/WWAN).
/// Returns `(soft_blocked, hard_blocked)`.
pub fn parse_rfkill_list(stdout: &str) -> (bool, bool) {
    let mut soft = false;
    let mut hard = false;
    let mut in_wifi_block = false;

    for raw_line in stdout.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }
        let is_indented = raw_line.starts_with('\t') || raw_line.starts_with(' ');
        let line = raw_line.trim();
        if !is_indented {
            let lower = line.to_ascii_lowercase();
            in_wifi_block = lower.contains("wireless lan")
                || lower.contains("wlan")
                || lower.contains("wi-fi")
                || lower.contains("wifi");
            continue;
        }
        if !in_wifi_block {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("soft blocked:") {
            if rest.trim() == "yes" {
                soft = true;
            }
        } else if let Some(rest) = lower.strip_prefix("hard blocked:") {
            if rest.trim() == "yes" {
                hard = true;
            }
        }
    }
    (soft, hard)
}

/// Split an `nmcli -t` terse-mode line on unescaped `:` while unescaping `\:` and `\\`.
pub fn split_nmcli_terse(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(':') => current.push(':'),
                Some('\\') => current.push('\\'),
                Some(other) => {
                    current.push('\\');
                    current.push(other);
                }
                None => current.push('\\'),
            }
        } else if ch == ':' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

/// Parsed `nmcli -t -f RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI general`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NmGeneral {
    pub running: bool,
    pub state: String,
    pub connectivity: String,
    pub wifi_hw: bool,
    pub wifi_enabled: bool,
}

/// Parse `nmcli -t -f RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI general`.
pub fn parse_nmcli_general(stdout: &str) -> Option<NmGeneral> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    let fields = split_nmcli_terse(line);
    if fields.len() < 5 {
        return None;
    }
    Some(NmGeneral {
        running: fields[0].eq_ignore_ascii_case("running"),
        state: fields[1].clone(),
        connectivity: fields[2].clone(),
        wifi_hw: fields[3].eq_ignore_ascii_case("enabled"),
        wifi_enabled: fields[4].eq_ignore_ascii_case("enabled"),
    })
}

/// Parsed row from `nmcli -t -f NAME,TYPE,DEVICE connection show --active`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NmActiveConn {
    pub name: String,
    pub conn_type: String,
    pub device: String,
}

/// Parse `nmcli -t -f NAME,TYPE,DEVICE connection show --active`.
pub fn parse_nmcli_active_connections(stdout: &str) -> Vec<NmActiveConn> {
    let mut out = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields = split_nmcli_terse(line);
        if fields.len() < 3 {
            continue;
        }
        let name = fields[0].clone();
        let conn_type = fields[1].clone();
        let device = fields[2].clone();
        if !name.is_empty() || !device.is_empty() {
            out.push(NmActiveConn {
                name,
                conn_type,
                device,
            });
        }
    }
    out
}

fn kind_from_nm_type(conn_type: &str) -> InterfaceKind {
    match conn_type.to_ascii_lowercase().as_str() {
        "802-11-wireless" | "wifi" => InterfaceKind::Wifi,
        "802-3-ethernet" | "ethernet" => InterfaceKind::Ethernet,
        "loopback" => InterfaceKind::Loopback,
        "vpn" | "wireguard" | "tun" | "tap" => InterfaceKind::Vpn,
        _ => InterfaceKind::Unknown,
    }
}

/// Parsed `iw dev` managed interface block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IwInterface {
    pub name: String,
    pub iface_type: String,
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
}

/// Parse `iw dev` output (skips unnamed P2P-device blocks).
pub fn parse_iw_dev(stdout: &str) -> Vec<IwInterface> {
    let mut ifaces = Vec::new();
    let mut cur: Option<IwInterface> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("phy#") || line.starts_with("Unnamed/") {
            if let Some(done) = cur.take() {
                ifaces.push(done);
            }
            continue;
        }
        if let Some(name) = line.strip_prefix("Interface ") {
            if let Some(done) = cur.take() {
                ifaces.push(done);
            }
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                cur = Some(IwInterface {
                    name: trimmed.to_string(),
                    ..Default::default()
                });
            }
            continue;
        }
        if let Some(ref mut iface) = cur {
            if let Some(t) = line.strip_prefix("type ") {
                iface.iface_type = t.trim().to_string();
            } else if let Some(s) = line.strip_prefix("ssid ") {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    iface.ssid = Some(trimmed.to_string());
                }
            } else if line.starts_with("channel ") {
                // Example: `channel 2 (2417 MHz), width: 20 MHz, center1: 2417 MHz`
                if let Some(lp) = line.find('(') {
                    if let Some(rp) = line[lp + 1..].find(" MHz") {
                        let num = line[lp + 1..lp + 1 + rp].trim();
                        if let Ok(f) = num.parse::<f64>() {
                            if f > 0.0 {
                                iface.freq_mhz = Some(f.round() as u32);
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(done) = cur.take() {
        ifaces.push(done);
    }
    ifaces
}

/// Parsed output of `iw dev <iface> link`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IwLinkInfo {
    pub connected: bool,
    pub bssid: Option<String>,
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub signal_dbm: Option<i32>,
}

/// Parse `iw dev <iface> link` output (handles float `freq: 2417.0` on kernel 7.0).
pub fn parse_iw_link(stdout: &str) -> IwLinkInfo {
    let mut info = IwLinkInfo::default();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.eq_ignore_ascii_case("Not connected.") {
            return IwLinkInfo::default();
        }
        if let Some(rest) = line.strip_prefix("Connected to ") {
            info.connected = true;
            if let Some(tok) = rest.split_whitespace().next() {
                info.bssid = normalize_bssid(tok);
            }
        } else if let Some(rest) = line.strip_prefix("SSID:") {
            let ssid = rest.trim();
            if !ssid.is_empty() {
                info.ssid = Some(ssid.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("freq:") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(f) = tok.parse::<f64>() {
                    if f.is_finite() && f > 0.0 {
                        info.freq_mhz = Some(f.round() as u32);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("signal:") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(dbm) = tok.parse::<i32>() {
                    info.signal_dbm = Some(dbm);
                }
            }
        }
    }
    info
}

/// Parse `iw dev <iface> get power_save`.
pub fn parse_iw_power_save(stdout: &str) -> Option<bool> {
    for raw_line in stdout.lines() {
        let lower = raw_line.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("power save:") {
            match rest.trim() {
                "on" => return Some(true),
                "off" => return Some(false),
                _ => {}
            }
        }
    }
    None
}

/// One scanned Wi-Fi AP row from `nmcli -t -f IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL dev wifi list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiScanEntry {
    pub in_use: bool,
    pub bssid: String,
    pub ssid: String,
    pub channel: Option<u32>,
    pub freq_mhz: Option<u32>,
    pub signal_pct: Option<u8>,
}

/// Parse `nmcli -t -f IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL dev wifi list --rescan no`.
/// Safely handles escaped `\:` in BSSID/SSID and malformed `--` signal/freq fields.
pub fn parse_nmcli_wifi_list(stdout: &str) -> Vec<WifiScanEntry> {
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }
        let fields = split_nmcli_terse(raw_line);
        if fields.len() < 6 {
            continue;
        }
        let in_use = fields[0].trim() == "*";
        let Some(bssid) = normalize_bssid(&fields[1]) else {
            continue;
        };
        let ssid = fields[2].clone();
        let channel = fields[3].trim().parse::<u32>().ok();
        let freq_mhz = fields[4]
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|f| f.is_finite() && *f > 0.0)
            .map(|f| f.round() as u32);
        let signal_pct = fields[5]
            .trim()
            .parse::<u8>()
            .ok()
            .map(|p| p.min(100));

        entries.push(WifiScanEntry {
            in_use,
            bssid,
            ssid,
            channel,
            freq_mhz,
            signal_pct,
        });
    }
    entries
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WifiBand {
    Band24,
    Band5,
    Band6,
}

fn wifi_band(freq_mhz: u32) -> Option<WifiBand> {
    match freq_mhz {
        2400..=2500 => Some(WifiBand::Band24),
        4900..=5920 => Some(WifiBand::Band5),
        5925..=7125 => Some(WifiBand::Band6),
        _ => None,
    }
}

/// Convert signal dBm to an approximate 0..=100 percentage (matching standard Linux NM scale).
pub fn dbm_to_signal_pct(dbm: i32) -> u8 {
    ((dbm + 100) * 2).clamp(0, 100) as u8
}

/// Find a strictly stronger same-SSID, same-band AP candidate (e.g. closer Deco mesh node).
pub fn find_better_same_band_bssid(
    current_bssid: &str,
    current_ssid: &str,
    current_freq_mhz: Option<u32>,
    current_signal_pct: Option<u8>,
    scan: &[WifiScanEntry],
    mesh_nodes: &BTreeMap<String, String>,
) -> Option<MeshCandidate> {
    if current_ssid.is_empty() {
        return None;
    }
    let cur_bssid = normalize_bssid(current_bssid)?;
    let cur_band = current_freq_mhz.and_then(wifi_band)?;
    let cur_pct = current_signal_pct?;
    let threshold = cur_pct.saturating_add(ROAM_MIN_DELTA_PCT);

    let mut best: Option<&WifiScanEntry> = None;
    for ap in scan {
        if ap.ssid != current_ssid {
            continue;
        }
        if ap.bssid == cur_bssid {
            continue;
        }
        let Some(ap_band) = ap.freq_mhz.and_then(wifi_band) else {
            continue;
        };
        if ap_band != cur_band {
            continue;
        }
        let Some(ap_pct) = ap.signal_pct else {
            continue;
        };
        if ap_pct < threshold {
            continue;
        }
        let is_better = match best {
            None => true,
            Some(prev) => ap_pct > prev.signal_pct.unwrap_or(0),
        };
        if is_better {
            best = Some(ap);
        }
    }

    best.map(|ap| {
        let node_name = bssid_radio_group(&ap.bssid).and_then(|g| mesh_nodes.get(&g).cloned());
        MeshCandidate {
            bssid: ap.bssid.clone(),
            node_name,
            signal_dbm: None,
            signal_pct: ap.signal_pct,
            freq_mhz: ap.freq_mhz,
        }
    })
}

/// Parsed summary from `ping` stdout.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PingStats {
    pub ok: bool,
    pub transmitted: u32,
    pub received: u32,
    pub loss_pct: Option<f64>,
    pub avg_ms: Option<f64>,
}

/// Parse Linux `iputils` `ping` output safely (including partial loss and error tokens).
pub fn parse_ping_output(stdout: &str) -> PingStats {
    let mut stats = PingStats::default();
    let mut sample_times: Vec<f64> = Vec::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.contains("packets transmitted") {
            for part in line.split(',') {
                let p = part.trim();
                if let Some(num) = p.strip_suffix("packets transmitted") {
                    if let Ok(v) = num.trim().parse::<u32>() {
                        stats.transmitted = v;
                    }
                } else if let Some(num) = p.strip_suffix("received") {
                    if let Ok(v) = num.trim().parse::<u32>() {
                        stats.received = v;
                    }
                } else if let Some(idx) = p.find("% packet loss") {
                    if let Ok(v) = p[..idx].trim().parse::<f64>() {
                        if v.is_finite() {
                            stats.loss_pct = Some(v);
                        }
                    }
                }
            }
        } else if line.starts_with("rtt ") || line.starts_with("round-trip ") {
            if let Some((_, rhs)) = line.split_once('=') {
                let values = rhs.split_whitespace().next().unwrap_or("");
                let mut cols = values.split('/');
                let _min = cols.next();
                if let Some(avg) = cols.next() {
                    if let Ok(v) = avg.parse::<f64>() {
                        if v.is_finite() {
                            stats.avg_ms = Some(v);
                        }
                    }
                }
            }
        } else if let Some(idx) = line.find("time=") {
            let rest = &line[idx + 5..];
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(v) = tok.parse::<f64>() {
                    if v.is_finite() {
                        sample_times.push(v);
                    }
                }
            }
        }
    }

    if stats.avg_ms.is_none() && !sample_times.is_empty() {
        let sum: f64 = sample_times.iter().sum();
        stats.avg_ms = Some(sum / sample_times.len() as f64);
    }
    if stats.loss_pct.is_none() && stats.transmitted > 0 {
        let lost = stats.transmitted.saturating_sub(stats.received);
        stats.loss_pct = Some((lost as f64 / stats.transmitted as f64) * 100.0);
    }
    stats.ok = stats.received > 0;
    stats
}

/// Per-link DNS block parsed from `resolvectl status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvectlLink {
    pub iface: String,
    pub default_route: bool,
    pub current_dns: Option<String>,
    pub dns_servers: Vec<String>,
    pub dns_domains: Vec<String>,
}

/// Parsed output of `resolvectl status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvectlInfo {
    pub stub_mode: bool,
    pub global_dns: Vec<String>,
    pub links: Vec<ResolvectlLink>,
    pub tailscale_magic_dns: bool,
}

/// Parse `resolvectl status` output, capturing stub mode, per-link DNS, and Tailscale MagicDNS (`100.100.100.100`).
pub fn parse_resolvectl_status(stdout: &str) -> ResolvectlInfo {
    let mut info = ResolvectlInfo::default();
    let mut in_global = false;
    let mut current_link: Option<ResolvectlLink> = None;
    let mut continuation_field: Option<&str> = None;

    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continuation_field = None;
            continue;
        }
        if trimmed == "Global" {
            if let Some(link) = current_link.take() {
                info.links.push(link);
            }
            in_global = true;
            continuation_field = None;
            continue;
        }
        if trimmed.starts_with("Link ") && trimmed.contains('(') && trimmed.contains(')') {
            if let Some(link) = current_link.take() {
                info.links.push(link);
            }
            in_global = false;
            continuation_field = None;
            if let (Some(lp), Some(rp)) = (trimmed.find('('), trimmed.rfind(')')) {
                if rp > lp + 1 {
                    let iface = trimmed[lp + 1..rp].trim().to_string();
                    current_link = Some(ResolvectlLink {
                        iface,
                        ..Default::default()
                    });
                }
            }
            continue;
        }

        if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
            let key = k_raw.trim();
            let val = v_raw.trim();
            match key {
                "resolv.conf mode" => {
                    continuation_field = None;
                    if val.eq_ignore_ascii_case("stub") {
                        info.stub_mode = true;
                    }
                }
                "Protocols" => {
                    continuation_field = None;
                    if let Some(ref mut link) = current_link {
                        link.default_route = val.split_whitespace().any(|t| t == "+DefaultRoute");
                    }
                }
                "Current DNS Server" => {
                    continuation_field = None;
                    let srv = strip_dns_server_meta(val);
                    if !srv.is_empty() {
                        if srv == TAILSCALE_MAGIC_DNS_IP {
                            info.tailscale_magic_dns = true;
                        }
                        if let Some(ref mut link) = current_link {
                            link.current_dns = Some(srv);
                        }
                    }
                }
                "DNS Servers" => {
                    continuation_field = Some("DNS Servers");
                    for tok in val.split_whitespace() {
                        let srv = strip_dns_server_meta(tok);
                        if srv.is_empty() {
                            continue;
                        }
                        if srv == TAILSCALE_MAGIC_DNS_IP {
                            info.tailscale_magic_dns = true;
                        }
                        if in_global {
                            push_unique(&mut info.global_dns, srv);
                        } else if let Some(ref mut link) = current_link {
                            push_unique(&mut link.dns_servers, srv);
                        }
                    }
                }
                "DNS Domain" => {
                    continuation_field = Some("DNS Domain");
                    if let Some(ref mut link) = current_link {
                        for tok in val.split_whitespace() {
                            push_unique(&mut link.dns_domains, tok.to_string());
                        }
                    }
                }
                _ => {
                    continuation_field = None;
                }
            }
        } else if let Some(field) = continuation_field {
            match field {
                "DNS Servers" => {
                    for tok in trimmed.split_whitespace() {
                        let srv = strip_dns_server_meta(tok);
                        if srv.is_empty() {
                            continue;
                        }
                        if srv == TAILSCALE_MAGIC_DNS_IP {
                            info.tailscale_magic_dns = true;
                        }
                        if in_global {
                            push_unique(&mut info.global_dns, srv);
                        } else if let Some(ref mut link) = current_link {
                            push_unique(&mut link.dns_servers, srv);
                        }
                    }
                }
                "DNS Domain" => {
                    if let Some(ref mut link) = current_link {
                        for tok in trimmed.split_whitespace() {
                            push_unique(&mut link.dns_domains, tok.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(link) = current_link.take() {
        info.links.push(link);
    }

    // Also flag MagicDNS if a tailscale link carries fd7a:115c:a1e0::53.
    for link in &info.links {
        if link.iface.starts_with("tailscale")
            && link
                .dns_servers
                .iter()
                .any(|s| s == TAILSCALE_MAGIC_DNS_IP || s.eq_ignore_ascii_case("fd7a:115c:a1e0::53"))
        {
            info.tailscale_magic_dns = true;
        }
    }

    info
}

fn strip_dns_server_meta(tok: &str) -> String {
    // Handles `192.168.68.52#dns.local` or `fe80::1%wlp1s0`
    let no_sni = tok.split('#').next().unwrap_or(tok);
    let no_zone = no_sni.split('%').next().unwrap_or(no_sni);
    no_zone.trim().to_string()
}

/// Parse `/etc/resolv.conf` `nameserver` directives.
pub fn parse_resolv_conf(text: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip) = parts.next() {
                push_unique(&mut servers, ip.to_string());
            }
        }
    }
    servers
}

/// Parsed output of `dig +noall +answer +stats +comments`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DigResult {
    pub ok: bool,
    pub rcode: Option<String>,
    pub truncated: bool,
    pub answers: Vec<String>,
    pub query_time_ms: Option<f64>,
}

/// Parse `dig` output, detecting NOERROR, SERVFAIL/REFUSED/NXDOMAIN, truncated (`tc`), and latency.
pub fn parse_dig_output(stdout: &str) -> DigResult {
    let mut res = DigResult::default();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with(";;") {
            if let Some(idx) = line.find("status:") {
                let after = line[idx + 7..].trim();
                let code = after
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .next()
                    .unwrap_or("");
                if !code.is_empty() {
                    res.rcode = Some(code.to_string());
                }
            }
            if line.contains("flags:") {
                if let Some(idx) = line.find("flags:") {
                    let after = &line[idx + 6..];
                    let flags_part = after.split(';').next().unwrap_or(after);
                    if flags_part.split_whitespace().any(|f| f == "tc") {
                        res.truncated = true;
                    }
                }
            }
            if let Some(idx) = line.find("Query time:") {
                let after = line[idx + 11..].trim();
                if let Some(num) = after.split_whitespace().next() {
                    if let Ok(ms) = num.parse::<f64>() {
                        if ms.is_finite() {
                            res.query_time_ms = Some(ms);
                        }
                    }
                }
            }
            continue;
        }
        if line.starts_with(';') {
            continue;
        }
        // Standard answer line: `example.com. 107 IN A 172.66.147.243`
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[2].eq_ignore_ascii_case("IN") {
            let rtype = cols[3];
            if rtype.eq_ignore_ascii_case("A") || rtype.eq_ignore_ascii_case("AAAA") {
                res.answers.push(cols[4].to_string());
            }
        }
    }

    let rcode_ok = match res.rcode.as_deref() {
        Some(code) => code.eq_ignore_ascii_case("NOERROR"),
        None => true,
    };
    res.ok = rcode_ok && !res.answers.is_empty();
    res
}

/// Parsed subset of `tailscale status --json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailscaleNetInfo {
    pub backend_state: String,
    pub connected: bool,
    pub magic_dns_suffix: Option<String>,
    pub exit_node: Option<String>,
    pub health_warnings: Vec<String>,
}

/// Parse `tailscale status --json` using zero-dep `parse_json`.
pub fn parse_tailscale_status_json(stdout: &str) -> Result<TailscaleNetInfo, String> {
    let val = parse_json(stdout).map_err(|e| e.to_string())?;
    let backend_state = val
        .get("BackendState")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let self_online = val
        .get("Self")
        .and_then(|s| s.get("Online"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let connected = backend_state == "Running" && self_online;

    let magic_dns_suffix = val
        .get("MagicDNSSuffix")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut exit_node = None;
    if let Some(en) = val.get("ExitNodeStatus") {
        if !en.is_null() {
            let id = en.get("ID").and_then(JsonValue::as_str);
            let first_ip = en
                .get("TailscaleIPs")
                .and_then(JsonValue::as_array)
                .and_then(|arr| arr.first())
                .and_then(JsonValue::as_str);
            // Try matching peer hostname by ID if available.
            let peer_host = id.and_then(|target_id| {
                val.get("Peer")
                    .and_then(JsonValue::as_object)
                    .and_then(|peers| {
                        peers.iter().find_map(|(_, peer)| {
                            let pid = peer.get("ID").and_then(JsonValue::as_str)?;
                            if pid == target_id {
                                peer.get("HostName")
                                    .and_then(JsonValue::as_str)
                                    .map(ToString::to_string)
                            } else {
                                None
                            }
                        })
                    })
            });
            exit_node = peer_host
                .or_else(|| first_ip.map(ToString::to_string))
                .or_else(|| id.map(ToString::to_string))
                .or_else(|| Some("exit-node".to_string()));
        }
    }

    let health_warnings = val
        .get("Health")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    Ok(TailscaleNetInfo {
        backend_state,
        connected,
        magic_dns_suffix,
        exit_node,
        health_warnings,
    })
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn is_mock_unmocked_err(err: &ExecError) -> bool {
    matches!(err, ExecError::NotFound(msg) if msg.starts_with("unmocked command:"))
}

// ============================================================================
// Main Network Probe Entry Points
// ============================================================================

/// Probe live network telemetry using `runner` (with pure-Rust socket fallback only
/// if `curl`/`dig` binaries are genuinely absent on the host).
pub fn probe_net(runner: &dyn CommandRunner) -> (NetFacts, Vec<String>) {
    probe_net_inner(runner, None)
}

/// Probe live network telemetry using `runner` for OS commands and `sockets` directly
/// for TCP/443 and RFC 1035 UDP DNS checks (ideal for deterministic socket-level testing).
pub fn probe_net_with_sockets(
    runner: &dyn CommandRunner,
    sockets: &dyn NetSocketProber,
) -> (NetFacts, Vec<String>) {
    probe_net_inner(runner, Some(sockets))
}

fn probe_net_inner(
    runner: &dyn CommandRunner,
    explicit_sockets: Option<&dyn NetSocketProber>,
) -> (NetFacts, Vec<String>) {
    let mut facts = NetFacts::default();
    let mut errors: Vec<String> = Vec::new();

    // 1. Optional netdoctor.ini config (mesh node names + probe targets; NEVER used as live iface state).
    let netdoctor_cfg = load_netdoctor_config(runner);
    let wan_ip = netdoctor_cfg
        .public_ips
        .first()
        .map(String::as_str)
        .unwrap_or(DEFAULT_WAN_IP);
    let public_dns = netdoctor_cfg
        .public_dns
        .first()
        .map(String::as_str)
        .unwrap_or(DEFAULT_PUBLIC_DNS);
    let test_domain = netdoctor_cfg
        .test_domains
        .first()
        .map(String::as_str)
        .unwrap_or(DEFAULT_TEST_DOMAIN);

    // 2. Core local OS state (fast, non-blocking).
    let ip_addr_out = runner.run("ip", &["-br", "addr"], CMD_TIMEOUT);
    match ip_addr_out {
        Ok(out) if out.timed_out => errors.push("net: ip -br addr timed out".to_string()),
        Ok(out) if out.success() => {
            facts.all_interfaces = parse_ip_br_addr(&out.stdout);
        }
        Ok(out) => errors.push(format!(
            "net: ip -br addr failed (exit {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        )),
        Err(e) => errors.push(format!("net: ip -br addr error: {e}")),
    }

    let default_routes = match runner.run("ip", &["route"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("net: ip route timed out".to_string());
            Vec::new()
        }
        Ok(out) if out.success() => parse_ip_route_defaults(&out.stdout),
        Ok(out) => {
            errors.push(format!(
                "net: ip route failed (exit {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
            Vec::new()
        }
        Err(e) => {
            errors.push(format!("net: ip route error: {e}"));
            Vec::new()
        }
    };

    let ip6_has_default = match runner.run("ip", &["-6", "route"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("net: ip -6 route timed out".to_string());
            false
        }
        Ok(out) if out.success() => parse_ip6_has_default_route(&out.stdout),
        Ok(_) => false,
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: ip -6 route error: {e}"));
            }
            false
        }
    };

    match runner.run("ip", &["route", "get", wan_ip], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => errors.push(format!("net: ip route get {wan_ip} timed out")),
        Ok(out) if out.success() => {
            let rg = parse_ip_route_get(&out.stdout);
            facts.route_to_wan_dev = rg.dev;
            facts.route_to_wan_via = rg.via;
        }
        Ok(_) => {
            // Non-zero exit (e.g., `Network is unreachable`) is a valid routing diagnostic, not a probe crash.
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: ip route get {wan_ip} error: {e}"));
            }
        }
    }

    match runner.run("rfkill", &["list"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => errors.push("net: rfkill list timed out".to_string()),
        Ok(out) if out.success() => {
            let (soft, hard) = parse_rfkill_list(&out.stdout);
            facts.rfkill_soft_blocked = soft;
            facts.rfkill_hard_blocked = hard;
        }
        Ok(out) => errors.push(format!(
            "net: rfkill list failed (exit {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        )),
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: rfkill list error: {e}"));
            }
        }
    }

    match runner.run(
        "nmcli",
        &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
        CMD_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => errors.push("net: nmcli general timed out".to_string()),
        Ok(out) if out.success() => {
            if let Some(nm) = parse_nmcli_general(&out.stdout) {
                facts.nm_running = nm.running;
                facts.nm_state = nm.state;
                facts.nm_connectivity = nm.connectivity;
                facts.nm_wifi_hw = nm.wifi_hw;
                facts.nm_wifi_enabled = nm.wifi_enabled;
            } else {
                errors.push(format!(
                    "net: malformed nmcli general output: '{}'",
                    out.stdout.trim()
                ));
            }
        }
        Ok(out) => {
            let stderr_lower = out.stderr.to_ascii_lowercase();
            if stderr_lower.contains("not running") {
                facts.nm_running = false;
                facts.nm_state = "not-running".to_string();
                facts.nm_connectivity = "none".to_string();
            } else {
                errors.push(format!(
                    "net: nmcli general failed (exit {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
        }
        Err(e) => errors.push(format!("net: nmcli general error: {e}")),
    }

    let nm_active = match runner.run(
        "nmcli",
        &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
        CMD_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => {
            errors.push("net: nmcli active connections timed out".to_string());
            Vec::new()
        }
        Ok(out) if out.success() => parse_nmcli_active_connections(&out.stdout),
        Ok(out) => {
            if facts.nm_running {
                errors.push(format!(
                    "net: nmcli active connections failed (exit {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            Vec::new()
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: nmcli active connections error: {e}"));
            }
            Vec::new()
        }
    };

    // Refine interface kinds using NetworkManager active connection types.
    for conn in &nm_active {
        let nm_kind = kind_from_nm_type(&conn.conn_type);
        if nm_kind != InterfaceKind::Unknown {
            if let Some(iface_summary) = facts
                .all_interfaces
                .iter_mut()
                .find(|i| i.name == conn.device)
            {
                iface_summary.kind = nm_kind;
            }
        }
    }

    // 3. Determine active primary physical interface, default route, IPv4, link-local, and NM profile.
    select_active_interface_and_route(&mut facts, &default_routes, &nm_active);

    // Check IPv6 global presence (only global unicast 2000::/3 on non-loopback/non-VPN OR IPv6 default route).
    let has_global_v6 = facts.all_interfaces.iter().any(|i| {
        !matches!(i.kind, InterfaceKind::Loopback | InterfaceKind::Vpn)
            && i.ipv6s.iter().any(|addr| is_global_unicast_ipv6(addr))
    });
    facts.ipv6_present = ip6_has_default || has_global_v6;

    // 4. Tailscale status (read-only JSON) + VPN/exit-node detection.
    match runner.run("tailscale", &["status", "--json"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => errors.push("net: tailscale status timed out".to_string()),
        Ok(out) if out.success() => match parse_tailscale_status_json(&out.stdout) {
            Ok(ts) => {
                facts.tailscale_connected = ts.connected;
                facts.tailscale_exit_node = ts.exit_node;
            }
            Err(e) => errors.push(format!("net: tailscale status JSON parse error: {e}")),
        },
        Ok(out) => {
            // Tailscale stopped / logged out commonly exits non-zero; only log if unexpected.
            let combined = format!("{} {}", out.stdout, out.stderr).to_ascii_lowercase();
            if !combined.contains("stopped")
                && !combined.contains("logged out")
                && !combined.contains("failed to connect to local tailscaled")
            {
                errors.push(format!(
                    "net: tailscale status failed (exit {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) && !matches!(e, ExecError::NotFound(_)) {
                errors.push(format!("net: tailscale status error: {e}"));
            }
        }
    }

    detect_vpn_state(&mut facts, &nm_active);

    // 5. DNS server discovery (`resolvectl status` + `/etc/resolv.conf`).
    let resolv_info = match runner.run("resolvectl", &["status"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push("net: resolvectl status timed out".to_string());
            None
        }
        Ok(out) if out.success() => Some(parse_resolvectl_status(&out.stdout)),
        Ok(out) => {
            errors.push(format!(
                "net: resolvectl status failed (exit {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
            None
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: resolvectl status error: {e}"));
            }
            None
        }
    };

    let resolv_conf_servers = match runner.read_file("/etc/resolv.conf") {
        Ok(txt) => parse_resolv_conf(&txt),
        Err(_) => Vec::new(),
    };

    let mut stub_in_use = resolv_conf_servers.iter().any(|s| s == STUB_DNS_IP);
    if resolv_conf_servers
        .iter()
        .any(|s| s == TAILSCALE_MAGIC_DNS_IP)
    {
        facts.tailscale_magic_dns = true;
    }

    if let Some(ref ri) = resolv_info {
        if ri.stub_mode {
            stub_in_use = true;
        }
        if ri.tailscale_magic_dns {
            facts.tailscale_magic_dns = true;
        }
        // Prefer DNS servers configured on the active interface's link.
        if let Some(ref active_if) = facts.iface {
            if let Some(link) = ri.links.iter().find(|l| &l.iface == active_if) {
                for s in &link.dns_servers {
                    push_unique(&mut facts.dns_servers, s.clone());
                }
            }
        }
        // Also collect any +DefaultRoute link DNS servers (e.g., if Tailscale overrides global DNS).
        for link in ri.links.iter().filter(|l| l.default_route) {
            for s in &link.dns_servers {
                push_unique(&mut facts.dns_servers, s.clone());
            }
        }
        if facts.dns_servers.is_empty() {
            for s in &ri.global_dns {
                push_unique(&mut facts.dns_servers, s.clone());
            }
        }
    }
    if facts.dns_servers.is_empty() {
        for s in &resolv_conf_servers {
            if s != STUB_DNS_IP {
                push_unique(&mut facts.dns_servers, s.clone());
            }
        }
        if facts.dns_servers.is_empty() {
            facts.dns_servers = resolv_conf_servers.clone();
        }
    }

    // 6. Wi-Fi telemetry & Deco mesh detection (strictly skipped on Ethernet!).
    if facts.is_wifi() {
        if let Some(wifi_if) = facts.iface.clone() {
            probe_wifi_details(runner, &wifi_if, &netdoctor_cfg, &mut facts, &mut errors);
        }
    }

    // 7. Bounded parallel active network probes (gateway ping, WAN ICMP, WAN HTTPS, stub DNS, direct DNS, IPv6).
    let has_route = facts.default_gateway.is_some() || facts.route_to_wan_dev.is_some();
    let gw_ip = facts.default_gateway.clone();
    // Only skip WAN probes for rfkill when Wi-Fi is the active interface (Ethernet works fine with Wi-Fi rfkill blocked!).
    let radio_blocks_active =
        facts.is_wifi() && (facts.rfkill_soft_blocked || facts.rfkill_hard_blocked);
    let should_probe_wan = !radio_blocks_active && has_route;
    let should_probe_v6 = should_probe_wan && facts.ipv6_present;

    let mut gw_res: Option<(PingStats, Vec<String>)> = None;
    let mut wan_icmp_res: Option<(PingStats, Vec<String>)> = None;
    let mut https_res: Option<(Option<bool>, bool, Vec<String>)> = None;
    let mut dns_direct_res: Option<(Option<bool>, Option<f64>, Vec<String>)> = None;
    let mut dns_stub_res: Option<(Option<bool>, Option<f64>, Vec<String>)> = None;
    let mut v6_res: Option<(Option<bool>, Vec<String>)> = None;

    thread::scope(|s| {
        let gw_handle = gw_ip.as_deref().map(|gw| {
            s.spawn(move || run_ping_probe(runner, gw, false, "gateway"))
        });

        let wan_icmp_handle = should_probe_wan
            .then(|| s.spawn(move || run_ping_probe(runner, wan_ip, false, "wan_icmp")));

        let https_handle = should_probe_wan
            .then(|| s.spawn(move || run_https_probe(runner, wan_ip, explicit_sockets)));

        let dns_direct_handle = should_probe_wan.then(|| {
            s.spawn(move || {
                run_dns_probe(
                    runner,
                    public_dns,
                    test_domain,
                    "dns_direct",
                    explicit_sockets,
                )
            })
        });

        let dns_stub_handle = (should_probe_wan && stub_in_use).then(|| {
            s.spawn(move || {
                run_dns_probe(
                    runner,
                    STUB_DNS_IP,
                    test_domain,
                    "dns_stub",
                    explicit_sockets,
                )
            })
        });

        let v6_handle = should_probe_v6.then(|| {
            s.spawn(move || {
                let (stats, errs) = run_ping_probe(runner, DEFAULT_IPV6_TARGET, true, "ipv6");
                (Some(stats.ok), errs)
            })
        });

        if let Some(h) = gw_handle {
            if let Ok(r) = h.join() {
                gw_res = Some(r);
            }
        }
        if let Some(h) = wan_icmp_handle {
            if let Ok(r) = h.join() {
                wan_icmp_res = Some(r);
            }
        }
        if let Some(h) = https_handle {
            if let Ok(r) = h.join() {
                https_res = Some(r);
            }
        }
        if let Some(h) = dns_direct_handle {
            if let Ok(r) = h.join() {
                dns_direct_res = Some(r);
            }
        }
        if let Some(h) = dns_stub_handle {
            if let Ok(r) = h.join() {
                dns_stub_res = Some(r);
            }
        }
        if let Some(h) = v6_handle {
            if let Ok(r) = h.join() {
                v6_res = Some(r);
            }
        }
    });

    if let Some((stats, errs)) = gw_res {
        facts.gateway_ping_ok = Some(stats.ok);
        facts.gateway_latency_ms = stats.avg_ms;
        facts.gateway_loss_pct = stats.loss_pct;
        errors.extend(errs);
    }

    // Read `ip neigh` AFTER gateway ping so ARP reflects live gateway state rather than stale cache.
    if let Some(ref gw) = facts.default_gateway {
        match runner.run("ip", &["neigh"], CMD_TIMEOUT) {
            Ok(out) if out.timed_out => errors.push("net: ip neigh timed out".to_string()),
            Ok(out) if out.success() => {
                let neighs = parse_ip_neigh(&out.stdout);
                let matched = neighs
                    .iter()
                    .find(|n| {
                        n.ip == *gw
                            && facts
                                .default_route_iface
                                .as_deref()
                                .map(|d| n.dev.as_deref() == Some(d))
                                .unwrap_or(true)
                    })
                    .or_else(|| neighs.iter().find(|n| n.ip == *gw));
                if let Some(entry) = matched {
                    facts.gateway_arp_state = Some(entry.state.clone());
                    facts.gateway_mac = entry.mac.clone();
                }
            }
            Ok(out) => errors.push(format!(
                "net: ip neigh failed (exit {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            )),
            Err(e) => {
                if !is_mock_unmocked_err(&e) {
                    errors.push(format!("net: ip neigh error: {e}"));
                }
            }
        }
    }

    if let Some((stats, errs)) = wan_icmp_res {
        facts.wan_icmp_ok = Some(stats.ok);
        facts.wan_icmp_latency_ms = stats.avg_ms;
        facts.wan_icmp_loss_pct = stats.loss_pct;
        errors.extend(errs);
    }

    if let Some((https_ok, tls_captive, errs)) = https_res {
        facts.wan_https_ok = https_ok;
        if tls_captive {
            facts.captive_portal_suspected = true;
        }
        errors.extend(errs);
    }

    if facts.nm_connectivity.eq_ignore_ascii_case("portal") {
        facts.captive_portal_suspected = true;
    }

    // Secondary captive portal check ONLY when NM reports limited + gateway reachable + HTTPS failed.
    if !facts.captive_portal_suspected
        && facts.nm_connectivity.eq_ignore_ascii_case("limited")
        && facts.gateway_ping_ok == Some(true)
        && facts.wan_https_ok == Some(false)
        && check_http_captive_portal(runner)
    {
        facts.captive_portal_suspected = true;
    }

    let mut stub_latency = None;
    if let Some((ok, lat, errs)) = dns_stub_res {
        facts.dns_stub_ok = ok;
        stub_latency = lat;
        errors.extend(errs);
    }

    let mut direct_latency = None;
    if let Some((ok, lat, errs)) = dns_direct_res {
        facts.dns_direct_ok = ok;
        direct_latency = lat;
        errors.extend(errs);
    }

    facts.dns_latency_ms = match (facts.dns_stub_ok, stub_latency, direct_latency) {
        (Some(true), Some(lat), _) => Some(lat),
        (_, _, Some(lat)) => Some(lat),
        (_, Some(lat), None) => Some(lat),
        _ => None,
    };

    if let Some((v6_ok, errs)) = v6_res {
        facts.ipv6_ok = v6_ok;
        errors.extend(errs);
    }

    (facts, errors)
}

fn load_netdoctor_config(runner: &dyn CommandRunner) -> NetdoctorConfig {
    let Some(home) = runner.env_var("HOME") else {
        return NetdoctorConfig::default();
    };
    let path = format!("{home}/.config/netdoctor/netdoctor.ini");
    match runner.read_file(&path) {
        Ok(txt) => parse_netdoctor_ini(&txt),
        Err(_) => NetdoctorConfig::default(),
    }
}

fn select_active_interface_and_route(
    facts: &mut NetFacts,
    default_routes: &[DefaultRoute],
    nm_active: &[NmActiveConn],
) {
    // 1. Identify primary physical default route (prefer non-VPN physical route if present).
    let physical_default = default_routes.iter().find(|r| {
        r.dev
            .as_deref()
            .map(|d| {
                let k = iface_kind_lookup(&facts.all_interfaces, d);
                !matches!(k, InterfaceKind::Vpn | InterfaceKind::Loopback)
            })
            .unwrap_or(false)
    });
    let best_default = physical_default.or_else(|| default_routes.first());
    if let Some(route) = best_default {
        facts.default_gateway = route.via.clone();
        facts.default_route_iface = route.dev.clone();
    }

    // 2. Choose active physical interface:
    //    (a) physical default route dev, else
    //    (b) active NM Ethernet or Wi-Fi connection device, else
    //    (c) first UP physical interface in `ip -br addr`, else
    //    (d) first physical interface (Wi-Fi or Ethernet) in `ip -br addr`.
    let chosen_name: Option<String> = physical_default
        .and_then(|r| r.dev.clone())
        .or_else(|| {
            nm_active
                .iter()
                .find(|c| {
                    matches!(
                        kind_from_nm_type(&c.conn_type),
                        InterfaceKind::Ethernet | InterfaceKind::Wifi
                    ) && !c.device.is_empty()
                })
                .map(|c| c.device.clone())
        })
        .or_else(|| {
            facts
                .all_interfaces
                .iter()
                .find(|i| {
                    i.state.eq_ignore_ascii_case("UP")
                        && !matches!(i.kind, InterfaceKind::Loopback | InterfaceKind::Vpn)
                })
                .map(|i| i.name.clone())
        })
        .or_else(|| {
            // When no physical interface is UP (e.g. Wi-Fi rfkill blocked on a laptop with unplugged NIC),
            // prefer Wi-Fi over a DOWN Ethernet port so rfkill diagnostics target Wi-Fi accurately.
            facts
                .all_interfaces
                .iter()
                .find(|i| i.kind == InterfaceKind::Wifi)
                .or_else(|| {
                    facts
                        .all_interfaces
                        .iter()
                        .find(|i| i.kind == InterfaceKind::Ethernet)
                })
                .map(|i| i.name.clone())
        });

    if let Some(name) = chosen_name {
        facts.iface = Some(name.clone());
        if let Some(summary) = facts.all_interfaces.iter().find(|i| i.name == name) {
            facts.iface_type = summary.kind;
            facts.iface_operstate = Some(summary.state.clone());

            // Prefer non-link-local IPv4 if multiple addresses exist; fall back to 169.254.x.x.
            let stripped: Vec<String> = summary
                .ipv4s
                .iter()
                .map(|s| s.split('/').next().unwrap_or(s).to_string())
                .collect();
            let primary_v4 = stripped
                .iter()
                .find(|ip| !ip.starts_with("169.254."))
                .or_else(|| stripped.first())
                .cloned();
            if let Some(ip) = primary_v4 {
                facts.is_link_local = ip.starts_with("169.254.");
                facts.ipv4_addr = Some(ip);
            }
        } else {
            facts.iface_type = classify_iface_name(&name);
        }

        // Match NM connection profile NAME strictly by device (NEVER substitute SSID!).
        if let Some(conn) = nm_active.iter().find(|c| c.device == name) {
            facts.active_connection = Some(conn.name.clone());
            facts.active_connection_type = Some(conn.conn_type.clone());
            let nm_kind = kind_from_nm_type(&conn.conn_type);
            if nm_kind != InterfaceKind::Unknown {
                facts.iface_type = nm_kind;
            }
        }
    }
}

fn iface_kind_lookup(all: &[InterfaceSummary], name: &str) -> InterfaceKind {
    all.iter()
        .find(|i| i.name == name)
        .map(|i| i.kind)
        .unwrap_or_else(|| classify_iface_name(name))
}

fn detect_vpn_state(facts: &mut NetFacts, nm_active: &[NmActiveConn]) {
    // 1. WAN route going over a VPN interface (including Tailscale exit node!).
    if let Some(ref wan_dev) = facts.route_to_wan_dev {
        if iface_kind_lookup(&facts.all_interfaces, wan_dev) == InterfaceKind::Vpn {
            facts.vpn_active = true;
            facts.vpn_name = if wan_dev.starts_with("tailscale") {
                facts
                    .tailscale_exit_node
                    .clone()
                    .map(|n| format!("tailscale-exit:{n}"))
                    .or_else(|| Some("tailscale-exit".to_string()))
            } else {
                Some(wan_dev.clone())
            };
            return;
        }
    }

    // 2. Tailscale exit node explicitly active in `tailscale status --json`.
    if let Some(ref exit_node) = facts.tailscale_exit_node {
        facts.vpn_active = true;
        facts.vpn_name = Some(format!("tailscale-exit:{exit_node}"));
        return;
    }

    // 3. Non-Tailscale active VPN/WireGuard connection in NM.
    if let Some(vpn_conn) = nm_active.iter().find(|c| {
        let t = c.conn_type.to_ascii_lowercase();
        (t == "vpn" || t == "wireguard")
            || (t == "tun" && !c.device.starts_with("tailscale") && !c.name.starts_with("tailscale"))
    }) {
        facts.vpn_active = true;
        facts.vpn_name = Some(vpn_conn.name.clone());
        return;
    }

    // 4. Non-Tailscale UP VPN interface (e.g. `wg0`, `tun0`, `nordlynx`).
    if let Some(vpn_if) = facts.all_interfaces.iter().find(|i| {
        i.kind == InterfaceKind::Vpn
            && !i.name.starts_with("tailscale")
            && (i.state.eq_ignore_ascii_case("UP") || i.state.eq_ignore_ascii_case("UNKNOWN"))
            && !i.ipv4s.is_empty()
    }) {
        facts.vpn_active = true;
        facts.vpn_name = Some(vpn_if.name.clone());
    }
}

fn probe_wifi_details(
    runner: &dyn CommandRunner,
    wifi_if: &str,
    netdoctor_cfg: &NetdoctorConfig,
    facts: &mut NetFacts,
    errors: &mut Vec<String>,
) {
    // `iw dev <iface> link`
    match runner.run("iw", &["dev", wifi_if, "link"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => errors.push(format!("net: iw dev {wifi_if} link timed out")),
        Ok(out) if out.success() => {
            let link = parse_iw_link(&out.stdout);
            if link.connected {
                facts.ssid = link.ssid;
                facts.bssid = link.bssid;
                facts.wifi_freq_mhz = link.freq_mhz;
                facts.wifi_signal_dbm = link.signal_dbm;
                if let Some(dbm) = link.signal_dbm {
                    facts.wifi_signal_pct = Some(dbm_to_signal_pct(dbm));
                }
            }
        }
        Ok(out) => errors.push(format!(
            "net: iw dev {wifi_if} link failed (exit {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        )),
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: iw dev {wifi_if} link error: {e}"));
            }
        }
    }

    // `iw dev <iface> get power_save`
    match runner.run("iw", &["dev", wifi_if, "get", "power_save"], CMD_TIMEOUT) {
        Ok(out) if out.timed_out => {
            errors.push(format!("net: iw dev {wifi_if} get power_save timed out"))
        }
        Ok(out) if out.success() => {
            facts.wifi_power_save = parse_iw_power_save(&out.stdout);
        }
        Ok(out) => errors.push(format!(
            "net: iw dev {wifi_if} get power_save failed (exit {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        )),
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: iw dev {wifi_if} get power_save error: {e}"));
            }
        }
    }

    // Map current BSSID to Deco mesh node name via 4-octet radio group.
    if let Some(ref bssid) = facts.bssid {
        facts.mesh_node_name =
            bssid_radio_group(bssid).and_then(|g| netdoctor_cfg.mesh_nodes.get(&g).cloned());
    }

    // Visible AP scan (non-blocking `--rescan no`) for accurate NM signal % & better same-band BSSID.
    match runner.run(
        "nmcli",
        &[
            "-t",
            "-f",
            "IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL",
            "dev",
            "wifi",
            "list",
            "--rescan",
            "no",
        ],
        CMD_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => errors.push("net: nmcli wifi list timed out".to_string()),
        Ok(out) if out.success() => {
            let scan = parse_nmcli_wifi_list(&out.stdout);
            // If current AP is in the scan with a valid signal %, prefer NM's live percentage for fair comparison.
            if let Some(ref cur_bssid) = facts.bssid {
                if let Some(cur_ap) = scan.iter().find(|ap| &ap.bssid == cur_bssid) {
                    if let Some(pct) = cur_ap.signal_pct {
                        facts.wifi_signal_pct = Some(pct);
                    }
                    if facts.wifi_freq_mhz.is_none() {
                        facts.wifi_freq_mhz = cur_ap.freq_mhz;
                    }
                }
            }
            if let (Some(ref cur_bssid), Some(ref cur_ssid)) = (&facts.bssid, &facts.ssid) {
                facts.better_bssid = find_better_same_band_bssid(
                    cur_bssid,
                    cur_ssid,
                    facts.wifi_freq_mhz,
                    facts.wifi_signal_pct,
                    &scan,
                    &netdoctor_cfg.mesh_nodes,
                );
            }
        }
        Ok(out) => {
            if facts.nm_running && !facts.rfkill_soft_blocked && !facts.rfkill_hard_blocked {
                errors.push(format!(
                    "net: nmcli wifi list failed (exit {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errors.push(format!("net: nmcli wifi list error: {e}"));
            }
        }
    }
}

fn run_ping_probe(
    runner: &dyn CommandRunner,
    target: &str,
    ipv6: bool,
    label: &str,
) -> (PingStats, Vec<String>) {
    let mut errs = Vec::new();
    let res = if ipv6 {
        runner.run("ping", &["-6", "-c", "1", "-W", "1", target], NET_PROBE_TIMEOUT)
    } else {
        runner.run(
            "ping",
            &["-c", "2", "-W", "1", "-i", "0.2", target],
            NET_PROBE_TIMEOUT,
        )
    };
    match res {
        Ok(out) if out.timed_out => {
            errs.push(format!("net: {label} ping to {target} timed out"));
            (
                PingStats {
                    ok: false,
                    loss_pct: Some(100.0),
                    ..Default::default()
                },
                errs,
            )
        }
        Ok(out) => {
            let mut stats = parse_ping_output(&out.stdout);
            if !out.success() && stats.transmitted == 0 && stats.loss_pct.is_none() {
                stats.ok = false;
                stats.loss_pct = Some(100.0);
            }
            // With 2 packets, one stray drop reads as "50% loss". Partial loss is re-measured
            // over 10 packets before anyone is told their Wi-Fi is dropping packets.
            if !ipv6 && stats.received > 0 && stats.received < stats.transmitted {
                if let Ok(confirm) = runner.run(
                    "ping",
                    &["-c", "10", "-W", "1", "-i", "0.2", target],
                    PING_CONFIRM_TIMEOUT,
                ) {
                    let c = parse_ping_output(&confirm.stdout);
                    if !confirm.timed_out && c.transmitted > 0 {
                        stats = c;
                    }
                }
            }
            (stats, errs)
        }
        Err(e) => {
            if !is_mock_unmocked_err(&e) {
                errs.push(format!("net: {label} ping error: {e}"));
            }
            (PingStats::default(), errs)
        }
    }
}

fn run_https_probe(
    runner: &dyn CommandRunner,
    wan_ip: &str,
    explicit_sockets: Option<&dyn NetSocketProber>,
) -> (Option<bool>, bool, Vec<String>) {
    let mut errs = Vec::new();

    if let Some(sockets) = explicit_sockets {
        let target = format!("{wan_ip}:443");
        return match sockets.tcp_connect(&target, CMD_TIMEOUT) {
            Ok(_) => (Some(true), false, errs),
            Err(e) => {
                errs.push(format!("net: tcp/443 probe failed: {e}"));
                (Some(false), false, errs)
            }
        };
    }

    let url = format!("https://{wan_ip}");
    match runner.run(
        "curl",
        &[
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "2",
            "--connect-timeout",
            "2",
            &url,
        ],
        NET_PROBE_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => {
            errs.push(format!("net: HTTPS probe to {url} timed out"));
            (Some(false), false, errs)
        }
        Ok(out) if out.success() => {
            let code = out.stdout.trim().parse::<u16>().unwrap_or(0);
            if (200..=499).contains(&code) {
                (Some(true), false, errs)
            } else {
                (Some(false), false, errs)
            }
        }
        Ok(out) => {
            // Curl exit 51/60 = TLS certificate verification failure (classic captive portal MITM).
            let tls_intercept = matches!(out.exit_code, Some(51) | Some(60));
            (Some(false), tls_intercept, errs)
        }
        Err(e) => {
            if is_mock_unmocked_err(&e) {
                // Keep MockRunner 100% isolated from host sockets.
                return (None, false, errs);
            }
            // Genuine missing `curl` on a minimal Linux system: fall back to pure-Rust TCP/443 connect.
            if matches!(e, ExecError::NotFound(_)) {
                let target = format!("{wan_ip}:443");
                match tcp_connect_check(&target, CMD_TIMEOUT) {
                    Ok(_) => (Some(true), false, errs),
                    Err(se) => {
                        errs.push(format!("net: tcp/443 fallback failed: {se}"));
                        (Some(false), false, errs)
                    }
                }
            } else {
                errs.push(format!("net: HTTPS probe error: {e}"));
                (None, false, errs)
            }
        }
    }
}

fn check_http_captive_portal(runner: &dyn CommandRunner) -> bool {
    match runner.run(
        "curl",
        &[
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "2",
            "--connect-timeout",
            "2",
            "http://connectivitycheck.gstatic.com/generate_204",
        ],
        NET_PROBE_TIMEOUT,
    ) {
        Ok(out) if out.success() => {
            let code = out.stdout.trim().parse::<u16>().unwrap_or(0);
            matches!(code, 200 | 301 | 302 | 303 | 307 | 308)
        }
        _ => false,
    }
}

fn run_dns_probe(
    runner: &dyn CommandRunner,
    server_ip: &str,
    domain: &str,
    label: &str,
    explicit_sockets: Option<&dyn NetSocketProber>,
) -> (Option<bool>, Option<f64>, Vec<String>) {
    let mut errs = Vec::new();

    if let Some(sockets) = explicit_sockets {
        return match sockets.udp_dns(server_ip, domain, CMD_TIMEOUT) {
            Ok((reply, ms)) => {
                if reply.truncated && !reply.is_usable() {
                    errs.push(format!("net: {label} ({server_ip}) returned truncated DNS reply"));
                }
                (Some(reply.is_usable()), Some(ms), errs)
            }
            Err(e) => {
                errs.push(format!("net: {label} ({server_ip}) UDP DNS error: {e}"));
                (Some(false), None, errs)
            }
        };
    }

    let at_server = format!("@{server_ip}");
    match runner.run(
        "dig",
        &[
            "+time=2",
            "+tries=1",
            "+noall",
            "+answer",
            "+stats",
            "+comments",
            &at_server,
            domain,
            "A",
        ],
        NET_PROBE_TIMEOUT,
    ) {
        Ok(out) if out.timed_out => {
            errs.push(format!("net: {label} ({server_ip}) dig timed out"));
            (Some(false), None, errs)
        }
        Ok(out) => {
            let parsed = parse_dig_output(&out.stdout);
            if parsed.truncated && !parsed.ok {
                errs.push(format!("net: {label} ({server_ip}) returned truncated DNS reply"));
            }
            (Some(out.success() && parsed.ok), parsed.query_time_ms, errs)
        }
        Err(e) => {
            if is_mock_unmocked_err(&e) {
                return (None, None, errs);
            }
            if matches!(e, ExecError::NotFound(_)) {
                match udp_dns_query(server_ip, domain, CMD_TIMEOUT) {
                    Ok((reply, ms)) => (Some(reply.is_usable()), Some(ms), errs),
                    Err(ue) => {
                        errs.push(format!("net: {label} UDP DNS fallback error: {ue}"));
                        (Some(false), None, errs)
                    }
                }
            } else {
                errs.push(format!("net: {label} dig error: {e}"));
                (None, None, errs)
            }
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CmdOutput, MockRunner};

    const REAL_IP_BR_ADDR_WIFI: &str = "\
lo               UNKNOWN        127.0.0.1/8 ::1/128
enp0s31f6        DOWN
enx020000bbccdd  DOWN
wlp1s0           UP             192.168.68.64/22 fe80::2/64
tailscale0       UNKNOWN        100.90.91.92/32 fd7a:115c:a1e0::aa:1/128 fe80::1/64
";

    const REAL_IP_ROUTE_WIFI: &str = "\
default via 192.168.68.1 dev wlp1s0 proto dhcp src 192.168.68.64 metric 600
192.168.68.0/22 dev wlp1s0 proto kernel scope link src 192.168.68.64 metric 600
";

    const REAL_NETDOCTOR_INI: &str = "\
[general]
interface = wlp1s0
public_ips = 1.1.1.1, 8.8.8.8
public_dns = 1.1.1.1, 9.9.9.9
test_domains = example.com, cloudflare.com
home_ssid = HomeNet

[mesh]
02:00:aa:cd = Satellite node 1
02:00:aa:d5 = Main node (router)
";

    const REAL_RESOLVECTL: &str = "\
Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 4 (wlp1s0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 75.75.75.75
       DNS Servers: 192.168.68.52 75.75.75.75

Link 5 (tailscale0)
    Current Scopes: DNS
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 100.100.100.100
       DNS Servers: 100.100.100.100 fd7a:115c:a1e0::53
        DNS Domain: tail0000.ts.net ~ts.net
";

    const REAL_TAILSCALE_JSON: &str = r#"{
  "BackendState": "Running",
  "Self": { "Online": true, "HostName": "laptop" },
  "Health": [],
  "MagicDNSSuffix": "tail0000.ts.net"
}"#;

    #[test]
    fn parses_malformed_nmcli_dash_dash_signal_and_escaped_colons() {
        let out = "\
 :58\\:02\\:00\\:AA\\:D5\\:AE::2:2417 MHz:--
*:5A\\:02\\:00\\:AA\\:D5\\:A8:My\\:Mesh:2:2417 MHz:55
 :5A\\:02\\:00\\:AA\\:CD\\:30:My\\:Mesh:2:2417 MHz:88
 :5E\\:02\\:00\\:AA\\:CD\\:31:My\\:Mesh:40:5200 MHz:95
broken-line-with-too-few-cols
";
        let entries = parse_nmcli_wifi_list(out);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].bssid, "58:02:00:aa:d5:ae");
        assert_eq!(entries[0].signal_pct, None, "`--` signal must parse cleanly as None");
        assert_eq!(entries[1].ssid, "My:Mesh");
        assert!(entries[1].in_use);

        let cfg = parse_netdoctor_ini(REAL_NETDOCTOR_INI);
        assert_eq!(
            bssid_radio_group("5A:02:00:AA:D5:A8").as_deref(),
            Some("02:00:aa:d5")
        );
        // Must pick same-band (2.4 GHz, 88%) over stronger 5 GHz (95%)!
        let better = find_better_same_band_bssid(
            "5a:02:00:aa:d5:a8",
            "My:Mesh",
            Some(2417),
            Some(55),
            &entries,
            &cfg.mesh_nodes,
        )
        .expect("should detect better same-band mesh candidate");
        assert_eq!(better.bssid, "5a:02:00:aa:cd:30");
        assert_eq!(better.node_name.as_deref(), Some("Satellite node 1"));
        assert_eq!(better.signal_pct, Some(88));
        assert_eq!(better.freq_mhz, Some(2417));
    }

    #[test]
    fn rejects_empty_and_truncated_dns_wire_packets_without_panicking() {
        let txid = 0x1234;
        // Empty packet
        assert!(parse_dns_response(&[], txid).is_err());
        // Truncated 8-byte header
        assert!(parse_dns_response(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1], txid).is_err());

        // Truncated question section (claims QDCOUNT=1, stops mid-label)
        let trunc_q = [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x07, b'e', b'x',
        ];
        assert!(parse_dns_response(&trunc_q, txid).is_err());

        // Truncated answer RDATA (declares rdlength=4, only 2 bytes present)
        let trunc_rdata = [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, // header
            0x01, b'a', 0x00, 0, 1, 0, 1, // question: a. IN A
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, // only 2 of 4 RDATA bytes
        ];
        assert!(parse_dns_response(&trunc_rdata, txid).is_err());

        // Compression pointer self-loop must error cleanly, never infinite loop
        let loop_pkt = [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, // header
            0xC0, 0x0C, 0, 1, 0, 1, // pointer to offset 12 (itself!)
        ];
        assert!(parse_dns_response(&loop_pkt, txid).is_err());

        // Valid response with TC=1 and 0 answers -> parsed with truncated=true, is_usable()=false
        let tc_pkt = [
            0x12, 0x34, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, // QR=1, TC=1, RD=1, RA=1
            0x01, b'a', 0x00, 0, 1, 0, 1,
        ];
        let tc_reply = parse_dns_response(&tc_pkt, txid).expect("valid header with TC flag");
        assert!(tc_reply.truncated);
        assert!(!tc_reply.is_usable());

        // Valid response with A record 93.184.216.34
        let valid_pkt = [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, // header
            0x01, b'a', 0x00, 0, 1, 0, 1, // question
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34, // answer
        ];
        let ok_reply = parse_dns_response(&valid_pkt, txid).expect("valid A response");
        assert!(ok_reply.is_usable());
        assert_eq!(ok_reply.answers_a, vec!["93.184.216.34"]);
    }

    #[test]
    fn probe_net_filtered_icmp_with_working_https_and_direct_dns_stays_online() {
        let mut mock = MockRunner::new();
        mock.with_env("HOME", "/home/user")
            .with_file("/home/user/.config/netdoctor/netdoctor.ini", REAL_NETDOCTOR_INI)
            .with_file("/etc/resolv.conf", "nameserver 127.0.0.53\n")
            .on_cmd("ip", &["-br", "addr"], Ok(CmdOutput::ok(REAL_IP_BR_ADDR_WIFI)))
            .on_cmd("ip", &["route"], Ok(CmdOutput::ok(REAL_IP_ROUTE_WIFI)))
            .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("fe80::/64 dev wlp1s0 metric 1024\n")))
            .on_cmd(
                "ip",
                &["route", "get", "1.1.1.1"],
                Ok(CmdOutput::ok("1.1.1.1 via 192.168.68.1 dev wlp1s0 src 192.168.68.64 uid 1000\n")),
            )
            .on_cmd(
                "ip",
                &["neigh"],
                Ok(CmdOutput::ok("192.168.68.1 dev wlp1s0 lladdr 58:02:00:aa:d5:ac REACHABLE\n")),
            )
            .on_cmd(
                "rfkill",
                &["list"],
                Ok(CmdOutput::ok(
                    "0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no\n1: hci0: Bluetooth\n\tSoft blocked: yes\n\tHard blocked: no\n",
                )),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
                Ok(CmdOutput::ok("running:connected:full:enabled:enabled\n")),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
                Ok(CmdOutput::ok(
                    "HomeProfile:802-11-wireless:wlp1s0\ntailscale0:tun:tailscale0\nlo:loopback:lo\n",
                )),
            )
            .on_cmd(
                "iw",
                &["dev", "wlp1s0", "link"],
                Ok(CmdOutput::ok(
                    "Connected to 5a:02:00:aa:d5:a8 (on wlp1s0)\n\tSSID: HomeNet\n\tfreq: 2417.0\n\tsignal: -34 dBm\n",
                )),
            )
            .on_cmd("iw", &["dev", "wlp1s0", "get", "power_save"], Ok(CmdOutput::ok("Power save: off\n")))
            .on_cmd(
                "nmcli",
                &["-t", "-f", "IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL", "dev", "wifi", "list", "--rescan", "no"],
                Ok(CmdOutput::ok("*:5A\\:02\\:00\\:AA\\:D5\\:A8:HomeNet:2:2417 MHz:84\n")),
            )
            .on_cmd("resolvectl", &["status"], Ok(CmdOutput::ok(REAL_RESOLVECTL)))
            .on_cmd("tailscale", &["status", "--json"], Ok(CmdOutput::ok(REAL_TAILSCALE_JSON)))
            // Gateway ping OK
            .on_cmd(
                "ping",
                &["-c", "2", "-W", "1", "-i", "0.2", "192.168.68.1"],
                Ok(CmdOutput::ok(
                    "2 packets transmitted, 2 received, 0% packet loss, time 200ms\nrtt min/avg/max/mdev = 1.5/2.0/2.5/0.5 ms\n",
                )),
            )
            // WAN ICMP filtered (100% loss)
            .on_cmd(
                "ping",
                &["-c", "2", "-W", "1", "-i", "0.2", "1.1.1.1"],
                Ok(CmdOutput {
                    stdout: "2 packets transmitted, 0 received, 100% packet loss, time 1000ms\n".into(),
                    stderr: String::new(),
                    exit_code: Some(1),
                    timed_out: false,
                    elapsed_ms: 1000,
                }),
            )
            // HTTPS succeeds!
            .on_prefix("curl", &["-sS"], Ok(CmdOutput::ok("301")))
            // Direct & stub DNS succeed!
            .on_prefix(
                "dig",
                &["+time=2"],
                Ok(CmdOutput::ok(
                    ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra;\nexample.com.\t60\tIN\tA\t104.20.23.154\n;; Query time: 24 msec\n",
                )),
            );

        let (facts, errors) = probe_net(&mock);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(facts.iface.as_deref(), Some("wlp1s0"));
        assert!(facts.is_wifi());
        assert!(!facts.rfkill_soft_blocked, "Bluetooth rfkill must not trigger Wi-Fi rfkill");
        assert_eq!(
            facts.active_connection.as_deref(),
            Some("HomeProfile"),
            "must capture NM profile NAME, not SSID"
        );
        assert_eq!(facts.ssid.as_deref(), Some("HomeNet"));
        assert_eq!(facts.mesh_node_name.as_deref(), Some("Main node (router)"));
        assert_eq!(facts.wifi_freq_mhz, Some(2417));
        assert_eq!(facts.wifi_power_save, Some(false));
        assert!(facts.tailscale_magic_dns);
        assert!(facts.tailscale_connected);
        assert!(!facts.vpn_active, "split-tunnel tailscale without exit node is not a WAN hijack VPN");
        assert_eq!(facts.dns_servers, vec!["192.168.68.52", "75.75.75.75"]);
        assert_eq!(facts.wan_icmp_ok, Some(false));
        assert_eq!(facts.wan_https_ok, Some(true));
        assert_eq!(facts.dns_direct_ok, Some(true));
        assert!(facts.internet_ok(), "filtered ICMP with working HTTPS/DNS must stay online");
        assert!(!facts.ipv6_present, "link-local + tailscale ULA alone must not flag IPv6 present");
        assert_eq!(facts.ipv6_ok, None);
    }

    #[test]
    fn probe_net_ethernet_skips_wifi_probes_and_clears_wifi_fields() {
        let mut mock = MockRunner::new();
        mock.with_file("/etc/resolv.conf", "nameserver 1.1.1.1\n")
            .on_cmd(
                "ip",
                &["-br", "addr"],
                Ok(CmdOutput::ok(
                    "lo UNKNOWN 127.0.0.1/8\nenp0s31f6 UP 10.0.0.42/24\nwlp1s0 DOWN\n",
                )),
            )
            .on_cmd(
                "ip",
                &["route"],
                Ok(CmdOutput::ok("default via 10.0.0.1 dev enp0s31f6 metric 100\n")),
            )
            .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("")))
            .on_cmd(
                "ip",
                &["route", "get", "1.1.1.1"],
                Ok(CmdOutput::ok("1.1.1.1 via 10.0.0.1 dev enp0s31f6 src 10.0.0.42\n")),
            )
            .on_cmd(
                "ip",
                &["neigh"],
                Ok(CmdOutput::ok("10.0.0.1 dev enp0s31f6 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n")),
            )
            .on_cmd("rfkill", &["list"], Ok(CmdOutput::ok("")))
            .on_cmd(
                "nmcli",
                &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
                Ok(CmdOutput::ok("running:connected:full:enabled:disabled\n")),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
                Ok(CmdOutput::ok("Wired connection 1:802-3-ethernet:enp0s31f6\n")),
            )
            .on_cmd("resolvectl", &["status"], Ok(CmdOutput::ok("Global\n")))
            .on_cmd("tailscale", &["status", "--json"], Err(ExecError::NotFound("no tailscale".into())))
            .on_prefix("ping", &["-c"], Ok(CmdOutput::ok("2 packets transmitted, 2 received, 0% packet loss\nrtt min/avg/max/mdev = 1.0/1.2/1.4/0.2 ms\n")))
            .on_prefix("curl", &["-sS"], Ok(CmdOutput::ok("200")))
            .on_prefix("dig", &["+time=2"], Ok(CmdOutput::ok("example.com. 60 IN A 93.184.216.34\n;; Query time: 12 msec\n")));

        let (facts, _errors) = probe_net(&mock);
        assert!(facts.is_ethernet());
        assert!(!facts.is_wifi());
        assert_eq!(facts.iface.as_deref(), Some("enp0s31f6"));
        assert_eq!(facts.active_connection.as_deref(), Some("Wired connection 1"));
        assert_eq!(facts.ssid, None);
        assert_eq!(facts.bssid, None);
        assert_eq!(facts.wifi_power_save, None);
        assert!(!mock.was_called("iw"), "Ethernet probe must never invoke `iw`");
    }

    #[test]
    fn probe_net_handles_missing_interfaces_link_local_and_hung_timeouts() {
        // Case 1: missing interfaces + hung nmcli timeout -> partial facts + recorded errors, no panic.
        let mut mock = MockRunner::new();
        mock.on_cmd("ip", &["-br", "addr"], Ok(CmdOutput::ok("lo UNKNOWN 127.0.0.1/8\n")))
            .on_cmd("ip", &["route"], Ok(CmdOutput::ok("")))
            .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("")))
            .on_cmd("rfkill", &["list"], Ok(CmdOutput::timeout(2000)))
            .on_cmd(
                "nmcli",
                &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
                Ok(CmdOutput::timeout(2000)),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
                Ok(CmdOutput::ok("")),
            )
            .on_cmd("resolvectl", &["status"], Ok(CmdOutput::timeout(2000)));

        let (facts, errors) = probe_net(&mock);
        assert_eq!(facts.iface, None);
        assert_eq!(facts.iface_type, InterfaceKind::Unknown);
        assert!(!facts.internet_ok());
        assert!(errors.iter().any(|e| e.contains("rfkill list timed out")));
        assert!(errors.iter().any(|e| e.contains("nmcli general timed out")));
        assert!(errors.iter().any(|e| e.contains("resolvectl status timed out")));

        // Case 2: link-local 169.254.x.x + Tailscale exit node hijack detection.
        let mut mock2 = MockRunner::new();
        mock2
            .on_cmd(
                "ip",
                &["-br", "addr"],
                Ok(CmdOutput::ok("wlp1s0 UP 169.254.12.34/16\ntailscale0 UNKNOWN 100.90.91.92/32\n")),
            )
            .on_cmd("ip", &["route"], Ok(CmdOutput::ok("default dev tailscale0 metric 50\n")))
            .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("")))
            .on_cmd(
                "ip",
                &["route", "get", "1.1.1.1"],
                Ok(CmdOutput::ok("1.1.1.1 dev tailscale0 table 52 src 100.90.91.92 uid 1000\n")),
            )
            .on_cmd("rfkill", &["list"], Ok(CmdOutput::ok("")))
            .on_cmd(
                "nmcli",
                &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
                Ok(CmdOutput::ok("running:connected:limited:enabled:enabled\n")),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
                Ok(CmdOutput::ok("CafeWifi:802-11-wireless:wlp1s0\n")),
            )
            .on_cmd("resolvectl", &["status"], Ok(CmdOutput::ok(REAL_RESOLVECTL)))
            .on_cmd(
                "tailscale",
                &["status", "--json"],
                Ok(CmdOutput::ok(
                    r#"{"BackendState":"Running","Self":{"Online":true},"ExitNodeStatus":{"ID":"n1","TailscaleIPs":["100.64.0.9"]},"Peer":{"k":{"ID":"n1","HostName":"home-exit"}}}"#,
                )),
            );

        let (facts2, _) = probe_net(&mock2);
        assert!(facts2.is_link_local);
        assert_eq!(facts2.ipv4_addr.as_deref(), Some("169.254.12.34"));
        assert_eq!(facts2.route_to_wan_dev.as_deref(), Some("tailscale0"));
        assert!(facts2.vpn_active);
        assert_eq!(facts2.tailscale_exit_node.as_deref(), Some("home-exit"));
        assert!(facts2.tailscale_magic_dns);
    }

    #[test]
    fn probe_net_with_custom_socket_prober_handles_truncated_dns_and_tcp_443() {
        struct TruncatedDnsSockets;
        impl NetSocketProber for TruncatedDnsSockets {
            fn tcp_connect(&self, _addr: &str, _timeout: Duration) -> Result<f64, String> {
                Ok(18.5)
            }
            fn udp_dns(
                &self,
                _server_ip: &str,
                _domain: &str,
                _timeout: Duration,
            ) -> Result<(DnsReply, f64), String> {
                Ok((
                    DnsReply {
                        txid: 1,
                        rcode: 0,
                        truncated: true,
                        answers_a: Vec::new(),
                        answers_aaaa: Vec::new(),
                    },
                    12.0,
                ))
            }
        }

        let mut mock = MockRunner::new();
        mock.with_file("/etc/resolv.conf", "nameserver 127.0.0.53\n")
            .on_cmd("ip", &["-br", "addr"], Ok(CmdOutput::ok("enp0s31f6 UP 192.168.1.10/24\n")))
            .on_cmd("ip", &["route"], Ok(CmdOutput::ok("default via 192.168.1.1 dev enp0s31f6\n")))
            .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("")))
            .on_cmd("ip", &["route", "get", "1.1.1.1"], Ok(CmdOutput::ok("1.1.1.1 via 192.168.1.1 dev enp0s31f6\n")))
            .on_cmd("ip", &["neigh"], Ok(CmdOutput::ok("192.168.1.1 dev enp0s31f6 lladdr 00:11:22:33:44:55 REACHABLE\n")))
            .on_cmd("rfkill", &["list"], Ok(CmdOutput::ok("")))
            .on_cmd(
                "nmcli",
                &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
                Ok(CmdOutput::ok("running:connected:full:enabled:disabled\n")),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
                Ok(CmdOutput::ok("Wired:802-3-ethernet:enp0s31f6\n")),
            )
            .on_cmd("resolvectl", &["status"], Ok(CmdOutput::ok("Global\n  resolv.conf mode: stub\n")))
            .on_prefix("ping", &["-c"], Ok(CmdOutput::err(1, "")));

        let (facts, errors) = probe_net_with_sockets(&mock, &TruncatedDnsSockets);
        assert_eq!(facts.wan_https_ok, Some(true));
        assert_eq!(facts.dns_direct_ok, Some(false));
        assert_eq!(facts.dns_stub_ok, Some(false));
        assert!(facts.internet_ok(), "TCP/443 reachable keeps internet_ok true");
        assert!(
            errors.iter().any(|e| e.contains("truncated DNS reply")),
            "truncated DNS must be surfaced in probe_errors: {errors:?}"
        );
    }

    #[test]
    fn ethernet_stays_online_when_wifi_rfkill_is_soft_blocked_and_all_down_prefers_wifi() {
        // Case A: Ethernet UP + Wi-Fi soft-blocked -> WAN probes must still run.
        let mut mock = MockRunner::new();
        mock.with_file("/etc/resolv.conf", "nameserver 1.1.1.1\n")
            .on_cmd("ip", &["-br", "addr"], Ok(CmdOutput::ok("enp0s31f6 UP 10.0.0.5/24\nwlp1s0 DOWN\n")))
            .on_cmd("ip", &["route"], Ok(CmdOutput::ok("default via 10.0.0.1 dev enp0s31f6\n")))
            .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("")))
            .on_cmd("ip", &["route", "get", "1.1.1.1"], Ok(CmdOutput::ok("1.1.1.1 via 10.0.0.1 dev enp0s31f6\n")))
            .on_cmd("ip", &["neigh"], Ok(CmdOutput::ok("10.0.0.1 dev enp0s31f6 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n")))
            .on_cmd("rfkill", &["list"], Ok(CmdOutput::ok("0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n")))
            .on_cmd(
                "nmcli",
                &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
                Ok(CmdOutput::ok("running:connected:full:enabled:disabled\n")),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
                Ok(CmdOutput::ok("Wired:802-3-ethernet:enp0s31f6\n")),
            )
            .on_cmd("resolvectl", &["status"], Ok(CmdOutput::ok("Global\n")))
            .on_prefix("ping", &["-c"], Ok(CmdOutput::ok("2 packets transmitted, 2 received, 0% packet loss\nrtt min/avg/max/mdev = 1.0/1.5/2.0/0.2 ms\n")))
            .on_prefix("curl", &["-sS"], Ok(CmdOutput::ok("301")))
            .on_prefix("dig", &["+time=2"], Ok(CmdOutput::ok("example.com. 60 IN A 93.184.216.34\n;; Query time: 15 msec\n")));

        let (facts, _) = probe_net(&mock);
        assert!(facts.is_ethernet());
        assert!(facts.rfkill_soft_blocked);
        assert!(facts.internet_ok(), "Ethernet must remain online even when Wi-Fi rfkill is soft-blocked");

        // Case B: Both Ethernet and Wi-Fi DOWN (e.g. rfkill blocked) -> prefers Wi-Fi over unplugged NIC.
        let mut mock_down = MockRunner::new();
        mock_down
            .on_cmd("ip", &["-br", "addr"], Ok(CmdOutput::ok("lo UNKNOWN 127.0.0.1/8\nenp0s31f6 DOWN\nwlp1s0 DOWN\n")))
            .on_cmd("ip", &["route"], Ok(CmdOutput::ok("")))
            .on_cmd("ip", &["-6", "route"], Ok(CmdOutput::ok("")))
            .on_cmd("rfkill", &["list"], Ok(CmdOutput::ok("0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n")))
            .on_cmd(
                "nmcli",
                &["-t", "-f", "RUNNING,STATE,CONNECTIVITY,WIFI-HW,WIFI", "general"],
                Ok(CmdOutput::ok("running:disconnected:none:enabled:disabled\n")),
            )
            .on_cmd(
                "nmcli",
                &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
                Ok(CmdOutput::ok("lo:loopback:lo\n")),
            )
            .on_cmd("resolvectl", &["status"], Ok(CmdOutput::ok("Global\n")));

        let (facts_down, _) = probe_net(&mock_down);
        assert_eq!(facts_down.iface.as_deref(), Some("wlp1s0"));
        assert!(facts_down.is_wifi());
        assert!(facts_down.rfkill_soft_blocked);
    }

    #[test]
    fn parse_dig_output_handles_servfail_and_truncated_tc_flag() {
        let tc = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12\n;; flags: qr rd ra tc;\n;; Query time: 14 msec\n";
        let r_tc = parse_dig_output(tc);
        assert!(r_tc.truncated);
        assert!(!r_tc.ok);
        assert_eq!(r_tc.query_time_ms, Some(14.0));

        let sf = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 13\n;; flags: qr rd ra;\n;; Query time: 5 msec\n";
        let r_sf = parse_dig_output(sf);
        assert!(!r_sf.ok);
        assert_eq!(r_sf.rcode.as_deref(), Some("SERVFAIL"));
    }
    #[test]
    fn one_dropped_packet_is_retested_before_reporting_loss() {
        let mut mock = MockRunner::new();
        mock.on_cmd(
            "ping",
            &["-c", "2", "-W", "1", "-i", "0.2", "192.168.68.1"],
            Ok(CmdOutput::ok(
                "2 packets transmitted, 1 received, 50% packet loss, time 200ms\nrtt min/avg/max/mdev = 1.5/2.0/2.5/0.5 ms\n",
            )),
        )
        .on_cmd(
            "ping",
            &["-c", "10", "-W", "1", "-i", "0.2", "192.168.68.1"],
            Ok(CmdOutput::ok(
                "10 packets transmitted, 10 received, 0% packet loss, time 1800ms\nrtt min/avg/max/mdev = 1.5/2.0/2.5/0.5 ms\n",
            )),
        );
        let (stats, _) = run_ping_probe(&mock, "192.168.68.1", false, "gateway");
        assert_eq!(stats.transmitted, 10);
        assert_eq!(stats.loss_pct, Some(0.0));

        // Total loss is a real outage signal: reported straight away, no retest.
        let mut down = MockRunner::new();
        down.on_cmd(
            "ping",
            &["-c", "2", "-W", "1", "-i", "0.2", "10.0.0.1"],
            Ok(CmdOutput::err(1, "")),
        );
        let (stats, _) = run_ping_probe(&down, "10.0.0.1", false, "gateway");
        assert_eq!(stats.loss_pct, Some(100.0));
        assert!(!down.calls().iter().any(|c| c.args.first().map(String::as_str) == Some("-c") && c.args.get(1).map(String::as_str) == Some("10")));
    }

}
