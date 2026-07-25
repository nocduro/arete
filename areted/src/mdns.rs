//! Minimal mDNS responder (RFC 6762 subset).
//!
//! Answers queries for `<hostname>.local` (A/AAAA), reverse-address
//! PTR queries (`in-addr.arpa`/`ip6.arpa` — how network scanners map
//! an IP they found to a name), and advertises the web UI over DNS-SD
//! (`_https._tcp.local`) on the management interface, so browsers can
//! reach `https://<hostname>.local` with zero infrastructure. Hand-rolled for the same reason as the
//! netlink crate: the subset we need is tiny, and the heavyweight
//! alternative (avahi) drags in dbus.
//!
//! # Security posture
//!
//! mDNS responders have two classic failure modes; both are designed
//! out rather than mitigated:
//!
//! **Reflection / amplification DDoS** (CERT VU#550620): internet
//! hosts abuse responders that answer unicast queries from off-link
//! sources, using them to bounce amplified traffic at spoofed
//! victims. This responder binds to the management interface
//! (SO_BINDTODEVICE), and drops any packet whose source address is
//! not inside one of that interface's own prefixes (RFC 6762 §11).
//! On top of that, multicast responses are limited to one per second
//! per address family (§6) and unicast responses to a small token
//! bucket, so even an on-link attacker gets bounded output.
//!
//! **Parser abuse** (avahi CVE-2006-2289 pointer loops, stack
//! exhaustion via recursive records): the responder never parses
//! resource records at all — only the DNS header and question
//! section. Name decompression accepts only strictly-backward
//! pointers, which makes termination a structural property rather
//! than a loop-counter hope. Everything runs in fixed buffers: one
//! 4 KiB receive buffer and one reusable response Vec, no per-packet
//! or per-peer allocation, no cache, no state about anyone else on
//! the network.
//!
//! # Deliberate omissions (RFC 6762 features we skip)
//!
//! - Probing / conflict resolution (§8): our hostname is derived
//!   from the switch MAC, unique by construction.
//! - Known-answer suppression (§7.1): would require parsing answer
//!   records from the network — the rate limiter bounds the cost of
//!   the occasional redundant response instead.
//! - NSEC negative responses (§6.1) and cross-family additionals.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use netlink_arena::{Bump, NetlinkRouteSocket};

const MDNS_PORT: u16 = 5353;
const MDNS_GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

/// Largest query we look at. Questions come first in the packet, so
/// a datagram truncated at this size still parses fine.
const MAX_PACKET: usize = 4096;
/// Questions parsed per packet; the rest are ignored.
const MAX_QUESTIONS: u16 = 16;
/// RFC 6762 §10: records containing the host name use TTL 120s.
const HOST_TTL: u32 = 120;
/// Other records (PTR) use 75 minutes.
const SERVICE_TTL: u32 = 4500;
/// RFC 6762 §6.7: legacy unicast responses cap TTL at 10s.
const LEGACY_TTL: u32 = 10;
/// How long the interface address cache stays fresh.
const ADDR_CACHE: Duration = Duration::from_secs(10);

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;

// IFA_F_* flags: addresses still in (or failed) duplicate address
// detection must not be advertised.
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_TENTATIVE: u32 = 0x40;

// --- Names -------------------------------------------------------

/// The names this responder is authoritative for, precomputed in
/// DNS wire format (length-prefixed labels, lowercase).
struct Names {
    /// `<hostname>.local`
    host: Vec<u8>,
    /// `<hostname>._https._tcp.local` (service instance)
    instance: Vec<u8>,
    /// `_https._tcp.local`
    service: Vec<u8>,
    /// `_services._dns-sd._udp.local` (DNS-SD service enumeration)
    enumeration: Vec<u8>,
    https_port: u16,
}

fn wire_name(labels: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in labels {
        debug_assert!(!l.is_empty() && l.len() <= 63);
        out.push(l.len() as u8);
        out.extend(l.bytes().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
    out
}

impl Names {
    fn new(hostname: &str, https_port: u16) -> Self {
        Self {
            host: wire_name(&[hostname, "local"]),
            instance: wire_name(&[hostname, "_https", "_tcp", "local"]),
            service: wire_name(&["_https", "_tcp", "local"]),
            enumeration: wire_name(&["_services", "_dns-sd", "_udp", "local"]),
            https_port,
        }
    }
}

// --- Reverse-address names ---------------------------------------
//
// Unlike the fixed name set above, the reverse names we own follow
// the interface's current addresses, so they are parsed from each
// question and checked against the live snapshot instead of being
// precomputed.

/// Wire suffix `in-addr.arpa.`
const REV_V4_SUFFIX: &[u8] = b"\x07in-addr\x04arpa\x00";
/// Wire suffix `ip6.arpa.`
const REV_V6_SUFFIX: &[u8] = b"\x03ip6\x04arpa\x00";

/// Parse a wire-format reverse name (`<d>.<c>.<b>.<a>.in-addr.arpa`
/// or the 32-nibble `ip6.arpa` form) into the address it refers to.
/// Only canonical forms are accepted (no leading zeros in v4 labels),
/// so re-encoding the address reproduces the question name exactly.
fn parse_reverse(name: &[u8]) -> Option<IpAddr> {
    if let Some(labels) = name.strip_suffix(REV_V4_SUFFIX) {
        parse_reverse_v4(labels).map(IpAddr::V4)
    } else if let Some(labels) = name.strip_suffix(REV_V6_SUFFIX) {
        parse_reverse_v6(labels).map(IpAddr::V6)
    } else {
        None
    }
}

fn parse_reverse_v4(mut labels: &[u8]) -> Option<Ipv4Addr> {
    let mut oct = [0u8; 4];
    // Labels are least-significant octet first.
    for slot in (0..4).rev() {
        let len = *labels.first()? as usize;
        let digits = labels.get(1..1 + len)?;
        if !(1..=3).contains(&len)
            || !digits.iter().all(u8::is_ascii_digit)
            || (len > 1 && digits[0] == b'0')
        {
            return None;
        }
        let mut v: u32 = 0;
        for &d in digits {
            v = v * 10 + (d - b'0') as u32;
        }
        oct[slot] = u8::try_from(v).ok()?;
        labels = &labels[1 + len..];
    }
    labels.is_empty().then(|| Ipv4Addr::from(oct))
}

fn parse_reverse_v6(labels: &[u8]) -> Option<Ipv6Addr> {
    // 32 single-hex-digit labels, least-significant nibble first.
    if labels.len() != 64 {
        return None;
    }
    let mut oct = [0u8; 16];
    for (i, pair) in labels.chunks_exact(2).enumerate() {
        if pair[0] != 1 {
            return None;
        }
        let nibble = match pair[1] {
            d @ b'0'..=b'9' => d - b'0',
            h @ b'a'..=b'f' => h - b'a' + 10,
            _ => return None,
        };
        let byte = &mut oct[15 - i / 2];
        if i % 2 == 0 {
            *byte |= nibble;
        } else {
            *byte |= nibble << 4;
        }
    }
    Some(Ipv6Addr::from(oct))
}

/// Encode an address's canonical reverse name in wire format.
fn wire_reverse(ip: IpAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    match ip {
        IpAddr::V4(ip) => {
            for o in ip.octets().iter().rev() {
                let digits = [b'0' + o / 100, b'0' + o / 10 % 10, b'0' + o % 10];
                let start = if *o >= 100 {
                    0
                } else if *o >= 10 {
                    1
                } else {
                    2
                };
                out.push(3 - start);
                out.extend_from_slice(&digits[start as usize..]);
            }
            out.extend_from_slice(REV_V4_SUFFIX);
        }
        IpAddr::V6(ip) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for o in ip.octets().iter().rev() {
                out.extend_from_slice(&[1, HEX[(o & 0xF) as usize], 1, HEX[(o >> 4) as usize]]);
            }
            out.extend_from_slice(REV_V6_SUFFIX);
        }
    }
    out
}

// --- Interface addresses -----------------------------------------

/// Addresses currently on the management interface. Used both as
/// answer data (A/AAAA) and as the on-link check for query sources.
#[derive(Default)]
struct IfaceAddrs {
    v4: Vec<(Ipv4Addr, u8)>,
    v6: Vec<(Ipv6Addr, u8)>,
}

impl IfaceAddrs {
    fn refresh(&mut self, netlink: &mut NetlinkRouteSocket, ifindex: u32) {
        let arena = Bump::new();
        let Ok(addrs) = netlink.get_addrs(&arena, ifindex) else {
            return; // keep the previous snapshot
        };
        self.v4.clear();
        self.v6.clear();
        for a in addrs.iter() {
            if a.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED) != 0 {
                continue;
            }
            match a.local.or(a.address) {
                Some(IpAddr::V4(ip)) => self.v4.push((ip, a.prefix_len)),
                Some(IpAddr::V6(ip)) => self.v6.push((ip, a.prefix_len)),
                None => {}
            }
        }
    }

    /// RFC 6762 §11: silently ignore queries from sources that are
    /// not on one of this link's prefixes. This is the reflection-
    /// attack defense — off-link (spoofed WAN) sources get nothing.
    fn on_link(&self, src: IpAddr) -> bool {
        match src {
            IpAddr::V4(s) => {
                let s = u32::from(s);
                self.v4.iter().any(|&(a, plen)| {
                    plen > 0 && plen <= 32 && (u32::from(a) ^ s) >> (32 - plen as u32) == 0
                })
            }
            IpAddr::V6(s) => {
                // Link-local sources are on-link by definition.
                if (s.segments()[0] & 0xffc0) == 0xfe80 {
                    return true;
                }
                let s = u128::from(s);
                self.v6.iter().any(|&(a, plen)| {
                    plen > 0 && plen <= 128 && (u128::from(a) ^ s) >> (128 - plen as u32) == 0
                })
            }
        }
    }
}

// --- Name parsing ------------------------------------------------

/// Max wire-format name length (RFC 1035).
const MAX_NAME: usize = 255;

/// A parsed, lowercased, decompressed name in wire format.
struct NameBuf {
    buf: [u8; MAX_NAME],
    len: usize,
}

impl NameBuf {
    fn new() -> Self {
        Self {
            buf: [0; MAX_NAME],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Parse a possibly-compressed name starting at `pos`. Returns the
/// offset just past the name in the packet, or None on any
/// malformation.
///
/// Compression pointers are only followed strictly backward: each
/// pointer must target an offset lower than the previous position,
/// so the walk can only descend and always terminates — pointer
/// loops (the avahi consume_labels DoS) are rejected structurally
/// instead of counted.
fn parse_name(pkt: &[u8], mut pos: usize, out: &mut NameBuf) -> Option<usize> {
    out.len = 0;
    // Offset to resume at after the name; set at the first pointer.
    let mut resume: Option<usize> = None;
    // Every pointer must target strictly below this.
    let mut floor = pos;

    loop {
        let b = *pkt.get(pos)?;
        match b & 0xC0 {
            0x00 => {
                if b == 0 {
                    if out.len + 1 > MAX_NAME {
                        return None;
                    }
                    out.buf[out.len] = 0;
                    out.len += 1;
                    return Some(resume.unwrap_or(pos + 1));
                }
                let label = pkt.get(pos + 1..pos + 1 + b as usize)?;
                // +1 length byte now, +1 for the eventual root label.
                if out.len + 1 + label.len() + 1 > MAX_NAME {
                    return None;
                }
                out.buf[out.len] = b;
                for (i, &c) in label.iter().enumerate() {
                    out.buf[out.len + 1 + i] = c.to_ascii_lowercase();
                }
                out.len += 1 + label.len();
                pos += 1 + label.len();
            }
            0xC0 => {
                let target = ((b as usize & 0x3F) << 8) | *pkt.get(pos + 1)? as usize;
                if target >= floor {
                    return None; // forward or self-referential pointer
                }
                if resume.is_none() {
                    resume = Some(pos + 2);
                }
                floor = target;
                pos = target;
            }
            _ => return None, // 0x40/0x80 label types are obsolete
        }
    }
}

// --- Query handling ----------------------------------------------

/// Reverse questions answered per packet. The interface only holds a
/// handful of addresses, so this bounds work, not correctness.
const MAX_REVERSE: usize = 8;

/// What a query asked for, out of the records we own.
#[derive(Default, Clone, Copy)]
struct Wants {
    host_a: bool,
    host_aaaa: bool,
    browse: bool,
    enumeration: bool,
    instance_srv: bool,
    instance_txt: bool,
    /// Announce the reverse PTR for every current address (startup
    /// announcements; queries ask per-address via `reverse`).
    reverse_all: bool,
    /// Addresses of matched reverse questions, deduplicated.
    reverse: [Option<IpAddr>; MAX_REVERSE],
}

impl Wants {
    fn any(&self) -> bool {
        self.host_a
            || self.host_aaaa
            || self.browse
            || self.enumeration
            || self.instance_srv
            || self.instance_txt
            || self.reverse_all
            || self.reverse[0].is_some()
    }

    fn all() -> Self {
        Self {
            host_a: true,
            host_aaaa: true,
            browse: true,
            enumeration: true,
            instance_srv: true,
            instance_txt: true,
            reverse_all: true,
            reverse: [None; MAX_REVERSE],
        }
    }

    /// Record a matched reverse question; duplicates and overflow
    /// beyond MAX_REVERSE are dropped.
    fn push_reverse(&mut self, ip: IpAddr) {
        for slot in &mut self.reverse {
            match slot {
                Some(existing) if *existing == ip => return,
                None => {
                    *slot = Some(ip);
                    return;
                }
                _ => {}
            }
        }
    }
}

enum Dest {
    /// Multicast to the group (normal mDNS response).
    Multicast,
    /// Unicast back to the querier: legacy queries (source port not
    /// 5353) and QU questions (RFC 6762 §5.4).
    Unicast,
}

/// Parse a query and, if it asks about names we own, build the
/// response into `out`. Pure: no I/O, no clock — rate limiting and
/// the on-link check happen in the caller.
fn handle_query(
    pkt: &[u8],
    src_port: u16,
    names: &Names,
    addrs: &IfaceAddrs,
    out: &mut Vec<u8>,
) -> Option<Dest> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // Queries only (QR=0, opcode 0). This also discards all mDNS
    // responses — we never process records other hosts announce.
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let legacy = src_port != MDNS_PORT;
    let mut wants = Wants::default();
    // Multicast unless every matched question sets the QU bit.
    let mut all_qu = true;

    let mut name = NameBuf::new();
    let mut pos = 12;
    for _ in 0..qdcount.min(MAX_QUESTIONS) {
        pos = parse_name(pkt, pos, &mut name)?;
        let rest = pkt.get(pos..pos + 4)?;
        let qtype = u16::from_be_bytes([rest[0], rest[1]]);
        let qclass_field = u16::from_be_bytes([rest[2], rest[3]]);
        pos += 4;

        let qu = qclass_field & 0x8000 != 0;
        let qclass = qclass_field & 0x7FFF;
        if qclass != CLASS_IN && qclass != TYPE_ANY {
            continue;
        }

        let n = name.as_slice();
        let matched = if n == names.host.as_slice() {
            wants.host_a |= qtype == TYPE_A || qtype == TYPE_ANY;
            wants.host_aaaa |= qtype == TYPE_AAAA || qtype == TYPE_ANY;
            qtype == TYPE_A || qtype == TYPE_AAAA || qtype == TYPE_ANY
        } else if n == names.service.as_slice() {
            wants.browse |= qtype == TYPE_PTR || qtype == TYPE_ANY;
            wants.browse
        } else if n == names.instance.as_slice() {
            wants.instance_srv |= qtype == TYPE_SRV || qtype == TYPE_ANY;
            wants.instance_txt |= qtype == TYPE_TXT || qtype == TYPE_ANY;
            wants.instance_srv || wants.instance_txt
        } else if n == names.enumeration.as_slice() {
            wants.enumeration |= qtype == TYPE_PTR || qtype == TYPE_ANY;
            wants.enumeration
        } else if let Some(ip) = parse_reverse(n) {
            // Only answer for addresses we currently hold — reverse
            // names for the rest of the subnet are other hosts' to
            // answer.
            let ours = match ip {
                IpAddr::V4(v4) => addrs.v4.iter().any(|&(a, _)| a == v4),
                IpAddr::V6(v6) => addrs.v6.iter().any(|&(a, _)| a == v6),
            };
            if ours && (qtype == TYPE_PTR || qtype == TYPE_ANY) {
                wants.push_reverse(ip);
                true
            } else {
                false
            }
        } else {
            false
        };
        if matched {
            all_qu &= qu;
        }
    }

    if !wants.any() {
        return None;
    }

    build_response(
        out,
        names,
        addrs,
        wants,
        legacy,
        if legacy { id } else { 0 },
    );
    if out.is_empty() {
        return None; // e.g. A query while the interface has no v4 address
    }
    Some(if legacy || all_qu {
        Dest::Unicast
    } else {
        Dest::Multicast
    })
}

// --- Response building -------------------------------------------

fn write_rr(out: &mut Vec<u8>, name: &[u8], rtype: u16, cache_flush: bool, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(&rtype.to_be_bytes());
    // The cache-flush bit (RFC 6762 §10.2) marks unique records so
    // caches replace instead of accumulate. Never set on legacy
    // unicast responses, where the bit would be read as class.
    let class = if cache_flush {
        CLASS_IN | 0x8000
    } else {
        CLASS_IN
    };
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

/// Build a response (or startup announcement) for the wanted record
/// set. Names are written uncompressed — the whole response stays a
/// few hundred bytes, well under one MTU.
fn build_response(
    out: &mut Vec<u8>,
    names: &Names,
    addrs: &IfaceAddrs,
    wants: Wants,
    legacy: bool,
    id: u16,
) {
    out.clear();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x8400u16.to_be_bytes()); // QR + AA
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // counts, patched below

    let flush = !legacy;
    let host_ttl = if legacy { LEGACY_TTL } else { HOST_TTL };
    let service_ttl = if legacy { LEGACY_TTL } else { SERVICE_TTL };

    let mut srv_rdata = Vec::with_capacity(6 + names.host.len());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
    srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
    srv_rdata.extend_from_slice(&names.https_port.to_be_bytes());
    srv_rdata.extend_from_slice(&names.host);

    let mut answers: u16 = 0;
    let write_host_addrs = |out: &mut Vec<u8>, count: &mut u16, a: bool, aaaa: bool| {
        if a {
            for &(ip, _) in &addrs.v4 {
                write_rr(out, &names.host, TYPE_A, flush, host_ttl, &ip.octets());
                *count += 1;
            }
        }
        if aaaa {
            for &(ip, _) in &addrs.v6 {
                write_rr(out, &names.host, TYPE_AAAA, flush, host_ttl, &ip.octets());
                *count += 1;
            }
        }
    };

    write_host_addrs(out, &mut answers, wants.host_a, wants.host_aaaa);
    // Reverse PTR: address -> host name. Unique records (the address
    // is ours alone), so cache-flush applies; TTL follows the host
    // records since the rdata is the host name (RFC 6762 §10).
    let write_reverse = |out: &mut Vec<u8>, count: &mut u16, ip: IpAddr| {
        write_rr(
            out,
            &wire_reverse(ip),
            TYPE_PTR,
            flush,
            host_ttl,
            &names.host,
        );
        *count += 1;
    };
    if wants.reverse_all {
        for &(ip, _) in &addrs.v4 {
            write_reverse(out, &mut answers, IpAddr::V4(ip));
        }
        for &(ip, _) in &addrs.v6 {
            write_reverse(out, &mut answers, IpAddr::V6(ip));
        }
    } else {
        for &ip in wants.reverse.iter().flatten() {
            write_reverse(out, &mut answers, ip);
        }
    }
    if wants.browse {
        // PTR records are shared, never cache-flush.
        write_rr(
            out,
            &names.service,
            TYPE_PTR,
            false,
            service_ttl,
            &names.instance,
        );
        answers += 1;
    }
    if wants.enumeration {
        write_rr(
            out,
            &names.enumeration,
            TYPE_PTR,
            false,
            service_ttl,
            &names.service,
        );
        answers += 1;
    }
    if wants.instance_srv {
        write_rr(out, &names.instance, TYPE_SRV, flush, host_ttl, &srv_rdata);
        answers += 1;
    }
    if wants.instance_txt {
        write_rr(out, &names.instance, TYPE_TXT, flush, host_ttl, &[0]);
        answers += 1;
    }

    if answers == 0 {
        out.clear();
        return;
    }

    // Additionals (RFC 6763 §12): a browse answer is useless without
    // the SRV/TXT/address records, so include them up front.
    let mut additionals: u16 = 0;
    if wants.browse {
        if !wants.instance_srv {
            write_rr(out, &names.instance, TYPE_SRV, flush, host_ttl, &srv_rdata);
            additionals += 1;
        }
        if !wants.instance_txt {
            write_rr(out, &names.instance, TYPE_TXT, flush, host_ttl, &[0]);
            additionals += 1;
        }
    }
    if (wants.browse || wants.instance_srv) && !wants.host_a && !wants.host_aaaa {
        write_host_addrs(out, &mut additionals, true, true);
    }

    out[6..8].copy_from_slice(&answers.to_be_bytes());
    out[10..12].copy_from_slice(&additionals.to_be_bytes());
}

// --- Rate limiting -----------------------------------------------

/// RFC 6762 §6: a record MUST NOT be multicast more than once per
/// second. Our whole record set travels together, so one timestamp
/// per address family satisfies that. Unicast responses get a 20ms
/// floor — ~50/s is far more than real resolvers ever ask for, and
/// keeps an on-link flooder from using us as a packet generator.
const MCAST_INTERVAL: Duration = Duration::from_secs(1);
const UNICAST_INTERVAL: Duration = Duration::from_millis(20);

struct RateState {
    last_mcast: [Option<Instant>; 2],
    last_unicast: Option<Instant>,
}

impl RateState {
    fn new() -> Self {
        Self {
            last_mcast: [None, None],
            last_unicast: None,
        }
    }

    fn allow(&mut self, dest: &Dest, family: usize, now: Instant) -> bool {
        let (slot, min) = match dest {
            Dest::Multicast => (&mut self.last_mcast[family], MCAST_INTERVAL),
            Dest::Unicast => (&mut self.last_unicast, UNICAST_INTERVAL),
        };
        match *slot {
            Some(t) if now.duration_since(t) < min => false,
            _ => {
                *slot = Some(now);
                true
            }
        }
    }
}

// --- Responder task ----------------------------------------------

/// Run the responder until the process exits. Returns Err only for
/// setup failures (missing interface, port in use); runtime errors
/// are logged and survived.
pub async fn run(iface: String, https_port: u16) -> std::io::Result<()> {
    let hostname = read_hostname();
    let ifindex: u32 = std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))?
        .trim()
        .parse()
        .map_err(std::io::Error::other)?;

    let names = Names::new(&hostname, https_port);
    let mut netlink = NetlinkRouteSocket::new().map_err(std::io::Error::other)?;
    let mut addrs = IfaceAddrs::default();
    addrs.refresh(&mut netlink, ifindex);

    let v4 = tokio::net::UdpSocket::from_std(sock::mdns_v4(ifindex, &iface)?)?;
    let v6 = tokio::net::UdpSocket::from_std(sock::mdns_v6(ifindex, &iface)?)?;
    let group_v4 = SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP_V4, MDNS_PORT));
    let group_v6 = SocketAddr::V6(SocketAddrV6::new(MDNS_GROUP_V6, MDNS_PORT, 0, ifindex));

    tracing::info!("mdns: answering for {hostname}.local on {iface}");

    let mut out = Vec::with_capacity(1024);

    // Startup announcement, twice, one second apart (RFC 6762 §8.3),
    // so caches learn the records without waiting for a query.
    for i in 0..2 {
        if i > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        build_response(&mut out, &names, &addrs, Wants::all(), false, 0);
        let _ = v4.send_to(&out, group_v4).await;
        let _ = v6.send_to(&out, group_v6).await;
    }

    let mut rate = RateState::new();
    let mut refreshed = Instant::now();
    // One receive buffer per socket: select! borrows both mutably.
    let mut buf4 = [0u8; MAX_PACKET];
    let mut buf6 = [0u8; MAX_PACKET];

    loop {
        let (buf, n, src, family) = tokio::select! {
            r = v4.recv_from(&mut buf4) => match r {
                Ok((n, src)) => (&buf4, n, src, 0),
                Err(_) => continue,
            },
            r = v6.recv_from(&mut buf6) => match r {
                Ok((n, src)) => (&buf6, n, src, 1),
                Err(_) => continue,
            },
        };

        let now = Instant::now();
        if now.duration_since(refreshed) > ADDR_CACHE {
            addrs.refresh(&mut netlink, ifindex);
            refreshed = now;
        }

        if !addrs.on_link(src.ip()) {
            continue;
        }
        let Some(dest) = handle_query(&buf[..n], src.port(), &names, &addrs, &mut out) else {
            continue;
        };
        if !rate.allow(&dest, family, now) {
            continue;
        }

        let target = match dest {
            Dest::Unicast => src,
            Dest::Multicast if family == 0 => group_v4,
            Dest::Multicast => group_v6,
        };
        let socket = if family == 0 { &v4 } else { &v6 };
        let _ = socket.send_to(&out, target).await;
    }
}

fn read_hostname() -> String {
    let name = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    // A broken hostname must not produce a malformed DNS label.
    if name.is_empty()
        || name.len() > 63
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        "arete".to_string()
    } else {
        name
    }
}

// --- Socket setup ------------------------------------------------
//
// std::net::UdpSocket can't set SO_REUSEADDR before bind, bind to a
// device, or set IPV6_V6ONLY

mod sock {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, UdpSocket};

    use socket2::{Domain, InterfaceIndexOrAddress, Protocol, Socket, Type};

    use super::{MDNS_GROUP_V4, MDNS_GROUP_V6, MDNS_PORT};

    /// Binding to the device pins receive AND send to the management
    /// interface: unicast arriving via switch ports never reaches
    /// us, and multicast egress needs no IP_MULTICAST_IF handling.
    /// No SO_REUSEADDR on purpose — this responder expects to be the
    /// only mDNS stack on the box, and a failed bind is the clearest
    /// signal that it isn't.
    fn new_socket(domain: Domain, iface: &str) -> std::io::Result<Socket> {
        let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_nonblocking(true)?;
        s.bind_device(Some(iface.as_bytes()))?;
        Ok(s)
    }

    pub fn mdns_v4(ifindex: u32, iface: &str) -> std::io::Result<UdpSocket> {
        let s = new_socket(Domain::IPV4, iface)?;
        s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT).into())?;
        s.join_multicast_v4_n(&MDNS_GROUP_V4, &InterfaceIndexOrAddress::Index(ifindex))?;
        // RFC 6762 §11: multicast responses go out with TTL 255.
        s.set_multicast_ttl_v4(255)?;
        s.set_multicast_loop_v4(false)?;
        Ok(s.into())
    }

    pub fn mdns_v6(ifindex: u32, iface: &str) -> std::io::Result<UdpSocket> {
        let s = new_socket(Domain::IPV6, iface)?;
        s.set_only_v6(true)?;
        s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0).into())?;
        s.join_multicast_v6(&MDNS_GROUP_V6, ifindex)?;
        s.set_multicast_hops_v6(255)?;
        s.set_multicast_loop_v6(false)?;
        Ok(s.into())
    }
}

// --- Tests -------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Names {
        Names::new("arete-ddeeff", 443)
    }

    fn addrs() -> IfaceAddrs {
        IfaceAddrs {
            v4: vec![(Ipv4Addr::new(192, 168, 5, 10), 24)],
            v6: vec![
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4), 64),
                (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 64),
            ],
        }
    }

    /// Build a query packet: header + one question.
    fn query(qname: &[&str], qtype: u16, qclass: u16) -> Vec<u8> {
        let mut pkt = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&wire_name(qname));
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
        pkt
    }

    #[test]
    fn parse_name_simple() {
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN);
        let mut name = NameBuf::new();
        let end = parse_name(&pkt, 12, &mut name).unwrap();
        assert_eq!(name.as_slice(), names().host.as_slice());
        assert_eq!(end, 12 + names().host.len());
    }

    #[test]
    fn parse_name_case_insensitive() {
        let pkt = query(&["ARETE-DDEEFF", "LoCaL"], TYPE_A, CLASS_IN);
        let mut name = NameBuf::new();
        parse_name(&pkt, 12, &mut name).unwrap();
        assert_eq!(name.as_slice(), names().host.as_slice());
    }

    #[test]
    fn parse_name_backward_pointer_ok() {
        // Name at offset 12, then a second name that is one label
        // plus a pointer back to it.
        let mut pkt = query(&["local"], TYPE_A, CLASS_IN);
        let second = pkt.len();
        pkt.push(3);
        pkt.extend_from_slice(b"foo");
        pkt.extend_from_slice(&[0xC0, 12]); // pointer to "local" at 12
        let mut name = NameBuf::new();
        let end = parse_name(&pkt, second, &mut name).unwrap();
        assert_eq!(name.as_slice(), wire_name(&["foo", "local"]).as_slice());
        assert_eq!(end, pkt.len());
    }

    #[test]
    fn parse_name_rejects_self_pointer_loop() {
        // The avahi consume_labels DoS: a pointer that targets
        // itself. Must fail, not spin.
        let mut pkt = vec![0; 12];
        pkt.extend_from_slice(&[0xC0, 12]);
        let mut name = NameBuf::new();
        assert!(parse_name(&pkt, 12, &mut name).is_none());
    }

    #[test]
    fn parse_name_rejects_pointer_ping_pong() {
        // Two pointers referencing each other.
        let mut pkt = vec![0; 12];
        pkt.extend_from_slice(&[0xC0, 14, 0xC0, 12]);
        let mut name = NameBuf::new();
        assert!(parse_name(&pkt, 12, &mut name).is_none());
        assert!(parse_name(&pkt, 14, &mut name).is_none());
    }

    #[test]
    fn parse_name_rejects_forward_pointer() {
        let mut pkt = vec![0; 12];
        pkt.extend_from_slice(&[0xC0, 20, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut name = NameBuf::new();
        assert!(parse_name(&pkt, 12, &mut name).is_none());
    }

    #[test]
    fn parse_name_rejects_truncated() {
        let pkt = [0u8; 12];
        let mut name = NameBuf::new();
        assert!(parse_name(&pkt, 12, &mut name).is_none());
        // Label length running past the end of the packet.
        let mut pkt = vec![0; 12];
        pkt.extend_from_slice(&[63, b'a', b'b']);
        assert!(parse_name(&pkt, 12, &mut name).is_none());
    }

    #[test]
    fn parse_name_rejects_over_long_chain() {
        // Many maximum-size labels: total name exceeds 255 bytes.
        let mut pkt = vec![0; 12];
        for _ in 0..8 {
            pkt.push(63);
            pkt.extend_from_slice(&[b'a'; 63]);
        }
        pkt.push(0);
        let mut name = NameBuf::new();
        assert!(parse_name(&pkt, 12, &mut name).is_none());
    }

    #[test]
    fn answers_a_query_with_cache_flush() {
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN);
        let mut out = Vec::new();
        let dest = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Multicast));
        // Multicast response: ID must be 0, QR+AA set.
        assert_eq!(&out[..4], &[0, 0, 0x84, 0]);
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1); // one A answer
        // Record class carries the cache-flush bit.
        let name_len = names().host.len();
        let class_off = 12 + name_len + 2;
        assert_eq!(
            u16::from_be_bytes([out[class_off], out[class_off + 1]]),
            0x8001
        );
        // Rdata is the v4 address.
        assert_eq!(&out[out.len() - 4..], &[192, 168, 5, 10]);
    }

    #[test]
    fn legacy_unicast_echoes_id_caps_ttl_no_flush() {
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN);
        let mut out = Vec::new();
        let dest = handle_query(&pkt, 49152, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Unicast));
        assert_eq!(&out[..2], &[0x12, 0x34]); // query ID echoed
        let name_len = names().host.len();
        let class_off = 12 + name_len + 2;
        assert_eq!(
            u16::from_be_bytes([out[class_off], out[class_off + 1]]),
            CLASS_IN
        );
        let ttl_off = class_off + 2;
        let ttl = u32::from_be_bytes(out[ttl_off..ttl_off + 4].try_into().unwrap());
        assert!(ttl <= LEGACY_TTL);
    }

    #[test]
    fn qu_bit_requests_unicast() {
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN | 0x8000);
        let mut out = Vec::new();
        let dest = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Unicast));
        assert_eq!(&out[..2], &[0, 0]); // still an mDNS response, ID 0
    }

    #[test]
    fn browse_includes_srv_txt_and_addresses() {
        let pkt = query(&["_https", "_tcp", "local"], TYPE_PTR, CLASS_IN);
        let mut out = Vec::new();
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1); // PTR answer
        // additionals: SRV + TXT + 1 A + 2 AAAA
        assert_eq!(u16::from_be_bytes([out[10], out[11]]), 5);
        // SRV rdata carries the https port.
        let port = 443u16.to_be_bytes();
        assert!(
            out.windows(6)
                .any(|w| w[..2] == [0, 0] && w[2..4] == [0, 0] && w[4..] == port)
        );
    }

    #[test]
    fn ignores_other_names_and_responses() {
        let mut out = Vec::new();
        let pkt = query(&["other-host", "local"], TYPE_A, CLASS_IN);
        assert!(handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).is_none());
        // A response packet (QR=1) for our own name must be ignored.
        let mut pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN);
        pkt[2] = 0x84;
        assert!(handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).is_none());
        // Runt packet.
        assert!(handle_query(&[0; 11], MDNS_PORT, &names(), &addrs(), &mut out).is_none());
    }

    #[test]
    fn question_flood_is_capped() {
        // 1000 questions claimed, 1000 present: parser must stop at
        // MAX_QUESTIONS and still answer for our name if it appears
        // early — bounded work regardless of packet contents.
        let mut pkt = vec![0, 0, 0, 0, 0x03, 0xE8, 0, 0, 0, 0, 0, 0];
        for _ in 0..1000 {
            pkt.extend_from_slice(&wire_name(&["arete-ddeeff", "local"]));
            pkt.extend_from_slice(&TYPE_A.to_be_bytes());
            pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        }
        let mut out = Vec::new();
        // Still answers (name matches), exactly one A record.
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
    }

    #[test]
    fn a_query_with_no_v4_addresses_is_silent() {
        let v6_only = IfaceAddrs {
            v4: vec![],
            v6: addrs().v6,
        };
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN);
        let mut out = Vec::new();
        assert!(handle_query(&pkt, MDNS_PORT, &names(), &v6_only, &mut out).is_none());
    }

    #[test]
    fn on_link_check() {
        let a = addrs();
        assert!(a.on_link("192.168.5.77".parse().unwrap()));
        assert!(!a.on_link("192.168.6.1".parse().unwrap()));
        assert!(!a.on_link("8.8.8.8".parse().unwrap()));
        assert!(a.on_link("fe80::99".parse().unwrap())); // link-local always
        assert!(a.on_link("2001:db8::50".parse().unwrap()));
        assert!(!a.on_link("2001:db9::1".parse().unwrap()));
        // No addresses at all -> nothing is on-link.
        assert!(!IfaceAddrs::default().on_link("192.168.5.77".parse().unwrap()));
    }

    #[test]
    fn multicast_rate_limited_to_one_per_second() {
        let t0 = Instant::now();
        let mut rate = RateState::new();
        assert!(rate.allow(&Dest::Multicast, 0, t0));
        assert!(!rate.allow(&Dest::Multicast, 0, t0 + Duration::from_millis(500)));
        // Independent per address family.
        assert!(rate.allow(&Dest::Multicast, 1, t0 + Duration::from_millis(500)));
        assert!(rate.allow(&Dest::Multicast, 0, t0 + Duration::from_millis(1500)));
    }

    #[test]
    fn unicast_rate_has_floor() {
        let t0 = Instant::now();
        let mut rate = RateState::new();
        assert!(rate.allow(&Dest::Unicast, 0, t0));
        // A flood inside the interval yields nothing.
        assert!(!rate.allow(&Dest::Unicast, 0, t0 + Duration::from_millis(5)));
        assert!(rate.allow(&Dest::Unicast, 0, t0 + UNICAST_INTERVAL));
    }

    #[test]
    fn announcement_contains_all_records() {
        let mut out = Vec::new();
        build_response(&mut out, &names(), &addrs(), Wants::all(), false, 0);
        // 1 A + 2 AAAA + 3 reverse PTR + browse PTR + enum PTR + SRV
        // + TXT = 10 answers
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 10);
        assert_eq!(u16::from_be_bytes([out[10], out[11]]), 0);
        // Sanity: announcement fits well inside one MTU.
        assert!(out.len() < 900);
    }

    #[test]
    fn reverse_v4_query_answered_with_hostname() {
        let pkt = query(
            &["10", "5", "168", "192", "in-addr", "arpa"],
            TYPE_PTR,
            CLASS_IN,
        );
        let mut out = Vec::new();
        let dest = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Multicast));
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
        // Owner name is the reverse name, rdata is the host name.
        let rev = wire_reverse("192.168.5.10".parse().unwrap());
        assert_eq!(&out[12..12 + rev.len()], rev.as_slice());
        let host = names().host;
        assert_eq!(&out[out.len() - host.len()..], host.as_slice());
    }

    #[test]
    fn reverse_v6_query_answered() {
        // 2001:db8::2 from addrs(), nibbles least-significant first.
        let mut labels: Vec<String> = "2000000000000000000000008bd01002"
            .bytes()
            .map(|b| (b as char).to_string())
            .collect();
        labels.push("ip6".into());
        labels.push("arpa".into());
        let q: Vec<&str> = labels.iter().map(String::as_str).collect();
        let pkt = query(&q, TYPE_PTR, CLASS_IN);
        let mut out = Vec::new();
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
    }

    #[test]
    fn reverse_query_for_foreign_address_is_silent() {
        let pkt = query(
            &["99", "5", "168", "192", "in-addr", "arpa"],
            TYPE_PTR,
            CLASS_IN,
        );
        let mut out = Vec::new();
        assert!(handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).is_none());
    }

    #[test]
    fn reverse_rejects_non_canonical_and_malformed() {
        // Leading zero: not the canonical reverse name for .10.
        let pkt = query(
            &["010", "5", "168", "192", "in-addr", "arpa"],
            TYPE_PTR,
            CLASS_IN,
        );
        let mut out = Vec::new();
        assert!(handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).is_none());
        // Too few labels.
        let pkt = query(&["5", "168", "192", "in-addr", "arpa"], TYPE_PTR, CLASS_IN);
        assert!(handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).is_none());
        // Octet out of range.
        let pkt = query(
            &["256", "5", "168", "192", "in-addr", "arpa"],
            TYPE_PTR,
            CLASS_IN,
        );
        assert!(handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).is_none());
    }

    #[test]
    fn wire_reverse_roundtrips_through_parse() {
        for ip in [
            "0.0.0.0",
            "192.168.5.10",
            "255.255.255.255",
            "9.10.100.199",
            "fe80::1:2:3:4",
            "2001:db8::2",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            let wire = wire_reverse(ip);
            assert_eq!(parse_reverse(&wire), Some(ip), "roundtrip failed for {ip}");
        }
    }

    #[test]
    fn duplicate_reverse_questions_answered_once() {
        let mut pkt = vec![0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0];
        for _ in 0..3 {
            pkt.extend_from_slice(&wire_name(&["10", "5", "168", "192", "in-addr", "arpa"]));
            pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
            pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        }
        let mut out = Vec::new();
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1);
    }
}
