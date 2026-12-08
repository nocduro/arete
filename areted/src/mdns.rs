//! Minimal mDNS responder (RFC 6762 subset) for `<hostname>.local` (A/AAAA),
//! reverse PTR (`in-addr.arpa`/`ip6.arpa`), and DNS-SD (`_https._tcp.local`).
//!
//! Security: binds to the management interface (`SO_BINDTODEVICE`), drops
//! off-link sources (RFC 6762 §11), rate-limits multicast (1/s per record
//! group) and unicast (token bucket), sends all replies with TTL 255, never
//! parses resource records, and only follows backward compression pointers.
//!
//! Deliberate RFC 6762 omissions: no probing/conflict resolution (§8.1,
//! passive warning via `note_name_conflict` instead), no known-answer
//! suppression (§7.1), no exit goodbye (§10.1), no shared-record random
//! delay (§6), no NSEC (§6.1), and no cross-family additionals.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use netlink_arena::rtnetlink::address::GetAddrs;
use netlink_arena::{Bump, Netlink};
use tokio::net::UdpSocket;

const MDNS_PORT: u16 = 5353;
const MDNS_GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

const MAX_PACKET: usize = 4096;
const MAX_QUESTIONS: u16 = 16;
/// RFC 6762 §10: 120s for records carrying the host name (A, AAAA, reverse PTR, SRV).
const HOST_TTL: u32 = 120;
/// RFC 6762 §10: 75m for service browse/enumeration PTRs and TXT.
const SERVICE_TTL: u32 = 4500;
/// RFC 6762 §6.7: legacy unicast TTL cap.
const LEGACY_TTL: u32 = 10;
const REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const SETUP_RETRY_MIN: Duration = Duration::from_secs(2);
const SETUP_RETRY_MAX: Duration = Duration::from_secs(60);

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;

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

/// Append an address's canonical reverse name to `out` in wire
/// format (in place, so building a response allocates nothing).
fn push_reverse_name(out: &mut Vec<u8>, ip: IpAddr) {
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
}

// --- Interface addresses -----------------------------------------

fn is_link_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Addresses currently on the management interface. Used both as
/// answer data (A/AAAA) and as the on-link check for query sources.
#[derive(Default, PartialEq, Eq)]
struct IfaceAddrs {
    v4: Vec<(Ipv4Addr, u8)>,
    v6: Vec<(Ipv6Addr, u8)>,
}

impl IfaceAddrs {
    fn read(netlink: &mut Netlink, ifindex: u32) -> Option<Self> {
        let arena = Bump::new();
        let addrs = match netlink.get(&arena, &GetAddrs { index: ifindex }) {
            Ok(addrs) => addrs,
            Err(e) => {
                tracing::debug!("mdns: address dump failed: {e}");
                return None;
            }
        };
        let mut out = Self::default();
        for a in addrs.iter() {
            if a.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED) != 0 {
                continue;
            }
            match a.local.or(a.address) {
                Some(IpAddr::V4(ip)) => out.v4.push((ip, a.prefix_len)),
                Some(IpAddr::V6(ip)) => out.v6.push((ip, a.prefix_len)),
                None => {}
            }
        }
        // Prefer routable addresses over link-local (still publish link-local for direct cables).
        out.v4
            .sort_by_key(|&(ip, _)| (ip.is_link_local(), ip.octets()));
        out.v6
            .sort_by_key(|&(ip, _)| (is_link_local_v6(ip), ip.octets()));
        Some(out)
    }

    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// The addresses present here but gone in `next`, so the caller
    /// can send goodbyes for them.
    fn removed(&self, next: &Self) -> Self {
        Self {
            v4: self
                .v4
                .iter()
                .filter(|(ip, _)| !next.v4.iter().any(|(n, _)| n == ip))
                .copied()
                .collect(),
            v6: self
                .v6
                .iter()
                .filter(|(ip, _)| !next.v6.iter().any(|(n, _)| n == ip))
                .copied()
                .collect(),
        }
    }

    /// RFC 6762 §11: ignore off-link sources (link-local is always on-link).
    fn on_link(&self, src: IpAddr) -> bool {
        match src {
            IpAddr::V4(s) => {
                if s.is_link_local() {
                    return true;
                }
                let s = u32::from(s);
                self.v4.iter().any(|&(a, plen)| {
                    plen > 0 && plen <= 32 && (u32::from(a) ^ s) >> (32 - plen as u32) == 0
                })
            }
            IpAddr::V6(s) => {
                if is_link_local_v6(s) {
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

/// Parse a possibly-compressed DNS name at `pos`, returning the offset past it.
/// Only follows strictly-backward pointers so pointer loops cannot occur.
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
            || self.reverse[0].is_some()
    }

    /// Unprompted announcement set (excludes reverse PTRs).
    fn announcement() -> Self {
        Self {
            host_a: true,
            host_aaaa: true,
            browse: true,
            enumeration: true,
            instance_srv: true,
            instance_txt: true,
            reverse: [None; MAX_REVERSE],
        }
    }

    fn addresses_only() -> Self {
        Self {
            host_a: true,
            host_aaaa: true,
            ..Self::default()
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
    /// Multicast answer to another host probing for a name we own
    /// (§8.1: qtype ANY plus the proposed records in the authority
    /// section). §6 exempts these from the once-per-second rule (see
    /// `PROBE_INTERVAL`).
    ProbeReply,
    /// Unicast back to the querier: legacy queries (source port not
    /// 5353) and QU questions (RFC 6762 §5.4).
    Unicast,
}

/// How the records themselves are framed. Orthogonal to `Dest`, which
/// only decides delivery: a QU response is an ordinary mDNS response
/// that happens to be unicast.
enum Mode<'a> {
    /// Ordinary response or announcement: cache-flush set, full TTLs.
    Normal,
    /// The same records at TTL 0, telling caches to drop them (§10.1).
    Goodbye,
    /// Legacy unicast (§6.7): echo the query's ID and question
    /// section, cap TTLs, and leave the cache-flush bit clear.
    Legacy {
        id: u16,
        questions: &'a [u8],
        qdcount: u16,
    },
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
) -> Option<(Dest, Wants)> {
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

    // §8.1: a probe carries the records it proposes to claim in the
    // authority section. Paired with a qtype ANY question on a name we
    // own, that is the signature — an ordinary ANY query has none.
    let proposes_records = u16::from_be_bytes([pkt[8], pkt[9]]) > 0;

    let legacy = src_port != MDNS_PORT;
    let mut wants = Wants::default();
    // Multicast unless every matched question sets the QU bit.
    let mut all_qu = true;
    let mut probe = false;

    let mut name = NameBuf::new();
    let parsed = qdcount.min(MAX_QUESTIONS);
    let mut pos = 12;
    for _ in 0..parsed {
        pos = parse_name(pkt, pos, &mut name)?;
        let rest = pkt.get(pos..pos + 4)?;
        let qtype = u16::from_be_bytes([rest[0], rest[1]]);
        let qclass_field = u16::from_be_bytes([rest[2], rest[3]]);
        pos += 4;

        let qu = qclass_field & 0x8000 != 0;
        let qclass = qclass_field & 0x7FFF;
        if qclass != CLASS_IN && qclass != CLASS_ANY {
            continue;
        }

        // Whether *this* question hits something we own. Derived from
        // its own qtype, never from what earlier questions accumulated
        // into `wants` — otherwise a later non-matching question on an
        // already-wanted name would fold its QU bit into `all_qu`.
        let n = name.as_slice();
        let hit = if n == names.host.as_slice() {
            let a = qtype == TYPE_A || qtype == TYPE_ANY;
            let aaaa = qtype == TYPE_AAAA || qtype == TYPE_ANY;
            wants.host_a |= a;
            wants.host_aaaa |= aaaa;
            a || aaaa
        } else if n == names.service.as_slice() {
            let ptr = qtype == TYPE_PTR || qtype == TYPE_ANY;
            wants.browse |= ptr;
            ptr
        } else if n == names.instance.as_slice() {
            let srv = qtype == TYPE_SRV || qtype == TYPE_ANY;
            let txt = qtype == TYPE_TXT || qtype == TYPE_ANY;
            wants.instance_srv |= srv;
            wants.instance_txt |= txt;
            srv || txt
        } else if n == names.enumeration.as_slice() {
            let ptr = qtype == TYPE_PTR || qtype == TYPE_ANY;
            wants.enumeration |= ptr;
            ptr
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
        if hit {
            all_qu &= qu;
            probe |= proposes_records && qtype == TYPE_ANY;
        }
    }

    if !wants.any() {
        return None;
    }

    let mode = if legacy {
        Mode::Legacy {
            id,
            questions: pkt.get(12..pos)?,
            qdcount: parsed,
        }
    } else {
        Mode::Normal
    };
    build_response(out, names, addrs, wants, mode);
    if out.is_empty() {
        return None; // e.g. an A query while the interface has no v4 address
    }
    // A QU probe still goes back unicast; the token bucket's burst is
    // wide enough to answer all three, so only QM probes need the
    // multicast carve-out.
    let dest = match () {
        _ if legacy || all_qu => Dest::Unicast,
        _ if probe => Dest::ProbeReply,
        _ => Dest::Multicast,
    };
    Some((dest, wants))
}

// --- Response building -------------------------------------------

/// Write everything in a record after the owner name, stopping at a
/// placeholder rdata length. Returns that placeholder's offset for
/// `rr_end`. Splitting the write this way lets records whose rdata or
/// owner name is generated (SRV, reverse PTR) stream straight into
/// the output buffer instead of being assembled in a temporary.
fn rr_head(out: &mut Vec<u8>, rtype: u16, cache_flush: bool, ttl: u32) -> usize {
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
    let at = out.len();
    out.extend_from_slice(&[0, 0]);
    at
}

fn rr_end(out: &mut [u8], len_at: usize) {
    let len = (out.len() - len_at - 2) as u16;
    out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
}

fn write_rr(out: &mut Vec<u8>, name: &[u8], rtype: u16, cache_flush: bool, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(name);
    let at = rr_head(out, rtype, cache_flush, ttl);
    out.extend_from_slice(rdata);
    rr_end(out, at);
}

/// Build a response, announcement, or goodbye for the wanted record
/// set. Names are written uncompressed — the whole response stays a
/// few hundred bytes, well under one MTU.
fn build_response(
    out: &mut Vec<u8>,
    names: &Names,
    addrs: &IfaceAddrs,
    wants: Wants,
    mode: Mode<'_>,
) {
    out.clear();

    let (id, questions, qdcount) = match mode {
        Mode::Legacy {
            id,
            questions,
            qdcount,
        } => (id, questions, qdcount),
        _ => (0, &[][..], 0),
    };
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x8400u16.to_be_bytes()); // QR + AA
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // counts, patched below
    // RFC 6762 §6.7: a legacy unicast response repeats the question.
    // Copying the section verbatim to the same offset keeps any
    // compression pointers inside it valid, since query and response
    // both have a 12-byte header.
    out.extend_from_slice(questions);

    let legacy = matches!(mode, Mode::Legacy { .. });
    let goodbye = matches!(mode, Mode::Goodbye);
    let flush = !legacy;
    let host_ttl = match () {
        _ if goodbye => 0,
        _ if legacy => LEGACY_TTL,
        _ => HOST_TTL,
    };
    let service_ttl = match () {
        _ if goodbye => 0,
        _ if legacy => LEGACY_TTL,
        _ => SERVICE_TTL,
    };

    let mut answers: u16 = 0;

    // Returns whether it wrote anything, so the additionals below can
    // tell "already answered" from "asked for a family we don't have".
    let write_host_addrs = |out: &mut Vec<u8>, count: &mut u16, a: bool, aaaa: bool| -> bool {
        let before = *count;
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
        *count > before
    };
    let write_srv = |out: &mut Vec<u8>, count: &mut u16| {
        out.extend_from_slice(&names.instance);
        let at = rr_head(out, TYPE_SRV, flush, host_ttl);
        out.extend_from_slice(&0u16.to_be_bytes()); // priority
        out.extend_from_slice(&0u16.to_be_bytes()); // weight
        out.extend_from_slice(&names.https_port.to_be_bytes());
        out.extend_from_slice(&names.host);
        rr_end(out, at);
        *count += 1;
    };

    let wrote_addrs = write_host_addrs(out, &mut answers, wants.host_a, wants.host_aaaa);
    // Reverse PTR: address -> host name. Unique records (the address
    // is ours alone), so cache-flush applies; TTL follows the host
    // records since the rdata is the host name (RFC 6762 §10).
    for &ip in wants.reverse.iter().flatten() {
        push_reverse_name(out, ip);
        let at = rr_head(out, TYPE_PTR, flush, host_ttl);
        out.extend_from_slice(&names.host);
        rr_end(out, at);
        answers += 1;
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
        write_srv(out, &mut answers);
    }
    if wants.instance_txt {
        write_rr(out, &names.instance, TYPE_TXT, flush, service_ttl, &[0]);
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
            write_srv(out, &mut additionals);
        }
        if !wants.instance_txt {
            write_rr(out, &names.instance, TYPE_TXT, flush, service_ttl, &[0]);
            additionals += 1;
        }
    }
    // Keyed on what was actually written, not on what was asked for:
    // a browse query bundled with an A question on a v6-only interface
    // wants addresses and got none, and still needs the AAAAs here.
    if (wants.browse || wants.instance_srv) && !wrote_addrs {
        write_host_addrs(out, &mut additionals, true, true);
    }

    out[6..8].copy_from_slice(&answers.to_be_bytes());
    out[10..12].copy_from_slice(&additionals.to_be_bytes());
}

// --- Rate limiting -----------------------------------------------

/// RFC 6762 §6: at most 1 multicast/sec per record group (records that travel together).
const MCAST_INTERVAL: Duration = Duration::from_secs(1);
/// Host A/AAAA, browse PTR, SRV, TXT (bundled as additionals per RFC 6763 §12).
const GROUP_MAIN: u8 = 1 << 0;
const GROUP_ENUM: u8 = 1 << 1;
const GROUP_REV: u8 = 1 << 2;
const GROUP_COUNT: usize = 3;

impl Wants {
    fn mcast_groups(&self) -> u8 {
        let mut g = 0;
        if self.host_a || self.host_aaaa || self.browse || self.instance_srv || self.instance_txt {
            g |= GROUP_MAIN;
        }
        if self.enumeration {
            g |= GROUP_ENUM;
        }
        if self.reverse[0].is_some() {
            g |= GROUP_REV;
        }
        g
    }
}
/// Unicast token bucket: ~50/s sustained, burst of 4 for parallel A/AAAA/SRV queries.
const UNICAST_INTERVAL: Duration = Duration::from_millis(20);
const UNICAST_BURST: u32 = 4;
/// RFC 6762 §6 probe-reply carve-out (probers send 3 probes 250ms apart).
const PROBE_INTERVAL: Duration = Duration::from_millis(100);

struct RateState {
    last_mcast: [[Option<Instant>; GROUP_COUNT]; 2],
    last_probe: [Option<Instant>; 2],
    unicast_tokens: u32,
    unicast_refilled: Instant,
}

impl RateState {
    fn new(now: Instant) -> Self {
        Self {
            last_mcast: [[None; GROUP_COUNT]; 2],
            last_probe: [None, None],
            unicast_tokens: UNICAST_BURST,
            unicast_refilled: now,
        }
    }

    fn stamp(slots: &mut [Option<Instant>; GROUP_COUNT], groups: u8, now: Instant) {
        for (g, slot) in slots.iter_mut().enumerate() {
            if groups & (1 << g) != 0 {
                *slot = Some(now);
            }
        }
    }

    /// Note that an announcement went out by multicast, so a query
    /// arriving right behind it does not draw a duplicate of what
    /// everyone just heard.
    fn note_multicast(&mut self, now: Instant) {
        let groups = Wants::announcement().mcast_groups();
        for family in &mut self.last_mcast {
            Self::stamp(family, groups, now);
        }
    }

    fn allow(&mut self, dest: &Dest, groups: u8, family: usize, now: Instant) -> bool {
        match dest {
            Dest::Multicast => {
                // Send when any wanted group is stale. Records from a
                // still-fresh group then ride along early — erring on
                // the side of one duplicate record on the wire rather
                // than a swallowed answer.
                let slots = &mut self.last_mcast[family];
                let stale = (0..GROUP_COUNT).any(|g| {
                    groups & (1 << g) != 0
                        && slots[g].is_none_or(|t| now.duration_since(t) >= MCAST_INTERVAL)
                });
                if stale {
                    Self::stamp(slots, groups, now);
                }
                stale
            }
            // Deliberately does not touch `last_mcast`: crediting probe
            // replies against the ordinary budget would let a forged
            // probe flood suppress answers to real queries.
            Dest::ProbeReply => {
                let slot = &mut self.last_probe[family];
                match *slot {
                    Some(t) if now.duration_since(t) < PROBE_INTERVAL => false,
                    _ => {
                        *slot = Some(now);
                        true
                    }
                }
            }
            Dest::Unicast => {
                let elapsed = now.duration_since(self.unicast_refilled);
                let whole = elapsed.as_millis() / UNICAST_INTERVAL.as_millis();
                if whole >= UNICAST_BURST as u128 {
                    // Idle long enough to fill the bucket. Snap to now
                    // rather than crediting the backlog, which would
                    // hand out a fresh burst on every subsequent call.
                    self.unicast_tokens = UNICAST_BURST;
                    self.unicast_refilled = now;
                } else if whole > 0 {
                    // Advance by whole intervals only, so the leftover
                    // fraction carries forward instead of being rounded
                    // away into a slow drift.
                    let refill = whole as u32;
                    self.unicast_tokens = (self.unicast_tokens + refill).min(UNICAST_BURST);
                    self.unicast_refilled += UNICAST_INTERVAL * refill;
                }
                if self.unicast_tokens == 0 {
                    return false;
                }
                self.unicast_tokens -= 1;
                true
            }
        }
    }
}

// --- Responder task ----------------------------------------------

/// Sockets and destinations for one address family.
struct Link {
    v4: UdpSocket,
    v6: UdpSocket,
    group_v4: SocketAddr,
    group_v6: SocketAddr,
}

impl Link {
    async fn send(&self, out: &[u8], family: usize, target: SocketAddr) {
        let socket = if family == 0 { &self.v4 } else { &self.v6 };
        let _ = socket.send_to(out, target).await;
    }

    /// RFC 6762 §8.3: announce twice, a second apart, so a single lost
    /// packet does not cost a client the record. The pause stalls the
    /// receive loop, which is fine — queries queue in the socket
    /// buffer, and addresses change rarely.
    async fn announce(
        &self,
        out: &mut Vec<u8>,
        names: &Names,
        addrs: &IfaceAddrs,
        rate: &mut RateState,
    ) {
        for i in 0..2 {
            if i > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            build_response(out, names, addrs, Wants::announcement(), Mode::Normal);
            let _ = self.v4.send_to(out, self.group_v4).await;
            let _ = self.v6.send_to(out, self.group_v6).await;
            // Announcements are required and so are not gated on the
            // limiter — but they still put the whole record set on the
            // wire, so book them.
            rate.note_multicast(Instant::now());
        }
    }

    /// RFC 6762 §10.1: withdraw records for addresses that went away,
    /// so caches drop them now instead of serving a dead address for
    /// the remaining TTL.
    async fn goodbye(&self, out: &mut Vec<u8>, names: &Names, gone: &IfaceAddrs) {
        build_response(out, names, gone, Wants::addresses_only(), Mode::Goodbye);
        if out.is_empty() {
            return;
        }
        let _ = self.v4.send_to(out, self.group_v4).await;
        let _ = self.v6.send_to(out, self.group_v6).await;
    }
}

/// Run the responder, retrying setup forever. Setup fails when the
/// management interface has not appeared yet or the port is briefly
/// taken; giving up there would silently cost us the one feature that
/// matters when the operator cannot reach the box another way.
pub async fn run(iface: String, https_port: u16, state: crate::state::ConfigReader) {
    let mut backoff = SETUP_RETRY_MIN;
    loop {
        match responder(&iface, https_port, &state).await {
            Err(e) => {
                tracing::warn!("mdns: {e}; retrying in {}s", backoff.as_secs());
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(SETUP_RETRY_MAX);
            }
            // The responder loop only returns on setup failure.
            Ok(()) => return,
        }
    }
}

async fn responder(
    iface: &str,
    https_port: u16,
    state: &crate::state::ConfigReader,
) -> std::io::Result<()> {
    // The hostname comes from the config snapshot and is re-checked on
    // the refresh tick, so a rename commit shows up in mDNS without a
    // restart. The ifindex is read once and held: a physical eth0
    // keeps its index for the process lifetime.
    //
    // Lowercased because DNS comparisons are case-insensitive and every
    // other producer of this name (files, DHCP) uses lowercase.
    let mut hostname = state.load().system.hostname.to_ascii_lowercase();
    let ifindex: u32 = std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))?
        .trim()
        .parse()
        .map_err(std::io::Error::other)?;

    let mut names = Names::new(&hostname, https_port);
    let mut netlink = Netlink::new().map_err(std::io::Error::other)?;
    let mut addrs = IfaceAddrs::read(&mut netlink, ifindex).unwrap_or_default();

    let link = Link {
        v4: UdpSocket::from_std(sock::mdns_v4(ifindex, iface)?)?,
        v6: UdpSocket::from_std(sock::mdns_v6(ifindex, iface)?)?,
        group_v4: SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP_V4, MDNS_PORT)),
        group_v6: SocketAddr::V6(SocketAddrV6::new(MDNS_GROUP_V6, MDNS_PORT, 0, ifindex)),
    };

    tracing::info!("mdns: answering for {hostname}.local on {iface}");

    let mut out = Vec::with_capacity(1024);
    let mut rate = RateState::new(Instant::now());
    link.announce(&mut out, &names, &addrs, &mut rate).await;

    let mut buf4 = [0u8; MAX_PACKET];
    let mut buf6 = [0u8; MAX_PACKET];
    // Set while the address dump is failing, so a persistent netlink
    // problem warns once instead of every tick.
    let mut dump_failing = false;
    let mut last_conflict: Option<Instant> = None;
    // Addresses are re-read on a timer rather than lazily on receive:
    // a query is answered from the snapshot either way, but only a
    // timer notices an address that appeared while nobody was asking
    // — which is exactly what happens at boot, where DHCP and SLAAC
    // both finish after the daemon starts.
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + REFRESH_INTERVAL,
        REFRESH_INTERVAL,
    );

    loop {
        let (buf, n, src, family) = tokio::select! {
            _ = tick.tick() => {
                // A rename commit is picked up here: say goodbye under
                // the old name while it is still ours, then announce
                // the new one. Same cadence the addresses get.
                let current = state.load().system.hostname.to_ascii_lowercase();
                if current != hostname {
                    tracing::info!("mdns: hostname changed {hostname} -> {current}");
                    link.goodbye(&mut out, &names, &addrs).await;
                    hostname = current;
                    names = Names::new(&hostname, https_port);
                    link.announce(&mut out, &names, &addrs, &mut rate).await;
                }
                match IfaceAddrs::read(&mut netlink, ifindex) {
                    Some(next) => {
                        if std::mem::take(&mut dump_failing) {
                            tracing::info!("mdns: address dump recovered");
                        }
                        if next != addrs {
                            // Swap in the new set, then diff the old
                            // against it for goodbyes.
                            let gone = std::mem::replace(&mut addrs, next).removed(&addrs);
                            if !gone.is_empty() {
                                link.goodbye(&mut out, &names, &gone).await;
                            }
                            link.announce(&mut out, &names, &addrs, &mut rate).await;
                        }
                    }
                    None if !dump_failing => {
                        dump_failing = true;
                        tracing::warn!("mdns: address dump failing, answers may go stale");
                    }
                    None => {}
                }
                continue;
            }
            r = link.v4.recv_from(&mut buf4) => match r {
                Ok((n, src)) => (&buf4, n, src, 0),
                Err(_) => continue,
            },
            r = link.v6.recv_from(&mut buf6) => match r {
                Ok((n, src)) => (&buf6, n, src, 1),
                Err(_) => continue,
            },
        };

        if !addrs.on_link(src.ip()) {
            continue;
        }
        let pkt = &buf[..n];
        if is_response(pkt) {
            note_name_conflict(pkt, &names, src, &mut last_conflict);
            continue;
        }
        let Some((dest, wants)) = handle_query(pkt, src.port(), &names, &addrs, &mut out) else {
            continue;
        };
        if !rate.allow(&dest, wants.mcast_groups(), family, Instant::now()) {
            continue;
        }

        let target = match dest {
            Dest::Unicast => src,
            Dest::Multicast | Dest::ProbeReply if family == 0 => link.group_v4,
            Dest::Multicast | Dest::ProbeReply => link.group_v6,
        };
        link.send(&out, family, target).await;
    }
}

// --- Name conflict detection -------------------------------------
//
// We never probe, so we never establish exclusive ownership of the
// name — but we can at least notice when someone else answers for it
// and say so, which is the difference between a five-minute fix and
// an afternoon of "why does sw1.local keep moving".

/// Warn about a name conflict at most this often.
const CONFLICT_LOG_INTERVAL: Duration = Duration::from_secs(300);

fn is_response(pkt: &[u8]) -> bool {
    pkt.len() >= 12 && pkt[2] & 0x80 != 0
}

/// Check if a response mentions our host name via subslice search (no RR parsing).
/// Matches either the full wire name or `<first-label> + compression pointer`.
fn claims_name(pkt: &[u8], name: &[u8]) -> bool {
    if pkt.windows(name.len()).any(|w| w == name) {
        return true;
    }
    let label = 1 + name[0] as usize;
    pkt.windows(label + 1)
        .any(|w| w[label] & 0xC0 == 0xC0 && w[..label] == name[..label])
}

fn note_name_conflict(pkt: &[u8], names: &Names, src: SocketAddr, last: &mut Option<Instant>) {
    if !claims_name(pkt, &names.host) {
        return;
    }
    let now = Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < CONFLICT_LOG_INTERVAL) {
        return;
    }
    *last = Some(now);
    tracing::warn!(
        "mdns: {} is also answering for our name — .local lookups will \
         resolve to whichever host replies last; give the switches \
         distinct hostnames",
        src.ip()
    );
}

// --- Socket setup ------------------------------------------------

mod sock {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, UdpSocket};

    use socket2::{Domain, InterfaceIndexOrAddress, Protocol, Socket, Type};

    use super::{MDNS_GROUP_V4, MDNS_GROUP_V6, MDNS_PORT};

    /// Bind to the management device; intentionally no SO_REUSEADDR so a
    /// conflicting mDNS daemon fails loudly.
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
        // RFC 6762 §11: TTL 255 on both multicast and unicast replies.
        s.set_multicast_ttl_v4(255)?;
        s.set_ttl_v4(255)?;
        s.set_multicast_loop_v4(false)?;
        Ok(s.into())
    }

    pub fn mdns_v6(ifindex: u32, iface: &str) -> std::io::Result<UdpSocket> {
        let s = new_socket(Domain::IPV6, iface)?;
        s.set_only_v6(true)?;
        s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0).into())?;
        s.join_multicast_v6(&MDNS_GROUP_V6, ifindex)?;
        s.set_multicast_hops_v6(255)?;
        s.set_unicast_hops_v6(255)?;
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
                (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 64),
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4), 64),
            ],
        }
    }

    fn wire_reverse(ip: IpAddr) -> Vec<u8> {
        let mut out = Vec::new();
        push_reverse_name(&mut out, ip);
        out
    }

    /// Build a query packet: header + one question.
    fn query(qname: &[&str], qtype: u16, qclass: u16) -> Vec<u8> {
        let mut pkt = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&wire_name(qname));
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
        pkt
    }

    /// A §8.1 probe: qtype ANY question plus a non-empty authority
    /// section holding the records the prober wants to claim.
    fn probe(qname: &[&str]) -> Vec<u8> {
        let mut pkt = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0];
        pkt.extend_from_slice(&wire_name(qname));
        pkt.extend_from_slice(&TYPE_ANY.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt
    }

    fn answer_count(out: &[u8]) -> u16 {
        u16::from_be_bytes([out[6], out[7]])
    }

    fn additional_count(out: &[u8]) -> u16 {
        u16::from_be_bytes([out[10], out[11]])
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
        let (dest, _) = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Multicast));
        // Multicast response: ID must be 0, QR+AA set, no questions.
        assert_eq!(&out[..6], &[0, 0, 0x84, 0, 0, 0]);
        assert_eq!(answer_count(&out), 1); // one A answer
        // Record class carries the cache-flush bit.
        let class_off = 12 + names().host.len() + 2;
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
        let (dest, _) = handle_query(&pkt, 49152, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Unicast));
        assert_eq!(&out[..2], &[0x12, 0x34]); // query ID echoed
        let class_off = 12 + (pkt.len() - 12) + names().host.len() + 2;
        assert_eq!(
            u16::from_be_bytes([out[class_off], out[class_off + 1]]),
            CLASS_IN
        );
        let ttl_off = class_off + 2;
        let ttl = u32::from_be_bytes(out[ttl_off..ttl_off + 4].try_into().unwrap());
        assert!(ttl <= LEGACY_TTL);
    }

    #[test]
    fn legacy_unicast_repeats_the_question() {
        // RFC 6762 §6.7: stub resolvers match the response against the
        // question they asked, so a QDCOUNT of 0 gets it discarded.
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN);
        let mut out = Vec::new();
        handle_query(&pkt, 49152, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(u16::from_be_bytes([out[4], out[5]]), 1); // QDCOUNT
        assert_eq!(&out[12..pkt.len()], &pkt[12..]);
        assert_eq!(answer_count(&out), 1);
    }

    #[test]
    fn multicast_response_carries_no_question() {
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN);
        let mut out = Vec::new();
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(u16::from_be_bytes([out[4], out[5]]), 0);
    }

    #[test]
    fn qu_bit_requests_unicast() {
        let pkt = query(&["arete-ddeeff", "local"], TYPE_A, CLASS_IN | 0x8000);
        let mut out = Vec::new();
        let (dest, _) = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Unicast));
        assert_eq!(&out[..2], &[0, 0]); // still an mDNS response, ID 0
    }

    #[test]
    fn qu_bit_only_counts_on_questions_that_hit() {
        // Question 1 (A, no QU) matches and wants multicast. Question 2
        // names the same record set with a type we do not answer, and
        // sets QU. It must not drag the response into unicast.
        let mut pkt = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&wire_name(&["arete-ddeeff", "local"]));
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&wire_name(&["arete-ddeeff", "local"]));
        pkt.extend_from_slice(&TYPE_SRV.to_be_bytes());
        pkt.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes());
        let mut out = Vec::new();
        let (dest, _) = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Multicast));
    }

    #[test]
    fn browse_includes_srv_txt_and_addresses() {
        let pkt = query(&["_https", "_tcp", "local"], TYPE_PTR, CLASS_IN);
        let mut out = Vec::new();
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(answer_count(&out), 1); // PTR answer
        // additionals: SRV + TXT + 1 A + 2 AAAA
        assert_eq!(additional_count(&out), 5);
        // SRV rdata carries the https port.
        let port = 443u16.to_be_bytes();
        assert!(
            out.windows(6)
                .any(|w| w[..2] == [0, 0] && w[2..4] == [0, 0] && w[4..] == port)
        );
    }

    #[test]
    fn browse_with_unanswerable_address_question_still_sends_addresses() {
        // Browse + an A question on a v6-only interface. The A question
        // produces no answer, so the AAAAs still belong in additionals.
        let v6_only = IfaceAddrs {
            v4: vec![],
            v6: addrs().v6,
        };
        let mut pkt = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&wire_name(&["_https", "_tcp", "local"]));
        pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&wire_name(&["arete-ddeeff", "local"]));
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        let mut out = Vec::new();
        handle_query(&pkt, MDNS_PORT, &names(), &v6_only, &mut out).unwrap();
        assert_eq!(answer_count(&out), 1); // browse PTR only
        assert_eq!(additional_count(&out), 4); // SRV + TXT + 2 AAAA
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
        assert_eq!(answer_count(&out), 1);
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
        // §11 accepts link-local sources in either family: a laptop on
        // APIPA is on the wire even though it is on no subnet of ours.
        assert!(a.on_link("169.254.7.7".parse().unwrap()));
        assert!(a.on_link("fe80::99".parse().unwrap()));
        assert!(a.on_link("2001:db8::50".parse().unwrap()));
        assert!(!a.on_link("2001:db9::1".parse().unwrap()));
        // No addresses at all -> nothing is on-link.
        assert!(!IfaceAddrs::default().on_link("192.168.5.77".parse().unwrap()));
    }

    #[test]
    fn multicast_rate_limited_to_one_per_second() {
        let t0 = Instant::now();
        let mut rate = RateState::new(t0);
        assert!(rate.allow(&Dest::Multicast, GROUP_MAIN, 0, t0));
        assert!(!rate.allow(
            &Dest::Multicast,
            GROUP_MAIN,
            0,
            t0 + Duration::from_millis(500)
        ));
        // Independent per address family.
        assert!(rate.allow(
            &Dest::Multicast,
            GROUP_MAIN,
            1,
            t0 + Duration::from_millis(500)
        ));
        assert!(rate.allow(
            &Dest::Multicast,
            GROUP_MAIN,
            0,
            t0 + Duration::from_millis(1500)
        ));
    }

    #[test]
    fn enumeration_answer_does_not_rate_limit_the_browse() {
        // The scanner flow (WiFiMan, Apple, Windows all do this):
        // enumerate service types, then browse what came back a few
        // hundred ms later. The browse response shares no records
        // with the enumeration answer, so it must not be suppressed
        // by it.
        let t0 = Instant::now();
        let mut rate = RateState::new(t0);
        let enumeration = Wants {
            enumeration: true,
            ..Wants::default()
        };
        assert!(rate.allow(&Dest::Multicast, enumeration.mcast_groups(), 0, t0));
        let browse = Wants {
            browse: true,
            ..Wants::default()
        };
        let t1 = t0 + Duration::from_millis(500);
        assert!(rate.allow(&Dest::Multicast, browse.mcast_groups(), 0, t1));
        // A repeat browse inside the window is still suppressed, and
        // so is an A query — its records just rode along as the
        // browse response's additionals.
        let t2 = t1 + Duration::from_millis(400);
        assert!(!rate.allow(&Dest::Multicast, browse.mcast_groups(), 0, t2));
        let host = Wants {
            host_a: true,
            ..Wants::default()
        };
        assert!(!rate.allow(&Dest::Multicast, host.mcast_groups(), 0, t2));
        // Reverse PTRs pair with nothing and stay independent.
        let mut reverse = Wants::default();
        reverse.push_reverse("192.168.5.10".parse().unwrap());
        assert!(rate.allow(&Dest::Multicast, reverse.mcast_groups(), 0, t2));
    }

    #[test]
    fn unicast_allows_a_burst_then_throttles() {
        let t0 = Instant::now();
        let mut rate = RateState::new(t0);
        // A browser's A/AAAA/SRV volley arrives together and is answered.
        for _ in 0..UNICAST_BURST {
            assert!(rate.allow(&Dest::Unicast, GROUP_MAIN, 0, t0));
        }
        assert!(!rate.allow(&Dest::Unicast, GROUP_MAIN, 0, t0));
        // Then one per interval, and the bucket refills no further than
        // the burst size however long it idles.
        assert!(rate.allow(&Dest::Unicast, GROUP_MAIN, 0, t0 + UNICAST_INTERVAL));
        assert!(!rate.allow(&Dest::Unicast, GROUP_MAIN, 0, t0 + UNICAST_INTERVAL));
        let later = t0 + Duration::from_secs(60);
        for _ in 0..UNICAST_BURST {
            assert!(rate.allow(&Dest::Unicast, GROUP_MAIN, 0, later));
        }
        assert!(!rate.allow(&Dest::Unicast, GROUP_MAIN, 0, later));
    }

    #[test]
    fn announcement_contains_the_browsable_records() {
        let mut out = Vec::new();
        build_response(
            &mut out,
            &names(),
            &addrs(),
            Wants::announcement(),
            Mode::Normal,
        );
        // 1 A + 2 AAAA + browse PTR + enum PTR + SRV + TXT = 7
        assert_eq!(answer_count(&out), 7);
        assert_eq!(additional_count(&out), 0);
    }

    #[test]
    fn announcement_omits_reverse_ptr() {
        let mut out = Vec::new();
        build_response(
            &mut out,
            &names(),
            &addrs(),
            Wants::announcement(),
            Mode::Normal,
        );
        let rev = wire_reverse("192.168.5.10".parse().unwrap());
        assert!(out.windows(rev.len()).all(|w| w != rev.as_slice()));
    }

    #[test]
    fn announcement_fits_one_mtu_with_many_addresses() {
        // A management port can accumulate a link-local, several SLAAC
        // prefixes and a lease. Growth is bounded by address count, so
        // pin the worst case we could plausibly see rather than the
        // three-address happy path.
        let crowded = IfaceAddrs {
            v4: vec![(Ipv4Addr::new(192, 168, 5, 10), 24)],
            v6: (0..10)
                .map(|i| (Ipv6Addr::new(0x2001, 0xdb8, 0, i, 0, 0, 0, 2), 64))
                .collect(),
        };
        let mut out = Vec::new();
        build_response(
            &mut out,
            &names(),
            &crowded,
            Wants::announcement(),
            Mode::Normal,
        );
        assert!(out.len() < 1500, "announcement was {} bytes", out.len());
    }

    #[test]
    fn goodbye_records_have_zero_ttl() {
        let gone = IfaceAddrs {
            v4: vec![(Ipv4Addr::new(192, 168, 5, 10), 24)],
            v6: vec![],
        };
        let mut out = Vec::new();
        build_response(
            &mut out,
            &names(),
            &gone,
            Wants::addresses_only(),
            Mode::Goodbye,
        );
        assert_eq!(answer_count(&out), 1);
        let ttl_off = 12 + names().host.len() + 4;
        assert_eq!(
            u32::from_be_bytes(out[ttl_off..ttl_off + 4].try_into().unwrap()),
            0
        );
    }

    #[test]
    fn removed_addresses_are_diffed() {
        let before = addrs();
        let after = IfaceAddrs {
            v4: vec![],
            v6: vec![(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4), 64)],
        };
        let gone = before.removed(&after);
        assert_eq!(gone.v4, vec![(Ipv4Addr::new(192, 168, 5, 10), 24)]);
        assert_eq!(
            gone.v6,
            vec![(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 64)]
        );
        // Nothing lost when the set is unchanged.
        assert!(before.removed(&addrs()).is_empty());
    }

    #[test]
    fn routable_addresses_are_answered_before_link_local() {
        // A link-local answer is unusable to a client that does not
        // carry the receiving interface through, so it goes last.
        let mut out = Vec::new();
        let pkt = query(&["arete-ddeeff", "local"], TYPE_AAAA, CLASS_IN);
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(answer_count(&out), 2);
        let first_rdata = 12 + names().host.len() + 10;
        assert_eq!(
            &out[first_rdata..first_rdata + 16],
            &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets()
        );
    }

    #[test]
    fn reverse_v4_query_answered_with_hostname() {
        let pkt = query(
            &["10", "5", "168", "192", "in-addr", "arpa"],
            TYPE_PTR,
            CLASS_IN,
        );
        let mut out = Vec::new();
        let (dest, _) = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Multicast));
        assert_eq!(answer_count(&out), 1);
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
        assert_eq!(answer_count(&out), 1);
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
        assert_eq!(answer_count(&out), 1);
    }

    #[test]
    fn compressed_question_name_resolves_end_to_end() {
        // Question 2's name is one label plus a pointer back into
        // question 1's "local". Compression is exercised at the
        // parse_name layer elsewhere; this checks a real query using
        // it is answered.
        let mut pkt = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&wire_name(&["_https", "_tcp", "local"]));
        pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        let local_at = 12 + 1 + 6 + 1 + 4; // offset of the "local" label
        assert_eq!(pkt[local_at], 5);
        pkt.push(12);
        pkt.extend_from_slice(b"arete-ddeeff");
        pkt.extend_from_slice(&[0xC0, local_at as u8]);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());

        let mut out = Vec::new();
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        // The browse PTR plus the A record the compressed name asked for.
        assert_eq!(answer_count(&out), 2);
    }

    #[test]
    fn probe_for_our_name_is_answered_as_a_probe_reply() {
        let pkt = probe(&["arete-ddeeff", "local"]);
        let mut out = Vec::new();
        let (dest, _) = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::ProbeReply));
        // A plain ANY query is not a probe: no proposed records.
        let pkt = query(&["arete-ddeeff", "local"], TYPE_ANY, CLASS_IN);
        let (dest, _) = handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert!(matches!(dest, Dest::Multicast));
    }

    #[test]
    fn probe_replies_are_not_starved_by_the_one_per_second_rule() {
        // §6 exempts probe replies (see PROBE_INTERVAL): a multicast a
        // moment earlier must not silently cost us the name.
        let t0 = Instant::now();
        let mut rate = RateState::new(t0);
        assert!(rate.allow(&Dest::Multicast, GROUP_MAIN, 0, t0));
        for i in 1..=3 {
            let t = t0 + Duration::from_millis(250 * i);
            assert!(
                rate.allow(&Dest::ProbeReply, GROUP_MAIN, 0, t),
                "probe {i} suppressed"
            );
        }
        // Still bounded: a forged probe flood gets the 100ms floor.
        let t = t0 + Duration::from_millis(760);
        assert!(!rate.allow(&Dest::ProbeReply, GROUP_MAIN, 0, t));
        // And probe replies do not spend the ordinary multicast budget.
        assert!(!rate.allow(
            &Dest::Multicast,
            GROUP_MAIN,
            0,
            t0 + Duration::from_millis(900)
        ));
    }

    #[test]
    fn txt_uses_the_service_ttl_and_srv_the_host_ttl() {
        // §10: only records naming or containing the host name get the
        // short TTL. TXT is named for the instance and its rdata holds
        // no host name.
        let instance = ["arete-ddeeff", "_https", "_tcp", "local"];
        let ttl_off = 12 + names().instance.len() + 4;
        let mut out = Vec::new();

        let pkt = query(&instance, TYPE_TXT, CLASS_IN);
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(
            u32::from_be_bytes(out[ttl_off..ttl_off + 4].try_into().unwrap()),
            SERVICE_TTL
        );

        let pkt = query(&instance, TYPE_SRV, CLASS_IN);
        handle_query(&pkt, MDNS_PORT, &names(), &addrs(), &mut out).unwrap();
        assert_eq!(
            u32::from_be_bytes(out[ttl_off..ttl_off + 4].try_into().unwrap()),
            HOST_TTL
        );
    }

    #[test]
    fn a_response_carrying_our_name_is_a_conflict() {
        let names = names();
        // Another host answering for arete-ddeeff.local. The name is
        // uncompressed on first use, so a subslice search finds it.
        let mut pkt = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt.extend_from_slice(&names.host);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes());
        pkt.extend_from_slice(&HOST_TTL.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 168, 5, 99]);
        assert!(is_response(&pkt));
        assert!(claims_name(&pkt, &names.host));

        // Someone else's name, and a query rather than a response.
        let other = wire_name(&["other-host", "local"]);
        assert!(!claims_name(&pkt, &other));
        assert!(!is_response(&query(
            &["arete-ddeeff", "local"],
            TYPE_A,
            CLASS_IN
        )));
    }

    #[test]
    fn conflict_detected_when_suffix_is_compressed() {
        // Real responders compress: once any earlier name ends in
        // `.local`, our name is written as its first label plus a
        // pointer, and the full wire form never appears in the packet.
        let names = names();
        let mut pkt = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        let other = wire_name(&["other-host", "local"]);
        let local_at = 12 + other.len() - 7; // `\x05local\x00`
        pkt.extend_from_slice(&other);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes());
        pkt.extend_from_slice(&HOST_TTL.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 168, 5, 99]);
        pkt.push(12);
        pkt.extend_from_slice(b"arete-ddeeff");
        pkt.extend_from_slice(&[0xC0, local_at as u8]);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes());
        pkt.extend_from_slice(&HOST_TTL.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 168, 5, 99]);
        assert!(claims_name(&pkt, &names.host));
        // The label followed by an ordinary label (our own service
        // instance name, say) is not the compressed form.
        assert!(!claims_name(&names.instance, &names.host));
    }

    #[test]
    fn conflict_warnings_are_throttled() {
        let names = names();
        let mut pkt = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt.extend_from_slice(&names.host);
        let src: SocketAddr = "192.168.5.99:5353".parse().unwrap();

        let mut last = None;
        note_name_conflict(&pkt, &names, src, &mut last);
        let first = last.expect("first conflict recorded");
        note_name_conflict(&pkt, &names, src, &mut last);
        assert_eq!(last, Some(first), "second warning inside the window");

        // A response about someone else leaves the state alone.
        let mut last = None;
        let other = wire_name(&["other-host", "local"]);
        let mut pkt = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt.extend_from_slice(&other);
        note_name_conflict(&pkt, &names, src, &mut last);
        assert!(last.is_none());
    }
}
