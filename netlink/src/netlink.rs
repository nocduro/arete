//! Netlink message framing: headers, attributes, message iteration.
//! All constants are stable kernel ABI from `<linux/netlink.h>`.

use std::mem::size_of;

use bumpalo::Bump;
use bumpalo::collections::Vec as BVec;

use crate::error::Error;

// --- Header structs ---

/// `struct nlmsghdr`: the header at the start of every netlink message.
/// See
/// <https://docs.kernel.org/userspace-api/netlink/intro.html>
///
/// Kept as `repr(C)` to document the wire format, but read and written
/// field by field (no pointer casts).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct NlMsgHeader {
    /// Length of the whole message, this header included.
    pub len: u32,
    /// Message type: a family command such as RTM_NEWLINK, a generic
    /// netlink family id, or NLMSG_ERROR / NLMSG_DONE.
    pub r#type: u16,
    /// NLM_F_* flags, e.g. NLM_F_REQUEST, NLM_F_DUMP, NLM_F_MULTI.
    pub flags: u16,
    /// Sequence number; a reply carries its request's.
    pub seq: u32,
    /// Port id of the sender; 0 for the kernel.
    pub pid: u32,
}

pub const NLMSG_HEADER_SIZE: usize = size_of::<NlMsgHeader>();

impl NlMsgHeader {
    pub fn read_from(data: &[u8]) -> Result<Self, Error> {
        if data.len() < NLMSG_HEADER_SIZE {
            return Err(Error::TruncatedMessage);
        }
        Ok(Self {
            len: u32::from_ne_bytes([data[0], data[1], data[2], data[3]]),
            r#type: u16::from_ne_bytes([data[4], data[5]]),
            flags: u16::from_ne_bytes([data[6], data[7]]),
            seq: u32::from_ne_bytes([data[8], data[9], data[10], data[11]]),
            pid: u32::from_ne_bytes([data[12], data[13], data[14], data[15]]),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.len.to_ne_bytes());
        buf.extend_from_slice(&self.r#type.to_ne_bytes());
        buf.extend_from_slice(&self.flags.to_ne_bytes());
        buf.extend_from_slice(&self.seq.to_ne_bytes());
        buf.extend_from_slice(&self.pid.to_ne_bytes());
    }
}

/// `struct nlattr`: the header before each attribute's payload.
/// See
/// <https://docs.kernel.org/userspace-api/netlink/intro.html>
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct NlAttrHeader {
    /// Length of header plus payload, before padding to 4 bytes.
    pub len: u16,
    /// Attribute type, with the NLA_F_NESTED and NLA_F_NET_BYTEORDER
    /// flag bits.
    pub r#type: u16,
}

pub const NL_ATTR_HEADER_SIZE: usize = size_of::<NlAttrHeader>();

impl NlAttrHeader {
    pub fn read_from(data: &[u8]) -> Result<Self, Error> {
        if data.len() < NL_ATTR_HEADER_SIZE {
            return Err(Error::TruncatedMessage);
        }
        Ok(Self {
            len: u16::from_ne_bytes([data[0], data[1]]),
            r#type: u16::from_ne_bytes([data[2], data[3]]),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.len.to_ne_bytes());
        buf.extend_from_slice(&self.r#type.to_ne_bytes());
    }
}

// --- Constants ---

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_MIN_TYPE: u16 = 0x10;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
/// The kernel only replies to a successful SET when an ACK is
/// requested; without this flag a receive() would block forever.
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_CREATE: u16 = 0x400;
/// Same bit as NLM_F_MATCH: the kernel overloads 0x200 by direction
/// (GET dumps vs NEW requests).
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_APPEND: u16 = 0x800;

/// Reply-direction reuse of the 0x100 bit: an NLMSG_ERROR that carries
/// only the header of the request it answers, not the whole request.
pub const NLM_F_CAPPED: u16 = 0x100;
/// Reply-direction reuse of the 0x200 bit: an NLMSG_ERROR / NLMSG_DONE
/// followed by extended-ACK attributes.
pub const NLM_F_ACK_TLVS: u16 = 0x200;

/// Extended-ACK attribute: the kernel's human-readable reason.
pub const NLMSGERR_ATTR_MSG: u16 = 1;

/// Netlink nested attribute flag — set in nla_type to indicate nesting.
pub const NLA_F_NESTED: u16 = 1 << 15;

/// Netlink attribute flag — payload is stored in network byte order.
pub const NLA_F_NET_BYTEORDER: u16 = 1 << 14;

/// Mask selecting the attribute type bits of nla_type (strips both flag bits).
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

// --- Alignment ---

/// Align to 4-byte boundary (NLMSG_ALIGN / NLA_ALIGN).
#[inline]
pub const fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

// --- Attribute helpers ---

/// Read a u8 from attribute data.
pub fn attr_u8(data: &[u8]) -> Result<u8, Error> {
    data.first().copied().ok_or(Error::TruncatedMessage)
}

/// Read a u16 (native endian) from attribute data.
pub fn attr_u16(data: &[u8]) -> Result<u16, Error> {
    if data.len() < 2 {
        return Err(Error::TruncatedMessage);
    }
    Ok(u16::from_ne_bytes([data[0], data[1]]))
}

/// Read a u32 (native endian) from attribute data.
pub fn attr_u32(data: &[u8]) -> Result<u32, Error> {
    if data.len() < 4 {
        return Err(Error::TruncatedMessage);
    }
    Ok(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]))
}

/// Read an i32 (native endian) from attribute data.
pub fn attr_i32(data: &[u8]) -> Result<i32, Error> {
    if data.len() < 4 {
        return Err(Error::TruncatedMessage);
    }
    Ok(i32::from_ne_bytes([data[0], data[1], data[2], data[3]]))
}

/// Parse a null-terminated string from attribute data (no allocation).
pub fn attr_str(data: &[u8]) -> Result<&str, Error> {
    let s = if data.last() == Some(&0) {
        &data[..data.len() - 1]
    } else {
        data
    };
    core::str::from_utf8(s).map_err(|_| Error::InvalidUtf8)
}

/// Parse a string and allocate it into a bumpalo arena.
pub fn attr_str_arena<'a>(arena: &'a bumpalo::Bump, data: &[u8]) -> Result<&'a str, Error> {
    let s = attr_str(data)?;
    Ok(arena.alloc_str(s))
}

/// Parse an IP address from attribute data, using the address family to
/// determine whether it's IPv4 (4 bytes) or IPv6 (16 bytes).
pub fn attr_ip(family: u8, data: &[u8]) -> Result<std::net::IpAddr, Error> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    match family {
        2 => {
            // AF_INET
            if data.len() < 4 {
                return Err(Error::TruncatedMessage);
            }
            Ok(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            )))
        }
        10 => {
            // AF_INET6
            if data.len() < 16 {
                return Err(Error::TruncatedMessage);
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&data[..16]);
            Ok(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => Err(Error::UnsupportedFamily(family)),
    }
}

/// Like [`attr_ip`], but returns `Ok(None)` for address families other than
/// AF_INET/AF_INET6 (e.g. AF_MPLS) instead of an error, so one exotic entry
/// doesn't abort an entire dump.
pub fn attr_ip_opt(family: u8, data: &[u8]) -> Result<Option<std::net::IpAddr>, Error> {
    match family {
        2 | 10 => attr_ip(family, data).map(Some),
        _ => Ok(None),
    }
}

/// Read a MAC address (6 bytes) from attribute data.
pub fn attr_mac(data: &[u8]) -> Result<[u8; 6], Error> {
    if data.len() < 6 {
        return Err(Error::TruncatedMessage);
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&data[..6]);
    Ok(mac)
}

// --- Message walking ---

/// Walk all netlink messages in a receive buffer, calling `f` for each one.
///
/// Handles the netlink framing protocol: stops at NLMSG_DONE, returns errors
/// from NLMSG_ERROR, skips ACKs (error code 0), and validates message lengths.
/// Any error — from framing or from the callback — aborts immediately.
pub fn for_each_message<'a, F>(data: &'a [u8], mut f: F) -> Result<(), Error>
where
    F: FnMut(NlMsgHeader, &'a [u8]) -> Result<(), Error>,
{
    let mut offset = 0;

    while offset + NLMSG_HEADER_SIZE <= data.len() {
        let header = NlMsgHeader::read_from(&data[offset..])?;
        let msg_len = header.len as usize;

        if msg_len < NLMSG_HEADER_SIZE || offset + msg_len > data.len() {
            return Err(Error::TruncatedMessage);
        }

        // Slice to the message boundary so a short nlmsg_len can't read
        // the next message's bytes.
        let payload = &data[offset + NLMSG_HEADER_SIZE..offset + msg_len];

        if header.r#type == NLMSG_DONE {
            // The kernel reports errors that occur mid-dump (e.g.
            // ENODEV for a by-index filter on a missing interface) in
            // the DONE message's payload, not in an NLMSG_ERROR.
            // Older kernels may send a payload-less DONE; that's fine.
            if payload.len() >= 4 {
                check_ack(header, payload)?;
            }
            return Ok(());
        }

        if header.r#type == NLMSG_ERROR {
            check_ack(header, payload)?;
            offset += nl_align(msg_len);
            continue;
        }

        f(header, payload)?;

        offset += nl_align(msg_len);
    }

    Ok(())
}

/// Read the error code at the head of an NLMSG_ERROR / NLMSG_DONE
/// payload (0 or a negative errno); a non-zero code is
/// [`Error::Kernel`], carrying the kernel's extended-ACK
/// message when the reply has one.
fn check_ack(header: NlMsgHeader, payload: &[u8]) -> Result<(), Error> {
    let code = attr_i32(payload)?;
    if code == 0 {
        return Ok(());
    }
    let message = if header.flags & NLM_F_ACK_TLVS != 0 {
        extack_message(header, payload)
    } else {
        None
    };
    Err(Error::Kernel {
        errno: code.wrapping_neg(),
        message,
    })
}

/// Find the NLMSGERR_ATTR_MSG string in the extended-ACK attributes of an
/// NLMSG_ERROR / NLMSG_DONE payload. A malformed tail yields `None`: the
/// error code is the fact, the message only decorates it.
fn extack_message(header: NlMsgHeader, payload: &[u8]) -> Option<Box<str>> {
    // Layout after the i32 code: NLMSG_DONE has the attributes directly;
    // NLMSG_ERROR first echoes the request — its header only when
    // NLM_F_CAPPED, otherwise the whole message.
    let tlv_start = if header.r#type == NLMSG_DONE {
        nl_align(4)
    } else if header.flags & NLM_F_CAPPED != 0 {
        nl_align(4 + NLMSG_HEADER_SIZE)
    } else {
        let echoed = NlMsgHeader::read_from(payload.get(4..)?).ok()?;
        nl_align(4 + echoed.len as usize)
    };
    for a in crate::attr::attrs(payload.get(tlv_start..)?) {
        let a = a.ok()?;
        if a.ty == NLMSGERR_ATTR_MSG {
            return Some(a.str().ok()?.into());
        }
    }
    None
}

/// Parse each message of a dump with `f` into an arena slice. Messages
/// `f` maps to `None` (another type, or malformed) are skipped.
pub fn collect_messages<'a, T>(
    arena: &'a Bump,
    data: &[u8],
    mut f: impl FnMut(NlMsgHeader, &[u8]) -> Result<Option<T>, Error>,
) -> Result<&'a mut [T], Error> {
    let mut out = BVec::new_in(arena);
    for_each_message(data, |header, payload| {
        if let Some(item) = f(header, payload)? {
            out.push(item);
        }
        Ok(())
    })?;
    Ok(out.into_bump_slice_mut())
}

/// Parse a single-object GET reply with `f`: the last message `f`
/// accepts. `None` when there is none, or when the kernel answered with
/// one of the `absent` errnos (e.g. ENODEV).
pub fn parse_single<T>(
    data: &[u8],
    absent: &[i32],
    mut f: impl FnMut(NlMsgHeader, &[u8]) -> Result<Option<T>, Error>,
) -> Result<Option<T>, Error> {
    let mut result = None;
    let walk = for_each_message(data, |header, payload| {
        if let Some(item) = f(header, payload)? {
            result = Some(item);
        }
        Ok(())
    });
    match walk {
        Ok(()) => Ok(result),
        Err(Error::Kernel { errno, .. }) if absent.contains(&errno) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Parse a write-operation ACK (`NLMSG_ERROR` with code 0, handled
/// inside [`for_each_message`]).
///
/// Unlike a dump parser, an empty or header-less buffer is
/// [`Error::TruncatedMessage`]: a zero-length recv (or a future
/// timeout that returns empty) must not look like a successful ACK.
pub fn parse_ack(data: &[u8]) -> Result<(), Error> {
    if data.len() < NLMSG_HEADER_SIZE {
        return Err(Error::TruncatedMessage);
    }
    for_each_message(data, |_header, _payload| Ok(()))
}

// --- Requests ---

/// A netlink request: writes itself as one message, and parses the reply
/// it gets back.
///
/// `validate` rejects caller input that `write` cannot encode or the
/// kernel would misread: over-long or NUL-containing names, lists too long
/// for a u16 attribute length. The socket calls it before `write`, so the
/// length asserts in the attribute writers hold for every request it sends.
///
/// Generic-netlink commands implement [`GenlCommand`] instead and get this
/// trait from it.
///
/// [`GenlCommand`]: crate::genetlink::GenlCommand
pub trait Request {
    /// Generic-netlink family the request goes to; `None` for rtnetlink.
    const FAMILY: Option<&'static str> = None;

    /// What a successful reply parses into.
    type Reply<'a>;

    /// Write the message with sequence number `seq`. `family_id` is the
    /// resolved id of [`Self::FAMILY`], and 0 for rtnetlink.
    fn write(&self, buf: &mut Vec<u8>, seq: u32, family_id: u16);

    /// Check the request's caller input. The default accepts everything.
    fn validate(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Parse the kernel's reply, allocating into `arena`.
    fn parse<'a>(arena: &'a Bump, reply: &[u8]) -> Result<Self::Reply<'a>, Error>;
}

/// Longest interface name the kernel accepts, in bytes (IFNAMSIZ - 1).
pub const IFNAME_MAX: usize = 15;

/// Longest string a top-level string attribute can hold, in bytes.
pub const ATTR_STR_MAX: usize = u16::MAX as usize - NL_ATTR_HEADER_SIZE - 1;

/// Check that `s` is non-empty, at most `max` bytes, and has no NUL.
/// Fails with [`Error::InvalidRequest`] carrying `what`.
pub fn check_name(s: &str, max: usize, what: &'static str) -> Result<(), Error> {
    if s.is_empty() || s.len() > max || s.contains('\0') {
        return Err(Error::InvalidRequest(what));
    }
    Ok(())
}

/// Check an interface name: 1 to [`IFNAME_MAX`] bytes, no NUL.
pub fn check_ifname(name: &str) -> Result<(), Error> {
    check_name(
        name,
        IFNAME_MAX,
        "interface name must be 1-15 bytes with no NUL",
    )
}

// --- Message building helpers ---

/// Write a netlink message header into a buffer, returning the offset where
/// the header starts (so you can patch the length later).
pub fn write_header(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) -> usize {
    let start = buf.len();
    let header = NlMsgHeader {
        len: 0, // patched later
        r#type: msg_type,
        flags,
        seq,
        pid: 0, // kernel assigns
    };
    header.write_to(buf);
    start
}

/// Patch the message length field at `header_offset` to cover everything
/// from `header_offset` to the current end of `buf`.
pub fn patch_length(buf: &mut [u8], header_offset: usize) {
    let len = (buf.len() - header_offset) as u32;
    buf[header_offset..header_offset + 4].copy_from_slice(&len.to_ne_bytes());
}

/// Write one netlink message: the header, whatever `body` writes, then
/// the patched length.
pub fn message(
    buf: &mut Vec<u8>,
    msg_type: u16,
    flags: u16,
    seq: u32,
    body: impl FnOnce(&mut Vec<u8>),
) {
    let header_offset = write_header(buf, msg_type, flags, seq);
    body(buf);
    patch_length(buf, header_offset);
}

/// Write a netlink attribute header + raw data.
///
/// # Panics
/// The netlink wire format stores `nla_len` as a `u16`, so an attribute
/// (header + data) cannot exceed 65535 bytes. Building one larger is a
/// programmer error and panics rather than silently truncating the length.
pub fn write_attr(buf: &mut Vec<u8>, nla_type: u16, data: &[u8]) {
    let total_len = NL_ATTR_HEADER_SIZE + data.len();
    assert!(
        total_len <= u16::MAX as usize,
        "netlink attribute length {total_len} exceeds u16::MAX"
    );
    let hdr = NlAttrHeader {
        len: total_len as u16,
        r#type: nla_type,
    };
    hdr.write_to(buf);
    buf.extend_from_slice(data);
    // Pad to 4-byte alignment
    let padding = nl_align(total_len) - total_len;
    buf.extend(std::iter::repeat_n(0u8, padding));
}

/// Write a u8 attribute.
pub fn write_attr_u8(buf: &mut Vec<u8>, nla_type: u16, val: u8) {
    write_attr(buf, nla_type, &[val]);
}

/// Write a u16 attribute.
pub fn write_attr_u16(buf: &mut Vec<u8>, nla_type: u16, val: u16) {
    write_attr(buf, nla_type, &val.to_ne_bytes());
}

/// Write a u32 attribute.
pub fn write_attr_u32(buf: &mut Vec<u8>, nla_type: u16, val: u32) {
    write_attr(buf, nla_type, &val.to_ne_bytes());
}

/// Write a null-terminated string attribute.
///
/// # Panics
/// Panics if the attribute (header + string + NUL) exceeds 65535 bytes, the
/// maximum a `u16` `nla_len` can encode. See [`write_attr`].
pub fn write_attr_str(buf: &mut Vec<u8>, nla_type: u16, s: &str) {
    let total_len = NL_ATTR_HEADER_SIZE + s.len() + 1; // +1 for null
    assert!(
        total_len <= u16::MAX as usize,
        "netlink string attribute length {total_len} exceeds u16::MAX"
    );
    let hdr = NlAttrHeader {
        len: total_len as u16,
        r#type: nla_type,
    };
    hdr.write_to(buf);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0); // null terminator
    let padding = nl_align(total_len) - total_len;
    buf.extend(std::iter::repeat_n(0u8, padding));
}

/// Begin a nested attribute. Returns the offset of the nested attr header
/// for `finish_nested`.
pub fn begin_nested(buf: &mut Vec<u8>, nla_type: u16) -> usize {
    let start = buf.len();
    let hdr = NlAttrHeader {
        len: 0, // patched later
        r#type: nla_type | NLA_F_NESTED,
    };
    hdr.write_to(buf);
    start
}

/// Finish a nested attribute by patching its length.
///
/// # Panics
/// Panics if the nested attribute spans more than 65535 bytes, the maximum a
/// `u16` `nla_len` can encode. See [`write_attr`].
pub fn finish_nested(buf: &mut [u8], nested_offset: usize) {
    let span = buf.len() - nested_offset;
    assert!(
        span <= u16::MAX as usize,
        "nested netlink attribute length {span} exceeds u16::MAX"
    );
    let len = span as u16;
    buf[nested_offset..nested_offset + 2].copy_from_slice(&len.to_ne_bytes());
}

/// Write one nested attribute: the header, whatever `body` writes, then
/// the patched length.
pub fn nested(buf: &mut Vec<u8>, nla_type: u16, body: impl FnOnce(&mut Vec<u8>)) {
    let start = begin_nested(buf, nla_type);
    body(buf);
    finish_nested(buf, start);
}

/// Pad a buffer to 4-byte alignment.
pub fn pad_to_align(buf: &mut Vec<u8>) {
    let padding = nl_align(buf.len()) - buf.len();
    buf.extend(std::iter::repeat_n(0u8, padding));
}
