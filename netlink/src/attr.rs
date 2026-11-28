//! Netlink attribute iteration. `attrs(data)` walks a chain of
//! attributes and yields each one as an `Attr` that borrows the reply
//! bytes, so a parser can hold a payload slice for as long as the reply
//! lives, and can walk a nested chain whenever it likes.

use bumpalo::Bump;

use crate::error::Error;
use crate::netlink::{
    NL_ATTR_HEADER_SIZE, NLA_TYPE_MASK, NlAttrHeader, attr_i32, attr_mac, attr_str, attr_u8,
    attr_u16, attr_u32, nl_align,
};

/// One attribute of a reply.
#[derive(Debug, Clone, Copy)]
pub struct Attr<'d> {
    /// Attribute type, e.g. `IFLA_IFNAME`, with the NLA_F_NESTED and
    /// NLA_F_NET_BYTEORDER flag bits stripped.
    pub ty: u16,
    /// Payload, without the 4-byte attribute header or padding. Read it
    /// with the typed readers (`u32()`, `str()`, `nested()`, ...).
    pub data: &'d [u8],
}

impl<'d> Attr<'d> {
    pub fn u8(&self) -> Result<u8, Error> {
        attr_u8(self.data)
    }

    pub fn u16(&self) -> Result<u16, Error> {
        attr_u16(self.data)
    }

    /// Read a big-endian u16 (e.g. an EtherType).
    pub fn u16_be(&self) -> Result<u16, Error> {
        attr_u16(self.data).map(u16::from_be)
    }

    pub fn u32(&self) -> Result<u32, Error> {
        attr_u32(self.data)
    }

    pub fn i32(&self) -> Result<i32, Error> {
        attr_i32(self.data)
    }

    pub fn mac(&self) -> Result<[u8; 6], Error> {
        attr_mac(self.data)
    }

    /// Read a NUL-terminated string, borrowing the reply.
    pub fn str(&self) -> Result<&'d str, Error> {
        attr_str(self.data)
    }

    /// Read a NUL-terminated string and copy it into `arena`.
    pub fn str_in<'a>(&self, arena: &'a Bump) -> Result<&'a str, Error> {
        Ok(arena.alloc_str(attr_str(self.data)?))
    }

    /// Iterate the attributes nested in this one.
    pub fn nested(&self) -> Attrs<'d> {
        attrs(self.data)
    }
}

/// Iterate the attribute chain in `data`, which starts at the first
/// attribute (after any per-message header).
pub fn attrs(data: &[u8]) -> Attrs<'_> {
    Attrs { data, offset: 0 }
}

/// Iterator returned by [`attrs`]. A malformed header yields one
/// [`Error::TruncatedMessage`] and ends the iteration; fewer than 4
/// trailing bytes are ignored.
pub struct Attrs<'d> {
    data: &'d [u8],
    offset: usize,
}

impl<'d> Iterator for Attrs<'d> {
    type Item = Result<Attr<'d>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.data.get(self.offset..)?;
        if rest.len() < NL_ATTR_HEADER_SIZE {
            return None;
        }
        let hdr = match NlAttrHeader::read_from(rest) {
            Ok(h) => h,
            Err(e) => return self.fail(e),
        };
        let len = hdr.len as usize;
        if len < NL_ATTR_HEADER_SIZE || len > rest.len() {
            return self.fail(Error::TruncatedMessage);
        }
        self.offset += nl_align(len);
        Some(Ok(Attr {
            ty: hdr.r#type & NLA_TYPE_MASK,
            data: &rest[NL_ATTR_HEADER_SIZE..len],
        }))
    }
}

impl Attrs<'_> {
    /// Yield `e` once, then stop.
    fn fail(&mut self, e: Error) -> Option<Result<Attr<'static>, Error>> {
        self.offset = self.data.len();
        Some(Err(e))
    }
}
