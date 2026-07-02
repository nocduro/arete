// Visitor pattern for zero-allocation attribute parsing.
// Instead of collecting attributes into Vec, each message type
// provides a builder that receives attributes one at a time.

use crate::error::ParseError;
use crate::protocol::netlink::{NL_ATTR_HEADER_SIZE, NLA_TYPE_MASK, NlAttrHeader, nl_align};

/// Trait for types that process netlink attributes one at a time.
/// The visitor receives the attribute type and a slice of exactly
/// the attribute data (no header, no padding).
pub trait AttributeVisitor {
    fn visit_attr(&mut self, attr_type: u16, data: &[u8]) -> Result<(), ParseError>;
}

/// Walk all attributes in a byte slice, calling the visitor for each one.
/// The data slice should start at the first attribute (after any per-message header).
pub fn walk_attributes<V: AttributeVisitor>(
    data: &[u8],
    visitor: &mut V,
) -> Result<(), ParseError> {
    let mut offset = 0;

    while offset + NL_ATTR_HEADER_SIZE <= data.len() {
        let hdr = NlAttrHeader::read_from(&data[offset..])?;
        let nla_len = hdr.len as usize;

        if nla_len < NL_ATTR_HEADER_SIZE {
            return Err(ParseError::TruncatedMessage);
        }

        let data_len = nla_len - NL_ATTR_HEADER_SIZE;
        let data_start = offset + NL_ATTR_HEADER_SIZE;
        let data_end = data_start + data_len;

        if data_end > data.len() {
            return Err(ParseError::TruncatedMessage);
        }

        // Strip the NLA_F_NESTED / NLA_F_NET_BYTEORDER flag bits so visitors
        // see the raw type number
        let attr_type = hdr.r#type & NLA_TYPE_MASK;
        visitor.visit_attr(attr_type, &data[data_start..data_end])?;

        offset += nl_align(nla_len);
    }

    Ok(())
}
