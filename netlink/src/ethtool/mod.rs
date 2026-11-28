/// Generic netlink family name to resolve for ethtool requests.
pub const ETHTOOL_GENL_NAME: &str = "ethtool";

pub(crate) mod bitset;
pub mod fec;
pub mod link_mode;
