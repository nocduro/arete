use std::fmt;

#[derive(Debug)]
pub enum ParseError {
    Io(std::io::Error),
    MissingIfName,
    MissingIndex,
    MissingMtu,
    MissingOperState,
    InvalidUtf8,
    UnexpectedMessageType(u16),
    TruncatedMessage,
    NetlinkError(i32),
    MissingFamilyId,
    /// An address attribute used a family other than AF_INET/AF_INET6.
    UnsupportedFamily(u8),
    /// A required attribute was missing from a netlink response.
    MissingAttribute(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::MissingIfName => write!(f, "missing IFLA_IFNAME"),
            Self::MissingIndex => write!(f, "missing interface index"),
            Self::MissingMtu => write!(f, "missing IFLA_MTU"),
            Self::MissingOperState => write!(f, "missing IFLA_OPERSTATE"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in attribute"),
            Self::UnexpectedMessageType(t) => write!(f, "unexpected message type {t}"),
            Self::TruncatedMessage => write!(f, "truncated netlink message"),
            Self::NetlinkError(code) => write!(f, "netlink error {code}"),
            Self::MissingFamilyId => write!(f, "missing generic netlink family ID"),
            Self::UnsupportedFamily(family) => {
                write!(f, "unsupported address family {family}")
            }
            Self::MissingAttribute(name) => write!(f, "missing required attribute: {name}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl From<std::io::Error> for ParseError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug)]
pub enum TransportError {
    Io(std::io::Error),
    Parse(ParseError),
    SocketCreate(std::io::Error),
    SocketBind(std::io::Error),
    RecvOverflow,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Parse(e) => write!(f, "parse error: {e}"),
            Self::SocketCreate(e) => write!(f, "socket creation failed: {e}"),
            Self::SocketBind(e) => write!(f, "socket bind failed: {e}"),
            Self::RecvOverflow => write!(f, "receive buffer overflow"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ParseError> for TransportError {
    fn from(e: ParseError) -> Self {
        Self::Parse(e)
    }
}
