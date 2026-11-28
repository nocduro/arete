use std::fmt;

#[derive(Debug)]
pub enum ParseError {
    Io(std::io::Error),
    InvalidUtf8,
    UnexpectedMessageType(u16),
    TruncatedMessage,
    /// The kernel refused the request. `errno` is positive, as in
    /// [`crate::sys`] (`ENODEV`, `EINVAL`, ...); `message` is the
    /// kernel's extended-ACK reason when it gave one (e.g. "Port cannot
    /// be split").
    NetlinkError {
        errno: i32,
        message: Option<Box<str>>,
    },
    /// An address attribute used a family other than AF_INET/AF_INET6.
    UnsupportedFamily(u8),
    /// A required attribute was missing from a netlink response.
    MissingAttribute(&'static str),
    /// A request carried a value this crate will not encode (e.g.
    /// `FecMode::Unknown`, which has no kernel bitset name, or an
    /// interface name longer than 15 bytes).
    UnsupportedValue(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in attribute"),
            Self::UnexpectedMessageType(t) => write!(f, "unexpected message type {t}"),
            Self::TruncatedMessage => write!(f, "truncated netlink message"),
            Self::NetlinkError {
                errno,
                message: Some(message),
            } => write!(f, "netlink error {errno}: {message}"),
            Self::NetlinkError {
                errno,
                message: None,
            } => write!(f, "netlink error {errno}"),
            Self::UnsupportedFamily(family) => {
                write!(f, "unsupported address family {family}")
            }
            Self::MissingAttribute(name) => write!(f, "missing required attribute: {name}"),
            Self::UnsupportedValue(name) => write!(f, "unsupported value: {name}"),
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
    SocketOption(std::io::Error),
    RecvOverflow,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Parse(e) => write!(f, "parse error: {e}"),
            Self::SocketCreate(e) => write!(f, "socket creation failed: {e}"),
            Self::SocketBind(e) => write!(f, "socket bind failed: {e}"),
            Self::SocketOption(e) => write!(f, "setsockopt failed: {e}"),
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
