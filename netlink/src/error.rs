//! The crate's one error type.

use std::fmt;

/// Every way a netlink call can fail: the kernel refused it, the reply was
/// malformed, the request was rejected before sending, or the socket failed.
#[derive(Debug)]
pub enum Error {
    /// The kernel refused the request. `errno` is positive, as in
    /// [`crate::sys`] (`ENODEV`, `EINVAL`, ...); `message` is the
    /// kernel's extended-ACK reason when it gave one (e.g. "Port cannot
    /// be split").
    Kernel {
        errno: i32,
        message: Option<Box<str>>,
    },
    /// A reply ended inside a header or attribute.
    TruncatedMessage,
    /// A string attribute was not valid UTF-8.
    InvalidUtf8,
    /// An address attribute used a family other than AF_INET/AF_INET6.
    UnsupportedFamily(u8),
    /// A required attribute was missing from a reply.
    MissingAttribute(&'static str),
    /// A request carried a value this crate will not encode (e.g.
    /// `FecMode::Unknown`, which has no kernel bitset name, or an
    /// interface name longer than 15 bytes). Nothing was sent.
    InvalidRequest(&'static str),
    /// A send or receive failed.
    Io(std::io::Error),
    SocketCreate(std::io::Error),
    SocketBind(std::io::Error),
    SocketOption(std::io::Error),
    /// A reply did not fit the receive buffer's maximum size.
    RecvOverflow,
}

impl Error {
    /// The kernel's errno, if the kernel refused the request.
    pub fn errno(&self) -> Option<i32> {
        match self {
            Self::Kernel { errno, .. } => Some(*errno),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // e.g. "kernel refused: Operation not permitted (os error 1)".
            Self::Kernel { errno, message } => {
                let reason = std::io::Error::from_raw_os_error(*errno);
                write!(f, "kernel refused: {reason}")?;
                match message {
                    Some(message) => write!(f, ": {message}"),
                    None => Ok(()),
                }
            }
            Self::TruncatedMessage => write!(f, "truncated netlink message"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in attribute"),
            Self::UnsupportedFamily(family) => {
                write!(f, "unsupported address family {family}")
            }
            Self::MissingAttribute(name) => write!(f, "missing required attribute: {name}"),
            Self::InvalidRequest(what) => write!(f, "invalid request: {what}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::SocketCreate(e) => write!(f, "socket creation failed: {e}"),
            Self::SocketBind(e) => write!(f, "socket bind failed: {e}"),
            Self::SocketOption(e) => write!(f, "setsockopt failed: {e}"),
            Self::RecvOverflow => write!(f, "receive buffer overflow"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) | Self::SocketCreate(e) | Self::SocketBind(e) | Self::SocketOption(e) => {
                Some(e)
            }
            _ => None,
        }
    }
}
