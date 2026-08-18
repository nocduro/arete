// Raw syscall wrappers and kernel ABI constants.
// No libc crate — these are stable kernel ABI, and Rust links libc on Linux anyway.

pub const AF_NETLINK: i32 = 16;
pub const AF_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const AF_BRIDGE: u8 = 7;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_CLOEXEC: i32 = 0o2000000;

pub const NETLINK_ROUTE: i32 = 0;
pub const NETLINK_GENERIC: i32 = 16;

pub const SOL_NETLINK: i32 = 270;

/// Socket option asking the kernel to attach its reason (extended ACK
/// TLVs) to NLMSG_ERROR and NLMSG_DONE replies (kernel 4.12+).
pub const NETLINK_EXT_ACK: i32 = 11;

/// Socket option enabling strict input checking on dump requests
/// (kernel 4.20+). Without it the kernel silently ignores the
/// filter fields in dump request headers — e.g. `ifa_index` in an
/// RTM_GETADDR dump — and returns unfiltered results.
pub const NETLINK_GET_STRICT_CHK: i32 = 12;

/// Initial recv buffer size — 256 KiB. The receive loop uses `recvmsg()` with
/// `MSG_PEEK | MSG_TRUNC` to learn the next datagram size and grows up to
/// `MAX_RECV_BUF_SIZE` when needed.
pub const RECV_BUF_SIZE: usize = 256 * 1024;

/// Maximum recv buffer size — 16 MiB. If a multipart response exceeds this,
/// something is wrong (or the kernel is sending an unreasonable dump).
/// Prevents unbounded memory growth from a buggy `is_complete` or malformed data.
pub const MAX_RECV_BUF_SIZE: usize = 16 * 1024 * 1024;

pub const MSG_PEEK: i32 = 0x2;
pub const MSG_TRUNC: i32 = 0x20;

// errno values, as `ParseError::NetlinkError { errno }` reports them.
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EINTR: i32 = 4;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const EOPNOTSUPP: i32 = 95;
pub const ENETDOWN: i32 = 100;

#[repr(C)]
pub struct SockaddrNl {
    pub family: u16,
    pub pad: u16,
    pub pid: u32,
    pub groups: u32,
}

impl SockaddrNl {
    pub fn new(pid: u32) -> Self {
        Self {
            family: AF_NETLINK as u16,
            pad: 0,
            pid,
            groups: 0,
        }
    }
}

#[repr(C)]
pub struct Iovec {
    pub iov_base: *mut u8,
    pub iov_len: usize,
}

/// `struct msghdr` as the kernel's `user_msghdr` sees it (8-byte `size_t`
/// iovlen/controllen). Matches glibc exactly. On little-endian musl — which
/// uses 4-byte `int` iovlen + 4-byte pad — this still works because musl
/// zeroes the pad before the syscall and the low bytes of our `usize` land
/// where musl expects the int. Little-endian only.
#[repr(C)]
pub struct Msghdr {
    pub msg_name: *mut SockaddrNl,
    pub msg_namelen: u32,
    pub msg_iov: *mut Iovec,
    pub msg_iovlen: usize,
    pub msg_control: *mut u8,
    pub msg_controllen: usize,
    pub msg_flags: i32,
}

unsafe extern "C" {
    pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    pub fn bind(sockfd: i32, addr: *const SockaddrNl, addrlen: u32) -> i32;
    pub fn getsockname(sockfd: i32, addr: *mut SockaddrNl, addrlen: *mut u32) -> i32;
    pub fn setsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *const i32,
        optlen: u32,
    ) -> i32;
    pub fn send(sockfd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    pub fn recvmsg(sockfd: i32, msg: *mut Msghdr, flags: i32) -> isize;
    pub fn close(fd: i32) -> i32;
    pub fn getpid() -> i32;
}

/// Returns the last OS error as an io::Error.
pub fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}
