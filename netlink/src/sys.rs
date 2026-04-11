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

/// Initial recv buffer size — 128 KiB. A link dump on a 200+ interface
/// switch runs 100-200 KiB, so this avoids reallocation in the common case.
pub const RECV_BUF_SIZE: usize = 128 * 1024;

/// Maximum recv buffer size — 16 MiB. If a multipart response exceeds this,
/// something is wrong (or the kernel is sending an unreasonable dump).
/// Prevents unbounded memory growth from a buggy `is_complete` or malformed data.
pub const MAX_RECV_BUF_SIZE: usize = 16 * 1024 * 1024;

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

unsafe extern "C" {
    pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    pub fn bind(sockfd: i32, addr: *const SockaddrNl, addrlen: u32) -> i32;
    pub fn getsockname(sockfd: i32, addr: *mut SockaddrNl, addrlen: *mut u32) -> i32;
    pub fn send(sockfd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    pub fn recv(sockfd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    pub fn close(fd: i32) -> i32;
    pub fn getpid() -> i32;
}

/// Returns the last OS error as an io::Error.
pub fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}
