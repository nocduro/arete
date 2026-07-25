// Synchronous netlink socket: owns fd, send_buf, recv_buf.
// Sends requests and receives multipart responses via raw syscalls.
//
// The socket syscalls are the only remaining unsafe code in this crate.
// There is no safe Rust API for AF_NETLINK sockets — std::net and
// std::os::unix::net only cover AF_INET and AF_UNIX. The unsafe blocks
// here are thin wrappers around well-defined POSIX syscalls with stable
// kernel ABI guarantees.

use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::error::TransportError;
use crate::protocol::netlink::{NLM_F_MULTI, NLMSG_DONE, NLMSG_HEADER_SIZE, NlMsgHeader, nl_align};
use crate::sys::*;

pub struct NetlinkSocket {
    fd: OwnedFd,
    pub send_buf: Vec<u8>,
    recv_buf: Vec<u8>,
    /// Upper bound on how large `recv_buf` may grow while accumulating a single
    /// multipart response. Defaults to [`MAX_RECV_BUF_SIZE`]; raise it with
    /// [`set_max_recv_buf`](NetlinkSocket::set_max_recv_buf) for very large
    /// dumps (e.g. a full BGP route table).
    max_recv_buf: usize,
    seq: u32,
    /// Kernel-assigned port id for this socket (from `getsockname`). Unicast
    /// replies carry it in `nlmsg_pid`; used to reject foreign datagrams.
    portid: u32,
    /// Sequence number of the outstanding request. Datagrams with any other
    /// seq are stale (e.g. the tail of a dump abandoned after an error) and
    /// are discarded rather than parsed as the current response.
    pending_seq: u32,
}

impl NetlinkSocket {
    /// Create a new netlink socket for the given protocol
    /// (NETLINK_ROUTE or NETLINK_GENERIC).
    pub fn new(protocol: i32) -> Result<Self, TransportError> {
        // SAFETY: socket() is a POSIX syscall. AF_NETLINK + SOCK_RAW creates a
        // netlink datagram socket. Returns a valid fd on success, -1 on error.
        let raw_fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol) };
        if raw_fd < 0 {
            return Err(TransportError::SocketCreate(last_os_error()));
        }

        // SAFETY: We just checked raw_fd >= 0, so it's a valid open fd.
        // OwnedFd takes ownership and will close() it on drop, even if
        // we return early with an error below.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut addr = SockaddrNl::new(0); // pid=0 lets kernel assign

        // SAFETY: bind() with a correctly-initialized SockaddrNl struct.
        // addrlen matches the struct size. fd is a valid netlink socket.
        let ret = unsafe {
            bind(
                fd.as_raw_fd(),
                &raw const addr,
                size_of::<SockaddrNl>() as u32,
            )
        };
        if ret < 0 {
            // fd is dropped here automatically by OwnedFd
            return Err(TransportError::SocketBind(last_os_error()));
        }

        // Strict checking (kernel 4.20+) makes the kernel honor and
        // validate the filter fields in dump request headers. Without
        // it, by-index dumps (RTM_GETADDR with ifa_index, RTM_GETNEIGH
        // with NDA_IFINDEX) silently return unfiltered results, which
        // callers would misread as the interface's own data. Fail hard
        // rather than degrade to that. Route sockets only: genetlink
        // does its own validation.
        if protocol == NETLINK_ROUTE {
            let one: i32 = 1;
            // SAFETY: setsockopt() on a valid netlink fd with a
            // correctly-sized i32 option value.
            let ret = unsafe {
                setsockopt(
                    fd.as_raw_fd(),
                    SOL_NETLINK,
                    NETLINK_GET_STRICT_CHK,
                    &raw const one,
                    size_of::<i32>() as u32,
                )
            };
            if ret < 0 {
                return Err(TransportError::SocketCreate(last_os_error()));
            }
        }

        // SAFETY: getsockname() reads the kernel-assigned port ID back into addr.
        // We provide a correctly-sized SockaddrNl buffer and its length.
        let mut addrlen = size_of::<SockaddrNl>() as u32;
        let ret = unsafe { getsockname(fd.as_raw_fd(), &raw mut addr, &raw mut addrlen) };
        if ret < 0 {
            return Err(TransportError::Io(last_os_error()));
        }

        Ok(Self {
            fd,
            send_buf: Vec::with_capacity(512),
            recv_buf: vec![0u8; RECV_BUF_SIZE],
            max_recv_buf: MAX_RECV_BUF_SIZE,
            seq: 1,
            portid: addr.pid,
            pending_seq: 0,
        })
    }

    /// Set the maximum size `recv_buf` may grow to while accumulating a single
    /// multipart response. A response that would exceed this fails with
    /// [`TransportError::RecvOverflow`].
    ///
    /// The default ([`MAX_RECV_BUF_SIZE`], 16 MiB) is ample for link, address,
    /// neighbour, and bridge-VLAN dumps. Raise it before dumping a very large
    /// table — e.g. a full-table BGP router's routes can run to tens of MiB.
    pub fn set_max_recv_buf(&mut self, bytes: usize) {
        self.max_recv_buf = bytes;
    }

    /// Get the next sequence number and increment. Also records it as the
    /// outstanding request's seq, which `receive` validates replies against.
    pub fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.pending_seq = s;
        s
    }

    /// Send the contents of `send_buf` to the kernel.
    pub fn send(&mut self) -> Result<(), TransportError> {
        let len = self.send_buf.len();
        loop {
            // SAFETY: send() on a valid netlink socket fd. send_buf is a valid
            // byte buffer and len is its exact length. flags=0 for blocking send.
            let sent = unsafe { send(self.fd.as_raw_fd(), self.send_buf.as_ptr(), len, 0) };
            if sent < 0 {
                let err = last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(TransportError::Io(err));
            }
            return Ok(());
        }
    }

    /// Receive a (possibly multipart) response from the kernel.
    /// Returns the slice of `recv_buf` containing all received data.
    ///
    /// Uses `recvmsg()` with `MSG_PEEK | MSG_TRUNC` to size each datagram
    /// before consuming it, growing `recv_buf` up to `MAX_RECV_BUF_SIZE`
    /// when a single skb from the kernel doesn't fit in the remaining
    /// space. This avoids the silent truncation that plain `recv()` hits
    /// on large dumps (e.g. adding thousands of bridge VLANs at once).
    pub fn receive(&mut self) -> Result<&[u8], TransportError> {
        let mut total = 0;

        loop {
            // Peek to learn the size of the next datagram without consuming it.
            let peeked = self.recvmsg_into(total, MSG_PEEK | MSG_TRUNC)?;
            if peeked == 0 {
                break;
            }

            // Grow if the datagram wouldn't fit in remaining capacity.
            let needed = total + peeked;
            if needed > self.recv_buf.len() {
                if needed > self.max_recv_buf {
                    return Err(TransportError::RecvOverflow);
                }
                let mut new_size = self.recv_buf.len();
                while new_size < needed {
                    new_size = (new_size * 2).min(self.max_recv_buf);
                }
                self.recv_buf.resize(new_size, 0);
            }

            // Real recv — buffer is now big enough to hold the whole datagram.
            let n = self.recvmsg_into(total, 0)?;
            if n == 0 {
                break;
            }

            // Discard datagrams that aren't replies to the outstanding
            // request — e.g. the tail of a dump abandoned after an earlier
            // error. Unicast replies always carry our portid and the
            // request's seq; anything else would otherwise be parsed as the
            // current response.
            if !self.matches_pending(&self.recv_buf[total..total + n]) {
                continue;
            }
            total += n;

            if self.is_complete(&self.recv_buf[total - n..total]) {
                break;
            }
        }

        Ok(&self.recv_buf[..total])
    }

    /// Call `recvmsg()` into `recv_buf` starting at `offset`, filling the
    /// rest of the buffer. With `MSG_PEEK | MSG_TRUNC` flags, the return
    /// value is the full datagram size (even if larger than the buffer)
    /// and the data is left on the socket queue.
    fn recvmsg_into(&mut self, offset: usize, flags: i32) -> Result<usize, TransportError> {
        let mut iov = Iovec {
            // SAFETY: offset <= recv_buf.len() is maintained by the caller
            // (callers only advance offset by the prior return value, which
            // is bounded by remaining capacity). The pointer is valid for
            // the buffer's full capacity; recv only writes into iov_len bytes.
            iov_base: unsafe { self.recv_buf.as_mut_ptr().add(offset) },
            iov_len: self.recv_buf.len() - offset,
        };
        let mut msg = Msghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &raw mut iov,
            msg_iovlen: 1,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        loop {
            // SAFETY: valid netlink fd, msg points at a correctly-initialized
            // Msghdr with a single Iovec covering writable space in recv_buf.
            let n = unsafe { recvmsg(self.fd.as_raw_fd(), &raw mut msg, flags) };
            if n < 0 {
                let err = last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(TransportError::Io(err));
            }
            return Ok(n as usize);
        }
    }

    /// Check whether a received datagram belongs to the outstanding request.
    /// A datagram too short to hold a header is not a valid reply either.
    fn matches_pending(&self, datagram: &[u8]) -> bool {
        match NlMsgHeader::read_from(datagram) {
            Ok(hdr) => hdr.seq == self.pending_seq && hdr.pid == self.portid,
            Err(_) => false,
        }
    }

    /// Check if the last chunk of received data contains NLMSG_DONE
    /// or a non-multipart message (meaning we're done receiving).
    fn is_complete(&self, chunk: &[u8]) -> bool {
        let mut offset = 0;
        let mut last_flags = 0u16;
        let mut last_type = 0u16;

        while offset + NLMSG_HEADER_SIZE <= chunk.len() {
            if let Ok(hdr) = NlMsgHeader::read_from(&chunk[offset..]) {
                last_type = hdr.r#type;
                last_flags = hdr.flags;
                let msg_len = nl_align(hdr.len as usize);
                if msg_len == 0 {
                    break;
                }
                offset += msg_len;
            } else {
                break;
            }
        }

        // Done if we see NLMSG_DONE, or the last message isn't multipart
        last_type == NLMSG_DONE || (last_flags & NLM_F_MULTI) == 0
    }

    /// Convenience: send a request and receive the response.
    pub fn execute(&mut self) -> Result<&[u8], TransportError> {
        self.send()?;
        self.receive()
    }
}
// No manual Drop needed — OwnedFd closes the fd automatically.
