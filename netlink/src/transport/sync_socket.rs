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
    seq: u32,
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

        // SAFETY: getsockname() reads the kernel-assigned port ID back into addr.
        // We provide a correctly-sized SockaddrNl buffer and its length.
        let mut addrlen = size_of::<SockaddrNl>() as u32;
        unsafe {
            getsockname(fd.as_raw_fd(), &raw mut addr, &raw mut addrlen);
        }

        Ok(Self {
            fd,
            send_buf: Vec::with_capacity(512),
            recv_buf: vec![0u8; RECV_BUF_SIZE],
            seq: 1,
        })
    }

    /// Get the next sequence number and increment.
    pub fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    /// Send the contents of `send_buf` to the kernel.
    pub fn send(&mut self) -> Result<(), TransportError> {
        let len = self.send_buf.len();
        // SAFETY: send() on a valid netlink socket fd. send_buf is a valid
        // byte buffer and len is its exact length. flags=0 for blocking send.
        let sent = unsafe { send(self.fd.as_raw_fd(), self.send_buf.as_ptr(), len, 0) };
        if sent < 0 {
            return Err(TransportError::Io(last_os_error()));
        }
        Ok(())
    }

    /// Receive a (possibly multipart) response from the kernel.
    /// Returns the slice of `recv_buf` containing all received data.
    pub fn receive(&mut self) -> Result<&[u8], TransportError> {
        let mut total = 0;

        loop {
            if total >= self.recv_buf.len() {
                return Err(TransportError::RecvOverflow);
            }

            // SAFETY: recv() on a valid netlink socket fd. We pass a pointer
            // into recv_buf at offset `total` with the remaining capacity.
            // The buffer is pre-allocated and total < recv_buf.len().
            let n = unsafe {
                recv(
                    self.fd.as_raw_fd(),
                    self.recv_buf.as_mut_ptr().add(total),
                    self.recv_buf.len() - total,
                    0,
                )
            };
            if n < 0 {
                return Err(TransportError::Io(last_os_error()));
            }
            if n == 0 {
                break;
            }

            let n = n as usize;
            total += n;

            // Check if we've received a NLMSG_DONE or a non-multipart message
            if self.is_complete(&self.recv_buf[total - n..total]) {
                break;
            }

            // Grow buffer if needed for next recv, up to the hard cap
            if total >= self.recv_buf.len() {
                let new_size = self.recv_buf.len() * 2;
                if new_size > MAX_RECV_BUF_SIZE {
                    return Err(TransportError::RecvOverflow);
                }
                self.recv_buf.resize(new_size, 0);
            }
        }

        Ok(&self.recv_buf[..total])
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
