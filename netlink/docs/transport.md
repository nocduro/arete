# Transport: how a request/response actually flows

This is the part of the crate with the unsafe code, so it gets the most
explanation. The whole transport lives in one type (`NetlinkSocket` in
`src/transport/sync_socket.rs`); everything else in the crate is safe
byte-slicing and arena allocation on top of it.

## The mental model

A netlink socket is a datagram mailbox between your process and the kernel:

1. You **send** one request datagram (a small header + payload you built).
2. The kernel **replies** with one or more datagrams. Small answers are a
   single datagram; large dumps (all links, all routes) arrive as a stream
   of "multipart" datagrams ending in a `NLMSG_DONE` marker.
3. Replies are tagged so you can tell what they answer: a **sequence
   number** (echoed from your request) and a **port id** (the kernel's
   identifier for your socket).

The socket is synchronous and single-flight: one request outstanding at a
time, blocking reads. That's a deliberate simplification — management-plane
use is request/reply, not streaming.

## Socket setup

`NetlinkSocket::new(protocol)` does three syscalls:

- `socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol)` — protocol is
  `NETLINK_ROUTE` (links, addresses, routes, neighbours, bridge VLANs) or
  `NETLINK_GENERIC` (ethtool). The fd is wrapped in `OwnedFd` immediately,
  so it's closed automatically on drop or on any early-error return.
- `bind` with pid 0 — asking the kernel to assign us a port id.
- `getsockname` — reading back the port id the kernel chose. We keep it:
  it's half of the reply-validation check below.

## Sending

One round trip is `NetlinkSocket::request(&req, family_id)`: it
validates the request, clears the reusable `send_buf: Vec<u8>`, has the
request write itself there under a fresh sequence number
(`Request::write`), sends, and returns the reply bytes. `Netlink` picks
the socket and family id and hands those bytes to `Request::parse`. Netlink datagrams are all-or-nothing, so
there's no partial-write handling. The buffer is reused across requests
to avoid churn.

A signal landing mid-syscall (`EINTR`) is retried transparently, on both
send and receive — whether a signal aborts or restarts a blocking syscall
depends on how the signal's handler was installed, which is outside this
crate's control, so the retry loop is the only robust answer. It also
future-proofs the planned read-timeout option: a socket with `SO_RCVTIMEO`
is never auto-restarted after a signal.

## Receiving: the peek-then-read loop

The interesting problem: a reply datagram must be read in one `recvmsg`
call — if your buffer is too small, the kernel *truncates and discards* the
rest. You can't "read the remainder later." So `receive()` sizes before it
consumes:

1. `recvmsg` with `MSG_PEEK | MSG_TRUNC` — returns the *true size* of the
   next datagram without consuming it.
2. If it wouldn't fit in the remaining buffer space, grow the buffer
   (doubling, capped at `max_recv_buf`, default 16 MiB — exceeding the cap
   is a `RecvOverflow` error rather than unbounded memory growth).
3. `recvmsg` for real, appending after the data already accumulated.
4. Check the datagram's tags (next section); discard it if stale.
5. Stop when the datagram contains `NLMSG_DONE` or a non-multipart message
   (e.g. an ACK); otherwise loop for the next part.

The result is one contiguous byte slice containing the whole multipart
response, which the parsers walk without copying (strings and lists they
keep are copied into the caller's arena).

## Sequence and port-id validation

Every request gets a fresh sequence number, and the socket remembers the
one currently in flight. Each received datagram's header must carry that
sequence number *and* our kernel-assigned port id; anything else is
discarded, not parsed.

Why this matters: if a dump aborts partway after some datagrams have
already been consumed, the rest of that dump is still queued on the
socket. Without validation, the *next* request would read those leftovers
and parse them as its own response — the parsers skip unknown message
types, so you'd get silently wrong results (e.g. an empty link dump)
rather than an error. With validation, stale leftovers are dropped
automatically and the socket self-heals on the next request.

`RecvOverflow` is the other abort: the accumulated response plus the
next datagram would exceed `max_recv_buf`. That datagram is consumed
(truncated `recvmsg` without `MSG_PEEK` — the kernel discards the rest)
before the error is returned, so the next `receive()` is not stuck
peeking the same skb. Any later parts of the same dump are leftover
datagrams and self-heal as above. Recovery from overflow itself is
`set_max_recv_buf` + retry.

## Errors and their meaning

- `SocketCreate` / `SocketBind` / `SocketOption` / `Io` — syscall
  failures, carrying errno.
- `RecvOverflow` — a response (one datagram or an accumulated multipart
  dump) exceeded `max_recv_buf`. The datagram that tipped it over is
  consumed so the socket is not poisoned. Raise the cap with
  `set_max_recv_buf` for genuinely huge dumps.
- Kernel-reported failures arrive as `NLMSG_ERROR` messages (or, for a
  dump that fails part-way, in the `NLMSG_DONE` payload) with a negative
  errno; parsing surfaces them as `Error::Kernel { errno, message }`
  with `errno` positive, matching the constants in `sys` (`ENODEV`, ...).
  Every socket enables `NETLINK_EXT_ACK`, so when the kernel has a reason
  ("Port cannot be split", "Unknown attribute type") it rides along as an
  `NLMSGERR_ATTR_MSG` attribute and lands in `message`; a reply without
  one leaves it `None`. A code of 0 is an ACK (success on write
  operations — which is why every write request sets `NLM_F_ACK`; without
  it a successful write gets *no* reply at all and a blocking read would
  hang forever).

## Why the unsafe code exists

Rust's standard library has no API for `AF_NETLINK` sockets — `std::net`
covers TCP/UDP and `std::os::unix::net` covers Unix sockets, nothing else.
So the crate declares the syscalls it needs (`socket`, `bind`,
`setsockopt`, `getsockname`, `send`, `recvmsg`) as `extern "C"` in
`sys.rs` and calls them from `sync_socket.rs`; those call sites are the
only unsafe in the crate. Each is a thin wrapper around a stable
POSIX/Linux ABI with the invariants stated at the call site: fds are
valid because `OwnedFd` owns them, buffers are valid because the
pointer/length pairs come straight from live Rust slices.

The crate is little-endian-Linux-only by design (enforced with a
`compile_error!`): netlink is a native-endian kernel ABI, and the `msghdr`
struct layout the syscalls rely on is checked for exactly that target
family.

## Known limitations

- Blocking I/O, no read timeout. A kernel that never replies means a stuck
  thread (mitigated by always requesting ACKs on writes).
- The full multipart response is accumulated in memory before parsing.
  A streaming receive (parse each datagram, then discard it) would make
  peak memory one datagram regardless of dump size — see `todos.md`.
