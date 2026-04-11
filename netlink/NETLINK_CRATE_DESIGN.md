# Custom Netlink Crate — Design Document

## Purpose

This document captures the architecture and design decisions for a high-performance Rust netlink crate targeting ONIE network switch operating systems with weak CPUs and many interfaces (200+). It is intended to be loaded into Claude Code as context for implementation.

The crate replaces both the `rtnetlink` and `ethtool` crates from the rust-netlink project, which suffer from excessive heap allocations during response parsing.

## Problem Statement

The existing `rtnetlink` crate produces roughly 20–45 heap allocations **per interface** when parsing a link dump response. For 200 interfaces, that is 4,000–9,000 allocations per dump. The main sources are:

- Every attribute variant that holds `Vec<u8>`, `String`, or nested `Vec<T>` allocates on parse
- `DefaultNla` copies every unknown attribute's payload via `.to_vec()`
- `expand_buffer_if_small` calls `.to_vec()` unconditionally, even when the buffer is already the correct size
- `format!()` calls in error `.context()` allocate strings on the happy path
- `parse_string` allocates a `Vec<u8>` then converts to `String` (potentially two allocations)
- The rtnetlink `Connection`/`Handle` architecture adds channel and task overhead, and requires a tokio runtime

The `ethtool` crate has the same patterns — `Vec<String>` for link mode names, `Vec<EthtoolAttr>` per message, etc.

The `nlrs` crate (https://github.com/CleverCloud/nlrs) is much faster because it reads from a cursor over a pre-allocated buffer and does far fewer allocations, but it still collects attributes into `Vec` per message.

## Architecture Overview

```
┌─────────────────────────────────────────────┐
│                 protocol/                    │
│  Pure functions: build messages, parse       │
│  responses. No I/O, no async. Works on      │
│  &[u8] buffers and &Bump arenas.            │
│                                              │
│  ├── netlink/     (framing, headers, attrs)  │
│  ├── rtnetlink/   (link, addr, route, neigh) │
│  ├── ethtool/     (link_mode, features, etc) │
│  └── genetlink/   (family resolution)        │
├─────────────────────────────────────────────┤
│              sync transport                  │
│  NetlinkSocket: owns fd, send_buf, recv_buf  │
│  Calls libc::send/recv directly              │
├─────────────────────────────────────────────┤
│              async transport                  │
│  AsyncNetlinkSocket: wraps fd in AsyncFd     │
│  Same syscalls, just awaits readiness        │
├─────────────────────────────────────────────┤
│             high-level API                   │
│  SwitchManager: holds route + genetlink      │
│  sockets, ethtool family_id. Provides        │
│  dump_interfaces(), create_bridge(), etc.    │
│  Merges rtnetlink + ethtool data.            │
└─────────────────────────────────────────────┘
```

The critical insight: the protocol module contains ALL the logic. The sync and async transports are thin wrappers (~50 lines each) that only differ in how they wait for fd readiness. Parsing is always synchronous — it just reads from a byte buffer in memory.

## Core Design Decisions

### 1. Arena Allocation with bumpalo

All parsed output is allocated from a `bumpalo::Bump` arena. The arena is created per-request in the web server (salvo), used for the entire parse-serialize cycle, then dropped.

```rust
let arena = Bump::with_capacity(64 * 1024);
let dump = parse_link_dump(&arena, &recv_buf[..n])?;
let json = serde_json::to_string(&dump)?;
// arena drops here — one free() call
```

Start simple (allocate per request). A pool can be added later if profiling shows the single malloc matters.

Bumpalo dependency: `bumpalo = { version = "3", features = ["collections"] }`

Use `bumpalo::collections::Vec` and `bumpalo::collections::String` for arena-allocated collections. Use `&'a str` (allocated in the arena) instead of `String` for interface names and other kernel strings.

### 2. Visitor Pattern for Attribute Parsing

Instead of collecting attributes into `Vec<Attribute>`, each message type has a builder struct that implements an `AttributeVisitor` trait. The builder writes directly into its fields as each attribute is encountered.

```rust
pub trait AttributeVisitor {
    type Error;

    fn visit_attr(
        &mut self,
        reader: &mut impl Read,
        attr_type: u16,
        data_len: usize,
    ) -> Result<(), Self::Error>;
}

pub fn walk_attributes<V: AttributeVisitor>(
    reader: &mut impl Read,
    visitor: &mut V,
    mut remaining: usize,
) -> Result<(), V::Error> {
    while remaining > 0 {
        let attr = NlAttribute::read(reader)?;
        let aligned = nl_attr_align(attr.len as usize);
        let data_len = attr.len as usize - NL_ATTR_HEADER_SIZE;

        visitor.visit_attr(reader, attr.r#type, data_len)?;

        let padding = aligned - attr.len as usize;
        if padding > 0 {
            skip_n_bytes(reader, padding)?;
        }
        remaining -= aligned;
    }
    Ok(())
}
```

For nested attributes (e.g., IFLA_LINKINFO → IFLA_INFO_DATA), the outer visitor creates an inner visitor and calls `walk_attributes` recursively. Each nesting level is a struct on the stack.

### 3. Builder → Output Pattern

Each message type has two structs: a builder with `Option` fields that accumulates data during parsing, and a final output struct with concrete types. The `finish()` method on the builder validates that required fields are present and produces the output.

```rust
#[derive(Default)]
struct LinkInfoBuilder<'a> {
    name: Option<&'a str>,
    index: Option<u32>,
    mtu: Option<u32>,
    mac: Option<[u8; 6]>,
    master_index: Option<u32>,
    oper_state: Option<u8>,
    link_kind: Option<&'a str>,
    // ...
}

pub struct LinkInfo<'a> {
    pub name: &'a str,
    pub index: u32,
    pub mtu: u32,
    pub mac: [u8; 6],
    pub master_index: Option<u32>,  // legitimately optional
    pub oper_state: OperState,
    pub link_kind: Option<&'a str>, // only set for virtual interfaces
    // ...
}

impl<'a> LinkInfoBuilder<'a> {
    fn finish(self) -> Result<LinkInfo<'a>, ParseError> {
        Ok(LinkInfo {
            name: self.name.ok_or(ParseError::MissingIfName)?,
            index: self.index.ok_or(ParseError::MissingIndex)?,
            mtu: self.mtu.ok_or(ParseError::MissingMtu)?,
            mac: self.mac.ok_or(ParseError::MissingMac)?,
            master_index: self.master_index,
            oper_state: OperState::from(self.oper_state.ok_or(ParseError::MissingOperState)?),
            link_kind: self.link_kind,
        })
    }
}
```

### 4. Interface Name Handling

Linux interface names are capped at IFNAMSIZ (16 bytes). Use a fixed-size stack type instead of `String`:

```rust
#[derive(Debug, Clone, Copy)]
pub struct IfName {
    buf: [u8; 16],
    len: u8,
}
```

Or, when the arena is available, allocate the string into the arena and store a `&'a str`. The arena approach is simpler and avoids a custom type. Prefer `&'a str` from the arena.

### 5. Interface Index Lookup

After parsing a link dump, build an index array for O(1) lookup by interface index. This enables fast master resolution without a second kernel call.

```rust
pub struct LinkDump<'a> {
    pub interfaces: bumpalo::collections::Vec<'a, LinkInfo<'a>>,
    index_to_pos: &'a [u16], // arena-allocated, indexed by ifindex
}

impl<'a> LinkDump<'a> {
    pub fn by_index(&self, index: u32) -> Option<&LinkInfo<'a>> {
        let pos = *self.index_to_pos.get(index as usize)?;
        if pos == u16::MAX { return None; }
        self.interfaces.get(pos as usize)
    }

    pub fn master_of(&self, iface: &LinkInfo<'a>) -> Option<&LinkInfo<'a>> {
        self.by_index(iface.master_index?)
    }
}
```

Master information (name, kind) comes from the same dump response — every interface including masters is present in a link dump.

### 6. Two Sockets, Overlappable

rtnetlink uses `NETLINK_ROUTE` and ethtool uses `NETLINK_GENERIC`. These are different kernel subsystems requiring different sockets. A single dump cannot get both.

In the sync case, do them sequentially. In the async case, use `tokio::join!` to overlap both receives:

```rust
// Async: overlap both kernel round-trips
route_socket.send(link_msg_len).await?;
ethtool_socket.send(eth_msg_len).await?;

let (link_result, eth_result) = tokio::join!(
    route_socket.receive(),
    ethtool_socket.receive(),
);
```

The ethtool generic netlink family ID must be resolved once at startup via a `CTRL_CMD_GETFAMILY` request on the `NETLINK_GENERIC` socket with family name "ethtool".

### 7. Sync/Async Split

The protocol module is pure and sync. The transport modules differ only in I/O:

**Sync transport:**
```rust
pub struct NetlinkSocket {
    fd: OwnedFd,
    send_buf: Vec<u8>,
    recv_buf: Vec<u8>,
}
```
Uses raw syscalls (`socket()`, `bind()`, `send()`, `recv()`) via `unsafe extern "C"` blocks or inline `syscall`. Loop for multipart messages (check NLMSG_DONE).

**Async transport:**
```rust
pub struct AsyncNetlinkSocket {
    inner: AsyncFd<OwnedFd>,
    send_buf: Vec<u8>,
    recv_buf: Vec<u8>,
}
```
Wraps the fd in `tokio::io::unix::AsyncFd`, awaits `writable()`/`readable()`, then does the same raw `send()`/`recv()` syscalls inside `try_io()`.

Feature-gate the async module behind `features = ["tokio"]`.

## Netlink Protocols to Implement

### rtnetlink (NETLINK_ROUTE)

**Link operations (priority 1):**
- `RTM_GETLINK` dump — parse all interfaces with attributes
- `RTM_NEWLINK` — create virtual interfaces (bridge, vlan, vxlan)
- `RTM_DELLINK` — delete interfaces
- `RTM_SETLINK` — modify interface attributes (set master, bring up/down)

Key link attributes to parse:
- `IFLA_IFNAME`, `IFLA_MTU`, `IFLA_ADDRESS` (MAC), `IFLA_BROADCAST`
- `IFLA_OPERSTATE`, `IFLA_CARRIER`, `IFLA_MASTER`
- `IFLA_LINKINFO` (nested: `IFLA_INFO_KIND`, `IFLA_INFO_DATA`)
- `IFLA_STATS64` (parse into a flat struct, no Vec)
- Skip unknown attributes with `skip_n_bytes`

Link info data visitors for:
- Bridge: `IFLA_BR_FORWARD_DELAY`, `IFLA_BR_MAX_AGE`, `IFLA_BR_VLAN_FILTERING`, `IFLA_BR_VLAN_PROTOCOL`, etc.
- VLAN: `IFLA_VLAN_ID`, `IFLA_VLAN_PROTOCOL`, `IFLA_VLAN_FLAGS`
- VXLAN: `IFLA_VXLAN_ID`, `IFLA_VXLAN_GROUP`, `IFLA_VXLAN_LOCAL`, `IFLA_VXLAN_PORT`, `IFLA_VXLAN_LINK`

**Address operations (priority 2):**
- `RTM_GETADDR` dump — all IP addresses
- `RTM_NEWADDR` — add address
- `RTM_DELADDR` — remove address

**Route operations (priority 3):**
- `RTM_GETROUTE` dump
- `RTM_NEWROUTE` / `RTM_DELROUTE`

**Neighbour operations (priority 3):**
- `RTM_GETNEIGH` dump
- `RTM_NEWNEIGH` / `RTM_DELNEIGH`

### Generic Netlink (NETLINK_GENERIC)

**Family resolution:**
- `CTRL_CMD_GETFAMILY` with `CTRL_ATTR_FAMILY_NAME` = "ethtool"
- Parse response for `CTRL_ATTR_FAMILY_ID`

### Ethtool (via Generic Netlink)

**Link mode (priority 1):**
- `ETHTOOL_MSG_LINKMODES_GET` dump — speed, duplex, autoneg per interface
- Parse: `ETHTOOL_A_LINKMODES_HEADER` (nested, contains dev name), `ETHTOOL_A_LINKMODES_SPEED`, `ETHTOOL_A_LINKMODES_DUPLEX`, `ETHTOOL_A_LINKMODES_AUTONEG`, `ETHTOOL_A_LINKMODES_LANES`
- Skip `ETHTOOL_A_LINKMODES_OURS` and `ETHTOOL_A_LINKMODES_PEER` — these are `Vec<String>` of supported modes and are expensive to parse. Only parse if explicitly requested.

**Features, pause, ring, coalesce (priority 3):**
- Same pattern as link mode. Implement as needed.

## Merged Output

The high-level API produces a single struct combining rtnetlink and ethtool data:

```rust
pub struct FullInterface<'a> {
    // From rtnetlink
    pub name: &'a str,
    pub index: u32,
    pub mtu: u32,
    pub mac: [u8; 6],
    pub oper_state: OperState,
    pub master_index: Option<u32>,
    pub link_kind: Option<&'a str>,
    pub link_data: Option<LinkData>,

    // From ethtool
    pub speed: Option<u32>,
    pub duplex: Option<Duplex>,
    pub autoneg: Option<bool>,
    pub lanes: Option<u32>,
}
```

Merging is done by matching on interface name (ethtool responses include the device name in the header attributes). The merge function takes both parsed results and produces the combined output, all in the same arena.

## Crate Structure

```
src/
├── lib.rs                  # Public API, feature gates
├── sys.rs                  # Raw syscall wrappers, kernel constants (AF_NETLINK, SOCK_RAW, etc.)
├── protocol/
│   ├── mod.rs
│   ├── netlink.rs          # NlMsgHeader, NlAttribute, walk helpers
│   ├── rtnetlink/
│   │   ├── mod.rs
│   │   ├── link.rs         # Link dump/create/delete/modify
│   │   ├── addr.rs         # Address operations
│   │   ├── route.rs        # Route operations
│   │   └── neigh.rs        # Neighbour operations
│   ├── genetlink.rs        # Family resolution
│   └── ethtool/
│       ├── mod.rs
│       └── link_mode.rs    # Speed/duplex/autoneg
├── transport/
│   ├── mod.rs
│   ├── sync_socket.rs      # NetlinkSocket
│   └── async_socket.rs     # AsyncNetlinkSocket (feature = "tokio")
├── visitor.rs              # AttributeVisitor trait, walk_attributes
├── types.rs                # OperState, Duplex, LinkData, IfName, etc.
└── error.rs                # ParseError, TransportError
```

## Dependencies

```toml
[dependencies]
bumpalo = { version = "3", features = ["collections"] }
serde = { version = "1", features = ["derive"], optional = true }
tokio = { version = "1", features = ["net"], optional = true }

[dev-dependencies]
serde_json = "1"

[features]
default = []
tokio = ["dep:tokio"]
serde = ["dep:serde", "bumpalo/serde"]
```

No `libc` dependency. Netlink socket constants (`AF_NETLINK`, `SOCK_RAW`, `NETLINK_ROUTE`, `NETLINK_GENERIC`, etc.) are stable kernel ABI — define them as constants in a `sys` module. Use `std::os::unix::io::{RawFd, OwnedFd, AsRawFd}` for fd management and raw `syscall` via `std::arch::asm!` or `unsafe extern "C"` blocks for `socket()`, `bind()`, `send()`, `recv()`. This avoids pulling in libc's 50K+ lines for a handful of constants and three syscalls.

Keep the dependency count minimal. No `smallvec` — use plain `Vec` from bumpalo or fixed-size arrays. No `compact_str` — use `&'a str` from the arena. The arena makes these optimizations unnecessary.

## Key Implementation Notes

### Reading Structs from Bytes

Follow nlrs's pattern — use `#[repr(C, packed)]` structs and read them directly via pointer cast:

```rust
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct NlMsgHeader {
    pub len: u32,
    pub r#type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

pub fn read_struct<T: Sized>(reader: &mut impl Read) -> Result<T, io::Error> {
    let mut data = MaybeUninit::<T>::uninit();
    let slice = unsafe {
        core::slice::from_raw_parts_mut(data.as_mut_ptr().cast::<u8>(), size_of::<T>())
    };
    reader.read_exact(slice)?;
    Ok(unsafe { data.assume_init() })
}
```

### Multipart Message Handling

Netlink dump responses are multipart. The receive loop must continue reading until it sees `NLMSG_DONE` or a message without `NLM_F_MULTI`. Check the last message header in each `recv()` chunk.

### Allocating Strings into the Arena

When parsing a string attribute (e.g., interface name):

```rust
fn read_string_into_arena<'a>(
    arena: &'a Bump,
    reader: &mut impl Read,
    len: usize,
) -> Result<&'a str, ParseError> {
    let buf = arena.alloc_slice_fill_default(len);
    reader.read_exact(buf)?;
    // Strip null terminator
    let s = if buf.last() == Some(&0) { &buf[..len - 1] } else { buf };
    core::str::from_utf8(s).map_err(|_| ParseError::InvalidUtf8)
}
```

This produces a `&'a str` tied to the arena lifetime with zero heap allocation.

### Error Handling

Use simple enums, not `format!()` strings. Errors on the hot path must not allocate:

```rust
#[derive(Debug)]
pub enum ParseError {
    Io(io::Error),
    MissingIfName,
    MissingIndex,
    MissingMtu,
    MissingMac,
    MissingOperState,
    InvalidUtf8,
    UnexpectedMessageType(u16),
    TruncatedMessage,
    NetlinkError(i32),
}
```

### Serde Support

Behind a `serde` feature gate. The `serde` feature enables `bumpalo/serde`, which adds `Serialize`/`Deserialize` impls on `bumpalo::collections::Vec` and `bumpalo::collections::String` directly. No wrapper types or `.as_slice()` conversion needed.

Implement `Serialize` on output types with `#[cfg_attr(feature = "serde", derive(serde::Serialize))]` so they can be serialized directly from arena-allocated data in the salvo handler. Since `&'a str`, all numeric types, and bumpalo collections (with the feature) all implement `Serialize`, a simple derive should work on all output structs.

## Reference Material

The nlrs source code at https://github.com/CleverCloud/nlrs is the best reference for:
- Sans-IO builder pattern for constructing requests
- Netlink message framing and multipart handling
- Generic netlink family resolution
- The `repr(C, packed)` struct reading approach

The rtnetlink/netlink-packet-route source is useful for:
- Complete list of attribute constants and their types
- Nested attribute structure for link_info, af_spec, etc.
- Edge cases in parsing (expand_buffer_if_small shows where kernels vary)

The ethtool crate source is useful for:
- Ethtool generic netlink command constants
- Bitset parsing for link mode names (if needed later)

## Implementation Order

1. `protocol/netlink.rs` — headers, attributes, `walk_attributes`, `read_struct`
2. `visitor.rs` — `AttributeVisitor` trait
3. `transport/sync_socket.rs` — basic socket, send, multipart receive
4. `protocol/rtnetlink/link.rs` — link dump parsing with visitor
5. `protocol/genetlink.rs` — family resolution
6. `protocol/ethtool/link_mode.rs` — ethtool link mode dump
7. `types.rs` + `error.rs` — shared types
8. High-level merge API
9. `transport/async_socket.rs` — async transport
10. Remaining rtnetlink operations (addr, route, neigh)
11. Link creation operations (bridge, vlan, vxlan)
