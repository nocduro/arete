# Design: arenas, attribute iterators, and the crate's architecture

Why this crate exists and how it's shaped. The original pre-implementation
plan lives in `NETLINK_CRATE_DESIGN.md` at the crate root of the source
repository; this document
describes what was actually built, which diverges from that plan in a few
deliberate ways (noted at the end).

## The problem

The mainstream `rtnetlink` + `ethtool` crates allocate heavily while
parsing: every string, every unknown attribute, every nested list becomes
its own heap allocation — roughly 20–45 per interface for a link dump. On
a switch with hundreds of ports and a weak management CPU, refreshing the
interface table costs thousands of allocations, plus the overhead of the
rtnetlink connection/task architecture and a required tokio runtime.

This crate's answer: parse into a caller-provided **arena**, visit
attributes **in place** instead of collecting them, and keep the transport
a plain blocking socket. A full dump costs a handful of arena chunk
allocations regardless of interface count.

## The three layers

```
netlink      Sans-IO protocol modules; `netlink` is the framing they
rtnetlink    share. Requests are plain structs (`GetLink { target }`,
genetlink    `SplitPort { .. }`) that write themselves into a Vec and
ethtool      name their reply type via the `Request` trait; parsers read
devlink      response bytes out of a slice into arena-backed structs.
             No socket, no async — trivially testable against captured
             fixtures.

transport/   One type: a blocking AF_NETLINK socket owning its fd and
             its send/receive buffers. All unsafe blocks live here; the
             extern "C" syscall declarations are in sys.rs.
             (See transport.md.)

lib.rs       `Netlink`: one route socket, one generic socket, and the
             generic family ids resolved so far. `get(&arena, &req)`
             sends any request and returns its parsed reply;
             `apply(&req)` does the same for requests answered by an ACK.
```

The load-bearing property is that the protocol layer is sans-IO: every
parser takes `(&'a Bump, &[u8])` and every request writes into a
`&mut Vec<u8>` (`Request::write`, or `GenlCommand::attrs` for a
generic-netlink command, which gets `Request` from a blanket impl).
The test suite exercises the interesting logic — framing, nested
attributes, malformed input — with byte fixtures captured from real
machines, no netlink access or root required.

## The arena model

All parsed output borrows from a `bumpalo::Bump` the *caller* creates:

```rust
let arena = Bump::new();
let dump = nl.get(&arena, &DumpLinks)?;   // LinkDump<'_> borrows the arena
// ... use, serialize, render ...
// arena drops: everything freed in one shot
```

Consequences of that choice:

- **Allocation cost is near-zero and independent of dump size.** Strings
  (`&'a str`), lists (`bumpalo::collections::Vec`), and nested slices all
  bump-allocate; freeing is one operation when the arena drops.
- **Lifetimes enforce the usage pattern.** Results can't outlive the
  arena, which matches the intended shape: create an arena per request
  (e.g. per HTTP request), parse, serialize, drop. Long-lived
  caching of parsed results is deliberately not the design; copy out what
  you need to keep.
- **Serde works directly on arena data** behind the `serde` feature —
  `&'a str` and bumpalo collections serialize like their std counterparts,
  so a web handler can go dump → JSON without intermediate owned types.

## Attribute iteration

Netlink messages are a header followed by a list of TLV attributes,
possibly nested. Instead of parsing attributes into a `Vec<Attribute>`
and pattern-matching afterwards (the allocation source in the mainstream
crates), each parser is a plain function over a borrowing iterator:

- `attrs(data)` yields each TLV as an `Attr { ty, data }`, where `data`
  borrows the receive buffer. A malformed header yields one error and
  ends the iteration.
- The parser matches on `ty` into local variables, copies into the
  arena only the pieces it keeps (a name string, a VLAN list), and
  ignores everything else at zero cost. Required attributes start as
  `None` and are checked once the loop ends.
- Nested attributes (link info inside a link message, bitsets inside an
  ethtool reply) are `attr.nested()`, another iterator over the same
  bytes — nesting depth is code structure, not allocation.
- `collect_messages` and `parse_single` own the per-message framing for
  dumps and single-object GETs.

Because an `Attr` borrows the reply rather than the parser, attributes
that arrive in either order need no stash: when the link *kind* decides
how to parse the kind-specific data blob, the parser keeps the data
`Attr` and reads it after the loop.

## Parsing safety

The parse path contains **no unsafe code**. Wire structs are declared
`repr(C)` purely as documentation of the kernel layout; actual reading is
field-by-field `from_ne_bytes` with explicit bounds checks, and malformed
lengths surface as errors rather than UB. The only unsafe in the crate is
the AF_NETLINK syscall layer: the `unsafe` blocks in the transport, plus
`extern "C"` in `sys.rs` — no std API exists for AF_NETLINK. Errors are
plain enums — no `format!` on the hot path.

The crate is little-endian-Linux-only, enforced by a `compile_error!`:
netlink is a native-endian ABI and this crate speaks it directly.

## Lookups and merging

Dumps that get cross-referenced (links, ethtool link modes, bridge VLANs)
are sorted by interface index after parsing, and `by_index()` is a binary
search, so a caller merging the three joins on the index. Master
resolution (which bridge does this port belong to) is answered from the
same link dump with `LinkDump::master_of` — masters are interfaces too —
so a full merged view is three kernel round-trips total.
`examples/merge_by_index.rs` shows the join.

## Deliberate divergences from the original plan

- **No async transport.** The planned `AsyncNetlinkSocket` (tokio
  `AsyncFd` wrapper) was never needed: management-plane calls are
  request/reply and fast. If async integration is ever wanted, exposing
  the raw fd is the likely route, not a parallel transport.
- **Binary search instead of dense index tables.** The plan's
  O(1) `index_to_pos` array was implemented and then replaced: memory
  proportional to the largest ifindex is a bad trade against O(log n) on
  a few hundred entries.
- **No pointer-cast struct reading.** The plan (following nlrs) suggested
  `repr(C, packed)` + `MaybeUninit` casts; field-by-field reads turned out
  just as fast and keep the parser fully safe.
- **Merging by index, not by name.** Ethtool replies carry both; the
  index is what everything else keys on.
- **Scope grew where its first user needed it** — bridge VLAN read/write,
  ethtool FEC get/set, typestate builders for link create/modify — and
  stayed unbuilt where it didn't (VXLAN parsing, address/route/neighbour
  writes, async).
