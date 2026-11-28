# netlink_arena

<!-- STUB: facts for the final README. Rewrite freely. -->

Arena-allocated netlink client for Linux. Requests are plain structs;
replies parse into a caller-owned [`bumpalo`](https://docs.rs/bumpalo)
arena, so a dump costs a handful of heap allocations regardless of its
size.

<!-- TODO: motivation / who this is for -->

## Example

```rust,no_run
use netlink_arena::{Bump, Netlink};
use netlink_arena::rtnetlink::link::{DumpLinks, SetLink};

let mut netlink = Netlink::new()?;
let arena = Bump::new();

let links = netlink.get(&arena, &DumpLinks)?;
for link in links.iter() {
    println!("{} {}", link.index, link.name);
}
netlink.apply(&SetLink::new(links.as_slice()[0].index).up())?;
# Ok::<(), netlink_arena::error::Error>(())
```

`get` sends a request and returns its parsed reply; `apply` sends a
request the kernel answers with an ACK; `request` returns the raw reply
bytes. Generic-netlink family ids are resolved on first use and cached.

## What it supports

**rtnetlink**
- Links: dump, get by index or name; create bridge, vlan and dummy
  links; set admin state, MTU and master; set bridge VLAN filtering;
  delete. Parses stats64, link kind, and bridge / vlan kind data.
- Bridge VLANs: dump; add and delete on a port or on the bridge itself.
- Addresses and neighbours: dump, or dump one interface by index.
- Routes: dump.

**ethtool** (generic netlink)
- Link modes: dump, get; set forced speed or autoneg advertisement.
  Compact and verbose bitsets both parse.
- FEC: dump, get, set. <!-- known issue: mode names differ from current kernels; see "Status" -->

**devlink** (generic netlink)
- Devices: dump. Ports: dump, get, split, unsplit.

Anything else: implement `Request` (or `GenlCommand`) for your own
struct and use `attr::attrs` to parse; see `examples/custom_parser.rs`.

## Examples

- `interfaces.rs` — list interfaces with their state, MTU and MAC. Start here.
- `interfaces_short.rs` — the same without comments, as you'd write it.
- `link_by_name.rs` — one interface by name: state, MAC, kind, counters.
- `speeds.rs` — current, supported and advertised speeds from ethtool.
- `addresses.rs` — every interface with its IP addresses.
- `routes.rs` — the main routing table, like `ip route`.
- `neighbours.rs` — the ARP / NDP table, like `ip neigh`.
- `throughput.rs` — per-interface rx/tx rate from the byte counters.
- `merge_by_index.rs` — join links, link modes and bridge VLANs by index.
- `custom_parser.rs` — parse a reply into your own type.
- `capture.rs`, `capture_single.rs` — record kernel replies as test fixtures.
- `bridge_setup.rs` — create a VLAN-aware bridge, read it back, remove it.
  Needs `CAP_NET_ADMIN`; run it in a namespace with `unshare -rn`.

The others run without privileges: `cargo run --example interfaces`.

## Design

- The protocol layer is sans-IO: requests write into a `Vec<u8>`,
  parsers read a `&[u8]`, and both are tested against captured kernel
  replies with no socket or privileges.
- Parsing has no `unsafe`; the only `unsafe` is the `AF_NETLINK`
  syscall layer.
- Blocking, single-flight socket; no async runtime. Strict checking
  (`NETLINK_GET_STRICT_CHK`) and extended ACKs are enabled, so kernel
  refusals carry the kernel's reason (`Error::Kernel { errno, message }`).
- Caller input that can't be encoded (over-long or NUL-containing names,
  lists too long for one attribute) is rejected before sending.

More in [`docs/`](docs/README.md).

## Platform

Little-endian Linux only; other targets fail to compile.

<!-- TODO: minimum supported Rust version (edition 2024, so at least 1.85) -->

## Status

<!-- TODO: version / stability statement -->

Known gaps (from the crate's own audit):
- FEC GET/SET use mode names and a bitset form that don't match current
  kernels.
- A non-UTF-8 interface name fails the whole link dump.
- `NLM_F_DUMP_INTR` (dump interrupted by a concurrent change) isn't
  reported.

## Testing and benchmarks

```sh
cargo test                       # fixtures, live read-only kernel tests
cargo bench --bench parse        # criterion timings over captured replies
cargo bench --bench allocs       # heap allocations and arena bytes per case
```

Write tests run in a private network namespace by re-executing the test
binary under `unshare -rn`; without unprivileged user namespaces they
print why and pass.

## License

MIT OR Apache-2.0.
