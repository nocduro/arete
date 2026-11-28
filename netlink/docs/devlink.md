# Devlink and port splitting

Devlink is the kernel's device-level control interface for a NIC or
switch ASIC, spoken over generic netlink (family name `devlink`). This
crate uses it for one thing: splitting a physical port into several
lower-lane ports and joining them back.

## Three different numbers

A devlink port carries three identifiers that are easy to confuse:

| field            | meaning                                             | use it for              |
|------------------|-----------------------------------------------------|-------------------------|
| `port_index`     | opaque, driver-assigned devlink port id             | split / unsplit / get   |
| `port_number`    | front-panel number (`swp7` → 7)                     | display, split group    |
| `netdev_ifindex` | the netdev's ifindex, when the port has a netdev    | joining with link dumps |

Split/unsplit requests must address `handle + port_index`. The handle is
the device's bus name + device name (`pci` / `0000:03:00.0`); both come
back on every port in a dump, so a split needs nothing beyond the dump.

## What a split does

`split(port, count)` destroys the port's netdev and creates `count`
subports, each with its own netdev — mlxsw names them `swp7s0..swp7s3`.
Subports report `split_group = <parent port_number>` and
`split_subport = 0..count-1`; `DevlinkPort::is_split()` is true for
them. Unsplit takes any one subport's `port_index` and recreates the
original port.

Netdev ifindexes are not preserved across either operation. Re-dump
links and ports afterwards; don't reuse indexes captured before.

## What the kernel checks

Before asking the driver, the kernel rejects with `EINVAL`:

- a port whose `splittable` is false, and
- a `count` that is not a power of two in `2..=lanes`.

The driver may reject more (mlxsw: the neighbouring port whose lanes a
split would borrow is still in use). The reason arrives as an
extended-ACK message and lands in `Error::Kernel { message, .. }` —
"Port cannot be split", "Invalid split count", and so on.

## Kernel version notes

`lanes` and `splittable` were added in Linux 5.9. On older kernels both
parse as `None`; a split request still works, but the caller cannot
pre-validate.
