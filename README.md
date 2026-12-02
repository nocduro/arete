# Arete - network switch operating system

Arete is a basic ONIE operating system Mellanox switches.

Based on [Alpine](https://alpinelinux.org) for the operating system, and a rust based daemon for web management and config management.

## Installation

- Supported hardware: Mellanox SN2410 (Spectrum 1)
- Install from ONIE: installer on a USB drive named `onie-installer-x86_64`, or ONIE discovery
- Optional `arete-config.txt` on the USB drive: hostname, root password, ssh keys, management interface and addresses
- Disk layout: ARETE-BOOT, slots A and B, ARETE-CONFIG (2 GiB); ONIE kept
- Reinstall from a running switch: `arete-reinstall`

## Usage

- Web UI: `areted` on the management interface, HTTPS on 443, HTTP redirects
- Default logins: web `admin` / `arete`, ssh/serial `root` / `arete`
- Changing credentials: in config.json (the root filesystem is read-only; `passwd` and `authorized_keys` do not survive a reboot)
- What lives on `/mnt/config`, and what is lost on reboot
- Upgrade: `arete-upgrade <file.bin>`, reboot, `arete-upgrade --confirm`
- Unconfirmed upgrade: back to the old slot after 10 minutes, or on a watchdog reset
- `arete-upgrade --status | --rollback | --cancel`

## Project structure

- `areted/` daemon for configuration and the web UI, written in Rust
- `netlink/` netlink crate used by areted
- `packages/` APKBUILDs: areted, firmware, custom kernel with Mellanox drivers
- `rootfs/` rootfs build script, setup script and overlay
- `onie/` ONIE installer (`install.sh`, `grub.cfg`)
- `verify/` QEMU test harness, run under real Mellanox ONIE
- `tools/` build stage runner, platform table generator

## Building

Build on an Alpine machine. One-time setup:

```sh
apk add alpine-sdk openssl

# Generate package signing keys (only needed once):
abuild-keygen -a -i
```

- Other packages needed: `just`, QEMU for `just verify`
- Release signing key: `just release-key`

The build is driven by the top-level justfile (`just` lists the recipes):

```sh
# (Optional) Build the packages. They land in out/v<release>/packages.
# Skip this to use the pre-built packages on https://apk.shadowinter.net
# (available over IPv6 only). See packages/linux-arete/README.md
# for kernel build details.
just kernel      # custom kernel package (~6 minutes)
just packages    # other arete packages

# Build the rootfs tarball and wrap it into an ONIE installer.
# rootfs needs root (invokes doas).
just installer
# produces out/arete-rootfs.tar.gz, then
# out/onie-installer-arete-x86_64-<build-id>.bin

# rename to a standard ONIE name so it is automatically installed
mv out/onie-installer-arete-x86_64-<build-id>.bin onie-installer-x86_64

# copy the installer to a USB drive and select ONIE Install in GRUB
```

All build outputs go in `out/`. `just installer` skips each stage whose inputs are unchanged (a sha256 of the input files, kept in `out/v<release>/stamps/`); delete `out/arete-rootfs.tar.gz` to force a rootfs rebuild (e.g. to pick up new upstream Alpine packages).

## Testing

- `just check`: abuild verify, shell syntax, Python syntax, `cargo test`
- `just verify`: install and boot in QEMU under Mellanox ONIE, upgrade and rollback scenarios (~4 min)

## Releasing

- See [RELEASING.md](RELEASING.md)
