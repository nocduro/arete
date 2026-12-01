# Arete - network switch operating system

Arete is a basic ONIE operating system Mellanox switches.

Based on [Alpine](https://alpinelinux.org) for the operating system, and a rust based daemon for web management and config management.

## Installation

## Usage

After installation the switch runs the `areted` web UI on the management
interface (HTTPS on 443, HTTP redirects). Default logins:

* Web UI: `admin` / `arete` — change with `cd /mnt/config/areted && areted-gen-users admin <new-password>`
* SSH/serial: `root` / `arete` — change with `passwd`

## Project structure

* `areted` daemon for managing configuration, and running the webserver written in rust
* onie - building the base operating system
* packages - alpine packaging for `areted`, other packages, and custom kernel with mellanox drivers added

## Building

Build on an Alpine machine. One-time setup:

```sh
apk add alpine-sdk openssl

# Generate package signing keys (only needed once):
abuild-keygen -a -i
```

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
