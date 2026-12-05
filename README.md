# Arete - network switch operating system

Arete is a basic [ONIE](https://opencomputeproject.github.io/onie/) operating system for Mellanox/Nvidia switches, configured with a web UI.

Based on [Alpine](https://alpinelinux.org) for the operating system, and a rust based daemon for web management and config management.

Project goal: a small OS that can run on used hardware for home lab or small deployments.

Installs in 90s, boots in ~27s on a Mellanox SN2410.

Current status:

- ONIE installation works, with optional config file on the USB drive
- OS work is mostly done, the switch boots with A/B read only partitions for atomic upgrades and a config partition
- Rust based plan/apply stages for netlink changes
- Web UI shows fan speed, temperature, PSU status
- Basic layer 2 functions: configures a switch wide bridge, VLANs with netlink
- Verification tests in QEMU for OS level changes like bumping kernel versions

Not done:

- STP
- Layer 3 features
- Upgrades through the web interface
- MLAG
- gNMI


## Installation

You may want to back up the currently installed OS of the switch, running the installer from this repo will wipe the OS and any config it has.
The ONIE installed on the switch will stay in place.

Spectrum 1,2,3 should boot, I have tested on a SN2410 (Spectrum 1).

Download the installer from the [releases]() page and place it in the root folder of a FAT32 USB drive, or use another [ONIE installation method](https://opencomputeproject.github.io/onie/user-guide/index.html). 
The installer should use an ONIE discoverable name like `onie-installer-x86_64`.

Optionally include an `arete-config.txt` file to load SSH keys, override the default password, management port configuration, etc.

```
# arete-config.txt - copied to /mnt/config and read on the next boot, then renamed 
# to arete-config.txt.applied with secrets redacted and saved to /mnt/config
# One KEY=value per line; '#' starts a comment. *Every key is optional.*

# Hostname (an FQDN is split into HOSTNAME and DOMAIN).
# Default: arete-<last 6 hex digits of the eth0 MAC>
HOSTNAME=leaf-01
DOMAIN=example.net

# Sets the web UI password for admin and the root password.
# Default: arete
PASSWORD=change-me
# Or set root from a crypt hash instead (overrides PASSWORD for root):
#ROOT_PASSWORD_HASH=$6$...

# Repeat for each key.
# Default: empty
SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA... you@laptop

# Management: the OOB port, or "bridge" for in-band on the untagged default VLAN.
# Default: eth0
MGMT_IFACE=eth0

# IPv4: dhcp or a static address/prefix
# Default: dhcp
MGMT_IP=192.0.2.10/24
MGMT_GATEWAY=192.0.2.1

# IPv6: slaac or a static address/prefix
# Default: slaac
MGMT_IP6=2001:db8::10/64
MGMT_GATEWAY6=2001:db8::1

# Repeat for each DNS server, IPv4 or IPv6.
# Default: empty, can be dynamic from DHCP
DNS=192.0.2.53
DNS=2001:db8::53
```

Connect a console cable and open serial:

Baud rate: 115200

Alpine Linux with picocom:

```sh
doas adduser $USER dialout
# Log out and back in for the group to take effect. Connect with:

picocom -b 115200 /dev/ttyUSB0
# Exit picocom with: Ctrl-a Ctrl-x
```

Windows, use tera term.

The switch will boot to a GRUB menu where you can let it boot the previously installed OS, or enter ONIE install mode.
Enter ONIE Install mode using the console with the USB drive plugged in, and it will automatically start the installation process.

The existing OS will be completely removed!

Installation will take ~90s, when Arete is installed you will see the Arete login prompt over console, and the heartbeat LED pattern of the switch's status LED.

## Usage

Discover the switch with mDNS, or use its configured IP address and login with a web browser. 
For example, a switch with eth0 MAC address ending in `88:e7:34` can be reached at https://arete-88e734.local

- Default web username: `admin`
- Default web password: `arete`
- Default root SSH/serial password: `arete`

The Arete root filesystem is read-only, all config is stored in `/mnt/config` in the `config.json` file.

## Upgrading to new version

An upgrade will store the new version in the inactive slot.
It must be confirmed before being promoted to stable.
Upgrading does not upgrade GRUB.

Procedure:

- SCP the binary to `/mnt/config/upgrade/<installer_name>`, then run `arete-upgrade /mnt/config/upgrade/<installer_name>`
- Reboot
- Confirm the upgrade with `arete-upgrade --confirm`

The same file can be used to install from ONIE, and to upgrade an older version of Arete.
The installer is signed, but can be overridden `arete-upgrade --dangerous-skip-signature` if you built your own version of Arete.

## Full reinstall

This will reinstall Arete from ONIE, by placing the ONIE installer in `/mnt/config`, ONIE will search that partition for the installer and run it.

The `arete-reinstall` command sets GRUB to boot into ONIE on the next boot.

The config directory will survive this reinstall.
This method can be used to install a newer version of GRUB, or to test a new ONIE installer works on the switch.

## Project structure

- `areted/` daemon for configuration and the web UI, written in Rust
- `packages/` APKBUILDs: areted, firmware, custom kernel with Mellanox drivers
- `rootfs/` rootfs build script, setup script and overlay
- `onie/` ONIE installer (`install.sh`, `grub.cfg`)
- `verify/` QEMU test harness, run under real Mellanox ONIE
- `tools/` build stage runner, platform table generator

## Building

Build on an Alpine machine. One-time setup:

```sh
# Build the installer (just installer)
apk add alpine-sdk just rust cargo rust-clippy openssl doas curl

# Run the QEMU tests (just verify)
apk add python3 qemu-system-x86_64 qemu-img openssh-client-default openssh-keygen

# Generate package signing keys (only needed once):
abuild-keygen -a -i
```

The build is driven by the top-level justfile (`just` lists the recipes):

```sh
# Build the rootfs tarball and wrap it into an ONIE installer.
# rootfs needs root and doas will prompt for your password. 
# Produces arete-rootfs.tar.gz which is then wrapped into a compatible ONIE installer:
# out/onie-installer-arete-x86_64-<build-id>.bin
just installer

# rename to a standard ONIE name so it is automatically installed
mv out/onie-installer-arete-x86_64-<build-id>.bin onie-installer-x86_64

# Build subsets of the project
# See packages/linux-arete/README.md for kernel build details.
just kernel      # build the custom kernel package (~6 minutes)
just packages    # other arete packages

# copy the installer to a USB drive and select ONIE Install in GRUB
```

All build outputs go in `out/`. `just installer` skips each stage whose inputs are unchanged (a sha256 of the input files, kept in `out/v<release>/stamps/`); delete `out/arete-rootfs.tar.gz` to force a rootfs rebuild.

## Testing

- `just check`: abuild verify, shell syntax, Python syntax, `cargo test`
- `just verify`: install and boot in QEMU under Mellanox ONIE, upgrade and rollback scenarios (~4 min)

## Releasing

- See [RELEASING.md](RELEASING.md)

## Why Mellanox/Nvidia switches

These switches use `switchdev` so standard Linux netlink can be used to configure the ASIC.

Tools like `ip`, `bridge` etc., just work, and no SDK is required.
This means we aren't reliant on closed source vendor SDKs, and can update the software as long as the `mlxsw` driver is maintained in the kernel.

[SONiC](https://github.com/sonic-net/SONiC) is worth checking out for a more feature complete OS that can run on these switches, though it is a heavier OS with more abstractions to work on many different switch chips.

## AI usage

Claude is used heavily in this project and the [`netlink_arena`](https://github.com/nocduro/netlink_arena). The READMEs are written by me, other documentation or code may be written by AI with my direction.
