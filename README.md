# Arete - network switch operating system

Arete is a basic operating system for Mellanox/Nvidia Spectrum ethernet switches, installed with [ONIE](https://opencomputeproject.github.io/onie/), and configured with a web UI.

Based on [Alpine Linux](https://alpinelinux.org) for the operating system, with a Rust daemon to configure the switch.

Project goal: a small OS that can run on used hardware for home lab or small deployments.

Features:

- ONIE installation, and upgrades with the same binary
- Signed A/B OS upgrades with automatic rollback, read-only rootfs, hardware watchdog
- Commit-confirmed config changes
- Single file declarative config.json, desired state reconciliation for dataplane and system
- Rust based plan/apply stages for netlink changes
- Web UI shows live fan speed, temperature, PSU status, throughput
- Basic layer 2 functions: configures a switch wide bridge, VLANs with netlink
- QEMU verification for ONIE installation on the Mellanox ONIE recovery ISO, and other OS tests
- Optional arete-config.txt file to configure the switch on first boot
- Small and fast ~53MB installer, ~90s installation time, ~30s warm boot time on a Mellanox SN2410

Not done:

- STP
- Layer 3 features
- Upgrades through the web interface
- MLAG
- gNMI
- Turning off SSH password login for root
- Forcing a change of the default passwords

## Installation

You may want to back up the currently installed OS of the switch, running the installer from this repo will wipe the OS and any config it has.
The ONIE installed on the switch will stay in place.

Spectrum 1,2,3 should boot, I have tested on a SN2410 (Spectrum 1).

Download the installer from the [releases](https://github.com/nocduro/arete/releases) page and place it in the root folder of a FAT32 USB drive, or use another [ONIE installation method](https://opencomputeproject.github.io/onie/user-guide/index.html). 
The installer should use an ONIE discoverable name like `onie-installer-x86_64`.

Optionally include an `arete-config.txt` file beside the installer to load SSH keys, override the default password, management port configuration, etc.

```
# arete-config.txt - copied to /mnt/config and read on the next boot, then renamed 
# to arete-config.txt.applied with secrets redacted
# One KEY=value per line; '#' starts a comment. Every key is optional.

# Hostname
# Default: arete-<last 6 hex digits of the eth0 MAC>
HOSTNAME=leaf-01
DOMAIN=example.net

# Sets the web UI password for admin and the root password.
# Default: arete
PASSWORD=change-me

# Repeat for each key.
SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA... you@laptop

# Management: the OOB port, or "bridge" for in-band on the untagged default VLAN.
# Default: eth0
MGMT_IFACE=eth0

# IPv4: dhcp or a static address/prefix.
# Default: dhcp
MGMT_IP=192.0.2.10/24
MGMT_GATEWAY=192.0.2.1

# IPv6: slaac or a static address/prefix. 
# Default: slaac
MGMT_IP6=2001:db8::10/64

# Repeat for each DNS server, IPv4 or IPv6. Uses values from DHCP or RDNSS if not specified.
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

On Windows, you can use Tera Term.

The switch will boot to a GRUB menu where you can let it boot the previously installed OS, or enter ONIE install mode.
Enter ONIE Install mode using the console with the USB drive plugged in, and it will automatically start the installation process.

The existing OS will be completely removed!

Installation will take ~90s, when Arete is installed you will see the Arete login prompt over console, and the heartbeat LED pattern of the switch's status LED.

## Usage

Discover the switch with mDNS, or use its configured IP address and log in with a web browser. 
For example, a switch with eth0 MAC address ending in `88:e7:34` can be reached at https://arete-88e734.local

- Default web username: `admin`
- Default web password: `arete`
- Default root SSH/serial password: `arete`

The Arete root filesystem is read-only, all config is stored in `/mnt/config/areted` in the `config.json` file.

## Upgrading to a new version

An upgrade will store the new version in the inactive slot.
It must be confirmed within 10 minutes before being promoted to stable, otherwise it will automatically roll back to the other slot.
Upgrading does not upgrade GRUB.

Procedure:

- On the switch: `mkdir -p /mnt/config/upgrade`
- From your computer: `scp <installer_name> root@<switch>:/mnt/config/upgrade/`
- On the switch: `arete-upgrade /mnt/config/upgrade/<installer_name>`, then `reboot`
- When it is back up, confirm the upgrade on the switch: `arete-upgrade --confirm`

The same file can be used to install from ONIE, and to upgrade an older version of Arete.
The installer is signed. If you built your own copy of Arete, skip the signature check with `arete-upgrade --dangerous-skip-signature`.

## Full reinstall

Copy the installer to `/mnt/config/` (any `onie*.bin` name), then run `arete-reinstall`.

The `arete-reinstall` command sets GRUB to boot into ONIE on the next boot.

ONIE searches that partition for the installer and runs it, so no USB drive is required.

The config and ONIE partitions will survive this reinstall.
This method can be used to install a newer version of GRUB, or to test a new ONIE installer works on the switch.


<details>
<summary>Reinstall commands</summary>

```sh
~/code/arete $ scp out/onie-installer-arete-x86_64-v0.2.0.bin root@arete:/mnt/config/
root@192.168.0.236's password:
onie-installer-arete-x86_64-v0.2.0.bin                                  100%   53MB  68.6MB/s   00:00
~/code/arete $ ssh root@arete

Arete Network OS
https://github.com/nocduro/arete

arete-mellanox:~# arete-reinstall
/mnt/config/onie-installer-arete-x86_64-v0.2.0.bin: build v0.2.0, signed by key 878e350b4f3b2ae7
Installer: /mnt/config/onie-installer-arete-x86_64-v0.2.0.bin (53MB)

This will ERASE and reinstall Arete NOS.
Both OS slots are erased; the config partition (/mnt/config) is kept.
Type 'reinstall' to confirm: reinstall

Renamed installer to onie-installer.bin (ONIE discovery name)

ONIE boot mode set to: install
GRUB set to boot ONIE (one-time)

Rebooting into ONIE...
```
</details>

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
apk add alpine-sdk just rust cargo openssl doas curl

# Run the QEMU tests (just verify)
apk add python3 qemu-system-x86_64 qemu-img openssh-client-default openssh-keygen

# Generate package signing keys
abuild-keygen -a -i

# Generate installer signing key
just release-key
```

The build is driven by the top-level justfile (`just` lists the recipes):

```sh
# Build the rootfs tarball and wrap it into an ONIE installer:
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
- `just verify`: install and boot in QEMU under Mellanox ONIE, upgrade and rollback scenarios, management IP configuration (~4 min)

`just verify` needs KVM (`/dev/kvm`), and downloads Mellanox's ONIE recovery ISO on the first run.

## Why Mellanox/Nvidia Spectrum switches

The Spectrum ASIC has an upstream Linux driver, `mlxsw`, built on the kernel's `switchdev` framework.
The switch is configured with standard netlink, so tools like `ip` and `bridge` just work, and the driver programs the ASIC to match.

No vendor SDK is needed, only the ASIC firmware blob, so the OS can keep updating for as long as `mlxsw` is in the kernel.

[SONiC](https://github.com/sonic-net/SONiC) is worth checking out for a more feature complete OS that can run on these switches, though it is a heavier OS with more abstractions to work on many different switch chips.

## Screenshots

![Dashboard](screenshots/dashboard.png)

![Interfaces](screenshots/interfaces.png)

![Editing an interface](screenshots/interfaces-edit.png)

![Throughput](screenshots/throughput.png)

![Settings](screenshots/settings.png)

![Login](screenshots/login.png)

Reinstalling from ONIE:

https://github.com/user-attachments/assets/27a89c55-9e94-4655-a0ad-460bd6686718



## AI usage

AI is used in this project and [`netlink_arena`](https://github.com/nocduro/netlink_arena). The READMEs are written by me, other documentation or code may be written by AI with my direction.

## Name

Named after [arête](https://en.wikipedia.org/wiki/Ar%C3%AAte) (a nod to Alpine Linux) and [arete](https://en.wikipedia.org/wiki/Arete).

## Licence

MIT or Apache-2.0 at your option, except for two onie/ scripts, which are GPL-2.0.
