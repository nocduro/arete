
## ONIE installer

ONIE installer is a self-extracting shell script, a script with a compressed tarball appended after a marker. 
The ONIE installer executes the shell script and extracts the OS onto the disk.

The OS is a rootfs tarball.

The shell script:
* partitions the disk
* extracts the rootfs
* intalls grub

The resulting installer is a .bin file.

### Customizing installation

Drop an `arete-config.txt` next to the installer .bin on the USB drive.
The installer copies it to the config partition; the `arete-firstboot`
service applies it on first boot: the seed merges into
`/mnt/config/areted/config.json` (the daemon's own config) and converges the
OS from it — apply logic lives in `areted/src/seed.rs`, installed as
`areted-seed-config`. CRLF line endings are handled, so editing the
file on Windows is fine.

```
HOSTNAME=leaf-01              # default: arete-XXXXXX from the eth0 MAC.
                              # An FQDN splits into HOSTNAME + DOMAIN.
DOMAIN=example.net            # DNS domain, optional
PASSWORD=secret               # sets BOTH root and the web admin password
SSH_AUTHORIZED_KEY=ssh-ed25519 AAAA... user@host   # may repeat

# Management network — defaults: DHCP (IPv4) + SLAAC (IPv6) on eth0
#MGMT_IP=10.0.0.2/24
#MGMT_GATEWAY=10.0.0.1
#MGMT_IP6=2001:db8::2/64
#MGMT_GATEWAY6=fe80::1        # currently ignored: v6 default route comes from RA
#DNS=10.0.0.53                # may repeat; IPv4 or IPv6; overrides lease/RA DNS
#MGMT_IFACE=eth0
#ROOT_PASSWORD_HASH=$6$...    # root only, instead of plaintext PASSWORD
```

After applying, the file is renamed to `arete-config.txt.applied` on the
config partition with password lines redacted. To reconfigure later,
drop a new `arete-config.txt` into `/mnt/config/` and reboot (or run
`areted-seed-config` and restart areted). Failures are logged to
`/mnt/config/arete-firstboot.log` and never block the boot — the image
falls back to DHCP + SLAAC on eth0.

Or have the webserver customize the script depending on the web servers inventory and the provided serial number.

### ONIE links

* https://opencomputeproject.github.io/onie/overview/index.html — what ONIE is, how discovery works
* https://opencomputeproject.github.io/onie/user-guide/index.html — installing via USB/network
* https://opencomputeproject.github.io/onie/design-spec/x86_nos_interface.html — the contract between ONIE and your NOS (partition layout, environment variables exported to your installer, boot handoff)
* https://opencomputeproject.github.io/onie/design-spec/discovery.html — how ONIE finds your installer (file naming, HTTP/TFTP/USB)
* https://github.com/opencomputeproject/onie/blob/master/build-config/scripts/onie-mk-installer.sh — ONIE's installer-creation script
* https://github.com/opencomputeproject/onie/blob/master/contrib/debian-iso/README.md

### Nvidia ONIE links

* https://github.com/Mellanox/mlxsw/wiki/Installation — tips for installing a NOS on Mellanox Spectrum switches, ONIE rescue mode
* https://github.com/opencomputeproject/onie/blob/master/machine/mellanox/mlnx_x86/INSTALL — Mellanox-specific ONIE build/install notes in the ONIE repo
* https://docs.nvidia.com/networking/display/onieum/how-tos — Nvidia's ONIE documentation

### Other projects that package ONIE

* https://github.com/switchdev-nos

### Building the rootfs

* https://github.com/alpinelinux/alpine-make-rootfs <- not needed, we build the rootfs manually

### Kernel building

* https://wiki.alpinelinux.org/wiki/Custom_Kernel

### Connecting over serial

```sh
doas apk add picocom
doas adduser $USER dialout
```

Log out and back in for the group to take effect. Connect with:

```sh
picocom -b 115200 /dev/ttyUSB0
# log output with:
picocom -b 115200 --logfile /tmp/switch-log.txt /dev/ttyUSB0
```

Exit picocom with: Ctrl-a Ctrl-x

### Connecting over SSH

After a reinstall the switch generates new host keys, so drop the old one first or ssh will refuse with an identity-change warning:
`ssh-keygen -R 192.168.0.236`

Copy your SSH key to the switch `ssh-copy-id root@192.168.0.236`

Then SSH without entering password: `ssh root@192.168.0.236`

## Reinstalling OS from a shell on the switch

During development we may want to fully reinstall the OS.

Load the new ONIE installer on the config partition:

```sh
# run from dev machine
scp onie-installer-arete.bin root@192.168.0.236:/mnt/config/
```

Run the helper script on the switch to tell the switch to run ONIE install again. It will auto discover the installer on the config partition:
```sh
arete-reinstall
```

### Stopping ONIE auto-discovery

In install mode ONIE loops forever trying to find an installer (local
partitions, then DHCP/TFTP/HTTP). To take over, at the ONIE console:

```sh
onie-stop
```

Note: `EXT4-fs (sdaN): couldn't mount as ext3 due to feature
incompatibilities` during discovery is expected noise — the kernel tries
ext3 before ext4 on every partition. It does not mean the mount failed.

With discovery stopped, check what ONIE actually sees on the config
partition and run the installer directly:

```sh
mkdir -p /mnt/config && mount /dev/sda4 /mnt/config
ls -la /mnt/config
onie-nos-install /mnt/config/onie-installer.bin
```

## questions

* instructions for building the ONIE operating system
* how to ONIE installer works, especially partitioning
* how to install it
* how to recover if we mess it up on the switch, corrupted partitions, etc.
* how to upgrade the ONIE environment (Nvidia provides this on their site for their switches I think)
* how to upgrade alpine and the daemons
* what is ONIE
* links to ONIE wiki and Nvidia wiki on building
* what kernel parameters are needed for mellanox spectrum switch chips
* how to build an Alpine image/links to alpine mkimage
* how fan control works, nvidia has a systemd daemon
