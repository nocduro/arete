#!/bin/sh

# Arete rootfs setup — executed by build-rootfs.sh *inside the
# chroot*, after packages are installed and the overlay/ files are
# copied in.
#
# Static file content belongs in overlay/, not here. This script is
# only for steps that need logic or a live chroot: installing grub
# without its triggers, generating the initramfs, enabling services,
# and setting the root password.
#
# Arguments (passed by build-rootfs.sh):
#   $1 — root password hash (crypt format, generated on the host)
#   $2 — Alpine mirror base URL (e.g. http://.../alpine/v3.24)
#   $3 — build id (date + git describe, from the justfile)

set -eu

root_hash="$1"
alpine_mirror="$2"
build_id="$3"

# --- APK repositories for the running system ---
# The package phase used a repositories file that includes the
# build machine's local repo path; replace it with just the Alpine
# mirrors so the shipped image has working repos.
cat > /etc/apk/repositories << EOF
${alpine_mirror}/main
${alpine_mirror}/community
EOF
echo "  APK repos: Alpine mirrors only"

# --- GRUB ---
# Installed with --no-scripts because grub's trigger runs grub-probe,
# which needs a real block device. The ONIE installer runs
# grub-install on the switch instead.
apk add --no-cache --no-scripts grub grub-bios
echo "  GRUB installed (no scripts)"

# --- Initramfs ---
# The mkinitfs trigger already ran during the package phase, but in
# a minimal environment (no /proc, /sys, /dev). Regenerate here in
# the full chroot to be certain it's complete.
kernel_ver="$(ls /lib/modules 2>/dev/null | head -1)"
if [ -z "$kernel_ver" ]; then
    echo "ERROR: no kernel in /lib/modules — linux-arete not installed?" >&2
    exit 1
fi
mkinitfs "$kernel_ver"

# The installer's grub.cfg expects these exact names (flavor-based,
# stable across kernel upgrades).
for f in /boot/vmlinuz-arete /boot/initramfs-arete; do
    if [ ! -f "$f" ]; then
        echo "ERROR: $f missing after build" >&2
        ls -la /boot >&2
        exit 1
    fi
done
echo "  Initramfs: initramfs-arete ($kernel_ver)"

# --- Firmware completeness check ---
# arete-firmware ships only the blobs the mlxsw driver declares,
# and the two packages are versioned independently. This is the
# first place both are installed together, so verify here that
# every blob the driver can request exists in the image — a kernel
# bump that changes the required firmware rev fails the build until
# _fw_files in packages/arete-firmware/APKBUILD is updated.
kmod=$(find "/lib/modules/$kernel_ver" -name 'mlxsw_spectrum.ko*' | head -1)
if [ -z "$kmod" ]; then
    echo "ERROR: mlxsw_spectrum module not found in /lib/modules/$kernel_ver" >&2
    exit 1
fi
fw_list=$(modinfo "$kmod" | sed -n 's/^firmware:[[:space:]]*//p')
if [ -z "$fw_list" ]; then
    echo "ERROR: could not read firmware list from $kmod" >&2
    echo "(modinfo output changed, or unsupported module compression?)" >&2
    exit 1
fi
for fw in $fw_list; do
    if [ ! -e "/lib/firmware/$fw" ] && [ ! -e "/lib/firmware/$fw.zst" ] \
        && [ ! -e "/lib/firmware/$fw.xz" ]; then
        echo "ERROR: driver requests firmware $fw but the image lacks it" >&2
        echo "Update _fw_files in packages/arete-firmware/APKBUILD" >&2
        exit 1
    fi
done
echo "  Firmware: all mlxsw blobs present ($(echo "$fw_list" | wc -l) declared)"

# Kernel debug files not needed on the switch
rm -f /boot/System.map-* /boot/config-*

# --- Root password ---
# Default "arete". Override via arete-config.txt on USB at install.
sed -i "s|^root:[^:]*:|root:${root_hash}:|" /etc/shadow
echo "  Root password set"

# --- Services ---
#
# Runlevels:
#   sysinit — very early: /dev, /proc, module loading, the trial timer,
#             the ASIC driver load in the background
#   boot    — filesystem, clock, networking basics
#   default — user services: sshd, the switch ports, areted
#
# dhcpcd runs as a boot service and owns management addressing —
# static and dynamic, both families — plus resolv.conf via its hook.
# It is confined to the management interface by allowinterfaces in
# /etc/dhcpcd.conf (never the switch ports). The networking service
# remains only to bring up lo from the loopback-only
# /etc/network/interfaces. Boot does not depend on areted: the
# rendered dhcpcd.conf is the durable artifact, and areted (in
# default) only verifies and converges it after the fact.
#
# arete-config runs before hostname, networking and dhcpcd so a
# config file dropped on the config partition takes effect the same
# boot.
for svc in arete-asic arete-trial devfs dmesg hwdrivers mdev; do
    rc-update -q add "$svc" sysinit || true
done
for svc in arete-config arete-mgmt bootmisc dhcpcd hostname modules networking sysctl syslog watchdog; do
    rc-update -q add "$svc" boot || true
done
for svc in sshd arete-ports arete-status areted; do
    rc-update -q add "$svc" default || true
done
echo "  Services enabled: sshd, networking, dhcpcd, arete-config, arete-asic, arete-mgmt, arete-ports, arete-status, areted, arete-trial, watchdog"

# --- SSH ---
# Delete host keys so each switch generates unique keys on first
# boot, and allow root login for initial setup.
rm -f /etc/ssh/ssh_host_*
if [ -f /etc/ssh/sshd_config ]; then
    sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
fi
echo "  SSH: host keys on first boot, root login enabled"

# --- Build identity ---
# The installer records the platform and install date in
# /mnt/config/arete-install; the image itself is never edited.
echo "ARETE_BUILD_ID=$build_id" > /etc/arete-release
apk info -v 2>/dev/null | sort > /etc/arete-packages
echo "  Build id: $build_id ($(wc -l < /etc/arete-packages) packages in /etc/arete-packages)"
