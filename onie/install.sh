#!/bin/sh

#  Copyright (C) 2026 Shadow Internet Ltd.
#
#  SPDX-License-Identifier: GPL-2.0
#
#  Disk detection and partition suffix logic based on ONIE's
#  installer/grub-arch/install-arch:
#  https://github.com/opencomputeproject/onie (GPL-2.0)
#  Copyright (C) 2013-2021 Curt Brune <curt@cumulusnetworks.com>
#
#
# Arete NOS installer — runs inside ONIE on the switch
#
# This script is executed by the sharch wrapper after it extracts
# the payload. At this point we're running in ONIE's BusyBox Linux
# environment with root access and the switch's disk available.
#
# ONIE stores platform info in /etc/machine.conf as shell
# variables (lowercase: onie_platform, onie_arch, etc.) rather
# than exporting environment variables. We source that file to
# get the values.
#

set -e

# =========================================================
# Section 1: Environment check
# =========================================================
#
# ONIE stores machine identity in /etc/machine.conf. If the
# file doesn't exist, we're not running in ONIE — bail out
# before we accidentally partition the wrong disk.

if [ ! -r /etc/machine.conf ]; then
    echo "ERROR: /etc/machine.conf not found — not running in ONIE?" >&2
    echo "This installer must be run by ONIE." >&2
    exit 1
fi

# Source machine.conf to get onie_platform, onie_arch, etc.
. /etc/machine.conf

if [ -z "$onie_platform" ]; then
    echo "ERROR: onie_platform not set in /etc/machine.conf" >&2
    exit 1
fi

echo "Arete NOS Installer"
echo "==================="
echo "Platform:     $onie_platform"
echo "Architecture: ${onie_arch:-unknown}"
echo ""

# =========================================================
# Section 2: Platform validation
# =========================================================
#
# Make sure this installer is running on a Mellanox Spectrum
# switch. The SN2410 reports as x86_64-mlnx_msn2410-r0.
# We allow other Mellanox models with a warning.

case "$onie_platform" in
    x86_64-mlnx_msn2410*)
        echo "Detected: Mellanox SN2410 (Spectrum 1)"
        ;;
    x86_64-mlnx_msn*)
        echo "WARNING: Untested Mellanox platform: $onie_platform"
        echo "Proceeding anyway..."
        ;;
    *)
        echo "ERROR: Unsupported platform: $onie_platform" >&2
        echo "This installer is built for Mellanox Spectrum switches." >&2
        exit 1
        ;;
esac
echo ""

# =========================================================
# Section 3: Locate the rootfs tarball and target disk
# =========================================================
#
# The rootfs tarball is in the same directory as this script —
# both were extracted from the sharch payload. It's the compressed
# Alpine root filesystem containing the kernel, initramfs, areted,
# and all system files.
#
# Install on the disk that holds ONIE: find the partition labelled
# ONIE-BOOT and take its parent device from sysfs. The first disk
# the kernel finds is not always the right one (a USB stick that
# reports itself non-removable, a second SSD).
#
# Partition naming varies by device type:
#   SATA/SCSI: /dev/sda  → partitions are /dev/sda1, /dev/sda2
#   NVMe:      /dev/nvme0n1 → partitions are /dev/nvme0n1p1, /dev/nvme0n1p2
#   MMC:       /dev/mmcblk0 → partitions are /dev/mmcblk0p1, /dev/mmcblk0p2
#
# The "p" separator is needed for NVMe/MMC because the base device
# name already ends in a number. Without it, /dev/nvme0n13 is
# ambiguous — is that partition 3 or partition 13?
# ONIE is on partitions 1-2, we use 3+ for the NOS.

install_dir="$(cd "$(dirname "$0")" && pwd)"

rootfs_tarball=$(ls "$install_dir"/arete-rootfs*.tar.gz 2>/dev/null | head -1)
if [ -z "$rootfs_tarball" ]; then
    echo "ERROR: No rootfs tarball (arete-rootfs*.tar.gz) found" >&2
    exit 1
fi
echo "Rootfs: $(basename "$rootfs_tarball")"

# Find the install disk: the parent of the ONIE-BOOT partition.
# blkid prints "/dev/sdb2: LABEL="ONIE-BOOT" ..."; ONIE's blkid may
# be busybox's, which takes no options, so match its output. A
# partition appears in sysfs as /sys/block/<disk>/<partition>.
onie_part=$(blkid | grep 'LABEL="ONIE-BOOT"' | head -n 1 | cut -d: -f1)
blk_dev=""
for dev in /sys/block/*; do
    if [ -n "$onie_part" ] && [ -e "$dev/$(basename "$onie_part")" ]; then
        blk_dev="/dev/$(basename "$dev")"
        break
    fi
done

if [ -z "$blk_dev" ] || [ ! -b "$blk_dev" ]; then
    echo "ERROR: Could not find the disk holding the ONIE-BOOT partition" >&2
    blkid >&2
    exit 1
fi

# NVMe and MMC devices need a "p" between the device name and
# partition number (e.g. /dev/nvme0n1p3 not /dev/nvme0n13)
blk_suffix=""
case "$blk_dev" in
    *nvme*|*mmcblk*) blk_suffix="p" ;;
esac

echo "Disk:   $blk_dev (partition suffix: '${blk_suffix:-none}')"
echo ""

# =========================================================
# Section 4: Remove existing NOS partitions
# =========================================================
#
# If a NOS was previously installed, partitions 3+ exist. Delete
# them all, except an Arete config partition (number 4, GPT name
# ARETE-CONFIG), which a reinstall keeps. sgdisk is the GPT
# partition tool (like fdisk but for GPT tables).
#
#   sgdisk -p /dev/sda     — print partition table
#   sgdisk -d N /dev/sda   — delete partition N
#
# IMPORTANT: We never touch partitions 1-2 (ONIE).

echo "=== Preparing disk ==="

config_kept=no
sgdisk -p "$blk_dev" | awk '$1 ~ /^[0-9]+$/ { print $1, $NF }' > /tmp/arete-parts
while read -r part_num part_name; do
    [ "$part_num" -ge 3 ] || continue
    if [ "$part_num" -eq 4 ] && [ "$part_name" = "ARETE-CONFIG" ]; then
        echo "  Keeping partition 4 (ARETE-CONFIG)"
        config_kept=yes
        continue
    fi
    echo "  Removing partition $part_num ($part_name)"
    sgdisk -d "$part_num" "$blk_dev"
done < /tmp/arete-parts

echo ""

# =========================================================
# Section 5: Create Arete partitions
# =========================================================
#
# Arete uses two partitions:
#
#   Partition 3 (ARETE-ROOT): The OS root filesystem.
#     Gets all remaining disk space minus 512MB.
#     Contains: kernel, initramfs, Alpine userspace, areted.
#
#   Partition 4 (ARETE-CONFIG): Persistent configuration.
#     512MB at the end of the disk.
#     Survives reinstalls: partition 3 is replaced, partition 4 stays.
#
# sgdisk -n flags:
#   -n PART:START:END — create partition
#     START=0 means "next available sector"
#     END=-512M means "512MB before the end of the disk"
#     END=0 means "the end of the free space"
#   -t PART:TYPE — partition type (8300 = Linux filesystem)
#   -c PART:LABEL — GPT partition name (shows in sgdisk -p)

echo "Creating Arete partitions..."

if [ "$config_kept" = yes ]; then
    # Partition 3 fills the free space before the kept partition 4.
    sgdisk -n 3:0:0 -t 3:8300 -c 3:"ARETE-ROOT" "$blk_dev"
else
    sgdisk \
        -n 3:0:-512M -t 3:8300 -c 3:"ARETE-ROOT" \
        -n 4:0:0     -t 4:8300 -c 4:"ARETE-CONFIG" \
        "$blk_dev"
fi

# Tell the kernel to re-read the partition table.
# partprobe pokes the kernel so it sees the new partitions
# without needing a reboot.
partprobe "$blk_dev" 2>/dev/null || true
sleep 1

echo ""
echo "New partition layout:"
sgdisk -p "$blk_dev"
echo ""

# =========================================================
# Section 6: Format filesystems
# =========================================================
#
# ext4 is the standard Linux filesystem — reliable, well-tested,
# supported everywhere. We use filesystem labels (-L) so that
# fstab and GRUB can find partitions by name instead of device
# path. This is more robust because /dev/sda3 could theoretically
# change, but the label "ARETE-ROOT" is embedded in the filesystem.
#
# mkfs.ext4 flags:
#   -F       — force: don't ask for confirmation if there's an
#              existing filesystem (always the case on reinstall)
#   -L LABEL — set the filesystem label
#   -q       — quiet output (less noise during install)

echo "=== Formatting filesystems ==="

echo "  ${blk_dev}${blk_suffix}3 -> ARETE-ROOT (ext4)"
mkfs.ext4 -F -L ARETE-ROOT -q "${blk_dev}${blk_suffix}3"

if [ "$config_kept" = yes ]; then
    # e2fsck -p exits 1 when it fixed something; above 1 is an error.
    echo "  ${blk_dev}${blk_suffix}4 -> ARETE-CONFIG (kept, checking)"
    e2fsck -p "${blk_dev}${blk_suffix}4" || [ $? -le 1 ]
else
    echo "  ${blk_dev}${blk_suffix}4 -> ARETE-CONFIG (ext4)"
    mkfs.ext4 -F -L ARETE-CONFIG -q "${blk_dev}${blk_suffix}4"
fi

echo ""

# =========================================================
# Section 7: Mount and extract rootfs
# =========================================================
#
# Now we mount the freshly formatted partitions and extract
# the Alpine rootfs tarball onto them.
#
# tar flags:
#   -x  extract files from archive
#   -z  decompress gzip (the tarball is .tar.gz)
#   -p  preserve permissions — critical! Without this, file
#       permissions get reset and things like setuid bits,
#       /etc/shadow read protection, etc. break.
#   -f  read from this file
#   -C  extract into this directory

echo "=== Installing Arete NOS ==="

rootfs_mnt="/tmp/arete-rootfs"
config_mnt="/tmp/arete-config"
source_mnt="/tmp/arete-source"

mkdir -p "$rootfs_mnt" "$config_mnt"

mount "${blk_dev}${blk_suffix}3" "$rootfs_mnt"
mount "${blk_dev}${blk_suffix}4" "$config_mnt"

# Cleanup function: unmount everything when we exit (success or failure).
# trap runs this function on EXIT — even if the script hits an error.
cleanup() {
    echo ""
    echo "Cleaning up mounts..."
    cd /
    umount "$source_mnt" 2>/dev/null || true
    umount "$config_mnt" 2>/dev/null || true
    umount "$rootfs_mnt" 2>/dev/null || true
}
trap cleanup EXIT

echo "Extracting rootfs..."
tar -xzpf "$rootfs_tarball" -C "$rootfs_mnt"
echo "rootfs extracted."
echo ""

# =========================================================
# Section 8: Write /etc/fstab
# =========================================================
#
# fstab tells Linux what to mount at boot. Each line is:
#   <device>  <mountpoint>  <type>  <options>  <dump>  <pass>
#
# We use LABEL= instead of /dev/sda3 so it works regardless
# of device naming. The label is baked into the ext4 filesystem
# (we set it with mkfs.ext4 -L above).
#
# noatime: don't update the "last accessed" timestamp on every
# file read. Reduces unnecessary disk writes.
#
# pass (last column): order for fsck at boot.
#   0 = don't check, 1 = check first (root), 2 = check after root.
#
# / has no line: the initramfs mounts ARETE-ROOT read-only under an
# overlay (overlaytmpfs=yes on the kernel command line, below).

echo "Writing /etc/fstab..."

mkdir -p "$rootfs_mnt/mnt/config"

cat > "$rootfs_mnt/etc/fstab" << 'EOF'
# Arete NOS filesystem table
# <device>              <mount>       <type>   <options>          <dump> <pass>
LABEL=ARETE-CONFIG      /mnt/config   ext4     defaults,noatime   0      2
proc                    /proc         proc     defaults           0      0
sysfs                   /sys          sysfs    defaults           0      0
devtmpfs                /dev          devtmpfs defaults           0      0
tmpfs                   /tmp          tmpfs    defaults           0      0
EOF

echo ""

# =========================================================
# Section 9: USB configuration (optional)
# =========================================================
#
# If the installer was loaded from USB, the user may have placed an
# arete-config.txt file on the USB drive alongside the .bin. It is
# NOT applied here: the file is copied to the config partition and
# the arete-config service applies it on first boot, where the
# full Arete userspace is available (argon2 hashing for the web
# password, sha512-crypt for root) and the apply logic lives in
# one place — /usr/sbin/areted-boot-config in the rootfs.
#
# The rootfs ships a fail-safe network default (DHCP + SLAAC on
# eth0), so a switch installed with no config file — or a config
# file that fails to apply — still comes up reachable.
#
# The parse below is only a preview: catch typos at install time,
# while someone is still watching the serial console, and print
# what the first boot will apply. Keep the key list in sync with
# areted-boot-config (areted/src/seed.rs).

echo "=== Checking for USB configuration ==="

# ONIE copies an installer it finds on a local partition into /tmp and
# unmounts the partition before running it, so mount it again here.
# onie_exec_url says where the installer came from:
#   file://dev/sdb1/onie-installer — found by discovery on /dev/sdb1
#   /mnt/config/onie-installer.bin — a path given to onie-nos-install
source_dir=""
case "${onie_exec_url:-}" in
    file://dev/*)
        source_path="/${onie_exec_url#file://}"
        source_dev="${source_path%/*}"
        mkdir -p "$source_mnt"
        if mount -o ro "$source_dev" "$source_mnt" 2>/dev/null; then
            source_dir="$source_mnt"
        else
            echo "WARNING: could not mount $source_dev to look for arete-config.txt"
        fi
        ;;
    /*)
        source_dir="${onie_exec_url%/*}"
        ;;
esac

# Also accept arete-config.txt.txt — the artifact of creating the
# file on Windows, which hides file extensions by default.
usb_config=""
if [ -n "$source_dir" ]; then
    for name in arete-config.txt arete-config.txt.txt; do
        if [ -f "$source_dir/$name" ]; then
            usb_config="$source_dir/$name"
            echo "Found: $usb_config"
            break
        fi
    done
fi

cfg_hostname=""
cfg_domain=""
cfg_password=""
cfg_root_hash=""
cfg_mgmt_iface="eth0"
cfg_mgmt_ip=""
cfg_mgmt_gateway=""
cfg_mgmt_ip6=""
cfg_mgmt_gateway6=""
cfg_dns=""
ssh_key_count=0

# Derive the default hostname here in ONIE rather than at first
# boot: ONIE has eth0 up (it uses it for installer discovery), so
# the MAC is reliably readable, while first boot would have to worry
# about driver timing. The name is written into the config file as a
# normal HOSTNAME= line — first boot keeps a single apply path and
# the stored file documents the chosen name.
mac_suffix=$(cat /sys/class/net/eth0/address 2>/dev/null | tr -d ':' | cut -c7-12)

if [ -n "$usb_config" ]; then
    # Files edited on Windows have CRLF line endings. The stray
    # carriage return is invisible in terminal output but would end
    # up inside every value (hostname "leaf-01<CR>"), so strip it
    # before storing the copy that first boot will apply.
    tr -d '\r' < "$usb_config" > /tmp/arete-config.txt
    umount "$source_mnt" 2>/dev/null || true
    cp /tmp/arete-config.txt "$config_mnt/arete-config.txt"

    while IFS='=' read -r key value; do
        case "$key" in
            \#*|"")             continue ;;
            HOSTNAME)           cfg_hostname="$value" ;;
            DOMAIN)             cfg_domain="$value" ;;
            PASSWORD)           cfg_password="$value" ;;
            ROOT_PASSWORD_HASH) cfg_root_hash="$value" ;;
            SSH_AUTHORIZED_KEY) ssh_key_count=$((ssh_key_count + 1)) ;;
            MGMT_IFACE)         cfg_mgmt_iface="$value" ;;
            MGMT_IP)            cfg_mgmt_ip="$value" ;;
            MGMT_GATEWAY)       cfg_mgmt_gateway="$value" ;;
            MGMT_IP6)           cfg_mgmt_ip6="$value" ;;
            MGMT_GATEWAY6)      cfg_mgmt_gateway6="$value" ;;
            DNS)                cfg_dns="$cfg_dns $value" ;;
            *)                  echo "  WARNING: unknown key: $key" ;;
        esac
    done < /tmp/arete-config.txt

    if [ -z "$cfg_hostname" ] && [ "${#mac_suffix}" -eq 6 ]; then
        cfg_hostname="arete-$mac_suffix"
        echo "HOSTNAME=$cfg_hostname" >> "$config_mnt/arete-config.txt"
        echo "No HOSTNAME in config — derived $cfg_hostname from the eth0 MAC."
    fi

    echo "Saved to the config partition — applied on first boot."
elif [ "$config_kept" = yes ]; then
    echo "No USB config found (arete-config.txt) — the kept config partition is left as it is."
else
    echo "No USB config found (arete-config.txt) — first boot uses defaults."

    # Still write a config file: its presence is what tells first
    # boot "fresh install, apply me" — and it carries the derived
    # default hostname.
    {
        echo "# No arete-config.txt was found on the USB drive at install time."
        echo "# Defaults: DHCP + SLAAC on eth0, web login admin/arete."
        if [ "${#mac_suffix}" -eq 6 ]; then
            echo "HOSTNAME=arete-$mac_suffix"
        fi
    } > "$config_mnt/arete-config.txt"
    if [ "${#mac_suffix}" -eq 6 ]; then
        cfg_hostname="arete-$mac_suffix"
    fi
fi

echo ""
echo "  Configuration on first boot"
echo "  ---------------------------"
if [ "$config_kept" = yes ] && [ -z "$usb_config" ]; then
    echo "  Unchanged: kept from the existing config partition"
else
    if [ -n "$cfg_hostname" ]; then
        echo "  Hostname:  $cfg_hostname"
    else
        echo "  Hostname:  arete (could not read the eth0 MAC for a default)"
    fi
    if [ -n "$cfg_domain" ]; then
        echo "  Domain:    $cfg_domain"
    fi
    if [ -n "$cfg_mgmt_ip" ]; then
        echo "  IPv4:      static $cfg_mgmt_ip${cfg_mgmt_gateway:+ via $cfg_mgmt_gateway} on $cfg_mgmt_iface"
    else
        echo "  IPv4:      DHCP on $cfg_mgmt_iface"
    fi
    if [ -n "$cfg_mgmt_ip6" ]; then
        echo "  IPv6:      static $cfg_mgmt_ip6${cfg_mgmt_gateway6:+ via $cfg_mgmt_gateway6} on $cfg_mgmt_iface"
    else
        echo "  IPv6:      SLAAC on $cfg_mgmt_iface"
    fi
    if [ -n "$cfg_dns" ]; then
        echo "  DNS:      $cfg_dns"
    fi
    echo "  SSH keys:  $ssh_key_count"
    if [ -n "$cfg_password" ]; then
        echo "  Passwords: root + web admin set from PASSWORD"
    elif [ -n "$cfg_root_hash" ]; then
        echo "  Passwords: root from ROOT_PASSWORD_HASH, web admin default"
    else
        echo "  Passwords: defaults (root 'arete', web admin/arete)"
    fi
fi
echo ""

# =========================================================
# Section 10: Install GRUB bootloader
# =========================================================
#
# GRUB (GRand Unified Bootloader) is the first thing that runs
# when the switch powers on. It loads the Linux kernel into memory
# and starts it.
#
# How booting works on this switch:
#   1. BIOS starts → loads GRUB from the MBR (first sector of disk)
#   2. GRUB reads its config (grub.cfg) from /boot/grub/
#   3. GRUB shows a menu: Arete NOS, ONIE, ONIE rescue, etc.
#   4. GRUB loads the selected kernel + initramfs into memory
#   5. GRUB hands off to the kernel → Linux boots
#
# grub-install does two things:
#   1. Writes GRUB's boot code into the MBR of /dev/sda
#      (the MBR is the first 512 bytes of the disk — BIOS reads it)
#   2. Copies GRUB's modules into /boot/grub/ on the target partition
#
# grub-install flags:
#   --boot-directory  where to put GRUB's files (our rootfs /boot)
#   --recheck         re-probe the disk (useful after repartitioning)

echo "=== Installing GRUB bootloader ==="

grub-install \
    --boot-directory="$rootfs_mnt/boot" \
    --recheck \
    "$blk_dev"

echo "GRUB installed to MBR of $blk_dev"

# =========================================================
# Section 11: Write GRUB configuration
# =========================================================
#
# grub.cfg is GRUB's configuration file. It defines:
#   - How the console works (serial, since the SN2410 has no VGA)
#   - How long to wait before auto-booting (timeout)
#   - Menu entries for each OS
#
# Serial console:
#   The SN2410 has no video output — everything is over the
#   serial port (ttyS0 at 115200 baud). Without these serial
#   directives, GRUB's output goes nowhere and you see nothing
#   on your terminal.
#
# Menu entries:
#   "Arete NOS" — the default, boots our Alpine system
#   "ONIE"      — chainloads ONIE's bootloader for reinstall/rescue
#
# kernel command line (the "linux" line):
#   root=LABEL=ARETE-ROOT — tells the kernel which partition is /
#   overlaytmpfs=yes — Alpine's initramfs mounts that partition
#     read-only at /media/root-ro and boots from an overlay with a
#     tmpfs on top: writes under / last until the next reboot, and
#     only /mnt/config persists
#   console=ttyS0,115200n8 — kernel output goes to serial port
#     (ttyS0 = first serial port, 115200 = baud, n = no parity,
#      8 = 8 data bits)
#   quiet — suppress most boot messages (remove for debugging)

echo "Writing GRUB configuration..."

# The kernel package installs /boot/vmlinuz-arete and mkinitfs
# creates /boot/initramfs-arete. These use the flavor name
# (not the version number), so grub.cfg never needs to change
# when the kernel is upgraded — the same filenames get overwritten.
kernel_name="vmlinuz-arete"
initrd_name="initramfs-arete"

if [ ! -f "$rootfs_mnt/boot/$kernel_name" ] || [ ! -f "$rootfs_mnt/boot/$initrd_name" ]; then
    echo "ERROR: Kernel or initramfs not found in rootfs" >&2
    echo "  Expected: /boot/$kernel_name and /boot/$initrd_name" >&2
    ls -la "$rootfs_mnt/boot/" >&2
    exit 1
fi

echo "  Kernel:  $kernel_name"
echo "  Initrd:  $initrd_name"

# Intel CPU microcode: loaded as the first initrd so the kernel
# applies it in early boot. GRUB concatenates multiple files on
# one initrd line. Skipped if the image doesn't ship it.
ucode_img=""
if [ -f "$rootfs_mnt/boot/intel-ucode.img" ]; then
    ucode_img="/boot/intel-ucode.img "
    echo "  Ucode:   intel-ucode.img (early microcode)"
fi

cat > "$rootfs_mnt/boot/grub/grub.cfg" << EOF
# Arete NOS GRUB configuration
# Generated by the Arete ONIE installer

# --- Serial console ---
serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
terminal_input serial
terminal_output serial

# Wait 5 seconds at the menu before auto-booting the default entry.
set timeout=5

# Saved entry support — allows grub-reboot to do a one-time boot
# into ONIE (for reinstall), then revert to Arete on the next boot.
load_env
if [ "\${next_entry}" ]; then
    set default="\${next_entry}"
    set next_entry=
    save_env next_entry
else
    set default=0
fi

# --- Arete NOS (default) ---
menuentry "Arete NOS" {
    # search finds the partition with label ARETE-ROOT and sets it
    # as GRUB's root device (where to find kernel files)
    search --no-floppy --label --set=root ARETE-ROOT
    linux /boot/$kernel_name root=LABEL=ARETE-ROOT rootfstype=ext4 overlaytmpfs=yes console=ttyS0,115200n8 quiet
    initrd ${ucode_img}/boot/$initrd_name
}

# --- ONIE ---
# Chainloader loads ONIE's bootloader from the ONIE-BOOT partition.
menuentry "ONIE" {
    search --no-floppy --label --set=root ONIE-BOOT
    chainloader +1
}
EOF

echo "  GRUB configuration written."
echo ""

# =========================================================
# Section 12: Configure serial console login
# =========================================================
#
# GRUB handles the bootloader serial output, and the kernel
# handles boot message serial output (via console=ttyS0), but
# once Linux finishes booting you need a login prompt on the
# serial port too. That's what getty does.
#
# /etc/inittab is the config for init (PID 1). Each line tells
# init to run a program. The "respawn" keyword means "restart it
# if it exits" — so if you log out, a new login prompt appears.
#
# Format: id::action:command
#   ttyS0   — identifier
#   respawn — restart when the process exits
#   getty    — the program that shows "login:" and handles auth

echo "=== Finalizing ==="

if [ -f "$rootfs_mnt/etc/inittab" ]; then
    # Disable all VGA console gettys — no video output on this switch
    sed -i 's|^tty[0-9]|#&|' "$rootfs_mnt/etc/inittab"

    # Enable serial console getty on ttyS0.
    # Alpine's default inittab has a commented-out ttyS0 line —
    # uncomment it. If there's no ttyS0 line at all, add one.
    if grep -q '^#.*ttyS0' "$rootfs_mnt/etc/inittab"; then
        sed -i 's|^#\(.*ttyS0.*\)|\1|' "$rootfs_mnt/etc/inittab"
    elif ! grep -q '^ttyS0' "$rootfs_mnt/etc/inittab"; then
        echo "" >> "$rootfs_mnt/etc/inittab"
        echo "ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100" >> "$rootfs_mnt/etc/inittab"
    fi
    echo "Serial console getty configured."
fi

# =========================================================
# Section 13: Write install metadata
# =========================================================
#
# Add the platform and install date to the image's build id in
# /etc/arete-release.

install_date=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
cat >> "$rootfs_mnt/etc/arete-release" << EOF
ARETE_PLATFORM=$onie_platform
ARETE_INSTALL_DATE=$install_date
EOF

echo "Install metadata written to /etc/arete-release"
echo ""

# =========================================================
# Done
# =========================================================

echo "==========================================="
echo "  Arete NOS installation complete."
echo ""
echo "  Root partition:   ARETE-ROOT (${blk_dev}${blk_suffix}3)"
echo "  Config partition: ARETE-CONFIG (${blk_dev}${blk_suffix}4)"
echo "  Config mount:     /mnt/config"
echo "==========================================="
echo ""
echo "The system will boot into Arete NOS on next reboot."
echo ""

# The trap function handles unmounting.
