#!/bin/sh

# Build an Arete NOS rootfs tarball for the ONIE installer
#
# This script assembles a complete Alpine Linux root filesystem
# with our custom kernel and packages. The output is a .tar.gz
# that the ONIE installer (onie/install.sh) extracts onto the
# switch's root partition.
#
# Usage:
#   doas ./build-rootfs.sh
#
# Output:
#   arete-rootfs-YYYYMMDD.tar.gz
#
# Why doas: apk --root needs to create device nodes in /dev,
# set ownership to root, and write to /etc/shadow. Without
# root privileges, the resulting rootfs would have wrong
# permissions and the switch wouldn't boot properly.
#
# How apk --root works:
#   Normally "apk add nano" installs nano into the running system.
#   "apk --root /some/dir add nano" installs nano into /some/dir/
#   instead — it creates /some/dir/usr/bin/nano, etc.

set -eu

# =========================================================
# Check prerequisites
# =========================================================

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root (doas)." >&2
    echo "apk --root needs root to create device nodes and set permissions." >&2
    exit 1
fi

# Check for required tools
missing=""
for cmd in openssl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        missing="$missing $cmd"
    fi
done
if [ -n "$missing" ]; then
    echo "ERROR: Missing required tools:$missing" >&2
    echo "Install with: apk add$missing" >&2
    exit 1
fi

# Resolve paths relative to this script
script_dir="$(cd "$(dirname "$0")" && pwd)"

# =========================================================
# Configuration
# =========================================================
#
# Edit these variables to customize what goes into the rootfs.
#
# ALPINE_MIRROR: where apk downloads packages from.
#   This is the standard Alpine CDN. Packages like busybox,
#   openrc, nano etc. come from here.
#
# LOCAL_REPO: your local package repository with the custom
#   kernel (linux-arete). This was built by abuild and has
#   its own APKINDEX.tar.gz so apk knows what's available.
#
# APK_KEYS_DIR: directory with the public keys that verify
#   package signatures. We need both Alpine's keys (to trust
#   packages from the mirror) and your key (to trust your
#   local kernel package).

ALPINE_VERSION="3.23"
ALPINE_MIRROR="http://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}"
# When run with doas, $HOME is /root. Use the real user's home instead.
REAL_HOME="$HOME"
if [ -n "${DOAS_USER:-}" ]; then
    REAL_HOME=$(eval echo "~$DOAS_USER")
fi
LOCAL_REPO="$REAL_HOME/packages/${ALPINE_VERSION}"
APK_KEYS_DIR="/etc/apk/keys"

# The kernel package name — this is the custom kernel built
# with FLAVOR=arete. It produces a package called "linux-arete".
KERNEL_PKG="linux-arete"

# Packages to install. These are split into groups for clarity.
#
# Base system:
#   alpine-base  — the "core" metapackage: busybox, musl, openrc,
#                  apk-tools, alpine-baselayout (creates /etc, /var, etc.)
#
# Boot:
#   linux-arete  — your custom kernel (vmlinuz + modules)
#   grub grub-bios — GRUB bootloader. grub-bios is needed because
#                    the SN2410 boots via legacy BIOS (MBR), not UEFI.
#                    The ONIE installer runs grub-install, which needs
#                    these GRUB files to exist in the rootfs.
#   mkinitfs     — creates the initramfs (initial RAM filesystem).
#                  The initramfs is a tiny filesystem loaded into RAM
#                  by GRUB before the real root is mounted. It contains
#                  just enough to find and mount the root partition.
#
# Networking:
#   ifupdown-ng  — manages network interfaces (/etc/network/interfaces)
#   dhcpcd       — DHCP client for automatic IP address
#   openssh      — SSH server for remote access
#
# Utilities:
#   nano         — text editor for testing
#   e2fsprogs    — ext4 filesystem tools (fsck.ext4 runs at boot)
#
BASE_PKGS="alpine-base"
BOOT_PKGS="$KERNEL_PKG grub grub-bios mkinitfs intel-ucode"
NET_PKGS="ifupdown-ng dhcpcd openssh"
UTIL_PKGS="nano e2fsprogs"

ALL_PKGS="$BASE_PKGS $BOOT_PKGS $NET_PKGS $UTIL_PKGS"

# Check that the local repo exists and has an index
if [ ! -f "$LOCAL_REPO/x86_64/APKINDEX.tar.gz" ]; then
    echo "ERROR: Local package repo not found: $LOCAL_REPO" >&2
    echo "Build the kernel first: cd packages/${ALPINE_VERSION}/linux-arete-lts && FLAVOR=arete abuild -r" >&2
    exit 1
fi

# Check that the signing key is installed
if [ ! -f "$APK_KEYS_DIR"/*.pub ] 2>/dev/null; then
    echo "ERROR: No signing keys found in $APK_KEYS_DIR" >&2
    echo "Run: abuild-keygen -a -i" >&2
    exit 1
fi

# =========================================================
# Setup
# =========================================================

date_stamp=$(date -u '+%Y%m%d')
output_name="arete-rootfs-${date_stamp}.tar.gz"

# Create a temporary directory for the rootfs
# Everything we install goes in here
rootfs=$(mktemp -d /tmp/arete-rootfs.XXXXXX)

# Clean up on exit (success or failure).
# Unmount chroot filesystems before removing the directory.
# Using devtmpfs (not bind mount) so these are independent of the host.
cleanup() {
    echo ""
    echo "Cleaning up $rootfs..."
    umount "$rootfs/dev" 2>/dev/null || true
    umount "$rootfs/sys" 2>/dev/null || true
    umount "$rootfs/proc" 2>/dev/null || true

    # Safety check: refuse to rm -rf if any mounts are still active.
    # If umount failed silently, deleting through a mount point would
    # destroy the mounted filesystem's contents (this previously
    # deleted host /dev nodes via a bind mount and broke the system).
    if mount | grep -q "$rootfs"; then
        echo "WARNING: mounts still active in $rootfs — not deleting." >&2
        echo "Manual cleanup needed:" >&2
        mount | grep "$rootfs" >&2
        return
    fi
    rm -rf "$rootfs"
}
trap cleanup EXIT

echo "Building Arete NOS rootfs"
echo "========================="
echo ""
echo "  Alpine:  v${ALPINE_VERSION}"
echo "  Kernel:  ${KERNEL_PKG}"
echo "  Output:  ${output_name}"
echo ""

# =========================================================
# Step 1: Initialize the APK database
# =========================================================
#
# apk --initdb creates the package database inside the target
# directory. This is like running "apk update" but for a brand
# new system that has no database yet.
#
# It creates:
#   $rootfs/lib/apk/db/   — APK's internal database files
#   $rootfs/etc/apk/      — repository and key configuration
#
# We also copy in the signing keys so apk can verify packages.
# Without the keys, apk would refuse to install anything because
# it can't verify the signatures are legitimate.

echo "=== Initializing APK database ==="

mkdir -p "$rootfs/etc/apk/keys"

# Copy all trusted signing keys (Alpine's + yours)
cp "$APK_KEYS_DIR"/*.pub "$rootfs/etc/apk/keys/"

# Tell apk where to find packages during the build:
#   Line 1: local repo (for linux-arete kernel package)
#   Line 2-3: Alpine's official main and community repositories
# Note: this gets overwritten in step 4 with just the Alpine repos,
# since the switch won't have access to the local repo.
cat > "$rootfs/etc/apk/repositories" << EOF
$LOCAL_REPO
${ALPINE_MIRROR}/main
${ALPINE_MIRROR}/community
EOF

echo "  Repositories:"
cat "$rootfs/etc/apk/repositories" | sed 's/^/    /'
echo ""

# =========================================================
# Step 2: Install packages
# =========================================================
#
# This is the big step. apk resolves all dependencies and
# installs everything into the rootfs directory.
#
# apk flags:
#   --root $rootfs     — install into this directory, not /
#   --initdb           — create the package database (first run)
#   --no-scripts       — don't run package install scripts yet
#                        (they expect a running system with /proc etc.)
#   --no-cache         — don't use/create a package cache
#
# Note: --no-scripts means post-install triggers (like mkinitfs
# generating the initramfs) won't run during apk add. We handle
# those manually in a later step.

echo "=== Installing packages ==="
echo "  $ALL_PKGS"
echo ""

apk --root "$rootfs" \
    --initdb \
    --no-cache \
    --repositories-file="$rootfs/etc/apk/repositories" \
    --keys-dir="$rootfs/etc/apk/keys" \
    --no-scripts \
    add $ALL_PKGS

echo ""
echo "Packages installed."

# Set up busybox symlinks. We used --no-scripts to skip post-install
# scripts, but busybox's post-install script is what creates all the
# command symlinks (ls, mkdir, sort, etc.) in /bin and /usr/bin.
# Without this, the chroot has /bin/busybox but no /bin/mkdir etc.,
# and mkinitfs fails because it can't find basic commands.
echo "Setting up busybox symlinks..."
chroot "$rootfs" /bin/busybox --install -s

# Create system users that package post-install scripts would
# normally create. We skipped those with --no-scripts above.
echo "Creating service users..."
chroot "$rootfs" addgroup -S dhcpcd 2>/dev/null || true
chroot "$rootfs" adduser -S -D -H -h /var/lib/dhcpcd -s /sbin/nologin -G dhcpcd dhcpcd 2>/dev/null || true
echo ""

# =========================================================
# Step 3: Generate initramfs
# =========================================================
#
# The initramfs (initial RAM filesystem) is a small compressed
# archive that GRUB loads into RAM alongside the kernel. It
# contains just enough tools and drivers to find and mount the
# real root filesystem.
#
# Boot sequence:
#   GRUB loads vmlinuz (kernel) + initramfs into RAM
#   → kernel starts, unpacks initramfs as a temporary root
#   → initramfs runs /init which loads disk drivers, finds
#     LABEL=ARETE-ROOT, mounts it as the real /
#   → pivots to the real root and starts OpenRC
#
# Why we need it: the kernel itself doesn't know how to find
# an ext4 partition by label. The initramfs has the tools
# (blkid, mount) and config to do that.
#
# We run mkinitfs inside a chroot — that means we temporarily
# "enter" the rootfs as if it were a running system. mkinitfs
# looks at the installed kernel version and builds an initramfs
# with the right modules.
#
# The bind mounts (/proc, /sys, /dev) are needed because some
# tools mkinitfs calls internally expect these filesystems to
# exist inside the chroot or they error out. mkinitfs does not
# scan the host hardware — it reads its own config file and the
# kernel's module tree to decide what to include.

echo "=== Generating initramfs ==="

# Find the kernel version from the installed modules directory
# e.g., /lib/modules/6.18.20-0-arete → "6.18.20-0-arete"
kernel_ver=$(ls "$rootfs/lib/modules/" | head -1)

if [ -z "$kernel_ver" ]; then
    echo "ERROR: No kernel modules found in rootfs" >&2
    exit 1
fi
echo "  Kernel version: $kernel_ver"

# Set up mounts for the chroot.
# IMPORTANT: we mount a fresh devtmpfs instead of bind-mounting /dev.
# A bind mount makes the chroot's /dev the SAME filesystem as the
# host's /dev — if cleanup's rm -rf runs before umount succeeds,
# it deletes real device nodes (/dev/null, etc.) and breaks the host.
# A fresh devtmpfs is independent — the kernel populates it with its
# own device nodes that are separate from the host's /dev.
mount -t proc proc "$rootfs/proc"
mount -t sysfs sysfs "$rootfs/sys"
mount -t devtmpfs devtmpfs "$rootfs/dev"

# Run mkinitfs inside the chroot to generate the initramfs
# -b /   — base directory (/ inside the chroot = the rootfs root)
chroot "$rootfs" mkinitfs -b / "$kernel_ver"

# Clean up the chroot mounts
umount "$rootfs/dev" 2>/dev/null || true
umount "$rootfs/sys" 2>/dev/null || true
umount "$rootfs/proc" 2>/dev/null || true

# Verify the initramfs was created
initramfs_path="$rootfs/boot/initramfs-arete"
if [ ! -f "$initramfs_path" ]; then
    echo "ERROR: mkinitfs did not create $initramfs_path" >&2
    echo "ls $rootfs/boot $(ls $rootfs/boot)"
    exit 1
fi
echo "  Initramfs: initramfs-arete"

# Remove kernel debug files not needed on the switch
rm -f "$rootfs"/boot/System.map-* "$rootfs"/boot/config-*
echo "  Removed System.map and config from /boot"

# =========================================================
# Step 4: Configure the system
# =========================================================
#
# Now we set up the basic configuration files that Alpine
# needs to boot and be usable. The ONIE installer (install.sh)
# will add more config later (fstab, GRUB, serial getty, USB
# config), but we set up the essentials here.

echo "=== Configuring system ==="

# --- Hostname ---
echo "arete" > "$rootfs/etc/hostname"
# /etc/hosts needs the hostname for "localhost" resolution
cat > "$rootfs/etc/hosts" << 'EOF'
127.0.0.1	localhost arete
::1		localhost arete
EOF
echo "  Hostname: arete"

# --- Timezone ---
# UTC is safest for network equipment — no DST surprises
ln -sf /usr/share/zoneinfo/UTC "$rootfs/etc/localtime"
echo "UTC" > "$rootfs/etc/timezone"
echo "  Timezone: UTC"

# --- Root password ---
# Set a default root password. This should be changed on first
# login, or overridden by arete-config.txt on the USB drive.
# The hash below is for "arete" — generated with:
#   openssl passwd -6 -salt arete arete
#
# $6$ = SHA-512 hash, the strongest option in /etc/shadow.
# In production, use arete-config.txt to set a real password
# or SSH keys.
default_hash=$(openssl passwd -6 -salt arete arete)
sed -i "s|^root:[^:]*:|root:$default_hash:|" "$rootfs/etc/shadow"
echo "  Root password: arete"

# --- Enable essential services ---
#
# OpenRC (Alpine's init system) uses symlinks in /etc/runlevels/
# to know what to start at boot. "rc-update add sshd default"
# creates a symlink from /etc/runlevels/default/sshd →
# /etc/init.d/sshd. We do this manually since we can't run
# rc-update without a full init system.
#
# Runlevels:
#   boot    — runs first: filesystem, clock, networking basics
#   default — runs after boot: user services like sshd
#   sysinit — very early: /dev, /proc, module loading

# boot services
for svc in bootmisc hostname modules networking sysctl syslog; do
    ln -sf /etc/init.d/$svc "$rootfs/etc/runlevels/boot/$svc" 2>/dev/null || true
done

# default services
for svc in sshd dhcpcd; do
    ln -sf /etc/init.d/$svc "$rootfs/etc/runlevels/default/$svc" 2>/dev/null || true
done

# sysinit services
for svc in devfs dmesg hwdrivers mdev; do
    ln -sf /etc/init.d/$svc "$rootfs/etc/runlevels/sysinit/$svc" 2>/dev/null || true
done

echo "  Services enabled: sshd, dhcpcd, networking"

# --- SSH hardening ---
# Generate host keys on first boot, not at build time.
#
# Remove any keys that were created during package install,
# and let OpenRC's sshd init script generate fresh ones on
# first boot.
rm -f "$rootfs"/etc/ssh/ssh_host_*
echo "  SSH host keys: will generate on first boot"

# Allow root login via SSH (needed for initial setup)
# In production, you'd create a non-root user and disable this.
if [ -f "$rootfs/etc/ssh/sshd_config" ]; then
    sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' "$rootfs/etc/ssh/sshd_config"
    echo "  SSH root login: enabled"
fi

# --- Default network config ---
# Basic DHCP config so the switch gets an IP on first boot.
# The ONIE installer may overwrite this with USB config.
mkdir -p "$rootfs/etc/network"
cat > "$rootfs/etc/network/interfaces" << 'EOF'
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet dhcp
EOF
echo "  Network: DHCP on eth0"

# --- APK repositories for the running system ---
# These are the repos the switch will use for "apk update/upgrade"
# after it's running.
cat > "$rootfs/etc/apk/repositories" << EOF
${ALPINE_MIRROR}/main
${ALPINE_MIRROR}/community
EOF
echo "  APK repos: Alpine v${ALPINE_VERSION} main + community"

echo ""

# =========================================================
# Step 5: Create the rootfs tarball
# =========================================================
#
# tar flags:
#   -c  create archive
#   -z  compress with gzip
#   -p  preserve permissions (setuid, ownership, etc.)
#   -f  output file
#   -C  change to this directory before archiving
#   .   archive everything in the current directory
#
# The "." at the end means "everything in this directory".
# Combined with -C, this creates paths like ./bin/busybox
# instead of /tmp/arete-rootfs.XXXXX/bin/busybox.
# When tar extracts, ./bin/busybox goes into the right place.

echo "=== Creating rootfs tarball ==="

tar -czpf "$script_dir/$output_name" -C "$rootfs" .

output_size=$(wc -c < "$script_dir/$output_name")
output_mb=$((output_size / 1048576))

echo ""
echo "Build complete: $output_name (${output_mb}MB)"
echo ""
echo "Next steps:"
echo "  1. Build the ONIE installer:"
echo "     cd ../onie && ./build-installer.sh ../rootfs/$output_name"
echo "  2. Copy the .bin to a USB drive and install on the switch"
