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
# Build strategy (two-phase):
#   Phase 1: Install alpine-base with --no-scripts into a bare
#            directory. This gives us busybox + apk — just enough
#            to enter a chroot.
#   Phase 2: Mount /proc, /sys, /dev and bind-mount the local
#            package repo into the chroot. Then run apk *inside*
#            the chroot without --no-scripts, so all post-install
#            scripts (user creation, mkinitfs triggers, etc.) run
#            in a proper environment. No manual fixups needed.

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
# ALPINE_MIRROR: where apk downloads packages from.
#   This is the standard Alpine CDN. Packages like busybox,
#   openrc, nano etc. come from here.
#
# LOCAL_REPO: your local package repository with the custom
#   kernel (linux-arete). Built by abuild, has its own
#   APKINDEX.tar.gz so apk knows what's available.
#
# APK_KEYS_DIR: directory with the public keys that verify
#   package signatures. Both Alpine's keys and yours.

ALPINE_VERSION="3.23"
ALPINE_MIRROR="http://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}"
# When run with doas, $HOME is /root. Use the real user's home instead.
REAL_HOME="$HOME"
if [ -n "${DOAS_USER:-}" ]; then
    REAL_HOME=$(getent passwd "$DOAS_USER" | cut -d: -f6)
fi
LOCAL_REPO="$REAL_HOME/packages/${ALPINE_VERSION}"
APK_KEYS_DIR="/etc/apk/keys"

# The kernel package name — custom kernel built with FLAVOR=arete.
KERNEL_PKG="linux-arete"

# Packages to install. Split into groups for clarity.
#
# Base system:
#   alpine-base  — core metapackage: busybox, musl, openrc,
#                  apk-tools, alpine-baselayout
#
# Boot:
#   linux-arete  — custom kernel (vmlinuz + modules)
#   grub grub-bios — GRUB bootloader (legacy BIOS, not UEFI)
#   mkinitfs     — creates the initramfs
#
# Networking:
#   ifupdown-ng  — manages network interfaces
#   dhcpcd       — DHCP client
#   openssh      — SSH server
#
# Utilities:
#   nano         — text editor
#   e2fsprogs    — ext4 tools (fsck.ext4 at boot)
#   libgcc       — used by some rust programs compiled on Alpine
#
BASE_PKGS="alpine-base"
BOOT_PKGS="$KERNEL_PKG mkinitfs intel-ucode"
NET_PKGS="ifupdown-ng dhcpcd openssh"
UTIL_PKGS="nano libgcc e2fsprogs mtr ethtool"

# Packages whose post-install scripts/triggers fail in a chroot.
# Installed in the bootstrap phase with --no-scripts.
# grub's trigger runs grub-probe which needs a real block device.
NOSCRIPT_PKGS="grub grub-bios"

CHROOT_PKGS="$BASE_PKGS $BOOT_PKGS $NET_PKGS $UTIL_PKGS"
ALL_PKGS="$CHROOT_PKGS $NOSCRIPT_PKGS"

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

rootfs=$(mktemp -d /tmp/arete-rootfs.XXXXXX)

# Clean up on exit (success or failure).
# Unmount in reverse order. The bind mount must be unmounted
# before the directory it's under can be removed.
cleanup() {
    echo ""
    echo "Cleaning up $rootfs..."
    umount "$rootfs/tmp/local-repo" 2>/dev/null || true
    umount "$rootfs/dev" 2>/dev/null || true
    umount "$rootfs/sys" 2>/dev/null || true
    umount "$rootfs/proc" 2>/dev/null || true

    # Safety check: refuse to rm -rf if any mounts are still active.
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
# Step 1: Bootstrap base system
# =========================================================
#
# Install just alpine-base into the bare directory using the
# host's apk. We use --no-scripts here because the directory
# has no /proc, /sys, or /dev yet — scripts would fail.
#
# This gives us busybox (basic commands) and apk-tools (so we
# can run "apk add" inside a chroot in the next step).

echo "=== Phase 1: Bootstrap ==="

mkdir -p "$rootfs/etc/apk/keys"
cp "$APK_KEYS_DIR"/*.pub "$rootfs/etc/apk/keys/"

# Repositories for the bootstrap phase (host paths work here
# because we're using --root, not chroot)
cat > "$rootfs/etc/apk/repositories" << EOF
$LOCAL_REPO
${ALPINE_MIRROR}/main
${ALPINE_MIRROR}/community
EOF

apk --root "$rootfs" \
    --initdb \
    --no-cache \
    --repositories-file="$rootfs/etc/apk/repositories" \
    --keys-dir="$rootfs/etc/apk/keys" \
    --no-scripts \
    add $BASE_PKGS

# busybox's post-install script creates command symlinks
# (ls, mkdir, mount, etc.). Since we skipped scripts, do
# this manually — the chroot needs basic commands to work.
chroot "$rootfs" /bin/busybox --install -s

echo ""
echo "Bootstrap complete."
echo ""

# =========================================================
# Step 2: Set up chroot environment
# =========================================================
#
# Mount the virtual filesystems that a Linux userspace expects,
# and bind-mount the local package repo so apk inside the
# chroot can find our custom kernel package.
#
# IMPORTANT: we mount a fresh devtmpfs (not a bind mount of
# the host's /dev). A bind mount shares the same filesystem —
# if cleanup's rm -rf runs before umount, it destroys the
# host's device nodes.

echo "=== Setting up chroot ==="

mount -t proc proc "$rootfs/proc"
mount -t sysfs sysfs "$rootfs/sys"
mount -t devtmpfs devtmpfs "$rootfs/dev"

# Bind-mount the local repo into the chroot so apk can access
# it at /tmp/local-repo. This avoids needing to host packages
# on a network server during development.
mkdir -p "$rootfs/tmp/local-repo"
mount --bind "$LOCAL_REPO" "$rootfs/tmp/local-repo"
mount -o remount,bind,ro "$rootfs/tmp/local-repo"

# Rewrite repositories for the chroot's perspective —
# the local repo is now at /tmp/local-repo inside the chroot.
cat > "$rootfs/etc/apk/repositories" << EOF
/tmp/local-repo
${ALPINE_MIRROR}/main
${ALPINE_MIRROR}/community
EOF

# Copy DNS config so the chroot can resolve Alpine mirror hostnames
cp /etc/resolv.conf "$rootfs/etc/resolv.conf"

echo "  Mounted: /proc, /sys, /dev"
echo "  Bind-mounted: $LOCAL_REPO -> /tmp/local-repo"
echo ""

# =========================================================
# Step 3: Install packages (with scripts)
# =========================================================
#
# Now we install the remaining packages inside the chroot
# with post-install scripts enabled. This means:
#   - dhcpcd's script creates the dhcpcd user/group
#   - mkinitfs trigger fires when linux-arete is installed,
#     automatically generating the initramfs
#   - openssh's script sets up /etc/ssh defaults
#   - any other package setup runs properly
#
# alpine-base is already installed from the bootstrap, so
# apk skips it and only installs what's new.

echo "=== Phase 2: Install packages ==="
echo "  $CHROOT_PKGS"
echo ""

chroot "$rootfs" apk add --no-cache $CHROOT_PKGS

package_count=$(chroot "$rootfs" apk info | wc -l)
echo ""
echo "$package_count packages installed."

# Install packages whose triggers fail in a chroot. Done after
# the chroot phase so their triggers aren't registered when
# other packages modify /boot.
echo "  Installing $NOSCRIPT_PKGS (no-scripts)..."
chroot "$rootfs" apk add --no-cache --no-scripts $NOSCRIPT_PKGS
echo ""

# =========================================================
# Step 4: Verify initramfs
# =========================================================
#
# The mkinitfs trigger should have fired when linux-arete was
# installed, creating /boot/initramfs-arete. If it didn't
# (e.g., trigger ordering issue), generate it manually.

echo "=== Verifying initramfs ==="

kernel_ver=$(ls "$rootfs/lib/modules/" | head -1)
if [ -z "$kernel_ver" ]; then
    echo "ERROR: No kernel modules found in rootfs" >&2
    exit 1
fi
echo "  Kernel version: $kernel_ver"

initramfs_path="$rootfs/boot/initramfs-arete"
if [ -f "$initramfs_path" ]; then
    echo "  Initramfs: created by trigger"
else
    echo "  Initramfs not found — generating manually..."
    chroot "$rootfs" mkinitfs -b / "$kernel_ver"
    if [ ! -f "$initramfs_path" ]; then
        echo "ERROR: mkinitfs did not create $initramfs_path" >&2
        ls -la "$rootfs/boot/" >&2
        exit 1
    fi
    echo "  Initramfs: created manually"
fi

# Remove kernel debug files not needed on the switch
rm -f "$rootfs"/boot/System.map-* "$rootfs"/boot/config-*
echo "  Removed System.map and config from /boot"
echo ""

# =========================================================
# Step 5: Clean up chroot
# =========================================================
#
# Unmount everything before configuring files and creating
# the tarball. The bind mount goes first.

echo "=== Cleaning up chroot ==="

umount "$rootfs/tmp/local-repo"
umount "$rootfs/dev"
umount "$rootfs/sys"
umount "$rootfs/proc"
rmdir "$rootfs/tmp/local-repo"
rm -f "$rootfs/etc/resolv.conf"

echo "  Chroot mounts removed."
echo ""

# =========================================================
# Step 6: Configure the system
# =========================================================
#
# Set up configuration files for a bootable system. The ONIE
# installer (install.sh) adds more later (fstab, GRUB, serial
# getty, USB config), but we set up the essentials here.

echo "=== Configuring system ==="

# --- MOTD ---
cat > "$rootfs/etc/motd" << 'EOF'

Arete Network OS
https://github.com/shadowinternet/arete

EOF
echo "  MOTD written"

# --- Interface renaming ---
# Install the init script that renames switch ports to swpN
# and management ports to eth0/eth1 based on PCI bus address.
install -m 755 "$script_dir/arete-ports.initd" "$rootfs/etc/init.d/arete-ports"
echo "  Interface renaming: arete-ports"

# Status LED — heartbeat after boot completes
install -m 755 "$script_dir/arete-status.initd" "$rootfs/etc/init.d/arete-status"
echo "  Status LED: arete-status"

# Reinstall helper — reboots into ONIE install mode
install -m 755 "$script_dir/arete-reinstall.sh" "$rootfs/usr/sbin/arete-reinstall"
echo "  Reinstall tool: arete-reinstall"

# --- Hostname ---
echo "arete" > "$rootfs/etc/hostname"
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
# Default password "arete". Override via arete-config.txt on USB.
# $6$ = SHA-512 hash.
default_hash=$(openssl passwd -6 -salt arete arete)
sed -i "s|^root:[^:]*:|root:$default_hash:|" "$rootfs/etc/shadow"
echo "  Root password: arete"

# --- Enable essential services ---
#
# OpenRC uses symlinks in /etc/runlevels/ to know what to start.
# We create these manually rather than running rc-update.
#
# Runlevels:
#   sysinit — very early: /dev, /proc, module loading
#   boot    — filesystem, clock, networking basics
#   default — user services: sshd, dhcpcd

# sysinit services
for svc in devfs dmesg hwdrivers mdev; do
    ln -sf /etc/init.d/$svc "$rootfs/etc/runlevels/sysinit/$svc" 2>/dev/null || true
done

# boot services
for svc in arete-ports bootmisc hostname modules networking sysctl syslog; do
    ln -sf /etc/init.d/$svc "$rootfs/etc/runlevels/boot/$svc" 2>/dev/null || true
done

# default services
# Note: dhcpcd is NOT enabled as a standalone service — it would
# run DHCP on every interface including switch ports. Instead,
# DHCP is handled by the networking service via /etc/network/interfaces
# which only targets eth0 (management port).
for svc in sshd arete-status; do
    ln -sf /etc/init.d/$svc "$rootfs/etc/runlevels/default/$svc" 2>/dev/null || true
done

echo "  Services enabled: sshd, networking, arete-ports, arete-status"

# --- SSH ---
# Delete host keys so each switch generates unique keys on
# first boot. If we shipped the same keys in every image,
# all switches would have identical SSH fingerprints.
rm -f "$rootfs"/etc/ssh/ssh_host_*
echo "  SSH host keys: will generate on first boot"

# Allow root login via SSH (needed for initial setup)
if [ -f "$rootfs/etc/ssh/sshd_config" ]; then
    sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' "$rootfs/etc/ssh/sshd_config"
    echo "  SSH root login: enabled"
fi

# --- Default network config ---
# DHCP on eth0. The ONIE installer may overwrite with USB config.
mkdir -p "$rootfs/etc/network"
cat > "$rootfs/etc/network/interfaces" << 'EOF'
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet dhcp
EOF
echo "  Network: DHCP on eth0"

# --- APK repositories for the running system ---
# Replace the build-time repos (which include the local bind
# mount path) with just the Alpine mirrors.
cat > "$rootfs/etc/apk/repositories" << EOF
${ALPINE_MIRROR}/main
${ALPINE_MIRROR}/community
EOF
echo "  APK repos: Alpine v${ALPINE_VERSION} main + community"

echo ""

# =========================================================
# Step 7: Create the rootfs tarball
# =========================================================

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
