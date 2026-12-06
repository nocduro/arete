#!/bin/sh

# Build an Arete NOS rootfs tarball for the ONIE installer.
#
# apk installs the packages into an empty directory, the overlay is
# copied over them, setup.sh runs in a chroot of the result, and the
# directory is packed into the tarball. The Arete-specific parts live
# in three places:
#
#   - the package lists below
#   - overlay/   — static files copied over the rootfs, owned by root
#   - setup.sh   — runs inside the chroot after packages + overlay
#
# Usage:
#   doas ./build-rootfs.sh <local-repo> <output.tar.gz> <build-id>
#
# <local-repo> is abuild's output for this release, the directory
# holding x86_64/APKINDEX.tar.gz (make passes out/v<release>/packages).

set -eu

script_dir="$(cd "$(dirname "$0")" && pwd)"

if [ $# -ne 3 ]; then
    echo "Usage: $0 <local-repo> <output.tar.gz> <build-id>" >&2
    exit 1
fi
LOCAL_REPO="$1"
output="$2"
build_id="$3"

# =========================================================
# Check prerequisites
# =========================================================

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root (doas)." >&2
    echo "Installing packages with their owners and running chroot need root." >&2
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl is required. Install with: apk add openssl" >&2
    exit 1
fi

# The rootfs is assembled next to the output: arete-rootfs.tar.gz ->
# arete-rootfs/. If that directory exists, a previous build failed
# mid-run — don't build on top of it.
work_dir="${output%.tar.gz}"
if [ -e "$work_dir" ]; then
    echo "ERROR: $work_dir exists (leftover from a failed build?)" >&2
    echo "Check for active mounts first:  mount | grep arete-rootfs" >&2
    echo "then unmount them and remove the directory." >&2
    exit 1
fi

# =========================================================
# Configuration
# =========================================================

# The Alpine release comes from the ALPINE_VERSION file at the
# repo root — the single place the version is defined.
ALPINE_VERSION="$(cat "$script_dir/../ALPINE_VERSION" 2>/dev/null || true)"
if [ -z "$ALPINE_VERSION" ]; then
    echo "ERROR: Could not read ALPINE_VERSION file at repo root." >&2
    exit 1
fi
ALPINE_MIRROR="http://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}"

# Packages to install. Split into groups for clarity.
#
# Base system:
#   alpine-base  — core metapackage: busybox, musl, openrc,
#                  apk-tools, alpine-baselayout
#
# Boot:
#   linux-arete  — custom kernel (vmlinuz + modules)
#   arete-firmware — the mlxsw firmware the kernel's driver loads
#   mkinitfs     — creates the initramfs
#   zstd         — mkinitfs compresses the initramfs with it
#   (CPU microcode: setup.sh builds /boot/microcode.img for the CPUs
#    in microcode.list)
#   (grub, grub-bios are installed by setup.sh with --no-scripts —
#    grub's trigger runs grub-probe, which needs a real block device)
#
# Networking:
#   ifupdown-ng  — manages network interfaces
#   dhcpcd       — DHCPv4 + IPv6 (SLAAC/RDNSS/DHCPv6) client, run
#                  per-interface by ifupdown-ng on the mgmt port
#   openssh      — SSH server
#   iproute2     — ip commands
#   iproute2-rdma — devlink command
#
# Utilities:
#   nano         — text editor
#   e2fsprogs    — ext4 tools (fsck.ext4 at boot)
#   e2fsprogs-extra — dumpe2fs, tune2fs, e2label
#   libgcc       — used by some rust programs compiled on Alpine
#
# Arete:
#   areted       — web management daemon
#
BASE_PKGS="alpine-base"
BOOT_PKGS="linux-arete arete-firmware mkinitfs zstd"
NET_PKGS="ifupdown-ng dhcpcd openssh iproute2 iproute2-rdma mtr ethtool"
UTIL_PKGS="nano libgcc e2fsprogs e2fsprogs-extra"
ARETE_PKGS="areted"

PKGS="$BASE_PKGS $BOOT_PKGS $NET_PKGS $UTIL_PKGS $ARETE_PKGS"

# Check that the local repo exists and has an index
if [ ! -f "$LOCAL_REPO/x86_64/APKINDEX.tar.gz" ]; then
    echo "ERROR: Local package repo not found: $LOCAL_REPO" >&2
    echo "Build the packages first: just kernel packages" >&2
    exit 1
fi

# Check that the signing key is installed
if [ ! -f /etc/apk/keys/*.pub ] 2>/dev/null; then
    echo "ERROR: No signing keys found in /etc/apk/keys" >&2
    echo "Run: abuild-keygen -a -i" >&2
    exit 1
fi

# =========================================================
# Build
# =========================================================

# Default root password "arete" (fixed salt, so the hash — and the
# rootfs — is the same on every build). Override at install time
# via arete-config.txt on USB.
root_hash=$(openssl passwd -6 -salt arete arete)

echo "Building Arete NOS rootfs"
echo "========================="
echo ""
echo "  Alpine:     v${ALPINE_VERSION}"
echo "  Local repo: ${LOCAL_REPO}"
echo "  Output:     ${output}"
echo "  Build id:   ${build_id}"
echo ""

# No setgid bit from out/: subdirectories would inherit it.
mkdir -m 0755 "$work_dir"
chmod g-s "$work_dir"
root_dir=$(realpath "$work_dir")

# Print the mounts under the rootfs, deepest first.
mounts_under() {
    awk -v dir="${root_dir:?}/" 'index($2, dir) == 1 { print $2 }' /proc/mounts | sort -r
}

# Unmount everything under the rootfs; fail if anything stays mounted.
unmount_all() {
    for m in $(mounts_under); do
        umount "$m" || true
    done
    if [ -n "$(mounts_under)" ]; then
        echo "ERROR: still mounted under $root_dir:" $(mounts_under) >&2
        return 1
    fi
}

# Removed on exit only once nothing is mounted under it: /dev is a bind
# mount of the host's while setup.sh runs.
trap 'unmount_all && rm -rf "${root_dir:?}"' EXIT

# --- Packages ---
# Build-time repositories: the local repo as a host path plus the
# Alpine mirrors. setup.sh replaces them with the mirrors alone, so the
# shipped image has working repos.
mkdir -p "$work_dir/etc/apk/keys"
cp /etc/apk/keys/* "$work_dir/etc/apk/keys/"
cat > "$work_dir/etc/apk/repositories" << EOF
$LOCAL_REPO
${ALPINE_MIRROR}/main
${ALPINE_MIRROR}/community
EOF
echo "Installing packages..."
# shellcheck disable=SC2086
apk add --no-progress --root "$work_dir" --initdb $PKGS

# --- Overlay ---
# Owned by root whoever checked it out. The mount points are empty
# directories git cannot hold.
echo "Copying overlay/..."
tar -C "$script_dir/overlay" --owner=0 --group=0 --numeric-owner -cf - . \
    | tar -C "$work_dir" -xpf -
mkdir -p "$work_dir/mnt/config" "$work_dir/mnt/arete-boot" "$work_dir/mnt/slot"

# --- setup.sh, in a chroot ---
# DNS from the host: setup.sh installs grub from the mirrors.
echo "Running setup.sh in a chroot..."
mount -t proc none "$work_dir/proc"
for d in dev sys; do
    mkdir -p "$work_dir/$d"
    mount --bind "/$d" "$work_dir/$d"
    mount --make-private "$work_dir/$d"
done
cp /etc/resolv.conf "$work_dir/etc/resolv.conf"
cp "$script_dir/setup.sh" "$work_dir/tmp/setup.sh"
cp "$script_dir/microcode.list" "$work_dir/tmp/microcode.list"
chroot "$work_dir" /bin/sh /tmp/setup.sh "$root_hash" "$ALPINE_MIRROR" "$build_id"
unmount_all

# --- Clean up and pack ---
rm -f "${root_dir:?}/tmp/setup.sh" "${root_dir:?}/tmp/microcode.list" "${root_dir:?}/etc/resolv.conf"
rm -rf "${root_dir:?}"/dev/* "${root_dir:?}"/var/cache/apk/*
# Keep only Alpine's package keys: the image installs nothing from the local repo after this.
find "${root_dir:?}/etc/apk/keys" -type f \
    ! -name 'alpine-devel@lists.alpinelinux.org-*' -delete
for dir in /home /media/cdrom /media/floppy /media/usb /srv \
        /usr/local/bin /usr/local/lib /usr/local/share; do
    rmdir -p "${root_dir:?}$dir" 2>/dev/null || true
done
echo "Packing ${output}..."
tar -C "$work_dir" -czf "$output" --numeric-owner .
echo ""
echo "Build complete: ${output}"
echo ""
echo "Next steps:"
echo "  1. Build the ONIE installer: just installer"
echo "  2. Copy the .bin to a USB drive and install on the switch"
