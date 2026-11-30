#!/bin/sh

# Build an Arete NOS rootfs tarball for the ONIE installer.
#
# This is a thin policy wrapper around the vendored alpine-make-rootfs
# tool (https://github.com/alpinelinux/alpine-make-rootfs), which owns
# the mechanism: apk bootstrap, chroot mounts, script execution, and
# cleanup. The Arete-specific parts live in three places:
#
#   - the package lists below
#   - overlay/   — static files rsync'd over the rootfs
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
    echo "alpine-make-rootfs needs root to create device nodes and chroot." >&2
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl is required. Install with: apk add openssl" >&2
    exit 1
fi

# alpine-make-rootfs derives its working directory from the output
# name: arete-rootfs.tar.gz -> arete-rootfs/. If that directory
# exists, a previous build failed mid-run — don't build on top of it.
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
BOOT_PKGS="linux-arete arete-firmware mkinitfs intel-ucode"
NET_PKGS="ifupdown-ng dhcpcd openssh iproute2 iproute2-rdma mtr ethtool"
UTIL_PKGS="nano libgcc e2fsprogs e2fsprogs-extra"
ARETE_PKGS="areted"

PKGS="$BASE_PKGS $BOOT_PKGS $NET_PKGS $UTIL_PKGS $ARETE_PKGS"

# Check that the local repo exists and has an index
if [ ! -f "$LOCAL_REPO/x86_64/APKINDEX.tar.gz" ]; then
    echo "ERROR: Local package repo not found: $LOCAL_REPO" >&2
    echo "Build the packages first: make kernel && make packages" >&2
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

# Build-time repositories: the local repo as a host path (the
# package phase runs apk on the host with --root) plus the Alpine
# mirrors. setup.sh replaces this with mirrors-only so the shipped
# image has working repos.
repos_file=$(mktemp /tmp/arete-repos.XXXXXX)
# The overlay plus the empty mount points git cannot hold. setup.sh
# cannot make them: inside its chroot, /mnt is alpine-make-rootfs's
# bind mount of this directory.
skel_dir=$(mktemp -d /tmp/arete-skel.XXXXXX)
trap 'rm -f "$repos_file"; rm -rf "$skel_dir"' EXIT
cp -a "$script_dir/overlay/." "$skel_dir/"
mkdir -p "$skel_dir/mnt/config" "$skel_dir/mnt/arete-boot" "$skel_dir/mnt/slot"
cat > "$repos_file" << EOF
$LOCAL_REPO
${ALPINE_MIRROR}/main
${ALPINE_MIRROR}/community
EOF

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

"$script_dir/alpine-make-rootfs" \
    --keys-dir /etc/apk/keys \
    --repositories-file "$repos_file" \
    --packages "$PKGS" \
    --fs-skel-dir "$skel_dir" \
    --fs-skel-chown root:root \
    --script-chroot \
    "$output" \
    "$script_dir/setup.sh" "$root_hash" "$ALPINE_MIRROR" "$build_id"

echo ""
echo "Build complete: ${output}"
echo ""
echo "Next steps:"
echo "  1. Build the ONIE installer: make installer"
echo "  2. Copy the .bin to a USB drive and install on the switch"
