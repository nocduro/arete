#!/bin/sh

#  Copyright (C) 2026 Shadow Internet Ltd.
#
#  SPDX-License-Identifier: GPL-2.0
#
#  Packaging approach based on ONIE's onie-mk-installer.sh:
#  https://github.com/opencomputeproject/onie (GPL-2.0)
#  Copyright (C) 2013-2021 Curt Brune <curt@cumulusnetworks.com>
#  Copyright (C) 2021 Alex Doyle <adoyle@nvidia.com>
#
#
# Build an ONIE installer .bin for Arete NOS
#
# Usage:
#   ./build-installer.sh <rootfs-tarball> <output-dir>
#
# Example:
#   ./build-installer.sh ../out/arete-rootfs.tar.gz ../out
#
# Output:
#   <output-dir>/onie-installer-arete-x86_64-<build-id>.bin
#
# The build id is read from the rootfs's /etc/arete-release, so the
# name always matches what the installer contains.
#
# How the .bin file is structured:
#
#   +---------------------------+
#   | sharch_body.sh            |  <-- shell script (text), unchanged
#   | ...                       |
#   | exit_marker               |  <-- marks end of script
#   +---------------------------+
#   | payload.tar (ustar)       |  <-- binary tar data
#   |   installer/              |
#   |     arete-rootfs.tar.gz   |
#   |     sha256sums            |
#   |     install.sh            |
#   |     grub.cfg              |
#   +---------------------------+
#   | arete-image ... sha256=   |  <-- signed line: hash of all above
#   | <key-id> <signature>      |
#   +---------------------------+
#
# ONIE file naming:
#   Copy the .bin to a USB drive root. ONIE auto-discovers files named:
#     onie-installer
#     onie-installer-x86_64
#     onie-installer-x86_64-mlnx_msn2410-r0
#   Rename or symlink the file as needed.
#

set -eu

# --- Parse arguments ---

if [ $# -ne 2 ]; then
    echo "Usage: $0 <rootfs-tarball> <output-dir>" >&2
    echo "" >&2
    echo "Example: $0 ../out/arete-rootfs.tar.gz ../out" >&2
    exit 1
fi

rootfs_tarball="$1"
output_dir="$2"

if [ ! -f "$rootfs_tarball" ]; then
    echo "ERROR: Rootfs tarball not found: $rootfs_tarball" >&2
    exit 1
fi

# Resolve paths relative to this script's location
script_dir="$(cd "$(dirname "$0")" && pwd)"
sharch_template="$script_dir/sharch_body.sh"
install_script="$script_dir/install.sh"

for f in "$sharch_template" "$install_script"; do
    if [ ! -f "$f" ]; then
        echo "ERROR: Required file not found: $f" >&2
        exit 1
    fi
done

# The release signing key (see `just release-key`). Every installer is
# signed: switches upgrade only from a .bin signed by a key they trust.
release_key="${ARETE_RELEASE_KEY:-$HOME/.config/arete/release.ed25519}"
if [ ! -f "$release_key" ]; then
    echo "ERROR: no release signing key at $release_key" >&2
    echo "  Create one with: just release-key" >&2
    exit 1
fi

# --- Setup ---

build_id=$(tar -xzOf "$rootfs_tarball" ./etc/arete-release \
    | sed -n 's/^ARETE_BUILD_ID=//p')
if [ -z "$build_id" ]; then
    echo "ERROR: no ARETE_BUILD_ID in $rootfs_tarball:/etc/arete-release" >&2
    exit 1
fi
output_name="onie-installer-arete-x86_64-${build_id}.bin"
output_path="$output_dir/$output_name"

# Create a temporary working directory. The trap cleans it up on exit.
work_dir=$(mktemp -d /tmp/arete-build.XXXXXX)
trap "rm -rf $work_dir" EXIT

echo "Building Arete ONIE installer"
echo ""
echo "  Rootfs:   $(basename "$rootfs_tarball")"
echo "  Output:   $output_name"
echo ""

# --- Step 1: Stage the payload ---
#
# Create an installer/ directory containing everything the installer
# needs: the install.sh script, the boot menu it writes to ARETE-BOOT,
# and the rootfs tarball under a fixed name.
# This directory structure is what the sharch wrapper expects after
# extracting the tar.

echo -n "Staging payload... "

mkdir -p "$work_dir/installer"
cp "$install_script" "$work_dir/installer/install.sh"
chmod 755 "$work_dir/installer/install.sh"
cp "$(dirname "$install_script")/grub.cfg" "$work_dir/installer/grub.cfg"
cp "$rootfs_tarball" "$work_dir/installer/arete-rootfs.tar.gz"

echo "OK"

# --- Step 2: Create the payload tar ---
#
# Tar up the installer/ directory. No compression (-cf not -czf)
# because the rootfs inside is already gzip-compressed. Plain ustar,
# with the rootfs first, so it starts one 512-byte header after the
# stub. sha256sums lists the other members for the stub's check.

echo -n "Creating payload tar... "

(cd "$work_dir/installer" && sha256sum arete-rootfs.tar.gz install.sh grub.cfg \
    | sed 's|  |  installer/|') > "$work_dir/installer/sha256sums"
tar -C "$work_dir" --format=ustar --owner=0 --group=0 --numeric-owner \
    -cf "$work_dir/payload.tar" \
    installer/arete-rootfs.tar.gz installer/sha256sums installer/install.sh installer/grub.cfg

echo "OK"

# --- Step 3: Build and sign the .bin file ---
#
# The shell script, then the tar payload, then one signed text line:
#
#   arete-image format=1 product=arete arch=x86_64 build=<id> rootfs=<offset>:<size> sha256=<hex>
#   <key-id> <base64 Ed25519 signature of that line>
#
# The sha256 covers every byte before the line, so the signature covers
# the script ONIE runs and everything it extracts. arete-upgrade reads
# the .bin as data: it checks the signature and the hash before writing
# anything, and takes the rootfs at the offset the line gives. The key
# id is the first 16 hex digits of the public key's sha256. ONIE's tar
# stops at the end of the archive, before the text.

echo -n "Assembling and signing installer... "

cat "$sharch_template" "$work_dir/payload.tar" > "$work_dir/body"
printf '\n' >> "$work_dir/body"
rootfs_offset=$(( $(wc -c < "$sharch_template") + 512 ))
rootfs_size=$(wc -c < "$work_dir/installer/arete-rootfs.tar.gz" | tr -d ' ')
line="arete-image format=1 product=arete arch=x86_64 build=$build_id"
line="$line rootfs=$rootfs_offset:$rootfs_size sha256=$(sha256sum "$work_dir/body" | cut -d' ' -f1)"
printf '%s' "$line" > "$work_dir/line"
key_id=$(openssl pkey -in "$release_key" -pubout -outform DER | sha256sum | cut -c1-16)
openssl pkeyutl -sign -rawin -inkey "$release_key" -in "$work_dir/line" -out "$work_dir/line.sig"
{
    cat "$work_dir/body"
    printf '%s\n' "$line"
    printf '%s %s\n' "$key_id" "$(openssl base64 -A -in "$work_dir/line.sig")"
} > "$output_path"
chmod 755 "$output_path"

echo "OK (key $key_id)"
if [ ! -f "$script_dir/../keys/release-$key_id.pub" ]; then
    echo "WARNING: keys/release-$key_id.pub is not in this tree, so images" >&2
    echo "  built from it will not trust this key. Commit it there." >&2
fi

# --- Done ---

output_size=$(wc -c < "$output_path")
output_mb=$((output_size / 1048576))

echo ""
echo "Build complete: $output_path (${output_mb}MB)"
echo ""
echo "To install via USB:"
echo "  1. Format a USB drive as FAT32"
echo "  2. Copy $output_name to the root of the drive"
echo "  3. Rename it to 'onie-installer.bin' (ONIE auto-discovers this name)"
echo "  4. Optionally add arete-config.txt for automatic configuration"
echo "  5. Plug USB into the switch and boot into ONIE install mode"
echo ""
echo "To install via network:"
echo "  1. Place $output_name on an HTTP server"
echo "  2. In ONIE: onie-nos-install http://server/$output_name"
echo ""
echo "To reinstall a running switch (no USB, no ONIE console):"
echo "  1. scp $output_path root@switch:/mnt/config/"
echo "  2. On the switch: arete-reinstall"
