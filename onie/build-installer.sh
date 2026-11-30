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
#   | sharch_body.sh            |  <-- shell script (text)
#   | (with SHA1 hash filled in)|
#   | ...                       |
#   | exit_marker               |  <-- marks end of script
#   +---------------------------+
#   | payload.tar               |  <-- binary tar data
#   |   installer/              |
#   |     install.sh            |
#   |     arete-rootfs-*.tar.gz |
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
# and the rootfs tarball.
# This directory structure is what the sharch wrapper expects after
# extracting the tar.

echo -n "Staging payload... "

mkdir -p "$work_dir/installer"
cp "$install_script" "$work_dir/installer/install.sh"
chmod 755 "$work_dir/installer/install.sh"
cp "$(dirname "$install_script")/grub.cfg" "$work_dir/installer/grub.cfg"
cp "$rootfs_tarball" "$work_dir/installer/"

echo "OK"

# --- Step 2: Create the payload tar ---
#
# Tar up the installer/ directory. No compression (-cf not -czf)
# because the rootfs inside is already gzip-compressed.

echo -n "Creating payload tar... "

tar -C "$work_dir" -cf "$work_dir/payload.tar" installer/

echo "OK"

# --- Step 3: Compute SHA1 checksum ---
#
# The sharch wrapper verifies this hash at install time to detect
# corrupted downloads or bad USB drives. SHA1 is fine here — we're
# guarding against accidental corruption, not cryptographic attacks.

echo -n "Computing checksum... "

payload_sha1=$(sha1sum "$work_dir/payload.tar" | awk '{print $1}')

echo "$payload_sha1"

# --- Step 4: Build the .bin file ---
#
# Replace the %%IMAGE_SHA1%% placeholder in sharch_body.sh with
# the real hash, then concatenate the shell script + tar payload.
#
# The result is a single file that is:
#   - A valid shell script (the sharch part, up to exit_marker)
#   - Followed by binary tar data (ignored by the shell interpreter)
#
# cat just concatenates bytes — it doesn't care that the second
# file is binary. The shell stops at "exit 0" and never tries to
# parse the binary data.

echo -n "Assembling installer... "

sed "s/%%IMAGE_SHA1%%/$payload_sha1/" "$sharch_template" > "$work_dir/header.sh"
cat "$work_dir/header.sh" "$work_dir/payload.tar" > "$output_path"
chmod 755 "$output_path"

echo "OK"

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
