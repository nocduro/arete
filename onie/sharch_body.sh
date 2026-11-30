#!/bin/sh

#  Copyright (C) 2026 Shadow Internet Ltd.
#
#  SPDX-License-Identifier: GPL-2.0
#
#  Based on the ONIE self-extracting archive (sharch) pattern from:
#  https://github.com/opencomputeproject/onie (GPL-2.0)
#  Copyright (C) 2013-2021 Curt Brune <curt@cumulusnetworks.com>
#  Copyright (C) 2021 Alex Doyle <adoyle@nvidia.com>
#
#
# Arete NOS — ONIE self-extracting archive wrapper
#
# build-installer.sh appends the tar payload after the exit_marker line
# at the bottom and changes nothing else: the manifest lists this
# file's sha256.
#
# When ONIE runs the resulting .bin file, this script:
#   1. Extracts the tar to a tmpfs directory
#   2. Checks every member against installer/manifest.json
#   3. Runs installer/install.sh
#
# The trick: this file is both a shell script AND a binary archive.
# The shell only sees the text up to "exit 0". The tar data after
# exit_marker is invisible to the shell interpreter — it never tries
# to parse it. The script reads its own bytes (via $0) to extract
# that tar data using tail.
#

set -e

echo "Arete NOS ONIE installer"
echo "========================"
echo ""

# --- Step 1: Find where the tar payload starts ---
#
# grep -n finds the line number of "exit_marker" in this script ($0).
# We add 1 because the tar data starts on the NEXT line.
# This is how self-extracting archives work on Unix — the script
# can read itself as a file and skip past its own source code.

marker_line=$(grep -n '^exit_marker$' "$0" | head -1 | cut -d: -f1)
if [ -z "$marker_line" ]; then
    echo "FATAL: Could not find exit_marker in installer" >&2
    exit 1
fi
payload_start=$((marker_line + 1))

# --- Step 2: Extract the payload to a temp directory ---
#
# mktemp -d creates a unique temporary directory in /tmp.
# ONIE runs from RAM (tmpfs), so /tmp has limited space — but our
# payload is only the installer script + compressed rootfs, so it fits.
#
# The trap ensures cleanup even if something fails. Without it, a
# failed install would leave files filling up the tmpfs.

tmp_dir=$(mktemp -d /tmp/arete-installer.XXXXXX)
trap "rm -rf $tmp_dir" EXIT

echo -n "Extracting installer... "
# Save this script's path before we cd away
archive_path=$(realpath "$0")
cd "$tmp_dir"
# tail -n +N prints everything from line N onward: the tar data.
tail -n +"$payload_start" "$archive_path" | tar xf -
echo "OK"
echo ""

# --- Step 3: Check the payload ---
#
# Check every member against manifest.json before running any of them,
# so a corrupt download or USB copy stops here. ONIE does not check the
# signature; arete-upgrade and arete-reinstall do.

echo -n "Checking the payload against manifest.json... "
sed -n 's|^ *{"name": "\(installer/[^"/]*\)", "size": [0-9]*, "sha256": "\([0-9a-f]*\)"},*$|\2  \1|p' \
    installer/manifest.json > sums
if [ "$(wc -l < sums)" -ne 3 ] || ! sha256sum -c sums > sums.out 2>&1; then
    echo "FAILED"
    cat sums.out >&2
    echo "ERROR: the installer is corrupted. Try re-downloading or re-copying it." >&2
    exit 1
fi
echo "OK"

# --- Step 4: Hand off to the real installer ---
#
# The tar contains an installer/ directory with install.sh and the
# rootfs tarball. install.sh does all the real work: partitioning,
# formatting, extracting the OS, installing GRUB.

exec installer/install.sh

# exec replaces this process with install.sh, so we never reach here.
# But just in case:
exit 0

# Everything below this line is the binary tar payload.
# The shell never reaches here because of "exit 0" above.
# build-installer.sh appends the tar data after this marker.
exit_marker
