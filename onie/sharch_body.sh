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
# This file is a template. build-installer.sh does two things to it:
#   1. Replaces %%IMAGE_SHA1%% with the real SHA1 hash of the payload
#   2. Appends the tar payload after the exit_marker line at the bottom
#
# When ONIE runs the resulting .bin file, this script:
#   1. Computes SHA1 of the bytes after exit_marker (the tar payload)
#   2. Compares it against the embedded hash — catches corrupt downloads/USB
#   3. Extracts the tar to a tmpfs directory
#   4. Runs installer/install.sh from the extracted payload
#
# The trick: this file is both a shell script AND a binary archive.
# The shell only sees the text up to "exit 0". The tar data after
# exit_marker is invisible to the shell interpreter — it never tries
# to parse it. The script reads its own bytes (via $0) to extract
# that tar data using tail.
#

set -e

# The build script substitutes this placeholder with the real hash
image_sha1="%%IMAGE_SHA1%%"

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

# --- Step 2: Verify the payload checksum ---
#
# tail -n +N prints everything from line N onward — so this extracts
# just the binary tar data. We pipe it through sha1sum to get a hash.
#
# Why SHA1: it's fast, available everywhere (even BusyBox), and we're
# checking for accidental corruption not malicious tampering.

echo -n "Verifying image checksum... "
actual_sha1=$(tail -n +"$payload_start" "$0" | sha1sum | awk '{print $1}')

if [ "$actual_sha1" != "$image_sha1" ]; then
    echo "FAILED"
    echo ""
    echo "ERROR: Checksum mismatch — the installer image is corrupted." >&2
    echo "  Expected: $image_sha1" >&2
    echo "  Got:      $actual_sha1" >&2
    echo "" >&2
    echo "Try re-downloading or re-copying the installer." >&2
    exit 1
fi
echo "OK"

# --- Step 3: Extract the payload to a temp directory ---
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
tail -n +"$payload_start" "$archive_path" | tar xf -
echo "OK"
echo ""

# --- Step 4: Hand off to the real installer ---
#
# The tar contains an installer/ directory with install.sh and the
# rootfs tarball. install.sh does all the real work: partitioning,
# formatting, extracting the OS, installing GRUB.

if [ ! -x installer/install.sh ]; then
    echo "FATAL: install.sh not found in payload" >&2
    exit 1
fi

exec installer/install.sh

# exec replaces this process with install.sh, so we never reach here.
# But just in case:
exit 0

# Everything below this line is the binary tar payload.
# The shell never reaches here because of "exit 0" above.
# build-installer.sh appends the tar data after this marker.
exit_marker
