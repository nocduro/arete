#!/bin/sh
# Sync APKBUILD and patches from Alpine's upstream linux-lts package.
#
# The Alpine release version (e.g. 3.23) is read from the
# ALPINE_VERSION file at the repo root, which maps to an aports branch.
#
# Usage:
#   cd packages/linux-arete-lts
#   ./sync-upstream.sh
#
# After syncing, review changes and rebuild with:
#   FLAVOR=arete abuild checksum
#   FLAVOR=arete abuild updateconfigs
#   FLAVOR=arete abuild -r

set -eu

PKG_DIR="$(cd "$(dirname "$0")" && pwd)"
RELEASE="$(cat "$PKG_DIR/../../ALPINE_VERSION" 2>/dev/null || true)"
if [ -z "$RELEASE" ]; then
    echo "ERROR: Could not read ALPINE_VERSION file at repo root." >&2
    exit 1
fi

APORTS_BRANCH="${RELEASE}-stable"
APORTS_BASE="https://gitlab.alpinelinux.org/alpine/aports/-/raw/${APORTS_BRANCH}/main/linux-lts"

echo "Package dir:    $PKG_DIR"
echo "Alpine release: $RELEASE"
echo "Aports branch:  $APORTS_BRANCH"
echo ""

cd "$PKG_DIR"

# Fetch the upstream APKBUILD to a temp file so we can extract the source list
echo "Fetching APKBUILD..."
curl -sfL "$APORTS_BASE/APKBUILD" -o APKBUILD.upstream
if [ ! -s APKBUILD.upstream ]; then
    echo "ERROR: Failed to fetch APKBUILD from $APORTS_BASE/APKBUILD" >&2
    rm -f APKBUILD.upstream
    exit 1
fi

# Extract patch and config filenames from the source= block.
# The closing " is indented, so match it with optional leading whitespace.
_source_block=$(sed -n '/^source="/,/^[[:space:]]*"$/p' APKBUILD.upstream)

patches=$(echo "$_source_block" \
    | sed 's/^[[:space:]]*//' \
    | grep '\.patch$' \
    | sort)

configs=$(echo "$_source_block" \
    | sed 's/^[[:space:]]*//' \
    | grep '\.config$' \
    | sort)

# Download patches
echo ""
echo "Syncing patches..."
for patch in $patches; do
    echo "  $patch"
    curl -sfL "$APORTS_BASE/$patch" -o "$patch"
done

# Remove local patches that are no longer in upstream
for local_patch in *.patch; do
    [ -f "$local_patch" ] || continue
    if ! echo "$patches" | grep -qx "$local_patch"; then
        echo "  Removing $local_patch (no longer in upstream)"
        rm "$local_patch"
    fi
done

# Download upstream configs (needed for abuild checksum, gitignored)
echo ""
echo "Syncing upstream configs..."
for config in $configs; do
    echo "  $config"
    curl -sfL "$APORTS_BASE/$config" -o "$config"
done

# Patch the APKBUILD for our needs before installing it.
#
# Replace the firmware dependency: upstream uses linux-firmware-any,
# which apk resolves to the full linux-firmware metapackage (~300MB
# of wifi/bluetooth/GPU firmware). arete-firmware ships only the
# blobs the mlxsw driver declares (see packages/arete-firmware).
#
# The dependency carries a minimum version because rootfs/setup.sh
# only checks the two agree at image build time. A switch running
# `apk upgrade` has no such check, and a kernel that lands without
# the firmware rev it declares gives you an mlxsw driver that cannot
# load firmware — dead ports on a box that otherwise looks healthy.
# The pin makes apk refuse that combination on the switch itself.
#
# Read from the firmware package rather than hardcoded here so the
# two cannot drift. Note this pins to whatever firmware exists at
# sync time: if a kernel bump makes setup.sh's modinfo check fail,
# bump arete-firmware's pkgver (not just pkgrel — apk can express a
# minimum on pkgver only) and re-run this script.
fw_apkbuild="$PKG_DIR/../arete-firmware/APKBUILD"
fw_ver="$(sed -n 's/^pkgver=//p' "$fw_apkbuild" 2>/dev/null || true)"
if [ -z "$fw_ver" ]; then
    echo "ERROR: could not read pkgver from $fw_apkbuild" >&2
    rm -f APKBUILD.upstream
    exit 1
fi
sed -i "s/linux-firmware-any/arete-firmware>=$fw_ver/" APKBUILD.upstream
echo "Firmware dependency pinned to arete-firmware>=$fw_ver"

# Install the patched APKBUILD
mv APKBUILD.upstream APKBUILD

# Show what the upstream version is now. The remaining update
# steps (checksums, config review, build) are driven by
# `make kernel-sync` at the repo root.
new_pkgver=$(sed -n 's/^pkgver=//p' APKBUILD)
echo ""
echo "Synced to linux-lts $new_pkgver"
