#!/bin/sh
# Move the kernel to another point release of its LTS series.
#
# Usage: ./bump.sh [version]    (default: the newest release of the series)
#
# Sets pkgver and resets pkgrel, records the tarball's sha512 after
# checking its sha256 against kernel.org's sha256sums.asc, and lists the
# config options that are new since the version being replaced.

set -eu

pkg_dir="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$pkg_dir/../.." && pwd)"
export SRCDEST="$repo_root/out/distfiles"
cd "$pkg_dir"

current=$(sed -n 's/^pkgver=//p' APKBUILD)
series=${current%.*}
major=${current%%.*}

if [ $# -ge 1 ]; then
    new=$1
else
    new=$(curl -sfL https://www.kernel.org/releases.json \
        | grep -o "\"version\": *\"$series\.[0-9]*\"" \
        | grep -o "$series\.[0-9]*" | sort -V | tail -1)
fi
case "$new" in
    "$series".*) ;;
    *) echo "ERROR: '$new' is not a $series release" >&2; exit 1 ;;
esac
if [ "$new" = "$current" ]; then
    echo "linux-arete is already at $new"
    exit 0
fi
echo "linux-arete: $current -> $new"

cp APKBUILD APKBUILD.orig
sed -i -e "s/^pkgver=.*/pkgver=$new/" -e "s/^pkgrel=.*/pkgrel=0/" APKBUILD
abuild checksum

tarball="linux-$new.tar.xz"
expected=$(curl -sfL "https://cdn.kernel.org/pub/linux/kernel/v$major.x/sha256sums.asc" \
    | awk -v f="$tarball" '$2 == f { print $1 }')
actual=$(sha256sum "$SRCDEST/$tarball" | cut -d' ' -f1)
if [ -z "$expected" ] || [ "$actual" != "$expected" ]; then
    echo "ERROR: $tarball sha256 is $actual, kernel.org lists '${expected}'" >&2
    mv APKBUILD.orig APKBUILD
    rm -f "$SRCDEST/$tarball"
    exit 1
fi
rm APKBUILD.orig
echo "sha256 matches kernel.org: $actual"

# New options: listnewconfig of the new source against the expanded
# config from the package built for the old version.
alpine=$(cat "$repo_root/ALPINE_VERSION")
old_apk=$(ls "$repo_root/out/v$alpine/packages/x86_64/linux-arete-$current"-r*.apk 2>/dev/null | tail -1)
if [ -z "$old_apk" ]; then
    echo "No linux-arete-$current package in out/, so no list of new options."
else
    work="$repo_root/out/kernel-bump"
    rm -rf "$work"
    mkdir -p "$work/build"
    member=$(tar -tzf "$old_apk" 2>/dev/null | grep '^boot/config-' | head -1)
    tar -xzOf "$old_apk" "$member" > "$work/build/.config"
    tar -xJf "$SRCDEST/$tarball" -C "$work"
    echo ""
    echo "Options new since $current (each will take its default):"
    make -s -C "$work/linux-$new" O="$work/build" ARCH=x86_64 listnewconfig
    rm -rf "$work"
fi

echo ""
echo "Next: just kernel, just installer, just verify"
