#!/bin/sh
# Input-hash stamps for the justfile.
#
#   stamp.sh check  STAMP INPUT...   exit 0 if STAMP matches the inputs
#   stamp.sh record STAMP INPUT...   write the inputs' hash to STAMP
#
# The hash covers the names and contents of every file in the INPUTs
# (files, or directories taken whole), so a changed, added, removed or
# renamed file makes a stage stale; mtimes do not matter.

set -eu

mode=$1 stamp=$2
shift 2
hash=$(find "$@" -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
case "$mode" in
    check) [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$hash" ] ;;
    record) mkdir -p "$(dirname "$stamp")" && echo "$hash" > "$stamp" ;;
    *) echo "usage: $0 check|record STAMP INPUT..." >&2; exit 2 ;;
esac
