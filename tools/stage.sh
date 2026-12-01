#!/bin/sh
# Build stages for the justfile: skip what is unchanged, and time the rest.
#
#   stage.sh run NAME OUTPUT INPUT... -- COMMAND...
#   stage.sh report NAME...
#
# run: the stage is up to date while OUTPUT exists ("-" for none) and
# $STAMPS/NAME holds the sha256 of the INPUT files' names and contents
# (files, or directories taken whole). Otherwise COMMAND runs and the
# stamp is written. Either way $TIMINGS/NAME says what happened this
# time: the build's duration, "up to date", or "failed after".
#
# report: print those lines for the stages named.

set -eu

# Print a duration in seconds as 5m35s, or 2s.
duration() {
    if [ "$1" -ge 60 ]; then echo "$(($1 / 60))m$(($1 % 60))s"; else echo "$1s"; fi
}

case "$1" in
    report)
        shift
        echo ""
        echo "Stages:"
        for name in "$@"; do
            printf '  %-10s %s\n' "$name" "$(cat "$TIMINGS/$name" 2>/dev/null || echo "not run")"
        done
        exit 0
        ;;
    run) ;;
    *) echo "usage: $0 run NAME OUTPUT INPUT... -- COMMAND... | report NAME..." >&2; exit 2 ;;
esac

name=$2 output=$3
shift 3
inputs=""
while [ "$1" != "--" ]; do
    inputs="$inputs $1"
    shift
done
shift
mkdir -p "$STAMPS" "$TIMINGS"

# shellcheck disable=SC2086
hash=$(find $inputs -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
if { [ "$output" = - ] || [ -e "$output" ]; } && [ "$(cat "$STAMPS/$name" 2>/dev/null)" = "$hash" ]; then
    echo "up to date" > "$TIMINGS/$name"
    echo ">>> $name: up to date"
    exit 0
fi

start=$(date +%s)
if ! "$@"; then
    echo "failed after $(duration $(($(date +%s) - start)))" > "$TIMINGS/$name"
    exit 1
fi
echo "$hash" > "$STAMPS/$name"
took=$(duration $(($(date +%s) - start)))
echo "$took" > "$TIMINGS/$name"
echo ">>> $name: built in $took"
