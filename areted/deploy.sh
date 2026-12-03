#!/bin/sh
# Build areted in release mode, stop the boot service on the switch
# (supervise-daemon would respawn it if we just pkill'd), replace the
# installed binary, then run it in the foreground from /mnt/config/areted so it
# uses the real config. Ctrl-C kills the dev process and returns you to
# this shell; the boot service stays stopped between deploy iterations —
# `service areted start` on the switch when you're done.
set -eu

SWITCH=root@192.168.0.236
DEST=/usr/sbin/areted

cd "$(dirname "$0")"

echo "==> cargo build --release"
cargo build --release

echo "==> stopping areted service on $SWITCH"
ssh "$SWITCH" 'rc-service areted stop || true'

echo "==> scp target/release/areted -> $SWITCH:$DEST"
# Copy to a temp name and mv into place so an interrupted transfer can't
# leave a truncated binary at the path the boot service runs.
scp target/release/areted "$SWITCH:$DEST.new"
ssh "$SWITCH" "mv $DEST.new $DEST"

echo "==> running on $SWITCH (Ctrl-C to stop and return here; service stays stopped)"
exec ssh -t "$SWITCH" "cd /mnt/config/areted && $DEST"
