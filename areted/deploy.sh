#!/bin/sh
# Build areted in release mode, kill any running instance on the switch,
# copy the new binary over, then run it with a TTY so Ctrl-C kills the
# remote process and returns you to this shell.
set -eu

SWITCH=root@192.168.0.127
DEST=/root/areted

cd "$(dirname "$0")"

echo "==> cargo build --release"
cargo build --release

echo "==> killing running areted on $SWITCH (if any)"
ssh "$SWITCH" 'pkill -x areted || true'

echo "==> scp target/release/areted -> $SWITCH:$DEST"
scp target/release/areted "$SWITCH:$DEST"

echo "==> running on $SWITCH (Ctrl-C to stop and return to dev shell)"
exec ssh -t "$SWITCH" 'cd /root && ./areted'
