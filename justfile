# Arete build entrypoints. The recipes call make for now; make goes away
# once the build moves fully into just.

default:
    @just --list

# Build the ONIE installer, rebuilding only the stale stages
installer:
    make installer

# Build the custom kernel package
kernel:
    make kernel

# Move the kernel to a newer point release (default: the newest of its series)
kernel-bump *version:
    packages/linux-arete/bump.sh {{version}}

# Build the mlxsw firmware package
firmware:
    make firmware

# Build the firmware and areted packages
packages:
    make packages

# Build the rootfs tarball (asks for doas)
rootfs:
    make rootfs

# Fast checks, no build: package checksums, shell and Python syntax, unit tests
check:
    #!/bin/sh
    set -eu
    fail=0
    for pkg in packages/*/; do
        (cd "$pkg" && SRCDEST="$PWD/../../out/distfiles" abuild verify >/dev/null 2>&1) \
            || { echo "FAIL checksums: $pkg (run abuild checksum there)"; fail=1; }
    done
    for f in $(git ls-files '*.sh' '*/APKBUILD' '*.initd' 'rootfs/overlay/etc/init.d/*' \
               'rootfs/overlay/usr/sbin/*' rootfs/alpine-make-rootfs); do
        case "$(head -n 1 "$f")" in *bash*) shell=bash ;; *) shell=sh ;; esac
        "$shell" -n "$f" || { echo "FAIL syntax: $f"; fail=1; }
    done
    python3 -I -c 'import ast, sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]' \
        $(git ls-files '*.py') || fail=1
    if ! out=$(cd areted && cargo test --quiet 2>&1); then
        printf '%s\n' "$out" | tail -n 30
        echo "FAIL cargo test"
        fail=1
    fi
    [ "$fail" = 0 ] && echo "check: ok"
    exit "$fail"

# Create the release signing key once (never overwrites); writes its public key to keys/
release-key:
    #!/bin/sh
    set -eu
    key="$HOME/.config/arete/release.ed25519"
    if [ -e "$key" ]; then
        echo "Keeping the existing key: $key"
    else
        mkdir -p "$(dirname "$key")"
        chmod 700 "$(dirname "$key")"
        (umask 077 && openssl genpkey -algorithm ed25519 -out "$key")
        echo "Created $key"
        echo "Back it up: switches accept only updates signed by a key they already trust."
    fi
    # The key id is the first 16 hex digits of the public key's sha256.
    id=$(openssl pkey -in "$key" -pubout -outform DER | sha256sum | cut -c1-16)
    mkdir -p keys
    openssl pkey -in "$key" -pubout -out "keys/release-$id.pub"
    echo "Public key: keys/release-$id.pub (commit it)"

# Install and boot an installer in QEMU under real ONIE (default: newest in out/)
verify *installer:
    python3 -I verify/verify.py {{installer}}

# Delete build outputs
clean:
    make clean
