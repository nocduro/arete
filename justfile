# Arete build entrypoints. Each build stage is skipped while its stamp
# (tools/stamp.sh) matches the sha256 of its inputs; delete
# out/v<release>/stamps/<stage> to force one. Upstream Alpine package
# updates are not inputs: delete out/arete-rootfs.tar.gz to pick them up.

alpine_version := `cat ALPINE_VERSION`
out := justfile_directory() / "out"
# abuild writes to $REPODEST/<parent dir name>/<arch>: out/v<release>/packages/x86_64.
repodest := out / "v" + alpine_version
stamps := repodest / "stamps"
srcdest := out / "distfiles"
doas := env_var_or_default("DOAS", "doas")

kernel_inputs := "packages/linux-arete/APKBUILD packages/linux-arete/arete.x86_64.config packages/linux-arete/check-config.sh"
areted_inputs := "packages/areted areted/Cargo.toml areted/Cargo.lock areted/build.rs areted/src areted/static keys netlink/Cargo.toml netlink/src"
rootfs_inputs := "rootfs/build-rootfs.sh rootfs/setup.sh rootfs/overlay ALPINE_VERSION"
onie_inputs := "onie/build-installer.sh onie/install.sh onie/grub.cfg"

default:
    @just --list

# Build the ONIE installer, rebuilding only the stale stages
installer: rootfs
    #!/bin/sh
    set -eu
    id=$(tar -xzOf {{out}}/arete-rootfs.tar.gz ./etc/arete-release | sed -n 's/^ARETE_BUILD_ID=//p')
    if [ -f "{{out}}/onie-installer-arete-x86_64-$id.bin" ] \
        && tools/stamp.sh check {{stamps}}/installer {{stamps}}/rootfs {{onie_inputs}}; then
        echo "installer: up to date ({{out}}/onie-installer-arete-x86_64-$id.bin)"; exit 0
    fi
    onie/build-installer.sh {{out}}/arete-rootfs.tar.gz {{out}}
    tools/stamp.sh record {{stamps}}/installer {{stamps}}/rootfs {{onie_inputs}}

# Build the rootfs tarball (asks for doas)
rootfs: kernel firmware areted
    #!/bin/sh
    set -eu
    inputs="{{rootfs_inputs}} {{stamps}}/kernel {{stamps}}/firmware {{stamps}}/areted"
    if [ -f {{out}}/arete-rootfs.tar.gz ] && tools/stamp.sh check {{stamps}}/rootfs $inputs; then
        echo "rootfs: up to date"; exit 0
    fi
    # The build id: UTC date plus git describe, -dirty for an uncommitted tree.
    id="$(date -u +%Y%m%d)-$(git describe --always --dirty)"
    {{doas}} rootfs/build-rootfs.sh {{repodest}}/packages {{out}}/arete-rootfs.tar.gz "$id"
    tools/stamp.sh record {{stamps}}/rootfs $inputs

# Build the custom kernel package
kernel:
    #!/bin/sh
    set -eu
    tools/stamp.sh check {{stamps}}/kernel {{kernel_inputs}} && { echo "kernel: up to date"; exit 0; }
    # -f: abuild cannot see the config change, so it would skip as "up to date".
    (cd packages/linux-arete && REPODEST={{repodest}} SRCDEST={{srcdest}} abuild -f -r)
    tools/stamp.sh record {{stamps}}/kernel {{kernel_inputs}}

# Move the kernel to a newer point release (default: the newest of its series)
kernel-bump *version:
    packages/linux-arete/bump.sh {{version}}

# Build the mlxsw firmware package
firmware:
    #!/bin/sh
    set -eu
    tools/stamp.sh check {{stamps}}/firmware packages/arete-firmware && { echo "firmware: up to date"; exit 0; }
    (cd packages/arete-firmware && REPODEST={{repodest}} SRCDEST={{srcdest}} abuild -r)
    tools/stamp.sh record {{stamps}}/firmware packages/arete-firmware

# Build the areted package
areted:
    #!/bin/sh
    set -eu
    tools/stamp.sh check {{stamps}}/areted {{areted_inputs}} && { echo "areted: up to date"; exit 0; }
    # -f: areted builds from ../../areted, outside source=, so abuild would
    # skip it as "up to date". CARGO_HOME: abuild's default is its tmpdir,
    # deleted after every build.
    (cd packages/areted && REPODEST={{repodest}} SRCDEST={{srcdest}} CARGO_HOME={{out}}/cargo abuild -f -r)
    tools/stamp.sh record {{stamps}}/areted {{areted_inputs}}

# Build the firmware and areted packages
packages: firmware areted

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
               'rootfs/overlay/usr/sbin/*'); do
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

# Delete build outputs; keeps out/distfiles and out/cargo, so nothing is downloaded again
clean:
    rm -f {{out}}/arete-rootfs.tar.gz {{out}}/onie-installer-arete-x86_64-*.bin
    rm -rf {{repodest}}
