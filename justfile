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

# Install and boot an installer in QEMU under real ONIE (default: newest in out/)
verify *installer:
    python3 -I verify/verify.py {{installer}}

# Delete build outputs
clean:
    make clean
