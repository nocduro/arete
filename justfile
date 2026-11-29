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

# Build the mlxsw firmware package
firmware:
    make firmware

# Build the firmware and areted packages
packages:
    make packages

# Build the rootfs tarball (asks for doas)
rootfs:
    make rootfs

# Delete build outputs
clean:
    make clean
