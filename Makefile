# Arete build orchestrator
#
# Typical flow:
#   make kernel      — build the custom kernel package (slow, ~hours)
#   make packages    — build the other arete packages
#   make rootfs      — build the Alpine rootfs tarball (needs doas)
#   make installer   — wrap the rootfs into an ONIE installer .bin
#
# `make` / `make all` builds the installer, building the rootfs
# first if the tarball is missing. Packages are built separately
# because the kernel takes hours and rarely changes.

# Single source of truth for the Alpine release, shared with
# rootfs/build-rootfs.sh and packages/*/linux-arete-lts/sync-upstream.sh
ALPINE_VERSION := $(shell cat ALPINE_VERSION)
ROOTFS_TARBALL := rootfs/arete-rootfs.tar.gz
DOAS           ?= doas

# abuild writes packages to $REPODEST/<reponame>/<arch>, where
# <reponame> is the parent directory of the package dir — here,
# "packages". The result is ~/packages/v3.23/packages/x86_64,
# matching the hosted repo convention /v<release>/<repo>/<arch>.
# build-rootfs.sh expects this same path (LOCAL_REPO).
REPODEST := $(HOME)/packages/v$(ALPINE_VERSION)

.PHONY: all kernel packages rootfs installer clean

all: installer

kernel:
	cd packages/linux-arete-lts && REPODEST=$(REPODEST) FLAVOR=arete abuild -r

# arete-fwcheck is excluded until it's ready — build it manually
# with: cd packages/arete-fwcheck && REPODEST=$(REPODEST) abuild -r
packages:
	cd packages/areted && REPODEST=$(REPODEST) abuild -r

# Phony target: always rebuilds the rootfs.
rootfs:
	cd rootfs && $(DOAS) ./build-rootfs.sh

# File rule: only builds the rootfs if the tarball doesn't exist.
# Run `make rootfs` to force a rebuild after changing its inputs.
$(ROOTFS_TARBALL):
	cd rootfs && $(DOAS) ./build-rootfs.sh

installer: $(ROOTFS_TARBALL)
	cd onie && ./build-installer.sh ../$(ROOTFS_TARBALL)

clean:
	rm -f $(ROOTFS_TARBALL) onie/onie-installer-arete-x86_64-*.bin
