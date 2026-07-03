# Arete build orchestrator
#
# Typical flow:
#   make kernel      — build the custom kernel package (slow, ~hours)
#   make packages    — build the other arete packages
#   make rootfs      — build the Alpine rootfs tarball (needs doas)
#   make installer   — wrap the rootfs into an ONIE installer .bin
#
# Maintenance:
#   make kernel-sync             — pull kernel APKBUILD/patches from aports
#   make alpine-make-rootfs-sync — re-fetch the vendored rootfs tool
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

# Source-download fallback for abuild. kernel.org removed the
# pre-generated patch-x.y.z.xz files it used to host; Alpine's
# distfiles mirror still carries everything (stored under abuild's
# local filename), so abuild tries here first.
DISTFILES_MIRROR := https://distfiles.alpinelinux.org/distfiles/v$(ALPINE_VERSION)

# Parallelize with all cores. make exports MAKEFLAGS (with the -j
# jobserver) into every recipe's environment, and the kernel's own
# make inherits it — without this, `make kernel` builds with -j1.
# Same effect as running `make kernel -j$(nproc)` by hand.
MAKEFLAGS += --jobs=$(shell nproc)

# Pinned release of the vendored rootfs/alpine-make-rootfs tool.
# To upgrade: bump this tag, run `make alpine-make-rootfs-sync`,
# test `make rootfs`, and commit both.
AMR_VERSION := v0.8.1

.PHONY: all kernel packages rootfs installer clean \
	kernel-sync alpine-make-rootfs-sync

all: installer

kernel:
	cd packages/linux-arete-lts && REPODEST=$(REPODEST) \
		DISTFILES_MIRROR=$(DISTFILES_MIRROR) FLAVOR=arete abuild -r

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

# Sync the kernel APKBUILD + patches from upstream aports (branch
# from the ALPINE_VERSION file) and refresh checksums, which
# downloads the new kernel source tarball. The remaining steps are
# interactive by design: reviewing the diff and answering new
# kernel config options.
kernel-sync:
	cd packages/linux-arete-lts && ./sync-upstream.sh
	cd packages/linux-arete-lts && \
		DISTFILES_MIRROR=$(DISTFILES_MIRROR) FLAVOR=arete abuild checksum
	@echo ""
	@echo "Next steps:"
	@echo "  1. Review the changes:  git diff packages/linux-arete-lts"
	@echo "  2. Answer new kernel config options:"
	@echo "     cd packages/linux-arete-lts && FLAVOR=arete abuild updateconfigs"
	@echo "  3. Re-checksum the modified config:"
	@echo "     cd packages/linux-arete-lts && FLAVOR=arete abuild checksum"
	@echo "  4. Rebuild: make kernel"

# Re-fetch the vendored alpine-make-rootfs at the pinned AMR_VERSION.
# Downloads to a temp name first so a failed fetch can't truncate
# the working copy.
alpine-make-rootfs-sync:
	curl -sfL https://raw.githubusercontent.com/alpinelinux/alpine-make-rootfs/$(AMR_VERSION)/alpine-make-rootfs \
		-o rootfs/alpine-make-rootfs.new
	chmod 755 rootfs/alpine-make-rootfs.new
	mv rootfs/alpine-make-rootfs.new rootfs/alpine-make-rootfs
	@rootfs/alpine-make-rootfs --version
