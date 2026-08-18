# Arete build orchestrator
#
# `make` / `make installer` rebuilds only what's stale: it walks the
# dependency graph (package sources -> apk stamps -> rootfs tarball
# -> installer .bin) and re-runs just the steps whose inputs changed.
#
# Aliases for building a single stage (these also skip when fresh):
#   make kernel      — the custom kernel package
#   make firmware    — the mlxsw firmware package
#   make packages    — firmware + areted packages
#   make rootfs      — the Alpine rootfs tarball (needs doas)
#
# Forcing a rebuild:
#   rm .build/<stamp>            — redo one package build
#   rm rootfs/arete-rootfs.tar.gz — redo the rootfs (e.g. to pick up
#                                   updated upstream Alpine packages,
#                                   which make can't see)
#   rm -rf .build                — after wiping ~/packages, so the
#                                   stamps don't claim builds exist
#
# Maintenance:
#   make kernel-sync             — pull kernel APKBUILD/patches from aports
#   make alpine-make-rootfs-sync — re-fetch the vendored rootfs tool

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

# ...but run our own recipes one at a time. Concurrent abuilds would
# race on the shared APKINDEX in $(REPODEST). Sub-makes (the kernel)
# and cargo still parallelize internally via the inherited -j.
.NOTPARALLEL:

# Pinned release of the vendored rootfs/alpine-make-rootfs tool.
# To upgrade: bump this tag, run `make alpine-make-rootfs-sync`,
# test `make rootfs`, and commit both.
AMR_VERSION := v0.8.1

# abuild output filenames embed pkgver-pkgrel, so the .apk files
# can't be make targets directly. Each package build touches a stamp
# in .build/ instead; the stamp's prerequisites are the package's
# real inputs.
STAMPS := .build

# Kernel inputs: the config for our flavor and the patches. The other
# lts.*.config files are in the APKBUILD's source= list, so touching
# them re-checksums the APKBUILD and triggers through that.
KERNEL_SRC := packages/linux-arete-lts/APKBUILD \
	packages/linux-arete-lts/arete.x86_64.config \
	$(wildcard packages/linux-arete-lts/*.patch)

FIRMWARE_SRC := $(wildcard packages/arete-firmware/*)

# The areted package builds from the source tree in this repo, so the
# apk is stale whenever the Rust source or packaging files change —
# including the local netlink crate it path-depends on.
ARETED_SRC := $(wildcard packages/areted/*) \
	areted/Cargo.toml areted/Cargo.lock areted/build.rs \
	netlink/Cargo.toml \
	$(shell find areted/src areted/static netlink/src -type f)

ROOTFS_SRC := rootfs/build-rootfs.sh rootfs/setup.sh \
	rootfs/alpine-make-rootfs ALPINE_VERSION \
	$(shell find rootfs/overlay -type f)

ONIE_SRC := onie/build-installer.sh onie/install.sh onie/sharch_body.sh

.PHONY: all kernel firmware packages rootfs installer clean \
	kernel-sync alpine-make-rootfs-sync

all: installer

kernel: $(STAMPS)/kernel
firmware: $(STAMPS)/firmware
packages: $(STAMPS)/firmware $(STAMPS)/areted
rootfs: $(ROOTFS_TARBALL)
installer: $(STAMPS)/installer

$(STAMPS):
	mkdir -p $@

$(STAMPS)/firmware: $(FIRMWARE_SRC) | $(STAMPS)
	cd packages/arete-firmware && REPODEST=$(REPODEST) abuild -r
	touch $@

# arete-firmware is in the kernel's makedepends (the sync script
# rewrites upstream's linux-firmware-any), so build it first.
$(STAMPS)/kernel: $(STAMPS)/firmware $(KERNEL_SRC) | $(STAMPS)
	cd packages/linux-arete-lts && REPODEST=$(REPODEST) \
		DISTFILES_MIRROR=$(DISTFILES_MIRROR) FLAVOR=arete abuild -r
	touch $@

# arete-fwcheck is excluded until it's ready — build it manually
# with: cd packages/arete-fwcheck && REPODEST=$(REPODEST) abuild -r
# -f: make is the freshness checker. areted builds from ../../areted,
# which is outside source=, so without -f abuild sees the existing
# $pkgver-r$pkgrel.apk and skips ("Package is up to date").
$(STAMPS)/areted: $(ARETED_SRC) | $(STAMPS)
	cd packages/areted && REPODEST=$(REPODEST) abuild -f -r
	touch $@

$(ROOTFS_TARBALL): $(STAMPS)/kernel $(STAMPS)/firmware $(STAMPS)/areted \
		$(ROOTFS_SRC)
	cd rootfs && $(DOAS) ./build-rootfs.sh

# The .bin name is date-stamped, so the target is a stamp, not the
# file. If you delete a .bin without touching anything else, remove
# .build/installer too so make rebuilds it.
$(STAMPS)/installer: $(ROOTFS_TARBALL) $(ONIE_SRC) | $(STAMPS)
	cd onie && ./build-installer.sh ../$(ROOTFS_TARBALL)
	touch $@

clean:
	rm -f $(ROOTFS_TARBALL) onie/onie-installer-arete-x86_64-*.bin
	rm -rf $(STAMPS)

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
