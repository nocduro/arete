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
# Every output lands in out/ (gitignored). Forcing a rebuild:
#   rm out/v<release>/stamps/<stamp> — redo one package build
#   rm out/arete-rootfs.tar.gz       — redo the rootfs (e.g. to pick up
#                                      updated upstream Alpine packages,
#                                      which make can't see)
#
# Maintenance:
#   make kernel-sync             — pull kernel APKBUILD/patches from aports
#   make alpine-make-rootfs-sync — re-fetch the vendored rootfs tool

# Single source of truth for the Alpine release, shared with
# rootfs/build-rootfs.sh and packages/*/linux-arete-lts/sync-upstream.sh
ALPINE_VERSION := $(shell cat ALPINE_VERSION)
OUT            := $(CURDIR)/out
ROOTFS_TARBALL := $(OUT)/arete-rootfs.tar.gz
DOAS           ?= doas

# Names a build: UTC date plus git describe, with -dirty for an
# uncommitted tree. Recorded in the image's /etc/arete-release when
# the rootfs is built, and used in the installer's file name.
BUILD_ID := $(shell date -u +%Y%m%d)-$(shell git describe --always --dirty)

# abuild writes packages to $REPODEST/<reponame>/<arch>, where
# <reponame> is the parent directory of the package dir — here,
# "packages". The result is out/v<release>/packages/x86_64.
REPODEST  := $(OUT)/v$(ALPINE_VERSION)
LOCAL_REPO := $(REPODEST)/packages

# abuild's source download cache.
SRCDEST := $(OUT)/distfiles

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
# instead; the stamp's prerequisites are the package's real inputs.
# Stamps sit beside the packages they describe, so deleting the repo
# or changing ALPINE_VERSION also resets them.
STAMPS := $(REPODEST)/stamps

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
	cd packages/arete-firmware && REPODEST=$(REPODEST) SRCDEST=$(SRCDEST) abuild -r
	touch $@

# arete-firmware is in the kernel's makedepends (the sync script
# rewrites upstream's linux-firmware-any), so build it first.
$(STAMPS)/kernel: $(STAMPS)/firmware $(KERNEL_SRC) | $(STAMPS)
	cd packages/linux-arete-lts && REPODEST=$(REPODEST) SRCDEST=$(SRCDEST) \
		DISTFILES_MIRROR=$(DISTFILES_MIRROR) FLAVOR=arete abuild -r
	touch $@

# arete-fwcheck is excluded until it's ready — build it manually
# with: cd packages/arete-fwcheck && REPODEST=$(REPODEST) SRCDEST=$(SRCDEST) abuild -r
# -f: make is the freshness checker. areted builds from ../../areted,
# which is outside source=, so without -f abuild sees the existing
# $pkgver-r$pkgrel.apk and skips ("Package is up to date").
$(STAMPS)/areted: $(ARETED_SRC) | $(STAMPS)
	cd packages/areted && REPODEST=$(REPODEST) SRCDEST=$(SRCDEST) abuild -f -r
	touch $@

$(ROOTFS_TARBALL): $(STAMPS)/kernel $(STAMPS)/firmware $(STAMPS)/areted \
		$(ROOTFS_SRC)
	$(DOAS) rootfs/build-rootfs.sh $(LOCAL_REPO) $@ $(BUILD_ID)

# The .bin is named by the build id inside the rootfs, so the target
# is a stamp, not the file. If you delete a .bin without touching
# anything else, remove the installer stamp too so make rebuilds it.
$(STAMPS)/installer: $(ROOTFS_TARBALL) $(ONIE_SRC) | $(STAMPS)
	onie/build-installer.sh $(ROOTFS_TARBALL) $(OUT)
	touch $@

# Keeps out/distfiles, so the next build doesn't re-download sources.
clean:
	rm -f $(ROOTFS_TARBALL) $(OUT)/onie-installer-arete-x86_64-*.bin
	rm -rf $(OUT)/v*/

# Sync the kernel APKBUILD + patches from upstream aports (branch
# from the ALPINE_VERSION file) and refresh checksums, which
# downloads the new kernel source tarball. The remaining steps are
# interactive by design: reviewing the diff and answering new
# kernel config options.
kernel-sync:
	cd packages/linux-arete-lts && ./sync-upstream.sh
	cd packages/linux-arete-lts && SRCDEST=$(SRCDEST) \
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
