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
#   make alpine-make-rootfs-sync — re-fetch the vendored rootfs tool

# Single source of truth for the Alpine release, shared with
# rootfs/build-rootfs.sh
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

KERNEL_SRC := packages/linux-arete/APKBUILD \
	packages/linux-arete/arete.x86_64.config \
	packages/linux-arete/check-config.sh

FIRMWARE_SRC := $(wildcard packages/arete-firmware/*)

# The areted package builds from the source tree in this repo, so the
# apk is stale whenever the Rust source or packaging files change —
# including the local netlink crate it path-depends on.
ARETED_SRC := $(wildcard packages/areted/*) \
	areted/Cargo.toml areted/Cargo.lock areted/build.rs \
	$(wildcard keys/release-*.pub) \
	netlink/Cargo.toml \
	$(shell find areted/src areted/static netlink/src -type f)

ROOTFS_SRC := rootfs/build-rootfs.sh rootfs/setup.sh \
	rootfs/alpine-make-rootfs ALPINE_VERSION \
	$(shell find rootfs/overlay -type f)

ONIE_SRC := onie/build-installer.sh onie/install.sh onie/grub.cfg onie/sharch_body.sh

.PHONY: all kernel firmware packages rootfs installer clean \
	alpine-make-rootfs-sync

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

# -f: make is the freshness checker. The config is read from the
# package dir rather than source=, so abuild can't see it change and
# would skip the build as "up to date".
$(STAMPS)/kernel: $(KERNEL_SRC) | $(STAMPS)
	cd packages/linux-arete && REPODEST=$(REPODEST) SRCDEST=$(SRCDEST) abuild -f -r
	touch $@

# arete-fwcheck is excluded until it's ready — build it manually
# with: cd packages/arete-fwcheck && REPODEST=$(REPODEST) SRCDEST=$(SRCDEST) abuild -r
# -f: make is the freshness checker. areted builds from ../../areted,
# which is outside source=, so without -f abuild sees the existing
# $pkgver-r$pkgrel.apk and skips ("Package is up to date").
# CARGO_HOME: abuild defaults it to its tmpdir, which it deletes after
# every build, so each build would download every crate again.
$(STAMPS)/areted: $(ARETED_SRC) | $(STAMPS)
	cd packages/areted && REPODEST=$(REPODEST) SRCDEST=$(SRCDEST) \
		CARGO_HOME=$(OUT)/cargo abuild -f -r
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

# Re-fetch the vendored alpine-make-rootfs at the pinned AMR_VERSION.
# Downloads to a temp name first so a failed fetch can't truncate
# the working copy.
alpine-make-rootfs-sync:
	curl -sfL https://raw.githubusercontent.com/alpinelinux/alpine-make-rootfs/$(AMR_VERSION)/alpine-make-rootfs \
		-o rootfs/alpine-make-rootfs.new
	chmod 755 rootfs/alpine-make-rootfs.new
	mv rootfs/alpine-make-rootfs.new rootfs/alpine-make-rootfs
	@rootfs/alpine-make-rootfs --version
