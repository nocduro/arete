# Arete - network switch operating system

Arete is a basic ONIE operating system Mellanox switches.

Based on [Alpine](https://alpinelinux.org) for the operating system, and a rust based daemon for web management and config management.

## Installation

## Usage

## Project structure

* `areted` daemon for managing configuration, and running the webserver written in rust
* onie - building the base operating system
* packages - alpine packaging for `areted`, other packages, and custom kernel with mellanox drivers added

## Building

* (Optional) If building your own kernel and/or `areted`, build the packages first. Otherwise, you can use the pre-built packages on https://apk.shadowinter.net (available over IPv6 only)

```sh
# this will generate a ~/packages folder on your machine with the APK repository
apk add alpine-sdk openssl

# Generate signing keys (only needed once):
abuild-keygen -a -i

# change to the Alpine version you want to build packages for. e.g., 3.23
cd packages/3.23

# build the kernel, see linux-arete-lts/README.md for other kernel build information
cd linux-arete-lts
FLAVOR=arete abuild -r

# build areted package 
cd ../areted
abuild -r
```

* Build the rootfs

```sh
cd rootfs
doas ./build-rootfs.sh
# outputs arete-rootfs-YYYYMMDD.tar.gz in the rootfs directory
```

* Package our rootfs into an ONIE installer

```sh
cd onie
# replace arete-rootfs-20260330.tar.gz with the filename of the built rootfs
./build-installer.sh ../rootfs/arete-rootfs-20260330.tar.gz

# produces onie-installer-arete-x86_64-YYYYMMDD.bin in the onie directory.
# rename to a standard ONIE name so it is automatically installed
mv onie-installer-arete-x86_64-YYYYMMDD.bin onie-installer-x86_64

# copy the installer to a USB drive and select ONIE Install in GRUB
```
