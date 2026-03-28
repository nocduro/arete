In a typical workflow when bumping the kernel version:

  1. Update pkgver in the APKBUILD
  2. abuild checksum — update hashes for new sources
  3. abuild prepare — unpack and patch
  4. abuild updateconfigs — handle new config knobs
  5. abuild -r — full build

The -K flag (abuild -r -K) keeps src/ and pkg/ around after the build — normally they get cleaned up.

Modify kernel config after `abuild -r -K` in directory that contains APKBUILD:

```bash
make -C src/linux-6.18 O="$(pwd)/src/build-lts.x86_64" ARCH=x86_64 menuconfig

# then copy back:
make -C src/linux-6.18 O="$(pwd)/src/build-lts.x86_64" ARCH=x86_64 savedefconfig
cp src/build-lts.x86_64/defconfig lts.x86_64.config
```

Required kernel configs: https://github.com/Mellanox/hw-mgmt
