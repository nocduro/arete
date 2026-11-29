This folder copies the APKBUILD and patches of the upstream `linux-lts` package: https://gitlab.alpinelinux.org/alpine/aports/-/tree/master/main/linux-lts

We use the `flavor` mechanism to supply a custom kernel config by prefixing `abuild` commands with `FLAVOR=arete abuild -r`. This produces the `linux-arete` APK package.

Prefer `make kernel` from the repo root — it sets `REPODEST` and `SRCDEST` so the package lands where `build-rootfs.sh` expects it (`out/v<release>/packages`). If running `abuild -r` directly, prefix it with the same `REPODEST=<repo>/out/v<release> SRCDEST=<repo>/out/distfiles` or the output goes to abuild's default location instead.

Updating the kernel:

Run `make kernel-sync` from the repo root — it downloads the new APKBUILD and patches from Alpine (`./sync-upstream.sh`) and refreshes checksums.

Then review the diff, run `FLAVOR=arete abuild updateconfigs` here to answer any new kernel config options, re-run `FLAVOR=arete abuild checksum` (updateconfigs modifies `arete.x86_64.config`, so its recorded checksum goes stale), and rebuild with `make kernel`.

The -K flag (abuild -r -K) keeps src/ and pkg/ around after the build — normally they get cleaned up.

Modify kernel config after `FLAVOR=arete abuild -r -K` in directory that contains APKBUILD:

Clean the directory: `abuild clean` `abuild cleancache` `rm -rf tmp`

```bash
make -C src/linux-6.18 O="$(pwd)/src/build-lts.x86_64" ARCH=x86_64 menuconfig

# then copy back:
make -C src/linux-6.18 O="$(pwd)/src/build-lts.x86_64" ARCH=x86_64 savedefconfig
cp src/build-lts.x86_64/defconfig lts.x86_64.config
```

Required kernel configs: 

* https://github.com/Mellanox/hw-mgmt
* https://github.com/Mellanox/mlxsw/wiki/Installing-a-New-Kernel
