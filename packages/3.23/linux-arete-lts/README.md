This folder copies the APKBUILD and patches of the upstream `linux-lts` package: https://gitlab.alpinelinux.org/alpine/aports/-/tree/master/main/linux-lts

We use the `flavor` mechanism to supply a custom kernel config by prefixing `abuild` commands with `FLAVOR=arete abuild -r`. This produces the `linux-arete` APK package.

Updating the kernel:

Download the new APKBUILD and patches from Alpine: `./sync-upstream.sh`

Check the changes, then run `FLAVOR=arete abuild -r`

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
