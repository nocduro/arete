The Arete kernel: the kernel.org LTS tarball built with `arete.x86_64.config`,
the Mellanox Spectrum config trimmed for the SN2410 (`lsmod-sn2410.txt` is the
module list captured from a running switch).

Build it with `just kernel` from the repo root. That sets `REPODEST` and
`SRCDEST` so the package lands in `out/v<release>/packages` and the tarball in
`out/distfiles`. Running `abuild -r` here directly needs the same two variables.

Every build runs `olddefconfig` on `arete.x86_64.config` (options it doesn't
set take their defaults) and fails if `check-config.sh` finds a required
Mellanox option missing.

## Updating to a new point release

`just kernel-bump [version]` moves to the newest release of the series (or the
given one). It sets `pkgver`, checks the tarball's sha256 against kernel.org's
`sha256sums.asc` over HTTPS (the file's GPG signature is not checked yet), records
its sha512, and lists the config options new since the old version. Then
`just kernel`, `just installer`, `just verify`.

## Changing the config

```sh
cd packages/linux-arete
export SRCDEST=../../out/distfiles
abuild fetch unpack prepare          # src/build/.config is the expanded config
make -C src/build menuconfig
make -C src/build savedefconfig
cp src/build/defconfig arete.x86_64.config
./check-config.sh src/build/.config
abuild clean
```

Required kernel configs:

* https://github.com/Mellanox/hw-mgmt
* https://github.com/Mellanox/mlxsw/wiki/Installing-a-New-Kernel
