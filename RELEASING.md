# Releasing

A release is one signed installer, `onie-installer-arete-x86_64-vX.Y.Z.bin`,
published as a GitHub release. The same file installs from ONIE and upgrades a
running switch.

Versions are `vX.Y.Z` annotated git tags, and the tag is the only place a
version is stored. While the version is 0.x:

- minor (`v0.2.0`): new features, an Alpine release bump, a kernel series
  change, or a change to config.json's format or the upgrade path
- patch (`v0.1.1`): fixes, kernel point releases, Alpine package updates

A build at an annotated tag with a clean tree gets the tag as its build id.
Any other build gets the UTC date and `git describe`, e.g.
`20261206-v0.1.0-3-gabc1234`.

## 1. Kernel (optional)

```sh
just kernel-bump        # newest 6.18.y; prints the new config options
```

Commit the bump.

## 2. Tag and build

Commit everything first, then tag. The tag stays local until step 5, so a
failed verify or trial only needs `git tag -d vX.Y.Z`.

```sh
git tag -a vX.Y.Z -m "Arete vX.Y.Z"
rm -f out/arete-rootfs.tar.gz   # the tag alone does not rebuild the rootfs
just installer                  # out/onie-installer-arete-x86_64-vX.Y.Z.bin
```

Removing the rootfs tarball also picks up the current Alpine packages. If the
installer name still has a date, the tree was dirty or the tag is not on
`HEAD`.

## 3. Verify in QEMU

```sh
just verify             # must end with "0 failed"
```

The cross-upgrade scenario upgrades a baseline install to the new build. The
baseline is the installer `verify/baseline` names, kept in `out/baseline/`,
whose GRUB is on switches in the field (A/B upgrades never change GRUB). `out/`
is not in git: keep a copy of the baseline elsewhere, and copy it back into
`out/baseline/` if it is gone. Change the pin only when no switch in the field
still runs the old baseline's GRUB, e.g. after every switch is reinstalled.

## 4. Trial on the lab switch

Upgrade the lab switch to the new build. If it fails, the switch goes back to
the old slot by itself (ten minutes without a confirm, or the watchdog).

```sh
bin=out/onie-installer-arete-x86_64-vX.Y.Z.bin
ssh root@arete mkdir -p /mnt/config/upgrade
scp "$bin" root@arete:/mnt/config/upgrade/
ssh root@arete arete-upgrade /mnt/config/upgrade/$(basename "$bin")
ssh root@arete reboot
```

Once it is back, check on the switch:

| Check | Command | Expect |
|---|---|---|
| New build, unconfirmed | `cat /etc/arete-release; arete-upgrade --status` | the new build id; `unconfirmed` |
| Every port | `ip -br link \| grep -c '^swp'` | 56 on the SN2410 |
| ASIC firmware | `devlink dev info` | `fw.version 13.2016.3900` (or the rev the kernel now asks for) |
| Sensors | `cat /sys/class/hwmon/hwmon*/temp1_input` | readings in millidegrees |
| Management | `ip -br addr show eth0` | its address |
| areted | open `https://arete/` | the login page |

All good: `arete-upgrade --confirm`. Anything wrong: `reboot`, and it boots
the old slot.

## 5. Publish

Push the tag, then release from it. Without the pushed tag, `gh release
create` would make a lightweight tag on GitHub, which `git describe` ignores.

```sh
git push origin vX.Y.Z
gh release create vX.Y.Z "$bin" --verify-tag --title "Arete vX.Y.Z" --notes "..."
```
