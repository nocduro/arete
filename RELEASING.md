# Releasing

A release is one signed installer, `onie-installer-arete-x86_64-<build-id>.bin`,
published as a GitHub release. The same file installs from ONIE and upgrades a
running switch.

## 1. Kernel (optional)

```sh
just kernel-bump        # newest 6.18.y; prints the new config options
```

Commit the bump.

## 2. Build

Commit everything first: a build from an uncommitted tree gets a `-dirty` build
id.

```sh
just installer
```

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
bin=out/onie-installer-arete-x86_64-<build-id>.bin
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

Tag the commit the build id names (the part after the date):

```sh
gh release create <build-id> "$bin" --target <commit> --title "Arete <build-id>" --notes "..."
```
