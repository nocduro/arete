#!/bin/sh

# Arete rootfs setup — executed by build-rootfs.sh *inside the
# chroot*, after packages are installed and the overlay/ files are
# copied in.
#
# Static file content belongs in overlay/, not here. This script is
# only for steps that need logic or a live chroot: installing grub
# without its triggers, generating the initramfs, enabling services,
# and setting the root password.
#
# Arguments (passed by build-rootfs.sh):
#   $1 — root password hash (crypt format, generated on the host)
#   $2 — Alpine mirror base URL (e.g. http://.../alpine/v3.24)
#   $3 — build id (date + git describe, from the justfile)

set -eu

root_hash="$1"
alpine_mirror="$2"
build_id="$3"

# --- APK repositories for the running system ---
# The package phase used a repositories file that includes the
# build machine's local repo path; replace it with just the Alpine
# mirrors so the shipped image has working repos.
cat > /etc/apk/repositories << EOF
${alpine_mirror}/main
${alpine_mirror}/community
EOF
echo "  APK repos: Alpine mirrors only"

# --- GRUB ---
# Installed with --no-scripts because grub's trigger runs grub-probe,
# which needs a real block device. The ONIE installer runs
# grub-install on the switch instead.
apk add --no-cache --no-scripts grub grub-bios
echo "  GRUB installed (no scripts)"

# --- Initramfs ---
# The mkinitfs trigger already ran during the package phase, but in
# a minimal environment (no /proc, /sys, /dev). Regenerate here in
# the full chroot to be certain it's complete.
kernel_ver="$(ls /lib/modules 2>/dev/null | head -1)"
if [ -z "$kernel_ver" ]; then
    echo "ERROR: no kernel in /lib/modules — linux-arete not installed?" >&2
    exit 1
fi
mkinitfs "$kernel_ver"

# The installer's grub.cfg expects these exact names (flavor-based,
# stable across kernel upgrades).
for f in /boot/vmlinuz-arete /boot/initramfs-arete; do
    if [ ! -f "$f" ]; then
        echo "ERROR: $f missing after build" >&2
        ls -la /boot >&2
        exit 1
    fi
done
echo "  Initramfs: initramfs-arete ($kernel_ver)"

# --- CPU microcode ---
# /boot/microcode.img is the cpio the kernel loads CPU microcode from
# at boot: the entries for the CPUs in /tmp/microcode.list (copied by
# build-rootfs.sh) and nothing else. The packages it is cut from hold
# every CPU, so they are removed again.
apk add --no-cache --no-scripts --virtual .microcode \
    intel-ucode linux-firmware-amd-ucode iucode-tool > /dev/null
ucode_dir=/tmp/microcode/kernel/x86/microcode
mkdir -p "$ucode_dir"
intel_sigs=$(iucode_tool -tr -l /boot/intel-ucode.img 2>/dev/null \
    | sed -n 's/.* sig \(0x[0-9a-f]*\),.*/\1/p' | sort -u)
selected=""   # iucode_tool arguments: -s <signature> for each entry kept
while read -r vendor cpu _; do
    case "$vendor" in
    "" | "#"*)
        continue
        ;;
    intel)
        # A signature packs family and model: family in bits 8-11 (plus
        # bits 20-27 when it is 0xf), model in bits 4-7 and 16-19.
        found=""
        for sig in $intel_sigs; do
            family=$(( (sig >> 8) & 0xf ))
            [ "$family" -ne 15 ] || family=$(( family + ((sig >> 20) & 0xff) ))
            model=$(( ((sig >> 4) & 0xf) | (((sig >> 16) & 0xf) << 4) ))
            if [ "$(printf '%02x-%02x' "$family" "$model")" = "$cpu" ]; then
                found="$found -s $sig"
            fi
        done
        if [ -z "$found" ]; then
            echo "ERROR: microcode.list: no Intel microcode for $cpu" >&2
            exit 1
        fi
        selected="$selected$found"
        ;;
    amd)
        f="/lib/firmware/amd-ucode/microcode_amd_fam${cpu}h.bin"
        if [ ! -f "$f" ]; then
            echo "ERROR: microcode.list: no AMD microcode for family $cpu" >&2
            exit 1
        fi
        cat "$f" >> "$ucode_dir/AuthenticAMD.bin"
        ;;
    *)
        echo "ERROR: microcode.list: unknown vendor '$vendor'" >&2
        exit 1
        ;;
    esac
done < /tmp/microcode.list
if [ -n "$selected" ]; then
    # shellcheck disable=SC2086
    iucode_tool -tr -q $selected --write-to="$ucode_dir/GenuineIntel.bin" /boot/intel-ucode.img
fi
# The kernel looks for kernel/x86/microcode/<vendor>.bin: no ./ prefix.
( cd /tmp/microcode && find kernel | cpio -o -H newc 2> /dev/null ) > /boot/microcode.img
apk del --no-scripts .microcode > /dev/null
rm -rf /tmp/microcode
echo "  Microcode: $(wc -c < /boot/microcode.img) bytes for the CPUs in microcode.list"

# --- Firmware completeness check ---
# arete-firmware ships only the blobs the mlxsw driver declares,
# and the two packages are versioned independently. This is the
# first place both are installed together, so verify here that
# every blob the driver can request exists in the image — a kernel
# bump that changes the required firmware rev fails the build until
# _fw_files in packages/arete-firmware/APKBUILD is updated.
kmod=$(find "/lib/modules/$kernel_ver" -name 'mlxsw_spectrum.ko*' | head -1)
if [ -z "$kmod" ]; then
    echo "ERROR: mlxsw_spectrum module not found in /lib/modules/$kernel_ver" >&2
    exit 1
fi
fw_list=$(modinfo "$kmod" | sed -n 's/^firmware:[[:space:]]*//p')
if [ -z "$fw_list" ]; then
    echo "ERROR: could not read firmware list from $kmod" >&2
    echo "(modinfo output changed, or unsupported module compression?)" >&2
    exit 1
fi
for fw in $fw_list; do
    if [ ! -e "/lib/firmware/$fw" ] && [ ! -e "/lib/firmware/$fw.zst" ] \
        && [ ! -e "/lib/firmware/$fw.xz" ]; then
        echo "ERROR: driver requests firmware $fw but the image lacks it" >&2
        echo "Update _fw_files in packages/arete-firmware/APKBUILD" >&2
        exit 1
    fi
done
echo "  Firmware: all mlxsw blobs present ($(echo "$fw_list" | wc -l) declared)"

# Kernel debug files not needed on the switch
rm -f /boot/System.map-* /boot/config-*

# --- Root password ---
# Default "arete". Override via arete-config.txt on USB at install.
sed -i "s|^root:[^:]*:|root:${root_hash}:|" /etc/shadow
echo "  Root password set"

# --- Services ---
#
# Runlevels:
#   sysinit — very early: /dev, /proc, module loading, the trial timer,
#             the ASIC driver load in the background
#   boot    — filesystem, clock, networking basics
#   default — user services: sshd, the switch ports, areted
#
# Per-instance dhcpcd services (dhcpcd-oob, dhcpcd-inband) own management
# addressing — static and dynamic, both families — plus resolv.conf via
# dhcpcd's hook. Each instance is confined to its single management link
# by allowinterfaces in /etc/dhcpcd/{oob,inband}.conf (never the switch
# ports). The networking service remains only to bring up lo from the
# loopback-only /etc/network/interfaces. Boot does not depend on areted:
# the rendered /etc/dhcpcd/oob.conf is the durable artifact, and areted
# (in default) verifies OOB and brings up in-band once the bridge exists.
#
# arete-config runs before hostname, networking and dhcpcd so a
# config file dropped on the config partition takes effect the same
# boot.
for svc in arete-asic arete-trial devfs dmesg hwdrivers mdev; do
    rc-update -q add "$svc" sysinit || true
done
for svc in arete-config arete-mgmt bootmisc dhcpcd hostname modules networking sysctl syslog watchdog; do
    rc-update -q add "$svc" boot || true
done
for svc in sshd arete-ports arete-status areted; do
    rc-update -q add "$svc" default || true
done
echo "  Services enabled: sshd, networking, dhcpcd, arete-config, arete-asic, arete-mgmt, arete-ports, arete-status, areted, arete-trial, watchdog"

# --- SSH ---
# Delete host keys so each switch generates unique keys on first
# boot, and allow root login for initial setup.
rm -f /etc/ssh/ssh_host_*
if [ -f /etc/ssh/sshd_config ]; then
    sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
fi
echo "  SSH: host keys on first boot, root login enabled"

# --- Build identity ---
# The installer records the platform and install date in
# /mnt/config/arete-install; the image itself is never edited.
echo "ARETE_BUILD_ID=$build_id" > /etc/arete-release
apk info -v 2>/dev/null | sort > /etc/arete-packages
echo "  Build id: $build_id ($(wc -l < /etc/arete-packages) packages in /etc/arete-packages)"
