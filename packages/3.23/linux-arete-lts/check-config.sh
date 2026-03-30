#!/bin/sh
# Verify that the kernel config has all required options for Mellanox
# Spectrum switches. Run this after any config change to catch silent
# dependency removals from olddefconfig.
#
# NOTE: This script only works on full .config files, NOT on defconfigs.
# Defconfigs omit options that match kernel defaults, so many required
# options will appear missing even though they're fine. Always check
# the expanded .config, not the defconfig.
#
# Usage:
#   ./check-config.sh src/build-arete.x86_64/.config
#
# === Workflow for modifying the kernel config ===
#
# Work in the APKBUILD directory:
#   cd packages/3.23/linux-arete-lts
#
# Fetch and unpack the kernel source:
#   FLAVOR=arete abuild fetch unpack prepare
#
# Create the build directory and generate the full .config:
#   mkdir -p src/build-arete.x86_64
#   cp arete.x86_64.config src/build-arete.x86_64/.config
#   make -C src/linux-6.18 O="$(pwd)/src/build-arete.x86_64" ARCH=x86_64 olddefconfig
#
# Open menuconfig:
#   make -C src/linux-6.18 O="$(pwd)/src/build-arete.x86_64" ARCH=x86_64 menuconfig
#
# Verify nothing critical was lost:
#   ./check-config.sh src/build-arete.x86_64/.config
#
# Save the defconfig for the APKBUILD:
#   make -C src/linux-6.18 O="$(pwd)/src/build-arete.x86_64" ARCH=x86_64 savedefconfig
#   cp src/build-arete.x86_64/defconfig arete.x86_64.config
#
# Build:
#   FLAVOR=arete abuild -r

set -eu

CONFIG="${1:-arete.x86_64.config}"

if [ ! -f "$CONFIG" ]; then
    echo "ERROR: Config file not found: $CONFIG" >&2
    exit 1
fi

# Required Mellanox Spectrum switch options.
# Source: https://github.com/Mellanox/mlxsw/wiki/Installing-a-New-Kernel
#
# Format: OPTION=required_value
# Use =y for built-in, =m for module, =ym for either y or m.
REQUIRED="
CONFIG_NET_IPIP=ym
CONFIG_NET_IPGRE_DEMUX=ym
CONFIG_NET_IPGRE=ym
CONFIG_IPV6_GRE=ym
CONFIG_IP_MROUTE_MULTIPLE_TABLES=y
CONFIG_IP_MULTIPLE_TABLES=y
CONFIG_IPV6_MULTIPLE_TABLES=y
CONFIG_BRIDGE=ym
CONFIG_VLAN_8021Q=ym
CONFIG_BRIDGE_VLAN_FILTERING=y
CONFIG_BRIDGE_IGMP_SNOOPING=y
CONFIG_NET_SWITCHDEV=y
CONFIG_NET_DEVLINK=y
CONFIG_MLXFW=ym
CONFIG_MLXSW_CORE=ym
CONFIG_MLXSW_CORE_HWMON=y
CONFIG_MLXSW_CORE_THERMAL=y
CONFIG_MLXSW_PCI=ym
CONFIG_MLXSW_I2C=ym
CONFIG_MLXSW_MINIMAL=ym
CONFIG_MLXSW_SPECTRUM=ym
CONFIG_MLXSW_SPECTRUM_DCB=y
CONFIG_LEDS_MLXCPLD=ym
CONFIG_NET_SCH_PRIO=ym
CONFIG_NET_SCH_RED=ym
CONFIG_NET_SCH_INGRESS=ym
CONFIG_NET_CLS=y
CONFIG_NET_CLS_ACT=y
CONFIG_NET_ACT_MIRRED=ym
CONFIG_NET_CLS_MATCHALL=ym
CONFIG_NET_CLS_FLOWER=ym
CONFIG_NET_ACT_GACT=ym
CONFIG_NET_ACT_SAMPLE=ym
CONFIG_NET_ACT_VLAN=ym
CONFIG_NET_L3_MASTER_DEV=y
CONFIG_NET_VRF=ym
CONFIG_PTP_1588_CLOCK=ym
CONFIG_DCB=y
"

fail=0
pass=0
total=0

for entry in $REQUIRED; do
    option="${entry%%=*}"
    need="${entry#*=}"
    total=$((total + 1))

    actual=$(grep -E "^${option}=" "$CONFIG" 2>/dev/null | head -1 | cut -d= -f2)

    if [ -z "$actual" ]; then
        printf "  FAIL  %-35s missing (need %s)\n" "$option" "$need"
        fail=$((fail + 1))
        continue
    fi

    case "$need" in
        ym)
            # either y or m is acceptable
            if [ "$actual" != "y" ] && [ "$actual" != "m" ]; then
                printf "  FAIL  %-35s %s (need y or m)\n" "$option" "$actual"
                fail=$((fail + 1))
            else
                pass=$((pass + 1))
            fi
            ;;
        *)
            if [ "$actual" != "$need" ]; then
                printf "  FAIL  %-35s %s (need %s)\n" "$option" "$actual" "$need"
                fail=$((fail + 1))
            else
                pass=$((pass + 1))
            fi
            ;;
    esac
done

echo ""
if [ "$fail" -gt 0 ]; then
    echo "RESULT: $fail/$total checks failed ($pass passed)"
    exit 1
else
    echo "RESULT: All $total Mellanox required configs present."
    exit 0
fi
