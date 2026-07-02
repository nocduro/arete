#!/bin/sh

# Reinstall Arete NOS via ONIE without a USB drive.
#
# Usage:
#   1. Copy a new installer to the switch:
#      scp onie-installer.bin root@switch:/mnt/config/
#   2. Run this script on the switch:
#      arete-reinstall
#
# What happens:
#   - ONIE's boot mode is set to "install"
#   - GRUB is pointed at ONIE for the next boot
#   - The switch reboots into ONIE
#   - ONIE discovers the installer on the config partition
#   - The installer reformats and reinstalls everything

set -e

ONIE_MOUNT="/mnt/onie-boot"

# --- Find installer ---

INSTALLER=$(ls /mnt/config/onie*.bin 2>/dev/null)
if [ -z "$INSTALLER" ]; then
    echo "No installer matching onie*.bin found in /mnt/config/"
    echo ""
    echo "Copy one first:"
    echo "  scp onie-installer.bin root@\$(hostname):/mnt/config/"
    exit 1
fi
if [ "$(echo "$INSTALLER" | wc -l)" -ne 1 ]; then
    echo "Multiple installers found in /mnt/config/:"
    echo "$INSTALLER"
    echo ""
    echo "Remove extras so only one onie*.bin remains."
    exit 1
fi

size=$(wc -c < "$INSTALLER")
size_mb=$((size / 1048576))
echo "Installer: $INSTALLER (${size_mb}MB)"
echo ""

# --- Confirm ---

echo "This will ERASE and reinstall Arete NOS."
echo "All data on the root and config partitions will be lost."
printf "Type 'reinstall' to confirm: "
read -r answer
if [ "$answer" != "reinstall" ]; then
    echo "Cancelled."
    exit 0
fi

echo ""

# --- Set ONIE install mode ---

mkdir -p "$ONIE_MOUNT"
mount LABEL=ONIE-BOOT "$ONIE_MOUNT" 2>/dev/null || true

if [ -x "$ONIE_MOUNT/onie/tools/bin/onie-boot-mode" ]; then
    "$ONIE_MOUNT/onie/tools/bin/onie-boot-mode" -o install
    echo "ONIE boot mode set to: install"
else
    echo "WARNING: onie-boot-mode not found, ONIE may not auto-install"
fi

umount "$ONIE_MOUNT" 2>/dev/null || true

# --- Boot ONIE once ---
# grub-reboot sets next_entry in grubenv so GRUB boots ONIE
# on the next reboot only, then reverts to Arete. Our grub.cfg
# has load_env/save_env support for this.

grub-reboot "ONIE"
echo "GRUB set to boot ONIE (one-time)"

echo ""
echo "Rebooting into ONIE..."
reboot
