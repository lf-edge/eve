#!/bin/sh
# Copyright (c) 2023-2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0

set -e

# Enable all available FCC-unlock scripts.
# For more info, see: https://modemmanager.org/docs/modemmanager/fcc-unlock/
enable_fcc_unlock() {
  SOURCE_DIR="/usr/share/ModemManager/fcc-unlock.available.d/"
  TARGET_DIR="/etc/ModemManager/fcc-unlock.d/"

  for SCRIPT in "${SOURCE_DIR}"*; do
    if [ -f "$SCRIPT" ]; then
      SCRIPT_NAME="$(basename "$SCRIPT")"
      case "$SCRIPT_NAME" in
        "1eac:1002" | "2c7c:030a" | "2c7c:0311" | "105b:e0ab")
          # For these modems we have our own custom scripts.
          continue
          ;;
      esac
      ln -sf "$SCRIPT" "${TARGET_DIR}${SCRIPT_NAME}"
    fi
  done
}

echo "Loading kernel modules used by ModemManager"
modprobe -a qcserial usb_wwan qmi_wwan cdc_wdm cdc_mbim cdc_acm \
            wwan mhi mhi_pci_generic mhi_wwan_ctrl mhi_wwan_mbim
echo "Kernel modules are loaded"

echo "Starting D-Bus daemon"
mkdir -p /var/run/dbus
dbus-daemon --system
echo "D-Bus daemon started"

# Tag every serial console named on the kernel command line
# (console=ttyS4,115200n8 -> ttyS4) so that ModemManager never probes it.
# Probing writes AT commands to the console and reads the user's keystrokes.
# tty0, tty1, ... are virtual consoles, not serial ports.
ignore_serial_consoles() {
  for CONSOLE in $(tr ' ' '\n' < /proc/cmdline | sed -n 's/^console=\([^,]*\).*/\1/p'); do
    case "$CONSOLE" in
      tty[0-9]*) continue ;;
    esac
    echo "SUBSYSTEM==\"tty\", KERNEL==\"$CONSOLE\", ENV{ID_MM_PORT_IGNORE}=\"1\""
  done > /run/udev/rules.d/77-mm-eve-ignore-console.rules
}

# Apply installed ModemManager udev rules.
echo "Setting up udev rules"
mkdir -p /run/udev/rules.d/
cp /lib/udev/rules.d/* /run/udev/rules.d/
ignore_serial_consoles
udevadm control --reload
udevadm trigger
# ModemManager must not start before udev has applied the rules.
udevadm settle -t 30 || true

echo "Enabling FCC unlock scripts"
enable_fcc_unlock

echo "Starting Modem Manager Agent"
# Monitor liveness of the agent with watchdog.
mkdir -p /run/watchdog/file
touch /run/watchdog/file/wwan.touch
mmagent
