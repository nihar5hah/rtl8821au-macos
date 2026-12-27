#!/bin/sh
# Completely removes T2U Wi-Fi.app, its LaunchAgent, root helpers, and sudoers rule.
# Usage: sudo scripts/uninstall-macos.sh [USERNAME]
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH

if [ "$(/usr/bin/id -u)" != 0 ]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

TARGET_USER="${1:-${SUDO_USER:-}}"
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
  echo "Specify non-root macOS user: sudo $0 <username>" >&2
  exit 2
fi

TARGET_UID="$(/usr/bin/id -u "$TARGET_USER")"
TARGET_HOME="$(/usr/bin/dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | sed -n 's/^NFSHomeDirectory: //p')"
if [ -z "$TARGET_HOME" ]; then
  echo "Cannot resolve home directory for $TARGET_USER" >&2
  exit 1
fi
AGENT_PLIST="$TARGET_HOME/Library/LaunchAgents/com.rtl8821au.t2uwifi.plist"

launchctl bootout "gui/$TARGET_UID/com.rtl8821au.t2uwifi" 2>/dev/null || true
pkill -u "$TARGET_UID" -f "T2U Wi-Fi.app/Contents/MacOS/T2U Wi-Fi" 2>/dev/null || true
/usr/bin/sudo -u "$TARGET_USER" /bin/rm -f "$AGENT_PLIST" 2>/dev/null || true
rm -f "/etc/sudoers.d/t2u-wifi"
rm -rf "/Library/Application Support/T2UWiFi"
rm -rf "/Applications/T2U Wi-Fi.app"

echo "Uninstalled T2U Wi-Fi.app, LaunchAgent, root helpers, and sudoers rule."
