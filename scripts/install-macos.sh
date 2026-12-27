#!/bin/sh
# Installs T2U Wi-Fi.app for true macOS plug-and-play:
#   1) /Applications/T2U Wi-Fi.app (standalone menu bar app with bundled t2u + firmware)
#   2) /Library/Application Support/T2UWiFi/{t2u-tunnel,t2u-share-test,t2u-share-launcher}
#      owned by root:wheel (0755)
#   3) /etc/sudoers.d/t2u-wifi (0440 root:wheel, visudo-validated) granting passwordless
#      sudo ONLY to those two root-owned helpers for the target user
#   4) ~/Library/LaunchAgents/com.rtl8821au.t2uwifi.plist with BOTH RunAtLoad (Login Item)
#      AND LaunchEvents/com.apple.iokit.matching for USB 2357:0120 (auto-launch on plug-in)
#
# Usage:
#   sudo scripts/install-macos.sh [USERNAME]
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH

if [ "$(/usr/bin/id -u)" != 0 ]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_USER="${1:-${SUDO_USER:-}}"
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
  echo "Specify non-root macOS user: sudo $0 <username>" >&2
  exit 2
fi

TARGET_UID="$(/usr/bin/id -u "$TARGET_USER")"
TARGET_HOME="$(/usr/bin/dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | sed -n 's/^NFSHomeDirectory: //p')"
if [ -z "$TARGET_HOME" ] || [ ! -d "$TARGET_HOME" ]; then
  echo "Cannot resolve home directory for $TARGET_USER" >&2
  exit 1
fi

APP_SRC="$REPO_ROOT/build/T2U Wi-Fi.app"
APP_DST="/Applications/T2U Wi-Fi.app"
HELPER_DIR="/Library/Application Support/T2UWiFi"
SUDOERS_DST="/etc/sudoers.d/t2u-wifi"
AGENT_DIR="$TARGET_HOME/Library/LaunchAgents"
AGENT_PLIST="$AGENT_DIR/com.rtl8821au.t2uwifi.plist"

for req in \
  "$APP_SRC/Contents/MacOS/T2U Wi-Fi" \
  "$REPO_ROOT/build/t2u-tunnel" \
  "$REPO_ROOT/build/t2u-share-test" \
  "$REPO_ROOT/scripts/t2u-share-launcher.sh"; do
  if [ ! -e "$req" ]; then
    echo "Missing build artifact: $req (run 'make -j8 all app' first)" >&2
    exit 1
  fi
done

# 1. Stop existing LaunchAgent / app cleanly if running
launchctl bootout "gui/$TARGET_UID/com.rtl8821au.t2uwifi" 2>/dev/null || true
pkill -u "$TARGET_UID" -f "T2U Wi-Fi.app/Contents/MacOS/T2U Wi-Fi" 2>/dev/null || true
sleep 0.3

# 2. Install standalone app bundle into /Applications
rm -rf "$APP_DST"
ditto "$APP_SRC" "$APP_DST"
chown -R "$TARGET_USER:staff" "$APP_DST"

# 3. Verify parent dirs are root-owned and not group/world-writable before installing helpers/sudoers
for parent_dir in "/Library" "/Library/Application Support"; do
  if [ ! -d "$parent_dir" ] || [ -L "$parent_dir" ]; then
    echo "Unsafe directory: $parent_dir" >&2
    exit 1
  fi
  parent_uid="$(/usr/bin/stat -f '%u' "$parent_dir")"
  parent_mode="$(/usr/bin/stat -f '%Lp' "$parent_dir")"
  if [ "$parent_uid" != 0 ]; then
    echo "Unsafe owner (uid $parent_uid) on $parent_dir" >&2
    exit 1
  fi
  case "$parent_mode" in
    *[2367][0-7]|*[2367])
      echo "Unsafe permissions ($parent_mode) on $parent_dir" >&2
      exit 1
      ;;
  esac
done

# Install root-owned privileged helpers (NOT writable by non-root users)
install -d -o root -g wheel -m 0755 "$HELPER_DIR"
install -o root -g wheel -m 0755 "$REPO_ROOT/build/t2u-tunnel" "$HELPER_DIR/t2u-tunnel"
install -o root -g wheel -m 0755 "$REPO_ROOT/build/t2u-share-test" "$HELPER_DIR/t2u-share-test"
install -o root -g wheel -m 0755 "$REPO_ROOT/scripts/t2u-share-launcher.sh" "$HELPER_DIR/t2u-share-launcher"

# 4. Install narrowly-scoped passwordless sudoers rule (validated with visudo before activation)
TMP_SUDOERS="$(mktemp /tmp/t2u-sudoers.XXXXXX)"
trap 'rm -f "$TMP_SUDOERS"' EXIT
cat > "$TMP_SUDOERS" <<EOF
# Narrow passwordless helpers for TP-Link T2U Plus (RTL8811AU) userspace driver.
# Both binaries live in root:wheel 0755 /Library/Application Support/T2UWiFi.
$TARGET_USER ALL=(root) NOPASSWD: /Library/Application\ Support/T2UWiFi/t2u-tunnel, /Library/Application\ Support/T2UWiFi/t2u-share-launcher
EOF
chmod 0440 "$TMP_SUDOERS"
chown root:wheel "$TMP_SUDOERS"
/usr/sbin/visudo -cf "$TMP_SUDOERS"
mv -f "$TMP_SUDOERS" "$SUDOERS_DST"
trap - EXIT

# 5. Install user LaunchAgent as $TARGET_USER so symlinks in $TARGET_HOME cannot affect root-owned files
/usr/bin/sudo -u "$TARGET_USER" /bin/mkdir -p "$AGENT_DIR"
TMP_PLIST="$(/usr/bin/sudo -u "$TARGET_USER" /usr/bin/mktemp "$AGENT_DIR/.com.rtl8821au.t2uwifi.plist.XXXXXX")"
trap '/usr/bin/sudo -u "$TARGET_USER" /bin/rm -f "$TMP_PLIST" 2>/dev/null || true' EXIT
/usr/bin/sudo -u "$TARGET_USER" /bin/sh -c '/bin/cat > "$1" && /bin/chmod 0644 "$1"' _ "$TMP_PLIST" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.rtl8821au.t2uwifi</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Applications/T2U Wi-Fi.app/Contents/MacOS/T2U Wi-Fi</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>LaunchEvents</key>
  <dict>
    <key>com.apple.iokit.matching</key>
    <dict>
      <key>com.rtl8821au.t2uwifi.usb</key>
      <dict>
        <key>IOProviderClass</key>
        <string>IOUSBHostDevice</string>
        <key>idVendor</key>
        <integer>9047</integer>
        <key>idProduct</key>
        <integer>288</integer>
      </dict>
    </dict>
  </dict>
</dict>
</plist>
EOF
/usr/bin/sudo -u "$TARGET_USER" /usr/bin/plutil -lint "$TMP_PLIST"
/usr/bin/sudo -u "$TARGET_USER" /bin/mv -f "$TMP_PLIST" "$AGENT_PLIST"
trap - EXIT

# 6. Bootstrap LaunchAgent into the user's GUI session (starts app immediately)
launchctl bootstrap "gui/$TARGET_UID" "$AGENT_PLIST"

echo "Installed T2U Wi-Fi.app (Login Item + USB 2357:0120 auto-launch + passwordless helpers)."
