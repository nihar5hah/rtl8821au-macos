#!/bin/sh
# Downloads pinned upstream build dependencies and verifies their SHA-256 digests:
#   1) wpa_supplicant 2.12 (BSD-3-Clause) -> references/wpa_supplicant-2.12/
#   2) rtw88 rtw8821a_table.c (BSD-3-Clause) -> references/rtw88/rtw8821a_table.c
#   3) Realtek rtw8821a_fw.bin from linux-firmware -> references/rtw88/firmware/rtw8821a_fw.bin
#
# Run once after cloning, before `make -j8 all app`.
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REF_DIR="$REPO_ROOT/references"
mkdir -p "$REF_DIR/rtw88/firmware"

WPA_URL="https://w1.fi/releases/wpa_supplicant-2.12.tar.gz"
WPA_SHA="08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6"

TBL_URL="https://raw.githubusercontent.com/lwfinger/rtw88/a56bcd26e770257612a0803249cbd4095fc6feca/rtw8821a_table.c"
TBL_SHA="08fb956aaa71ae0df8651f73c847922bedcfe44c695cdc6867bd3a3900ef2393"

FW_URL="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw88/rtw8821a_fw.bin"
FW_SHA="4693ece655044d96f81bd3f3e8db14dc352b493219c4fd0a75788a6fbd9eac3c"

verify_sha() {
  file="$1"
  expected="$2"
  actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  if [ "$actual" != "$expected" ]; then
    echo "SHA-256 mismatch for $file: expected $expected, got $actual" >&2
    return 1
  fi
}

fetch_pinned() {
  url="$1"
  dest="$2"
  sha="$3"
  if [ -f "$dest" ] && verify_sha "$dest" "$sha" 2>/dev/null; then
    echo "OK (cached): $dest"
    return 0
  fi
  tmp="$(mktemp "$dest.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  echo "Downloading $url ..."
  curl -fsSL --retry 3 "$url" -o "$tmp"
  verify_sha "$tmp" "$sha"
  mv -f "$tmp" "$dest"
  trap - EXIT
  echo "OK (verified): $dest"
}

fetch_pinned "$TBL_URL" "$REF_DIR/rtw88/rtw8821a_table.c" "$TBL_SHA"
fetch_pinned "$FW_URL" "$REF_DIR/rtw88/firmware/rtw8821a_fw.bin" "$FW_SHA"

if [ ! -d "$REF_DIR/wpa_supplicant-2.12/src" ]; then
  TAR_TMP="$(mktemp /tmp/wpa_supplicant-2.12.XXXXXX.tar.gz)"
  trap 'rm -f "$TAR_TMP"' EXIT
  echo "Downloading $WPA_URL ..."
  curl -fsSL --retry 3 "$WPA_URL" -o "$TAR_TMP"
  verify_sha "$TAR_TMP" "$WPA_SHA"
  tar -xzf "$TAR_TMP" -C "$REF_DIR"
  rm -f "$TAR_TMP"
  trap - EXIT
  echo "OK (extracted): $REF_DIR/wpa_supplicant-2.12"
else
  echo "OK (cached): $REF_DIR/wpa_supplicant-2.12"
fi

echo "All pinned dependencies ready. Build with: make -j8 all app"
