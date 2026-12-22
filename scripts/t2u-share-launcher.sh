#!/bin/sh
# Root-owned vmnet NAT sharing launcher for T2U Wi-Fi.
# Installed to /Library/Application Support/T2UWiFi/t2u-share-launcher (0755 root:wheel).
# Validates control socket path, enables IPv4/IPv6 forwarding for vmnet NAT, runs
# t2u-share-test, and always restores host sysctl forwarding baselines on exit.
set -eu

if [ "$(id -u)" != 0 ]; then
  echo 't2u-share-launcher must run as root.' >&2
  exit 1
fi

sock="${1:-}"
case "$sock" in
  /tmp/t2u-share.*/control|/tmp/t2u-broker-*/control) ;;
  *) echo "refusing unexpected control socket path: $sock" >&2; exit 2 ;;
esac
case "$sock" in
  *..*|*' '*) echo "invalid control socket path" >&2; exit 2 ;;
esac

helper="/Library/Application Support/T2UWiFi/t2u-share-test"
if [ ! -x "$helper" ]; then
  echo "missing helper: $helper" >&2
  exit 1
fi

baseline4=$(/usr/sbin/sysctl -n net.inet.ip.forwarding)
baseline6=$(/usr/sbin/sysctl -n net.inet6.ip6.forwarding)
case "$baseline4" in 0|1) ;; *) exit 1 ;; esac
case "$baseline6" in 0|1) ;; *) exit 1 ;; esac

restore_sysctl() {
  cur=$(/usr/sbin/sysctl -n "$1") || return 1
  if [ "$cur" != "$2" ]; then
    /usr/sbin/sysctl -w "$1=$2" >/dev/null || return 1
  fi
  after=$(/usr/sbin/sysctl -n "$1") || return 1
  [ "$after" = "$2" ] || return 1
}

cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  restore_sysctl net.inet.ip.forwarding "$baseline4" || rc=1
  restore_sysctl net.inet6.ip6.forwarding "$baseline6" || rc=1
  exit "$rc"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 129' HUP
trap 'exit 143' TERM

/usr/sbin/sysctl -w net.inet.ip.forwarding=1 >/dev/null
/usr/sbin/sysctl -w net.inet6.ip6.forwarding=1 >/dev/null

"$helper" "$sock"
