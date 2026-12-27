#!/bin/sh
# Root-owned vmnet NAT sharing launcher for T2U Wi-Fi.
# Installed to /Library/Application Support/T2UWiFi/t2u-share-launcher (0755 root:wheel).
# Validates control socket path, enables IPv4/IPv6 forwarding for vmnet NAT, runs
# t2u-share-test, and always restores host sysctl forwarding baselines on exit.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
LC_ALL=C; export LC_ALL

if [ "$(/usr/bin/id -u)" != 0 ]; then
  echo 't2u-share-launcher must run as root.' >&2
  exit 1
fi

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: t2u-share-launcher <socket-path> [--no-ipv6]" >&2
  exit 2
fi

sock="${1:-}"
ipv6_flag=""
if [ "$#" -eq 2 ]; then
  if [ "$2" != "--no-ipv6" ]; then
    echo "refusing unexpected argument: $2" >&2
    exit 2
  fi
  ipv6_flag="--no-ipv6"
fi

case "$sock" in
  /tmp/t2u-share./control|/tmp/t2u-broker-/control)
    echo "invalid control socket path" >&2; exit 2 ;;
  /tmp/t2u-share.*/control|/tmp/t2u-broker-*/control) ;;
  *) echo "refusing unexpected control socket path: $sock" >&2; exit 2 ;;
esac
# Reject extra slashes beyond <dir>/control, .., whitespace, and control chars.
case "${sock#/tmp/}" in
  */*/*|*..*|*[[:space:]]*|*[[:cntrl:]]*)
    echo "invalid control socket path" >&2; exit 2 ;;
esac

helper="/Library/Application Support/T2UWiFi/t2u-share-test"
if [ ! -x "$helper" ]; then
  echo "missing helper: $helper" >&2
  exit 1
fi

lockfile="/var/run/t2u-share-launcher.lock"
if [ -L "$lockfile" ]; then
  echo "refusing symlink lock file: $lockfile" >&2
  exit 1
fi
umask 077
exec 9>>"$lockfile"
if ! /usr/bin/lockf -s -t 0 9; then
  echo "t2u-share-launcher is already running." >&2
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

child=""

restore_both() {
  restore_sysctl net.inet.ip.forwarding "$baseline4" || rc=1
  restore_sysctl net.inet6.ip6.forwarding "$baseline6" || rc=1
}

cleanup() {
  rc=$?
  trap - EXIT
  trap '' HUP INT TERM
  restore_both
  exit "$rc"
}

forward_signal() {
  rc="$1"
  trap - EXIT
  trap '' HUP INT TERM
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null || true
    tries=0
    while kill -0 "$child" 2>/dev/null && [ "$tries" -lt 30 ]; do
      sleep 0.1
      tries=$((tries + 1))
    done
    if kill -0 "$child" 2>/dev/null; then
      kill -KILL "$child" 2>/dev/null || true
    fi
    wait "$child" 2>/dev/null || true
  fi
  restore_both
  exit "$rc"
}

trap cleanup EXIT
trap 'forward_signal 130' INT
trap 'forward_signal 129' HUP
trap 'forward_signal 143' TERM

/usr/sbin/sysctl -w net.inet.ip.forwarding=1 >/dev/null
/usr/sbin/sysctl -w net.inet6.ip6.forwarding=1 >/dev/null

if [ -n "$ipv6_flag" ]; then
  "$helper" "$sock" "$ipv6_flag" 9>&- &
else
  "$helper" "$sock" 9>&- &
fi
child=$!
wait "$child"
