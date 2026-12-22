#!/bin/sh
# Manual privileged preflight, not the production sharing helper.
# Do not start/stop other network-sharing software during this short probe.
set -eu
case "${1:-lifecycle}" in
  lifecycle) probe=./build/probe-vmnet ;;
  dhcp) probe=./build/probe-vmnet-dhcp ;;
  broker) probe=./build/t2u-share-test ;;
  *) echo 'Expected lifecycle, dhcp or broker' >&2; exit 1 ;;
esac
cd "$(dirname "$0")/.."
if [ "$(id -u)" != 0 ]; then
  echo 'Run with explicit administrator authorization.' >&2
  exit 1
fi
baseline=$(/usr/sbin/sysctl -n net.inet.ip.forwarding)
baseline6=$(/usr/sbin/sysctl -n net.inet6.ip6.forwarding)
case "$baseline" in 0|1) ;; *) exit 1 ;; esac
case "$baseline6" in 0|1) ;; *) exit 1 ;; esac
restore() {
  current=$(/usr/sbin/sysctl -n "$1") || return 1
  if [ "$current" != "$2" ]; then
    /usr/sbin/sysctl -w "$1=$2" || return 1
  fi
  restored=$(/usr/sbin/sysctl -n "$1") || return 1
  [ "$restored" = "$2" ] || return 1
  echo "$1 restored=$restored"
}
cleanup() {
  verdict=$?
  trap - EXIT HUP INT TERM
  if ! restore net.inet.ip.forwarding "$baseline"; then verdict=1; fi
  if ! restore net.inet6.ip6.forwarding "$baseline6"; then verdict=1; fi
  exit "$verdict"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 129' HUP
trap 'exit 143' TERM
echo "forwarding before=$baseline"
if [ "${1:-}" != lifecycle ] && [ -n "${1:-}" ]; then
  # vmnet NAT needs IPv4 forwarding and macOS 27 no longer enables it; the
  # EXIT trap above restores the recorded baseline.
  /usr/sbin/sysctl -w net.inet.ip.forwarding=1 >/dev/null
fi
if [ "${1:-}" = broker ]; then "$probe" "${2:?Missing control socket}"; else "$probe"; fi
after=$(/usr/sbin/sysctl -n net.inet.ip.forwarding)
echo "forwarding after native stop=$after"
if [ "$after" != "$baseline" ]; then
  echo 'Native lifecycle alone did not restore forwarding; wrapper cleanup required.'
fi
