#!/usr/bin/env python3
"""Wireshark extcap plugin for TP-Link Archer T2U Plus (RTL8811AU).

Exposes live 802.11 radiotap (DLT_IEEE802_11_RADIO = 127) capture directly in
Wireshark using the local `t2u` userspace driver.

Install for Wireshark on macOS (optional, user-initiated):
  mkdir -p ~/.config/wireshark/extcap
  ln -sf /path/to/rtl8821au-macos/scripts/t2u-extcap.py ~/.config/wireshark/extcap/t2u-extcap.py
"""

from __future__ import annotations

import argparse
import os
import signal
import stat
import subprocess
import sys
from pathlib import Path

INTERFACE = "t2u0"
VALID_WIDTHS = ("20", "40", "40+", "40-", "80")
REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIRMWARE = REPO_ROOT / "references" / "rtw88" / "firmware" / "rtw8821a_fw.bin"
DEFAULT_DRIVER = REPO_ROOT / "build" / "t2u"


def resolve_driver() -> Path:
    override = os.environ.get("T2U_BIN", "").strip()
    return Path(override) if override else DEFAULT_DRIVER


def cmd_extcap_interfaces() -> int:
    print("extcap {version=1.0}{help=https://www.wireshark.org/docs/wsdg_html_chunked/ChCaptureExtcap.html}")
    print(f"interface {{value={INTERFACE}}}{{display=TP-Link T2U Plus (RTL8811AU)}}")
    return 0


def cmd_extcap_dlts(interface: str) -> int:
    if interface != INTERFACE:
        print(f"unknown extcap interface: {interface}", file=sys.stderr)
        return 2
    print("dlt {number=127}{name=IEEE802_11_RADIO}{display=802.11 plus radiotap header}")
    return 0


def cmd_extcap_config(interface: str) -> int:
    if interface != INTERFACE:
        print(f"unknown extcap interface: {interface}", file=sys.stderr)
        return 2
    lines = [
        "arg {number=0}{call=--channel}{display=Channel or Hop List}{type=string}{default=36}"
        "{tooltip=Single channel (e.g. 6, 36, 149) or comma-separated hop list (e.g. 1,6,11)}{required=true}",
        "arg {number=1}{call=--width}{display=Channel Width}{type=selector}{default=20}"
        "{tooltip=Channel bandwidth (20, 40, 40+, 40-, or 80 MHz on 5 GHz)}",
        "value {arg=1}{value=20}{display=20 MHz}{default=true}",
        "value {arg=1}{value=40}{display=40 MHz (auto)}{default=false}",
        "value {arg=1}{value=40+}{display=40 MHz (upper secondary)}{default=false}",
        "value {arg=1}{value=40-}{display=40 MHz (lower secondary)}{default=false}",
        "value {arg=1}{value=80}{display=80 MHz (5 GHz VHT80)}{default=false}",
        "arg {number=2}{call=--hop}{display=Hop Interval (ms)}{type=integer}{range=0,3600000}{default=0}"
        "{tooltip=Channel hop dwell time in milliseconds (0 = auto/disabled)}",
        "arg {number=3}{call=--bpf}{display=BPF Capture Filter}{type=string}{default=}"
        "{tooltip=Optional libpcap BPF filter (e.g. 'wlan type mgt'; leave blank for all frames)}",
        f"arg {{number=4}}{{call=--firmware}}{{display=Firmware Image}}{{type=fileselect}}{{default={DEFAULT_FIRMWARE}}}"
        "{tooltip=Pinned RTL8821A firmware binary (rtw8821a_fw.bin)}",
        "arg {number=5}{call=--seconds}{display=Duration (seconds)}{type=integer}{range=0,86400}{default=0}"
        "{tooltip=Stop capture automatically after N seconds (0 = capture until stopped)}",
        "arg {number=6}{call=--mac}{display=Custom MAC (optional)}{type=string}{default=}"
        "{tooltip=Optional MAC override: 'random' or XX:XX:XX:XX:XX:XX}",
    ]
    for line in lines:
        print(line)
    return 0


def build_driver_argv(args: argparse.Namespace) -> list[str]:
    if args.extcap_interface != INTERFACE:
        raise ValueError(f"unknown extcap interface: {args.extcap_interface}")
    if not args.fifo:
        raise ValueError("--fifo is required for --capture")
    channel = (args.channel or "").strip()
    if not channel:
        raise ValueError("--channel must not be empty")
    width = (args.width or "20").strip()
    if width not in VALID_WIDTHS:
        raise ValueError(f"invalid --width: {width}")
    if args.hop < 0 or args.hop > 3600000 or (0 < args.hop < 10):
        raise ValueError("--hop must be 0 or 10..3600000 ms")
    if args.seconds < 0 or args.seconds > 86400:
        raise ValueError("--seconds must be 0..86400")
    bpf = (args.bpf or "").strip()
    if bpf.lower() == "none":
        bpf = ""
    firmware = (args.firmware or str(DEFAULT_FIRMWARE)).strip()
    if not firmware:
        raise ValueError("--firmware must not be empty")

    driver = resolve_driver()
    argv = [str(driver)]
    mac = (args.mac or "").strip()
    if mac:
        argv.extend(["--mac", mac])
    argv.extend(["monitor", firmware, channel, str(args.seconds), "-", bpf, width])
    if args.hop >= 10:
        argv.extend(["--hop", str(args.hop)])
    return argv


def cmd_capture(args: argparse.Namespace) -> int:
    try:
        argv = build_driver_argv(args)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    driver_path = Path(argv[0])
    if not driver_path.exists():
        print(f"driver binary not found: {driver_path}", file=sys.stderr)
        return 1

    fifo_path = args.fifo
    try:
        st = os.stat(fifo_path)
    except OSError as exc:
        print(f"cannot stat fifo {fifo_path}: {exc}", file=sys.stderr)
        return 2
    if not stat.S_ISFIFO(st.st_mode):
        print(f"fifo path is not a named pipe: {fifo_path}", file=sys.stderr)
        return 2

    # Open FIFO for writing (blocks until Wireshark/reader opens read end),
    # then hand it directly to t2u as stdout while keeping stderr separate.
    fifo_fd = os.open(fifo_path, os.O_WRONLY)
    proc: subprocess.Popen[bytes] | None = None

    def forward_signal(signum: int, _frame: object) -> None:
        if proc is not None and proc.poll() is None:
            try:
                proc.send_signal(signal.SIGINT)
            except OSError:
                pass

    signal.signal(signal.SIGINT, forward_signal)
    signal.signal(signal.SIGTERM, forward_signal)

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=fifo_fd,
            stderr=sys.stderr,
            close_fds=True,
        )
    finally:
        os.close(fifo_fd)

    try:
        return proc.wait()
    except KeyboardInterrupt:
        if proc.poll() is None:
            try:
                proc.send_signal(signal.SIGINT)
                return proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                return proc.wait(timeout=3)
        return proc.returncode or 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Wireshark extcap plugin for RTL8811AU (t2u)")
    parser.add_argument("--extcap-interfaces", action="store_true")
    parser.add_argument("--extcap-version", default="")
    parser.add_argument("--extcap-dlts", action="store_true")
    parser.add_argument("--extcap-config", action="store_true")
    parser.add_argument("--extcap-interface", default="")
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--fifo", default="")
    parser.add_argument("--channel", default="36")
    parser.add_argument("--width", default="20")
    parser.add_argument("--hop", type=int, default=0)
    parser.add_argument("--bpf", default="")
    parser.add_argument("--firmware", default=str(DEFAULT_FIRMWARE))
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--mac", default="")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.extcap_interfaces:
        return cmd_extcap_interfaces()
    if args.extcap_dlts:
        return cmd_extcap_dlts(args.extcap_interface)
    if args.extcap_config:
        return cmd_extcap_config(args.extcap_interface)
    if args.capture:
        return cmd_capture(args)
    print("expected one of --extcap-interfaces, --extcap-dlts, --extcap-config, or --capture", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
