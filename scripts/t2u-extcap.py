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
import time
from pathlib import Path

INTERFACE = "t2u0"
VALID_WIDTHS = ("20", "40", "40+", "40-", "80")
# Receive channels accepted by `t2u monitor` (src/t2u.c channels[]).
CHANNELS = (
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165,
)
CHANNEL_SPEC_MAX = 128
FILTER_MAX = 1024
SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
_SIBLING_FIRMWARE = SCRIPT_DIR / "rtw8821a_fw.bin"
_SIBLING_DRIVER = SCRIPT_DIR / "t2u"
DEFAULT_FIRMWARE = (
    _SIBLING_FIRMWARE if _SIBLING_FIRMWARE.is_file()
    else REPO_ROOT / "references" / "rtw88" / "firmware" / "rtw8821a_fw.bin"
)
DEFAULT_DRIVER = (
    _SIBLING_DRIVER if _SIBLING_DRIVER.is_file()
    else REPO_ROOT / "build" / "t2u"
)


def resolve_driver() -> Path:
    override = os.environ.get("T2U_BIN", "").strip()
    return Path(override) if override else DEFAULT_DRIVER


def channel_supported(channel: int, width: str) -> bool:
    """Mirror of t2u's capturePlanEx() channel/width compatibility."""
    if channel not in CHANNELS:
        return False
    if width == "20":
        return True
    if 1 <= channel <= 13:  # 2.4 GHz (t2u band24)
        if width == "40":  # auto: HT40+ on 1..9, HT40- on 10..13
            return True
        if width == "40+":
            return channel <= 9
        if width == "40-":
            return channel >= 5
        return False  # 80 MHz is 5 GHz only
    if not 36 <= channel <= 161:
        return False
    if width == "80":
        return True
    if width not in ("40", "40+", "40-"):
        return False
    first = 149 if channel >= 149 else 100 if channel >= 100 else 36
    base = first + (channel - first) // 16 * 16
    side = 1 if ((channel - base) // 4) % 2 else 2
    if width == "40+":
        return side == 2
    if width == "40-":
        return side == 1
    return True


def validate_channel_spec(spec: str, width: str) -> str:
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("--channel must not be empty")
    if len(spec) > CHANNEL_SPEC_MAX:
        raise ValueError("--channel is too long")
    if spec in ("2g", "5g", "all"):
        if spec == "2g":
            candidates = [c for c in CHANNELS if c <= 13]
        elif spec == "5g":
            candidates = [c for c in CHANNELS if c > 14]
        else:
            candidates = list(CHANNELS)
        if not any(channel_supported(c, width) for c in candidates):
            raise ValueError(f"--width {width} is not supported for channel set {spec}")
        return spec
    channels: list[int] = []
    for token in spec.split(","):
        if not token.isascii() or not token.isdigit():
            raise ValueError(f"invalid --channel list: {spec}")
        value = int(token)
        if value not in CHANNELS:
            raise ValueError(f"unsupported channel in --channel: {token}")
        channels.append(value)
    if not all(channel_supported(c, width) for c in channels):
        raise ValueError(f"--width {width} is not supported for --channel {spec}")
    return ",".join(str(c) for c in channels)


def validate_filter(value: str, flag: str) -> str:
    value = (value or "").strip()
    if value.lower() == "none":
        return ""
    if len(value) > FILTER_MAX:
        raise ValueError(f"{flag} is too long (max {FILTER_MAX} characters)")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{flag} must not contain control characters")
    if value.startswith("-"):
        raise ValueError(f"{flag} must not start with '-'")
    return value


def validate_mac(value: str) -> str:
    mac = (value or "").strip()
    if not mac:
        return ""
    if mac == "random":
        return mac
    parts = mac.split(":")
    if len(parts) != 6 or any(len(p) != 2 or any(c not in "0123456789abcdefABCDEF" for c in p) for p in parts):
        raise ValueError("--mac must be 'random' or XX:XX:XX:XX:XX:XX")
    octets = [int(p, 16) for p in parts]
    if octets[0] & 1 or not any(octets):
        raise ValueError("--mac must be a non-zero unicast address")
    return mac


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
        "{tooltip=Single channel (e.g. 6, 36, 149), comma-separated hop list (e.g. 1,6,11), or 2g/5g/all}{required=true}",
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
        "{tooltip=Optional libpcap BPF filter (e.g. 'wlan type mgt'; leave blank for all frames). The Wireshark capture filter field is also honoured}",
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
    width = (args.width or "20").strip()
    if width not in VALID_WIDTHS:
        raise ValueError(f"invalid --width: {width}")
    channel = validate_channel_spec(args.channel, width)
    if args.hop < 0 or args.hop > 3600000 or (0 < args.hop < 10):
        raise ValueError("--hop must be 0 or 10..3600000 ms")
    if args.seconds < 0 or args.seconds > 86400:
        raise ValueError("--seconds must be 0..86400")
    # Wireshark passes the live capture-filter box via --extcap-capture-filter;
    # fall back to the per-interface --bpf option only when that is empty.
    raw_capture_filter = (args.extcap_capture_filter or "").strip()
    if raw_capture_filter:
        bpf = validate_filter(raw_capture_filter, "--extcap-capture-filter")
    else:
        bpf = validate_filter(args.bpf, "--bpf")
    firmware = (args.firmware or str(DEFAULT_FIRMWARE)).strip()
    if not firmware:
        raise ValueError("--firmware must not be empty")
    if firmware.startswith("-"):
        raise ValueError("--firmware must not start with '-'")
    mac = validate_mac(args.mac)

    driver = resolve_driver()
    argv = [str(driver)]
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
    if not driver_path.is_file() or not os.access(driver_path, os.X_OK):
        print(f"driver binary not found or not executable: {driver_path}", file=sys.stderr)
        return 1

    fifo_path = args.fifo
    # Open FIFO directly with O_NOFOLLOW and verify via fstat to avoid stat->open TOCTOU.
    # (Blocks until Wireshark/reader opens read end, then hands fd directly to t2u.)
    try:
        fifo_fd = os.open(fifo_path, os.O_WRONLY | os.O_NOFOLLOW)
    except OSError as exc:
        print(f"cannot open fifo {fifo_path}: {exc}", file=sys.stderr)
        return 2
    try:
        fd_stat = os.fstat(fifo_fd)
    except OSError as exc:
        os.close(fifo_fd)
        print(f"cannot fstat fifo {fifo_path}: {exc}", file=sys.stderr)
        return 2
    if not stat.S_ISFIFO(fd_stat.st_mode):
        os.close(fifo_fd)
        print(f"fifo path is not a named pipe: {fifo_path}", file=sys.stderr)
        return 2
    pending_signal = 0
    stop_deadline: float | None = None

    def forward_signal(signum: int, _frame: object) -> None:
        nonlocal pending_signal
        # t2u handles SIGINT and SIGTERM with radio/tunnel cleanup; a
        # hangup is mapped to SIGINT so cleanup still runs.
        pending_signal = signal.SIGINT if signum == signal.SIGHUP else signum

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, forward_signal)

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=fifo_fd,
            stderr=sys.stderr,
            close_fds=True,
        )
    except OSError as exc:
        print(f"cannot launch driver {argv[0]}: {exc}", file=sys.stderr)
        return 1
    finally:
        os.close(fifo_fd)

    while True:
        sig = pending_signal
        if sig:
            pending_signal = 0
            if proc.poll() is None:
                try:
                    proc.send_signal(sig)
                except OSError:
                    pass
                if stop_deadline is None:
                    stop_deadline = time.monotonic() + 3.0
        if stop_deadline is not None and time.monotonic() >= stop_deadline and proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                code = proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                code = -signal.SIGKILL
            break
        try:
            code = proc.wait(timeout=0.05)
            break
        except subprocess.TimeoutExpired:
            continue
    # Wireshark treats non-zero as capture failure; map signal deaths to 128+N.
    return code if code >= 0 else 128 - code


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Wireshark extcap plugin for RTL8811AU (t2u)")
    parser.add_argument("--extcap-interfaces", action="store_true")
    parser.add_argument("--extcap-version", default="")
    parser.add_argument("--extcap-dlts", action="store_true")
    parser.add_argument("--extcap-config", action="store_true")
    parser.add_argument("--extcap-interface", default="")
    parser.add_argument("--extcap-capture-filter", default="")
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--fifo", default="")
    parser.add_argument("--channel", default="36")
    parser.add_argument("--width", default="20")
    parser.add_argument("--hop", type=int, default=0)
    parser.add_argument("--bpf", default="")
    parser.add_argument("--firmware", default=str(DEFAULT_FIRMWARE))
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--mac", default="")
    # Accepted for Wireshark compatibility; diagnostics go to stderr already.
    parser.add_argument("--log-level", default="")
    parser.add_argument("--log-file", default="")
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
