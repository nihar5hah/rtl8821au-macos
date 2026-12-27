#!/usr/bin/env python3
"""Bounded passive channel sweep using the existing fixed-channel USB driver.

Each channel is a fresh radio session and separate PCAP, with capture gaps.
No root helper, association, packet transmission or network-settings changes.
"""
import argparse
from pathlib import Path
import re
import runpy
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "build/t2u"
FIRMWARE = ROOT / "references/rtw88/firmware/rtw8821a_fw.bin"
verify = runpy.run_path(str(ROOT / "tests/verify-monitor.py"))["verify"]


def own_station(interface):
    """Read only channel/width and current MAC; never query credentials or SSID."""
    if not re.fullmatch(r"en[0-9]+", interface):
        raise ValueError("choose a macOS Wi-Fi interface such as en0")
    query = '''import Foundation
import CoreWLAN
guard CommandLine.arguments.count == 2,
      let i = CWWiFiClient.shared().interface(withName: CommandLine.arguments[1]),
      i.powerOn(), i.interfaceMode().rawValue == 1,
      let c = i.wlanChannel() else { exit(1) }
print("\\(c.channelNumber) \\(c.channelWidth.rawValue)")'''
    values = subprocess.run(["/usr/bin/swift", "-e", query, interface], check=True,
                            capture_output=True, text=True, timeout=30).stdout.split()
    if len(values) != 2 or any(not value.isdecimal() for value in values):
        raise ValueError("CoreWLAN did not report a usable channel/width")
    channel, width_id = map(int, values)
    width = {1: 20, 2: 40, 3: 80}.get(width_id)
    if not 1 <= channel <= 165 or width is None:
        raise ValueError("current Wi-Fi channel/width is outside this capture mode")
    status = subprocess.run(["/sbin/ifconfig", interface], check=True,
                            capture_output=True, text=True, timeout=5).stdout
    addresses = re.findall(r"^\s*ether ([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s*$", status, re.M)
    if len(addresses) != 1 or not re.search(r"^\s*status: active\s*$", status, re.M):
        raise ValueError("interface is inactive or its current MAC is unavailable")
    mac = addresses[0].lower()
    if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
        raise ValueError("interface MAC must be nonzero unicast")
    expression = " or ".join(f"wlan addr{index} {mac}" for index in (1, 2, 3))
    return channel, width, expression


def run_capture(command, seconds):
    child = subprocess.Popen(command, start_new_session=True)
    try:
        return child.wait(timeout=seconds + 120)
    except (KeyboardInterrupt, subprocess.TimeoutExpired):
        # No Popen context manager: its exit can introduce an unbounded wait.
        previous = {sig: signal.signal(sig, signal.SIG_IGN)
                    for sig in (signal.SIGINT, signal.SIGTERM)}
        try:
            child.send_signal(signal.SIGINT)
            try:
                child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                child.kill()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    raise RuntimeError("driver did not exit after kill; hardware cleanup unconfirmed")
                raise RuntimeError("driver killed; hardware cleanup unconfirmed; replug adapter")
        except ProcessLookupError:
            pass
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        raise


def sweep(channels, seconds, cycles, output, capture_filter, width=20, *,
          require_ht_data=False, require_vht_data=False):
    if sys.flags.optimize:
        raise ValueError("run without -O: capture verification requires assertions")
    supported = {int(value) for value in subprocess.run(
        [str(DRIVER), "monitor-channels", str(width)], check=True, capture_output=True,
        text=True, timeout=5).stdout.split()}
    if not channels or len(set(channels)) != len(channels) or not set(channels) <= supported:
        unsupported = sorted(set(channels) - supported)
        detail = f"unsupported channels at {width} MHz: {unsupported}; " if unsupported else ""
        raise ValueError(f"{detail}choose unique supported channels (valid at {width} MHz: {sorted(supported)}); use --list-channels")
    if seconds < 1 or cycles < 1:
        raise ValueError("seconds and cycles must be at least 1")
    if capture_filter.lstrip().startswith("-"):
        raise ValueError("--filter must not start with '-'")
    output.mkdir(mode=0o700)  # Exclusive: existing directories/symlinks are refused.
    for cycle in range(1, cycles + 1):
        for channel in channels:
            path = output / f"cycle-{cycle:02d}-channel-{channel:03d}.pcap"
            print(f"Capturing cycle={cycle}/{cycles} channel={channel} output={path}", flush=True)
            command = [str(DRIVER), "monitor", str(FIRMWARE), str(channel),
                       str(seconds), str(path), capture_filter, str(width)]
            result = run_capture(command, seconds)
            if result:
                raise RuntimeError(f"capture exited {result}; stopped, partial files retained in {output}")
            verify(path, expected_channel=channel, require_ht_data=require_ht_data,
                   require_vht_data=require_vht_data, width=width)
    print(f"PASS: {len(channels) * cycles} independently verified captures in {output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-channels", action="store_true")
    parser.add_argument("--channels", help="ordered, unique comma-separated channels, e.g. 1,36")
    parser.add_argument("--own-interface", help="read current channel/width and filter to this Mac interface only (e.g. en0)")
    parser.add_argument("--seconds", type=int, default=10, help="capture seconds per channel (default: 10)")
    parser.add_argument("--cycles", type=int, default=1)
    parser.add_argument("--width", type=int, choices=(20, 40, 80),
                        help="passive width; 40/80 MHz is experimental, not qualified HT/VHT reception")
    parser.add_argument("--output-dir", type=Path, help="new directory; parent must already exist")
    parser.add_argument("--filter", default=None, help="optional libpcap filter (empty or omitted captures all frames)")
    parser.add_argument("--require-ht-data", action="store_true",
                        help="require valid non-null HT payloads in every capture")
    parser.add_argument("--require-vht-data", action="store_true",
                        help="require valid non-null VHT payloads in every capture")
    args = parser.parse_args()
    if args.own_interface and (args.channels is not None or args.filter is not None or
                              args.width is not None or args.list_channels):
        parser.error("--own-interface cannot be combined with --channels, --filter, --width or --list-channels")
    if args.list_channels:
        return subprocess.run([str(DRIVER), "monitor-channels", str(args.width or 20)],
                              check=True, timeout=5).returncode
    if args.output_dir is None:
        parser.error("--output-dir is required")
    if args.own_interface:
        channel, width, expression = own_station(args.own_interface)
        channels = [channel]
        print(f"Own-interface snapshot: {args.own_interface} channel={channel} width={width}MHz", flush=True)
    else:
        if not args.channels:
            parser.error("--channels or --own-interface is required")
        channels = [int(value) for value in args.channels.split(",")]
        width, expression = args.width or 20, args.filter or ""
    sweep(channels, args.seconds, args.cycles, args.output_dir.absolute(), expression, width,
          require_ht_data=args.require_ht_data, require_vht_data=args.require_vht_data)
    return 0


def interrupted(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Sweep interrupted; stopped, partial captures retained.", file=sys.stderr)
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, AssertionError, subprocess.SubprocessError) as error:
        print(f"Sweep failed: {error}; no further channel will run.", file=sys.stderr)
        sys.exit(1)
