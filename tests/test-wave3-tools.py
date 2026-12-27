#!/usr/bin/env python3
"""Automated test suite for Wave 3 zero-dependency Python tools:
  - scripts/t2u-pcapng-dsb.py
  - scripts/t2u-gps-wardrive.py
  - scripts/t2u-dashboard.py
  - scripts/t2u-conformance-audit.py

Stdlib only; no USB hardware, no sudo. All sockets bind 127.0.0.1 ephemeral ports.
"""

import csv
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
PCAPNG_TOOL = ROOT / "scripts" / "t2u-pcapng-dsb.py"
GPS_TOOL = ROOT / "scripts" / "t2u-gps-wardrive.py"
DASH_TOOL = ROOT / "scripts" / "t2u-dashboard.py"
AUDIT_TOOL = ROOT / "scripts" / "t2u-conformance-audit.py"
TCPDUMP = Path("/usr/sbin/tcpdump")


def run_tool(script, *args, stdin_bytes=None, stdin_text=None, timeout=15):
    kwargs = {"capture_output": True, "timeout": timeout}
    if stdin_bytes is not None:
        kwargs["input"] = stdin_bytes
    elif stdin_text is not None:
        kwargs["input"] = stdin_text.encode("utf-8")
    return subprocess.run([sys.executable, str(script), *args], **kwargs)


def make_radiotap(freq=2437, rssi=-52, flags=0x10):
    # Present: FLAGS(1), CHANNEL(3), DBM_SIGNAL(5)
    present = (1 << 1) | (1 << 3) | (1 << 5)
    return (
        struct.pack("<BBHI", 0, 0, 16, present)
        + bytes([flags, 0])
        + struct.pack("<HH", freq, 0x0080)
        + struct.pack("<b", rssi)
        + b"\x00"
    )


def add_fcs(frame):
    return frame + struct.pack("<I", zlib.crc32(frame) & 0xFFFFFFFF)


def make_beacon(bssid_bytes, ssid, channel=6, cap=0x0411, ies=b"", freq=2437, rssi=-55):
    da = b"\xff\xff\xff\xff\xff\xff"
    hdr = b"\x80\x00\x00\x00" + da + bssid_bytes + bssid_bytes + b"\x00\x00"
    fixed = struct.pack("<QHH", 12345678, 100, cap)
    ssid_b = ssid.encode("utf-8")
    base_ies = bytes([0, len(ssid_b)]) + ssid_b + bytes([3, 1, channel]) + ies
    return make_radiotap(freq=freq, rssi=rssi, flags=0x10) + add_fcs(hdr + fixed + base_ies)


def make_rsn_ie(group=4, pairwise=(4,), akms=(2,), caps=0x0000, gmgmt=None):
    oui = b"\x00\x0f\xac"
    body = bytearray(struct.pack("<H", 1))
    body += oui + bytes([group])
    body += struct.pack("<H", len(pairwise))
    for pw in pairwise:
        body += oui + bytes([pw])
    body += struct.pack("<H", len(akms))
    for akm in akms:
        body += oui + bytes([akm])
    body += struct.pack("<H", caps)
    if gmgmt is not None:
        body += struct.pack("<H", 0)  # 0 PMKIDs
        body += oui + bytes([gmgmt])
    return bytes([48, len(body)]) + bytes(body)


def make_wpa1_ie():
    # MS OUI 00:50:f2, type 1, ver 1, group TKIP, 1x pairwise TKIP, 1x AKM PSK
    ms = b"\x00\x50\xf2"
    body = ms + b"\x01" + struct.pack("<H", 1) + ms + b"\x02"
    body += struct.pack("<H", 1) + ms + b"\x02"
    body += struct.pack("<H", 1) + ms + b"\x02"
    return bytes([221, len(body)]) + body


def make_mgmt_frame(subtype, da, sa, bssid, body=b"", protected=False, freq=2437):
    fc0 = (subtype << 4)
    fc1 = 0x40 if protected else 0x00
    hdr = bytes([fc0, fc1, 0, 0]) + da + sa + bssid + b"\x00\x00"
    return make_radiotap(freq=freq, rssi=-60, flags=0x10) + add_fcs(hdr + body)


def make_pcap(records, endian="<", nano=False, linktype=127):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = bytearray(struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype))
    for payload, sec, frac in records:
        out += struct.pack(endian + "IIII", sec, frac, len(payload), len(payload))
        out += payload
    return bytes(out)


def nmea_wrap(body):
    calc = 0
    for ch in body:
        calc ^= ord(ch)
    return f"${body}*{calc:02X}"


class TestPcapngDsb(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_convert_with_dsb_inspect_and_tcpdump(self):
        pcap_path = self.dir / "in.pcap"
        keylog_path = self.dir / "own.keylog"
        out_path = self.dir / "out.pcapng"

        bcn1 = make_beacon(bytes.fromhex("021122334455"), "LabNet", channel=6, ies=make_rsn_ie())
        bcn2 = make_beacon(bytes.fromhex("02aabbccddee"), "Test5G", channel=36, freq=5180, ies=make_rsn_ie(akms=(8,), caps=0x00C0, gmgmt=6))
        pcap_path.write_bytes(make_pcap([(bcn1, 1700000001, 125000), (bcn2, 1700000002, 500000)]))

        pmk = "ab" * 32
        # Include odd-length passphrase + bare 64-hex PMK to exercise DSB 32-bit padding.
        keylog_path.write_text(f'# comment\n{pmk.upper()}\n"wpa-pwd","hunter2pass:LabNet1"\n', encoding="utf-8")

        res = run_tool(
            PCAPNG_TOOL,
            str(pcap_path),
            "-o", str(out_path),
            "--keylog", str(keylog_path),
            "--keylog-comment", "own lab capture",
            "--comment", "shb note",
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertNotIn(pmk.encode(), res.stdout)
        self.assertNotIn(pmk.encode(), res.stderr)
        self.assertNotIn(b"hunter2pass", res.stdout)
        stats = json.loads(res.stdout.decode())
        self.assertEqual(stats["packets"], 2)
        self.assertTrue(stats["dsb_written"])
        self.assertEqual(stats["dsb_secrets_type"], "0x57494649")

        mode = stat.S_IMODE(out_path.stat().st_mode)
        self.assertEqual(mode, 0o600, f"expected 0600, got {oct(mode)}")

        insp = run_tool(PCAPNG_TOOL, "--inspect", str(out_path), "--json")
        self.assertEqual(insp.returncode, 0, insp.stderr.decode())
        self.assertNotIn(pmk.encode(), insp.stdout)
        self.assertNotIn(b"hunter2pass", insp.stdout)
        report = json.loads(insp.stdout.decode())
        self.assertTrue(report["valid"])
        self.assertEqual(report["shb_count"], 1)
        self.assertEqual(report["idb_count"], 1)
        self.assertEqual(report["dsb_count"], 1)
        self.assertEqual(report["epb_count"], 2)
        dsb = [b for b in report["blocks"] if b["name"] == "DSB"][0]
        self.assertEqual(dsb["secrets_type"], "0x57494649")
        self.assertEqual(dsb["comment"], "own lab capture")
        self.assertEqual(dsb["entry_lines"], 2)
        self.assertTrue(dsb["secrets_redacted"])
        idb = [b for b in report["blocks"] if b["name"] == "IDB"][0]
        self.assertEqual(idb["linktype"], 127)
        # Verify 32-bit block alignment and trailing lengths across entire file.
        raw = out_path.read_bytes()
        off = 0
        while off < len(raw):
            btype, blen = struct.unpack_from("<II", raw, off)
            self.assertEqual(blen % 4, 0)
            trail = struct.unpack_from("<I", raw, off + blen - 4)[0]
            self.assertEqual(blen, trail)
            off += blen
        self.assertEqual(off, len(raw))

        # Verify /usr/sbin/tcpdump -nn -r parses the generated PCAPNG cleanly.
        if TCPDUMP.exists():
            td = subprocess.run([str(TCPDUMP), "-nn", "-r", str(out_path)], capture_output=True, timeout=10)
            self.assertEqual(td.returncode, 0, td.stderr.decode(errors="replace"))
            out_txt = td.stdout.decode(errors="replace")
            self.assertIn("LabNet", out_txt)
            self.assertIn("Test5G", out_txt)

    def test_nanosecond_big_endian_and_tls_type(self):
        pcap_path = self.dir / "be_ns.pcap"
        keylog_path = self.dir / "tls.log"
        out_path = self.dir / "tls.pcapng"
        bcn = make_beacon(bytes.fromhex("020000000001"), "NanoNet", channel=1, freq=2412)
        pcap_path.write_bytes(make_pcap([(bcn, 1700000010, 987654321)], endian=">", nano=True))
        keylog_path.write_text("CLIENT_RANDOM deadbeef cafebabe\n", encoding="utf-8")

        res = run_tool(PCAPNG_TOOL, str(pcap_path), "-o", str(out_path), "--keylog", str(keylog_path), "--secrets-type", "tls")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        insp = run_tool(PCAPNG_TOOL, "--inspect", str(out_path), "--json")
        rep = json.loads(insp.stdout.decode())
        idb = [b for b in rep["blocks"] if b["name"] == "IDB"][0]
        dsb = [b for b in rep["blocks"] if b["name"] == "DSB"][0]
        epb = [b for b in rep["blocks"] if b["name"] == "EPB"][0]
        self.assertEqual(idb["tsresol"], 9)
        self.assertEqual(dsb["secrets_type"], "0x544c534b")
        self.assertAlmostEqual(epb["timestamp"], 1700000010.987654321, places=6)
        # Exact integer sec/nsec and decimal string avoid float64 rounding loss (~128-256 ns at epoch).
        self.assertEqual(epb["timestamp_sec"], 1700000010)
        self.assertEqual(epb["timestamp_nsec"], 987654321)
        self.assertEqual(epb["timestamp_str"], "1700000010.987654321")
        insp_txt = run_tool(PCAPNG_TOOL, "--inspect", str(out_path))
        self.assertEqual(insp_txt.returncode, 0, insp_txt.stderr.decode())
        self.assertIn(b"ts=1700000010.987654321", insp_txt.stdout)
        if TCPDUMP.exists():
            td = subprocess.run([str(TCPDUMP), "-nn", "-r", str(out_path)], capture_output=True, timeout=10)
            self.assertEqual(td.returncode, 0, td.stderr.decode(errors="replace"))

    def test_streaming_no_whole_file_bytesio(self):
        # Verify main() streams directly from fd rather than wrapping the whole file in BytesIO.
        src = PCAPNG_TOOL.read_text(encoding="utf-8")
        self.assertNotIn("BytesIO", src)
        self.assertIn("open_regular_input", src)
        self.assertIn("MAX_KEYLOG_BYTES", src)

    def test_no_keylog_mode_0644_and_symlink_fifo_refusal(self):
        pcap_path = self.dir / "plain.pcap"
        out_path = self.dir / "plain.pcapng"
        pcap_path.write_bytes(make_pcap([(make_beacon(bytes.fromhex("020000000002"), "Plain"), 10, 0)]))
        res = run_tool(PCAPNG_TOOL, str(pcap_path), "-o", str(out_path))
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o644)

        # Refuse malformed keylog without leaking contents.
        bad_key = self.dir / "bad.key"
        bad_key.write_text("TOPSECRET_BAD_LINE\n", encoding="utf-8")
        res_bad = run_tool(PCAPNG_TOOL, str(pcap_path), "-o", str(self.dir / "x.pcapng"), "--keylog", str(bad_key))
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertNotIn(b"TOPSECRET_BAD_LINE", res_bad.stderr)

        # Refuse symlink output.
        target = self.dir / "target.txt"
        target.write_text("keep", encoding="utf-8")
        link = self.dir / "outlink.pcapng"
        link.symlink_to(target)
        res_link = run_tool(PCAPNG_TOOL, str(pcap_path), "-o", str(link))
        self.assertNotEqual(res_link.returncode, 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

        # Refuse FIFO output without blocking.
        fifo = self.dir / "out.fifo"
        os.mkfifo(fifo)
        res_fifo = run_tool(PCAPNG_TOOL, str(pcap_path), "-o", str(fifo), timeout=5)
        self.assertNotEqual(res_fifo.returncode, 0)

    def test_inplace_tsresol_base2_multi_shb_opt_limit_and_inspect_cap(self):
        import importlib.util, io
        spec = importlib.util.spec_from_file_location("pcapng_mod", str(PCAPNG_TOOL))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # In-place conversion (-o same path) must not truncate input.
        same = self.dir / "same.pcap"
        same.write_bytes(make_pcap([(make_beacon(bytes.fromhex("020000000003"), "InPlace"), 10, 0)]))
        res = run_tool(PCAPNG_TOOL, str(same), "-o", str(same), "--json")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(json.loads(res.stdout.decode())["packets"], 1)
        insp = run_tool(PCAPNG_TOOL, "--inspect", str(same), "--json")
        self.assertEqual(insp.returncode, 0, insp.stderr.decode())
        self.assertEqual(json.loads(insp.stdout.decode())["epb_count"], 1)

        # encode_options rejects values > 0xFFFF.
        with self.assertRaises(mod.ToolError):
            mod.encode_options([(mod.OPT_COMMENT, b"x" * 0x10000)])

        # Multi-SHB resets section interface_id/ts_meta; base-2 tsresol formats as 2^-4.
        idb_b2 = mod.wrap_block(
            mod.BLOCK_IDB,
            struct.pack("<HHI", 127, 0, 65535) + mod.encode_options([(mod.OPT_IF_TSRESOL, bytes([0x84]))]),
        )
        epb0 = mod.wrap_block(
            mod.BLOCK_EPB,
            struct.pack("<IIIII", 0, 0, 16, 4, 4) + b"abcd",
        )
        multi = mod.build_shb() + mod.build_idb(is_ns=True) + mod.build_shb() + idb_b2 + epb0
        multi_path = self.dir / "multi.pcapng"
        multi_path.write_bytes(multi)
        rep = json.loads(run_tool(PCAPNG_TOOL, "--inspect", str(multi_path), "--json").stdout.decode())
        self.assertEqual(rep["shb_count"], 2)
        self.assertEqual(rep["idb_count"], 2)
        self.assertEqual(rep["blocks"][3]["interface_id"], 0)
        self.assertEqual(rep["blocks"][4]["timestamp_sec"], 1)
        txt = run_tool(PCAPNG_TOOL, "--inspect", str(multi_path)).stdout.decode()
        self.assertIn("tsresol=2^-4", txt)

        # inspect_pcapng caps stored blocks while counting total blocks/EPBs accurately.
        many = bytearray(mod.build_shb() + mod.build_idb())
        for _ in range(mod.MAX_INSPECT_BLOCKS + 5):
            many += epb0
        cap_rep = mod.inspect_pcapng(io.BytesIO(bytes(many)))
        self.assertTrue(cap_rep["blocks_truncated"])
        self.assertEqual(len(cap_rep["blocks"]), mod.MAX_INSPECT_BLOCKS)
        self.assertEqual(cap_rep["block_count"], mod.MAX_INSPECT_BLOCKS + 7)
        self.assertEqual(cap_rep["epb_count"], mod.MAX_INSPECT_BLOCKS + 5)


class TestGpsWardrive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_nmea_checksum_dedup_geojson_and_wigle_escaping(self):
        nmea_path = self.dir / "track.nmea"
        good_rmc = nmea_wrap("GPRMC,123519,A,3746.4940,N,12225.1640,W,0.0,0.0,251226,,,A")
        good_gga = nmea_wrap("GNGGA,123519,3746.4940,N,12225.1640,W,1,08,0.9,15.4,M,0.0,M,,")
        # Bad checksum must be ignored (even though coordinates differ).
        bad_gga = "$GPGGA,123520,4000.0000,N,07000.0000,W,1,08,0.9,99.0,M,0.0,M,,*00"
        nmea_path.write_text("\n".join([good_rmc, good_gga, bad_gga]) + "\n", encoding="utf-8")

        ndjson = "\n".join([
            json.dumps({"type": "beacon", "channel": 6, "bssid": "AA:BB:CC:DD:EE:01", "ssid": "=CMD|' /C calc'!A0", "signal_dbm": -78, "privacy": True, "security": "WPA2-PSK", "pmf": "capable", "ht": True, "vht": False, "wmm": True}),
            json.dumps({"type": "beacon", "channel": 6, "bssid": "aa:bb:cc:dd:ee:01", "ssid": "=CMD|' /C calc'!A0", "signal_dbm": -52, "privacy": True, "security": "WPA2-PSK", "pmf": "capable", "ht": True, "vht": False, "wmm": True}),
            json.dumps({"type": "beacon", "channel": 36, "bssid": "02:11:22:33:44:55", "ssid": " +PlusNet", "signal_dbm": -61, "privacy": True, "security": "WPA3-SAE", "pmf": "required", "ht": True, "vht": True, "wmm": True}),
            json.dumps({"type": "scan_done", "count": 2, "frames": 3, "rejected": 0}),
            "not-json",
        ]) + "\n"

        gj_path = self.dir / "out.geojson"
        csv_path = self.dir / "out.csv"
        res = run_tool(GPS_TOOL, "--nmea", str(nmea_path), "--geojson", str(gj_path), "--wigle-csv", str(csv_path), "--stats", stdin_text=ndjson)
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        stats = json.loads(res.stderr.decode())
        self.assertEqual(stats["nmea_valid"], 2)
        self.assertEqual(stats["nmea_invalid"], 1)
        self.assertEqual(stats["unique_bssids"], 2)
        self.assertEqual(stats["parse_errors"], 1)

        self.assertEqual(stat.S_IMODE(gj_path.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(csv_path.stat().st_mode), 0o644)

        gj = json.loads(gj_path.read_text(encoding="utf-8"))
        self.assertEqual(gj["type"], "FeatureCollection")
        self.assertEqual(len(gj["features"]), 2)
        by_bssid = {f["properties"]["bssid"]: f for f in gj["features"]}
        f1 = by_bssid["aa:bb:cc:dd:ee:01"]
        self.assertEqual(f1["properties"]["signal_dbm"], -52)  # strongest RSSI kept
        self.assertEqual(f1["properties"]["seen_count"], 2)
        lon, lat, alt = f1["geometry"]["coordinates"]
        self.assertAlmostEqual(lat, 37.7749, places=4)
        self.assertAlmostEqual(lon, -122.4194, places=4)
        self.assertAlmostEqual(alt, 15.4, places=1)
        self.assertEqual(f1["properties"]["gps_utc"], "2026-12-25T12:35:19Z")

        lines = csv_path.read_text(encoding="utf-8").splitlines()
        self.assertTrue(lines[0].startswith("WigleWifi-1.4,"))
        rows = list(csv.DictReader(lines[1:]))
        self.assertEqual(len(rows), 2)
        rmap = {r["MAC"]: r for r in rows}
        self.assertEqual(rmap["aa:bb:cc:dd:ee:01"]["SSID"], "'=CMD|' /C calc'!A0")
        self.assertEqual(rmap["aa:bb:cc:dd:ee:01"]["RSSI"], "-52")  # numeric RSSI preserved
        # HDOP 0.9 * 5.0 = 4.50 approx meters
        self.assertEqual(rmap["aa:bb:cc:dd:ee:01"]["AccuracyMeters"], "4.50")
        self.assertEqual(rmap["02:11:22:33:44:55"]["SSID"], "' +PlusNet")
        self.assertIn("WPA3-SAE", rmap["02:11:22:33:44:55"]["AuthMode"])

    def test_newline_formula_escape_tcp_line_cap_and_aps_cap(self):
        nmea_path = self.dir / "rmc_only.nmea"
        # RMC-only fix has no HDOP, so AccuracyMeters must be empty.
        nmea_path.write_text(
            nmea_wrap("GPRMC,123519,A,3746.4940,N,12225.1640,W,0.0,0.0,251226,,,A") + "\n",
            encoding="utf-8",
        )
        ndjson = json.dumps({
            "type": "beacon",
            "channel": 6,
            "bssid": "02:cc:dd:ee:ff:01",
            "ssid": "\n=HYPERLINK(\"http://x\")",
            "signal_dbm": -50,
            "security": "Open",
        }) + "\n"
        csv_path = self.dir / "nl.csv"
        res = run_tool(GPS_TOOL, "--nmea", str(nmea_path), "--wigle-csv", str(csv_path), stdin_text=ndjson)
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        import io
        csv_text = csv_path.read_text(encoding="utf-8")
        _, csv_body = csv_text.split("\n", 1)
        rows = list(csv.DictReader(io.StringIO(csv_body, newline="")))
        self.assertEqual(rows[0]["SSID"], "'\n=HYPERLINK(\"http://x\")")
        self.assertEqual(rows[0]["AccuracyMeters"], "")

        # Verify TCP NMEA reader caps oversized line without newline and recovers on next line.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        valid_rmc = nmea_wrap("GNRMC,120000,A,3746.4940,N,12225.1640,W,0,0,251226,,,A")

        def _serve_oversized():
            conn, _ = srv.accept()
            with conn:
                conn.sendall(b"$" + b"A" * (70 * 1024) + b"\n")
                conn.sendall((valid_rmc + "\r\n").encode())
                time.sleep(0.2)

        th = threading.Thread(target=_serve_oversized, daemon=True)
        th.start()
        try:
            nd_ok = json.dumps({"type": "beacon", "channel": 1, "bssid": "02:aa:bb:cc:dd:99", "ssid": "AfterBig", "signal_dbm": -42, "security": "Open"}) + "\n"
            gj_path = self.dir / "big.geojson"
            res_big = run_tool(GPS_TOOL, "--nmea-tcp", f"127.0.0.1:{port}", "--wait-fix", "2.0", "--geojson", str(gj_path), "--stats", stdin_text=nd_ok)
            self.assertEqual(res_big.returncode, 0, res_big.stderr.decode())
            stats = json.loads(res_big.stderr.decode())
            self.assertGreaterEqual(stats["nmea_invalid"], 1)
            self.assertEqual(len(json.loads(gj_path.read_text(encoding="utf-8"))["features"]), 1)
        finally:
            srv.close()
            th.join(timeout=2)

        # Verify aps dict cap at 4096.
        many_lines = []
        for i in range(4110):
            many_lines.append(json.dumps({
                "type": "beacon",
                "channel": 6,
                "bssid": f"02:00:00:00:{(i >> 8) & 0xFF:02x}:{i & 0xFF:02x}",
                "ssid": f"AP{i}",
                "signal_dbm": -60,
                "security": "Open",
            }))
        gj_cap = self.dir / "cap.geojson"
        res_cap = run_tool(GPS_TOOL, "--nmea", str(nmea_path), "--geojson", str(gj_cap), "--stats", stdin_text="\n".join(many_lines) + "\n")
        self.assertEqual(res_cap.returncode, 0, res_cap.stderr.decode())
        cap_stats = json.loads(res_cap.stderr.decode())
        self.assertEqual(cap_stats["unique_bssids"], 4096)
        self.assertEqual(cap_stats["ignored"], 14)

    def test_tcp_nmea_stream_and_void_invalidation(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        def _serve():
            conn, _ = srv.accept()
            with conn:
                conn.sendall((nmea_wrap("GNRMC,120000,A,3746.4940,N,12225.1640,W,0,0,251226,,,A") + "\r\n").encode())
                time.sleep(0.2)

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        try:
            ndjson = json.dumps({"type": "beacon", "channel": 1, "bssid": "02:aa:bb:cc:dd:01", "ssid": "TcpAP", "signal_dbm": -40, "privacy": False, "security": "Open"}) + "\n"
            res = run_tool(GPS_TOOL, "--nmea-tcp", f"127.0.0.1:{port}", "--wait-fix", "2.0", stdin_text=ndjson)
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            gj = json.loads(res.stdout.decode())
            self.assertEqual(len(gj["features"]), 1)
            self.assertEqual(gj["features"][0]["properties"]["ssid"], "TcpAP")
        finally:
            srv.close()
            th.join(timeout=2)

        # Void RMC clears previous fix.
        nmea_void = self.dir / "void.nmea"
        nmea_void.write_text(
            "\n".join([
                nmea_wrap("GPRMC,120000,A,3746.4940,N,12225.1640,W,0,0,251226,,,A"),
                nmea_wrap("GPRMC,120001,V,,,,,0,0,251226,,,N"),
            ]) + "\n",
            encoding="utf-8",
        )
        ndjson_v = json.dumps({"type": "beacon", "channel": 1, "bssid": "02:aa:bb:cc:dd:02", "ssid": "LostFix", "signal_dbm": -40, "security": "Open"}) + "\n"
        res_v = run_tool(GPS_TOOL, "--nmea", str(nmea_void), stdin_text=ndjson_v)
        self.assertEqual(res_v.returncode, 0)
        self.assertEqual(len(json.loads(res_v.stdout.decode())["features"]), 0)

    def test_symlink_and_fifo_output_refused(self):
        nmea = self.dir / "ok.nmea"
        nmea.write_text(nmea_wrap("GPRMC,120000,A,3746.4940,N,12225.1640,W,0,0,251226,,,A") + "\n", encoding="utf-8")
        link = self.dir / "out.geojson"
        target = self.dir / "real.txt"
        target.write_text("safe", encoding="utf-8")
        link.symlink_to(target)
        res = run_tool(GPS_TOOL, "--nmea", str(nmea), "--geojson", str(link), stdin_text="")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "safe")

        fifo = self.dir / "out.csv"
        os.mkfifo(fifo)
        res2 = run_tool(GPS_TOOL, "--nmea", str(nmea), "--wigle-csv", str(fifo), stdin_text="", timeout=5)
        self.assertNotEqual(res2.returncode, 0)

    def test_nan_rejection_null_ssid_stdout_stats_and_wpa3_variants(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gps_mod", str(GPS_TOOL))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        self.assertIsNone(mod._parse_lat_lon("+3746.4940", "N", True))
        self.assertIsNone(mod._parse_lat_lon("37 6.4940", "N", True))
        self.assertIsNone(mod._parse_lat_lon("37nan", "N", True))
        bad_gga = nmea_wrap("GPGGA,123519,3746.4940,N,12225.1640,W,1,08,nan,inf,M,0.0,M,,")
        parsed = mod.parse_nmea_sentence(bad_gga)
        self.assertTrue(parsed["valid"])
        self.assertIsNone(parsed["hdop"])
        self.assertIsNone(parsed["alt_m"])

        self.assertEqual(mod.security_to_wigle_auth("WPA3-SAE (H2E)"), "[WPA3-SAE-CCMP][ESS]")
        self.assertEqual(mod.security_to_wigle_auth("WPA3-SAE (H&P)"), "[WPA3-SAE-CCMP][ESS]")

        nmea = self.dir / "ok2.nmea"
        nmea.write_text(nmea_wrap("GPRMC,120000,A,3746.4940,N,12225.1640,W,0,0,251226,,,A") + "\n", encoding="utf-8")
        nd = json.dumps({"type": "beacon", "channel": 6, "bssid": "02:aa:bb:cc:dd:ee", "ssid": None, "signal_dbm": -55, "security": "WPA3-SAE (H2E)"}) + "\n"
        res = run_tool(GPS_TOOL, "--nmea", str(nmea), "--stats", stdin_text=nd)
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        gj = json.loads(res.stdout.decode())
        self.assertEqual(gj["features"][0]["properties"]["ssid"], "")
        stats = json.loads(res.stderr.decode())
        self.assertEqual(stats["nmea_valid"], 1)

        res_nan = run_tool(GPS_TOOL, "--nmea", str(nmea), "--wait-fix", "nan", stdin_text="")
        self.assertEqual(res_nan.returncode, 2)


class TestDashboard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.proc = None

    def tearDown(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
            for stream in (self.proc.stdout, self.proc.stderr):
                if stream is not None:
                    stream.close()
        self.tmp.cleanup()

    def test_refuses_non_loopback_host(self):
        for bad_host in ("0.0.0.0", "192.168.1.10", "::", "localhost.localdomain"):
            res = run_tool(DASH_TOOL, "--host", bad_host, stdin_text="")
            self.assertNotEqual(res.returncode, 0, f"expected refusal for {bad_host}")

    def test_live_http_api_sse_and_xss_hygiene(self):
        ndjson_path = self.dir / "events.ndjson"
        xss_ssid = "<img src=x onerror=alert(1)>"
        events = [
            {"type": "beacon", "channel": 6, "bssid": "02:11:22:33:44:55", "ssid": xss_ssid, "signal_dbm": -50, "security": "WPA2-PSK", "pmf": "capable", "ht": True, "vht": False, "wmm": True},
            {"type": "status", "state": "connected", "channel": 36, "width": 80, "rssi_raw": 62, "ra_rate": 433, "ra_sgi": 1, "tx_packets": 10, "rx_packets": 20, "dropped": 0, "igi": 32, "fa": 4, "thermal": 45},
            {"type": "survey", "channel": 36, "width": 80, "dwell_ms": 500, "busy_pct": 42, "fa": 5, "fa_rate_per_s": 10.0, "cca": 210, "rssi_dbm": -58, "noise_dbm": -92, "frames": 15},
            {"type": "neighbor", "bssid": "02:aa:bb:cc:dd:ee", "channel": 40, "op_class": 81, "phy": 9, "bssid_info": 1, "inconsistent": True},
            {"type": "btm_request", "dialog_token": 7, "mode": 1, "disassoc_timer": 10, "candidates": [{"bssid": "02:aa:bb:cc:dd:ee", "channel": 40}]},
            {"type": "csa_switch", "channel": 149, "width": 80},
            {"type": "dfs", "channel": 52, "event": "radar_detected"},
            {"type": "deauth_burst", "source": "aa:aa:aa:aa:aa:aa", "target": "bb:bb:bb:bb:bb:bb", "count": 12},
        ]
        ndjson_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

        self.proc = subprocess.Popen(
            [sys.executable, str(DASH_TOOL), "--input", str(ndjson_path), "--port", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        url_line = self.proc.stdout.readline().strip()
        m = re.match(r"^http://127\.0\.0\.1:(\d+)/$", url_line)
        self.assertIsNotNone(m, f"unexpected URL line: {url_line!r}")
        port = int(m.group(1))

        # Wait briefly for replay ingestion to complete.
        time.sleep(0.25)

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/")
            r_html = conn.getresponse()
            html = r_html.read().decode("utf-8")
            self.assertEqual(r_html.status, 200)
            self.assertIn("default-src 'none'", r_html.getheader("Content-Security-Policy", ""))
            # Ensure strictly offline and XSS-safe DOM rendering.
            self.assertNotIn("innerHTML", html)
            self.assertNotIn("outerHTML", html)
            self.assertNotIn("document.write", html)
            self.assertNotIn("https://", html)
            self.assertIn("textContent", html)

            conn.request("GET", "/api/state")
            r_api = conn.getresponse()
            state = json.loads(r_api.read().decode("utf-8"))
            self.assertEqual(r_api.status, 200)
            self.assertEqual(state["events_total"], len(events))
            self.assertEqual(state["networks"]["02:11:22:33:44:55"]["ssid"], xss_ssid)
            self.assertEqual(state["station"]["state"], "connected")
            self.assertEqual(state["station"]["ra_rate"], 433)
            self.assertEqual(state["survey"]["36"]["busy_pct"], 42)
            kinds = [e["kind"] for e in state["event_log"]]
            self.assertIn("11k-neighbor", kinds)
            self.assertIn("11v-btm", kinds)
            self.assertIn("csa", kinds)
            self.assertIn("dfs", kinds)
            alert_kinds = [a["kind"] for a in state["alerts"]]
            self.assertIn("11k-inconsistent", alert_kinds)
            self.assertIn("dfs", alert_kinds)
            self.assertIn("deauth_burst", alert_kinds)

            # Verify /events SSE stream sends event: state with JSON payload.
            conn.request("GET", "/events")
            r_sse = conn.getresponse()
            self.assertEqual(r_sse.status, 200)
            self.assertIn("text/event-stream", r_sse.getheader("Content-Type", ""))
            chunk = b""
            while b"\n\n" not in chunk:
                part = r_sse.read1(4096)
                if not part:
                    break
                chunk += part
            sse_txt = chunk.decode("utf-8")
            self.assertIn("event: state", sse_txt)
            data_line = [ln for ln in sse_txt.splitlines() if ln.startswith("data: ")][0]
            sse_state = json.loads(data_line[6:])
            self.assertEqual(sse_state["events_total"], len(events))
        finally:
            conn.close()

    def test_sse_live_update_event(self):
        # Feed events delayed via --cmd so /events receives an incremental update.
        script = (
            "import json, time; "
            "time.sleep(0.35); "
            "print(json.dumps({'type':'status','state':'connected','channel':6,'rssi_raw':55}), flush=True); "
            "time.sleep(0.5)"
        )
        cmd = f"{shlex.quote(sys.executable)} -c {shlex.quote(script)}"
        self.proc = subprocess.Popen(
            [sys.executable, str(DASH_TOOL), "--cmd", cmd, "--port", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        url_line = self.proc.stdout.readline().strip()
        port = int(re.match(r"^http://127\.0\.0\.1:(\d+)/$", url_line).group(1))
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/events")
            r_sse = conn.getresponse()
            buf = b""
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and b"event: update" not in buf:
                part = r_sse.read1(4096)
                if not part:
                    break
                buf += part
            self.assertIn(b"event: state", buf)
            self.assertIn(b"event: update", buf)
            self.assertIn(b'"rssi_raw": 55', buf)
        finally:
            conn.close()

    def test_cmd_mode_no_shell_injection(self):
        marker = self.dir / "pwned"
        # Semicolon must NOT execute a shell command when shell=False with shlex.split.
        cmd = f"{sys.executable} -c 'print(\"{{\\\"type\\\":\\\"status\\\",\\\"state\\\":\\\"ok\\\"}}\")' ; touch {marker}"
        self.proc = subprocess.Popen(
            [sys.executable, str(DASH_TOOL), "--cmd", cmd, "--port", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        url_line = self.proc.stdout.readline().strip()
        self.assertTrue(url_line.startswith("http://127.0.0.1:"))
        time.sleep(0.3)
        self.assertFalse(marker.exists(), "shell injection executed!")

    def test_host_rebinding_guard_survey_cap_and_sse_limit(self):
        # Feed 140 distinct survey channels to verify MAX_SURVEY=128 cap.
        ndjson_path = self.dir / "survey.ndjson"
        ndjson_path.write_text(
            "\n".join(
                json.dumps({"type": "survey", "channel": ch, "busy_pct": 10, "noise_dbm": -90})
                for ch in range(1, 141)
            ) + "\n",
            encoding="utf-8",
        )
        self.proc = subprocess.Popen(
            [sys.executable, str(DASH_TOOL), "--input", str(ndjson_path), "--port", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        url_line = self.proc.stdout.readline().strip()
        port = int(re.match(r"^http://127\.0\.0\.1:(\d+)/$", url_line).group(1))
        time.sleep(0.25)

        # Reject invalid Host headers (DNS rebinding protection).
        for bad_host in ("evil.example", f"localhost:{port}", f"127.0.0.1:{port + 1}", "127.0.0.1.evil"):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.putrequest("GET", "/api/state", skip_host=True)
                conn.putheader("Host", bad_host)
                conn.endheaders()
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403, f"expected 403 for Host={bad_host!r}")
            finally:
                conn.close()

        # Bare Host: 127.0.0.1 and exact Host: 127.0.0.1:<port> are both accepted.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("GET", "/api/state", skip_host=True)
            conn.putheader("Host", "127.0.0.1")
            conn.endheaders()
            resp = conn.getresponse()
            state = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertEqual(len(state["survey"]), 128)
        finally:
            conn.close()

        # Open 16 concurrent /events SSE clients, wait for initial state, then verify #17 gets 503.
        sse_conns = []
        try:
            for _ in range(16):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/events")
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                buf = b""
                while b"\n\n" not in buf:
                    part = r.read1(4096)
                    if not part:
                        break
                    buf += part
                self.assertIn(b"event: state", buf)
                sse_conns.append((c, r))

            extra = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                extra.request("GET", "/events")
                r_extra = extra.getresponse()
                r_extra.read()
                self.assertEqual(r_extra.status, 503)
            finally:
                extra.close()
        finally:
            for c, r in sse_conns:
                r.close()
                c.close()

        # After closing clients, wait >0.5s wait_after timeout and verify /events is available again.
        time.sleep(0.8)
        c_after = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            c_after.request("GET", "/events")
            r_after = c_after.getresponse()
            self.assertEqual(r_after.status, 200)
        finally:
            c_after.close()

    def test_nan_sanitization_units_null_ssid_caps_and_dedup_alerts(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("dash_mod", str(DASH_TOOL))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        st = mod.DashboardState()
        st.ingest_line('{"type":"status","state":"connected","rssi_raw":NaN,"dropped":150}')
        self.assertIsNone(st.snapshot()["station"]["rssi_raw"])
        st.ingest_line('{"type":"status","state":"connected","rssi_raw":55,"dropped":150}')
        st.ingest_line(json.dumps({"type": "beacon", "bssid": "02:11:22:33:44:55", "ssid": None, "signal_dbm": -60, "security": "x" * 500}))
        st.ingest_line('{"type":"survey","channel":36,"busy_pct":Infinity,"rssi_dbm":-70}')
        snap = st.snapshot()
        # Strict JSON serialization with allow_nan=False succeeds.
        json.dumps(snap, allow_nan=False)
        self.assertEqual(snap["station"]["rssi_raw"], 55)
        self.assertIsNone(snap["survey"]["36"]["busy_pct"])
        self.assertEqual(snap["networks"]["02:11:22:33:44:55"]["ssid"], "")
        self.assertEqual(len(snap["networks"]["02:11:22:33:44:55"]["security"]), mod.MAX_STR_LEN)
        self.assertEqual(len(snap["alerts"]), 1)  # duplicate dropped=150 not spammed
        self.assertEqual([p["unit"] for p in snap["rssi_raw_series"]], ["raw"])
        self.assertEqual([p["unit"] for p in snap["rssi_dbm_series"]], ["dBm", "dBm"])

        res_nan = run_tool(DASH_TOOL, "--replay-delay", "nan", stdin_text="")
        self.assertEqual(res_nan.returncode, 2)


class TestConformanceAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_pcap_tiers_pmf_h2e_and_deauth_bursts(self):
        b_open = bytes.fromhex("020000000001")
        b_wep = bytes.fromhex("020000000002")
        b_wpa1 = bytes.fromhex("020000000003")
        b_wpa2 = bytes.fromhex("020000000004")
        b_wpa2_pmf = bytes.fromhex("020000000005")
        b_trans = bytes.fromhex("020000000006")
        b_sae_hp = bytes.fromhex("020000000007")
        b_sae_h2e = bytes.fromhex("020000000008")
        b_owe = bytes.fromhex("020000000009")
        b_eap = bytes.fromhex("02000000000a")
        b_bad_pmf = bytes.fromhex("02000000000b")

        rsnxe_h2e = bytes([244, 1, 0x20])
        records = [
            (make_beacon(b_open, "OpenNet", cap=0x0401), 100, 0),
            (make_beacon(b_wep, "WepNet", cap=0x0411), 100, 1000),
            (make_beacon(b_wpa1, "Wpa1Net", cap=0x0411, ies=make_wpa1_ie()), 100, 2000),
            (make_beacon(b_wpa2, "Wpa2Net", ies=make_rsn_ie(pairwise=(2, 4), akms=(2,), caps=0x0000)), 100, 3000),
            (make_beacon(b_wpa2_pmf, "Wpa2Pmf", ies=make_rsn_ie(akms=(2,), caps=0x00C0, gmgmt=6)), 100, 4000),
            (make_beacon(b_trans, "TransNet", ies=make_rsn_ie(akms=(2, 8), caps=0x0080, gmgmt=6) + rsnxe_h2e), 100, 5000),
            (make_beacon(b_sae_hp, "SaeHp", ies=make_rsn_ie(akms=(8,), caps=0x00C0, gmgmt=6)), 100, 6000),
            (make_beacon(b_sae_h2e, "SaeH2e", ies=make_rsn_ie(akms=(8,), caps=0x00C0, gmgmt=6) + rsnxe_h2e), 100, 7000),
            (make_beacon(b_owe, "OweNet", ies=make_rsn_ie(akms=(18,), caps=0x00C0, gmgmt=6)), 100, 8000),
            (make_beacon(b_eap, "CorpNet", ies=make_rsn_ie(akms=(1,), caps=0x0080, gmgmt=6)), 100, 9000),
            (make_beacon(b_bad_pmf, "BadPmf", ies=make_rsn_ie(akms=(8,), caps=0x0040)), 100, 10000),  # MFPR=1, MFPC=0
        ]
        sta = bytes.fromhex("aabbccddeeff")
        # 5 unprotected deauth frames against non-PMF WPA2 (high severity) and 5 against PMF-required SAE-H2E (info).
        for idx in range(5):
            records.append((make_mgmt_frame(12, sta, b_wpa2, b_wpa2, body=b"\x07\x00"), 101, idx * 10000))
            records.append((make_mgmt_frame(12, sta, b_sae_h2e, b_sae_h2e, body=b"\x07\x00"), 101, idx * 10000))
            # Unprotected robust action (category 10 WNM) burst against non-PMF BSS.
            records.append((make_mgmt_frame(13, sta, b_wpa2, b_wpa2, body=b"\x0a\x07\x01"), 102, idx * 10000))

        # Protected deauth burst must NOT be flagged as unprotected.
        for idx in range(5):
            records.append((make_mgmt_frame(12, sta, b_sae_h2e, b_sae_h2e, body=b"\x07\x00", protected=True), 103, idx * 10000))

        pcap_path = self.dir / "audit.pcap"
        pcap_path.write_bytes(make_pcap(records))
        json_out = self.dir / "audit.json"
        md_out = self.dir / "audit.md"

        res = run_tool(AUDIT_TOOL, str(pcap_path), "--json", str(json_out), "--markdown", str(md_out))
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(stat.S_IMODE(json_out.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(md_out.stat().st_mode), 0o644)

        rep = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(rep["bss_count"], 11)
        by_ssid = {b["ssid"]: b for b in rep["bss"]}
        self.assertEqual(by_ssid["OpenNet"]["tier"], "Open")
        self.assertEqual(by_ssid["WepNet"]["tier"], "WEP")
        self.assertEqual(by_ssid["Wpa1Net"]["tier"], "WPA1")
        self.assertEqual(by_ssid["Wpa2Net"]["tier"], "WPA2-PSK")
        self.assertIn("weak_pairwise_cipher", [f["code"] for f in by_ssid["Wpa2Net"]["findings"]])
        self.assertEqual(by_ssid["Wpa2Pmf"]["tier"], "WPA2-PMF")
        self.assertEqual(by_ssid["TransNet"]["tier"], "WPA2/WPA3 Transition")
        self.assertTrue(by_ssid["TransNet"]["sae_h2e"])
        self.assertEqual(by_ssid["SaeHp"]["tier"], "WPA3-SAE (H&P)")
        self.assertFalse(by_ssid["SaeHp"]["sae_h2e"])
        self.assertEqual(by_ssid["SaeH2e"]["tier"], "WPA3-SAE (H2E)")
        self.assertTrue(by_ssid["SaeH2e"]["sae_h2e"])
        self.assertEqual(by_ssid["OweNet"]["tier"], "OWE")
        self.assertEqual(by_ssid["CorpNet"]["tier"], "802.1X")
        bad_codes = [f["code"] for f in by_ssid["BadPmf"]["findings"]]
        self.assertIn("pmf_invalid_flags", bad_codes)
        self.assertIn("sae_missing_pmf", bad_codes)

        bursts = {(bu["ssid"], bu["kind"]): bu for bu in rep["unprotected_mgmt_bursts"]}
        self.assertEqual(bursts[("Wpa2Net", "deauth")]["severity"], "high")
        self.assertEqual(bursts[("Wpa2Net", "action")]["severity"], "high")
        self.assertEqual(bursts[("SaeH2e", "deauth")]["severity"], "info")
        self.assertEqual(bursts[("SaeH2e", "deauth")]["count"], 5)  # protected frames excluded
        self.assertEqual(rep["unprotected_mgmt_counts"]["02:00:00:00:00:08"]["deauth"], 5)

        md = md_out.read_text(encoding="utf-8")
        self.assertIn("WPA3-SAE (H2E)", md)
        self.assertIn("Unprotected Management Bursts", md)

    def test_ndjson_input_and_symlink_fifo_refusal(self):
        nd_path = self.dir / "scan.ndjson"
        nd_path.write_text("\n".join([
            json.dumps({"type": "beacon", "channel": 6, "bssid": "02:11:11:11:11:11", "ssid": "JsonOpen", "privacy": False, "security": "Open", "pmf": "none"}),
            json.dumps({"type": "beacon", "channel": 36, "bssid": "02:22:22:22:22:22", "ssid": "JsonOweBad", "privacy": True, "security": "OWE", "pmf": "capable"}),
            json.dumps({"type": "scan_done", "count": 2}),
        ]) + "\n", encoding="utf-8")
        res = run_tool(AUDIT_TOOL, str(nd_path), "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        rep = json.loads(res.stdout.decode())
        by_ssid = {b["ssid"]: b for b in rep["bss"]}
        self.assertEqual(by_ssid["JsonOpen"]["tier"], "Open")
        self.assertIn("owe_missing_pmf", [f["code"] for f in by_ssid["JsonOweBad"]["findings"]])

        # Symlink output refusal.
        target = self.dir / "keep.txt"
        target.write_text("keep", encoding="utf-8")
        link = self.dir / "rep.json"
        link.symlink_to(target)
        res_link = run_tool(AUDIT_TOOL, str(nd_path), "--json", str(link))
        self.assertNotEqual(res_link.returncode, 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

        # FIFO output refusal.
        fifo = self.dir / "rep.fifo"
        os.mkfifo(fifo)
        res_fifo = run_tool(AUDIT_TOOL, str(nd_path), "--markdown", str(fifo), timeout=5)
        self.assertNotEqual(res_fifo.returncode, 0)

    def test_non_robust_actions_bip_mme_caps_and_md_escape(self):
        b_wpa2 = bytes.fromhex("020000000042")
        b_pmf = bytes.fromhex("020000000043")
        mcast = bytes.fromhex("ffffffffffff")
        sta = bytes.fromhex("aabbccddeeff")
        bip_mme = bytes([76, 16]) + b"\x00" * 16

        records = [
            (make_beacon(b_wpa2, "Bad<SSID>\n# H1", ies=make_rsn_ie(akms=(2,), caps=0x0000)), 100, 0),
            (make_beacon(b_pmf, "PmfNet", ies=make_rsn_ie(akms=(2,), caps=0x00C0, gmgmt=6)), 100, 1000),
        ]
        # Categories 11 (Unprotected WNM), 20 (Unprotected DMG), and 21 (VHT) must NOT trigger robust action bursts.
        for cat in (11, 20, 21):
            for idx in range(5):
                records.append((make_mgmt_frame(13, sta, b_wpa2, b_wpa2, body=bytes([cat, 1, 0])), 101 + cat, idx * 10000))
        # Group-addressed Deauth/Disassoc/Action with trailing BIP MME (ID 76, len 16) must NOT count as unprotected.
        for idx in range(5):
            records.append((make_mgmt_frame(12, mcast, b_pmf, b_pmf, body=b"\x07\x00" + bip_mme), 150, idx * 10000))
            records.append((make_mgmt_frame(10, mcast, b_pmf, b_pmf, body=b"\x08\x00" + bip_mme), 151, idx * 10000))
            records.append((make_mgmt_frame(13, mcast, b_pmf, b_pmf, body=b"\x0a\x07" + bip_mme), 152, idx * 10000))
        # Unicast Deauth carrying bogus ID 76 tail MUST still count as unprotected.
        for idx in range(5):
            records.append((make_mgmt_frame(12, sta, b_pmf, b_pmf, body=b"\x07\x00" + bip_mme), 153, idx * 10000))
        # Spoofed broadcast Deauth carrying bogus ID 76 tail on a NON-PMF BSS MUST still count as unprotected.
        for idx in range(5):
            records.append((make_mgmt_frame(12, mcast, b_wpa2, b_wpa2, body=b"\x07\x00" + bip_mme), 154, idx * 10000))
        # Misaligned IE before trailing ID 76 on PMF BSS MUST still count as unprotected.
        for idx in range(5):
            records.append((make_mgmt_frame(12, mcast, b_pmf, b_pmf, body=b"\x07\x00\xdd\x99" + bip_mme), 155, idx * 10000))

        pcap_path = self.dir / "audit_w3.pcap"
        pcap_path.write_bytes(make_pcap(records))
        md_path = self.dir / "audit_w3.md"
        res = run_tool(AUDIT_TOOL, str(pcap_path), "--format", "json", "--markdown", str(md_path))
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        rep = json.loads(res.stdout.decode())
        self.assertEqual(rep["unprotected_mgmt_counts"]["02:00:00:00:00:42"], {"deauth": 5, "disassoc": 0, "action": 0})
        self.assertEqual(rep["unprotected_mgmt_counts"]["02:00:00:00:00:43"], {"deauth": 10, "disassoc": 0, "action": 0})
        bursts = sorted((b["bssid"], b["kind"]) for b in rep["unprotected_mgmt_bursts"])
        self.assertEqual(bursts, [("02:00:00:00:00:42", "deauth"), ("02:00:00:00:00:43", "deauth")])

        md = md_path.read_text(encoding="utf-8")
        self.assertNotIn("<SSID>", md)
        self.assertIn("&lt;SSID&gt; # H1", md)
        self.assertNotIn("\n# H1", md)

        # Verify MAX_BSS=2048 and MAX_UNPROT_EVENTS=4096 caps.
        nd_lines = []
        for i in range(2060):
            nd_lines.append(json.dumps({
                "type": "beacon",
                "channel": 6,
                "bssid": f"02:11:00:00:{(i >> 8) & 0xFF:02x}:{i & 0xFF:02x}",
                "ssid": f"B{i}",
                "privacy": False,
                "security": "Open",
                "pmf": "none",
            }))
        nd_cap = self.dir / "cap.ndjson"
        nd_cap.write_text("\n".join(nd_lines) + "\n", encoding="utf-8")
        res_cap = run_tool(AUDIT_TOOL, str(nd_cap), "--format", "json")
        self.assertEqual(res_cap.returncode, 0, res_cap.stderr.decode())
        self.assertEqual(json.loads(res_cap.stdout.decode())["bss_count"], 2048)

        import importlib.util
        spec = importlib.util.spec_from_file_location("audit_mod", str(AUDIT_TOOL))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        aud = mod.ConformanceAuditor()
        for i in range(4150):
            b = bytes([0x02, 0x22, 0x00, 0x00, (i >> 8) & 0xFF, i & 0xFF])
            aud.feed_pcap_record(float(i), make_mgmt_frame(12, sta, b, b, body=b"\x07\x00"))
        self.assertLessEqual(len(aud.unprot_counts), 2048)
        self.assertEqual(sum(len(v) for v in aud.unprot_events.values()), 4096)

        # 24-byte BIP MME accepted on group-addressed Action/Deauth; misaligned IE on Action rejected.
        bip24 = bytes([76, 24]) + b"\x00" * 24
        bss_pmf = {"mfpc": True}
        self.assertTrue(mod.has_bip_mme(make_mgmt_frame(12, mcast, b_pmf, b_pmf, body=b"\x07\x00" + bip24)[16:-4], 12, bss_pmf))
        self.assertTrue(mod.has_bip_mme(make_mgmt_frame(13, mcast, b_pmf, b_pmf, body=b"\x0a\x07" + bip24)[16:-4], 13, bss_pmf))
        self.assertFalse(mod.has_bip_mme(make_mgmt_frame(13, mcast, b_pmf, b_pmf, body=b"\x0a\x07\xdd\x99" + bip_mme)[16:-4], 13, bss_pmf))

        # Stripped later beacon preserves PMF/RSNXE and records capability_downgrade.
        aud2 = mod.ConformanceAuditor()
        b_h2e = bytes.fromhex("020000000077")
        aud2.feed_pcap_record(1.0, make_beacon(b_h2e, "Secure", ies=make_rsn_ie(akms=(8,), caps=0x00C0, gmgmt=6) + bytes([244, 1, 0x20])))
        aud2.feed_pcap_record(2.0, make_beacon(b_h2e, "Secure", cap=0x0401))
        entry = aud2.bss["02:00:00:00:00:77"]
        self.assertTrue(entry["mfpr"] and entry["sae_h2e"] and entry["rsnxe_present"])
        self.assertIn("capability_downgrade", [f["code"] for f in entry["findings"]])

        # Extended radiotap namespace bit rejected; NDJSON validates BSSID and maps null ssid -> "".
        self.assertEqual(mod.parse_radiotap(struct.pack("<BBHII", 0, 0, 12, 0x80000000, 1 << 29)), (None, "namespace"))
        aud2.feed_ndjson_line(json.dumps({"type": "beacon", "bssid": "not-a-mac", "ssid": "Bad"}))
        aud2.feed_ndjson_line(json.dumps({"type": "beacon", "bssid": "02:33:44:55:66:77", "ssid": None, "security": "Open", "pmf": "none"}))
        self.assertNotIn("not-a-mac", aud2.bss)
        self.assertEqual(aud2.bss["02:33:44:55:66:77"]["ssid"], "")

        # Single noisy BSSID capped at MAX_UNPROT_EVENTS_PER_BSS.
        aud3 = mod.ConformanceAuditor()
        b_noisy = bytes.fromhex("02:44:44:44:44:44".replace(":", ""))
        for i in range(mod.MAX_UNPROT_EVENTS_PER_BSS + 50):
            aud3.feed_pcap_record(float(i), make_mgmt_frame(12, sta, b_noisy, b_noisy, body=b"\x07\x00"))
        self.assertEqual(len(aud3.unprot_events[("02:44:44:44:44:44", "deauth")]), mod.MAX_UNPROT_EVENTS_PER_BSS)

        # NaN window rejected.
        res_nan = run_tool(AUDIT_TOOL, str(nd_cap), "--window", "nan")
        self.assertEqual(res_nan.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
