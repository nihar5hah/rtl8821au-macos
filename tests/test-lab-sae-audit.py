#!/usr/bin/env python3
"""Offline unit tests for scripts/t2u-sae-audit.py (stdlib only, no hardware)."""

import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-sae-audit.py"

spec = importlib.util.spec_from_file_location("t2u_sae_audit", TOOL)
sae = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sae)

AP = bytes.fromhex("021122334455")
STA = bytes.fromhex("02aabbccddee")
BSSID = AP


def radiotap(freq=2437, flags=0x10):
    present = (1 << 1) | (1 << 3) | (1 << 5)
    return (
        struct.pack("<BBHI", 0, 0, 16, present)
        + bytes([flags, 0]) + struct.pack("<HH", freq, 0x0080) + struct.pack("<b", -50) + b"\x00"
    )


def with_fcs(frame):
    return frame + struct.pack("<I", zlib.crc32(frame) & 0xFFFFFFFF)


def make_auth(da, sa, bssid, alg=3, seq=1, status=0, body=b"", protected=False, retry=False):
    fc1 = (0x40 if protected else 0) | (0x08 if retry else 0)
    hdr = bytes([0xB0, fc1]) + b"\x00\x00" + da + sa + bssid + b"\x10\x00"
    return hdr + struct.pack("<HHH", alg, seq, status) + body


def commit_body(group_id, scalar_len, elem_len, token=b"", explicit_len=False, h2e_bit=False, tail_ies=b""):
    gid = group_id | (0x8000 if h2e_bit else 0)
    out = bytearray(struct.pack("<H", gid))
    if explicit_len and token:
        out += struct.pack("<H", len(token)) + token
    elif token:
        out += token
    out += bytes((i * 7 + 1) & 0xFF for i in range(scalar_len))
    out += bytes((i * 13 + 5) & 0xFF for i in range(elem_len))
    out += tail_ies
    return bytes(out)


def make_beacon_rsn(bssid, ssid, akms, caps=0x00C0, mfpr_pmf=True):
    hdr = b"\x80\x00\x00\x00" + b"\xff" * 6 + bssid + bssid + b"\x00\x00"
    fixed = struct.pack("<QHH", 1000, 100, 0x0431)
    oui = b"\x00\x0f\xac"
    rsn = bytearray(struct.pack("<H", 1)) + oui + b"\x04"
    rsn += struct.pack("<H", 1) + oui + b"\x04"
    rsn += struct.pack("<H", len(akms))
    for a in akms:
        rsn += oui + bytes([a])
    rsn += struct.pack("<H", caps if mfpr_pmf else 0x0000)
    rsn += struct.pack("<H", 0) + oui + b"\x06"
    ies = bytes([0, len(ssid)]) + ssid + b"\x03\x01\x06" + bytes([48, len(rsn)]) + bytes(rsn)
    return hdr + fixed + ies


def make_assoc_req(sta, bssid, akms):
    hdr = bytes([0x00, 0x00]) + b"\x00\x00" + bssid + sta + bssid + b"\x00\x00"
    fixed = struct.pack("<HH", 0x0431, 1)
    oui = b"\x00\x0f\xac"
    rsn = bytearray(struct.pack("<H", 1)) + oui + b"\x04"
    rsn += struct.pack("<H", 1) + oui + b"\x04"
    rsn += struct.pack("<H", len(akms))
    for a in akms:
        rsn += oui + bytes([a])
    rsn += struct.pack("<H", 0x00C0)
    ies = b"\x00\x04Test" + bytes([48, len(rsn)]) + bytes(rsn)
    return hdr + fixed + ies


def make_pcap(records, endian="<", nano=False, linktype=127):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = bytearray(struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype))
    for payload, sec, frac in records:
        out += struct.pack(endian + "IIII", sec, frac, len(payload), len(payload)) + payload
    return bytes(out)


class TestSaeParsing(unittest.TestCase):
    def test_commit_groups_lengths_and_h2e_bit(self):
        cases = [
            (19, 32, 64, False),
            (19, 32, 64, True),
            (20, 48, 96, False),
            (20, 32, 96, False),
            (21, 48, 128, False),
            (21, 66, 132, False),
        ]
        for gid, slen, elen, h2e_bit in cases:
            body = commit_body(gid, slen, elen, h2e_bit=h2e_bit)
            p = sae.parse_sae_commit_body(body)
            self.assertFalse(p["malformed"], (gid, p))
            self.assertEqual(p["group_id"], gid)
            self.assertEqual(p["scalar_len"], slen)
            self.assertEqual(p["element_len"], elen)
            self.assertEqual(p["token_len"], 0)
            self.assertEqual(p["h2e_group_bit"], h2e_bit)

    def test_commit_token_variants(self):
        # Standard implicit anti-clogging token before scalar/element.
        tok = bytes(range(32))
        p = sae.parse_sae_commit_body(commit_body(19, 32, 64, token=tok))
        self.assertFalse(p["malformed"])
        self.assertEqual(p["token_hex"], tok.hex())
        self.assertEqual(p["token_len"], 32)
        self.assertEqual(p["scalar_len"], 32)

        # Explicit LE16 token-length-prefixed commit.
        p2 = sae.parse_sae_commit_body(commit_body(19, 32, 64, token=tok, explicit_len=True))
        self.assertFalse(p2["malformed"])
        self.assertEqual(p2["token_hex"], tok.hex())
        self.assertEqual(p2["scalar_len"], 32)
        self.assertEqual(p2["element_len"], 64)

        # H2E Anti-Clogging Token Container IE (255, len, ext_id=93, token) in tail.
        cont_ie = bytes([255, 1 + 20, 93]) + bytes(range(20))
        p3 = sae.parse_sae_commit_body(commit_body(19, 32, 64, tail_ies=cont_ie))
        self.assertFalse(p3["malformed"])
        self.assertEqual(p3["container_token_len"], 20)
        self.assertEqual(p3["token_hex"], bytes(range(20)).hex())

    def test_confirm_parsing(self):
        for length in (32, 48, 66):
            scalar = bytes(range(length))
            body = struct.pack("<H", 7) + scalar
            p = sae.parse_sae_confirm_body(body)
            self.assertFalse(p["malformed"])
            self.assertEqual(p["send_confirm_counter"], 7)
            self.assertEqual(p["send_confirm_len"], length)
            self.assertEqual(p["send_confirm_hex"], scalar.hex())
        bad = sae.parse_sae_confirm_body(b"\x01" * 15)
        self.assertTrue(bad["malformed"])

    def test_malformed_commit_lengths_never_raise(self):
        samples = [
            b"",
            b"\x13",
            struct.pack("<H", 19),
            struct.pack("<H", 19) + b"\x01" * 20,
            struct.pack("<H", 19) + b"\x01" * 150,
            struct.pack("<H", 19) + b"\xff\xff" + b"\x00" * 5,
            struct.pack("<H", 9999) + b"\x00" * 200,
            commit_body(20, 10, 10),
            commit_body(21, 32, 32),
        ]
        for s in samples:
            p = sae.parse_sae_commit_body(s)
            self.assertIsInstance(p["malformed"], bool)
        self.assertTrue(sae.parse_sae_commit_body(struct.pack("<H", 19) + b"\x01" * 20)["malformed"])

    def test_auth_frame_status_h2e_and_token_seq3(self):
        # Status 126 (SAE Hash-to-Element) indicates H2E.
        f = make_auth(STA, AP, AP, alg=3, seq=1, status=126, body=struct.pack("<H", 19))
        r = sae.parse_auth_frame(f)
        self.assertTrue(r["sae"] and r["h2e"])
        self.assertTrue(r["status_only"])

        # Status 77 (Finite Cyclic Group Not Supported) indicates H2E fallback negotiation.
        f2 = make_auth(STA, AP, AP, alg=3, seq=1, status=77, body=struct.pack("<H", 19))
        self.assertTrue(sae.parse_auth_frame(f2)["h2e"])

        # Status 76 anti-clogging token required.
        tok = b"T" * 32
        f3 = make_auth(STA, AP, AP, alg=3, seq=1, status=76, body=struct.pack("<H", 19) + tok)
        r3 = sae.parse_auth_frame(f3)
        self.assertTrue(r3["status_only"])
        self.assertEqual(r3["token_hex"], tok.hex())

        # Seq 3 Anti-Clogging Token Container auth frame.
        cont_ie = bytes([255, 1 + 16, 93]) + b"\xaa" * 16
        f4 = make_auth(STA, AP, AP, alg=3, seq=3, status=0, body=cont_ie)
        r4 = sae.parse_auth_frame(f4)
        self.assertEqual(r4["kind"], "sae_token_container")
        self.assertEqual(r4["token_hex"], ("aa" * 16))


class TestSaeSessionsAndFormats(unittest.TestCase):
    def test_timing_sessions_retries_and_downgrade(self):
        aud = sae.SaeAuditor()
        # Transition-mode AP (PSK 2 + SAE 8).
        aud.feed_frame(1.0, make_beacon_rsn(AP, b"TransNet", akms=(2, 8)))
        # STA commits group 19 at t=2.000, AP confirms at t=2.0125 (12.5 ms).
        c1 = make_auth(AP, STA, AP, alg=3, seq=1, status=0, body=commit_body(19, 32, 64))
        cf1 = make_auth(STA, AP, AP, alg=3, seq=2, status=0, body=struct.pack("<H", 1) + bytes(range(32)))
        aud.feed_frame(2.0, c1)
        aud.feed_frame(2.0125, cf1)
        # Retry/duplicate commit (identical scalar resent by STA, then also with retry bit).
        aud.feed_frame(2.1, c1)
        aud.feed_frame(2.11, make_auth(AP, STA, AP, alg=3, seq=1, status=0,
                                       body=commit_body(19, 32, 64), retry=True))
        # Malformed commit from STA.
        aud.feed_frame(2.2, make_auth(AP, STA, AP, alg=3, seq=1, status=0, body=b"\x13\x00\x01"))
        # STA sends Association Request selecting PSK only (AKM 2) on transition AP.
        aud.feed_frame(2.3, make_assoc_req(STA, AP, akms=(2,)))

        rep = aud.finalize()
        self.assertEqual(rep["summary"]["session_count"], 1)
        self.assertTrue(rep["summary"]["transition_mode_bss_count"] == 1)
        s = rep["sessions"][0]
        self.assertEqual(s["bssid"], sae.mac_str(AP))
        self.assertEqual(s["sta"], sae.mac_str(STA))
        self.assertEqual(s["commit_count"], 4)
        self.assertEqual(s["malformed_count"], 1)
        self.assertEqual(s["confirm_count"], 1)
        self.assertAlmostEqual(s["timing_ms"]["avg"], 12.5, places=3)
        self.assertEqual(s["timing_ms"]["min"], s["timing_ms"]["max"])
        self.assertTrue(s["downgrade_suspicion"])
        self.assertIn("sta_selected_psk_not_sae_on_transition_ap", s["downgrade_reasons"])
        self.assertGreaterEqual(s["duplicate_commits"], 1)
        self.assertGreaterEqual(s["retries"], 1)
        self.assertGreaterEqual(s["malformed_count"], 1)
        self.assertEqual(rep["summary"]["group_histogram"]["19"], 4)

    def test_ap_to_sta_direction_resolves_same_session(self):
        aud = sae.SaeAuditor()
        # STA sends Commit to AP (addr1=BSSID=AP, addr2=SA=STA, addr3=BSSID=AP).
        sta_to_ap_commit = make_auth(AP, STA, AP, alg=3, seq=1, status=0, body=commit_body(19, 32, 64))
        # AP sends Commit to STA (addr1=DA=STA, addr2=SA=AP, addr3=BSSID=AP).
        ap_to_sta_commit = make_auth(STA, AP, AP, alg=3, seq=1, status=0, body=commit_body(19, 32, 64))
        # AP Confirm to STA, STA Confirm to AP -> 2 deltas for the same (BSSID, STA) session.
        ap_to_sta_confirm = make_auth(STA, AP, AP, alg=3, seq=2, status=0, body=struct.pack("<H", 1) + bytes(range(32)))
        sta_to_ap_confirm = make_auth(AP, STA, AP, alg=3, seq=2, status=0, body=struct.pack("<H", 1) + bytes(range(32)))
        for t, f in ((10.0, sta_to_ap_commit), (10.02, ap_to_sta_commit),
                     (10.03, ap_to_sta_confirm), (10.05, sta_to_ap_confirm)):
            aud.feed_frame(t, f)
        rep = aud.finalize()
        self.assertEqual(rep["summary"]["session_count"], 1)
        self.assertEqual(rep["sessions"][0]["timing_ms"]["count"], 2)

    def test_pcap_endian_nano_and_dlt105(self):
        c = make_auth(AP, STA, AP, alg=3, seq=1, status=0, body=commit_body(20, 48, 96))
        cf = make_auth(STA, AP, AP, alg=3, seq=2, status=0, body=struct.pack("<H", 1) + b"\x55" * 48)
        rt_c = radiotap() + with_fcs(c)
        rt_cf = radiotap() + with_fcs(cf)
        for endian, nano, use_rt in (
            ("<", False, True), (">", False, True), ("<", True, True),
            (">", True, True), ("<", False, False), (">", True, False),
        ):
            linktype = 127 if use_rt else 105
            recs = [
                ((rt_c if use_rt else c), 100, 0 if not nano else 0),
                ((rt_cf if use_rt else cf), 100, 15_000_000 if nano else 15000),
            ]
            data = make_pcap(recs, endian=endian, nano=nano, linktype=linktype)
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "cap.pcap"
                p.write_bytes(data)
                _aud, rep = sae.analyze_files(str(p))
                self.assertEqual(rep["summary"]["session_count"], 1)
                self.assertAlmostEqual(rep["summary"]["timing_ms"]["min"], 15.0, places=2)

    def test_ndjson_input_and_truncated_pcap(self):
        c = make_auth(AP, STA, AP, alg=3, seq=1, status=0, body=commit_body(19, 32, 64))
        cf = make_auth(STA, AP, AP, alg=3, seq=2, status=0, body=struct.pack("<H", 1) + b"\x22" * 32)
        lines = "\n".join([
            "not valid json",
            json.dumps({"type": "status", "state": "up"}),
            json.dumps({"ts": 50.0, "frame_hex": c.hex()}),
            json.dumps({"ts": 50.004, "frame": (radiotap() + with_fcs(cf)).hex(), "linktype": 127}),
        ]) + "\n"
        with tempfile.TemporaryDirectory() as td:
            nd = Path(td) / "m.ndjson"
            nd.write_text(lines, encoding="utf-8")
            _aud, rep = sae.analyze_files(None, str(nd))
            self.assertEqual(rep["sessions"][0]["timing_ms"]["min"], 4.0)

            # Truncated PCAP record never crashes and exits cleanly via CLI.
            bad_pcap = Path(td) / "trunc.pcap"
            full = make_pcap([(radiotap() + with_fcs(c), 1, 0)])
            bad_pcap.write_bytes(full[:-5])
            r = subprocess.run([sys.executable, str(TOOL), str(bad_pcap), "--json"], capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr.decode())
            parsed = json.loads(r.stdout)
            self.assertEqual(parsed["summary"]["truncated_records"], 1)

    def test_cli_json_csv_and_symlink_refusal(self):
        c = make_auth(AP, STA, AP, alg=3, seq=1, status=0, body=commit_body(19, 32, 64))
        cf = make_auth(STA, AP, AP, alg=3, seq=2, status=0, body=struct.pack("<H", 1) + b"\x33" * 32)
        pcap_bytes = make_pcap([
            (radiotap() + with_fcs(make_beacon_rsn(AP, b"WPA3Net", akms=(8,))), 1, 0),
            (radiotap() + with_fcs(c), 2, 0),
            (radiotap() + with_fcs(cf), 2, 250_000),
        ])
        with tempfile.TemporaryDirectory() as td:
            pcap = Path(td) / "sae.pcap"
            pcap.write_bytes(pcap_bytes)
            csv_path = Path(td) / "out.csv"
            res = subprocess.run(
                [sys.executable, str(TOOL), str(pcap), "--json", "--csv", str(csv_path)],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            rep = json.loads(res.stdout)
            self.assertEqual(rep["summary"]["session_count"], 1)
            self.assertAlmostEqual(rep["summary"]["timing_ms"]["min"], 250.0, places=3)
            rows = list(csv.DictReader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["sta"], sae.mac_str(STA))
            self.assertEqual(rows[0]["ssid"], "WPA3Net")

            # Symlink CSV refusal.
            victim = Path(td) / "victim.csv"
            victim.write_text("keep", encoding="utf-8")
            link = Path(td) / "link.csv"
            link.symlink_to(victim)
            res2 = subprocess.run(
                [sys.executable, str(TOOL), str(pcap), "--csv", str(link)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

            # Human summary output without --json.
            res3 = subprocess.run([sys.executable, str(TOOL), str(pcap), "--summary"], capture_output=True, text=True)
            self.assertEqual(res3.returncode, 0)
            self.assertIn("SAE Audit Summary", res3.stdout)
            self.assertIn("group histogram", res3.stdout)

            # Report and CSV files are mode 0600.
            import stat
            json_out = Path(td) / "out.json"
            res4 = subprocess.run([sys.executable, str(TOOL), str(pcap), "--json-out", str(json_out)],
                                  capture_output=True, text=True)
            self.assertEqual(res4.returncode, 0)
            self.assertEqual(stat.S_IMODE(csv_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(json_out.stat().st_mode), 0o600)

            # High-word garbage in PCAP linktype is rejected (no &= 0xFFFF masking).
            bad_lt = Path(td) / "bad-lt.pcap"
            bad_lt.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 0x0001007F))
            self.assertEqual(subprocess.run([sys.executable, str(TOOL), str(bad_lt)],
                                            capture_output=True).returncode, 2)

        # Fake 255,4,93,1,2,3 inside SAE scalar/element must not trigger container_token_len.
        body = bytearray(commit_body(19, 32, 64))
        body[10:16] = bytes([255, 4, 93, 0xAA, 0xBB, 0xCC])
        parsed = sae.parse_sae_commit_body(bytes(body))
        self.assertEqual(parsed["container_token_len"], 0)
        self.assertEqual(parsed["token_len"], 0)
        self.assertFalse(hasattr(sae, "parse_mac"))


if __name__ == "__main__":
    unittest.main()
