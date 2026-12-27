#!/usr/bin/env python3
"""Offline unit tests for scripts/t2u-frag-audit.py (stdlib only, no hardware)."""

import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-frag-audit.py"

spec = importlib.util.spec_from_file_location("t2u_frag_audit", TOOL)
frag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frag)

A1 = bytes.fromhex("021122334401")
A2 = bytes.fromhex("021122334402")
A3 = bytes.fromhex("021122334403")


def radiotap(freq=2437, flags=0x10):
    present = (1 << 1) | (1 << 3) | (1 << 5)
    return (
        struct.pack("<BBHI", 0, 0, 16, present)
        + bytes([flags, 0]) + struct.pack("<HH", freq, 0x0080) + struct.pack("<b", -45) + b"\x00"
    )


def with_fcs(frame):
    return frame + struct.pack("<I", zlib.crc32(frame) & 0xFFFFFFFF)


def make_pcap(frames):
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
    for i, f in enumerate(frames):
        pkt = radiotap() + with_fcs(f)
        out += struct.pack("<IIII", 100, i * 1000, len(pkt), len(pkt)) + pkt
    return bytes(out)


def run_tool(*args):
    return subprocess.run([sys.executable, str(TOOL), *[str(a) for a in args]],
                          capture_output=True, text=True, timeout=20)


class TestBuilders(unittest.TestCase):
    def test_fragment_mpdu_flags_and_seq_ctrl(self):
        payload = b"abcdef"
        f0 = frag.build_fragment_mpdu(payload, seq_num=0xABC, frag_num=0, more_fragments=True,
                                      addr1=A1, addr2=A2, addr3=A3)
        fc = struct.unpack_from("<H", f0, 0)[0]
        seq_ctrl = struct.unpack_from("<H", f0, 22)[0]
        self.assertTrue(fc & frag.FC_MORE_FRAG)
        self.assertEqual((fc >> 2) & 3, 2)  # data type
        self.assertEqual(seq_ctrl, (0xABC << 4) | 0)
        self.assertEqual(f0[24:], payload)

        f2 = frag.build_fragment_mpdu(payload, seq_num=0xABC, frag_num=2, more_fragments=False,
                                      addr1=A1, addr2=A2, addr3=A3, qos=True)
        self.assertFalse(struct.unpack_from("<H", f2, 0)[0] & frag.FC_MORE_FRAG)
        self.assertEqual(struct.unpack_from("<H", f2, 22)[0], (0xABC << 4) | 2)
        self.assertEqual(f2[24:26], b"\x00\x00")  # QoS control, A-MSDU bit clear

    def test_fragment_split_even_nonfinal(self):
        payload = bytes(range(100)) * 13  # 1300 bytes
        frags = frag.build_fragments(payload, seq_num=7, addr1=A1, addr2=A2, addr3=A3, frag_size=255)
        self.assertGreater(len(frags), 1)
        bodies = []
        for i, f in enumerate(frags):
            self.assertEqual(struct.unpack_from("<H", f, 22)[0] >> 4, 7)
            self.assertEqual(struct.unpack_from("<H", f, 22)[0] & 0xF, i)
            mf = bool(struct.unpack_from("<H", f, 0)[0] & frag.FC_MORE_FRAG)
            body = f[24:]
            bodies.append(body)
            if i < len(frags) - 1:
                self.assertTrue(mf)
                self.assertEqual(len(body) % 2, 0)
            else:
                self.assertFalse(mf)
        self.assertEqual(b"".join(bodies), payload)

    def test_ampdu_delimiter_crc8_and_padding(self):
        # IEEE 802.11-2020 §9.7.3.2 delimiter: bits 4..15 LE length, CRC-8 byte 2, sig 0x4E byte 3.
        for length in (0, 1, 4, 26, 255, 4095):
            delim = frag.build_ampdu_delimiter(length)
            self.assertEqual(len(delim), 4)
            self.assertEqual(delim[0] & 0x0F, 0)
            self.assertEqual(struct.unpack_from("<H", delim, 0)[0] >> 4, length)
            self.assertEqual(delim[2], frag.ampdu_crc8(delim[:2]))
            self.assertEqual(delim[3], 0x4E)
        with self.assertRaises(ValueError):
            frag.build_ampdu_delimiter(4096)

        mpdus = [
            frag.build_fragment_mpdu(b"x" * 11, 1, 0, False, A1, A2, A3),
            frag.build_fragment_mpdu(b"y" * 20, 2, 0, False, A1, A2, A3),
            frag.build_fragment_mpdu(b"z" * 33, 3, 0, False, A1, A2, A3),
        ]
        agg = frag.build_ampdu(mpdus)
        self.assertEqual(len(agg) % 4, 0)
        # Delimiter 2 starts after delimiter 1 (4B) + MPDU1 (35B) + pad (1B) = 40.
        self.assertEqual(4 + len(mpdus[0]) + (-len(mpdus[0])) % 4, 40)
        parsed, errs = frag.parse_ampdu(agg)
        self.assertEqual(errs, [])
        self.assertEqual(parsed, mpdus)
        bad_sig = bytearray(agg)
        bad_sig[3] = 0x00
        _, sig_errs = frag.parse_ampdu(bytes(bad_sig))
        self.assertTrue(any("signature" in e for e in sig_errs))

        # Reference IEEE 802.11 LSB-first CRC-8 cross-check (reflected 0xE0, init 0xFF, xor 0xFF).
        ref = 0xFF
        for byte in b"\x00\x00":
            ref ^= byte
            for _ in range(8):
                ref = ((ref >> 1) ^ 0xE0) & 0xFF if (ref & 1) else (ref >> 1)
        self.assertEqual(frag.ampdu_crc8(b"\x00\x00"), ref ^ 0xFF)
        self.assertEqual(frag.ampdu_crc8(b"\x00\x00"), 0x14)

    def test_amsdu_subframe_padding_and_parse(self):
        # Header 14B + payload len 3 = 17B -> 3B pad for non-last subframe.
        s1 = (A1, A2, b"abc")
        s2 = (A2, A1, b"hello")
        payload = frag.build_amsdu([s1, s2])
        # 14+3 = 17, padded to 20; next header at offset 20.
        self.assertEqual(payload[14:20], b"abc\x00\x00\x00")
        self.assertEqual(struct.unpack_from(">H", payload, 12)[0], 3)
        self.assertEqual(struct.unpack_from(">H", payload, 32)[0], 5)
        self.assertEqual(len(payload), 20 + 14 + 5)  # last subframe has NO trailing pad
        parsed, errs = frag.parse_amsdu_subframes(payload)
        self.assertEqual(errs, [])
        self.assertEqual(parsed, [s1, s2])

        mpdu = frag.build_amsdu_mpdu([s1, s2], A1, A2, A3)
        self.assertTrue(mpdu[0] & 0x80)  # QoS data subtype bit
        self.assertTrue(mpdu[24] & 0x80)  # A-MSDU present in QoS Control


class TestAnalyzer(unittest.TestCase):
    def test_normal_reassembly_no_errors(self):
        payload = b"A" * 600 + b"B" * 80
        frags = frag.build_fragments(payload, seq_num=0x42, addr1=A1, addr2=A2, addr3=A3, frag_size=512)
        self.assertEqual(len(frags), 2)
        with tempfile.TemporaryDirectory() as td:
            pcap = Path(td) / "ok.pcap"
            pcap.write_bytes(make_pcap(frags))
            res = run_tool("analyze", str(pcap), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            rep = json.loads(res.stdout)
            self.assertEqual(rep["summary"]["reassembled_msdu"], 1)
            self.assertEqual(rep["summary"]["anomaly_counts"].get("fragment_sequence_gap", 0), 0)
            self.assertEqual(rep["summary"]["anomaly_counts"].get("mixed_protected_unprotected_fragments", 0), 0)

    def test_gap_mixed_protection_last_mismatch_and_duplicates(self):
        f0 = frag.build_fragment_mpdu(b"x" * 100, 5, 0, True, A1, A2, A3)
        # Frag 2 arrives (gap at frag 1), then MF=0 frag 4 (mismatch).
        f2 = frag.build_fragment_mpdu(b"y" * 100, 5, 2, True, A1, A2, A3)
        f4_prot = frag.build_fragment_mpdu(b"z" * 50, 5, 4, False, A1, A2, A3, protected=True)
        # Also an unprotected fragment after last for seq 5, plus duplicate conflicting frag 2.
        f2b = frag.build_fragment_mpdu(b"Q" * 100, 5, 2, True, A1, A2, A3)
        # Different sequence with non-zero starting fragment (MF=1) -> orphan.
        orphan = frag.build_fragment_mpdu(b"o" * 50, 99, 1, True, A1, A2, A3)
        aud = frag.FragAuditor()
        for i, f in enumerate([f0, f2, f4_prot, f2b, orphan]):
            aud.feed_frame(10.0 + i * 0.001, f)
        rep = aud.finalize()
        codes = rep["summary"]["anomaly_counts"]
        self.assertIn("fragment_sequence_gap", codes)
        self.assertIn("mixed_protected_unprotected_fragments", codes)
        self.assertIn("last_fragment_mismatch", codes)
        self.assertIn("overlapping_fragment", codes)
        self.assertIn("fragment_after_last", codes)
        self.assertIn("orphan_fragment", codes)

        # Non-MF fragment arriving on an existing fragmented sequence with frag_num != expected.
        aud2 = frag.FragAuditor()
        aud2.feed_frame(1.0, f0)
        f_mf0_wrong = frag.build_fragment_mpdu(b"w" * 10, 5, 3, False, A1, A2, A3)
        aud2.feed_frame(1.01, f_mf0_wrong)
        self.assertIn("last_fragment_mismatch", aud2.finalize()["summary"]["anomaly_counts"])

    def test_amsdu_in_non_qos_detection(self):
        amsdu_payload = frag.build_amsdu([(A1, A2, b"inner-llc-data")])
        inner_hdr = frag.build_fragment_mpdu(b"", 77, 0, False, A1, A2, A3, qos=False)
        # Build non-QoS frame whose payload begins with a fake DA/SA/Length A-MSDU subframe
        # followed by LLC SNAP at subframe offset 14.
        inner_sub = A2 + A1 + struct.pack(">H", 14) + frag.SNAP_LLC + b"\x88\x8e" + b"\x00" * 4
        non_qos = inner_hdr + inner_sub + amsdu_payload
        aud = frag.FragAuditor()
        aud.feed_frame(5.0, non_qos)
        rep = aud.finalize()
        self.assertEqual(rep["summary"]["amsdu_in_non_qos"], 1)
        self.assertIn("amsdu_in_non_qos", rep["summary"]["anomaly_counts"])

    def test_truncated_and_random_bytes_never_crash(self):
        aud = frag.FragAuditor()
        for length in range(0, 80):
            aud.feed_frame(1.0, b"\x08\x04" + b"\x00" * max(0, length - 2))
        for i in range(200):
            raw = bytes(((i * 37 + j * 11) & 0xFF) for j in range(i % 64))
            aud.feed_frame(2.0 + i * 0.001, raw)
        rep = aud.finalize()
        self.assertIsInstance(rep["summary"]["anomaly_count"], int)

    def test_build_mode_cli_writes_0600_files_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "corpus"
            res = run_tool("build", "--out", out, "--ssid", "TestSSID", "--count", "2", "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            manifest = json.loads(res.stdout)
            self.assertEqual(manifest["count"], 2)
            disk_manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(disk_manifest["file_count"], manifest["file_count"])
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
            for name in os.listdir(out):
                fpath = out / name
                self.assertTrue(fpath.is_file() and not fpath.is_symlink())
                if name.endswith(".bin"):
                    self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
                    self.assertLessEqual(fpath.stat().st_size, 4096)
                    self.assertGreater(fpath.stat().st_size, 10)


    def test_file_hardening_and_private_dir_umask(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            regular = td / "in.bin"
            regular.write_bytes(b"abc")
            link = td / "link"
            link.symlink_to(regular)
            with self.assertRaises(frag.FragError):
                frag.open_regular_output(str(link))
            with self.assertRaises(frag.FragError):
                frag.open_regular_input(str(link))

            fifo = td / "f.fifo"
            os.mkfifo(str(fifo))
            code = (
                "import importlib.util, sys\n"
                "s = importlib.util.spec_from_file_location('m', sys.argv[1])\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "for fn in (m.open_regular_input, m.open_regular_output):\n"
                "    try:\n        f = fn(sys.argv[2]); f.close()\n"
                "    except m.FragError:\n        continue\n"
                "    sys.exit(3)\n"
            )
            r = subprocess.run([sys.executable, "-c", code, str(TOOL), str(fifo)],
                               capture_output=True, timeout=5)
            self.assertEqual(r.returncode, 0, r.stderr)

            out_dir = td / "out"
            out_dir.mkdir(mode=0o755)
            os.chmod(out_dir, 0o755)
            prev = os.umask(0o200)
            try:
                frag.build_test_set(str(out_dir), count=1)
            finally:
                os.umask(prev)
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600)

            # Symlink output directory is refused without chmodding the target.
            target_dir = td / "real-out"
            target_dir.mkdir(mode=0o755)
            os.chmod(target_dir, 0o755)
            sym_dir = td / "sym-out"
            sym_dir.symlink_to(target_dir)
            with self.assertRaises(frag.FragError):
                frag.build_test_set(str(sym_dir), count=1)
            self.assertEqual(stat.S_IMODE(target_dir.stat().st_mode), 0o755)

            # Duration supports 15 bits (0x7FFF), not just 14 bits.
            f_dur = frag.build_fragment_mpdu(b"ab", 1, 0, False, A1, A2, A3, duration=0x7FFF)
            self.assertEqual(struct.unpack_from("<H", f_dur, 2)[0], 0x7FFF)

            # High-word garbage in PCAP linktype is rejected (no &= 0xFFFF masking).
            bad_lt = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 0x0001007F)
            bad_pcap = td / "bad-lt.pcap"
            bad_pcap.write_bytes(bad_lt)
            self.assertEqual(run_tool("analyze", str(bad_pcap)).returncode, 2)

            # --json-out writes mode 0600.
            ok_pcap = td / "ok.pcap"
            ok_pcap.write_bytes(make_pcap([f_dur]))
            rep_out = td / "rep.json"
            self.assertEqual(run_tool("analyze", str(ok_pcap), "--json-out", str(rep_out)).returncode, 0)
            self.assertEqual(stat.S_IMODE(rep_out.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
