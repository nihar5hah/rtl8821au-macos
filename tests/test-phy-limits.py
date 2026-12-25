#!/usr/bin/env python3
"""Offline checks for the RTL8821A PHY limits recorded in PHY-REMAINING-REPORT.md.

Stdlib only; no USB hardware, no sudo. These tests keep the unsupported
capabilities from silently creeping back into the driver:
  - 5/10/160 MHz widths stay rejected (no narrowband PHY setup exists for 88xxA)
  - HT/VHT capability IEs keep RXLDPC, TX STBC, SU/MU beamformee and 160 MHz clear
  - the evidence report with rtw88 citations is present
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
T2U = (ROOT / "src" / "t2u.c").read_text()
AP = (ROOT / "src" / "t2u_ap.h").read_text()
MON_TX = (ROOT / "src" / "t2u_mon_tx.h").read_text()
PHY_TUNE = (ROOT / "src" / "t2u_phy_tune.h").read_text()
REPORT = (ROOT / "PHY-REMAINING-REPORT.md").read_text()
BINARY = ROOT / "build" / "t2u"


def function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for i in range(brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[brace:i + 1]
    raise AssertionError(f"unterminated function: {signature}")


def ie_bytes(match: str) -> list[int]:
    return [int(token.strip(), 0) for token in match.split(",") if token.strip()]


class PhyLimits(unittest.TestCase):
    def test_width_parser_accepts_only_20_40_80(self) -> None:
        body = function_body(MON_TX, "static bool parseWidthSpec(")
        accepted = set(re.findall(r'strcmp\(spec,\s*"([^"]+)"\)', body))
        self.assertEqual(accepted, {"20", "40", "40+", "40-", "80"})
        for rejected in ("5", "10", "160"):
            self.assertNotIn(f'"{rejected}"', body)
        # The selftest asserts the 5/10 rejection explicitly.
        self.assertIn('parseWidthSpec("5", &w, &dir)', MON_TX)
        self.assertIn('parseWidthSpec("10", &w, &dir)', MON_TX)

    def test_capture_plan_and_radio_programming_have_no_narrowband_path(self) -> None:
        plan = function_body(T2U, "static bool capturePlanEx(")
        # 20 and 40 are matched explicitly; 80 is the remaining case after rejecting != 40/80.
        self.assertEqual(set(re.findall(r"width\s*==\s*(\d+)", plan)), {"20", "40"})
        self.assertEqual(set(re.findall(r"width\s*!=\s*(\d+)", plan)), {"40", "80"})
        self.assertNotRegex(plan, r"width\s*(==|!=)\s*(5|10)\b")
        self.assertIn("0xa4, 0xa2, 0x91, 0x93", plan)

        radio = function_body(T2U, "static int setRadioChannelDir(")
        # 20 MHz returns after setChannel (0x8ac = 0x00300200); 40/80 use modes 1/2.
        self.assertIn("if (width == 20) return 0;", radio)
        self.assertIn("0x00300201", radio)
        self.assertIn("0x00300202", radio)
        self.assertIn("0x00300200", T2U)
        # 8821C/8822B narrowband ADCCLK codes are not part of the 8821A path.
        for narrow in ("0x200240", "0x300380"):
            self.assertNotIn(narrow, radio)
        # Pinned rtw88xxa_post_set_bw_mode: 0x668 RFMOD is 0x80 (40) or 0x100 (80), else 0.
        self.assertIn("width == 80 ? 0x100 : 0x80", radio)
        self.assertIn("width == 80 ? 0x40000000 : 0", radio)

    def test_cli_rejects_narrowband_and_160_widths(self) -> None:
        self.assertTrue(BINARY.exists(), "build/t2u is missing; run make all first")
        cases = [
            ["monitor-channels", "5"],
            ["monitor-channels", "10"],
            ["monitor-channels", "160"],
            ["monitor", "unused", "36", "1", "unused", "not a valid bpf", "5"],
            ["monitor", "unused", "36", "1", "unused", "not a valid bpf", "10"],
            ["monitor", "unused", "36", "1", "unused", "not a valid bpf", "160"],
            ["monitor-inject", "unused", "1", "none", "--width", "5"],
            ["monitor-inject", "unused", "1", "none", "--width", "10"],
            ["inject", "unused", "36", "unused", "4", "1", "0", "5"],
            ["inject", "unused", "36", "unused", "4", "1", "0", "10"],
            ["survey", "unused", "36", "1", "5"],
            ["survey", "unused", "36", "1", "10"],
            ["ap-local", "unused", "MyAP", "36", "5", "--ap-width", "5"],
            ["ap-local", "unused", "MyAP", "36", "5", "--ap-width", "10"],
        ]
        for args in cases:
            with self.subTest(args=args):
                result = subprocess.run(
                    [str(BINARY), *args],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(result.returncode, 2, (args, result.stdout, result.stderr))
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_sta_ht_vht_caps_keep_unsupported_phy_bits_clear(self) -> None:
        ht_literals = re.findall(r"uint8_t ht\[28\]\s*=\s*\{([^}]*)\}", T2U)
        vht_literals = re.findall(r"uint8_t vht\[14\]\s*=\s*\{([^}]*)\}", T2U)
        self.assertEqual(len(ht_literals), 2, "association and reassociation HT IEs")
        self.assertEqual(len(vht_literals), 2, "association and reassociation VHT IEs")
        for literal in ht_literals:
            ht = ie_bytes(literal)
            self.assertEqual(ht[:2], [45, 26])
            cap = ht[2] | (ht[3] << 8)
            self.assertEqual(cap & 0x1, 0, "HT LDPC bit: 8821A rx_ldpc=false")
            self.assertEqual((cap >> 7) & 1, 0, "HT TX STBC bit: 1T1R")
            self.assertEqual((cap >> 8) & 3, 1, "1SS RX STBC")
        for literal in vht_literals:
            vht = ie_bytes(literal)
            self.assertEqual(vht[:2], [191, 12])
            cap = vht[2] | (vht[3] << 8) | (vht[4] << 16) | (vht[5] << 24)
            self.assertEqual(cap, 0x01800100)
            self.assertEqual(cap & 0x10, 0, "VHT RXLDPC bit 4")
            self.assertEqual(cap & 0x80, 0, "VHT TX STBC bit 7")
            self.assertEqual(cap & 0x400, 0, "VHT SU beamformer bit 10")
            self.assertEqual(cap & 0x800, 0, "VHT SU beamformee bit 11")
            self.assertEqual(cap & 0x1000, 0, "VHT MU beamformer bit 12")
            self.assertEqual(cap & 0x4000, 0, "VHT MU beamformee bit 14")
            self.assertEqual((cap >> 2) & 3, 0, "VHT channel width bits 2-3: no 160 MHz")
            # The 80 MHz variant only adds SGI80 (bit 5).
            self.assertEqual(cap | 0x20, 0x01800120)

    def test_ap_beacon_caps_keep_unsupported_phy_bits_clear(self) -> None:
        vht_match = re.search(r"uint8_t vhtCap\[14\]\s*=\s*\{([^}]*)\}", AP)
        self.assertIsNotNone(vht_match)
        vht = ie_bytes(vht_match.group(1))
        self.assertEqual(vht[:2], [191, 12])
        cap = vht[2] | (vht[3] << 8) | (vht[4] << 16) | (vht[5] << 24)
        self.assertEqual(cap, 0x01800020)
        for name, bit in (
            ("RXLDPC", 0x10), ("TX STBC", 0x80), ("SU beamformer", 0x400),
            ("SU beamformee", 0x800), ("MU beamformer", 0x1000), ("MU beamformee", 0x4000),
        ):
            self.assertEqual(cap & bit, 0, name)
        self.assertEqual((cap >> 2) & 3, 0, "no 160 MHz")
        for ht_cap in (0x002C, 0x006E):
            self.assertEqual(ht_cap & 0x1, 0, "AP HT LDPC bit")
            self.assertEqual((ht_cap >> 7) & 1, 0, "AP HT TX STBC bit")
        self.assertIn("0x006e", AP)
        self.assertIn("0x002c", AP)

    def test_no_beamformee_or_rf_test_flag(self) -> None:
        for needle in ("--beamformee", "--rf-test", "hal_mpt", "H2C_CMD_MP"):
            self.assertNotIn(needle, T2U)
            self.assertNotIn(needle, MON_TX)
        self.assertNotIn("beamform", T2U.lower())
        self.assertNotIn("beamform", AP.lower())

    def test_evidence_report_and_phy_tune_notes(self) -> None:
        self.assertIn("rx_ldpc = false", PHY_TUNE)
        for needle in (
            "5/10 MHz",
            "beamformee",
            "Manufacturing",
            "rtw8821a.c:880",
            "rtw88xxa.c:1433",
            "rtw8821c.c:536-553",
            "main.c:872",
            "fw.h:553",
        ):
            self.assertIn(needle, REPORT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
