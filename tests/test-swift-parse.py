#!/usr/bin/env python3
"""Offline pure-logic tests for T2UWiFiMenu.swift PHY rate / RSSI / PMF helpers.

Never launches the app, opens USB, or creates utun interfaces.
"""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "T2UWiFiMenu.swift"


class TestSwiftMenuHelpers(unittest.TestCase):
    def test_pure_helpers(self):
        text = SRC.read_text()
        start = text.index("// MARK: - Pure PHY/Rate Helpers")
        end = text.index("// MARK: - Secure Keychain Storage")
        snippet = text[start:end]
        harness = snippet + """
        func expect(_ cond: Bool, _ msg: String) {
            if !cond { FileHandle.standardError.write((msg + "\\n").data(using: .utf8)!); exit(1) }
        }
        expect(decodeRateLabel(code: 0, sgi: false) == "1 Mb/s", "cck0")
        expect(decodeRateLabel(code: 3, sgi: false) == "11 Mb/s", "cck3")
        expect(decodeRateLabel(code: 4, sgi: false) == "6 Mb/s", "ofdm0")
        expect(decodeRateLabel(code: 11, sgi: false) == "54 Mb/s", "ofdm7")
        expect(decodeRateLabel(code: 12, sgi: false) == "MCS0", "mcs0")
        expect(decodeRateLabel(code: 19, sgi: false) == "MCS7", "mcs7")
        expect(decodeRateLabel(code: 44, sgi: false) == "VHT MCS0", "vht0")
        expect(decodeRateLabel(code: 53, sgi: true) == "VHT MCS9 SGI", "vht9 sgi")
        expect(decodeRateLabel(code: 11, sgi: true) == "54 Mb/s", "no sgi legacy")
        expect(decodeRateLabel(code: 0, sgi: true) == "1 Mb/s", "no sgi cck")
        expect(decodeRateLabel(code: -1, sgi: false) == "Starting", "no report")
        expect(decodeRateLabel(code: 99, sgi: false) == "Rate 99", "unknown")
        expect(rssiDbmFromRaw(28) == -72, "raw 28 -> -72 dBm")
        expect(rssiDbmFromRaw(-1) == nil, "invalid rssi")
        expect(formatSignalDbm(-72) == "\\u{2212}72", "minus sign")
        expect(staPmfArgs(preferRequired: true, isOpen: false, isWpa3: false) == ["--pmf", "required"], "sta pmf")
        expect(staPmfArgs(preferRequired: true, isOpen: true, isWpa3: false).isEmpty, "sta open no pmf")
        expect(staPmfArgs(preferRequired: true, isOpen: false, isWpa3: true).isEmpty, "sta wpa3 no pmf")
        expect(staPmfArgs(preferRequired: false, isOpen: false, isWpa3: false).isEmpty, "sta default no pmf")
        expect(apPmfArgs(selection: "off", isOpen: false, isWpa3: false).isEmpty, "ap off default")
        expect(apPmfArgs(selection: "optional", isOpen: false, isWpa3: false) == ["--pmf", "optional"], "ap optional")
        expect(apPmfArgs(selection: "required", isOpen: false, isWpa3: false) == ["--pmf", "required"], "ap required")
        expect(apPmfArgs(selection: "required", isOpen: true, isWpa3: false).isEmpty, "ap open no pmf")
        expect(apPmfArgs(selection: "required", isOpen: false, isWpa3: true).isEmpty, "ap wpa3 no pmf")
        print("PASS: swift menu pure helpers")
        """
        with tempfile.TemporaryDirectory(prefix="t2u-swift-test-") as td:
            src_file = pathlib.Path(td) / "helpers.swift"
            bin_file = pathlib.Path(td) / "helpers"
            src_file.write_text("import Foundation\n" + harness)
            subprocess.run(["swiftc", str(src_file), "-o", str(bin_file)], check=True)
            res = subprocess.run([str(bin_file)], capture_output=True, text=True, check=True)
            self.assertIn("PASS: swift menu pure helpers", res.stdout)

    def test_no_unmerged_commands_wired(self):
        text = SRC.read_text()
        self.assertNotIn('"survey"', text)
        self.assertNotIn('["csa"', text)


if __name__ == "__main__":
    unittest.main()
