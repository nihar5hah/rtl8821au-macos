#!/usr/bin/env python3
"""Offline unit tests for scripts/t2u-pmf-probe.py (stdlib only, no hardware)."""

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
TOOL = ROOT / "scripts" / "t2u-pmf-probe.py"

spec = importlib.util.spec_from_file_location("t2u_pmf_probe", TOOL)
pmf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pmf)

AP = bytes.fromhex("021122334455")
STA = bytes.fromhex("02aabbccddee")


def radiotap(freq=2437, flags=0x10):
    present = (1 << 1) | (1 << 3) | (1 << 5)
    return (
        struct.pack("<BBHI", 0, 0, 16, present)
        + bytes([flags, 0]) + struct.pack("<HH", freq, 0x0080) + struct.pack("<b", -48) + b"\x00"
    )


def with_fcs(frame):
    return frame + struct.pack("<I", zlib.crc32(frame) & 0xFFFFFFFF)


def make_rsn_ie_body(group=4, pairwise=(4,), akms=(2,), caps=0, pmkids=(), gmgmt=None):
    oui = b"\x00\x0f\xac"
    b = bytearray(struct.pack("<H", 1))
    b += oui + bytes([group])
    b += struct.pack("<H", len(pairwise))
    for p in pairwise:
        b += oui + bytes([p])
    b += struct.pack("<H", len(akms))
    for a in akms:
        b += oui + bytes([a])
    b += struct.pack("<H", caps)
    b += struct.pack("<H", len(pmkids))
    for pk in pmkids:
        b += bytes(pk)
    if gmgmt is not None:
        b += oui + bytes([gmgmt])
    return bytes(b)


def make_beacon(bssid, ssid, rsn_body=None, rsnxe=None, extra_ies=b""):
    hdr = b"\x80\x00\x00\x00" + b"\xff" * 6 + bssid + bssid + b"\x00\x00"
    fixed = struct.pack("<QHH", 1234, 100, 0x0431)
    ies = bytes([0, len(ssid)]) + ssid + b"\x03\x01\x06"
    if rsn_body is not None:
        ies += bytes([48, len(rsn_body)]) + rsn_body
    if rsnxe is not None:
        ies += bytes([244, len(rsnxe)]) + rsnxe
    ies += extra_ies
    return hdr + fixed + ies


def make_sa_query(src, dst, bssid, action=0, tid=0x2345, protected=False):
    fc1 = 0x40 if protected else 0x00
    hdr = bytes([0xD0, fc1]) + b"\x00\x00" + dst + src + bssid + b"\x00\x00"
    return hdr + bytes([8, action]) + struct.pack("<H", tid)


def make_pcap(records):
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
    for frame, sec, frac in records:
        pkt = radiotap() + with_fcs(frame)
        out += struct.pack("<IIII", sec, frac, len(pkt), len(pkt)) + pkt
    return bytes(out)


def run_tool(*args, timeout=15):
    return subprocess.run([sys.executable, str(TOOL), *[str(a) for a in args]],
                          capture_output=True, text=True, timeout=timeout)


class TestRsnAndPmfClassification(unittest.TestCase):
    def test_rsn_caps_bip_and_pmf_states(self):
        # PMF off.
        body_off = make_rsn_ie_body(caps=0x0000, gmgmt=None)
        r_off = pmf.parse_rsn_ie(body_off)
        self.assertTrue(r_off["valid"] and not r_off["mfpc"] and not r_off["mfpr"])
        self.assertEqual(pmf.classify_pmf(True, False, False), "off")

        # PMF capable (MFPC=1, MFPR=0) with BIP-CMAC-128 (6) and a PMKID present.
        body_cap = make_rsn_ie_body(caps=0x0080, pmkids=(b"\x11" * 16,), gmgmt=6)
        r_cap = pmf.parse_rsn_ie(body_cap)
        self.assertTrue(r_cap["mfpc"] and not r_cap["mfpr"])
        self.assertTrue(r_cap["bip_present"])
        self.assertEqual(r_cap["group_mgmt_cipher"], "BIP-CMAC-128")
        self.assertEqual(pmf.classify_pmf(True, True, False), "capable")

        # PMF required (MFPC=1, MFPR=1).
        body_req = make_rsn_ie_body(caps=0x00C0, gmgmt=11)
        r_req = pmf.parse_rsn_ie(body_req)
        self.assertTrue(r_req["mfpc"] and r_req["mfpr"])
        self.assertEqual(r_req["group_mgmt_cipher_type"], 11)
        self.assertEqual(pmf.classify_pmf(True, True, True), "required")

        # Inconsistent: MFPR=1 with MFPC=0.
        self.assertEqual(pmf.classify_pmf(True, False, True), "inconsistent")

        # Full TLV wrapper input also accepted.
        tlv = bytes([48, len(body_req)]) + body_req
        self.assertEqual(pmf.parse_rsn_ie(tlv)["capabilities"], 0x00C0)

        # Truncated bodies never raise and mark truncated.
        self.assertTrue(pmf.parse_rsn_ie(b"\x01")["truncated"])
        self.assertTrue(pmf.parse_rsn_ie(body_req[:12])["truncated"])


class TestSaQueryAndPassivePmf(unittest.TestCase):
    def test_sa_query_parse(self):
        req = make_sa_query(STA, AP, AP, action=0, tid=0x1234)
        r = pmf.parse_sa_query(req)
        self.assertIsNotNone(r)
        self.assertEqual(r["kind"], "request")
        self.assertEqual(r["transaction_id"], 0x1234)
        self.assertEqual(r["ap"], pmf.mac_str(AP))
        self.assertEqual(r["sta"], pmf.mac_str(STA))

        resp = make_sa_query(AP, STA, AP, action=1, tid=0x1234, protected=True)
        r2 = pmf.parse_sa_query(resp)
        self.assertEqual(r2["kind"], "response")
        self.assertTrue(r2["protected"])
        self.assertFalse(r2["malformed"])

        # Non-SA-Query action returns None; truncated SA Query flagged malformed.
        other = bytes([0xD0, 0x00]) + b"\x00" * 22 + bytes([10, 7, 0, 1])
        self.assertIsNone(pmf.parse_sa_query(other))
        short = make_sa_query(STA, AP, AP, action=1, tid=0x1234)[:-2]
        self.assertTrue(pmf.parse_sa_query(short)["malformed"])

    def test_passive_bss_risk_and_sa_query_correlation(self):
        aud = pmf.PmfAuditor(window=1.0)
        # Required-PMF BSS and PMF-capable (MFPC only) BSS and MFPR-only broken BSS.
        aud.feed_frame(0.0, make_beacon(AP, b"ReqPMF", make_rsn_ie_body(caps=0x00C0, gmgmt=6), rsnxe=b"\x20"))
        ap2 = bytes.fromhex("021122334466")
        aud.feed_frame(0.0, make_beacon(ap2, b"CapOnly", make_rsn_ie_body(caps=0x0080, gmgmt=6)))
        ap3 = bytes.fromhex("021122334477")
        aud.feed_frame(0.0, make_beacon(ap3, b"Broken", make_rsn_ie_body(caps=0x0040)))
        # SAE AKM without PMF required.
        ap4 = bytes.fromhex("021122334488")
        aud.feed_frame(0.0, make_beacon(ap4, b"BadSAE", make_rsn_ie_body(akms=(8,), caps=0x0000)))

        # Unprotected deauth from STA to AP, followed by SA Query response 0.02s later.
        deauth = pmf.build_deauth_frame(STA, AP, AP, reason=7)
        self.assertEqual(len(deauth), 26)
        self.assertEqual(deauth[0], 0xC0)
        self.assertEqual(deauth[1], 0x00)
        self.assertEqual(deauth[4:10], AP)
        self.assertEqual(deauth[10:16], STA)
        self.assertEqual(struct.unpack_from("<H", deauth, 24)[0], 7)
        aud.feed_frame(10.0, deauth)
        aud.feed_frame(10.02, make_sa_query(AP, STA, AP, action=2, tid=0x2222, protected=True))
        # Protected deauth and robust action also counted without false alarm.
        prot_deauth = pmf.build_deauth_frame(STA, AP, AP, reason=6, protected=True)
        aud.feed_frame(11.0, prot_deauth)

        rep = aud.finalize()
        codes = {(f["bssid"], f["code"]) for f in rep["risk_findings"]}
        self.assertIn((pmf.mac_str(ap2), "mfpc_without_mfpr"), codes)
        self.assertIn((pmf.mac_str(ap3), "mfpr_without_mfpc"), codes)
        self.assertIn((pmf.mac_str(ap4), "sae_without_pmf_required"), codes)
        self.assertEqual(rep["summary"]["pmf_state_counts"]["required"], 1)
        self.assertEqual(rep["summary"]["protected_deauth_total"], 1)
        self.assertEqual(rep["summary"]["sa_queries_after_unprotected_teardown"], 1)
        req_bss = [b for b in rep["bss"] if b["bssid"] == pmf.mac_str(AP)][0]
        self.assertTrue(req_bss["sae_h2e"])
        self.assertTrue(req_bss["sa_query_correlation"]["mfpc_enforcement_indicated"])


class TestActiveProbeEmissionAndRunner(unittest.TestCase):
    def test_dry_run_emits_files_and_never_runs_command(self):
        with tempfile.TemporaryDirectory() as td:
            emit_dir = Path(td) / "emit"
            marker = Path(td) / "should_not_exist"
            fake_cmd = f"/usr/bin/touch {marker} {{file}} {{channel}}"
            res = run_tool(
                "--active", "--dry-run", "--emit-dir", emit_dir,
                "--channel", "6", "--bssid", pmf.mac_str(AP), "--client", pmf.mac_str(STA),
                "--inject-cmd", fake_cmd, "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(marker.exists(), "dry-run executed command!")
            rep = json.loads(res.stdout)
            act = rep["active"]
            self.assertTrue(act["dry_run"] and not act["executed"])
            deauth = Path(act["deauth_file"]).read_bytes()
            self.assertEqual(len(deauth), 26)
            self.assertEqual(deauth[0], 0xC0)
            self.assertEqual(deauth[4:10], STA)  # DA = STA for ap-to-sta deauth
            self.assertEqual(deauth[10:16], AP)  # SA = AP
            self.assertEqual(deauth[16:22], AP)
            self.assertEqual(stat.S_IMODE(Path(act["deauth_file"]).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(Path(emit_dir).stat().st_mode), 0o700)

    def test_fake_inject_invocation_with_templates(self):
        with tempfile.TemporaryDirectory() as td:
            emit_dir = Path(td) / "emit"
            log_file = Path(td) / "calls.log"
            # Standalone fake injector script appends args to a log file.
            script = Path(td) / "fake inject.py"  # path with space: exercises shlex.split correctly
            script.write_text(
                "import sys\n"
                f"open({str(log_file)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
            )
            tpl = f"{sys.executable} '{script}' --ch {{channel}} --file {{file}}"
            res = run_tool(
                "--active", "--emit-dir", emit_dir, "--channel", "36",
                "--bssid", pmf.mac_str(AP), "--client", pmf.mac_str(STA),
                "--spoof", "sta", "--inject-cmd", tpl, "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            rep = json.loads(res.stdout)
            act = rep["active"]
            self.assertTrue(act["executed"])
            self.assertEqual(act["direction"], "sta-to-ap")
            self.assertTrue(all(r["executed"] and r["returncode"] == 0 for r in act["runs"]), act["runs"])
            lines = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("--ch 36", lines[0])
            self.assertIn("pmf-deauth-sta-to-ap.bin", lines[0])
            # STA->AP deauth: DA=AP, SA=STA.
            deauth = Path(act["deauth_file"]).read_bytes()
            self.assertEqual(deauth[4:10], AP)
            self.assertEqual(deauth[10:16], STA)

            # Missing placeholders auto-appended (channel and file).
            argv = pmf.make_inject_argv("/bin/echo", "/tmp/x.bin", 6)
            self.assertEqual(argv, ["/bin/echo", "6", "/tmp/x.bin"])

    def test_monitor_pcap_input_and_validation(self):
        with tempfile.TemporaryDirectory() as td:
            pcap = Path(td) / "pmf.pcap"
            bcn = make_beacon(AP, b"PCAPNet", make_rsn_ie_body(caps=0x00C0, gmgmt=6))
            pcap.write_bytes(make_pcap([(bcn, 1, 0)]))
            res = run_tool(str(pcap), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            rep = json.loads(res.stdout)
            self.assertEqual(rep["summary"]["bss_count"], 1)
            self.assertEqual(rep["bss"][0]["pmf"], "required")

            # Non-TX channel rejected in active mode.
            bad = run_tool("--active", "--dry-run", "--channel", "52",
                           "--bssid", pmf.mac_str(AP), "--client", pmf.mac_str(STA), "--emit-dir", Path(td) / "x")
            self.assertNotEqual(bad.returncode, 0)


    def test_file_hardening_and_private_dir_umask(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            regular = td / "in.bin"
            regular.write_bytes(b"abc")
            link = td / "link"
            link.symlink_to(regular)
            with self.assertRaises(pmf.ProbeError):
                pmf.open_regular_output(str(link))
            with self.assertRaises(pmf.ProbeError):
                pmf.open_regular_input(str(link))

            fifo = td / "f.fifo"
            os.mkfifo(str(fifo))
            code = (
                "import importlib.util, sys\n"
                "s = importlib.util.spec_from_file_location('m', sys.argv[1])\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "for fn in (m.open_regular_input, m.open_regular_output):\n"
                "    try:\n        f = fn(sys.argv[2]); f.close()\n"
                "    except m.ProbeError:\n        continue\n"
                "    sys.exit(3)\n"
            )
            r = subprocess.run([sys.executable, "-c", code, str(TOOL), str(fifo)],
                               capture_output=True, timeout=5)
            self.assertEqual(r.returncode, 0, r.stderr)

            # umask 0o200 would strip owner write from 0o700 if chmod-after-makedirs were missing.
            emit_dir = td / "emit-umask"
            res = subprocess.run(
                [sys.executable, str(TOOL), "--active", "--dry-run", "--emit-dir", str(emit_dir),
                 "--channel", "6", "--bssid", pmf.mac_str(AP), "--client", pmf.mac_str(STA),
                 "--inject-cmd", "/usr/bin/true {file}"],
                capture_output=True, text=True, timeout=10, umask=0o200)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(stat.S_IMODE(emit_dir.stat().st_mode), 0o700)
            # Pre-existing group/world-accessible private dir is tightened to 0o700.
            os.chmod(emit_dir, 0o755)
            res2 = subprocess.run(
                [sys.executable, str(TOOL), "--active", "--dry-run", "--emit-dir", str(emit_dir),
                 "--channel", "6", "--bssid", pmf.mac_str(AP), "--client", pmf.mac_str(STA),
                 "--inject-cmd", "/usr/bin/true {file}"],
                capture_output=True, text=True, timeout=10)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(stat.S_IMODE(emit_dir.stat().st_mode), 0o700)

            # Symlink emit-dir is refused without chmodding target directory.
            target_dir = td / "target-dir"
            target_dir.mkdir(mode=0o755)
            os.chmod(target_dir, 0o755)
            link_dir = td / "link-dir"
            link_dir.symlink_to(target_dir)
            r_sym = run_tool("--active", "--dry-run", "--emit-dir", link_dir,
                             "--channel", "6", "--bssid", pmf.mac_str(AP), "--client", pmf.mac_str(STA))
            self.assertEqual(r_sym.returncode, 2)
            self.assertEqual(stat.S_IMODE(target_dir.stat().st_mode), 0o755)

            # Client AssocReq RSN IE must not overwrite AP BSS PMF state.
            aud = pmf.PmfAuditor()
            aud.feed_frame(1.0, make_beacon(AP, b"StrictAP", make_rsn_ie_body(caps=0x00C0, gmgmt=6)))
            rsn_off = make_rsn_ie_body(caps=0x0000)
            assoc_req = (bytes([0x00, 0x00, 0, 0]) + AP + STA + AP + b"\x00\x00"
                         + struct.pack("<HH", 0x0431, 1) + bytes([48, len(rsn_off)]) + rsn_off)
            aud.feed_frame(2.0, assoc_req)
            rep = aud.finalize()
            self.assertEqual(rep["bss"][0]["pmf"], "required")

            # Invalid 5 GHz TX channels, malformed/empty --inject-cmd, active failure exit code, 0600 report.
            self.assertFalse(pmf.valid_tx_channel(37))
            self.assertFalse(pmf.valid_tx_channel(150))
            self.assertTrue(pmf.valid_tx_channel(36))
            self.assertTrue(pmf.valid_tx_channel(149))
            with self.assertRaises(pmf.ProbeError):
                pmf.make_inject_argv("'", "/tmp/x", 6)
            with self.assertRaises(pmf.ProbeError):
                pmf.make_inject_argv("   ", "/tmp/x", 6)
            rep_out = td / "pmf-rep.json"
            r_fail = run_tool("--active", "--emit-dir", emit_dir, "--channel", "36",
                              "--bssid", pmf.mac_str(AP), "--client", pmf.mac_str(STA),
                              "--inject-cmd", "/usr/bin/false {channel} {file}",
                              "--json-out", str(rep_out))
            self.assertEqual(r_fail.returncode, 1)
            self.assertEqual(stat.S_IMODE(rep_out.stat().st_mode), 0o600)
            bad_lt = td / "bad-lt.pcap"
            bad_lt.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 0x0001007F))
            self.assertEqual(run_tool(str(bad_lt)).returncode, 2)


if __name__ == "__main__":
    unittest.main()
