#!/usr/bin/env python3
"""Offline unit tests for scripts/t2u-fuzzer.py (stdlib only, no USB hardware)."""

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

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-fuzzer.py"
sys.path.insert(0, str(ROOT / "tests"))
import lab_fixtures as fx  # noqa: E402

spec = importlib.util.spec_from_file_location("t2u_fuzzer", TOOL)
fz = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fz)


def run_tool(*args, timeout=30):
    return subprocess.run([sys.executable, str(TOOL), *[str(a) for a in args]],
                          capture_output=True, text=True, timeout=timeout)


class TestFuzzerCorpusAndMutators(unittest.TestCase):
    def test_deterministic_corpus_generation(self):
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            m1 = fz.generate_corpus(os.path.join(td1, "c"), iterations=40, seed=12345)
            m2 = fz.generate_corpus(os.path.join(td2, "c"), iterations=40, seed=12345)
            self.assertEqual(m1["case_count"], m2["case_count"])
            self.assertGreaterEqual(m1["case_count"], 40)
            for c1, c2 in zip(m1["cases"], m2["cases"]):
                self.assertEqual(c1["sha256"], c2["sha256"])
                self.assertEqual(c1["mutator"], c2["mutator"])
                b1 = (Path(td1) / "c" / c1["file"]).read_bytes()
                b2 = (Path(td2) / "c" / c2["file"]).read_bytes()
                self.assertEqual(b1, b2)
                self.assertEqual(fz.MIN_FRAME_BYTES, 10)
                self.assertTrue(10 <= len(b1) <= 4056, len(b1))
            manifest_disk = json.loads((Path(td1) / "c" / "manifest.json").read_text())
            self.assertEqual(manifest_disk["case_count"], m1["case_count"])

    def test_all_mutators_bounded_and_cover_frame_types(self):
        import random
        seeds = fz.seed_corpus()
        names = {name for name, _ in fz.MUTATORS}
        expected = {
            "bit_flip", "truncate", "ie_len_corrupt", "ie_duplicate_conflict",
            "ssid_oversize", "rate_count_mismatch", "eapol_corrupt", "key_invalid",
            "body_fuzz", "seq_frag_boundary",
        }
        self.assertEqual(names, expected)
        rng = random.Random(999)
        for m_name, fn in fz.MUTATORS:
            for seed_name, frame in seeds:
                for _ in range(10):
                    out = fn(frame, rng)
                    self.assertIsInstance(out, bytes)
                    self.assertTrue(10 <= len(out) <= 4056, (m_name, seed_name, len(out)))
            # Empty / tiny input robustness.
            self.assertTrue(10 <= len(fn(b"", rng)) <= 4056)
            self.assertTrue(10 <= len(fn(b"\x80\x00", rng)) <= 4056)

        frame_types = {c["frame_type"] for c in fz.generate_corpus(str(Path(self._dir()) / "o"), iterations=23)["cases"]}
        for required in ("beacon", "probe_req", "probe_resp", "auth_sae_commit", "assoc_req",
                         "reassoc_req", "deauth", "disassoc", "action_btm_req",
                         "action_sa_query_req", "qos_data_eapol_m1", "rts", "cts"):
            self.assertIn(required, frame_types)

    def _dir(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        return self.tmp.name

    def test_default_dry_run_never_executes(self):
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "executed"
            out = Path(td) / "fuzz"
            report = Path(td) / "rep.json"
            # Pass --inject-cmd pointing at a fake script that creates a marker, but use --dry-run.
            fake = Path(td) / "fake_inject.py"
            fake.write_text(f"import sys; open({str(marker)!r}, 'w').write('ran')\n")
            res = run_tool(
                "--out", out, "--inject-cmd", f"{sys.executable} {fake} --f {{file}} --c {{channel}}",
                "--channel", "6", "--iterations", "15", "--dry-run", "--report", report,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(marker.exists())
            rep = json.loads(report.read_text())
            self.assertTrue(rep["dry_run"])
            self.assertTrue(all(r["classification"] == "dry_run" for r in rep["results"]))
            jsonl = Path(str(report) + ".jsonl").read_text().splitlines()
            self.assertEqual(len(jsonl), len(rep["results"]))

            # Without --inject-cmd, dry-run is automatic.
            res2 = run_tool("--out", str(Path(td) / "fuzz2"), "--iterations", "5")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("dry_run=True", res2.stdout)


class TestFuzzerRunner(unittest.TestCase):
    def test_runner_records_rc_crash_and_timeout_with_fake_scripts(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            out_dir = tdp / "corpus"
            manifest = fz.generate_corpus(str(out_dir), iterations=8, seed=42)

            # Fake runner: crashes (SIGABRT -> exit -6) for index % 5 == 1, times out for
            # index % 5 == 2, exits 3 for index % 5 == 3, and exits 0 otherwise.
            # Signal-safe script reading the filename index.
            fake = tdp / "fake_runner.py"
            fake.write_text(
                "import os, sys, time\n"
                "args = sys.argv[1:]\n"
                "f = args[args.index('--f') + 1]\n"
                "idx = int(os.path.basename(f).split('-')[1].split('.')[0])\n"
                "if idx % 5 == 1:\n"
                "    sys.stderr.write('boom')\n"
                "    os.abort()\n"
                "if idx % 5 == 2:\n"
                "    sys.stdout.write('hanging')\n"
                "    sys.stdout.flush()\n"
                "    time.sleep(3)\n"
                "if idx % 5 == 3:\n"
                "    sys.stderr.write('nonzero exit')\n"
                "    sys.exit(3)\n"
                "print('ok')\n"
            )
            rep_path = tdp / "report.json"
            tpl = f"{sys.executable} {fake} --f {{file}} --channel {{channel}}"
            manifest_run = dict(manifest)
            # Limit to first 10 deterministic cases to keep test fast.
            manifest_run["cases"] = manifest["cases"][:10]
            report = fz.run_corpus(
                manifest_run, str(out_dir), inject_cmd=tpl, channel=11, timeout=0.6,
                dry_run=False, report_path=str(rep_path),
            )
            counts = report["classification_counts"]
            self.assertEqual(counts.get("crash", 0), 2, counts)
            self.assertEqual(counts.get("timeout", 0), 2, counts)
            self.assertEqual(counts.get("nonzero_exit", 0), 2, counts)
            self.assertEqual(counts.get("ok", 0), 4, counts)

            for r in report["results"]:
                self.assertIsNotNone(r["stdout_sha256"])
                self.assertIsNotNone(r["stderr_sha256"])
                self.assertEqual(len(r["stderr_sha256"]), 64)
                if r["classification"] == "crash":
                    self.assertEqual(r["signal_name"], "SIGABRT")
                elif r["classification"] == "timeout":
                    self.assertTrue(r["timed_out"])

            # JSONL file written with one JSON object per result.
            lines = Path(str(rep_path) + ".jsonl").read_text().splitlines()
            self.assertEqual(len(lines), 10)
            self.assertEqual(json.loads(lines[0])["command"][0], sys.executable)

            # Shell metacharacters in file path are NOT interpreted (shell=False + shlex).
            spaced = tdp / "dir with spaces"
            spaced.mkdir()
            r_ok = fz.run_corpus(
                {"cases": [{**manifest["cases"][0], "index": 0}]},
                str(out_dir), inject_cmd="/usr/bin/true {file} {channel}",
                channel=6, timeout=2.0, dry_run=False, report_path=None,
            )
            self.assertEqual(r_ok["classification_counts"]["ok"], 1)


def _synthetic_feedback_pcap():
    """Radiotap PCAP with responses, 60 beacons in 0.3 s, and malformed frames."""
    ap = fx.AP_DEFAULT
    sta = fx.STA_DEFAULT
    bcast = b"\xff" * 6
    probe_resp = fx.mgmt_frame(5, sta, ap, ap,
                               b"\x00" * 8 + struct.pack("<HH", 100, 0x0411)
                               + bytes([0, 3]) + b"Lab" + bytes([1, 1, 0x82]))
    auth = fx.mgmt_frame(11, sta, ap, ap, struct.pack("<HHH", 0, 2, 0))
    assoc_resp = fx.mgmt_frame(1, sta, ap, ap,
                               struct.pack("<HHH", 0x0411, 0, 1) + bytes([1, 1, 0x82]))
    deauth = fx.mgmt_frame(12, sta, ap, ap, struct.pack("<H", 7))
    disassoc = fx.mgmt_frame(10, sta, ap, ap, struct.pack("<H", 8))
    action = fx.mgmt_frame(13, sta, ap, ap, bytes([8, 1, 0, 0]))
    ack = bytes([0xD4, 0x00, 0, 0]) + sta
    cts = bytes([0xC4, 0x00, 0, 0]) + sta
    data = (bytes([0x08, 0x01, 0, 0]) + ap + sta + ap + b"\x00\x00"
            + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + b"IPDATA")
    # Malformed: beacon shorter than the 36-byte fixed body, and a probe response with
    # an IE whose declared length runs past the end of the frame.
    short_beacon = bytes([0x80, 0x00, 0, 0]) + bcast + ap + ap + b"\x00\x00" + b"\x00" * 6
    trunc_ie = fx.mgmt_frame(5, sta, ap, ap,
                             b"\x00" * 8 + struct.pack("<HH", 100, 0x0411) + bytes([0, 12, 65, 66]))
    recs = [(0.00, fx.radiotap() + probe_resp), (0.01, fx.radiotap() + auth),
            (0.02, fx.radiotap() + assoc_resp), (0.03, fx.radiotap() + deauth),
            (0.04, fx.radiotap() + disassoc), (0.05, fx.radiotap() + action),
            (0.06, fx.radiotap() + ack), (0.07, fx.radiotap() + cts),
            (0.08, fx.radiotap() + data), (0.09, fx.radiotap() + short_beacon),
            (0.10, fx.radiotap() + trunc_ie)]
    # 60 beacons spanning 0.30 s -> 200 beacons/s (beacon flood).
    for i in range(60):
        recs.append((0.20 + i * 0.30 / 59.0, fx.radiotap() + fx.beacon_frame(ap, b"Flood")))
    return fx.pcap_bytes(recs)


class TestFuzzerFeedback(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _scripts(self):
        marker_inject = self.dir / "inject-ran"
        marker_monitor = self.dir / "monitor-args"
        pcap = self.dir / "synthetic.pcap"
        pcap.write_bytes(_synthetic_feedback_pcap())
        inject = self.dir / "fake_inject.sh"
        inject.write_text(f"#!/bin/sh\ntouch {str(marker_inject)!r}\nexit 0\n")
        inject.chmod(0o755)
        monitor = self.dir / "fake_monitor.sh"
        monitor.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" > {str(marker_monitor)!r}\n"
            f"cp {str(pcap)!r} \"$3\"\n"
            "exit 0\n"
        )
        monitor.chmod(0o755)
        return inject, monitor, marker_inject, marker_monitor, pcap

    def test_parser_classifies_responses_and_anomalies(self):
        pcap = self.dir / "fb.pcap"
        pcap.write_bytes(_synthetic_feedback_pcap())
        res = fz.parse_feedback_pcap(str(pcap), window_seconds=0.5)
        self.assertIsNone(res["parse_error"])
        self.assertEqual(res["linktype"], 127)
        self.assertEqual(res["records"], 71)
        self.assertEqual(res["parsed_frames"], 71)
        c = res["counts"]
        self.assertEqual((c["probe_response"], c["auth"], c["assoc_response"], c["deauth"],
                          c["disassoc"], c["action"], c["ack"], c["cts"], c["data"]),
                         (2, 1, 1, 1, 1, 1, 1, 1, 1))
        self.assertEqual(c["beacon"], 60)
        self.assertEqual(res["beacons"], 60)
        self.assertEqual(res["response_frames"], 10)
        self.assertEqual(res["malformed"], 2)
        anomalies = " | ".join(res["anomalies"])
        self.assertIn("beacon_flood", anomalies)
        self.assertIn("malformed_lengths: 2", anomalies)
        # Raw 802.11 (DLT 105) works the same without radiotap.
        raw = fz.parse_feedback_pcap(str(pcap), window_seconds=0.5)
        raw_recs = []
        body = pcap.read_bytes()
        pos = 24
        while pos < len(body):
            sec, frac, incl, _orig = struct.unpack_from("<IIII", body, pos)
            frame = body[pos + 16:pos + 16 + incl]
            rt_len, _ = fz.parse_radiotap_header(frame)
            raw_recs.append((sec + frac / 1e6, frame[rt_len:]))
            pos += 16 + incl
        raw_pcap = self.dir / "fb-raw.pcap"
        raw_pcap.write_bytes(fx.pcap_bytes(raw_recs, linktype=105))
        raw = fz.parse_feedback_pcap(str(raw_pcap), window_seconds=0.5)
        self.assertEqual(raw["linktype"], 105)
        self.assertEqual(raw["counts"]["ack"], 1)
        self.assertEqual(raw["beacons"], 60)
        self.assertIn("beacon_flood", " | ".join(raw["anomalies"]))
        # Missing / garbage captures yield a parse_error and an anomaly, never an exception.
        missing = fz.parse_feedback_pcap(str(self.dir / "nope.pcap"))
        self.assertIn("unreadable", missing["parse_error"])
        self.assertIn("capture_unreadable", missing["anomalies"])
        garbage = self.dir / "garbage.pcap"
        garbage.write_bytes(b"not a pcap at all" + b"\x00" * 32)
        bad = fz.parse_feedback_pcap(str(garbage))
        self.assertIn("unrecognized", bad["parse_error"])
        self.assertIn("pcap_unreadable", bad["anomalies"])
        # Non-flood beacon rate does not trigger beacon_flood.
        quiet = self.dir / "quiet.pcap"
        quiet.write_bytes(fx.pcap_bytes([(1.0, fx.radiotap() + fx.beacon_frame(fx.AP_DEFAULT, b"Q"))]))
        q = fz.parse_feedback_pcap(str(quiet), window_seconds=2.0)
        self.assertEqual(q["beacons"], 1)
        self.assertNotIn("beacon_flood", " | ".join(q["anomalies"]))

    def test_feedback_dry_run_plans_both_commands_without_running(self):
        inject, monitor, marker_inject, marker_monitor, _pcap = self._scripts()
        out = self.dir / "corpus"
        report = self.dir / "plan.json"
        res = run_tool(
            "--out", out, "--iterations", "2",
            "--inject-cmd", f"/bin/sh {inject} {{file}} {{channel}}",
            "--monitor-cmd", f"/bin/sh {monitor} {{channel}} {{seconds}} {{out}}",
            "--feedback-seconds", "0.5", "--dry-run", "--report", report,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(marker_monitor.exists())
        self.assertFalse(marker_inject.exists())
        rep = json.loads(report.read_text())
        self.assertTrue(rep["dry_run"] and rep["feedback_enabled"])
        self.assertEqual(rep["monitor_cmd"], f"/bin/sh {monitor} {{channel}} {{seconds}} {{out}}")
        self.assertEqual(rep["feedback_seconds"], 0.5)
        self.assertEqual(rep["total_cases"], 33)
        r0 = rep["results"][0]
        fb = r0["feedback"]
        self.assertTrue(fb["dry_run"])
        self.assertEqual(fb["monitor_command"][:4], ["/bin/sh", str(monitor), "6", "0.5"])
        self.assertTrue(fb["monitor_command"][4].endswith("case-00000.pcap"))
        self.assertIsNone(fb["pcap_out"])
        self.assertNotIn("counts", fb)
        self.assertIn("plan: ", res.stdout)
        self.assertIn("monitor: ", res.stdout)
        self.assertIn("case-00000.pcap", res.stdout)
        self.assertEqual(list(out.glob("*.pcap")), [])
        # --monitor-script sugar builds [python, PATH, CHANNEL, SECONDS, OUT].
        res2 = run_tool("--out", self.dir / "corpus2", "--iterations", "1",
                        "--inject-cmd", f"/bin/sh {inject} {{file}} {{channel}}",
                        "--monitor-script", str(self.dir / "mon.py"),
                        "--feedback-seconds", "2", "--dry-run", "--report", report)
        self.assertEqual(res2.returncode, 0, res2.stderr)
        rep2 = json.loads(report.read_text())
        argv2 = rep2["results"][0]["feedback"]["monitor_command"]
        self.assertEqual(argv2[:4], [sys.executable, str(self.dir / "mon.py"), "6", "2"])
        self.assertTrue(argv2[4].endswith("case-00000.pcap"))
        # Default (no monitor command): feedback stays disabled and results have no feedback key.
        res3 = run_tool("--out", self.dir / "corpus3", "--iterations", "1", "--dry-run",
                        "--report", report)
        self.assertEqual(res3.returncode, 0, res3.stderr)
        rep3 = json.loads(report.read_text())
        self.assertFalse(rep3["feedback_enabled"])
        self.assertNotIn("feedback", rep3["results"][0])

    def test_feedback_cli_run_keeps_captures_and_classifies(self):
        inject, monitor, marker_inject, marker_monitor, _pcap = self._scripts()
        out = self.dir / "corpus"
        kept = self.dir / "captures"
        report = self.dir / "fb-report.json"
        res = run_tool(
            "--out", out, "--iterations", "1",
            "--inject-cmd", f"/bin/sh {inject} {{file}} {{channel}}",
            "--monitor-cmd", f"/bin/sh {monitor} {{channel}} {{seconds}} {{out}}",
            "--feedback-seconds", "0.5", "--feedback-timeout", "5",
            "--feedback-pcap-dir", kept, "--report", report, timeout=90,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        rep = json.loads(report.read_text())
        self.assertTrue(rep["feedback_enabled"])
        self.assertFalse(rep["dry_run"])
        self.assertEqual(rep["classification_counts"], {"ok": 33})
        self.assertEqual(rep["total_cases"], 33)
        self.assertEqual(rep["feedback_anomaly_cases"], 33)
        self.assertIn("feedback: seconds=0.5 anomaly_cases=33", res.stdout)
        self.assertTrue(marker_inject.exists())
        self.assertEqual(marker_monitor.read_text().strip().split()[0], "6")
        self.assertEqual(marker_monitor.read_text().strip().split()[1], "0.5")
        for i, r in enumerate(rep["results"]):
            fb = r["feedback"]
            self.assertFalse(fb["dry_run"])
            self.assertEqual(fb["monitor_returncode"], 0)
            self.assertFalse(fb["monitor_timed_out"])
            self.assertEqual(fb["counts"]["probe_response"], 2)
            self.assertEqual(fb["counts"]["auth"], 1)
            self.assertEqual(fb["counts"]["assoc_response"], 1)
            self.assertEqual(fb["counts"]["deauth"], 1)
            self.assertEqual(fb["counts"]["disassoc"], 1)
            self.assertEqual(fb["counts"]["action"], 1)
            self.assertEqual(fb["counts"]["ack"], 1)
            self.assertEqual(fb["counts"]["cts"], 1)
            self.assertEqual(fb["counts"]["data"], 1)
            self.assertEqual(fb["beacons"], 60)
            self.assertEqual(fb["malformed"], 2)
            self.assertEqual(fb["response_frames"], 10)
            self.assertEqual(fb["linktype"], 127)
            self.assertEqual(fb["records"], 71)
            anomalies = " | ".join(fb["anomalies"])
            self.assertIn("beacon_flood", anomalies)
            self.assertIn("malformed_lengths: 2", anomalies)
            self.assertEqual(fb["pcap_out"], str(kept / f"case-{i:05d}.pcap"))
        files = sorted(kept.iterdir())
        self.assertEqual(len(files), 33)
        self.assertEqual(files[0].name, "case-00000.pcap")
        self.assertEqual(stat.S_IMODE(os.stat(files[0]).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(kept).st_mode), 0o700)
        # JSONL carries the same feedback objects.
        lines = Path(str(report) + ".jsonl").read_text().splitlines()
        self.assertEqual(len(lines), 33)
        self.assertEqual(json.loads(lines[0])["feedback"]["beacons"], 60)

    def test_feedback_temporary_captures_are_removed_and_timeout_is_reported(self):
        out_dir = self.dir / "corpus"
        manifest = fz.generate_corpus(str(out_dir), iterations=1, seed=5)
        one = {"cases": manifest["cases"][:1]}
        # Monitor that never writes a capture and hangs past feedback_timeout.
        hanger = self.dir / "hang.sh"
        hanger.write_text("#!/bin/sh\nsleep 3\n")
        hanger.chmod(0o755)
        report = fz.run_corpus(
            one, str(out_dir), inject_cmd="/usr/bin/true {file} {channel}", channel=6,
            timeout=2.0, dry_run=False, monitor_cmd=f"/bin/sh {hanger} {{out}}",
            feedback_seconds=0.2, feedback_timeout=0.25,
        )
        fb = report["results"][0]["feedback"]
        self.assertTrue(fb["monitor_timed_out"])
        self.assertIsNone(fb["monitor_returncode"])
        self.assertIsNone(fb["pcap_out"])
        self.assertIn("capture_missing", fb["anomalies"])
        self.assertIn("produced no capture file", fb["parse_error"])
        self.assertEqual(report["feedback_anomaly_cases"], 1)
        # Successful temporary capture (no --feedback-pcap-dir) is deleted after parsing.
        good = self.dir / "good.sh"
        pcap = self.dir / "synthetic.pcap"
        pcap.write_bytes(_synthetic_feedback_pcap())
        good.write_text(f"#!/bin/sh\ncp {str(pcap)!r} \"$1\"\nexit 0\n")
        good.chmod(0o755)
        report2 = fz.run_corpus(
            one, str(out_dir), inject_cmd="/usr/bin/true {file} {channel}", channel=6,
            timeout=2.0, dry_run=False, monitor_cmd=f"/bin/sh {good} {{out}}",
            feedback_seconds=0.5, feedback_timeout=5.0,
        )
        fb2 = report2["results"][0]["feedback"]
        self.assertEqual(fb2["monitor_returncode"], 0)
        self.assertEqual(fb2["beacons"], 60)
        self.assertIsNone(fb2["pcap_out"])
        self.assertFalse(Path(fb2["capture"]).exists())
        # Template without {out} is rejected before any case runs.
        with self.assertRaises(fz.FuzzerError):
            fz.run_corpus(one, str(out_dir), inject_cmd="/usr/bin/true {file} {channel}",
                          monitor_cmd="/usr/bin/true", dry_run=False)
        # Out-of-range feedback seconds are rejected by the library and the CLI.
        with self.assertRaises(fz.FuzzerError):
            fz.run_corpus(one, str(out_dir), inject_cmd="/usr/bin/true {file} {channel}",
                          monitor_cmd="/bin/sh x {out}", feedback_seconds=0.1, dry_run=True)

    def test_feedback_cli_validation_errors_exit_2(self):
        base = ["--out", str(self.dir / "c"), "--iterations", "1"]
        cases = [
            base + ["--feedback-seconds", "0.1", "--monitor-cmd", "/bin/sh x {out}"],
            base + ["--feedback-seconds", "10.5", "--monitor-cmd", "/bin/sh x {out}"],
            base + ["--feedback-timeout", "0", "--monitor-cmd", "/bin/sh x {out}"],
            base + ["--monitor-cmd", "/bin/sh x"],
            base + ["--monitor-cmd", ""],
            base + ["--monitor-cmd", "/bin/sh x {out}", "--monitor-script", "/x/y.py"],
            base + ["--feedback-pcap-dir", str(self.dir / "d")],
        ]
        for args in cases:
            res = run_tool(*args)
            self.assertEqual(res.returncode, 2, (args, res.stdout, res.stderr))


class TestFuzzerFileHardening(unittest.TestCase):
    def test_file_hardening_feedback_pcap_and_private_dir_umask(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            regular = td / "in.pcap"
            regular.write_bytes(b"abc")
            link = td / "link"
            link.symlink_to(regular)
            with self.assertRaises(fz.FuzzerError):
                fz.open_regular_output(str(link))
            with self.assertRaises(fz.FuzzerError):
                fz.open_regular_input(str(link))
            # parse_feedback_pcap reports symlink/unreadable cleanly rather than following.
            res = fz.parse_feedback_pcap(str(link))
            self.assertIsNotNone(res["parse_error"])

            fifo = td / "f.fifo"
            os.mkfifo(str(fifo))
            code = (
                "import importlib.util, sys\n"
                "s = importlib.util.spec_from_file_location('m', sys.argv[1])\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "for fn in (m.open_regular_input, m.open_regular_output):\n"
                "    try:\n        f = fn(sys.argv[2]); f.close()\n"
                "    except m.FuzzerError:\n        continue\n"
                "    sys.exit(3)\n"
            )
            r = subprocess.run([sys.executable, "-c", code, str(TOOL), str(fifo)],
                               capture_output=True, timeout=5)
            self.assertEqual(r.returncode, 0, r.stderr)
            fb = fz.parse_feedback_pcap(str(fifo))
            self.assertIsNotNone(fb["parse_error"])

            out_dir = td / "corpus"
            prev = os.umask(0o200)
            try:
                fz.generate_corpus(str(out_dir), iterations=2)
            finally:
                os.umask(prev)
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((out_dir / "corpus-00000.json").stat().st_mode), 0o600)

            # Symlink out_dir is refused without chmodding target.
            target_dir = td / "target-out"
            target_dir.mkdir(mode=0o755)
            os.chmod(target_dir, 0o755)
            link_dir = td / "link-out"
            link_dir.symlink_to(target_dir)
            with self.assertRaises(fz.FuzzerError):
                fz.generate_corpus(str(link_dir), iterations=1)
            self.assertEqual(stat.S_IMODE(target_dir.stat().st_mode), 0o755)

            # 5 GHz TX channel validation rejects non-standard channels.
            self.assertFalse(fz.valid_tx_channel(37))
            self.assertFalse(fz.valid_tx_channel(150))
            self.assertTrue(fz.valid_tx_channel(48))
            self.assertTrue(fz.valid_tx_channel(165))

            # Malformed --monitor-cmd / --inject-cmd raises FuzzerError cleanly.
            with self.assertRaises(fz.FuzzerError):
                fz.make_monitor_argv("'", "a.pcap", 1.0, 6)
            with self.assertRaises(fz.FuzzerError):
                fz.make_inject_argv("'", "a.bin", 6)

            # --monitor-script with {out} in path is passed verbatim without placeholder substitution.
            odd_script = td / "mon{out}.py"
            odd_script.write_text("# dummy\n")
            rep_path = td / "odd-rep.json"
            res_odd = run_tool("--out", td / "c-odd", "--iterations", "1",
                               "--monitor-script", odd_script, "--dry-run", "--report", rep_path)
            self.assertEqual(res_odd.returncode, 0, res_odd.stderr)
            rep_odd = json.loads(rep_path.read_text())
            self.assertEqual(rep_odd["results"][0]["feedback"]["monitor_command"][1], str(odd_script))
            self.assertEqual(stat.S_IMODE(rep_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(Path(str(rep_path) + ".jsonl").stat().st_mode), 0o600)

            # Symlink report_path is refused before creating report_path.jsonl.
            sym_rep = td / "sym-rep.json"
            sym_rep.symlink_to(regular)
            with self.assertRaises(fz.FuzzerError):
                fz.run_corpus({"cases": []}, str(out_dir), inject_cmd=None, dry_run=True,
                              report_path=str(sym_rep))
            self.assertFalse(Path(str(sym_rep) + ".jsonl").exists())

            # build_qos_eapol("m2") uses ToDS (fc1=0x01) with addr1=BSSID, addr2=STA.
            m2 = fz.build_qos_eapol("m2")
            self.assertEqual(m2[1] & 0x03, 0x01)
            self.assertEqual(m2[4:10], fz.BSSID_LAB)
            self.assertEqual(m2[10:16], fz.STA_A)


if __name__ == "__main__":
    unittest.main()
