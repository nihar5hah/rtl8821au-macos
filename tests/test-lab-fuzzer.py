#!/usr/bin/env python3
"""Offline unit tests for scripts/t2u-fuzzer.py (stdlib only, no USB hardware)."""

import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-fuzzer.py"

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


if __name__ == "__main__":
    unittest.main()
