#!/usr/bin/env python3
"""Offline tests for scripts/t2u-lure.py (stdlib only, loopback fakes, no hardware)."""

import importlib.util
import json
import os
from pathlib import Path
import select
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
LURE = ROOT / "scripts" / "t2u-lure.py"
NETSIM = ROOT / "scripts" / "t2u-netsim.py"
_spec = importlib.util.spec_from_file_location("t2u_lure", LURE)
lure_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lure_mod)
BCAST = "ff:ff:ff:ff:ff:ff"
AP_BSSID = "02:aa:bb:cc:dd:ee"
STA_MAC = "02:aa:bb:cc:dd:02"


def run_lure(args, timeout=30, env=None):
    return subprocess.run([sys.executable, str(LURE)] + [str(a) for a in args],
                          capture_output=True, text=True, timeout=timeout, env=env)


def plans(stdout):
    out = []
    for line in stdout.splitlines():
        if line.startswith("plan: "):
            out.append(shlex.split(line[len("plan: "):]))
    return out


def write_exec(path, text):
    path.write_text(text)
    path.chmod(0o755)
    return path


def read_line_with_timeout(stream, timeout=10.0):
    deadline = time.monotonic() + timeout
    buf = b""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"no line within {timeout}s (got {buf!r})")
        ready, _, _ = select.select([stream], [], [], remaining)
        if not ready:
            raise TimeoutError(f"no line within {timeout}s (got {buf!r})")
        ch = os.read(stream.fileno(), 1)
        if not ch:
            raise EOFError(buf.decode("utf-8", "replace"))
        if ch == b"\n":
            return buf.decode("utf-8", "replace")
        buf += ch


def read_until_prefix(stream, prefix, timeout=10.0):
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"no line starting with {prefix!r} within {timeout}s")
        line = read_line_with_timeout(stream, remaining)
        if line.startswith(prefix):
            return line


def close_proc(proc):
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass


def pid_alive(pid):
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def wait_dead(pid, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return True
        time.sleep(0.02)
    return not pid_alive(pid)


class DryRunTests(unittest.TestCase):
    def test_clone_variants(self):
        base = ["--dry-run", "--firmware", "fw.bin"]
        # --pcap -> t2u lookalike-ap FW PCAP [SSID] [CHANNEL]
        r = run_lure(base + ["--pcap", "cap.pcap"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(plans(r.stdout), [["./build/t2u", "lookalike-ap", "fw.bin", "cap.pcap"]])
        r = run_lure(["--dry-run", "--binary", "/x/t2u", "fw.bin", "--pcap", "cap.pcap",
                      "--ssid", "Override", "--channel", "36", "--bssid", AP_BSSID,
                      "--passphrase-fd", "3", "--open"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(plans(r.stdout), [["/x/t2u", "lookalike-ap", "fw.bin", "cap.pcap",
                                            "Override", "36", "--ap-bssid", AP_BSSID,
                                            "--open", "--passphrase-fd", "3"]])
        r = run_lure(base + ["--pcap", "cap.pcap", "--channel", "11"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "lookalike-ap", "fw.bin", "cap.pcap",
                                            "--clone-channel", "11"]])
        r = run_lure(base + ["--pcap", "cap.pcap", "--ssid", "Only"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "lookalike-ap", "fw.bin", "cap.pcap",
                                            "Only"]])
        # --clone-pcap / --clone-hex -> t2u ap-local FW [SSID] [CHANNEL] --clone-*
        r = run_lure(base + ["--clone-pcap", "cap.pcap", "--ssid", "Net", "--channel", "6"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "ap-local", "fw.bin", "Net", "6",
                                            "--clone-pcap", "cap.pcap"]])
        r = run_lure(base + ["--clone-pcap", "cap.pcap", "--channel", "11"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "ap-local", "fw.bin",
                                            "--clone-channel", "11", "--clone-pcap", "cap.pcap"]])
        r = run_lure(base + ["--clone-hex", "80000000", "--ssid", "Net", "--channel", "6",
                             "--bssid", AP_BSSID])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "ap-local", "fw.bin", "Net", "6",
                                            "--clone-hex", "80000000", "--ap-bssid", AP_BSSID]])
        r = run_lure(base + ["--clone-hex", "80000000"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "ap-local", "fw.bin",
                                            "--clone-hex", "80000000"]])
        # Standalone --bssid/--ssid/--channel -> t2u ap-local FW SSID CHANNEL --ap-bssid MAC
        r = run_lure(base + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6", "--open"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "ap-local", "fw.bin", "Net", "6",
                                            "--ap-bssid", AP_BSSID, "--open"]])
        r = run_lure(base + ["--bssid", AP_BSSID.upper(), "--ssid", "Net", "--channel", "36",
                             "--passphrase-fd", "4"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "ap-local", "fw.bin", "Net", "36",
                                            "--ap-bssid", AP_BSSID, "--passphrase-fd", "4"]])

    def test_captive_portal_variants(self):
        base = ["--dry-run", "--firmware", "fw.bin", "--pcap", "cap.pcap"]
        r = run_lure(base + ["--captive-portal", "--portal-port", "8080", "--portal-url", "/login"])
        self.assertEqual(r.returncode, 0, r.stderr)
        p = plans(r.stdout)
        self.assertEqual(len(p), 2)
        http = p[0]
        self.assertEqual(http[:8], [sys.executable, str(NETSIM), "http", "--captive-portal",
                                    "--host", "127.0.0.1", "--port", "8080"])
        self.assertEqual(http[8:10], ["--ready-file", http[9]])
        self.assertEqual(http[10], "--log")
        self.assertTrue(http[9].endswith("portal-ready.json"))
        self.assertTrue(http[11].endswith("portal-log.jsonl"))
        self.assertEqual(http[12:], ["--portal-url", "/login"])
        self.assertEqual(p[1], ["./build/t2u", "lookalike-ap", "fw.bin", "cap.pcap"])
        # Explicit ready/log files are used verbatim.
        r = run_lure(base + ["--captive-portal", "--portal-ready-file", "/tmp/r.json",
                             "--portal-log", "/tmp/l.jsonl"])
        http = plans(r.stdout)[0]
        self.assertIn("/tmp/r.json", http)
        self.assertIn("/tmp/l.jsonl", http)
        self.assertEqual(http.count("--portal-url"), 0)
        # --dns adds a second netsim child with wildcard --default-ip and --records.
        r = run_lure(base + ["--captive-portal", "--dns", "--portal-ip", "10.0.0.1",
                             "--dns-records", "captive.test=10.0.0.1",
                             "--dns-records", "a.test=1.2.3.4,b.test=TXT:hi"])
        self.assertEqual(r.returncode, 0, r.stderr)
        p = plans(r.stdout)
        self.assertEqual([p[0][2], p[1][2], p[2][1]], ["http", "dns", "lookalike-ap"])
        dns = p[1]
        self.assertEqual(dns[:11], [sys.executable, str(NETSIM), "dns", "--host", "127.0.0.1",
                                    "--port", "0", "--default-ip", "10.0.0.1", "--wildcard",
                                    "--ready-file"])
        self.assertTrue(dns[11].endswith("dns-ready.json"))
        self.assertEqual(dns[12], "--log")
        self.assertTrue(dns[13].endswith("dns-log.jsonl"))
        self.assertEqual(dns[14:], ["--records", "captive.test=10.0.0.1",
                                    "--records", "a.test=1.2.3.4,b.test=TXT:hi"])
        # Guest-facing bind address passes through (the printed URL is resolved at runtime).
        r = run_lure(base + ["--captive-portal", "--portal-host", "0.0.0.0"])
        http = plans(r.stdout)[0]
        self.assertEqual(http[http.index("--host") + 1], "0.0.0.0")

    def test_lure_variants(self):
        base = ["--dry-run", "--firmware", "fw.bin"]
        standalone = ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6"]
        # Default: no lure, only the AP child.
        r = run_lure(base + standalone)
        self.assertEqual(plans(r.stdout), [["./build/t2u", "ap-local", "fw.bin", "Net", "6",
                                            "--ap-bssid", AP_BSSID]])
        r = run_lure(base + standalone + ["--no-lure"])
        self.assertEqual(len(plans(r.stdout)), 1)
        # --lure: AP plan followed by the deauth plan with defaults.
        r = run_lure(base + standalone + ["--lure"])
        self.assertEqual(r.returncode, 0, r.stderr)
        p = plans(r.stdout)
        self.assertEqual(p[1], ["./build/t2u", "deauth", "fw.bin", "6", AP_BSSID, BCAST,
                                "7", "5", "100"])
        # Custom lure knobs.
        r = run_lure(base + standalone + ["--lure", "--lure-target", STA_MAC, "--lure-reason", "1",
                                          "--lure-count", "9", "--lure-interval", "25",
                                          "--lure-disassoc", "--lure-delay-ms", "300"])
        self.assertEqual(plans(r.stdout)[1], ["./build/t2u", "deauth", "fw.bin", "6", AP_BSSID,
                                              STA_MAC, "1", "9", "25", "--disassoc"])
        # --lure-only runs just the teardown lure.
        r = run_lure(base + standalone + ["--lure-only"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(plans(r.stdout), [["./build/t2u", "deauth", "fw.bin", "6", AP_BSSID,
                                            BCAST, "7", "5", "100"]])
        # PCAP clone + lure needs explicit --lure-bssid / --lure-channel (files are never read).
        r = run_lure(base + ["--pcap", "cap.pcap", "--lure", "--lure-bssid", AP_BSSID,
                             "--lure-channel", "11"])
        self.assertEqual(r.returncode, 0, r.stderr)
        p = plans(r.stdout)
        self.assertEqual(p[0], ["./build/t2u", "lookalike-ap", "fw.bin", "cap.pcap"])
        self.assertEqual(p[1], ["./build/t2u", "deauth", "fw.bin", "11", AP_BSSID, BCAST,
                                "7", "5", "100"])
        # --lure-only with the target given via --lure-bssid/--lure-channel.
        r = run_lure(base + ["--lure-only", "--lure-bssid", AP_BSSID, "--lure-channel", "6"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "deauth", "fw.bin", "6", AP_BSSID,
                                            BCAST, "7", "5", "100"]])

    def test_relay_variants_and_clone_refusal(self):
        base = ["--dry-run", "--firmware", "fw.bin", "--relay"]
        r = run_lure(base + ["--upstream-ssid", "UpNet", "--ssid", "LocalNet",
                             "--upstream-channel", "6", "--passphrase-fd", "3",
                             "--ap-open", "--wds"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(plans(r.stdout), [["./build/t2u", "repeater", "fw.bin", "UpNet",
                                            "LocalNet", "6", "--wds", "--passphrase-fd", "3",
                                            "--ap-open"]])
        # Open upstream, local AP defaults to open, channel omitted (repeater scans).
        r = run_lure(base + ["--upstream-ssid", "UpNet", "--ssid", "LocalNet", "--open"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "repeater", "fw.bin", "UpNet",
                                            "LocalNet", "--open", "--ap-open"]])
        # Local AP passphrase on a second fd.
        r = run_lure(base + ["--upstream-ssid", "UpNet", "--ssid", "LocalNet", "--open",
                             "--ap-passphrase-fd", "4", "--upstream-channel", "36"])
        self.assertEqual(plans(r.stdout), [["./build/t2u", "repeater", "fw.bin", "UpNet",
                                            "LocalNet", "36", "--open", "--ap-passphrase-fd",
                                            "4"]])

    def test_dry_run_json_and_no_side_effects(self):
        log = "/nonexistent-dir-xyz/events.jsonl"
        r = run_lure(["--json", "--dry-run", "--log", log, "--binary", "/no/t2u", "--netsim",
                      "/no/netsim.py", "--firmware", "/no/fw.bin", "--pcap", "/no/cap.pcap",
                      "--bssid", AP_BSSID, "--captive-portal"])
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = json.loads(r.stdout)
        self.assertTrue(obj["dry_run"])
        self.assertEqual([p["name"] for p in obj["plans"]], ["portal-http", "ap"])
        self.assertEqual(obj["plans"][1]["argv"], ["/no/t2u", "lookalike-ap", "/no/fw.bin",
                                                   "/no/cap.pcap", "--ap-bssid", AP_BSSID])
        self.assertEqual(obj["plans"][0]["argv"][:3], [sys.executable, "/no/netsim.py", "http"])
        self.assertFalse(Path(log).exists())


class ValidationTests(unittest.TestCase):
    def test_malformed_arguments_exit_2(self):
        fw = ["--firmware", "fw.bin"]
        stand = ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6"]
        cases = [
            ["--dry-run"],
            ["--dry-run", "--firmware", "fw.bin", "fw2.bin", "--pcap", "c.pcap"],
            ["--dry-run"] + fw + ["--pcap", "c.pcap", "--clone-pcap", "c2.pcap"],
            ["--dry-run"] + fw + ["--pcap", "c.pcap", "--clone-hex", "80000000"],
            ["--dry-run"] + fw + ["--clone-hex", "zz"],
            ["--dry-run"] + fw + ["--clone-hex", "800"],
            ["--dry-run"] + fw + ["--bssid", "01:11:22:33:44:55", "--ssid", "N", "--channel", "6"],
            ["--dry-run"] + fw + ["--bssid", "not-a-mac", "--ssid", "N", "--channel", "6"],
            ["--dry-run"] + fw + ["--bssid", "00:00:00:00:00:00", "--ssid", "N", "--channel", "6"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "", "--channel", "6"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "x" * 33, "--channel", "6"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net"],
            ["--dry-run"] + fw + ["--ssid", "Net"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "14"],
            ["--dry-run"] + fw + stand + ["--passphrase-fd", "2"],
            ["--dry-run"] + fw + stand + ["--lure", "--no-lure"],
            ["--dry-run"] + fw + stand + ["--lure-only", "--no-lure"],
            ["--dry-run"] + fw + ["--pcap", "c.pcap", "--lure"],
            ["--dry-run"] + fw + stand + ["--lure", "--lure-reason", "70000"],
            ["--dry-run"] + fw + stand + ["--lure", "--lure-count", "0"],
            ["--dry-run"] + fw + stand + ["--lure", "--lure-interval", "-1"],
            ["--dry-run"] + fw + stand + ["--lure", "--lure-delay-ms", "-1"],
            ["--dry-run"] + fw + stand + ["--lure", "--lure-target", "00:00:00:00:00:00"],
            ["--dry-run"] + fw + stand + ["--lure", "--lure-bssid", "ff:ff:ff:ff:ff:ff"],
            ["--dry-run"] + fw + ["--lure-only"],
            ["--dry-run"] + fw + stand + ["--dns"],
            ["--dry-run"] + fw + stand + ["--captive-portal", "--portal-port", "70000"],
            ["--dry-run"] + fw + stand + ["--captive-portal", "--portal-ready-timeout", "0"],
            ["--dry-run"] + fw + stand + ["--captive-portal", "--portal-ip", "not-an-ip"],
            ["--dry-run"] + fw + stand + ["--captive-portal", "--dns-records", "a=1.2.3.4"],
            ["--dry-run"] + fw + ["--relay"],
            ["--dry-run"] + fw + ["--relay", "--ssid", "Local", "--open"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--open"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "Local"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L", "--open",
                                  "--passphrase-fd", "3"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L", "--open",
                                  "--ap-open", "--ap-passphrase-fd", "3"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L",
                                  "--passphrase-fd", "3", "--ap-passphrase-fd", "3"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L",
                                  "--passphrase-fd", "2"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L", "--open",
                                  "--upstream-channel", "52"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L", "--open",
                                  "--wds", "--pcap", "c.pcap"],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L", "--open",
                                  "--bssid", AP_BSSID],
            ["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L", "--open",
                                  "--lure", "--lure-bssid", AP_BSSID, "--lure-channel", "6"],
            ["--dry-run"] + fw + stand + ["--bogus"],
        ]
        for args in cases:
            r = run_lure(args)
            self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
            self.assertEqual(r.stdout, "", args)
        # Clone relay fails with the documented feasibility message.
        r = run_lure(["--dry-run"] + fw + ["--relay", "--upstream-ssid", "Up", "--ssid", "L",
                                           "--open", "--pcap", "c.pcap"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("transparent clone relay is not supported", r.stderr)
        self.assertIn("not achievable", r.stderr)


class RealExecutionTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.fw = self.dir / "fw.bin"
        self.fw.write_bytes(b"firmware")
        self.cap = self.dir / "cap.pcap"
        self.cap.write_bytes(b"not checked by the fake binary")
        self.fake_bin = write_exec(self.dir / "fake-t2u", '''#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
log = os.environ.get("FAKE_T2U_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(args) + "\\n")
cmd = args[0] if args else ""
if cmd == "deauth":
    time.sleep(float(os.environ.get("FAKE_DEAUTH_SLEEP", "0")))
    sys.exit(int(os.environ.get("FAKE_DEAUTH_RC", "0")))
pidfile = os.environ.get("FAKE_T2U_PIDFILE")
if pidfile:
    with open(pidfile, "w") as fh:
        fh.write(str(os.getpid()))
time.sleep(float(os.environ.get("FAKE_T2U_SLEEP", "30")))
sys.exit(0)
''')
        self.fake_netsim = write_exec(self.dir / "fake-netsim.py", '''#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
log = os.environ.get("FAKE_NETSIM_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(args) + "\\n")
mode = args[0] if args else ""
if mode == "http" and os.environ.get("FAKE_NETSIM_FAIL_HTTP") == "1":
    sys.exit(3)
pidfile = os.environ.get("FAKE_NETSIM_PIDFILE")
if pidfile:
    with open(pidfile, "a") as fh:
        fh.write(str(os.getpid()) + "\\n")
if mode == "http":
    ready = args[args.index("--ready-file") + 1]
    host = args[args.index("--host") + 1]
    with open(ready, "w") as fh:
        json.dump({"proto": "tcp", "scheme": "http", "host": host, "port": 45678,
                   "pid": os.getpid()}, fh)
    print("http://%s:45678" % host, flush=True)
    time.sleep(30)
    sys.exit(0)
if mode == "dns":
    ready = args[args.index("--ready-file") + 1]
    host = args[args.index("--host") + 1]
    with open(ready, "w") as fh:
        json.dump({"proto": "udp", "scheme": "dns", "host": host, "port": 53535,
                   "pid": os.getpid()}, fh)
    print("udp://%s:53535" % host, flush=True)
    time.sleep(30)
    sys.exit(0)
sys.exit(2)
''')

    def tearDown(self):
        self.td.cleanup()

    def _env(self, **extra):
        env = os.environ.copy()
        env.update({k: str(v) for k, v in extra.items()})
        return env

    def _events(self, path):
        return [json.loads(line) for line in Path(path).read_text().splitlines()]

    def test_fake_netsim_portal_ready_url_signal_cleanup_and_log(self):
        events = self.dir / "events.jsonl"
        t2u_log = self.dir / "t2u.log"
        netsim_log = self.dir / "netsim.log"
        pidfile = self.dir / "t2u.pid"
        env = self._env(FAKE_T2U_LOG=t2u_log, FAKE_T2U_PIDFILE=pidfile,
                        FAKE_NETSIM_LOG=netsim_log)
        proc = subprocess.Popen(
            [sys.executable, str(LURE), "--binary", str(self.fake_bin),
             "--netsim", str(self.fake_netsim), "--firmware", str(self.fw),
             "--pcap", str(self.cap), "--captive-portal", "--portal-host", "127.0.0.1",
             "--portal-port", "0", "--portal-url", "/login", "--log", str(events)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            line = read_until_prefix(proc.stdout, "portal: ", 10)
            self.assertEqual(line.strip(), "portal: http://127.0.0.1:45678/login")
            # Wait until the AP child has been spawned and recorded its pid.
            deadline = time.monotonic() + 5
            while not pidfile.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pidfile.exists())
            ap_pid = int(pidfile.read_text())
            self.assertEqual(self._events(events)[-1]["event"], "start")
            self.assertEqual(self._events(events)[-1]["child"], "ap")
            started = [e for e in self._events(events) if e["event"] == "start"]
            self.assertEqual([e["child"] for e in started], ["portal-http", "ap"])
            netsim_pid = started[0]["pid"]
            self.assertEqual(self._events(events)[0]["child"], "portal-http")
            argv_from_log = json.loads(netsim_log.read_text().splitlines()[0])
            self.assertEqual(argv_from_log[:2], ["http", "--captive-portal"])
            self.assertIn("--portal-url", argv_from_log)
            self.assertEqual(argv_from_log[argv_from_log.index("--portal-url") + 1], "/login")
            # The t2u child received the lookalike-ap argv.
            self.assertEqual(json.loads(t2u_log.read_text().splitlines()[0]),
                             ["lookalike-ap", str(self.fw), str(self.cap)])
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=15)
            self.assertEqual(rc, 143)
            self.assertTrue(wait_dead(ap_pid), f"fake AP pid {ap_pid} still alive")
            self.assertTrue(wait_dead(netsim_pid), f"fake netsim pid {netsim_pid} still alive")
        finally:
            close_proc(proc)
        self.assertEqual(stat.S_IMODE(os.stat(events).st_mode), 0o600)
        evs = self._events(events)
        kinds = [(e["event"], e.get("child")) for e in evs]
        self.assertIn(("start", "portal-http"), kinds)
        self.assertIn(("start", "ap"), kinds)
        self.assertIn(("exit", "portal-http"), kinds)
        self.assertIn(("exit", "ap"), kinds)
        self.assertIn(("error", None), kinds)
        for e in evs:
            if e["event"] == "start":
                self.assertIn("argv", e)
                self.assertIsInstance(e["pid"], int)
            if e["event"] == "exit":
                self.assertEqual(e["exit_code"], -signal.SIGTERM)
                self.assertEqual(e["signal"], signal.SIGTERM)
                self.assertGreaterEqual(e["duration_ms"], 0)
                self.assertIn("argv", e)

    def test_real_netsim_loopback_portal_and_dns(self):
        events = self.dir / "events.jsonl"
        pidfile = self.dir / "t2u.pid"
        env = self._env(FAKE_T2U_PIDFILE=pidfile, FAKE_T2U_LOG=self.dir / "t2u.log")
        proc = subprocess.Popen(
            [sys.executable, str(LURE), "--binary", str(self.fake_bin),
             "--firmware", str(self.fw), "--pcap", str(self.cap),
             "--captive-portal", "--portal-host", "127.0.0.1", "--portal-port", "0",
             "--dns", "--portal-ip", "10.9.8.7", "--dns-records", "known.test=10.1.2.3",
             "--log", str(events)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        portal_url = dns_url = None
        try:
            deadline = time.monotonic() + 12
            while (portal_url is None or dns_url is None) and time.monotonic() < deadline:
                line = read_line_with_timeout(proc.stdout, max(1.0, deadline - time.monotonic()))
                if line.startswith("portal: "):
                    portal_url = line.split("portal: ", 1)[1].strip()
                elif line.startswith("portal-dns: "):
                    dns_url = line.split("portal-dns: ", 1)[1].strip()
            self.assertIsNotNone(portal_url)
            self.assertIsNotNone(dns_url)
            self.assertTrue(portal_url.startswith("http://127.0.0.1:"), portal_url)
            self.assertTrue(portal_url.endswith("/captive"), portal_url)
            self.assertTrue(dns_url.startswith("udp://127.0.0.1:"), dns_url)
            # Loopback HTTP: the captive portal page is served at the printed URL.
            with urllib.request.urlopen(portal_url, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read()
                self.assertIn(b"Captive portal test page", body)
            # Loopback DNS: wildcard A query returns --portal-ip; known.test returns its record.
            port = int(dns_url.rsplit(":", 1)[1])
            def dns_query(name):
                qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
                pkt = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(2.0)
                    sock.sendto(pkt, ("127.0.0.1", port))
                    data, _ = sock.recvfrom(512)
                return data
            resp = dns_query("anything.test")
            self.assertGreaterEqual(len(resp), 12 + 4)
            self.assertEqual(resp[-4:], socket.inet_aton("10.9.8.7"))
            resp = dns_query("known.test")
            self.assertEqual(resp[-4:], socket.inet_aton("10.1.2.3"))
            # Both children are alive before the signal, then cleaned up after SIGINT.
            started = [e for e in self._events(events) if e["event"] == "start"]
            self.assertEqual([e["child"] for e in started], ["portal-http", "portal-dns", "ap"])
            pids = [e["pid"] for e in started]
            for pid in pids:
                self.assertTrue(pid_alive(pid), pid)
            proc.send_signal(signal.SIGINT)
            rc = proc.wait(timeout=15)
            self.assertEqual(rc, 130)
            for pid in pids:
                self.assertTrue(wait_dead(pid), f"pid {pid} still alive after cleanup")
        finally:
            close_proc(proc)
        evs = self._events(events)
        self.assertEqual(sorted(e["child"] for e in evs if e["event"] == "exit"),
                         ["ap", "portal-dns", "portal-http"])
        # The fake AP dies from the forwarded SIGINT; the real netsim servers
        # catch KeyboardInterrupt and exit cleanly with 0.
        for e in evs:
            if e["event"] == "exit":
                self.assertIn(e["exit_code"], (0, -signal.SIGINT), e)
        # Private portal temp files were removed with the temp dir.
        portal_ready = None
        for e in evs:
            if e["event"] == "start" and e["child"] == "portal-http":
                argv = e["argv"]
                portal_ready = Path(argv[argv.index("--ready-file") + 1])
        self.assertIsNotNone(portal_ready)
        self.assertFalse(portal_ready.exists())
        self.assertFalse(portal_ready.parent.exists())

    def test_portal_failure_exits_1_and_never_starts_ap(self):
        events = self.dir / "events.jsonl"
        env = self._env(FAKE_NETSIM_FAIL_HTTP="1", FAKE_T2U_LOG=self.dir / "t2u.log")
        r = run_lure(["--binary", str(self.fake_bin), "--netsim", str(self.fake_netsim),
                      "--firmware", str(self.fw), "--pcap", str(self.cap),
                      "--captive-portal", "--log", str(events)], env=env)
        self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
        self.assertIn("captive portal failed", r.stderr)
        self.assertIn("exited with code 3", r.stderr)
        evs = self._events(events)
        self.assertEqual([(e["event"], e.get("child")) for e in evs],
                         [("start", "portal-http"), ("exit", "portal-http"), ("error", None)])
        self.assertEqual(evs[1]["exit_code"], 3)
        self.assertFalse((self.dir / "t2u.log").exists())

    def test_lure_only_real_exit_code_propagation_and_json(self):
        events = self.dir / "events.jsonl"
        t2u_log = self.dir / "t2u.log"
        env = self._env(FAKE_T2U_LOG=t2u_log, FAKE_DEAUTH_RC="4")
        r = run_lure(["--json", "--binary", str(self.fake_bin), "--firmware", str(self.fw),
                      "--bssid", AP_BSSID, "--channel", "6", "--lure-only",
                      "--lure-count", "3", "--lure-reason", "7", "--lure-disassoc",
                      "--log", str(events)], env=env)
        self.assertEqual(r.returncode, 4, (r.stdout, r.stderr))
        obj = json.loads(r.stdout)
        self.assertEqual(obj["exit_code"], 4)
        self.assertFalse(obj["dry_run"])
        self.assertEqual(obj["children"][0]["name"], "lure")
        self.assertEqual(obj["children"][0]["argv"],
                         [str(self.fake_bin), "deauth", str(self.fw), "6", AP_BSSID, BCAST,
                          "7", "3", "100", "--disassoc"])
        self.assertEqual(obj["children"][0]["exit_code"], 4)
        self.assertEqual(json.loads(t2u_log.read_text().splitlines()[0]),
                         ["deauth", str(self.fw), "6", AP_BSSID, BCAST, "7", "3", "100",
                          "--disassoc"])
        evs = self._events(events)
        self.assertEqual([(e["event"], e.get("child")) for e in evs],
                         [("start", "lure"), ("exit", "lure")])
        self.assertEqual(evs[1]["exit_code"], 4)
        env0 = self._env(FAKE_T2U_LOG=t2u_log, FAKE_DEAUTH_RC="0")
        r = run_lure(["--binary", str(self.fake_bin), "--firmware", str(self.fw),
                      "--bssid", AP_BSSID, "--channel", "6", "--lure-only"], env=env0)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_lure_spawned_alongside_ap_then_signal_cleanup(self):
        events = self.dir / "events.jsonl"
        t2u_log = self.dir / "t2u.log"
        pidfile = self.dir / "t2u.pid"
        env = self._env(FAKE_T2U_LOG=t2u_log, FAKE_T2U_PIDFILE=pidfile,
                        FAKE_DEAUTH_RC="0")
        proc = subprocess.Popen(
            [sys.executable, str(LURE), "--binary", str(self.fake_bin),
             "--firmware", str(self.fw), "--bssid", AP_BSSID, "--ssid", "Net",
             "--channel", "6", "--lure", "--lure-delay-ms", "50", "--log", str(events)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            deadline = time.monotonic() + 6
            calls = []
            while time.monotonic() < deadline:
                if t2u_log.exists():
                    calls = [json.loads(x) for x in t2u_log.read_text().splitlines()]
                if len(calls) >= 2:
                    break
                time.sleep(0.03)
            by_cmd = {c[0]: c for c in calls}
            self.assertEqual(sorted(by_cmd), ["ap-local", "deauth"], calls)
            self.assertEqual(by_cmd["deauth"][1:], [str(self.fw), "6", AP_BSSID, BCAST, "7", "5", "100"])
            self.assertEqual(by_cmd["ap-local"][1:], [str(self.fw), "Net", "6", "--ap-bssid", AP_BSSID])
            # Lure exits on its own; the AP (and orchestrator) keep running.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                evs = self._events(events)
                if any(e["event"] == "exit" and e.get("child") == "lure" for e in evs):
                    break
                time.sleep(0.02)
            self.assertTrue(any(e["event"] == "exit" and e.get("child") == "lure"
                                for e in self._events(events)))
            self.assertIsNone(proc.poll())
            ap_pid = int(pidfile.read_text())
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=15)
            self.assertEqual(rc, 143)
            self.assertTrue(wait_dead(ap_pid))
        finally:
            close_proc(proc)
        evs = self._events(events)
        self.assertEqual([e["child"] for e in evs if e["event"] == "start"], ["ap", "lure"])
        ap_exit = [e for e in evs if e["event"] == "exit" and e["child"] == "ap"][0]
        self.assertEqual(ap_exit["exit_code"], -signal.SIGTERM)

    def test_missing_tools_and_files_exit_2(self):
        missing = str(self.dir / "does-not-exist")
        events = self.dir / "missing-events.jsonl"
        r = run_lure(["--binary", missing, "--firmware", str(self.fw), "--pcap", str(self.cap),
                      "--log", str(events)])
        self.assertEqual(r.returncode, 2)
        self.assertIn("binary not found or not executable", r.stderr)
        # The missing-tool error is recorded as an error event in the JSONL log.
        evs = self._events(events)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["event"], "error")
        self.assertIn("binary not found or not executable", evs[0]["message"])
        self.assertEqual(stat.S_IMODE(os.stat(events).st_mode), 0o600)
        r = run_lure(["--binary", str(self.fake_bin), "--netsim", missing,
                      "--firmware", str(self.fw), "--pcap", str(self.cap), "--captive-portal"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("netsim script not found", r.stderr)
        r = run_lure(["--binary", str(self.fake_bin), "--firmware", missing, "--pcap", str(self.cap)])
        self.assertEqual(r.returncode, 2)
        self.assertIn("firmware file not found", r.stderr)
        # Symlink event log is refused before anything runs.
        victim = self.dir / "victim.txt"
        victim.write_text("keep")
        link = self.dir / "link.jsonl"
        link.symlink_to(victim)
        t2u_log = self.dir / "t2u.log"
        r = run_lure(["--binary", str(self.fake_bin), "--firmware", str(self.fw),
                      "--bssid", AP_BSSID, "--channel", "6", "--lure-only", "--log", str(link)],
                     env=self._env(FAKE_T2U_LOG=t2u_log))
        self.assertEqual(r.returncode, 2)
        self.assertIn("symlink", r.stderr)
        self.assertEqual(victim.read_text(), "keep")
        self.assertFalse(t2u_log.exists())

    def test_ap_exit_code_propagates_and_services_are_stopped(self):
        events = self.dir / "events.jsonl"
        env = self._env(FAKE_T2U_SLEEP="0.1", FAKE_T2U_LOG=self.dir / "t2u.log")
        r = run_lure(["--binary", str(self.fake_bin), "--netsim", str(self.fake_netsim),
                      "--firmware", str(self.fw), "--pcap", str(self.cap),
                      "--captive-portal", "--log", str(events)], env=env)
        self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        self.assertIn("portal: http://127.0.0.1:45678/captive", r.stdout)
        evs = self._events(events)
        self.assertEqual([e["child"] for e in evs if e["event"] == "exit"],
                         ["ap", "portal-http"])
        self.assertEqual([e["exit_code"] for e in evs if e["event"] == "exit"], [0, -signal.SIGTERM])


class LureOnlyDelayAndHardeningTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.fw = self.dir / "fw.bin"
        self.fw.write_bytes(b"firmware")

    def tearDown(self):
        self.td.cleanup()

    def test_lure_only_delay_unit_before_spawn_and_interrupt(self):
        argv = ["--binary", str(self.dir / "fake-t2u"), "--firmware", str(self.fw),
                "--bssid", AP_BSSID, "--channel", "6", "--lure-only", "--lure-delay-ms", "275"]
        args = lure_mod.build_parser().parse_args(argv)
        plans, info = lure_mod.prepare(args, None)
        self.assertEqual(info["lure_delay_ms"], 275)
        self.assertEqual(info["mode"], "lure-only")

        def run_with_sleep(sleep_result):
            sleeps, spawned = [], []
            runner = lure_mod.Runner(args, plans, info, types.SimpleNamespace(event=lambda *a, **k: None))
            runner.manager = types.SimpleNamespace(stop_signal=None, children=[])
            runner._sleep_interruptible = lambda sec: sleeps.append(sec) or sleep_result
            runner.manager.spawn = lambda plan: spawned.append(plan.name) or types.SimpleNamespace(proc=None)
            runner._stop_from_signal = lambda: 143
            runner._wait_single = lambda child: 0
            return runner._execute(), sleeps, spawned

        rc, sleeps, spawned = run_with_sleep(True)
        self.assertEqual(rc, 0)
        self.assertEqual(sleeps, [0.275])
        self.assertEqual(spawned, ["lure"])  # spawned only after delay finished

        # Interrupted delay never spawns the lure.
        rc2, sleeps2, spawned2 = run_with_sleep(False)
        self.assertEqual(rc2, 143)
        self.assertEqual(sleeps2, [0.275])
        self.assertEqual(spawned2, [])

    def test_lure_only_wall_clock_delay(self):
        env = self._env(FAKE_DEAUTH_RC="0")
        t0 = time.monotonic()
        r = run_lure(["--binary", str(self.fake_script()), "--firmware", str(self.fw),
                      "--bssid", AP_BSSID, "--channel", "6", "--lure-only",
                      "--lure-delay-ms", "250"], env=env)
        elapsed = time.monotonic() - t0
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertGreaterEqual(elapsed, 0.23, f"lure-only ignored --lure-delay-ms (elapsed={elapsed:.3f}s)")

    def fake_script(self):
        path = self.dir / "fake-t2u"
        path.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        path.chmod(0o755)
        return path

    def _env(self, **extra):
        env = os.environ.copy()
        env.update({k: str(v) for k, v in extra.items()})
        return env

    def test_eventlog_and_wait_ready_fifo_and_symlink_hardening(self):
        # EventLog refuses FIFO without hanging (O_NONBLOCK before fstat).
        fifo = self.dir / "events.fifo"
        os.mkfifo(str(fifo))
        r = run_lure(["--binary", str(self.fake_script()), "--firmware", str(self.fw),
                      "--bssid", AP_BSSID, "--channel", "6", "--lure-only", "--log", str(fifo)],
                     timeout=5)
        self.assertEqual(r.returncode, 2, (r.returncode, r.stderr))

        # _open_regular_input refuses symlinks and FIFOs (raises OSError, never blocks).
        target = self.dir / "ready.json"
        target.write_text('{"port": 1234}')
        link = self.dir / "ready-link.json"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            lure_mod._open_regular_input(str(link))
        r_in = subprocess.run(
            [sys.executable, "-c",
             "import importlib.util, sys\n"
             "s = importlib.util.spec_from_file_location('l', sys.argv[1])\n"
             "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
             "try:\n    m._open_regular_input(sys.argv[2]).close(); sys.exit(1)\n"
             "except OSError:\n    sys.exit(0)\n",
             str(LURE), str(fifo)],
            capture_output=True, timeout=5)
        self.assertEqual(r_in.returncode, 0, r_in.stderr)

    def test_arg_injection_portal_url_and_stale_ready_file(self):
        fw = ["--firmware", str(self.fw)]
        # Leading '-' rejected on SSID, firmware, pcap, clone-pcap, and portal flags.
        bad_cases = [
            ["--dry-run", "--firmware", "-bad", "--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "--open", "--channel", "6"],
            ["--dry-run"] + fw + ["--pcap", "-bad.pcap"],
            ["--dry-run"] + fw + ["--clone-pcap", "-bad.pcap"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6",
                                  "--captive-portal", "--portal-url", "javascript:alert(1)"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6",
                                  "--captive-portal", "--portal-url", "ftp://evil.example/p"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6",
                                  "--captive-portal", "--portal-url", "http://evil.example\r\nX-A: 1"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6",
                                  "--captive-portal", "--portal-url", "-bad"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6",
                                  "--captive-portal", "--portal-ready-file", "-bad"],
            ["--dry-run"] + fw + ["--bssid", AP_BSSID, "--ssid", "Net", "--channel", "6",
                                  "--captive-portal", "--dns", "--dns-records", "-bad=1.2.3.4"],
        ]
        for args in bad_cases:
            r = run_lure(args)
            self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))

        with self.assertRaises(lure_mod.LureError):
            lure_mod.render_portal_url({"scheme": "http", "host": "127.0.0.1", "port": 8080},
                                       "javascript:alert(1)")
        with self.assertRaises(lure_mod.LureError):
            lure_mod.render_portal_url({"scheme": "http", "host": "127.0.0.1", "port": 8080},
                                       "http://example.com/\r\nBad: 1")
        with self.assertRaises(lure_mod.LureError):
            lure_mod.render_portal_url({"scheme": "ftp", "host": "127.0.0.1", "port": 8080}, "/ok")

        # Stale ready file is unlinked before spawning portal-http; symlink ready file is refused.
        stale = self.dir / "stale-ready.json"
        stale.write_text('{"port": 11111}')
        lure_mod._clear_ready_file(str(stale))
        self.assertFalse(stale.exists())
        victim = self.dir / "keep.json"
        victim.write_text('{"port": 22222}')
        link = self.dir / "link-ready.json"
        link.symlink_to(victim)
        with self.assertRaises(lure_mod.LureError):
            lure_mod._clear_ready_file(str(link))
        self.assertTrue(link.is_symlink())
        self.assertEqual(victim.read_text(), '{"port": 22222}')


if __name__ == "__main__":
    unittest.main(verbosity=2)