#!/usr/bin/env python3
"""Offline tests for scripts/t2u-lab.py and the pcap-analyze inventory export."""

import json
import os
from pathlib import Path
import shlex
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "scripts" / "t2u-lab.py"
PCAP_TOOL = ROOT / "scripts" / "t2u-pcap-analyze.py"

SCRIPT_EXPECTATIONS = {
    "eapol": "t2u-eapol-tool.py",
    "wps": "t2u-wps-toolkit.py",
    "krack": "t2u-krack-test.py",
    "sae": "t2u-sae-audit.py",
    "pmf": "t2u-pmf-probe.py",
    "frag": "t2u-frag-audit.py",
    "fuzz": "t2u-fuzzer.py",
    "lure": "t2u-lure.py",
    "passpoint": "t2u-passpoint.py",
    "netsim": "t2u-netsim.py",
    "audit": "t2u-conformance-audit.py",
    "pcap": "t2u-pcap-analyze.py",
    "wardrive": "t2u-gps-wardrive.py",
}
BINARY_COMMANDS = ("inject", "monitor", "ap-local", "deauth", "teardown", "nav", "beacon-gen",
                   "auth-stress", "btm-steer", "eapol-logoff", "karma", "lookalike-ap")
BINARY_ALIASES = {"teardown": "deauth", "nav": "nav-test"}
ALL_COMMANDS = ("inject", "monitor", "deauth", "teardown", "nav", "beacon-gen", "auth-stress",
                "btm-steer", "eapol-logoff", "karma", "lookalike-ap", "ap-local", "eapol", "wps",
                "krack", "sae", "pmf", "frag", "fuzz", "lure", "passpoint", "netsim", "audit", "pcap", "wardrive")


def run_lab(args, stdin_data=None, timeout=20):
    return subprocess.run([sys.executable, str(LAB)] + list(args), input=stdin_data,
                          capture_output=True, text=True, timeout=timeout)


def write_exec(path, text):
    path.write_text(text)
    path.chmod(0o755)
    return path


class DryRunTests(unittest.TestCase):
    def test_binary_commands_dry_run(self):
        for cmd in BINARY_COMMANDS:
            r = run_lab(["--dry-run", "--binary", "/x/t2u", cmd, "IFACE", "arg with space", "--flag"])
            self.assertEqual(r.returncode, 0, r.stderr)
            argv = shlex.split(r.stdout)
            self.assertEqual(argv, ["/x/t2u", BINARY_ALIASES.get(cmd, cmd), "IFACE", "arg with space", "--flag"])

    def test_script_commands_dry_run(self):
        for cmd, script in SCRIPT_EXPECTATIONS.items():
            r = run_lab(["--dry-run", "--scripts-dir", "/y", cmd, "a", "--flag", "b"])
            self.assertEqual(r.returncode, 0, (cmd, r.stderr))
            argv = shlex.split(r.stdout)
            self.assertEqual(argv, [sys.executable, "/y/" + script, "a", "--flag", "b"], cmd)

    def test_netsim_subcommand_passthrough(self):
        r = run_lab(["--dry-run", "netsim", "http", "--port", "0", "--captive-portal"])
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = shlex.split(r.stdout)
        self.assertEqual(argv[0], sys.executable)
        self.assertEqual(argv[1], str(ROOT / "scripts" / "t2u-netsim.py"))
        self.assertEqual(argv[2:], ["http", "--port", "0", "--captive-portal"])

    def test_json_dry_run(self):
        r = run_lab(["--json", "--dry-run", "--binary", "/x/t2u", "ap-local", "IFACE", "SSID", "36", "0", "--open"])
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj, {"argv": ["/x/t2u", "ap-local", "IFACE", "SSID", "36", "0", "--open"],
                               "dry_run": True})

    def test_dry_run_does_not_require_existing_tools(self):
        r = run_lab(["--dry-run", "--binary", "/nonexistent/t2u", "--scripts-dir", "/nonexistent",
                     "eapol", "--iface", "en0"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(shlex.split(r.stdout)[1], "/nonexistent/t2u-eapol-tool.py")

    def test_equals_global_forms(self):
        r = run_lab(["--dry-run", "--binary=/x/t2u", "--scripts-dir=/y", "inject", "A", "B"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(shlex.split(r.stdout), ["/x/t2u", "inject", "A", "B"])
        r = run_lab(["--dry-run", "--scripts-dir=/y", "deauth", "A"])
        self.assertEqual(shlex.split(r.stdout), ["./build/t2u", "deauth", "A"])
        r = run_lab(["--dry-run", "--scripts-dir=/y", "nav", "A"])
        self.assertEqual(shlex.split(r.stdout), ["./build/t2u", "nav-test", "A"])

    def test_default_binary(self):
        r = run_lab(["--dry-run", "monitor", "IFACE", "36", "1", "out.pcap"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(shlex.split(r.stdout), ["./build/t2u", "monitor", "IFACE", "36", "1", "out.pcap"])


class HelpTests(unittest.TestCase):
    def test_help_lists_all_commands(self):
        for args in (["help"], ["--help"], ["-h"]):
            r = run_lab(args)
            self.assertEqual(r.returncode, 0, r.stderr)
            for cmd in ALL_COMMANDS:
                self.assertIn(cmd, r.stdout)
            self.assertIn("--dry-run", r.stdout)
            self.assertIn("--binary", r.stdout)
            self.assertIn("--scripts-dir", r.stdout)
            self.assertIn("--log", r.stdout)

    def test_help_command(self):
        r = run_lab(["help", "deauth"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("./build/t2u deauth", r.stdout)
        self.assertIn("deauth", r.stdout)
        r = run_lab(["help", "teardown"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("alias of 'deauth'", r.stdout)
        r = run_lab(["help", "inject"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("./build/t2u inject", r.stdout)
        r = run_lab(["--binary", "/x/t2u", "help", "monitor"])
        self.assertIn("/x/t2u monitor", r.stdout)
        r = run_lab(["help", "netsim"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("http | dns | leases | dhcp", r.stdout)
        self.assertIn("present", r.stdout)  # t2u-netsim.py exists in this worktree

    def test_help_unknown_and_no_args(self):
        r = run_lab(["help", "nope"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown subcommand", r.stderr)
        r = run_lab(["nope"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown subcommand", r.stderr)
        r = run_lab([])
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage:", r.stderr)
        r = run_lab(["--bogus", "help"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown global option", r.stderr)
        r = run_lab(["--binary"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("requires a value", r.stderr)


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.bin = write_exec(self.dir / "fake-t2u",
                              '#!/bin/sh\nprintf "fake-args:"; for a in "$@"; do printf " [%s]" "$a"; done; '
                              'printf "\\n"\nexit 3\n')
        self.scripts = self.dir / "scripts"
        self.scripts.mkdir()
        write_exec(self.scripts / "t2u-eapol-tool.py",
                   '#!/usr/bin/env python3\nimport sys\nprint("eapol-script", sys.argv[1:])\n')

    def tearDown(self):
        self.td.cleanup()

    def test_missing_script_errors_clearly(self):
        empty = self.dir / "empty"
        empty.mkdir()
        r = run_lab(["--scripts-dir", str(empty), "eapol", "x"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("tool script not found", r.stderr)
        self.assertIn("t2u-eapol-tool.py", r.stderr)
        self.assertIn("eapol", r.stderr)

    def test_missing_binary_errors_clearly(self):
        r = run_lab(["--binary", str(self.dir / "no-such-binary"), "inject", "A", "B"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("binary not found or not executable", r.stderr)

    def test_real_binary_execution_propagates_exit_code(self):
        r = run_lab(["--binary", str(self.bin), "monitor", "IFACE", "36", "1", "out.pcap"])
        self.assertEqual(r.returncode, 3)
        self.assertEqual(r.stdout.strip(), "fake-args: [monitor] [IFACE] [36] [1] [out.pcap]")

    def test_real_script_execution(self):
        r = run_lab(["--scripts-dir", str(self.scripts), "eapol", "--iface", "en0", "--count", "3"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "eapol-script ['--iface', 'en0', '--count', '3']")
        r = run_lab(["--binary", str(self.bin), "deauth", "--iface", "en0", "--count", "3"])
        self.assertEqual(r.returncode, 3)
        self.assertEqual(r.stdout.strip(), "fake-args: [deauth] [--iface] [en0] [--count] [3]")

    def test_json_real_run_keeps_stdout_machine_readable(self):
        r = run_lab(["--json", "--binary", str(self.bin), "inject", "A", "B"])
        self.assertEqual(r.returncode, 3)
        obj = json.loads(r.stdout)
        self.assertEqual(obj, {"argv": [str(self.bin), "inject", "A", "B"], "dry_run": False, "exit_code": 3})
        self.assertIn("fake-args: [inject] [A] [B]", r.stderr)

    def test_netsim_leases_integration(self):
        ndjson = json.dumps({"type": "ap_lease", "event": "ack", "aid": 1,
                             "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.50.10",
                             "dns": None, "lease_sec": 600}) + "\n"
        r = run_lab(["netsim", "leases", "--json"], stdin_data=ndjson)
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["active"], 1)
        self.assertEqual(obj["leases"][0]["ip"], "192.168.50.10")


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.bin = write_exec(
            self.dir / "fake-t2u",
            '#!/bin/sh\nprintf "ran $* env=%s/%s\\n" "$T2U_LAB_CHANNEL" "$T2U_LAB_INTERFACE"\n')
        self.scripts = self.dir / "scripts"
        self.scripts.mkdir()
        write_exec(self.scripts / "t2u-eapol-tool.py",
                   '#!/usr/bin/env python3\nimport sys\nprint("eapol-script", sys.argv[1:])\n')

    def tearDown(self):
        self.td.cleanup()

    def test_repl_dry_run_echoes_argv_and_handles_all_commands(self):
        script = "\n".join([
            "help",
            f"set binary {self.bin}",
            "set channel 6",
            "set interface en0",
            "set",
            "run monitor IFACE 6 1 out.pcap",
            "run deauth --iface en0",
            "run nope",
            "run console",
            "set channel 999",
            "set bogus 1",
            "bogus",
            "quit",
            "run monitor AFTER QUIT",
        ]) + "\n"
        r = run_lab(["--dry-run", "--scripts-dir", str(self.scripts), "console"], stdin_data=script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"+ {self.bin} monitor IFACE 6 1 out.pcap", r.stdout)
        self.assertIn(f"+ {self.bin} deauth --iface en0", r.stdout)
        self.assertIn("binary = " + str(self.bin), r.stdout)
        self.assertIn("channel = 6", r.stdout)
        self.assertIn("interface = en0", r.stdout)
        self.assertIn("error: unknown subcommand 'nope'", r.stdout)
        self.assertIn("'console' cannot be run from the console", r.stdout)
        self.assertIn("error: channel must be 1..196", r.stdout)
        self.assertIn("usage: set binary PATH", r.stdout)
        self.assertIn("error: unknown console command 'bogus'", r.stdout)
        self.assertNotIn("AFTER QUIT", r.stdout)
        self.assertIn("inject", r.stdout)  # help listing
        # dry-run never executes
        self.assertNotIn("ran monitor", r.stdout)

    def test_repl_real_execution_sets_binary_and_env(self):
        script = (f"set binary {self.bin}\nset channel 11\nset interface en0\n"
                  "run monitor a b\nrun eapol x\nquit\n")
        r = run_lab(["--scripts-dir", str(self.scripts), "console"], stdin_data=script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"+ {self.bin} monitor a b", r.stdout)
        self.assertIn("ran monitor a b env=11/en0", r.stdout)
        self.assertIn(f"+ {sys.executable} {self.scripts / 't2u-eapol-tool.py'} x", r.stdout)
        self.assertIn("eapol-script ['x']", r.stdout)

    def test_repl_missing_tool_continues_then_quits(self):
        empty = self.dir / "empty"
        empty.mkdir()
        script = "run eapol\nrun monitor a\nquit\n"
        r = run_lab(["--binary", str(self.bin), "--scripts-dir", str(empty), "console"], stdin_data=script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("tool script not found", r.stderr)
        self.assertIn("[exit 2]", r.stderr)
        self.assertIn("ran monitor a", r.stdout)  # console kept going after the failure

    def test_repl_eof_exits_cleanly(self):
        r = run_lab(["--dry-run", "console"], stdin_data="help\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("usage: t2u-lab.py", r.stdout)
        r = run_lab(["--dry-run", "console"], stdin_data="")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_repl_help_for_command(self):
        r = run_lab(["--dry-run", "console"], stdin_data="help deauth\nhelp nope\nquit\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("./build/t2u deauth", r.stdout)
        self.assertIn("unknown subcommand 'nope'", r.stderr)

    def test_repl_set_validation(self):
        r = run_lab(["--dry-run", "console"],
                    stdin_data="set binary\nset channel abc\nset interface\nset\nquit\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.count("usage: set binary PATH"), 2)
        self.assertIn("error: channel must be 1..196", r.stdout)
        self.assertIn("binary = ./build/t2u", r.stdout)
        self.assertIn("channel = (unset)", r.stdout)
        self.assertIn("interface = (unset)", r.stdout)

    def test_repl_json_dry_run_keeps_stdout_json(self):
        r = run_lab(["--json", "--dry-run", "console"], stdin_data="run inject A B\nquit\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["argv"], ["./build/t2u", "inject", "A", "B"])
        self.assertIn("+ ./build/t2u inject A B", r.stderr)


class SessionLogTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.bin = write_exec(
            self.dir / "fake-t2u",
            '#!/bin/sh\nprintf "ran $*\\n"\nexit 3\n')
        self.scripts = self.dir / "scripts"
        self.scripts.mkdir()
        write_exec(self.scripts / "t2u-eapol-tool.py",
                   '#!/usr/bin/env python3\nimport sys\nprint("eapol-script", sys.argv[1:])\n')

    def tearDown(self):
        self.td.cleanup()

    def _lines(self, path):
        return [json.loads(line) for line in Path(path).read_text().splitlines()]

    def test_direct_run_logs_dry_run_and_real_commands(self):
        log = self.dir / "session.jsonl"
        r = run_lab(["--dry-run", "--log", str(log), "--binary", "/x/t2u", "inject", "A", "B"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)
        lines = self._lines(log)
        self.assertEqual(len(lines), 1)
        rec = lines[0]
        self.assertEqual(set(rec), {"ts", "argv", "dry_run", "exit_code", "duration_ms"})
        self.assertEqual(rec["argv"], ["/x/t2u", "inject", "A", "B"])
        self.assertIs(rec["dry_run"], True)
        self.assertEqual(rec["exit_code"], 0)
        self.assertGreaterEqual(rec["duration_ms"], 0.0)
        self.assertIsInstance(rec["ts"], float)
        # A second (real) command appends and records the child exit code.
        r = run_lab(["--log", str(log), "--binary", str(self.bin), "monitor", "IFACE", "6", "1", "out.pcap"])
        self.assertEqual(r.returncode, 3)
        self.assertEqual(r.stdout.strip(), "ran monitor IFACE 6 1 out.pcap")
        lines = self._lines(log)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[1]["argv"], [str(self.bin), "monitor", "IFACE", "6", "1", "out.pcap"])
        self.assertIs(lines[1]["dry_run"], False)
        self.assertEqual(lines[1]["exit_code"], 3)
        # --log=PATH equals form and a script subcommand.
        r = run_lab(["--log=" + str(log), "--scripts-dir", str(self.scripts), "eapol", "x", "--flag"])
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self._lines(log)
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[2]["argv"], [sys.executable, str(self.scripts / "t2u-eapol-tool.py"), "x", "--flag"])
        self.assertEqual(lines[2]["exit_code"], 0)
        self.assertIs(lines[2]["dry_run"], False)
        # --json output stays machine readable and the command is still logged.
        r = run_lab(["--json", "--dry-run", "--log", str(log), "--binary", "/x/t2u", "deauth", "A"])
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj, {"argv": ["/x/t2u", "deauth", "A"], "dry_run": True})
        self.assertEqual(len(self._lines(log)), 4)
        self.assertIs(self._lines(log)[3]["dry_run"], True)

    def test_missing_tool_and_binary_logged_with_exit_code_2(self):
        log = self.dir / "errors.jsonl"
        empty = self.dir / "empty"
        empty.mkdir()
        r = run_lab(["--log", str(log), "--scripts-dir", str(empty), "eapol", "x"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("tool script not found", r.stderr)
        r = run_lab(["--log", str(log), "--binary", str(self.dir / "missing-bin"), "inject", "A"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("binary not found or not executable", r.stderr)
        lines = self._lines(log)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["exit_code"], 2)
        self.assertIs(lines[0]["dry_run"], False)
        self.assertEqual(lines[0]["argv"][1], str(empty / "t2u-eapol-tool.py"))
        self.assertEqual(lines[1]["exit_code"], 2)
        self.assertEqual(lines[1]["argv"], [str(self.dir / "missing-bin"), "inject", "A"])

    def test_log_symlink_refusal_mode_tightening_and_dash(self):
        victim = self.dir / "victim.jsonl"
        victim.write_text("keep\n")
        link = self.dir / "link.jsonl"
        link.symlink_to(victim)
        r = run_lab(["--log", str(link), "--binary", str(self.bin), "monitor", "a"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("symlink", r.stderr)
        self.assertEqual(victim.read_text(), "keep\n")
        self.assertEqual(r.stdout, "")  # nothing ran
        # Existing 0644 log is tightened to 0600 and appended, not truncated.
        log = self.dir / "append.jsonl"
        log.write_text(json.dumps({"ts": 1.0, "argv": ["old"], "dry_run": True,
                                   "exit_code": 0, "duration_ms": 0.0}) + "\n")
        os.chmod(log, 0o644)
        r = run_lab(["--dry-run", "--log", str(log), "monitor", "a"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)
        lines = self._lines(log)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["argv"], ["old"])
        self.assertEqual(lines[1]["argv"], ["./build/t2u", "monitor", "a"])
        # '-' and empty paths are refused before anything runs.
        for bad in ("-", ""):
            r = run_lab([f"--log={bad}", "--binary", str(self.bin), "monitor", "a"])
            self.assertEqual(r.returncode, 2, (bad, r.stderr))
            self.assertEqual(r.stdout, "")
        # Unknown subcommand with --log does not create the log file.
        unused = self.dir / "unused.jsonl"
        r = run_lab(["--log", str(unused), "nope"])
        self.assertEqual(r.returncode, 2)
        self.assertFalse(unused.exists())

    def test_console_log_path_on_off_and_global(self):
        log = self.dir / "console.jsonl"
        script = "\n".join([
            "log",
            f"log {log}",
            "log",
            "run monitor a b",
            "log off",
            "run monitor c d",
            "log",
            "quit",
        ]) + "\n"
        r = run_lab(["--dry-run", "--binary", str(self.bin), "console"], stdin_data=script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("log = (off)", r.stdout)
        self.assertIn(f"logging to {log}", r.stdout)
        self.assertIn("logging off", r.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)
        lines = self._lines(log)
        self.assertEqual(len(lines), 1)  # only the run between `log PATH` and `log off`
        self.assertEqual(lines[0]["argv"], [str(self.bin), "monitor", "a", "b"])
        self.assertIs(lines[0]["dry_run"], True)
        self.assertEqual(lines[0]["exit_code"], 0)
        # Global --log starts logging immediately in the console; `log off` stops it.
        log2 = self.dir / "console2.jsonl"
        script = ("run monitor a b\nrun eapol x\nlog off\nrun monitor c d\nquit\n")
        r = run_lab(["--log", str(log2), "--binary", str(self.bin),
                     "--scripts-dir", str(self.scripts), "console"], stdin_data=script)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self._lines(log2)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["argv"], [str(self.bin), "monitor", "a", "b"])
        self.assertEqual(lines[0]["exit_code"], 3)
        self.assertIs(lines[0]["dry_run"], False)
        self.assertEqual(lines[1]["argv"][1], str(self.scripts / "t2u-eapol-tool.py"))
        self.assertEqual(lines[1]["exit_code"], 0)
        self.assertIn("ran monitor c d", r.stdout)  # ran after log off, just not logged

    def test_console_log_error_keeps_previous_state_and_logs_exit_2(self):
        victim = self.dir / "victim.jsonl"
        victim.write_text("keep\n")
        link = self.dir / "link.jsonl"
        link.symlink_to(victim)
        log = self.dir / "ok.jsonl"
        script = (f"log {link}\nrun monitor a\nlog {log}\nrun inject b\n"
                  "run nope\nlog off\nquit\n")
        r = run_lab(["--binary", str(self.bin), "--scripts-dir", str(self.scripts), "console"],
                    stdin_data=script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("symlink", r.stdout)
        self.assertEqual(victim.read_text(), "keep\n")
        lines = self._lines(log)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["argv"], [str(self.bin), "inject", "b"])
        # Missing tool inside a logged console run is recorded with exit code 2.
        empty = self.dir / "empty"
        empty.mkdir()
        log3 = self.dir / "missing.jsonl"
        script = "run eapol x\nquit\n"
        r = run_lab(["--log", str(log3), "--binary", str(self.bin),
                     "--scripts-dir", str(empty), "console"], stdin_data=script)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[exit 2]", r.stderr)
        lines = self._lines(log3)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["exit_code"], 2)
        self.assertIs(lines[0]["dry_run"], False)
        # Bad global --log for the console exits 2 before reading stdin.
        r = run_lab(["--log", str(link), "console"], stdin_data="help\n")
        self.assertEqual(r.returncode, 2)
        self.assertIn("symlink", r.stderr)

    def test_redaction_fifo_fd_equals_and_firmware_help(self):
        log = self.dir / "redact.jsonl"
        r = run_lab([
            "--json", "--dry-run", "--log", str(log), "--scripts-dir", str(self.scripts),
            "wps", "pixie", "--pin", "12345670", "--device-password=deadbeef",
            "--dh-private=cafebabe", "--passphrase=supersecret", "--passphrase-fd=5",
        ])
        self.assertEqual(r.returncode, 0, r.stderr)
        for secret in ("12345670", "deadbeef", "cafebabe", "supersecret"):
            self.assertNotIn(secret, r.stdout)
            self.assertNotIn(secret, log.read_text())
        obj = json.loads(r.stdout)
        self.assertIn("[redacted]", obj["argv"])
        self.assertIn("--device-password=[redacted]", obj["argv"])
        self.assertIn("--dh-private=[redacted]", obj["argv"])
        self.assertIn("--passphrase=[redacted]", obj["argv"])

        # Real --json run also redacts stdout.
        r_real = run_lab(["--json", "--binary", str(self.bin), "deauth", "--pin=99887766"])
        self.assertEqual(r_real.returncode, 3)
        self.assertNotIn("99887766", r_real.stdout)
        self.assertIn("--pin=[redacted]", json.loads(r_real.stdout)["argv"])

        # FIFO log path is rejected without hanging.
        fifo = self.dir / "lab.fifo"
        os.mkfifo(str(fifo))
        r_fifo = run_lab(["--dry-run", "--log", str(fifo), "monitor", "fw.bin"], timeout=5)
        self.assertEqual(r_fifo.returncode, 2, r_fifo.stderr)

        # inherited_fds parses --passphrase-fd=N syntax.
        import importlib.util
        s = importlib.util.spec_from_file_location("t2u_lab", LAB)
        lab_mod = importlib.util.module_from_spec(s)
        s.loader.exec_module(lab_mod)
        self.assertEqual(lab_mod.inherited_fds(["--passphrase-fd=5", "--ap-passphrase-fd", "6"]), (5, 6))
        self.assertFalse(hasattr(lab_mod, "tool_location"))

        # Help uses FIRMWARE instead of IFACE for binary commands.
        rh = run_lab(["help"])
        self.assertEqual(rh.returncode, 0)
        self.assertIn("t2u inject FIRMWARE", rh.stdout)
        self.assertIn("t2u monitor FIRMWARE", rh.stdout)
        self.assertNotIn("t2u inject IFACE", rh.stdout)


# ---------------------------------------------------------------------------
# pcap-analyze --devices-json

GLOBAL_LE_US = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)


def rec(body, ts, frac):
    return struct.pack("<IIII", ts, frac, len(body), len(body)) + body


def rt_probe_frame(sa, ssid, freq=2412, rssi=-50):
    frame = (b"\x40\x00\x00\x00" + b"\xff" * 6 + sa + b"\xff" * 6 + b"\x00\x00"
             + bytes([0, len(ssid)]) + ssid + b"\x01\x08\x82\x84\x8b\x96\x24\x30\x48\x6c")
    body = bytes([0x10, 0x00]) + struct.pack("<HH", freq, 0xA0) + struct.pack("<b", rssi)
    rt = bytearray(b"\x00\x00" + struct.pack("<H", 8 + len(body))
                   + struct.pack("<I", (1 << 1) | (1 << 3) | (1 << 5)))
    rt += body
    assert len(rt) == 15
    return bytes(rt) + frame + struct.pack("<I", zlib.crc32(frame) & 0xFFFFFFFF)


class DevicesJsonTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        apple = bytes.fromhex("3c22fb000001")
        local = bytes.fromhex("020000000001")
        unknown = bytes.fromhex("001122334455")
        self.pcap = self.dir / "probe.pcap"
        self.pcap.write_bytes(
            GLOBAL_LE_US
            + rec(rt_probe_frame(apple, b"HomeNet", rssi=-50), 1000, 500000)
            + rec(rt_probe_frame(apple, b"Cafe", freq=2437, rssi=-70), 1001, 250000)
            + rec(rt_probe_frame(local, b"ProbeX", rssi=-40), 1002, 0)
            + rec(rt_probe_frame(unknown, b"HomeNet", rssi=-60), 1003, 0))

    def tearDown(self):
        self.td.cleanup()

    def test_devices_json_export(self):
        out = self.dir / "devices.json"
        csv_out = self.dir / "devices.csv"
        r = subprocess.run([sys.executable, str(PCAP_TOOL), "--devices-json", str(out),
                            "--csv-devices", str(csv_out), "--json", str(self.pcap)],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        summary = json.loads(r.stdout)
        self.assertEqual(summary["client_count"], 3)
        by_mac_summary = {c["mac"]: c for c in summary["clients"]}
        self.assertEqual(by_mac_summary["3c:22:fb:00:00:01"]["vendor"], "Apple")
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o644)
        devices = json.loads(out.read_text())
        self.assertIsInstance(devices, list)
        self.assertEqual(len(devices), 3)
        by_mac = {d["mac"]: d for d in devices}
        apple = by_mac["3c:22:fb:00:00:01"]
        self.assertEqual(apple["vendor"], "Apple")
        self.assertEqual(apple["probes"], 2)
        self.assertEqual(apple["frames"], 2)
        self.assertEqual(apple["data_frames"], 0)
        self.assertEqual(apple["ssids"], ["Cafe", "HomeNet"])
        self.assertEqual(apple["ssid_count"], 2)
        self.assertEqual((apple["rssi_min"], apple["rssi_avg"], apple["rssi_max"]), (-70, -60.0, -50))
        self.assertEqual((apple["first_ts"], apple["last_ts"]), (1000.5, 1001.25))
        self.assertEqual(by_mac["02:00:00:00:00:01"]["vendor"], "Locally administered")
        self.assertIsNone(by_mac["00:11:22:33:44:55"]["vendor"])
        self.assertEqual(by_mac["00:11:22:33:44:55"]["ssids"], ["HomeNet"])
        self.assertTrue(csv_out.exists())

    def test_devices_json_stdin_and_self_test(self):
        out = self.dir / "stdin.json"
        r = subprocess.run([sys.executable, str(PCAP_TOOL), "--devices-json", str(out), "-"],
                           input=self.pcap.read_bytes(), capture_output=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(len(json.loads(out.read_text())), 3)
        r = subprocess.run([sys.executable, str(PCAP_TOOL), "--self-test"],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_devices_json_refuses_symlink(self):
        target = self.dir / "target.json"
        target.write_text("keep")
        link = self.dir / "link.json"
        link.symlink_to(target)
        r = subprocess.run([sys.executable, str(PCAP_TOOL), "--devices-json", str(link), str(self.pcap)],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot write devices JSON", r.stderr)
        self.assertEqual(target.read_text(), "keep")


if __name__ == "__main__":
    unittest.main(verbosity=2)
