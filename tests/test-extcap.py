#!/usr/bin/env python3
"""Offline tests for the Wireshark extcap plugin (scripts/t2u-extcap.py)."""

import importlib.util
import os
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXTCAP = ROOT / "scripts" / "t2u-extcap.py"
PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
DRIVER = ROOT / "build" / "t2u"
FIRMWARE = ROOT / "references" / "rtw88" / "firmware" / "rtw8821a_fw.bin"


class ExtcapTest(unittest.TestCase):
    def run_extcap(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        return subprocess.run(
            [sys.executable, str(EXTCAP), *args],
            capture_output=True,
            text=True,
            env=run_env,
            timeout=10,
        )

    def test_interfaces_dlts_config(self) -> None:
        r = self.run_extcap("--extcap-interfaces")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("extcap {version=1.0}", r.stdout)
        self.assertIn("interface {value=t2u0}", r.stdout)

        r = self.run_extcap("--extcap-dlts", "--extcap-interface", "t2u0")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("dlt {number=127}{name=IEEE802_11_RADIO}", r.stdout)

        r = self.run_extcap("--extcap-config", "--extcap-interface", "t2u0")
        self.assertEqual(r.returncode, 0, r.stderr)
        for flag in ("--channel", "--width", "--hop", "--bpf", "--firmware", "--seconds", "--mac"):
            self.assertIn(f"call={flag}", r.stdout)

    def test_rejects_bad_arguments(self) -> None:
        base = ("--capture", "--extcap-interface", "t2u0", "--fifo", "/nonexistent")
        for args in (
            ("--extcap-dlts", "--extcap-interface", "bad0"),
            ("--extcap-config", "--extcap-interface", "bad0"),
            ("--extcap-dlts",),
            ("--extcap-config",),
            ("--capture", "--extcap-interface", "t2u0"),
            (*base, "--width", "160"),
            (*base, "--width", "40x"),
            (*base, "--width", "80", "--channel", "1"),
            (*base, "--width", "40+", "--channel", "10"),
            (*base, "--width", "40-", "--channel", "4"),
            (*base, "--width", "80", "--channel", "2g"),
            (*base, "--width", "40", "--channel", "14"),
            (*base, "--channel", ""),
            (*base, "--channel", "0"),
            (*base, "--channel", "166"),
            (*base, "--channel", "6,abc"),
            (*base, "--channel", "36,"),
            (*base, "--channel", ",36"),
            (*base, "--channel", "1,,6"),
            (*base, "--channel", "1, 6"),
            (*base, "--channel", "-1"),
            (*base, "--channel", "36x"),
            (*base, "--channel", "a" * 200),
            (*base, "--channel", "1,6,11", "--width", "40+"),
            (*base, "--hop", "5"),
            (*base, "--hop", "3600001"),
            (*base, "--seconds", "-1"),
            (*base, "--seconds", "86401"),
            (*base, "--bpf", "x\ny"),
            (*base, "--bpf=--json"),
            (*base, "--bpf=-x"),
            (*base, "--bpf", "a" * 2000),
            (*base, "--extcap-capture-filter", "wlan\ntype mgt"),
            (*base, "--extcap-capture-filter=--passphrase-fd 3"),
            (*base, "--mac", "zz:zz:zz:zz:zz:zz"),
            (*base, "--mac", "01:00:00:00:00:01"),
            (*base, "--mac", "00:00:00:00:00:00"),
            (*base, "--mac", "random!"),
            (*base, "--fifo", "/etc/hosts"),
        ):
            with self.subTest(args=args):
                r = self.run_extcap(*args)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(r.stdout, "")

    def _mock_driver(self, path: Path, body: str) -> None:
        path.write_text("#!/usr/bin/env python3\n" + body)
        path.chmod(0o755)

    def _capture_argv(
        self, td_path: Path, extra_args: tuple[str, ...], env_extra: dict[str, str] | None = None,
        pcap: bytes = PCAP_HEADER, exit_code: int = 0, stderr_line: str = "mock monitor stderr ok",
    ) -> tuple[subprocess.CompletedProcess[str], bytes, list[str]]:
        fifo = td_path / "capture.fifo"
        if not fifo.exists():
            os.mkfifo(fifo, 0o600)
        argv_log = td_path / "argv.txt"
        mock_bin = td_path / "mock-t2u"
        self._mock_driver(
            mock_bin,
            "import os, stat, sys\n"
            "st_out = os.fstat(1)\n"
            "st_err = os.fstat(2)\n"
            "assert stat.S_ISFIFO(st_out.st_mode), 'stdout must be FIFO'\n"
            "assert (st_out.st_dev, st_out.st_ino) != (st_err.st_dev, st_err.st_ino)\n"
            f"open({str(argv_log)!r}, 'w').write('\\n'.join(sys.argv[1:]))\n"
            f"os.write(1, bytes.fromhex({pcap.hex()!r}))\n"
            f"print({stderr_line!r}, file=sys.stderr)\n"
            f"raise SystemExit({exit_code})\n",
        )
        received = bytearray()

        def reader() -> None:
            with open(fifo, "rb") as f:
                received.extend(f.read())

        t = threading.Thread(target=reader)
        t.start()
        env = {"T2U_BIN": str(mock_bin)}
        if env_extra:
            env.update(env_extra)
        r = self.run_extcap(
            "--capture", "--extcap-interface", "t2u0", "--fifo", str(fifo), *extra_args, env=env,
        )
        t.join(timeout=5)
        logged = argv_log.read_text().splitlines() if argv_log.exists() else []
        return r, bytes(received), logged

    def test_fifo_capture_streams_pcap_and_forwards_argv(self) -> None:
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-test-") as td:
            r, received, logged = self._capture_argv(
                Path(td),
                ("--channel", "1,6,11", "--width", "20", "--hop", "200",
                 "--bpf", "wlan type mgt", "--seconds", "5", "--mac", "random"),
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "")
            self.assertIn("mock monitor stderr ok", r.stderr)
            self.assertEqual(len(received), 24)
            magic, v_maj, v_min, _tz, _sf, snap, dlt = struct.unpack("<IHHiIII", received)
            self.assertEqual((magic, v_maj, v_min, snap, dlt), (0xA1B2C3D4, 2, 4, 65535, 127))
            self.assertEqual(
                logged,
                [
                    "--mac", "random",
                    "monitor",
                    str(ROOT / "references" / "rtw88" / "firmware" / "rtw8821a_fw.bin"),
                    "1,6,11", "5", "-", "wlan type mgt", "20",
                    "--hop", "200",
                ],
            )

    def test_capture_argv_defaults_and_widths(self) -> None:
        cases = [
            # (extra args, expected monitor positional args after firmware, expected trailing)
            ((), ["36", "0", "-", "", "20"], []),
            (("--log-level", "noisy", "--log-file", "/tmp/extcap.log"), ["36", "0", "-", "", "20"], []),
            (("--channel", "1,5,9", "--width", "40+"), ["1,5,9", "0", "-", "", "40+"], []),
            (("--channel", "5,13", "--width", "40-"), ["5,13", "0", "-", "", "40-"], []),
            (("--channel", "2g", "--width", "40"), ["2g", "0", "-", "", "40"], []),
            (("--channel", "5g", "--width", "40+"), ["5g", "0", "-", "", "40+"], []),
            (("--channel", "36,44", "--width", "80", "--hop", "10"),
             ["36,44", "0", "-", "", "80"], ["--hop", "10"]),
            (("--channel", "all", "--width", "80", "--seconds", "86400"),
             ["all", "86400", "-", "", "80"], []),
            (("--channel", "36", "--width", "80", "--hop", "3600000"),
             ["36", "0", "-", "", "80"], ["--hop", "3600000"]),
            (("--channel", "6", "--mac", "02:AA:bb:cc:dd:ee"),
             ["6", "0", "-", "", "20"], []),
        ]
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-test-") as td:
            td_path = Path(td)
            for extra, monitor_args, trailing in cases:
                with self.subTest(extra=extra):
                    r, received, logged = self._capture_argv(td_path, extra)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(received, PCAP_HEADER)
                    firmware = str(ROOT / "references" / "rtw88" / "firmware" / "rtw8821a_fw.bin")
                    expected = ["monitor", firmware, *monitor_args, *trailing]
                    if "--mac" in extra:
                        expected = ["--mac", "02:AA:bb:cc:dd:ee", *expected]
                    self.assertEqual(logged, expected)

    def test_capture_filter_precedence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-test-") as td:
            td_path = Path(td)
            for extra, expected_filter in (
                (("--bpf", "wlan type mgt"), "wlan type mgt"),
                (("--bpf", "wlan type mgt", "--extcap-capture-filter", "wlan type data"), "wlan type data"),
                (("--bpf", "wlan type mgt", "--extcap-capture-filter", ""), "wlan type mgt"),
                (("--bpf", "none"), ""),
                (("--bpf", "wlan type mgt", "--extcap-capture-filter", "none"), ""),
                (("--extcap-capture-filter", "wlan addr1 02:00:00:00:00:01"), "wlan addr1 02:00:00:00:00:01"),
            ):
                with self.subTest(extra=extra):
                    r, received, logged = self._capture_argv(td_path, extra)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(received, PCAP_HEADER)
                    self.assertEqual(logged[5], expected_filter)

    def test_exit_code_and_only_pcap_bytes_reach_fifo(self) -> None:
        record = struct.pack("<IIII", 1, 0, 8, 8) + b"\x00\x00\x08\x00\x00\x00\x00\x00"
        payload = PCAP_HEADER + record
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-test-") as td:
            r, received, logged = self._capture_argv(
                Path(td), ("--channel", "36"), pcap=payload, exit_code=7,
                stderr_line="capture failed: mock reason",
            )
            self.assertEqual(r.returncode, 7)
            self.assertEqual(r.stdout, "")
            self.assertIn("capture failed: mock reason", r.stderr)
            self.assertEqual(received, payload)
            self.assertEqual(logged[0], "monitor")

    def test_missing_or_nonexec_driver(self) -> None:
        base = ("--capture", "--extcap-interface", "t2u0", "--fifo", "/nonexistent")
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-test-") as td:
            plain = Path(td) / "plain"
            plain.write_text("not executable\n")
            plain.chmod(0o644)
            for driver in (str(Path(td) / "missing"), str(plain), td):
                with self.subTest(driver=driver):
                    r = self.run_extcap(*base, env={"T2U_BIN": driver})
                    self.assertEqual(r.returncode, 1, r.stderr)
                    self.assertEqual(r.stdout, "")

    def test_channel_width_matrix_matches_driver_parser(self) -> None:
        if not DRIVER.is_file():
            self.skipTest("build/t2u not built")
        spec = importlib.util.spec_from_file_location("t2u_extcap", EXTCAP)
        extcap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(extcap)
        matrix = [
            ("1,6,11", "20"), ("1,5,9", "40+"), ("5,13", "40-"), ("10", "40+"),
            ("4", "40-"), ("2g", "40"), ("5g", "40+"), ("36,44", "80"), ("all", "80"),
            ("14", "40"), ("2g", "80"), ("165", "40"), ("165", "20"), ("36", "40+"),
            ("40", "40+"), ("36", "40-"), ("40", "40-"), ("52", "80"),
        ]
        # Invalid BPF stops valid monitor invocations at capture setup (exit 1)
        # before USB; rejected channel/width combinations exit 2 during parsing.
        for channel, width in matrix:
            with self.subTest(channel=channel, width=width):
                expected_ok = True
                try:
                    extcap.validate_channel_spec(channel, width)
                except ValueError:
                    expected_ok = False
                r = subprocess.run(
                    [str(DRIVER), "monitor", str(FIRMWARE), channel, "0", "/dev/null",
                     "not a valid bpf", width],
                    capture_output=True, timeout=5,
                )
                self.assertEqual(r.returncode, 1 if expected_ok else 2, r.stderr)
                self.assertNotIn(b"interface_claimed", r.stdout)

    def test_signal_is_forwarded_to_driver(self) -> None:
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-test-") as td:
            td_path = Path(td)
            fifo = td_path / "capture.fifo"
            os.mkfifo(fifo, 0o600)
            started = td_path / "started"
            caught = td_path / "signal"
            mock_bin = td_path / "mock-t2u"
            self._mock_driver(
                mock_bin,
                "import os, signal, sys, time\n"
                "def handler(signum, frame):\n"
                f"    open({str(caught)!r}, 'w').write(str(signum))\n"
                "    raise SystemExit(0)\n"
                "signal.signal(signal.SIGTERM, handler)\n"
                "signal.signal(signal.SIGINT, handler)\n"
                "signal.signal(signal.SIGHUP, handler)\n"
                f"open({str(started)!r}, 'w').write('started')\n"
                "while True: time.sleep(0.05)\n",
            )
            env = os.environ.copy()
            env["T2U_BIN"] = str(mock_bin)

            def reader() -> None:
                with open(fifo, "rb") as f:
                    f.read()

            t = threading.Thread(target=reader)
            t.start()
            proc = subprocess.Popen(
                [sys.executable, str(EXTCAP), "--capture", "--extcap-interface", "t2u0",
                 "--fifo", str(fifo), "--channel", "36"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            try:
                deadline = time.monotonic() + 5
                while not started.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(started.exists(), "mock driver did not start")
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                t.join(timeout=5)
            out, err = proc.communicate()
            self.assertEqual(proc.returncode, 0, err.decode())
            self.assertEqual(out, b"")
            self.assertEqual(caught.read_text(), str(int(signal.SIGTERM)))

    def test_sibling_driver_and_firmware_and_symlink_fifo_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-res-") as td:
            res_dir = Path(td)
            copy_script = res_dir / "t2u-extcap.py"
            copy_script.write_text(EXTCAP.read_text())
            sib_driver = res_dir / "t2u"
            sib_fw = res_dir / "rtw8821a_fw.bin"
            sib_driver.write_text("#!/bin/sh\n")
            sib_driver.chmod(0o755)
            sib_fw.write_bytes(b"\x00")
            spec = importlib.util.spec_from_file_location("t2u_extcap_sib", copy_script)
            sib_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(sib_mod)
            self.assertEqual(sib_mod.DEFAULT_DRIVER, sib_driver.resolve())
            self.assertEqual(sib_mod.DEFAULT_FIRMWARE, sib_fw.resolve())

            real_fifo = res_dir / "real.fifo"
            os.mkfifo(real_fifo, 0o600)
            sym_fifo = res_dir / "sym.fifo"
            sym_fifo.symlink_to(real_fifo)
            r = self.run_extcap(
                "--capture", "--extcap-interface", "t2u0", "--fifo", str(sym_fifo),
                env={"T2U_BIN": str(sib_driver)},
            )
            self.assertEqual(r.returncode, 2)
            self.assertIn("cannot open fifo", r.stderr)


if __name__ == "__main__":
    unittest.main()
