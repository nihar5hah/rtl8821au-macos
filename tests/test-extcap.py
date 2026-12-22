#!/usr/bin/env python3
"""Offline tests for the Wireshark extcap plugin (scripts/t2u-extcap.py)."""

import os
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXTCAP = ROOT / "scripts" / "t2u-extcap.py"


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
            timeout=5,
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
        for args in (
            ("--extcap-dlts", "--extcap-interface", "bad0"),
            ("--extcap-config", "--extcap-interface", "bad0"),
            ("--capture", "--extcap-interface", "t2u0"),
            ("--capture", "--extcap-interface", "t2u0", "--fifo", "/nonexistent", "--width", "160"),
            ("--capture", "--extcap-interface", "t2u0", "--fifo", "/nonexistent", "--hop", "5"),
            ("--capture", "--extcap-interface", "t2u0", "--fifo", "/etc/hosts"),
        ):
            with self.subTest(args=args):
                r = self.run_extcap(*args)
                self.assertEqual(r.returncode, 2)

    def test_fifo_capture_streams_pcap_and_forwards_argv(self) -> None:
        with tempfile.TemporaryDirectory(prefix="t2u-extcap-test-") as td:
            td_path = Path(td)
            fifo = td_path / "capture.fifo"
            os.mkfifo(fifo, 0o600)
            argv_log = td_path / "argv.txt"
            mock_bin = td_path / "mock-t2u"
            # Mock t2u verifies stdout is a FIFO separate from stderr, logs argv,
            # writes a minimal valid 24-byte DLT_IEEE802_11_RADIO PCAP global header.
            mock_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import os, stat, struct, sys\n"
                "st_out = os.fstat(1)\n"
                "st_err = os.fstat(2)\n"
                "assert stat.S_ISFIFO(st_out.st_mode), 'stdout must be FIFO'\n"
                "assert (st_out.st_dev, st_out.st_ino) != (st_err.st_dev, st_err.st_ino)\n"
                f"open({str(argv_log)!r}, 'w').write('\\n'.join(sys.argv[1:]))\n"
                "os.write(1, struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))\n"
                "print('mock monitor stderr ok', file=sys.stderr)\n"
            )
            mock_bin.chmod(0o755)

            received = bytearray()

            def reader() -> None:
                with open(fifo, "rb") as f:
                    received.extend(f.read())

            t = threading.Thread(target=reader)
            t.start()
            r = self.run_extcap(
                "--capture",
                "--extcap-interface", "t2u0",
                "--fifo", str(fifo),
                "--channel", "1,6,11",
                "--width", "40+",
                "--hop", "200",
                "--bpf", "wlan type mgt",
                "--seconds", "5",
                "--mac", "random",
                env={"T2U_BIN": str(mock_bin)},
            )
            t.join(timeout=5)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("mock monitor stderr ok", r.stderr)
            self.assertEqual(len(received), 24)
            magic, v_maj, v_min, _tz, _sf, snap, dlt = struct.unpack("<IHHiIII", bytes(received))
            self.assertEqual((magic, v_maj, v_min, snap, dlt), (0xA1B2C3D4, 2, 4, 65535, 127))
            logged = argv_log.read_text().splitlines()
            self.assertEqual(
                logged,
                [
                    "--mac", "random",
                    "monitor",
                    str(ROOT / "references" / "rtw88" / "firmware" / "rtw8821a_fw.bin"),
                    "1,6,11", "5", "-", "wlan type mgt", "40+",
                    "--hop", "200",
                ],
            )


if __name__ == "__main__":
    unittest.main()
