"""Offline sweep/verification/lifecycle checks; no USB, network or credentials."""
import contextlib
import importlib.util
import io
from pathlib import Path
import signal
import stat
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import zlib

spec = importlib.util.spec_from_file_location(
    "sweep", Path(__file__).resolve().parents[1] / "scripts/capture-sweep.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)


def capture(path, channel=1, corrupt=False, ht_metadata=None, signal_dbm=None,
            frame=None, vht_metadata=None, tsft=None):
    frame = b"\x80" + bytes(43) if frame is None else frame
    frame += struct.pack("<I", zlib.crc32(frame) ^ int(corrupt))
    frequency = (2407 if channel < 14 else 5000) + 5 * channel
    radio = struct.pack("<BBHIBBHH", 0, 0, 14, 14, 16, 12, frequency,
                        0xc0 if channel < 14 else 0x140)
    if ht_metadata is not None:
        radio = struct.pack("<BBHIBBHH", 0, 0, 17, 10 | (1 << 19), 16, 0,
                            frequency, 0x80 if channel < 14 else 0x100)
        radio += bytes(ht_metadata)
    if vht_metadata is not None:
        radio = struct.pack("<BBHIBBHH", 0, 0, 26, 10 | (1 << 21), 16, 0,
                            frequency, 0x80 if channel < 14 else 0x100) + vht_metadata
    if signal_dbm is not None:
        radio = bytearray(radio)
        struct.pack_into("<H", radio, 2, len(radio) + (2 if vht_metadata is not None else 1))
        struct.pack_into("<I", radio, 4, struct.unpack_from("<I", radio, 4)[0] | 32)
        radio[14:14] = struct.pack("b", signal_dbm)
        if vht_metadata is not None:
            radio[15:15] = b"\0"
    if tsft is not None:
        radio = struct.pack("<BBHIQ", 0, 0, len(radio) + 8,
                            struct.unpack_from("<I", radio, 4)[0] | 1, tsft) + radio[8:]
    packet = radio + frame
    with path.open("xb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        stream.write(struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet)


class SweepTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.output = Path(self.directory.name) / "sweep"
        query = self.enterContext(patch.object(sweep.subprocess, "run"))
        query.return_value.stdout = "1 36\n"
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_vht_metadata(self):
        for rate in range(40):
            for bw in (0, 1, 4):
                for signal in (None, -50):
                    path = self.output.parent / f"vht-{rate}-{bw}-{signal}.pcap"
                    mcs, nss = rate % 10, rate // 10 + 1
                    metadata = struct.pack("<HBBBBBBBBH", 0x45, 5, bw,
                                           mcs << 4 | nss, 0, 0, 0, 1, 0, 0)
                    capture(path, channel=36, vht_metadata=metadata, signal_dbm=signal,
                            frame=b"\x08" + bytes(43))
                    counts = sweep.verify(path, require_vht_data=True)
                    self.assertEqual(counts[f"vht_mcs_{mcs}_nss_{nss}"], 1)
                    self.assertEqual(counts["valid_vht_data_payload_frames"], 1)
                    self.assertEqual(counts["valid_ht_data_payload_frames"], 0)
        for index, value in ((0, 7), (2, 2), (3, 7), (4, 0), (4, 0xa1),
                             (4, 5), (5, 1), (8, 2), (9, 1), (10, 1)):
            metadata = bytearray(struct.pack("<HBBBBBBBBH", 0x45, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            metadata[index] = value
            path = self.output.parent / f"bad-vht-{index}-{value}.pcap"
            capture(path, vht_metadata=metadata)
            with self.assertRaises(AssertionError):
                sweep.verify(path)

    def test_own_station_snapshot(self):
        for width_id, width in ((1, 20), (2, 40), (3, 80)):
            with patch.object(sweep.subprocess, "run", side_effect=[
                MagicMock(stdout=f"149 {width_id}\n"),
                MagicMock(stdout="en0: flags\n\tether DA:9B:86:93:AD:9F\n\tstatus: active\n"),
            ]) as query:
                channel, actual_width, expression = sweep.own_station("en0")
            self.assertEqual((channel, actual_width), (149, width))
            self.assertEqual(expression, " or ".join(
                f"wlan addr{i} da:9b:86:93:ad:9f" for i in (1, 2, 3)))
            self.assertEqual(query.call_args_list[0].args[0][-1], "en0")
            self.assertEqual(query.call_args_list[1].args[0], ["/sbin/ifconfig", "en0"])

    def test_own_station_rejects_missing_or_unsafe_metadata(self):
        with patch.object(sweep.subprocess, "run") as query:
            for interface in ("", "-a", "en0;true", "en0\n", "awdl0"):
                with self.assertRaises(ValueError):
                    sweep.own_station(interface)
            query.assert_not_called()
        for value in ("", "149", "149 3 extra", "0 1", "166 3", "149 0", "149 4", "149 nope"):
            with patch.object(sweep.subprocess, "run", return_value=MagicMock(stdout=value)) as query:
                with self.assertRaises(ValueError):
                    sweep.own_station("en0")
                self.assertEqual(query.call_count, 1)
        for status in ("", "ether 02:00:00:00:00:01\nstatus: inactive",
                       "ether 01:00:00:00:00:01\nstatus: active",
                       "ether 00:00:00:00:00:00\nstatus: active",
                       "ether 02:00:00:00:00:01\nether 02:00:00:00:00:02\nstatus: active"):
            with patch.object(sweep.subprocess, "run", side_effect=[
                MagicMock(stdout="149 3"), MagicMock(stdout=status)
            ]), self.assertRaises(ValueError):
                sweep.own_station("en0")

    def test_own_station_cli_and_conflicts(self):
        command = ["capture-sweep.py", "--own-interface", "en0", "--output-dir", str(self.output)]
        with patch("sys.argv", command), patch.object(sweep, "own_station",
             return_value=(149, 80, "own-filter")), patch.object(sweep, "sweep") as runner:
            self.assertEqual(sweep.main(), 0)
            self.assertEqual(runner.call_args.args, ([149], 10, 1, self.output, "own-filter", 80))
        for conflict in (["--channels", "149"], ["--filter", "type data"],
                         ["--width", "20"], ["--list-channels"]):
            with (patch("sys.argv", command + conflict), patch.object(sweep, "own_station") as query,
                  contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
                sweep.main()
            query.assert_not_called()

    def test_signal_metadata(self):
        for ht in (None, (3, 1, 7)):
            for dbm in (-128, -111, -110, -45, 0, 17, 18, 127):
                path = self.output.parent / f"signal-{ht}-{dbm}.pcap"
                capture(path, ht_metadata=ht, signal_dbm=dbm)
                if -110 <= dbm <= 17:
                    counts = sweep.verify(path)
                    self.assertEqual(counts["signal_samples"], 1)
                    self.assertEqual(counts["valid_fcs"], 1)
                    self.assertEqual(counts["ht_mcs_7"], int(ht is not None))
                else:
                    with self.assertRaises(AssertionError):
                        sweep.verify(path)

    def test_wide_capture_accepts_only_its_own_parts(self):
        for part in (32, 36, 40, 44, 48, 52):
            path = self.output.parent / f"part-{part}.pcap"
            capture(path, channel=part)
            for width, inside in ((20, (44,)), (40, (44, 48)), (80, (36, 40, 44, 48))):
                if part in inside:
                    sweep.verify(path, expected_channel=44, width=width)
                else:
                    with self.assertRaisesRegex(AssertionError, "unexpected capture channel"):
                        sweep.verify(path, expected_channel=44, width=width)

    def test_hardware_timestamp_and_bad_fcs_signal(self):
        vht = struct.pack("<HBBBBBBBBH", 0x45, 0, 4, 1, 0, 0, 0, 0, 0, 0)
        for index, fields in enumerate(({}, {"ht_metadata": (3, 1, 7)}, {"vht_metadata": vht})):
            path = self.output.parent / f"tsft-{index}.pcap"
            capture(path, tsft=1 << 32, signal_dbm=-90, **fields)
            counts = sweep.verify(path, expected_channel=1)
            self.assertEqual((counts["hardware_timestamps"], counts["signal_samples"],
                              counts["bad_fcs_signal_samples"]), (1, 1, 0))
        path = self.output.parent / "tsft-short.pcap"
        capture(path, tsft=1)
        data = bytearray(path.read_bytes())
        data[42] = 21  # Radiotap length without room for the channel field.
        path.write_bytes(data)
        with self.assertRaises(AssertionError):
            sweep.verify(path)

    def test_stdin_capture(self):
        path = self.output.parent / "stdin.pcap"
        capture(path, ht_metadata=(0x17, 20, 7))
        stream = io.BytesIO(path.read_bytes())
        with patch("sys.stdin", MagicMock(buffer=stream)):
            counts = sweep.verify("-")
        self.assertEqual(counts["valid_fcs"], 1)
        self.assertEqual(counts["ht_gi_short"], 1)
        self.assertFalse(stream.closed)

    def test_ht_metadata_and_unknown_field_rejection(self):
        for mcs in range(32):
            for known, flags in ((3, 0), (3, 1), (2, 0)):
                path = self.output.parent / f"ht-{mcs}-{known}-{flags}.pcap"
                capture(path, ht_metadata=(known, flags, mcs))
                counts = sweep.verify(path, expected_channel=1)
                self.assertEqual(counts[f"ht_mcs_{mcs}"], 1)
                self.assertEqual(counts["valid_fcs"], 1)
                self.assertEqual(counts["ht_bandwidth_20"] + counts["ht_bandwidth_40"], known & 1)
        for index, metadata in enumerate(((0, 0, 0), (7, 0, 0), (3, 4, 0),
                                         (2, 1, 0), (3, 0, 32))):
            path = self.output.parent / f"invalid-ht-{index}.pcap"
            capture(path, ht_metadata=metadata)
            with self.assertRaises(AssertionError):
                sweep.verify(path)

    def test_ht_and_vht_payload_qualification(self):
        metadata = {"legacy": {}, "ht": {"ht_metadata": (3, 0, 0)},
                    "vht": {"vht_metadata": struct.pack("<HBBBBBBBBH", 0x45, 0, 4, 1, 0, 0, 0, 0, 0, 0)}}
        for index, (frame, qualifies) in enumerate((
            (b"\x80" + bytes(43), False),  # Beacon, even when tagged HT.
            (b"\x48" + bytes(43), False),  # Null data.
            (b"\xc8" + bytes(43), False),  # QoS null.
            (b"\x08" + bytes(23), False),  # Header only.
            (b"\x88" + bytes(25), False),  # QoS header only.
            (b"\x88\x80" + bytes(28), False),  # HT Control header only.
            (b"\x08" + bytes(24), True),
            (b"\x88" + bytes(26), True),
            (b"\x88\x80" + bytes(29), True),
            (b"\x88\x83" + bytes(35), True),  # Four addresses + HT Control.
        )):
            for phy, fields in metadata.items():
                path = self.output.parent / f"qualify-{index}-{phy}.pcap"
                capture(path, frame=frame, **fields)
                for required in ("ht", "vht"):
                    requirement = {f"require_{required}_data": True}
                    if qualifies and phy == required:
                        counts = sweep.verify(path, **requirement)
                        self.assertEqual(counts[f"valid_{required}_data_payload_frames"], 1)
                    else:
                        with self.assertRaisesRegex(AssertionError, f"no valid {required.upper()}"):
                            sweep.verify(path, **requirement)
        for phy in ("ht", "vht"):
            corrupt = self.output.parent / f"corrupt-{phy}.pcap"
            capture(corrupt, corrupt=True, frame=b"\x08" + bytes(43), **metadata[phy])
            with self.assertRaises(AssertionError):
                sweep.verify(corrupt, **{f"require_{phy}_data": True})

    def test_ht_guard_interval_and_coding(self):
        for known in (0x16, 0x17):
            for flags in range(256):
                path = self.output.parent / f"ht-coding-{known}-{flags}.pcap"
                capture(path, ht_metadata=(known, flags, 7), signal_dbm=-50)
                valid = flags in (0, 4, 16, 20) or (known == 0x17 and flags in (1, 5, 17, 21))
                if not valid:
                    with self.assertRaises(AssertionError):
                        sweep.verify(path)
                    continue
                counts = sweep.verify(path)
                self.assertEqual(counts[f"ht_gi_{'short' if flags & 4 else 'long'}"], 1)
                self.assertEqual(counts[f"ht_fec_{'ldpc' if flags & 16 else 'bcc'}"], 1)
                self.assertEqual(counts[f"ht_bandwidth_{40 if flags & 1 else 20}"], known & 1)

    def test_order_cycles_verification_and_private_directory(self):
        calls = []
        def run(command, seconds):
            calls.append((int(command[3]), seconds))
            capture(Path(command[5]), int(command[3]))
            return 0
        with patch.object(sweep, "run_capture", side_effect=run):
            sweep.sweep([36, 1], 2, 2, self.output, "wlan subtype beacon")
        self.assertEqual(calls, [(36, 2), (1, 2), (36, 2), (1, 2)])
        self.assertEqual(len(list(self.output.iterdir())), 4)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)

    def test_sweep_requires_selected_phy_on_each_capture(self):
        fields = {"ht": {"ht_metadata": (3, 0, 0)},
                  "vht": {"vht_metadata": struct.pack("<HBBBBBBBBH", 0x45, 0, 4, 1, 0, 0, 0, 0, 0, 0)}}
        for required in fields:
            for received in ("legacy", "ht", "vht"):
                output = self.output.parent / f"sweep-{required}-{received}"
                def run(command, seconds):
                    capture(Path(command[5]), int(command[3]), frame=b"\x08" + bytes(43),
                            **fields.get(received, {}))
                    return 0
                with patch.object(sweep, "run_capture", side_effect=run) as runner:
                    arguments = {f"require_{required}_data": True}
                    if required == received:
                        sweep.sweep([1, 36], 1, 1, output, "type data", **arguments)
                        self.assertEqual(runner.call_count, 2)
                    else:
                        with self.assertRaisesRegex(AssertionError, f"no valid {required.upper()}"):
                            sweep.sweep([1, 36], 1, 1, output, "type data", **arguments)
                        self.assertEqual(runner.call_count, 1)
                        self.assertEqual(len(list(output.iterdir())), 1)

    def test_cli_passes_both_phy_requirements(self):
        with patch("sys.argv", ["capture-sweep.py", "--channels", "36", "--output-dir",
                               str(self.output), "--filter", "type data", "--width", "80",
                               "--require-ht-data", "--require-vht-data"]):
            with patch.object(sweep, "sweep") as runner:
                self.assertEqual(sweep.main(), 0)
        self.assertTrue(runner.call_args.kwargs["require_ht_data"])
        self.assertTrue(runner.call_args.kwargs["require_vht_data"])

    def test_invalid_plan_before_files_or_hardware(self):
        for channels, seconds, cycles, expression in (
            ([], 1, 1, "x"), ([1, 1], 1, 1, "x"), ([1, 2], 1, 1, "x"),
            ([1], 0, 1, "x"), ([1], 1, 0, "x"), ([1], 1, 1, "-x"), ([1], 1, 1, " -bad")):
            with patch.object(sweep, "run_capture") as run, self.assertRaises(ValueError):
                sweep.sweep(channels, seconds, cycles, self.output, expression)
            run.assert_not_called()
            self.assertFalse(self.output.exists())

    def test_unbounded_duration_cycles_and_empty_filter_allowed(self):
        def run(command, seconds):
            capture(Path(command[5]), int(command[3]))
            return 0
        with patch.object(sweep, "run_capture", side_effect=run) as runner:
            sweep.sweep([1], 601, 1, self.output, "")
        self.assertEqual(runner.call_count, 1)
        self.assertEqual(runner.call_args.args[0][6], "")

    def test_width_uses_driver_channel_policy_and_reaches_capture(self):
        def run(command, seconds):
            self.assertEqual(command[-1], "80")
            capture(Path(command[5]), int(command[3]))
            return 0
        with patch.object(sweep.subprocess, "run") as query:
            query.return_value.stdout = "36 40 44 48\n"
            with patch.object(sweep, "run_capture", side_effect=run) as runner:
                with self.assertRaises(ValueError):
                    sweep.sweep([1, 36], 1, 1, self.output, "x", 80)
                runner.assert_not_called()
                self.assertFalse(self.output.exists())
                sweep.sweep([36], 1, 1, self.output, "x", 80)
            self.assertEqual(query.call_args.args[0][-2:], ["monitor-channels", "80"])

    def test_existing_directory_and_symlink_refused(self):
        self.output.mkdir()
        with patch.object(sweep, "run_capture") as run, self.assertRaises(FileExistsError):
            sweep.sweep([1], 1, 1, self.output, "x")
        run.assert_not_called()
        alias = self.output.parent / "alias"
        alias.symlink_to(self.output, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            sweep.sweep([1], 1, 1, alias, "x")

    def test_failed_capture_does_not_advance(self):
        with patch.object(sweep, "run_capture", return_value=1) as run:
            with self.assertRaises(RuntimeError):
                sweep.sweep([1, 36], 1, 1, self.output, "x")
        self.assertEqual(run.call_count, 1)

    def test_wrong_channel_does_not_advance_and_retains_capture(self):
        def run(command, seconds):
            capture(Path(command[5]), 36)
            return 0
        with patch.object(sweep, "run_capture", side_effect=run) as runner:
            with self.assertRaisesRegex(AssertionError, "unexpected capture channel"):
                sweep.sweep([1, 36], 1, 1, self.output, "x")
        self.assertEqual(runner.call_count, 1)
        self.assertEqual(len(list(self.output.iterdir())), 1)

    def test_corrupt_empty_and_truncated_capture_rejected(self):
        path = self.output.parent / "bad.pcap"
        capture(path, corrupt=True)
        with self.assertRaisesRegex(AssertionError, "corrupt FCS"):
            sweep.verify(path)
        path.write_bytes(b"")
        with self.assertRaisesRegex(AssertionError, "missing PCAP header"):
            sweep.verify(path)
        path.unlink()
        capture(path)
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(AssertionError, "truncated packet"):
            sweep.verify(path)

    def test_verifier_does_not_duplicate_driver_supported_channels(self):
        path = self.output.parent / "synthetic.pcap"
        capture(path, 35)  # Synthetic metadata only; this is not a supported driver channel.
        self.assertEqual(sweep.verify(path, expected_channel=35)["valid_fcs"], 1)
        with self.assertRaises(ValueError):
            sweep.verify(path, expected_channel=0)

    def test_interrupt_and_timeout_wait_for_owned_child_cleanup(self):
        for failure in (KeyboardInterrupt(), subprocess.TimeoutExpired("capture", 121)):
            child = MagicMock()
            child.wait.side_effect = [failure, 1]
            with patch.object(sweep.subprocess, "Popen") as popen:
                popen.return_value = child
                with self.assertRaises(type(failure)):
                    sweep.run_capture(["unused"], 1)
                self.assertTrue(popen.call_args.kwargs["start_new_session"])
            child.send_signal.assert_called_once_with(signal.SIGINT)
            self.assertEqual(child.wait.call_args.kwargs, {"timeout": 30})
            child.kill.assert_not_called()

    def test_cleanup_timeout_reports_unconfirmed_hardware(self):
        child = MagicMock()
        child.wait.side_effect = [KeyboardInterrupt(), subprocess.TimeoutExpired("capture", 30), 1]
        with patch.object(sweep.subprocess, "Popen") as popen:
            popen.return_value = child
            with self.assertRaisesRegex(RuntimeError, "hardware cleanup unconfirmed"):
                sweep.run_capture(["unused"], 1)
        child.kill.assert_called_once_with()

    def test_kill_wait_remains_bounded(self):
        child = MagicMock()
        child.wait.side_effect = [KeyboardInterrupt(), subprocess.TimeoutExpired("capture", 30),
                                  subprocess.TimeoutExpired("capture", 5)]
        with patch.object(sweep.subprocess, "Popen", return_value=child):
            with self.assertRaisesRegex(RuntimeError, "driver did not exit after kill"):
                sweep.run_capture(["unused"], 1)
        self.assertEqual(child.wait.call_count, 3)
        self.assertEqual(child.wait.call_args.kwargs, {"timeout": 5})


if __name__ == "__main__":
    unittest.main()
