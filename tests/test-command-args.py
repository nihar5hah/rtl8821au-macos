"""CLI checks without a controlling TTY: no password, USB or helper access."""
from pathlib import Path
import importlib.util
import os
import shutil
import socket
import struct
import subprocess
import sys
import unittest
import tempfile


class CommandArgs(unittest.TestCase):
    def test_help_flags_exit_zero(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for flag in ("--help", "-h"):
                result = subprocess.run([root / "build" / binary, flag],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 0)
                self.assertIn(b"usage:", result.stdout)
                self.assertEqual(result.stderr, b"")
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_station_modes_accept_user_ssid(self):
        root = Path(__file__).resolve().parents[1]
        commands = ("join-test", "tx-report-test", "wpa-test", "data-test", "ip-test",
                    "renew-test", "reconnect-test", "tunnel-test", "tunnel-reconnect-test",
                    "qos-test", "qos-report-test", "ht-test", "ht-auto-test", "ht-sgi-test", "ht40-test",
                    "ht40-auto-test", "fw-rate-test", "fw40-rate-test", "rekey-test",
                    "fw-tunnel-test", "fw-tunnel-reconnect-test", "fw-connect", "fw40-connect",
                    "vht40-rate-test", "vht80-rate-test", "vht40-connect", "vht80-connect", "connect")
        for binary in ("t2u", "t2u-sanitized"):
            for command in commands:
                # Valid names stop at the private prompt. The two passwordless
                # commands go straight to USB, so test only invalid names there.
                cases = [("", 2), ("x" * 33, 2)]
                if command not in ("join-test", "tx-report-test"):
                    cases += [("Guest Wi-Fi", 1), ("é" * 16, 1), ("--bssid", 1)]
                for ssid, expected in cases:
                    result = subprocess.run([root / "build" / binary, command, "unused", ssid, "36"],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(result.returncode, expected, (binary, command, ssid))
                    self.assertNotIn(b"interface_claimed", result.stdout)
                    self.assertNotIn(b"administrator", result.stdout)

    def test_monitor_duration_and_filter(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for seconds in ("0", "601", "3600", "-1", "1x", "4294967296"):
                # An invalid BPF filter stops valid durations before file or USB access.
                result = subprocess.run([root / "build" / binary, "monitor", "unused",
                    "36", seconds, "unused", "not a valid bpf"], capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1 if seconds in ("0", "601", "3600") else 2,
                                 (binary, seconds))
                self.assertNotIn(b"interface_claimed", result.stdout)
            # Channel 14 is accepted for passive RX monitor (rejected before USB only by bad BPF).
            ch14 = subprocess.run([root / "build" / binary, "monitor", "unused",
                "14", "1", "unused", "not a valid bpf"], capture_output=True, timeout=3)
            self.assertEqual(ch14.returncode, 1)
            self.assertNotIn(b"interface_claimed", ch14.stdout)

    def test_monitor_tsf_rssi_offset_and_survey_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            # Valid interleaved monitor options stop before USB only at the invalid BPF filter.
            for extra in (
                ["--tsf"],
                ["--rssi-offset", "-60"],
                ["--rssi-offset", "0"],
                ["--rssi-offset", "+5"],
                ["--rssi-offset", "60"],
                ["--tsf", "--rssi-offset", "-4", "--hop", "250"],
            ):
                with self.subTest(binary=binary, extra=extra):
                    res = subprocess.run(
                        [root / "build" / binary, "monitor", "unused", "36", "1", "unused",
                         "not a valid bpf", *extra], capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 1)
                    self.assertNotIn(b"interface_claimed", res.stdout)
            bad_cases = (
                ["monitor", "unused", "36", "1", "unused", "--rssi-offset", "-61"],
                ["monitor", "unused", "36", "1", "unused", "--rssi-offset", "61"],
                ["monitor", "unused", "36", "1", "unused", "--rssi-offset", " 5"],
                ["monitor", "unused", "36", "1", "unused", "--rssi-offset", "5x"],
                ["monitor", "unused", "36", "1", "unused", "--rssi-offset", "-"],
                ["monitor", "unused", "36", "1", "unused", "--rssi-offset", ""],
                ["monitor", "unused", "36", "1", "unused", "--rssi-offset"],
                ["monitor", "unused", "36", "1", "unused", "--unknown"],
                ["survey", "unused", "36"],
                ["survey", "unused", "36", "1", "20", "extra"],
                ["survey", "unused", "36", "0x", "20"],
                ["survey", "unused", "99", "1"],
                ["survey", "unused", "36", "1", "160"],
                ["survey", "unused", "36", "1", "--tsf"],
                ["survey", "unused", "36", "1", "--hop", "250"],
                ["survey", "unused", "36", "1", "--rssi-offset", "61"],
                ["survey", "unused", "36", "1", "--open"],
                ["survey", "unused", "36", "1", "--unknown"],
            )
            for args in bad_cases:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 2)
                    self.assertNotIn(b"interface_claimed", res.stdout)

    def test_radiotap_export_decodes_with_tcpdump_and_verifier(self):
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("verify_monitor", root / "tests/verify-monitor.py")
        verify_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify_mod)
        tcpdump = shutil.which("tcpdump")
        with tempfile.TemporaryDirectory() as directory:
            for binary in ("t2u", "t2u-sanitized"):
                pcap_path = Path(directory) / f"{binary}-rt.pcap"
                env = dict(os.environ, T2U_SELFTEST_EXPORT_PCAP=str(pcap_path))
                res = subprocess.run([root / "build" / binary, "selftest"],
                    env=env, capture_output=True, timeout=15)
                self.assertEqual(res.returncode, 0, res.stderr.decode(errors="replace"))
                counts = verify_mod.verify(str(pcap_path), require_ht_data=True, require_vht_data=True)
                self.assertEqual(counts["packets"], 13)
                self.assertEqual(counts["hardware_timestamps"], 13)
                self.assertEqual(counts["bad_fcs"], 2)
                self.assertEqual(counts["ht_fec_ldpc"], 1)
                if tcpdump:
                    td = subprocess.run([tcpdump, "-nn", "-r", str(pcap_path)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(td.returncode, 0, td.stderr)
                    out = td.stdout
                    for needle in (
                        "1.0 Mb/s", "6.0 Mb/s", "11b", "11g", "bad-fcs", "dBm signal",
                        "MCS 0 20 MHz long GI BCC FEC",
                        "MCS 3 40 MHz short GI LDPC FEC",
                        "User 0 MCS 0 BCC FEC 20 MHz long GI",
                        "User 0 MCS 4 BCC FEC 40 MHz long GI",
                        "User 0 MCS 2 LDPC FEC 80 MHz short GI",
                        "User 0 MCS 9 BCC FEC 80 MHz short GI",
                        "4294967360us tsft",
                    ):
                        self.assertIn(needle, out)

    def test_share_requires_inherited_root_control(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for fd in ("", "0", "2", "-1", "999999", "3x"):
                result = subprocess.run([root / "build" / binary, "ap-share-test", "unused",
                    "test-ap", "1", fd], stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_ap_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            help_result = subprocess.run([root / "build" / binary],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
            ap_help = next(line for line in help_result.stderr.splitlines()
                if line.startswith(b"ap-test FILE"))
            self.assertIn(b"local DHCP", ap_help)
            self.assertIn(b"one local reply", ap_help)
            self.assertIn(b"no gateway/DNS/internet", ap_help)
            local_help = next(line for line in help_result.stderr.splitlines()
                if line.startswith(b"ap-local FILE"))
            self.assertIn(b"until Ctrl-C or session failure", local_help)
            self.assertIn(b"no gateway/DNS/internet", local_help)
            for ssid, channel, suffix, expected in (
                ("test-ap", "1", [], 1), ("test-ap", "36", [], 1),
                ("test-ap", "6", [], 1), ("test-ap", "44", [], 1),
                ("test-ap", "149", [], 1), ("test-ap", "165", [], 1),
                ("test-ap", "52", [], 2), ("test-ap", "", [], 2), ("test-ap", "14", [], 2),
                ("", "1", [], 2), ("x" * 33, "1", [], 2),
                ("test-ap", "1", ["extra"], 2),
                ("test-ap", "1", ["--bssid", "02:00:00:00:00:02"], 2),
            ):
                for command in ("ap-test", "ap-local"):
                    result = subprocess.run([root / "build" / binary, command, "unused",
                        ssid, channel, *suffix], stdin=subprocess.DEVNULL, capture_output=True,
                        start_new_session=True, timeout=3)
                    self.assertEqual(result.returncode, expected)
                    self.assertNotIn(b"interface_claimed", result.stdout)

    def test_wpa3_enterprise_ap_flags(self):
        root = Path(__file__).resolve().parents[1]
        fx = root / "tests" / "fixtures" / "wpa3ent"
        server_cert = str(fx / "server.pem")
        server_key = str(fx / "server.key")
        ca_cert = str(fx / "ca.pem")
        ca_auth = ["--eap-server-ca", ca_cert]
        no_verify = ["--eap-server-no-verify"]
        base = ["--wpa3-ent", "--eap-server-cert", server_cert,
                "--eap-server-key", server_key, *ca_auth]

        # Bad combinations: must exit 2 before opening/claiming USB interface.
        bad_cases = [
            # Missing cert, key, or CA / no-verify
            ["--wpa3-ent"],
            ["--wpa3-ent", "--eap-server-key", server_key, *ca_auth],
            ["--wpa3-ent", "--eap-server-cert", server_cert, *ca_auth],
            ["--wpa3-ent", "--eap-server-cert", server_cert, "--eap-server-key", server_key],
            # Nonexistent cert / key / CA files
            ["--wpa3-ent", "--eap-server-cert", "/nonexistent/cert.pem",
             "--eap-server-key", server_key, *ca_auth],
            ["--wpa3-ent", "--eap-server-cert", server_cert,
             "--eap-server-key", "/nonexistent/key.pem", *ca_auth],
            ["--wpa3-ent", "--eap-server-cert", server_cert,
             "--eap-server-key", server_key, "--eap-server-ca", "/nonexistent/ca.pem"],
            # Cert flags without --wpa3-ent
            ["--eap-server-cert", server_cert],
            ["--eap-server-no-verify"],
            ["--eap-server-user", "alice"],
            # Missing option values
            ["--wpa3-ent", "--eap-server-cert"],
            ["--wpa3-ent", "--eap-server-key"],
            ["--wpa3-ent", "--eap-server-ca"],
            # Mode conflicts
            *[[*base, flag] for flag in (
                "--wpa3", "--wpa2-wpa3", "--open", "--owe", "--ft",
                "--wps-registrar",
            )],
            [*base, "--owe-transition", "hidden"],
            [*base, "--extra-ssid", "second"],
            [*base, "--pmf", "off"],
            [*base, "--pmf", "optional"],
            [*base, "--eap", "peap", "--identity", "alice"],
            [*base, "--passphrase-fd", "3"],
        ]
        for binary in ("t2u", "t2u-sanitized"):
            b = str(root / "build" / binary)
            # Help text documents the new mode and flags.
            help_res = subprocess.run([b, "--help"], capture_output=True, timeout=3)
            self.assertEqual(help_res.returncode, 0)
            self.assertIn(b"--wpa3-ent", help_res.stdout)
            self.assertIn(b"--eap-server-cert", help_res.stdout)
            self.assertIn(b"--eap-server-no-verify", help_res.stdout)

            for command in ("ap-local", "ap-test"):
                for extra in bad_cases:
                    args = [b, command, "unused", "ent-test", "6", *extra]

                    with self.subTest(binary=binary, args=args):
                        res = subprocess.run(args, stdin=subprocess.DEVNULL,
                            capture_output=True, start_new_session=True, timeout=3)
                        self.assertEqual(res.returncode, 2, res.stderr)
                        self.assertNotIn(b"interface_claimed", res.stdout)
                        self.assertNotIn("New test AP password", res.stderr.decode(errors="replace"))

            # p2p-go rejects --wpa3-ent with exit 2.
            p2p_res = subprocess.run([b, "p2p-go", "unused", "ent-test", "6", *base],
                stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
            self.assertEqual(p2p_res.returncode, 2)
            self.assertNotIn(b"interface_claimed", p2p_res.stdout)

            # Valid flag combinations reach adapter open and exit 1 (no adapter attached),
            # without prompting for a PSK password and without claiming an interface.
            for command, positional in (
                ("ap-local", ["ap-local", "unused", "ent-test", "6"]),
                ("ap-test", ["ap-test", "unused", "ent-test", "6"]),
                ("ap-share-test", ["ap-share-test", "unused", "ent-test", "6", "3"]),
            ):
                if command == "ap-share-test":
                    # Use a real inherited socketpair fd >= 3 owned by non-root peer? ap-share-test
                    # requires root peer so skip valid ap-share-test USB path here; conflict tests above cover it.
                    continue
                for auth in (ca_auth, no_verify):
                    valid = [b, *positional, "--wpa3-ent",
                             "--eap-server-cert", server_cert,
                             "--eap-server-key", server_key, *auth]
                    res = subprocess.run(valid, stdin=subprocess.DEVNULL,
                        capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(res.returncode, 1, res.stderr)
                    self.assertNotIn(b"interface_claimed", res.stdout)
                    self.assertNotIn("New test AP password", res.stderr.decode(errors="replace"))

    def test_injection_rejects_invalid_input_before_usb(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            short = Path(directory) / "short.bin"
            short.write_bytes(bytes(9))
            valid_ctrl = Path(directory) / "ctrl.bin"
            valid_ctrl.write_bytes(b"\xd4" + bytes(9))
            for binary in ("t2u", "t2u-sanitized"):
                for args in (
                    ["inject", "unused", "52", str(valid_ctrl)],
                    ["inject", "unused", "14", str(valid_ctrl)],
                    ["inject", "unused", "1", str(short)],
                    ["inject", "unused", "36", str(valid_ctrl), "0"],
                    ["inject", "unused", "1", str(valid_ctrl), "44"],
                    ["inject", "unused", "1", str(valid_ctrl), "20"],
                    ["inject", "unused", "1", str(valid_ctrl), "12", "1", "0", "80"],
                    ["inject", "unused", "36", str(valid_ctrl), "4", "1", "0", "160"],
                    ["inject-test", "unused", "Any-SSID", "52", str(valid_ctrl), "4", "1"],
                    ["inject-test", "unused", "Any-SSID", "36", str(valid_ctrl), "0", "1"],
                    ["inject-test", "unused", "Any-SSID", "1", str(valid_ctrl), "0", "0"],
                    ["inject-test", "unused", "Any-SSID", "1", str(short), "0", "1"],
                ):
                    result = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                    self.assertEqual(result.returncode, 2, (binary, args))
                    self.assertNotIn(b"interface_claimed", result.stdout)

    def test_firmware_ht40_arguments(self):
        for command in ("fw40-rate-test", "vht40-rate-test", "vht80-rate-test"):
            self.check_firmware_wide_arguments(command)

    def test_vht_prefix_accepts_only_wide_firmware_commands(self):
        root = Path(__file__).resolve().parents[1]
        for command in ("vht80-", "vht80-test", "vht160-rate-test", "vht80-tunnel-test", "vht80-rate-test" + "x" * 40):
            result = subprocess.run([root / "build/t2u", command, "unused", "TEST_WIFI", "36"],
                stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
            self.assertEqual(result.returncode, 2, command)

    def check_firmware_wide_arguments(self, command):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for channel in ("1", "36", "40", "44", "48", "52", "149", "161", "165", ""):
                for suffix, expected in (([], 1), (["0"], 2), (["7"], 2),
                    (["--bssid", "02:00:00:00:00:01"], 1)):
                    result = subprocess.run(
                        [root / "build" / binary, command, "unused", "TEST_WIFI", channel, *suffix],
                        stdin=subprocess.DEVNULL, capture_output=True,
                        start_new_session=True, timeout=3)
                    valid_ch = ("36", "40", "44", "48", "149", "161") if command.startswith("vht") else ("1", "36", "40", "44", "48", "149", "161")
                    self.assertEqual(result.returncode, expected if channel in valid_ch else 2)
                    self.assertNotIn(b"interface_claimed", result.stdout)

    def test_ht40_arguments(self):
        self.check_ht40_arguments("ht40-test")

    def test_ht40_adaptive_arguments(self):
        self.check_ht40_arguments("ht40-auto-test")

    def check_ht40_arguments(self, command):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for channel in ("1", "36", "40", "44", "48", "52", "149", "161", "165", ""):
                for suffix, expected in (([], 1), (["0"], 1), (["7"], 1),
                    (["8"], 2), (["-1"], 2), ([""], 2), (["1x"], 2),
                    (["0", "extra"], 2),
                    (["0", "--bssid", "02:00:00:00:00:01"], 1)):
                    with self.subTest(binary=binary, channel=channel, suffix=suffix):
                        result = subprocess.run(
                            [root / "build" / binary, command, "unused", "TEST_WIFI", channel, *suffix],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            start_new_session=True, timeout=3)
                        self.assertEqual(result.returncode, expected if channel in ("1", "36", "40", "44", "48", "149", "161") else 2)
                        self.assertNotIn(b"interface_claimed", result.stdout)

    def test_pairwise_rekey_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for channel, suffix, expected in (("1", [], 1), ("36", [], 1),
                ("6", [], 1), ("44", [], 1), ("100", [], 2), ("36", ["extra"], 2),
                ("36", ["--bssid", "02:00:00:00:00:01"], 1)):
                result = subprocess.run(
                    [root / "build" / binary, "rekey-test", "unused", "TEST_WIFI", channel, *suffix],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(result.returncode, expected)
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_new_feature_cli_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            bad_cases = (
                ["wpa-test", "unused", "TestNet", "6", "--open", "--wpa3"],
                ["wpa-test", "unused", "TestNet", "6", "--wpa3", "--pmf", "off"],
                ["wpa-test", "unused", "TestNet", "6", "--eap", "peap"],
                ["wpa-test", "unused", "TestNet", "6", "--eap", "tls", "--identity", "u"],
                ["wpa-test", "unused", "TestNet", "6", "--default-route"],
                ["wpa-test", "unused", "TestNet", "6", "--dns", "auto"],
                ["ibss", "unused", "AdHoc", "52"],
                ["p2p-go", "unused", "ThisSuffixIsWayTooLongFor32Bytes", "6"],
                ["p2p-scan", "unused", "0"],
                ["monitor-inject", "unused", "1", "none", "--width", "80"],
            )
            for args in bad_cases:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(res.returncode, 2)
                    self.assertNotIn(b"interface_claimed", res.stdout)
            ok_prompt_cases = (
                ["wpa-test", "unused", "TestNet", "6", "--wpa3", "--pmf", "required", "--hw-crypto"],
                ["wpa-test", "unused", "TestNet", "6", "--eap", "peap", "--identity", "alice", "--no-ca-verify"],
                ["connect", "unused", "TestNet", "36", "--default-route", "--dns", "auto"],
                ["p2p-go", "unused", "TestGO", "6"],
                ["--mac", "random", "wpa-test", "unused", "TestNet", "6"],
                ["--mac", "02:11:22:33:44:55", "ap-local", "unused", "MyAP", "36", "5", "--ap-width", "80", "--wpa2-wpa3"],
                ["ap-local", "unused", "MyAP", "36", "5", "--ap-width", "80", "--wpa3"],
            )
            for args in ok_prompt_cases:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(res.returncode, 1)
                    self.assertNotIn(b"interface_claimed", res.stdout)
            bad_max_cases = (
                ["--mac", "01:00:00:00:00:01", "probe"],
                ["--mac", "00:00:00:00:00:00", "probe"],
                ["--mac", "not-a-mac", "probe"],
                ["--passphrase-fd", "0", "probe"],
                ["--passphrase-fd", "abc", "probe"],
                ["--json", "monitor", "unused", "36", "1", "-"],
                ["ap-local", "unused", "MyAP", "6", "5", "--ap-width", "80"],
                ["ap-local", "unused", "MyAP", "36", "5", "--ap-width", "160"],
                ["ap-local", "unused", "MyAP", "36", "5", "--open", "--wpa3"],
                ["ap-local", "unused", "MyAP", "36", "5", "--wpa3", "--wpa2-wpa3"],
            )
            for args in bad_max_cases:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(res.returncode, 2)
                    self.assertNotIn(b"interface_claimed", res.stdout)
            # AP --pmf optional|required|off and --csa SECONDS:CHANNEL.
            ok_ap_pmf_csa = (
                ["ap-local", "unused", "MyAP", "36", "60", "--pmf", "optional"],
                ["ap-local", "unused", "MyAP", "36", "60", "--pmf", "required"],
                ["ap-local", "unused", "MyAP", "36", "60", "--pmf", "off"],
                ["ap-local", "unused", "MyAP", "36", "60", "--wpa2-wpa3", "--pmf", "required"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:40"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "5:149"],
                ["ap-local", "unused", "MyAP", "1", "60", "--csa", "5:6"],
                ["ap-local", "unused", "MyAP", "36", "--ap-width", "80", "60", "--csa", "10:44"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:40", "--pmf", "required"],
                ["--csa", "10:40", "ap-local", "unused", "MyAP", "36", "60"],
            )
            for args in ok_ap_pmf_csa:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(res.returncode, 1, (binary, args, res.stderr))
                    self.assertNotIn(b"interface_claimed", res.stdout)
            bad_ap_pmf_csa = (
                ["ap-local", "unused", "MyAP", "36", "60", "--pmf"],
                ["ap-local", "unused", "MyAP", "36", "60", "--pmf", "bogus"],
                ["ap-local", "unused", "MyAP", "36", "60", "--wpa3", "--pmf", "off"],
                ["ap-local", "unused", "MyAP", "36", "60", "--open", "--pmf", "required"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "0:40"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "86401:40"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "-1:40"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10x:40"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:40x"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:52"],   # DFS
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:100"],  # DFS
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:14"],   # non-managed
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:36"],   # same channel
                ["ap-local", "unused", "MyAP", "36", "--ap-width", "80", "60", "--csa", "10:165"],
                ["ap-local", "unused", "MyAP", "36", "60", "--csa", "10:40", "extra"],
                ["wpa-test", "unused", "TestNet", "36", "--csa", "10:40"],
                ["ap-local", "unused", "MyAP", "36", "60", "--pmf", "off", "--csa", "10:52"],
            )
            for args in bad_ap_pmf_csa:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(res.returncode, 2, (binary, args, res.stderr))
                    self.assertNotIn(b"interface_claimed", res.stdout)
            # --passphrase-fd must reject regular files (only pipes/socketpairs allowed).
            with tempfile.NamedTemporaryFile(mode="w+", prefix="t2u-regfd-") as regf:
                regf.write("secret1234\n")
                regf.flush()
                regf.seek(0)
                fd = regf.fileno()
                res = subprocess.run(
                    [root / "build" / binary, "--passphrase-fd", str(fd), "wpa-test", "unused", "TestNet", "6"],
                    stdin=subprocess.DEVNULL, capture_output=True, pass_fds=(fd,),
                    start_new_session=True, timeout=3)
                self.assertEqual(res.returncode, 1)
                self.assertIn(b"pipe", res.stderr.lower())

    def test_sidecar_arguments(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="t2u-sidecar-cli-") as directory:
            pcap = str(Path(directory) / "cap.pcap")
            keylog = str(Path(directory) / "keys.uat")
            for binary in ("t2u", "t2u-sanitized"):
                help_out = subprocess.run([root / "build" / binary, "--help"],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(help_out.returncode, 0)
                self.assertIn(b"--monitor-pcap", help_out.stdout)
                self.assertIn(b"--keylog", help_out.stdout)
                self.assertIn(b"0600", help_out.stdout)
                # Valid STA session commands reach the passphrase prompt (exit 1) without creating files.
                for cmd_args in (
                    ["wpa-test", "unused", "TestNet", "36"],
                    ["data-test", "unused", "TestNet", "36"],
                    ["ip-test", "unused", "TestNet", "36"],
                    ["connect", "unused", "TestNet", "36"],
                    ["fw-connect", "unused", "TestNet", "36"],
                    ["fw40-connect", "unused", "TestNet", "36"],
                    ["vht80-connect", "unused", "TestNet", "36"],
                    ["tunnel-test", "unused", "TestNet", "36"],
                    ["reconnect-test", "unused", "TestNet", "36"],
                    ["renew-test", "unused", "TestNet", "36"],
                    ["rekey-test", "unused", "TestNet", "36"],
                    ["qos-test", "unused", "TestNet", "36"],
                    ["ht-test", "unused", "TestNet", "36"],
                    ["fw-bench", "unused", "TestNet", "36", "gateway"],
                ):
                    with self.subTest(binary=binary, cmd=cmd_args[0]):
                        res = subprocess.run(
                            [root / "build" / binary, *cmd_args,
                             "--monitor-pcap", pcap, "--keylog", keylog],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            start_new_session=True, timeout=3)
                        self.assertEqual(res.returncode, 1, (binary, cmd_args, res.stderr))
                        self.assertNotIn(b"interface_claimed", res.stdout)
                        self.assertFalse(Path(pcap).exists())
                        self.assertFalse(Path(keylog).exists())
                # Rejected cases must return exit code 2 without creating files.
                bad_cases = (
                    ["data-test", "unused", "TestNet", "36", "--monitor-pcap"],
                    ["data-test", "unused", "TestNet", "36", "--keylog"],
                    ["data-test", "unused", "TestNet", "36", "--monitor-pcap", ""],
                    ["data-test", "unused", "TestNet", "36", "--monitor-pcap", "-"],
                    ["data-test", "unused", "TestNet", "36", "--keylog", ""],
                    ["data-test", "unused", "TestNet", "36", "--keylog", "-"],
                    ["data-test", "unused", "TestNet", "36", "--monitor-pcap", "x" * 1024],
                    ["data-test", "unused", "TestNet", "36", "--keylog", "x" * 1024],
                    ["data-test", "unused", "TestNet", "36", "--monitor-pcap", pcap, "--monitor-pcap", keylog],
                    ["data-test", "unused", "TestNet", "36", "--keylog", keylog, "--keylog", pcap],
                    ["data-test", "unused", "TestNet", "36", "--monitor-pcap", pcap, "--keylog", pcap],
                    ["probe", "--monitor-pcap", pcap],
                    ["efuse", "--keylog", keylog],
                    ["scan", "unused", "--monitor-pcap", pcap],
                    ["monitor", "unused", "36", "1", pcap, "--keylog", keylog],
                    ["ap-test", "unused", "MyAP", "36", "--monitor-pcap", pcap],
                    ["ap-local", "unused", "MyAP", "36", "5", "--keylog", keylog],
                    ["ibss", "unused", "AdHoc", "6", "--monitor-pcap", pcap],
                    ["p2p-scan", "unused", "1", "--monitor-pcap", pcap],
                    ["p2p-go", "unused", "TestGO", "6", "--monitor-pcap", pcap],
                    ["join-test", "unused", "TestNet", "36", "--monitor-pcap", pcap],
                    ["calibrate", "unused", "TestNet", "36", "--keylog", keylog],
                )
                for args in bad_cases:
                    with self.subTest(binary=binary, args=args):
                        res = subprocess.run([root / "build" / binary, *args],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            start_new_session=True, timeout=3)
                        self.assertEqual(res.returncode, 2, (binary, args, res.stderr))
                        self.assertNotIn(b"interface_claimed", res.stdout)
                        self.assertFalse(Path(pcap).exists())
                        self.assertFalse(Path(keylog).exists())

    def test_bssid_selection_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for address, expected in (("02:00:00:00:00:01", 1),
                                      ("02:AA:BB:CC:DD:EE", 1),
                                      ("00:00:00:00:00:00", 2),
                                      ("01:00:00:00:00:01", 2),
                                      ("ff:ff:ff:ff:ff:ff", 2),
                                      ("02:00:00:00:00:01x", 2),
                                      ("2:0:0:0:0:1", 2), ("", 2),
                                      ("02:00:00:00:00:gg", 2)):
                with self.subTest(binary=binary, address=address):
                    result = subprocess.run(
                        [root / "build" / binary, "ht-test", "unused", "TEST_WIFI", "36", "0",
                         "--bssid", address], stdin=subprocess.DEVNULL, capture_output=True,
                        start_new_session=True, timeout=3)
                    self.assertEqual(result.returncode, expected)
                    self.assertNotIn(b"interface_claimed", result.stdout)
            for arguments in (("probe",), ("selftest",), ("monitor-channels",),
                              ("scan", "unused", "test-ssid"),
                              ("ht-test", "unused", "test-ssid", "36", "--bssid")):
                result = subprocess.run(
                    [root / "build" / binary, *arguments, "--bssid", "02:00:00:00:00:01"],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_short_gi_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for channel in ("1", "36", "6", "44", "52"):
                for suffix, expected in (([], 1), (["0"], 1), (["7"], 1),
                                         (["8"], 2), (["-1"], 2), ([""], 2),
                                         (["1x"], 2), (["0", "extra"], 2)):
                    with self.subTest(binary=binary, channel=channel, suffix=suffix):
                        result = subprocess.run(
                            [root / "build" / binary, "ht-sgi-test", "unused", "TEST_WIFI", channel, *suffix],
                            stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                        self.assertEqual(result.returncode,
                                         2 if channel in ("52",) else expected)
                        self.assertNotIn(b"interface_claimed", result.stdout)
                        self.assertNotIn(b"administrator", result.stdout)

    def test_foreground_connection_arguments(self):
        self.check_foreground_connection_arguments("fw-connect")

    def test_foreground_ht40_connection_arguments(self):
        self.check_foreground_connection_arguments("fw40-connect")

    def test_foreground_vht80_connection_arguments(self):
        self.check_foreground_connection_arguments("vht80-connect")

    def check_foreground_connection_arguments(self, command):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for suffix, expected in (
                ([], 1), (["1.1.1.1"], 1), (["all"], 1), (["0.0.0.0"], 2), (["bad-ip"], 2),
                (["127.0.0.1"], 2), (["224.0.0.1"], 2),
                (["1.1.1.1", "0"], 2), (["1.1.1.1", "30"], 2),
            ):
                with self.subTest(binary=binary, suffix=suffix):
                    result = subprocess.run(
                        [root / "build" / binary, command, "unused", "TEST_WIFI", "36", *suffix],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(result.returncode, expected)
                    self.assertNotIn(b"interface_claimed", result.stdout)
                    self.assertNotIn(b"administrator", result.stdout)

            # fw40-connect is the HT40 profile: 36-48 and 149-161. fw-connect covers
            # every non-DFS channel (2.4 GHz 1-13, 36-48 and 149-165).
            cases = ((("36", 1), ("1", 2 if command.startswith("vht") else 1), ("40", 1), ("44", 1), ("52", 2), ("153", 1), ("165", 2), ("", 2))
                     if command != "fw-connect" else
                     (("1", 1), ("6", 1), ("40", 1), ("44", 1), ("52", 2), ("165", 1), ("auto", 2), ("", 2)))
            for channel, expected in cases:
                result = subprocess.run(
                    [root / "build" / binary, command, "unused", "TEST_WIFI", channel,
                     "--bssid", "02:00:00:00:00:01"], stdin=subprocess.DEVNULL,
                    capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(result.returncode, expected)
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_automatic_connection_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for suffix, expected in (
                ([], 1), (["1"], 1), (["44"], 1), (["161"], 1), (["165"], 1), (["auto"], 1),
                (["52"], 2), (["144"], 2), (["14"], 2), ([""], 2), (["44x"], 2), (["44", "all"], 2),
                (["--bssid", "02:00:00:00:00:01"], 1), (["44", "--bssid", "02:00:00:00:00:01"], 1),
                (["--bssid", "bad"], 2),
            ):
                with self.subTest(binary=binary, suffix=suffix):
                    result = subprocess.run(
                        [root / "build" / binary, "connect", "unused", "Guest Wi-Fi", *suffix],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(result.returncode, expected)
                    self.assertNotIn(b"interface_claimed", result.stdout)
                    self.assertNotIn(b"administrator", result.stdout)
            refused = subprocess.run([root / "build" / binary, "connect", "unused", "é" * 17],
                stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
            self.assertEqual(refused.returncode, 2)

    def test_dfs_client_flag(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            # Default: DFS channels stay rejected for station TX.
            for channel in ("52", "64", "100", "128", "144"):
                r = subprocess.run([root / "build" / binary, "connect", "unused", "Guest", channel],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(r.returncode, 2, (binary, channel))
            # With --dfs-client: DFS 52..64 and 100..144 pass channel validation and reach
            # credential prompt (exit 1 on stdin EOF), never opening USB or claiming interface.
            for channel in ("52", "60", "64", "100", "128", "136", "140", "144"):
                r = subprocess.run([root / "build" / binary, "connect", "unused", "Guest", channel, "--dfs-client"],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(r.returncode, 1, (binary, channel))
                self.assertNotIn(b"interface_claimed", r.stdout)
            # Invalid/non-capture channels still refused even with --dfs-client.
            for channel in ("14", "66", "68", "96", "145", "0"):
                r = subprocess.run([root / "build" / binary, "connect", "unused", "Guest", channel, "--dfs-client"],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(r.returncode, 2, (binary, channel))
            # Rejected on non-station commands.
            for args in (
                ["ap-local", "unused", "MyAP", "52", "--dfs-client"],
                ["ap-test", "unused", "MyAP", "1", "--dfs-client"],
                ["ibss", "unused", "MyIBSS", "52", "--dfs-client"],
                ["p2p-go", "unused", "MyGO", "52", "--dfs-client"],
                ["p2p-scan", "unused", "--dfs-client"],
                ["inject", "unused", "52", "raw.bin", "0", "1", "0", "20", "--dfs-client"],
                ["monitor-inject", "unused", "52", "out.pcap", "--dfs-client"],
                ["monitor", "unused", "52", "1", "out.pcap", "--dfs-client"],
                ["calibrate", "unused", "Guest", "52", "--dfs-client"],
                ["fw-bench", "unused", "Guest", "52", "gateway", "--dfs-client"],
                ["fw40-bench", "unused", "Guest", "52", "gateway", "--dfs-client"],
                ["scan", "unused", "--dfs-client"],
            ):
                r = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(r.returncode, 2, (binary, args))
                self.assertNotIn(b"interface_claimed", r.stdout)

    def test_lab_override_flags(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory) / "frame.bin"
            raw.write_bytes(b"\xd4" + bytes(9))
            for binary in ("t2u", "t2u-sanitized"):
                bin_path = str(root / "build" / binary)

                def run(*args):
                    return subprocess.run([bin_path, *args],
                        stdin=subprocess.DEVNULL, capture_output=True,
                        start_new_session=True, timeout=5)

                help_res = run()
                self.assertIn(b"--force-dfs-tx", help_res.stderr)
                self.assertIn(b"--tx-power-override", help_res.stderr)
                self.assertIn(b"--inject-any-addr", help_res.stderr)

                # Invalid --tx-power-override values exit 2 everywhere on the command line.
                for bad in ("-1", "64", "99", "abc", "", "12.5", "15x", "+5", "0x10"):
                    for args in (
                        ("--tx-power-override", bad, "probe"),
                        ("probe", "--tx-power-override", bad),
                        ("inject", "unused", "36", str(raw), "--tx-power-override", bad),
                    ):
                        r = run(*args)
                        self.assertEqual(r.returncode, 2, (binary, args, r.stderr))
                        self.assertNotIn(b"interface_claimed", r.stdout)
                r = run("probe", "--tx-power-override")
                self.assertEqual(r.returncode, 2)

                # Combining --tx-power-cap and --tx-power-override is rejected (either order).
                for args in (
                    ("--tx-power-cap", "10", "--tx-power-override", "20", "probe"),
                    ("--tx-power-override", "20", "--tx-power-cap", "10", "probe"),
                    ("inject", "unused", "36", str(raw), "--tx-power-cap", "10", "--tx-power-override", "20"),
                ):
                    r = run(*args)
                    self.assertEqual(r.returncode, 2, (binary, args))
                    self.assertIn(b"cannot be combined", r.stderr)

                # Valid 0 and 63 pass CLI validation and reach USB open (exit 1, notice on stderr).
                for dbm in ("0", "31", "32", "63"):
                    r = run("--tx-power-override", dbm, "inject", "unused", "36", str(raw), "4", "1")
                    self.assertEqual(r.returncode, 1, (binary, dbm, r.stderr))
                    self.assertIn(b"tx-power-override:", r.stderr)
                    self.assertNotIn(b"interface_claimed", r.stdout)
                # Passive monitor rejects TX power overrides like --tx-power-cap.
                r = run("monitor", "unused", "36", "1", "unused", "--tx-power-override", "20")
                self.assertEqual(r.returncode, 2)

                # Default DFS TX denial on AP/IBSS/mesh/repeater/inject/inject-test commands.
                for args in (
                    ("inject", "unused", "52", str(raw)),
                    ("inject", "unused", "100", str(raw), "4"),
                    ("inject", "unused", "144", str(raw), "4", "1", "0", "20"),
                    ("inject-test", "unused", "Any", "52", str(raw), "4", "1"),
                    ("ap-local", "unused", "LabAP", "52"),
                    ("ibss", "unused", "LabIBSS", "100"),
                    ("mesh", "unused", "LabMesh", "100"),
                    ("p2p-go", "unused", "Lab", "52"),
                    ("repeater", "unused", "UpNet", "LocalNet", "52", "--open"),
                ):
                    r = run(*args)
                    self.assertEqual(r.returncode, 2, (binary, args, r.stderr))
                    self.assertNotIn(b"interface_claimed", r.stdout)

                # Non-capture and non-multiple-of-4 channels stay rejected with --force-dfs-tx.
                for ch in ("14", "66", "68", "96", "145", "0"):
                    r = run("inject", "unused", ch, str(raw), "4", "1", "--force-dfs-tx")
                    self.assertEqual(r.returncode, 2, (binary, ch, r.stderr))

                # CCK on 5 GHz DFS is still rate-invalid even with --force-dfs-tx.
                r = run("inject", "unused", "52", str(raw), "0", "1", "--force-dfs-tx")
                self.assertEqual(r.returncode, 2)

                # With --force-dfs-tx: DFS TX commands pass channel validation and reach USB
                # (exit 1 on absent adapter / no-TTY password prompt, never exit 2).
                for args in (
                    ["inject", "unused", "52", str(raw), "4", "1"],
                    ["inject", "unused", "100", str(raw), "4", "1"],
                    ["inject", "unused", "144", str(raw), "4", "1"],
                    ["inject-test", "unused", "Any", "52", str(raw), "4", "1"],
                    ["ap-local", "unused", "LabAP", "52", "--open"],
                    ["ibss", "unused", "LabIBSS", "100"],
                    ["mesh", "unused", "LabMesh", "100"],
                    ["p2p-go", "unused", "Lab", "52"],
                    ["repeater", "unused", "UpNet", "LocalNet", "52", "--open"],
                    ["monitor-inject", "unused", "52,100", "none", "--rate", "4", "--seconds", "1"],
                ):
                    r = run(*args, "--force-dfs-tx")
                    self.assertEqual(r.returncode, 1, (binary, args, r.stderr))
                    self.assertNotIn(b"interface_claimed", r.stdout)

                # --inject-any-addr allows broadcast/zero --bssid on inject-test and keeps CLI gating off.
                r = run("inject-test", "unused", "Any", "36", str(raw), "4", "1",
                        "--bssid", "ff:ff:ff:ff:ff:ff")
                self.assertEqual(r.returncode, 2)
                r = run("inject-test", "unused", "Any", "36", str(raw), "4", "1",
                        "--bssid", "ff:ff:ff:ff:ff:ff", "--inject-any-addr")
                self.assertEqual(r.returncode, 1, (binary, r.stderr))
                self.assertIn(b"inject-any-addr:", r.stderr)
                self.assertNotIn(b"interface_claimed", r.stdout)

    def test_firmware_tunnel_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary, command in (
            (binary, command)
            for binary in ("t2u", "t2u-sanitized")
            for command in ("fw-tunnel-test", "fw-tunnel-reconnect-test")
        ):
            for suffix, expected in (
                ([], 1), (["all"], 1), (["all", "90"], 1), (["0.0.0.0"], 2),
                (["1.1.1.1"], 1), (["1.1.1.1", "90"], 1),
                (["1.1.1.1", "1"], 1), (["1.1.1.1", "3600"], 1),
                (["bad-ip"], 2), (["127.0.0.1"], 2), (["224.0.0.1"], 2),
                (["1.1.1.1", "0"], 2), (["1.1.1.1", "3601"], 2),
                (["1.1.1.1", "1x"], 2), (["1.1.1.1", ""], 2),
            ):
                with self.subTest(binary=binary, command=command, suffix=suffix):
                    result = subprocess.run(
                        [root / "build" / binary, command, "unused", "TEST_WIFI", "36", *suffix],
                        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                    self.assertEqual(result.returncode, expected)
                    self.assertNotIn(b"interface_claimed", result.stdout)
                    self.assertNotIn(b"administrator", result.stdout)


    def test_benchmark_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for ssid, channel, suffix, expected in (
                ("TEST_WIFI", "1", ["gateway"], 1),
                ("TEST_WIFI", "44", ["gateway"], 1), ("TEST_WIFI", "36", ["10.0.0.3"], 1),
                ("TEST_WIFI", "44", ["10.0.0.3", "1"], 1), ("TEST_WIFI", "44", ["gateway", "10"], 1),
                ("TEST_WIFI", "44", ["gateway", "--bssid", "02:00:00:00:00:01"], 1),
                ("TEST_WIFI", "44", ["gateway", "5", "--bssid", "02:00:00:00:00:01"], 1),
                ("TEST_WIFI", "44", ["gateway", "--bssid", "01:00:00:00:00:01"], 2),
                ("TEST_WIFI", "44", [], 2), ("TEST_WIFI", "44", ["all"], 2),
                ("TEST_WIFI", "44", ["bad-ip"], 2), ("TEST_WIFI", "44", ["127.0.0.1"], 2),
                ("TEST_WIFI", "44", ["224.0.0.1"], 2), ("TEST_WIFI", "44", ["gateway", "0"], 2),
                ("TEST_WIFI", "44", ["gateway", "11"], 2), ("TEST_WIFI", "44", ["gateway", "1x"], 2),
                ("TEST_WIFI", "44", ["gateway", ""], 2), ("TEST_WIFI", "44", ["gateway", "5", "x"], 2),
                ("TEST_WIFI", "149", ["gateway"], 1), ("TEST_WIFI", "auto", ["gateway"], 2), ("TEST_WIFI", "52", ["gateway"], 2),
                ("test-ssid", "44", ["gateway"], 1), ("Guest Wi-Fi", "44", ["10.0.0.3", "5"], 1),
                ("", "44", ["gateway"], 2),
            ):
                for command in ("fw-bench", "fw40-bench", "vht40-bench", "vht80-bench", "auto-bench"):
                    with self.subTest(binary=binary, command=command, ssid=ssid, channel=channel, suffix=suffix):
                        result = subprocess.run(
                            [root / "build" / binary, command, "unused", ssid, channel, *suffix],
                            stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                        self.assertEqual(result.returncode,
                                         1 if command == "auto-bench" and channel == "auto" else
                                         2 if command.startswith("vht") and channel == "1" else expected)
                        self.assertNotIn(b"interface_claimed", result.stdout)
                        self.assertNotIn(b"administrator", result.stdout)

    def test_bench_peer_requires_token_and_counts_once(self):
        peer = subprocess.Popen([sys.executable, Path(__file__).with_name("bench-peer.py"),
                                 "0", "127.0.0.1", "1"],
                                stdout=subprocess.PIPE, text=True)
        try:
            port = int(peer.stdout.readline().split()[-1])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.connect(("127.0.0.1", port))

                def ask(kind, token, a=0, b=0, c=0, size=28, magic=0x54325542, wait=2, run=7):
                    client.settimeout(wait)
                    client.send(struct.pack("!7I", magic, kind, run, token, a, b, c).ljust(size, b"\0"))
                    try:
                        return struct.unpack("!7I", client.recv(2048)[:28])
                    except TimeoutError:
                        return None

                token = ask(1, 0)[3]
                self.assertIsNone(ask(1, 0, magic=1, wait=0.1))
                self.assertIsNone(ask(4, token ^ 1, 100, 1400, 1000, wait=0.1))  # No reflection.
                self.assertIsNone(ask(3, token ^ 1, wait=0.1))
                for bad in ((60001, 1400, 1000), (100, 9000, 1000), (100, 1400, 0), (0, 1400, 1000)):
                    self.assertIsNone(ask(4, token, *bad, wait=0.1))
                for sequence, size in ((0, 1400), (1, 1400), (1, 1400), (2, 100), (1 << 22, 1400)):
                    self.assertIsNone(ask(2, token, sequence, size=size, wait=0.05))
                self.assertEqual(ask(3, token)[1:5], (0x83, 7, token, 2))
                first = ask(4, token, 50, 1400, 1000000)
                self.assertEqual(first[1:5], (0x84, 7, token, 0))
                received = 1
                client.settimeout(0.3)
                try:
                    while client.recv(2048):
                        received += 1
                except TimeoutError:
                    pass
                self.assertLessEqual(received, 5)  # The peer's 1 Mbit/s replaces the request.
                self.assertEqual(ask(5, token)[1:5], (0x85, 7, token, received))
                self.assertEqual(ask(4, token, 30000, 1400, 1000, run=8)[1], 0x84)
                answer = ask(1, 0, run=9)  # A new run ends the abandoned download.
                for _ in range(200):
                    if answer[1] != 0x84:
                        break
                    answer = struct.unpack("!7I", client.recv(2048)[:28])
                self.assertEqual(answer[1:4], (0x81, 9, token))
        finally:
            peer.terminate()
            peer.communicate()


    def test_owe_flag_validation(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for args in (
                ["wpa-test", "unused", "OweNet", "36", "--owe", "--open"],
                ["wpa-test", "unused", "OweNet", "36", "--owe", "--wpa3"],
                ["wpa-test", "unused", "OweNet", "36", "--owe", "--pmf", "off"],
                ["wpa-test", "unused", "OweNet", "36", "--owe", "--eap", "peap", "--identity", "a"],
                ["ap-test", "unused", "OweAp", "36", "--owe", "--open"],
                ["ap-local", "unused", "OweAp", "36", "--owe", "--pmf", "off"],
                ["ap-local", "unused", "OweAp", "36", "--owe", "--wpa3"],
                ["ap-local", "unused", "OweAp", "36", "--owe-transition", "HiddenOwe"],
                ["ap-local", "unused", "OweAp", "36", "--open", "--owe-transition", "OweAp"],
                ["ap-local", "unused", "MyAP", "36", "--extra-ssid", "MyAP"],
                ["ap-local", "unused", "MyAP", "36", "--extra-ssid", "Guest", "--hw-crypto"],
                ["ap-local", "unused", "MyAP", "36", "--open", "--owe-transition", "HiddenOwe", "--extra-ssid", "Guest"],
                ["ap-local", "unused", "MyAP", "36", "--sta-rate-limit", "1000001"],
                ["ap-local", "unused", "MyAP", "36", "--dhcp-range", "192.168.77.1-192.168.77.10"],
                ["ap-local", "unused", "MyAP", "36", "--dhcp-range", "192.168.77.20-192.168.77.10"],
                ["ap-local", "unused", "MyAP", "36", "--dhcp-lease", "29"],
                ["ap-local", "unused", "MyAP", "36", "--dhcp-dns", "255.255.255.255"],
                ["ap-share-test", "unused", "MyAP", "36", "3", "--dhcp-dns", "1.1.1.1"],
                ["wpa-test", "unused", "TestNet", "36", "--acs"],
                ["wpa-test", "unused", "TestNet", "36", "--extra-ssid", "Guest"],
                ["wpa-test", "unused", "TestNet", "36", "--sta-rate-limit", "100"],
                ["ap-local", "unused", "OpenAp", "36", "--open", "--owe-transition", "HiddenOwe", "--hw-crypto"],
                ["ap-local", "unused", "FtAp", "36", "--open", "--ft"],
                ["ap-local", "unused", "FtAp", "36", "--owe", "--ft"],
                ["ap-local", "unused", "FtAp", "36", "--wpa1", "--ft"],
                ["p2p-go", "unused", "FtGo", "36", "--ft"],
                ["ap-local", "unused", "WpsAp", "36", "--open", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--owe", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--wpa3", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--wpa1", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--wep", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--wpa2-wpa3", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--ft", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--pmf", "required", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--extra-ssid", "Guest", "--wps-registrar"],
                ["ap-local", "unused", "OweAp", "36", "--owe", "--owe-transition", "OpenName"],
                ["ap-share-test", "unused", "WpsAp", "36", "3", "--wps-registrar"],
                ["p2p-go", "unused", "WpsGo", "36", "--wps-registrar"],
                ["wpa-test", "unused", "WpsSta", "36", "--wps-registrar"],
                ["ap-local", "unused", "WpsAp", "36", "--wps-registrar", "--wps-pbc"],
                ["ap-local", "unused", "AnqpAp", "36", "--anqp-domain", ""],
                ["ap-local", "unused", "AnqpAp", "36", "--anqp-domain", ".bad.org"],
                ["ap-local", "unused", "AnqpAp", "36", "--anqp-domain", "bad..org"],
                ["p2p-go", "unused", "AnqpGo", "36", "--anqp-domain", "lab.example.org"],
                ["wpa-test", "unused", "AnqpSta", "36", "--anqp-domain", "lab.example.org"],
                ["ap-local", "unused", "MyAP", "auto", "--ap-width", "80", "--csa", "10:52"],
            ):
                result = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 2, (binary, args))
                self.assertNotIn(b"interface_claimed", result.stdout)
            # Valid advanced AP flags pass CLI parsing and reach libusb open (never exit 2).
            for args in (
                ["ap-test", "unused", "OweAp", "36", "--owe"],
                ["ap-local", "unused", "OweAp", "auto", "--owe", "--ap-width", "80"],
                ["ap-local", "unused", "OpenAp", "36", "--open", "--owe-transition", "HiddenOwe"],
                ["ap-local", "unused", "FtAp", "36", "--ft"],
                ["ap-test", "unused", "FtAp", "36", "--wpa3", "--ft"],
                ["ap-local", "unused", "WpsAp", "36", "--wps-registrar"],
                ["ap-test", "unused", "WpsAp", "36", "--wps-registrar"],
                ["ap-local", "unused", "AnqpAp", "36", "--open", "--anqp-domain", "lab.example.org"],
                ["ap-test", "unused", "AnqpAp", "36", "--anqp-domain", "lab.example.org"],
                ["ap-local", "unused", "MainAp", "36", "--open", "--extra-ssid", "GuestAp",
                 "--sta-rate-limit", "2048", "--wds", "--dhcp-range", "192.168.77.10-192.168.77.50",
                 "--dhcp-lease", "1200", "--dhcp-dns", "1.1.1.1", "--acs"],
            ):
                result = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertNotEqual(result.returncode, 2, (binary, args, result.stderr))
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_anqp_tdls_and_eap_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for args in (
                ["anqp-scan", "unused", "36"],
                ["anqp-scan", "unused", "52", "02:00:00:00:00:01"],
                ["anqp-scan", "unused", "36", "01:00:00:00:00:01"],
                ["anqp-scan", "unused", "36", "00:00:00:00:00:00"],
                ["anqp-scan", "unused", "36", "02:00:00:00:00:01", "--bssid", "02:00:00:00:00:02"],
                ["monitor", "unused", "36", "1", "unused", "--anqp"],
                ["wpa-test", "unused", "Net", "36", "--anqp"],
                ["ap-test", "unused", "Net", "36", "--tdls-peer", "02:00:00:00:00:03"],
                ["wpa-test", "unused", "Net", "36", "--open", "--tdls-peer", "02:00:00:00:00:03"],
                ["wpa-test", "unused", "Net", "36", "--tdls-peer", "01:00:00:00:00:03"],
                ["wpa-test", "unused", "Net", "36", "--tdls-peer", "bad"],
                ["wpa-test", "unused", "Net", "36", "--eap", "pwd"],
            ):
                result = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 2, (binary, args))
                self.assertNotIn(b"interface_claimed", result.stdout)
            # Valid --eap pwd, --phase2 auth=GTC/MD5, and --tdls-peer stop at the hidden prompt (exit 1).
            for args in (
                ["wpa-test", "unused", "Corp", "36", "--eap", "pwd", "--identity", "alice"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "peap", "--identity", "alice", "--phase2", "auth=GTC"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "ttls", "--identity", "alice", "--phase2", "auth=MD5"],
                ["wpa-test", "unused", "Corp", "36", "--tdls-peer", "02:00:00:00:00:03"],
            ):
                result = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(result.returncode, 1, (binary, args))
                self.assertNotIn(b"interface_claimed", result.stdout)

    def test_repeater_and_wds_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            # Valid commands stop before USB at passphrase prompt (no TTY) or fd validation.
            for args in (
                ["repeater", "unused", "UpNet", "LocalNet", "36"],
                ["repeater", "unused", "UpNet", "LocalNet", "--open"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--wds"],
                ["wpa-test", "unused", "MyNet", "36", "--wds"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(res.returncode, 1, (binary, args, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)
            with tempfile.NamedTemporaryFile() as reg:
                reg.write(b"secretpass\n")
                reg.flush()
                fd = reg.fileno()
                # Remap to fd >= 3 via pass_fds (usually already >= 3).
                if fd >= 3:
                    res = subprocess.run(
                        [root / "build" / binary, "repeater", "unused", "UpNet", "LocalNet",
                         "36", "--open", "--ap-passphrase-fd", str(fd)],
                        stdin=subprocess.DEVNULL, pass_fds=(fd,), capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 1, (binary, res.stderr))
                    self.assertNotIn(b"interface_claimed", res.stdout)
            # Invalid repeater / DFS / WDS combinations must fail with exit code 2.
            for args in (
                ["repeater", "unused", "UpNet", "LocalNet", "52"],
                ["repeater", "unused", "UpNet", "LocalNet", "100"],
                ["repeater", "unused", "UpNet", "LocalNet", "144"],
                ["repeater", "unused", "UpNet", "LocalNet", "14"],
                ["repeater", "unused", "", "LocalNet", "36"],
                ["repeater", "unused", "UpNet", "", "36"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--dfs-client"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--ap-open", "--ap-passphrase-fd", "3"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--passphrase-fd", "3", "--ap-passphrase-fd", "3"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--wpa2-wpa3"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--owe"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--wpa3"],
                ["repeater", "unused", "UpNet", "LocalNet", "36", "--csa", "5:44"],
                ["repeater", "unused", "UpNet"],
                ["wpa-test", "unused", "MyNet", "36", "--ap-open"],
                ["wpa-test", "unused", "MyNet", "36", "--ap-passphrase-fd", "3"],
                ["monitor", "unused", "36", "1", "out.pcap", "--wds"],
                ["scan", "unused", "--wds"],
                ["survey", "unused", "36", "1", "--wds"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 2, (binary, args))
                self.assertNotIn(b"interface_claimed", res.stdout)

    def test_mesh_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for args in (
                ["mesh", "unused", "MyMesh", "52"],
                ["mesh", "unused", "MyMesh", "64"],
                ["mesh", "unused", "MyMesh", "100"],
                ["mesh", "unused", "MyMesh", "144"],
                ["mesh", "unused", "MyMesh", "14"],
                ["mesh", "unused", "MyMesh", "36", "--dfs-client"],
                ["mesh", "unused", "", "36"],
                ["mesh", "unused", "X" * 33, "36"],
                ["mesh", "unused", "MyMesh", "36", "86401"],
                ["mesh", "unused", "MyMesh", "36", "--mesh-ip", "224.0.0.1"],
                ["mesh", "unused", "MyMesh", "36", "--mesh-ip", "not-an-ip"],
                ["mesh", "unused", "MyMesh", "36", "--open"],
                ["mesh", "unused", "MyMesh", "36", "--wds"],
                ["mesh", "unused", "MyMesh", "36", "--mesh-ip", "192.168.80.2", "--mesh-ip", "192.168.80.3"],
                ["ibss", "unused", "MyIBSS", "36", "--mesh-ip", "192.168.80.2"],
                ["probe", "--mesh-ip", "192.168.80.2"],
                ["mesh", "unused", "MyMesh"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 2, (binary, args, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)
            help_res = subprocess.run([root / "build" / binary, "--help"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
            self.assertEqual(help_res.returncode, 0)
            self.assertIn(b"mesh FILE MESH_ID CHANNEL", help_res.stdout)

    def test_wpa1_opt_in_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for args in (
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--open"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--wpa3"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--owe"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--ft"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--pmf", "required"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--eap", "peap", "--identity", "alice"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--frag-threshold", "512"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--hw-crypto"],
                ["ap-test", "unused", "OldAp", "6", "--wpa1"],
                ["ap-local", "unused", "OldAp", "6", "--wpa1"],
                ["ap-share-test", "unused", "OldAp", "6", "3", "--wpa1"],
                ["p2p-go", "unused", "OldGo", "6", "--wpa1"],
                ["repeater", "unused", "UpNet", "LocalNet", "6", "--wpa1"],
                ["ibss", "unused", "AdHoc", "6", "--wpa1"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 2, (binary, args, res.stdout, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)
            res = subprocess.run([root / "build" / binary, "wpa-test", "unused", "OldNet", "6", "--wpa1"],
                stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
            self.assertEqual(res.returncode, 1, (binary, res.stdout, res.stderr))
            self.assertIn(b"WARNING: legacy WPA1-TKIP mode enabled by explicit --wpa1 opt-in", res.stdout)
            self.assertNotIn(b"interface_claimed", res.stdout)

    def test_wep_and_expanded_eap_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            boot = subprocess.run([root / "build" / binary, "dpp-bootstrap", "36"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3)
            self.assertEqual(boot.returncode, 0, (binary, boot.stderr))
            dpp_uri = next((ln.strip() for ln in boot.stdout.splitlines() if ln.strip().startswith("DPP:")), "")
            self.assertTrue(dpp_uri.startswith("DPP:") and dpp_uri.endswith(";;"), (binary, boot.stdout))

            for args in (
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--open"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--wpa1"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--wpa3"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--owe"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--ft"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--eap", "peap", "--identity", "alice"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--pmf", "required"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--hw-crypto"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--frag-threshold", "512"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--wps-pbc"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--wps-pin-fd", "3"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--dpp-uri", dpp_uri],
                ["ap-test", "unused", "OldAp", "6", "--wep"],
                ["ap-local", "unused", "OldAp", "6", "--wep"],
                ["ap-share-test", "unused", "OldAp", "6", "3", "--wep"],
                ["repeater", "unused", "UpNet", "LocalNet", "6", "--wep"],
                ["ibss", "unused", "AdHoc", "6", "--wep"],
                ["mesh", "unused", "MyMesh", "6", "--wep"],
                ["p2p-go", "unused", "OldGo", "6", "--wep"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast", "--identity", "alice"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "teap"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "peap", "--identity", "alice", "--pac-file", "/tmp/x.pac"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "teap", "--identity", "alice", "--pac-file", "/tmp/x.pac"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast", "--identity", "alice", "--pac-file"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast", "--identity", "alice", "--pac-file", ""],
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast", "--identity", "alice", "--pac-file", "-"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast", "--identity", "alice", "--pac-file", "blob://foo"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast", "--identity", "alice", "--pac-file", "/tmp/a.pac", "--pac-file", "/tmp/b.pac"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--tdls-peer", "02:11:22:33:44:55"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--tdls-peer", "02:11:22:33:44:55"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--roam-rssi", "-70"],
                ["wpa-test", "unused", "OldNet", "6", "--wpa1", "--roam-rssi", "-70"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--wds"],
                ["wpa-test", "unused", "OldNet", "6", "--wep", "--keylog", "/tmp/wep.keylog"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 2, (binary, args, res.stdout, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)

            # Explicit --wep prints loud warning and stops at hidden prompt without a TTY.
            res = subprocess.run([root / "build" / binary, "wpa-test", "unused", "OldNet", "6", "--wep"],
                stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
            self.assertEqual(res.returncode, 1, (binary, res.stdout, res.stderr))
            self.assertIn(b"WARNING: legacy WEP mode enabled by explicit --wep opt-in (cryptographically broken)", res.stdout)
            self.assertNotIn(b"interface_claimed", res.stdout)

            # --wep rejects invalid keys via --passphrase-fd pipe before any USB access.
            for key in (b"bad!\n", b"012345678z\n", b"0123456789ab\n"):
                rfd, wfd = os.pipe()
                try:
                    os.write(wfd, key)
                    os.close(wfd)
                    wfd = -1
                    res = subprocess.run(
                        [root / "build" / binary, "--passphrase-fd", str(rfd),
                         "wpa-test", "unused", "OldNet", "6", "--wep"],
                        stdin=subprocess.DEVNULL, pass_fds=(rfd,), capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 1, (binary, key, res.stderr))
                    self.assertIn(b"WEP key must be", res.stderr)
                    self.assertNotIn(b"interface_claimed", res.stdout)
                finally:
                    if wfd >= 0:
                        os.close(wfd)
                    os.close(rfd)

            # Expanded 802.1X CLI options stop cleanly at the hidden password prompt (exit 1).
            for args in (
                ["wpa-test", "unused", "Corp", "36", "--eap", "fast", "--identity", "alice",
                 "--pac-file", "/tmp/test.pac", "--phase2", "auth=MSCHAPV2"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "teap", "--identity", "alice"],
                ["wpa-test", "unused", "Corp", "36", "--eap", "teap", "--identity", "alice",
                 "--phase2", "auth=MSCHAPV2"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(res.returncode, 1, (binary, args, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)

    def test_wps_and_dpp_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            # Generate a valid DPP bootstrap URI via dpp-bootstrap.
            boot = subprocess.run([root / "build" / binary, "dpp-bootstrap", "36"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3)
            self.assertEqual(boot.returncode, 0, (binary, boot.stderr))
            dpp_uri = next((ln.strip() for ln in boot.stdout.splitlines() if ln.strip().startswith("DPP:")), "")
            self.assertTrue(dpp_uri.startswith("DPP:") and dpp_uri.endswith(";;"), (binary, boot.stdout))

            # Symlink --pac-file is refused before libusb open.
            with tempfile.TemporaryDirectory() as td:
                target = Path(td) / "real.pac"
                target.write_text("existing")
                link = Path(td) / "link.pac"
                link.symlink_to(target)
                rfd, wfd = os.pipe()
                try:
                    os.write(wfd, b"secret123\n")
                    os.close(wfd)
                    wfd = -1
                    res = subprocess.run(
                        [root / "build" / binary, "--passphrase-fd", str(rfd),
                         "wpa-test", "unused", "Corp", "36", "--eap", "fast",
                         "--identity", "alice", "--pac-file", str(link)],
                        stdin=subprocess.DEVNULL, pass_fds=(rfd,), capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 1, (binary, res.stderr))
                    self.assertIn(b"--pac-file", res.stderr)
                    self.assertNotIn(b"interface_claimed", res.stdout)
                finally:
                    if wfd >= 0:
                        os.close(wfd)
                    os.close(rfd)

            # Conflict & invalid onboarding flags return exit 2.
            for args in (
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--wps-pbc"],
                ["wpa-test", "unused", "Net", "36", "--wps-pin-fd", "2"],
                ["wpa-test", "unused", "Net", "36", "--wps-pin-fd", "3", "--wps-pin-fd", "4"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--wpa3"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--ft"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--wpa1"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--pmf", "required"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--hw-crypto"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--bssid", "02:11:22:33:44:55"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--passphrase-fd", "3"],
                ["wpa-test", "unused", "Net", "36", "--wps-pin-fd", "3", "--pmf", "required"],
                ["wpa-test", "unused", "Net", "36", "--wps-pin-fd", "3", "--hw-crypto"],
                ["wpa-test", "unused", "Net", "36", "--wps-pin-fd", "3", "--bssid", "02:11:22:33:44:55"],
                ["wpa-test", "unused", "Net", "36", "--wps-pin-fd", "3", "--passphrase-fd", "4"],
                ["wpa-test", "unused", "Net", "36", "--wps-pin-fd", "3", "--passphrase-fd", "3"],
                ["ap-local", "unused", "WpsAp", "36", "--wps-registrar", "--wps-pin-fd", "3", "--passphrase-fd", "3"],
                ["ap-test", "unused", "Net", "36", "--wps-pbc"],
                ["ap-test", "unused", "Net", "36", "--dpp-uri", dpp_uri],
                ["wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri, "--dpp-uri", dpp_uri],
                ["wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri, "--wpa3"],
                ["wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri, "--ft"],
                ["wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri, "--pmf", "off"],
                ["wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri, "--hw-crypto"],
                ["wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri, "--bssid", "02:11:22:33:44:55"],
                ["wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri, "--passphrase-fd", "3"],
                ["wpa-test", "unused", "Net", "36", "--wps-pbc", "--dpp-uri", dpp_uri],
                ["dpp-bootstrap", "36", "--wps-pbc"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 2, (binary, args, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)

            # CLI conflict with --monitor-pcap exits 2 WITHOUT creating the capture file.
            with tempfile.TemporaryDirectory() as td:
                pcap = Path(td) / "should_not_exist.pcap"
                res = subprocess.run(
                    [root / "build" / binary, "wpa-test", "unused", "Net", "36", "--wps-pbc", "--wpa3", "--monitor-pcap", str(pcap)],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 2, (binary, res.stderr))
                self.assertFalse(pcap.exists(), (binary, "sidecar file must not be created on CLI error"))

            # Valid --wps-pbc proceeds past CLI to libusb open (no early stub).
            res = subprocess.run(
                [root / "build" / binary, "wpa-test", "unused", "Net", "36", "--wps-pbc"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
            self.assertEqual(res.returncode, 1, (binary, res.stderr))
            self.assertNotIn(b"not yet wired", res.stderr)
            self.assertIn(b"LIBUSB_ERROR_NO_DEVICE", res.stderr)
            self.assertNotIn(b"interface_claimed", res.stdout)

            # Valid --dpp-uri proceeds past CLI to libusb open (no early stub).
            res = subprocess.run(
                [root / "build" / binary, "wpa-test", "unused", "Net", "36", "--dpp-uri", dpp_uri],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
            self.assertEqual(res.returncode, 1, (binary, res.stderr))
            self.assertNotIn(b"not yet wired", res.stderr)
            self.assertIn(b"LIBUSB_ERROR_NO_DEVICE", res.stderr)
            self.assertNotIn(b"interface_claimed", res.stdout)

            # Valid --wps-pin-fd reads 8-digit PIN from a pipe fd (never argv) and proceeds to libusb open.
            rfd, wfd = os.pipe()
            try:
                os.write(wfd, b"12345670\n")
                os.close(wfd)
                wfd = -1
                res = subprocess.run(
                    [root / "build" / binary, "wpa-test", "unused", "Net", "36", "--wps-pin-fd", str(rfd)],
                    stdin=subprocess.DEVNULL, pass_fds=(rfd,), capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 1, (binary, res.stderr))
                self.assertNotIn(b"not yet wired", res.stderr)
                self.assertIn(b"LIBUSB_ERROR_NO_DEVICE", res.stderr)
                self.assertNotIn(b"interface_claimed", res.stdout)
            finally:
                if wfd >= 0:
                    os.close(wfd)
                os.close(rfd)

    def test_passpoint_realm_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            bad_cases = (
                ["scan", "unused", "--passpoint-realm", "corp.example"],  # missing --anqp
                ["scan", "unused", "--anqp", "--passpoint-realm"],
                ["scan", "unused", "--anqp", "--passpoint-realm", ""],
                ["scan", "unused", "--anqp", "--passpoint-realm", ".corp.example"],
                ["scan", "unused", "--anqp", "--passpoint-realm", "corp.example."],
                ["scan", "unused", "--anqp", "--passpoint-realm", "bad realm"],
                ["scan", "unused", "--anqp", "--passpoint-realm", "a;b.example"],
                ["scan", "unused", "--anqp", "--passpoint-realm", "a.example", "--passpoint-realm", "b.example"],
                ["wpa-test", "unused", "Net", "36", "--passpoint-realm", "corp.example"],
                ["probe", "--passpoint-realm", "corp.example"],
                ["anqp-scan", "unused", "52", "02:11:22:33:44:55", "--passpoint-realm", "corp.example"],
                ["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-realm", ""],
            )
            for args in bad_cases:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 2, (binary, args, res.stderr))
                    self.assertNotIn(b"interface_claimed", res.stdout)
            for args in (
                ["scan", "unused", "--anqp", "--passpoint-realm", "corp.example"],
                ["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-realm", "CORP.EXAMPLE"],
            ):
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([root / "build" / binary, *args],
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                    self.assertEqual(res.returncode, 1, (binary, args, res.stderr))
                    self.assertNotIn(b"interface_claimed", res.stdout)

    def test_ft_arguments(self):
        root = Path(__file__).resolve().parents[1]
        for binary in ("t2u", "t2u-sanitized"):
            for args in (
                ["wpa-test", "unused", "Net", "36", "--ft", "--open"],
                ["wpa-test", "unused", "Net", "36", "--ft", "--owe"],
                ["probe", "--ft"],
                ["p2p-go", "unused", "Net", "36", "--ft"],
            ):
                res = subprocess.run([root / "build" / binary, *args],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 2, (binary, args, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)
            # --ft combined with --eap peap --identity is accepted past CLI validation.
            rfd, wfd = os.pipe()
            try:
                os.write(wfd, b"secret-eap-pass\n")
                os.close(wfd)
                wfd = -1
                res = subprocess.run(
                    [root / "build" / binary, "wpa-test", "unused", "Corp", "36",
                     "--ft", "--eap", "peap", "--identity", "alice", "--passphrase-fd", str(rfd)],
                    stdin=subprocess.DEVNULL, pass_fds=(rfd,), capture_output=True, timeout=5)
                self.assertNotEqual(res.returncode, 2, (binary, res.stdout, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)
            finally:
                if wfd >= 0:
                    os.close(wfd)
                os.close(rfd)

            # Valid AP --wps-registrar --wps-pin-fd reads 8-digit PIN from pipe and stops at passphrase prompt (exit 1).
            rfd, wfd = os.pipe()
            try:
                os.write(wfd, b"12345670\n")
                os.close(wfd)
                wfd = -1
                res = subprocess.run(
                    [root / "build" / binary, "ap-local", "unused", "WpsAp", "36",
                     "--wps-registrar", "--wps-pin-fd", str(rfd)],
                    stdin=subprocess.DEVNULL, pass_fds=(rfd,), capture_output=True, start_new_session=True, timeout=3)
                self.assertEqual(res.returncode, 1, (binary, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)
                self.assertNotIn(b"not yet wired", res.stderr)
            finally:
                if wfd >= 0:
                    os.close(wfd)
                os.close(rfd)


    def test_karma_and_lookalike_arguments(self):
        root = Path(__file__).resolve().parents[1]

        def make_beacon(ssid, bssid, channel, capability, rsn=b""):
            frame = bytearray(36)
            frame[0] = 0x80
            frame[4:10] = b"\xff" * 6
            frame[10:16] = bssid
            frame[16:22] = bssid
            frame[22:24] = struct.pack("<H", 0x1230)
            frame[32:34] = struct.pack("<H", 100)
            frame[34:36] = struct.pack("<H", capability)
            frame += bytes([0, len(ssid)]) + ssid
            frame += bytes([1, 8]) + bytes([0x82, 0x84, 0x8b, 0x96, 12, 24, 48, 108])
            frame += bytes([3, 1, channel]) + rsn
            return bytes(frame)

        def make_pcap(frame, radiotap=False):
            packet = (b"\x00\x00\x08\x00\x00\x00\x00\x00" + frame) if radiotap else frame
            header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535,
                                 127 if radiotap else 105)
            record = struct.pack("<IIII", 0, 0, len(packet), len(packet))
            return header + record + packet

        rsn_psk = bytes([48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4,
                         1, 0, 0, 15, 172, 2, 0, 0])
        open_beacon = make_beacon(b"OpenNet", bytes([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]), 6, 0x0401)
        wpa2_beacon = make_beacon(b"CloneNet", bytes([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
                                  6, 0x0411, rsn_psk)
        with tempfile.TemporaryDirectory() as directory:
            open_pcap = Path(directory) / "open.pcap"
            open_pcap.write_bytes(make_pcap(open_beacon))
            wpa2_pcap = Path(directory) / "wpa2.pcap"
            wpa2_pcap.write_bytes(make_pcap(wpa2_beacon))
            rt_pcap = Path(directory) / "rt-open.pcap"
            rt_pcap.write_bytes(make_pcap(open_beacon, radiotap=True))
            bad_pcap = Path(directory) / "bad.pcap"
            bad_pcap.write_bytes(b"not a pcap at all")
            open_hex = open_beacon.hex()
            for binary in ("t2u", "t2u-sanitized"):
                exe = str(root / "build" / binary)
                help_result = subprocess.run([exe, "--help"], stdin=subprocess.DEVNULL,
                    capture_output=True, timeout=3)
                self.assertEqual(help_result.returncode, 0)
                self.assertIn(b"karma FILE CHANNEL [SECONDS]", help_result.stdout)
                self.assertIn(b"lookalike-ap FILE PCAP [SSID] [CHANNEL]", help_result.stdout)
                self.assertIn(b"--ap-bssid", help_result.stdout)
                self.assertIn(b"--clone-pcap", help_result.stdout)

                bad_cases = (
                    ["karma"],
                    ["karma", "unused"],
                    ["karma", "unused", "0"],
                    ["karma", "unused", "14"],
                    ["karma", "unused", "52"],
                    ["karma", "unused", "6", "-1"],
                    ["karma", "unused", "6", "86401"],
                    ["karma", "unused", "6", "1x"],
                    ["karma", "unused", "6", "0", "--ssid"],
                    ["karma", "unused", "6", "0", "--ssid", ""],
                    ["karma", "unused", "6", "0", "--ssid", "x" * 33],
                    ["karma", "unused", "6", "0", "--ssid", "A", "--ssid", "B"],
                    ["karma", "unused", "6", "0", "--bssid", "01:11:22:33:44:55"],
                    ["karma", "unused", "6", "0", "--bssid", "00:00:00:00:00:00"],
                    ["karma", "unused", "6", "0", "--bssid", "bad"],
                    ["karma", "unused", "6", "0", "--width", "40"],
                    ["karma", "unused", "6", "0", "--rate", "54"],
                    ["karma", "unused", "6", "0", "--rate", "-1"],
                    ["karma", "unused", "6", "0", "--max-ssids", "0"],
                    ["karma", "unused", "6", "0", "--max-ssids", "257"],
                    ["karma", "unused", "6", "0", "--beacon-interval", "5"],
                    ["karma", "unused", "6", "0", "--rate-limit", "-1"],
                    ["karma", "unused", "6", "0", "--rate-limit", "3600001"],
                    ["ap-local", "unused", "Net", "36", "--privacy"],
                    ["wpa-test", "unused", "Net", "36", "--ssid", "Home"],
                    ["ap-local", "unused", "Net", "36", "--ap-bssid", "01:11:22:33:44:55"],
                    ["ap-local", "unused", "Net", "36", "--ap-bssid", "00:00:00:00:00:00"],
                    ["ap-local", "unused", "Net", "36", "--ap-bssid", "02:11:22:33:44"],
                    ["ap-local", "unused", "Net", "36", "--ap-bssid"],
                    ["wpa-test", "unused", "Net", "36", "--ap-bssid", "02:11:22:33:44:55"],
                    ["wpa-test", "unused", "Net", "36", "--clone-pcap", str(open_pcap)],
                    ["wpa-test", "unused", "Net", "36", "--clone-hex", open_hex],
                    ["ap-local", "unused", "--clone-pcap", str(Path(directory) / "missing.pcap")],
                    ["ap-local", "unused", "--clone-pcap", str(bad_pcap)],
                    ["ap-local", "unused", "--clone-hex", "80000000"],
                    ["ap-local", "unused", "--clone-hex", "zz"],
                    ["ap-local", "unused", "--clone-ssid"],
                    ["ap-local", "unused", "--clone-bssid", "--clone-pcap", str(open_pcap)],
                    ["ap-local", "unused", "--clone-channel", "6"],
                    ["ap-local", "unused", "--clone-channel", "99", "--clone-pcap", str(open_pcap)],
                    ["lookalike-ap"],
                    ["lookalike-ap", "unused"],
                    ["lookalike-ap", "unused", str(Path(directory) / "missing.pcap")],
                    ["lookalike-ap", "unused", str(bad_pcap)],
                    ["lookalike-ap", "unused", str(open_pcap), "Net", "36", "extra"],
                    ["lookalike-ap", "unused", str(open_pcap), "Net", "52"],
                )
                for args in bad_cases:
                    with self.subTest(binary=binary, args=args):
                        res = subprocess.run([exe, *args], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=5)
                        self.assertEqual(res.returncode, 2, (binary, args, res.stdout, res.stderr))
                        self.assertNotIn(b"interface_claimed", res.stdout)

                valid_cases = (
                    ["karma", "unused", "6"],
                    ["karma", "unused", "6", "0"],
                    ["karma", "unused", "6", "30", "--json"],
                    ["karma", "unused", "36", "0", "--ssid", "Home",
                     "--bssid", "02:11:22:33:44:55", "--privacy", "--beacon",
                     "--beacon-interval", "500", "--max-ssids", "8",
                     "--rate-limit", "250", "--width", "20", "--rate", "4", "--json"],
                    ["ap-local", "unused", "Net", "36", "--open",
                     "--ap-bssid", "02:11:22:33:44:55"],
                    ["ap-local", "unused", "--clone-pcap", str(open_pcap)],
                    ["ap-local", "unused", "Net", "--clone-pcap", str(open_pcap)],
                    ["ap-local", "unused", "Net", "36", "--clone-pcap", str(open_pcap)],
                    ["ap-local", "unused", "--clone-pcap", str(open_pcap), "--open"],
                    ["ap-local", "unused", "--clone-pcap", str(open_pcap), "--clone-channel", "11"],
                    ["ap-local", "unused", "--clone-pcap", str(open_pcap),
                     "--clone-ssid", "--clone-bssid", "--clone-security"],
                    ["ap-local", "unused", "--clone-hex", open_hex],
                    ["ap-test", "unused", "--clone-pcap", str(open_pcap)],
                    ["lookalike-ap", "unused", str(open_pcap)],
                    ["lookalike-ap", "unused", str(rt_pcap)],
                    ["lookalike-ap", "unused", str(open_pcap), "MySSID", "36"],
                    ["lookalike-ap", "unused", str(open_pcap), "--open"],
                )
                for args in valid_cases:
                    with self.subTest(binary=binary, args=args):
                        res = subprocess.run([exe, *args], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=5)
                        self.assertEqual(res.returncode, 1, (binary, args, res.stdout, res.stderr))
                        self.assertNotIn(b"interface_claimed", res.stdout)
                        self.assertIn(b"LIBUSB_ERROR_NO_DEVICE", res.stderr)
                        if args[0] == "lookalike-ap" or "--clone-pcap" in args or "--clone-hex" in args:
                            self.assertIn(b"lookalike: bssid=", res.stdout)

                res = subprocess.run([exe, "lookalike-ap", "unused", str(open_pcap)],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
                self.assertIn(b"lookalike: bssid=02:aa:bb:cc:dd:ee", res.stdout)
                self.assertIn(b'ssid="OpenNet"', res.stdout)
                self.assertIn(b"channel=6", res.stdout)
                self.assertIn(b"security=Open", res.stdout)
                res = subprocess.run([exe, "lookalike-ap", "unused", str(open_pcap),
                    "Override", "36"], stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
                self.assertIn(b'ssid="Override"', res.stdout)
                self.assertIn(b"channel=36", res.stdout)

                # WPA2 clone requires the passphrase through the existing fd flow.
                rfd, wfd = os.pipe()
                try:
                    os.write(wfd, b"testpassword\n")
                    os.close(wfd)
                    wfd = -1
                    res = subprocess.run([exe, "lookalike-ap", "unused", str(wpa2_pcap),
                        "--passphrase-fd", str(rfd)], stdin=subprocess.DEVNULL, pass_fds=(rfd,),
                        capture_output=True, timeout=5)
                    self.assertEqual(res.returncode, 1, (binary, res.stdout, res.stderr))
                    self.assertIn(b"security=WPA2-PSK", res.stdout)
                    self.assertIn(b"LIBUSB_ERROR_NO_DEVICE", res.stderr)
                    self.assertNotIn(b"testpassword", res.stdout + res.stderr)
                finally:
                    if wfd >= 0:
                        os.close(wfd)
                    os.close(rfd)

    def test_frame_lab_arguments(self):
        root = Path(__file__).resolve().parents[1]
        mac_a = "02:11:22:33:44:55"
        mac_b = "02:aa:bb:cc:dd:ee"
        mac_c = "02:de:ad:be:ef:01"
        with tempfile.TemporaryDirectory(prefix="t2u-lab-cli-") as directory:
            raw_mgmt = Path(directory) / "mgmt.bin"
            raw_mgmt.write_bytes(b"\x08\x01" + bytes(28))
            raw_rts = Path(directory) / "rts.bin"
            raw_rts.write_bytes(b"\xb4\x00" + bytes(14))
            ssid_list = Path(directory) / "ssids.txt"
            ssid_list.write_text("Alpha\nBeta Wi-Fi\nGamma-3\n", encoding="utf-8")
            empty_list = Path(directory) / "empty.txt"
            empty_list.write_text("\n\n", encoding="utf-8")
            long_list = Path(directory) / "long.txt"
            long_list.write_text("x" * 33 + "\n", encoding="utf-8")

            for binary in ("t2u", "t2u-sanitized"):
                bad_cases = (
                    # deauth / teardown
                    ["deauth"], ["teardown"],
                    ["deauth", "unused", "52", mac_a, mac_b],              # DFS
                    ["deauth", "unused", "14", mac_a, mac_b],              # ch14 non-managed
                    ["deauth", "unused", "0", mac_a, mac_b],
                    ["deauth", "unused", "1", "bad-mac", mac_b],
                    ["deauth", "unused", "1", "00:00:00:00:00:00", mac_b],
                    ["deauth", "unused", "1", mac_a, "ff:ff:ff:ff:ff:ff", "65536"],  # reason > u16
                    ["deauth", "unused", "1", mac_a, mac_b, "3", "-1"],
                    ["deauth", "unused", "1", mac_a, mac_b, "3", "1", "0x10"],
                    ["deauth", "unused", "1", mac_a, mac_b, "3", "1", "0", "extra"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--src", "bad"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--src"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--seq", "4096"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--frag", "16"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--duration", "65536"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--width", "160"],
                    ["deauth", "unused", "11", mac_a, mac_b, "--width", "40+"],  # ch11 cannot do HT40+
                    ["deauth", "unused", "36", mac_a, mac_b, "--rate", "0"],    # CCK rate on 5G
                    ["deauth", "unused", "1", mac_a, mac_b, "--unknown"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--dfs-client"],
                    ["deauth", "unused", "1", mac_a, mac_b, "--bssid", mac_c],
                    # nav-test
                    ["nav-test", "unused", "52", "100"],
                    ["nav-test", "unused", "1", "65536"],
                    ["nav-test", "unused", "1", "100", "-1"],
                    ["nav-test", "unused", "1", "100", "1", "x"],
                    ["nav-test", "unused", "1", "100", "1", "0", "extra"],
                    ["nav-test", "unused", "1", "100", "--type", "bad"],
                    ["nav-test", "unused", "1", "100", "--type"],
                    ["nav-test", "unused", "1", "100", "--ra", "00:00:00:00:00:00"],
                    ["nav-test", "unused", "1", "100", "--ta", "zz"],
                    # beacon-gen
                    ["beacon-gen", "unused", "", "1"],
                    ["beacon-gen", "unused", "x" * 33, "1"],
                    ["beacon-gen", "unused", "Lab", "52"],
                    ["beacon-gen", "unused", "Lab", "14"],
                    ["beacon-gen", "unused", "Lab", "1", "0", "0", "extra"],
                    ["beacon-gen", "unused", "Lab", "1", "abc"],
                    ["beacon-gen", "unused", "Lab", "1", "--bssid", "00:00:00:00:00:00"],
                    ["beacon-gen", "unused", "Lab", "1", "--bssid", "ff:ff:ff:ff:ff:ff"],
                    ["beacon-gen", "unused", "Lab", "1", "--ssid-list", str(empty_list)],
                    ["beacon-gen", "unused", "Lab", "1", "--ssid-list", str(long_list)],
                    ["beacon-gen", "unused", "Lab", "1", "--ssid-list", "/nonexistent/ssid-list"],
                    ["beacon-gen", "unused", "Lab", "1", "--ssid-list"],
                    ["beacon-gen", "unused", "Lab", "36", "--width", "80", "--rate", "0"],  # CCK on 5G
                    # auth-stress
                    ["auth-stress", "unused", "bad", "1"],
                    ["auth-stress", "unused", "ff:ff:ff:ff:ff:ff", "1"],
                    ["auth-stress", "unused", mac_a, "52"],
                    ["auth-stress", "unused", mac_a, "1", "--ssid", ""],
                    ["auth-stress", "unused", mac_a, "1", "--ssid", "x" * 33],
                    ["auth-stress", "unused", mac_a, "1", "--src", "not-a-mac"],
                    ["auth-stress", "unused", mac_a, "1", "1", "0", "extra"],
                    ["auth-stress", "unused", mac_a, "1", "--assoc", "--unknown"],
                    # btm-steer
                    ["btm-steer", "unused", "52", mac_a, mac_b],
                    ["btm-steer", "unused", "1", "bad", mac_b],
                    ["btm-steer", "unused", "1", "01:00:00:00:00:01", mac_b],
                    ["btm-steer", "unused", "1", mac_a, "bad"],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "--disassoc-timer", "65536"],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "--valid-interval", "256"],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "--candidate", "bad"],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "--candidate", f"{mac_c},0"],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "--candidate"],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "0", "0", "extra"],
                    # eapol-logoff
                    ["eapol-logoff", "unused", "52", mac_a, mac_b],
                    ["eapol-logoff", "unused", "1", "bad", mac_b],
                    ["eapol-logoff", "unused", "1", mac_a, "00:00:00:00:00:00"],
                    ["eapol-logoff", "unused", "1", mac_a, mac_b, "--eapol-version", "256"],
                    ["eapol-logoff", "unused", "1", mac_a, mac_b, "--src", "bad"],
                    ["eapol-logoff", "unused", "1", mac_a, mac_b, "1", "0", "extra"],
                    # Per-frame --set-* overrides on inject / inject-test and rejected elsewhere
                    ["inject", "unused", "52", str(raw_mgmt), "--set-ra", mac_a],
                    ["inject", "unused", "14", str(raw_mgmt), "--set-ra", mac_a],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-ta", "bad"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-ra", "00:00:00:00:00:00x"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-seq", "4096"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-seq", "-1"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-seq", ""],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-frag", "16"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-duration", "65536"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-duration"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-addr4"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-seq-fixed"],
                    ["inject", "unused", "1", str(raw_mgmt), "--set-ra", mac_a, "--rate", "4"],
                    ["inject-test", "unused", "Lab", "1", str(raw_mgmt), "4", "1", "--set-seq", "5000"],
                    ["inject-test", "unused", "Lab", "1", str(raw_mgmt), "4", "1", "--set-frag", "16"],
                    ["monitor-inject", "unused", "1", "none", "--set-ra", mac_a],
                    ["deauth", "unused", "1", mac_a, mac_b, "--set-ra", mac_c],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "--set-seq", "1"],
                )
                # Remove --rate 4 bad case entry that is valid (OFDM rate 4 IS valid on 2.4G).
                bad_cases = tuple(c for c in bad_cases if c != ["deauth", "unused", "1", mac_a, mac_b, "--rate", "4"])

                for args in bad_cases:
                    with self.subTest(binary=binary, args=args):
                        res = subprocess.run([root / "build" / binary, *args],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            start_new_session=True, timeout=3)
                        self.assertEqual(res.returncode, 2, (binary, args, res.stderr))
                        self.assertNotIn(b"interface_claimed", res.stdout)

                # Valid CLI combinations must pass argument validation (never exit 2).
                # Without a plugged adapter they fail at USB open (exit 1).
                good_cases = (
                    ["deauth", "unused", "1", mac_a, mac_b],
                    ["teardown", "unused", "36", mac_a, "ff:ff:ff:ff:ff:ff", "7", "3", "50",
                     "--disassoc", "--src", mac_c, "--rate", "6", "--width", "20",
                     "--seq", "4095", "--frag", "3", "--duration", "1000"],
                    ["deauth", "unused", "6", mac_a, mac_b, "3", "2", "10", "--width", "40+"],
                    ["deauth", "unused", "36", mac_a, mac_b, "--width", "80", "--rate", "44"],
                    ["nav-test", "unused", "1", "1000"],
                    ["nav-test", "unused", "36", "200", "3", "50", "--type", "cts", "--ra", mac_a],
                    ["nav-test", "unused", "44", "300", "--type", "cts2self", "--ta", mac_a, "--width", "40+"],
                    ["beacon-gen", "unused", "LabNet", "1", "4", "20"],
                    ["beacon-gen", "unused", "LabNet", "36", "--probe-resp", "--bssid", mac_a,
                     "--privacy", "--rsn", "--channel-ie", "--width", "40", "--rate", "12"],
                    ["beacon-gen", "unused", "LabNet", "6", "--ssid-list", str(ssid_list), "--sweep", "--hidden"],
                    ["beacon-gen", "unused", "LabNet", "44", "0", "100", "--sweep", "--width", "40+"],
                    ["auth-stress", "unused", mac_a, "1", "10", "20", "--assoc", "--src", mac_c, "--ssid", "LabNet"],
                    ["auth-stress", "unused", mac_a, "36", "--both", "--rotate-mac", "--rate", "6"],
                    ["btm-steer", "unused", "1", mac_a, mac_b, "5", "50",
                     "--disassoc-imminent", "--disassoc-timer", "100", "--valid-interval", "200",
                     "--candidate", f"{mac_c},36,0", "--candidate", f"{mac_a},6"],
                    ["eapol-logoff", "unused", "1", mac_a, mac_b, "2", "50", "--src", mac_c, "--eapol-version", "2"],
                    ["inject", "unused", "1", str(raw_mgmt), "6", "3", "10", "20",
                     "--set-ra", mac_a, "--set-ta", mac_b, "--set-bssid", mac_c,
                     "--set-seq", "4095", "--set-frag", "2", "--set-duration", "1000"],
                    ["inject", "unused", "1", str(raw_mgmt), "4", "2", "0", "20", "--set-seq", "10", "--set-seq-fixed", "--ack"],
                    ["inject", "unused", "36", str(raw_rts), "6", "1", "0", "20",
                     "--set-ta", mac_a, "--set-ra", mac_b],
                    ["inject-test", "unused", "LabNet", "1", str(raw_mgmt), "6", "2",
                     "--bssid", mac_c, "--set-seq", "100", "--set-ta", mac_a],
                )
                for args in good_cases:
                    with self.subTest(binary=binary, good=args):
                        res = subprocess.run([root / "build" / binary, *args],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            start_new_session=True, timeout=3)
                        self.assertEqual(res.returncode, 1, (binary, args, res.stderr))
                        self.assertNotIn(b"interface_claimed", res.stdout)


if __name__ == "__main__":
    unittest.main()
