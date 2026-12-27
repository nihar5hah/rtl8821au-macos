#!/usr/bin/env python3
"""Offline tests for scripts/t2u-passpoint.py and t2u --passpoint-cred CLI validation."""

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "t2u-passpoint.py"

sys.path.insert(0, str(ROOT / "scripts"))
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("t2u_passpoint", SCRIPT)
pp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pp)


def run_helper(*args, expect_rc=0, env=None):
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True, text=True, timeout=10, env=env,
    )
    if expect_rc is not None and proc.returncode != expect_rc:
        raise AssertionError(
            f"t2u-passpoint {args} rc={proc.returncode} (want {expect_rc})\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def synthetic_anqp(realm_entries=None, domains=None, roaming=None):
    return {
        "type": "anqp",
        "bssid": "02:11:22:33:44:55",
        "interworking": True,
        "anqp_advertised": True,
        "nai_realms": realm_entries if realm_entries is not None else [
            {"realm": "corp.example", "eap_methods": [25, 13, 21, 52],
             "auth": {"25": [{"type": 3, "value": 26}], "13": [{"type": 5, "value": 6}]}},
            {"realm": "partner.net;edu.partner.net", "eap_methods": ["teap", "peap"]},
        ],
        "domains": domains if domains is not None else ["wifi.corp.example"],
        "roaming_consortium": roaming if roaming is not None else ["5a03bd"],
        "anqp": {
            "nai_realms": realm_entries if realm_entries is not None else [
                {"realm": "corp.example", "eap_methods": ["peap", "tls", "ttls", "pwd"],
                 "auth": {"peap": [{"type": 3, "value": 26}], "tls": [{"type": 5, "value": 6}]}},
                {"realm": "partner.net;edu.partner.net", "eap_methods": ["teap", "peap"]},
            ],
            "domains": domains if domains is not None else ["wifi.corp.example"],
            "roaming_consortium": roaming if roaming is not None else ["5a03bd"],
            "venue_name": "Cafe Lobby",
            "operator_friendly_name": "Example Wi-Fi",
            "network_auth_types": ["terms_acceptance"],
            "wan_metrics": {"downlink_kbps": 100000, "uplink_kbps": 50000},
            "connection_capability": [{"proto": 6, "port": 443, "status": "open"}],
            "hs20_indication": {"release": 3},
        },
    }


class PasspointHelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t2u-pp-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cred_add_list_update_remove_roundtrip(self):
        store = self.tmp / "cred.json"
        run_helper("cred-add", store, "--id", "tls1", "--realm", "corp.example",
                   "--method", "tls", "--identity", "alice@corp.example",
                   "--client-cert", "/tmp/client.pem", "--private-key", "/tmp/client.key",
                   "--ca-cert", "/tmp/ca.pem", "--priority", "10", "--domain", "wifi.corp.example")
        mode = stat.S_IMODE(os.stat(store).st_mode)
        self.assertEqual(mode, 0o600)
        raw = json.loads(store.read_text())
        self.assertEqual(raw["version"], 1)
        self.assertEqual(len(raw["credentials"]), 1)
        self.assertNotIn("password", raw["credentials"][0])

        # Update existing id preserves fields not re-specified.
        run_helper("cred-add", store, "--id", "tls1", "--realm", "corp.example",
                   "--method", "tls", "--method", "peap", "--identity", "alice2@corp.example")
        listed = json.loads(run_helper("cred-list", store, "--json").stdout)
        self.assertEqual(len(listed["credentials"]), 1)
        c = listed["credentials"][0]
        self.assertEqual(c["identity"], "alice2@corp.example")
        self.assertEqual(c["eap_methods"], ["tls", "peap"])
        self.assertEqual(c["client_cert"], "/tmp/client.pem")  # preserved on update
        self.assertEqual(c["priority"], 10)

        # Human-readable list shows identity and paths.
        text_out = run_helper("cred-list", store).stdout
        self.assertIn("alice2@corp.example", text_out)
        self.assertIn("/tmp/client.pem", text_out)

        # Remove works; removing missing id fails cleanly (rc 2).
        run_helper("cred-remove", store, "--id", "tls1")
        listed = json.loads(run_helper("cred-list", store, "--json").stdout)
        self.assertEqual(listed["credentials"], [])
        proc = run_helper("cred-remove", store, "--id", "tls1", expect_rc=2)
        self.assertIn("not found", proc.stderr)

    def test_perms_symlink_and_world_readable_refusal(self):
        store = self.tmp / "cred.json"
        run_helper("cred-add", store, "--id", "a", "--realm", "corp.example",
                   "--method", "peap", "--identity", "u")
        os.chmod(store, 0o644)
        proc = run_helper("cred-list", store, expect_rc=2)
        self.assertIn("0600", proc.stderr)
        # cred-add onto world-readable file must also refuse (not silently rewrite perms).
        run_helper("cred-add", store, "--id", "b", "--realm", "x.example",
                   "--method", "pwd", "--identity", "u2", expect_rc=2)
        os.chmod(store, 0o600)

        link = self.tmp / "link.json"
        link.symlink_to(store)
        run_helper("cred-list", link, expect_rc=2)
        run_helper("cred-remove", link, "--id", "a", expect_rc=2)
        # cred-add onto symlink path must refuse to write through symlink.
        run_helper("cred-add", link, "--id", "c", "--realm", "y.example",
                   "--method", "pwd", "--identity", "u3", expect_rc=2)
        self.assertTrue(link.is_symlink())
        self.assertEqual(len(json.loads(store.read_text())["credentials"]), 1)

    def test_bad_methods_schema_and_secret_injection_rejected(self):
        store = self.tmp / "cred.json"
        run_helper("cred-add", store, "--id", "x", "--realm", "corp.example",
                   "--method", "md5", "--identity", "u", expect_rc=2)
        self.assertFalse(store.exists())
        run_helper("cred-add", store, "--id", "x", "--realm", "",
                   "--method", "peap", "--identity", "u", expect_rc=2)
        run_helper("cred-add", store, "--id", "x", "--realm", "corp.example",
                   "--method", "fast", "--identity", "u", expect_rc=2)  # fast requires pac_file
        run_helper("cred-add", store, "--id", "x", "--realm", "corp.example",
                   "--method", "peap", "--identity", "u", "--pac-file", "/tmp/p", expect_rc=2)
        # Inject cleartext "password" field directly -> loader refuses.
        store.write_text(json.dumps({"version": 1, "credentials": [
            {"id": "x", "realm": "corp.example", "eap_methods": ["peap"],
             "identity": "u", "password": "secret"}
        ]}))
        os.chmod(store, 0o600)
        proc = run_helper("cred-list", store, expect_rc=2)
        self.assertIn("password", proc.stderr.lower())
        # Duplicate id in file refused.
        store.write_text(json.dumps({"version": 1, "credentials": [
            {"id": "x", "realm": "a.example", "eap_methods": ["peap"], "identity": "u1"},
            {"id": "x", "realm": "b.example", "eap_methods": ["peap"], "identity": "u2"},
        ]}))
        run_helper("cred-list", store, expect_rc=2)

    def test_selection_realm_suffix_priority_method_and_downgrade(self):
        store = self.tmp / "cred.json"
        run_helper("cred-add", store, "--id", "pwd-cred", "--realm", "corp.example",
                   "--method", "pwd", "--identity", "p", "--priority", "50")
        run_helper("cred-add", store, "--id", "peap-cred", "--realm", "corp.example",
                   "--method", "peap", "--identity", "e", "--priority", "10")
        anqp_file = self.tmp / "anqp.json"
        anqp_file.write_text(json.dumps(synthetic_anqp()))

        out = json.loads(run_helper("match", "--anqp-json", anqp_file, "--cred", store, "--json").stdout)
        self.assertTrue(out["matched"])
        self.assertEqual(out["credential_id"], "peap-cred")
        self.assertEqual(out["method"], "peap")  # No silent downgrade to high-priority PWD.

        # Higher priority PEAP credential wins over lower priority PEAP credential.
        run_helper("cred-add", store, "--id", "peap-high", "--realm", "corp.example",
                   "--method", "peap", "--identity", "e2", "--priority", "20")
        out = json.loads(run_helper("match", "--anqp-json", anqp_file, "--cred", store, "--json").stdout)
        self.assertEqual(out["credential_id"], "peap-high")

        # One-way matching: subdomain credential must NOT match advertised parent or TLD realm.
        sub_store = {"version": 1, "credentials": [{
            "id": "sub-only", "realm": "sub.corp.example",
            "eap_methods": ["peap"], "identity": "u@sub.corp.example",
        }]}
        for parent_realm in ("corp.example", "example"):
            parent_anqp = {"nai_realms": [{"realm": parent_realm, "eap_methods": ["peap"]}], "domains": []}
            self.assertFalse(pp.select_credential(parent_anqp, sub_store)["matched"], parent_realm)
        sub_anqp = {"nai_realms": [{"realm": "dept.sub.corp.example", "eap_methods": ["peap"]}], "domains": []}
        self.assertTrue(pp.select_credential(sub_anqp, sub_store)["matched"])

        # TLS requires cert material: add incomplete TLS cred -> skipped; add certs -> TLS wins.
        run_helper("cred-add", store, "--id", "tls-nocert", "--realm", "corp.example",
                   "--method", "tls", "--identity", "t")
        out = json.loads(run_helper("match", "--anqp-json", anqp_file, "--cred", store, "--json").stdout)
        self.assertNotEqual(out["method"], "tls")
        run_helper("cred-add", store, "--id", "tls-nocert", "--realm", "corp.example",
                   "--method", "tls", "--identity", "t",
                   "--client-cert", "/tmp/c.pem", "--private-key", "/tmp/k.pem")
        out = json.loads(run_helper("match", "--anqp-json", anqp_file, "--cred", store, "--json").stdout)
        self.assertTrue(out["matched"])
        self.assertEqual(out["method"], "tls")

        # Label boundary: evilcorp.example must not match corp.example credentials.
        bad_anqp = synthetic_anqp(realm_entries=[
            {"realm": "evilcorp.example", "eap_methods": ["peap"]}
        ], domains=[])
        anqp_file.write_text(json.dumps(bad_anqp))
        out = json.loads(run_helper("match", "--anqp-json", anqp_file, "--cred", store, "--json").stdout)
        self.assertFalse(out["matched"])

        # Semicolon realm list matches wanted realm via subdomain.
        run_helper("cred-add", store, "--id", "partner-peap", "--realm", "partner.net",
                   "--method", "peap", "--identity", "p@partner.net")
        anqp_file.write_text(json.dumps(synthetic_anqp()))
        out = json.loads(run_helper("match", "--anqp-json", anqp_file, "--cred", store,
                                    "--realm", "edu.partner.net", "--json").stdout)
        self.assertTrue(out["matched"])

    def test_match_and_connect_args_from_ndjson_and_raw_json(self):
        store = self.tmp / "cred.json"
        run_helper("cred-add", store, "--id", "c-peap", "--realm", "corp.example",
                   "--method", "peap", "--identity", "alice@corp.example",
                   "--anon-identity", "anon@corp.example", "--ca-cert", "/tmp/ca.pem",
                   "--phase2", "auth=MSCHAPV2")
        anqp_file = self.tmp / "anqp.ndjson"
        # NDJSON with other telemetry lines mixed in (like real anqp-scan --json output).
        lines = [
            json.dumps({"type": "beacon", "bssid": "02:11:22:33:44:55", "ssid": "PasspointAP"}),
            json.dumps(synthetic_anqp()),
        ]
        anqp_file.write_text("\n".join(lines) + "\n")

        proc = run_helper("connect-args", "--anqp-json", anqp_file, "--cred", store)
        flags = proc.stdout.strip()
        self.assertIn("--eap peap", flags)
        self.assertIn("--identity alice@corp.example", flags)
        self.assertIn("--anon-identity anon@corp.example", flags)
        self.assertIn("--ca-cert /tmp/ca.pem", flags)
        self.assertIn("--phase2 auth=MSCHAPV2", flags)
        self.assertNotIn("--client-cert", flags)

        js = json.loads(run_helper("connect-args", "--anqp-json", anqp_file, "--cred", store, "--json").stdout)
        self.assertTrue(js["matched"])
        self.assertEqual(js["credential_id"], "c-peap")
        self.assertEqual(js["args"][0:2], ["--eap", "peap"])

        # No-match case exits 1 (distinct from usage/IO error exit 2).
        empty_anqp = self.tmp / "none.json"
        empty_anqp.write_text(json.dumps(synthetic_anqp(
            realm_entries=[{"realm": "other.org", "eap_methods": ["peap"]}], domains=[])))
        run_helper("connect-args", "--anqp-json", empty_anqp, "--cred", store, expect_rc=1)
        # Malformed JSON file exits 2.
        bad_json = self.tmp / "bad.json"
        bad_json.write_text("{not json")
        run_helper("match", "--anqp-json", bad_json, "--cred", store, expect_rc=2)

    def test_domain_fallback_skipped_when_cred_realm_matched(self):
        store = {"version": 1, "credentials": [{
            "id": "dom-cred", "realm": "other.org", "domain": "wifi.corp.example",
            "eap_methods": ["peap"], "identity": "u@other.org",
        }]}
        # Advertised realm matches cred realm (cred_realm_matched=True) but only offers
        # an EAP method the credential does not support; domain matches cred domain.
        # Domain fallback must NOT rescue this credential.
        anqp = {
            "nai_realms": [{"realm": "other.org", "eap_methods": ["tls"]}],
            "domains": ["wifi.corp.example"],
        }
        sel = pp.select_credential(anqp, store)
        self.assertFalse(sel["matched"], sel)

        # Also via CLI store file (cred-add --domain sets domain field).
        cred_path = self.tmp / "dom.json"
        run_helper("cred-add", cred_path, "--id", "dom-cred", "--realm", "other.org",
                   "--domain", "wifi.corp.example", "--method", "peap", "--identity", "u")
        anqp_file = self.tmp / "anqp-dom.json"
        anqp_file.write_text(json.dumps(anqp))
        out = json.loads(run_helper("match", "--anqp-json", anqp_file, "--cred", cred_path,
                                    "--json").stdout)
        self.assertFalse(out["matched"])

        # When the NAI realm does NOT match cred_realm, domain fallback still works,
        # honors advertised EAP methods, and reports "domain match on ..." in reason.
        anqp2 = {
            "nai_realms": [{"realm": "unrelated.example", "eap_methods": ["peap"]}],
            "domains": ["wifi.corp.example"],
        }
        sel2 = pp.select_credential(anqp2, store)
        self.assertTrue(sel2["matched"], sel2)
        self.assertEqual(sel2["credential_id"], "dom-cred")
        self.assertEqual(sel2["method"], "peap")
        self.assertIn("domain match on wifi.corp.example", sel2["reason"])

        # Domain fallback must NOT ignore advertised EAP methods / SIM-only auth params.
        anqp_wrong_method = {
            "nai_realms": [{"realm": "unrelated.example", "eap_methods": ["tls"]}],
            "domains": ["wifi.corp.example"],
        }
        self.assertFalse(pp.select_credential(anqp_wrong_method, store)["matched"])
        anqp_sim_only = {
            "nai_realms": [{"realm": "unrelated.example", "eap_methods": ["peap"],
                            "auth": {"25": [{"type": 5, "value": 1}]}}],
            "domains": ["wifi.corp.example"],
        }
        self.assertFalse(pp.select_credential(anqp_sim_only, store)["matched"])

        # Switching --method away from fast clears stale pac_file.
        fast_store = self.tmp / "fast.json"
        run_helper("cred-add", fast_store, "--id", "f1", "--realm", "corp.example",
                   "--method", "fast", "--identity", "u", "--pac-file", "/tmp/p.pac")
        run_helper("cred-add", fast_store, "--id", "f1", "--realm", "corp.example",
                   "--method", "peap", "--identity", "u")
        listed = json.loads(run_helper("cred-list", fast_store, "--json").stdout)
        self.assertNotIn("pac_file", listed["credentials"][0])

    def test_numeric_auth_keys_from_anqp_json(self):
        # Numeric-string auth key "25" maps to EAP method peap (25).
        methods = pp._realm_methods({"eap_methods": [25], "auth": {"25": [{"type": 3, "value": 26}]}})
        self.assertEqual(methods, [("peap", [{"type": 3, "value": 26}])])
        # Integer dict keys (Python callers) also resolve.
        methods_int = pp._realm_methods({"eap_methods": ["peap"], "auth": {25: [{"type": 3, "value": 26}]}})
        self.assertEqual(methods_int, [("peap", [{"type": 3, "value": 26}])])
        # Name-keyed auth unchanged.
        methods_name = pp._realm_methods({"eap_methods": ["peap"], "auth": {"peap": [{"type": 3, "value": 26}]}})
        self.assertEqual(methods_name, [("peap", [{"type": 3, "value": 26}])])

        creds = {"version": 1, "credentials": [{
            "id": "peap-1", "realm": "corp.example", "domain": "corp.example",
            "eap_methods": ["peap"], "identity": "u@corp.example",
        }]}
        # SIM-only auth tuple under numeric key "25" rejects PEAP; cred_realm_matched
        # is True so domain fallback must not bypass the auth-param rejection either.
        sim_anqp = {
            "nai_realms": [{"realm": "corp.example", "eap_methods": ["peap"],
                            "auth": {"25": [{"type": 5, "value": 1}]}}],
            "domains": ["corp.example"],
        }
        self.assertFalse(pp.select_credential(sim_anqp, creds)["matched"])

        # Non-SIM numeric auth tuple allows matching.
        ok_anqp = {
            "nai_realms": [{"realm": "corp.example", "eap_methods": [25],
                            "auth": {"25": [{"type": 3, "value": 26}]}}],
            "domains": [],
        }
        sel = pp.select_credential(ok_anqp, creds)
        self.assertTrue(sel["matched"], sel)
        self.assertEqual(sel["method"], "peap")

        # Bool values must not masquerade as SIM cred type 1; mixed SIM + non-SIM is allowed.
        self.assertTrue(pp._auth_params_compatible([{"type": 5, "value": True}]))
        self.assertTrue(pp._auth_params_compatible([{"type": 5, "value": 1}, {"type": 5, "value": 6}]))
        self.assertFalse(pp._auth_params_compatible([{"type": 5, "value": 1}]))

    def test_c_cli_passpoint_cred_validation_and_unavailable_adapter(self):
        store = self.tmp / "valid-cred.json"
        run_helper("cred-add", store, "--id", "c1", "--realm", "corp.example",
                   "--method", "peap", "--identity", "u@corp.example")
        world = self.tmp / "world.json"
        shutil.copyfile(store, world)
        os.chmod(world, 0o644)
        link = self.tmp / "sym.json"
        link.symlink_to(store)
        badmethod = self.tmp / "badmethod.json"
        badmethod.write_text(json.dumps({"version": 1, "credentials": [
            {"id": "m", "realm": "corp.example", "eap_methods": ["md5"], "identity": "u"}
        ]}))
        os.chmod(badmethod, 0o600)

        for binary in ("t2u", "t2u-sanitized"):
            exe = ROOT / "build" / binary
            if not exe.exists():
                continue
            bad_cases = [
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred"], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred", str(store / "nope")], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred", str(self.tmp / "missing.json")], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred", str(world)], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred", str(link)], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred", str(badmethod)], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred", str(store), "--passpoint-cred", str(store)], None),
                (["probe", "--passpoint-cred", str(store)], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-allow-fallback"], None),
                (["connect", "unused", "Net", "--passpoint-cred", str(store), "--open"], None),
            ]
            for args, env in bad_cases:
                with self.subTest(binary=binary, args=args):
                    res = subprocess.run([exe, *args], capture_output=True, timeout=5, env=env)
                    self.assertEqual(res.returncode, 2, (args, res.stderr))
                    self.assertNotIn(b"interface_claimed", res.stdout)
                    self.assertNotIn(b"password", res.stderr.lower().replace(b"passwords", b""))

            # Valid --passpoint-cred on anqp-scan / connect / scan reaches adapter open (exit 1, not 2),
            # without prompting for EAP password on stdin (stdin=DEVNULL).
            valid_cases = [
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55", "--passpoint-cred", str(store)], None),
                (["anqp-scan", "unused", "36", "02:11:22:33:44:55"], {"T2U_PASSPOINT_CRED": str(store)}),
                (["wpa-test", "unused", "Net", "36", "--passpoint-cred", str(store)], None),
                (["scan", "unused", "--passpoint-cred", str(store)], None),
            ]
            for args, extra_env in valid_cases:
                env = os.environ.copy()
                env.pop("T2U_PASSPOINT_CRED", None)
                if extra_env:
                    env.update(extra_env)
                res = subprocess.run([exe, *args], stdin=subprocess.DEVNULL,
                                     capture_output=True, timeout=5, env=env)
                self.assertEqual(res.returncode, 1, (binary, args, res.stderr))
                self.assertNotIn(b"interface_claimed", res.stdout)


if __name__ == "__main__":
    unittest.main()
