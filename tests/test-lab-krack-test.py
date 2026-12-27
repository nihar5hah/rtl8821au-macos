#!/usr/bin/env python3
"""Offline tests for scripts/t2u-krack-test.py (stdlib only, no USB, no hardware)."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-krack-test.py"
sys.path.insert(0, str(ROOT / "tests"))
import lab_fixtures as fx  # noqa: E402

spec = importlib.util.spec_from_file_location("t2u_krack_test", TOOL)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

eapol = mod.eapol
AP = eapol.parse_mac("02:aa:bb:cc:dd:e1")
STA = eapol.parse_mac("02:aa:bb:cc:dd:e2")
PASS = b"correct horse battery staple"
PMKID = bytes.fromhex("00112233445566778899aabbccddeeff")


def run_cli(*args, timeout=60):
    return subprocess.run([sys.executable, str(TOOL)] + list(args),
                          capture_output=True, text=True, timeout=timeout)


def handshake_pcap(hs, **kw):
    return fx.pcap_bytes(fx.handshake_records(hs, ap=AP, sta=STA, **kw))


def find_scenario(result, name):
    for s in result["sessions"]:
        for sc in s["scenarios"]:
            if sc["scenario"] == name:
                return sc
    raise AssertionError(f"scenario {name} not found")


# -- model unit tests ------------------------------------------------------------

def test_supplicant_model_behaviour():
    anonce, snonce = b"\x01" * 32, b"\x02" * 32
    # Compliant: install once; a second M3 with the same replay counter is a replay.
    c = mod.SupplicantModel()
    assert c.on_m1(7, anonce) and c.state == "GOT_M1" and c.rx_replay == 7
    assert c.on_m3(7, anonce) and c.state == "COMPLETED"
    assert c.ptk_install_count == 1 and c.reinstalls == 0 and c.pn_resets == 0
    assert not c.on_m3(7, anonce)
    s = c.summary()
    assert s["ptk_install_count"] == 1 and s["accepted_m3_twice"] is False
    assert s["reinstalls"] == 0 and s["pn_resets"] == 0 and s["rx_pn"] == 0
    # Compliant: replayed M1 (same counter) is rejected even with a new ANonce.
    assert not c.on_m1(7, b"\x03" * 32)
    assert c.state == "COMPLETED" and c.anonce == anonce and not c.m1_replay_accepted
    assert not c.on_m3(7, b"\x03" * 32)
    assert c.ptk_install_count == 1 and c.reinstalls == 0
    # Legitimate new handshake with a newer replay counter installs a fresh PTK once.
    assert c.on_m1(8, b"\x04" * 32) and c.on_m3(8, b"\x04" * 32)
    assert c.ptk_install_count == 2 and c.reinstalls == 1 and c.pn_resets == 1

    # Vulnerable: retransmitted M3 reinstalls the PTK and resets the RX PN.
    v = mod.SupplicantModel(vulnerable=True)
    v.on_m1(7, anonce)
    v.on_m3(7, anonce)
    v.rx_pn = 41
    assert v.on_m3(7, anonce)
    vs = v.summary()
    assert vs["ptk_install_count"] == 2 and vs["accepted_m3_twice"] is True
    assert vs["reinstalls"] == 1 and vs["pn_resets"] == 1 and vs["rx_pn"] == 0
    # Vulnerable: replayed M1 with a different ANonce reopens the handshake, the
    # following M3 then installs a second PTK.
    v2 = mod.SupplicantModel(vulnerable=True)
    v2.on_m1(7, anonce)
    v2.on_m3(7, anonce)
    assert v2.on_m1(7, b"\x05" * 32) and v2.state == "GOT_M1" and v2.m1_replay_accepted
    assert v2.on_m3(7, b"\x05" * 32)
    assert v2.summary()["reinstalls"] == 1 and v2.summary()["ptk_install_count"] == 2

    # M1/M3 with mismatched ANonce or replay counter stay rejected.
    c2 = mod.SupplicantModel()
    assert c2.on_m1(7, anonce)
    assert not c2.on_m3(7, snonce)          # wrong ANonce
    assert not c2.on_m3(8, anonce)          # wrong replay counter
    assert c2.ptk_install_count == 0 and c2.state == "GOT_M1"     # rejects did not advance state
    assert c2.on_m3(7, anonce) and c2.ptk_install_count == 1      # the valid M3 is still accepted once
    # Initial state rejects M3 without M1.
    assert not mod.SupplicantModel().on_m3(7, anonce)
    # M1 replay with an older counter is rejected even by the vulnerable model.
    v3 = mod.SupplicantModel(vulnerable=True)
    v3.on_m1(9, anonce)
    assert not v3.on_m1(8, anonce)


def test_group_model_behaviour():
    c = mod.SupplicantModel()
    assert c.on_group_m1(5)
    assert c.gtk_install_count == 1 and c.gtk_replay == 5
    assert not c.on_group_m1(5)
    s = c.summary()
    assert s["gtk_install_count"] == 1 and s["gtk_reinstall"] is False
    assert s["gtk_rx_pn_resets"] == 0
    assert c.on_group_m1(6)                 # legitimate rekey with a newer counter
    assert c.gtk_install_count == 2 and not c.gtk_reinstall
    assert not c.on_group_m1(4)

    v = mod.SupplicantModel(vulnerable=True)
    assert v.on_group_m1(5)
    assert v.on_group_m1(5)
    vs = v.summary()
    assert vs["gtk_reinstall"] is True and vs["gtk_install_count"] == 2
    assert vs["gtk_rx_pn_resets"] == 1


def test_authenticator_model_behaviour():
    snonce = b"\x02" * 32
    c = mod.AuthenticatorModel()
    assert c.on_m2(7, snonce) and c.state == "WAIT_M4"
    assert not c.on_m2(7, snonce)           # duplicate while waiting: ignored, no reopen
    assert c.on_m4(7, snonce) and c.state == "DONE"
    assert c.ptk_install_count == 1 and c.reinstalls == 0
    assert not c.on_m2(7, snonce)           # replayed M2 after completion
    assert c.state == "DONE" and not c.accepted_m2_replay and c.m3_retransmits == 0
    assert not c.on_m4(7, snonce)           # replayed M4 after completion
    assert c.ptk_install_count == 1 and c.reinstalls == 0 and not c.accepted_m4_replay
    s = c.summary()
    assert s["reinstalls"] == 0 and s["pn_resets"] == 0

    v = mod.AuthenticatorModel(vulnerable=True)
    v.on_m2(7, snonce)
    v.on_m4(7, snonce)
    assert v.on_m2(7, snonce)
    vs = v.summary()
    assert vs["accepted_m2_replay"] is True and vs["m3_retransmits"] == 1
    assert vs["state"] == "WAIT_M4"
    assert v.on_m4(7, snonce)               # completes the reopened handshake
    assert v.on_m4(7, snonce)               # and then the replayed M4 reinstalls
    vs = v.summary()
    assert vs["accepted_m4_replay"] is True and vs["reinstalls"] >= 1 and vs["pn_resets"] >= 1
    # M4 without matching M2, or with a bad SNonce, is rejected.
    assert not mod.AuthenticatorModel().on_m4(7, snonce)
    c2 = mod.AuthenticatorModel()
    c2.on_m2(7, snonce)
    assert not c2.on_m4(7, b"\x09" * 32)


# -- offline scenarios on synthetic captures ----------------------------------------

def test_offline_scenarios_synthetic_handshake():
    hs = fx.build_4way(pmkid=PMKID, ap=AP, sta=STA)
    with tempfile.TemporaryDirectory() as td:
        pcap = Path(td) / "hs.pcap"
        pcap.write_bytes(handshake_pcap(hs, with_beacon=False))
        az = mod._parse_pcap_file(str(pcap))
        results = mod.analyze_sessions(az)
        assert len(results) == 1
        s = results[0]
        assert s["status"] == "tested" and s["complete_4way"] is True
        assert s["ap"] == eapol.mac_str(AP) and s["sta"] == eapol.mac_str(STA)
        assert s["replay_counter"] == 7 and s["insufficient_scenarios"] == []
        assert s["baseline"]["supplicant"]["pass"] and s["baseline"]["authenticator"]["pass"]
        assert [sc["scenario"] for sc in s["scenarios"]] == [
            "m3_retransmission_after_install", "m1_replay_different_anonce", "m2_replay",
            "m4_retransmission", "group_gtk_reinstall"]
        assert mod.overall_pass(results) is True

        m3 = find_scenario({"sessions": results}, "m3_retransmission_after_install")
        c, v = m3["compliant"], m3["vulnerable_model"]
        assert c["pass"] and not c["replay_accepted"] and c["ptk_install_count"] == 1
        assert c["reinstalls"] == 0 and c["pn_resets"] == 0 and not c["accepted_m3_twice"]
        assert v["replay_accepted"] and v["accepted_m3_twice"] and v["reinstalled"] is True
        assert v["reinstalls"] == 1 and v["pn_resets"] == 1
        assert bytes.fromhex(m3["replay_frame"]) == fx.data_frame(AP, STA, "ap", hs["m3"])

        m1 = find_scenario({"sessions": results}, "m1_replay_different_anonce")
        c, v = m1["compliant"], m1["vulnerable_model"]
        assert c["pass"] and not c["m1_replay_accepted"] and not c["m3_after_replay_accepted"]
        assert c["reinstalls"] == 0 and c["ptk_install_count"] == 1
        assert v["m1_replay_accepted"] and v["m3_after_replay_accepted"] and v["reinstalled"] is True
        assert v["reinstalls"] == 1 and v["pn_resets"] == 1
        alter = bytes.fromhex(m1["replay_frame"])
        orig = fx.data_frame(AP, STA, "ap", hs["m1"])
        assert len(alter) == len(orig) and alter != orig
        off = mod.mpdu_eapol_offset(alter)
        assert off is not None and alter[off + 17:off + 49] != orig[off + 17:off + 49]
        assert alter[off + 9:off + 17] == orig[off + 9:off + 17]  # replay counter unchanged
        assert m1["new_anonce"] == alter[off + 17:off + 49].hex()

        m2 = find_scenario({"sessions": results}, "m2_replay")
        c, v = m2["compliant"], m2["vulnerable_model"]
        assert c["pass"] and not c["replay_accepted"] and not c["accepted_m2_replay"]
        assert c["m3_retransmits"] == 0 and c["ptk_install_count"] == 1
        assert v["accepted_m2_replay"] and v["m3_retransmits"] == 1 and v["reinstalled"] is True

        m4 = find_scenario({"sessions": results}, "m4_retransmission")
        c, v = m4["compliant"], m4["vulnerable_model"]
        assert c["pass"] and not c["replay_accepted"] and c["ptk_install_count"] == 1
        assert c["reinstalls"] == 0 and c["pn_resets"] == 0
        assert v["accepted_m4_replay"] and v["reinstalls"] == 1 and v["reinstalled"] is True

        gtk = find_scenario({"sessions": results}, "group_gtk_reinstall")
        c, v = gtk["compliant"], gtk["vulnerable_model"]
        assert gtk["synthetic_group_frame"] is True
        assert c["pass"] and c["gtk_install_count"] == 1 and not c["gtk_reinstall"]
        assert v["gtk_reinstall"] and v["reinstalled"] is True
        assert v["gtk_install_count"] == 2 and v["gtk_rx_pn_resets"] == 1
        assert bytes.fromhex(gtk["replay_frame"])[:2] == b"\x08\x02"

        # --scenario filter returns only the selected scenario.
        only = mod.analyze_sessions(az, "m1")
        assert [sc["scenario"] for sc in only[0]["scenarios"]] == ["m1_replay_different_anonce"]
        assert mod.overall_pass(only) is True


def test_offline_captured_group_frame_and_partial_handshake():
    hs = fx.build_4way(ap=AP, sta=STA)
    group = fx.eapol_key(fx.K_ACK | fx.K_MIC | fx.K_SECURE | fx.K_ENC_KEY_DATA, 12,
                         b"\x00" * 32, b"\x44" * 24)
    group_mpdu = fx.data_frame(AP, STA, "ap", group)
    recs = fx.handshake_records(hs, ap=AP, sta=STA, with_beacon=False)
    recs.append((1010.0, fx.radiotap() + group_mpdu))
    az = eapol.analyze_bytes(fx.pcap_bytes(recs))[0]
    results = mod.analyze_sessions(az)
    gtk = find_scenario({"sessions": results}, "group_gtk_reinstall")
    assert gtk["synthetic_group_frame"] is False
    assert bytes.fromhex(gtk["replay_frame"]) == group_mpdu
    assert gtk["compliant"]["pass"]

    # PCAP with only M1 and M3: pairwise scenarios and GTK still run, M2/M4 are skipped.
    recs_partial = [recs[0], recs[2]]
    azp = eapol.analyze_bytes(fx.pcap_bytes(recs_partial))[0]
    rp = mod.analyze_sessions(azp)
    assert rp[0]["status"] == "tested" and rp[0]["complete_4way"] is False
    assert [sc["scenario"] for sc in rp[0]["scenarios"]] == [
        "m3_retransmission_after_install", "m1_replay_different_anonce", "group_gtk_reinstall"]
    assert rp[0]["insufficient_scenarios"] == ["m2", "m4"]
    assert "authenticator" not in rp[0]["baseline"]
    assert mod.overall_pass(rp) is True

    # Capture without any usable handshake.
    beacon = fx.radiotap() + fx.beacon_frame(AP, b"LabNet")
    azr = eapol.analyze_bytes(fx.pcap_bytes([(1.0, beacon)]))[0]
    rr = mod.analyze_sessions(azr)
    assert rr == [] and mod.overall_pass(rr) is False
    # Session with only M2 (no M1/M3) is reported as insufficient.
    only_m2 = fx.data_frame(AP, STA, "sta", hs["m2"])
    azm = eapol.analyze_bytes(fx.pcap_bytes([(1.0, fx.radiotap() + only_m2)]))[0]
    rm = mod.analyze_sessions(azm)
    assert rm[0]["status"] == "insufficient_messages" and mod.overall_pass(rm) is False


# -- CLI: offline + emit replay ------------------------------------------------------

def test_cli_offline_and_emit_replay():
    hs = fx.build_4way(pmkid=PMKID, ap=AP, sta=STA)
    m3_mpdu = fx.data_frame(AP, STA, "ap", hs["m3"])
    m1_mpdu = fx.data_frame(AP, STA, "ap", hs["m1"])
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        pcap = td / "hs.pcap"
        pcap.write_bytes(handshake_pcap(hs, with_beacon=False))
        r = run_cli(str(pcap), "--json")
        assert r.returncode == 0, r.stderr
        doc = json.loads(r.stdout)
        assert doc["overall_pass"] is True and len(doc["sessions"]) == 1
        assert len(doc["sessions"][0]["scenarios"]) == 5 and doc["emitted"] is None
        r = run_cli("--pcap", str(pcap))
        assert r.returncode == 0
        assert "m3_retransmission_after_install: compliant=PASS" in r.stdout
        assert "vulnerable model would reinstall: yes" in r.stdout
        assert "overall compliant model: PASS" in r.stdout
        r = run_cli(str(pcap), "--scenario", "gtk", "--json")
        assert r.returncode == 0
        assert [sc["scenario"] for sc in json.loads(r.stdout)["sessions"][0]["scenarios"]] == [
            "group_gtk_reinstall"]

        # --emit-replay writes raw MPDUs (0600) + manifest.
        rdir = td / "replay"
        r = run_cli(str(pcap), "--emit-replay", str(rdir), "--json")
        assert r.returncode == 0, r.stderr
        doc = json.loads(r.stdout)
        assert sorted(doc["emitted"]["files"]) == ["m1-replay.bin", "m3-replay.bin"]
        m3f, m1f = rdir / "m3-replay.bin", rdir / "m1-replay.bin"
        assert m3f.read_bytes() == m3_mpdu
        assert stat.S_IMODE(os.stat(m3f).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(m1f).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(rdir / "manifest.json").st_mode) == 0o600
        alter = m1f.read_bytes()
        assert len(alter) == len(m1_mpdu) and alter != m1_mpdu
        off = mod.mpdu_eapol_offset(bytearray(alter))
        assert alter[off + 17:off + 49] != m1_mpdu[off + 17:off + 49]
        assert alter[off + 9:off + 17] == m1_mpdu[off + 9:off + 17]
        manifest = json.loads((rdir / "manifest.json").read_text())
        assert manifest["ap"] == eapol.mac_str(AP) and manifest["replay_counter"] == 7
        assert manifest["files"]["m3-replay.bin"]["bytes"] == len(m3_mpdu)
        assert manifest["files"]["m3-replay.bin"]["scenario"] == "m3_retransmission_after_install"
        # --scenario m1 writes only m1-replay.bin.
        rdir2 = td / "replay-m1"
        r = run_cli(str(pcap), "--emit-replay", str(rdir2), "--scenario", "m1", "--json")
        assert r.returncode == 0
        assert sorted(json.loads(r.stdout)["emitted"]["files"]) == ["m1-replay.bin"]
        assert not (rdir2 / "m3-replay.bin").exists()
        # --emit-replay over an existing regular file is refused.
        notdir = td / "notdir"
        notdir.write_text("x")
        r = run_cli(str(pcap), "--emit-replay", str(notdir))
        assert r.returncode == 2 and "cannot create replay directory" in r.stderr
        # A symlinked replay directory is refused as well (O_NOFOLLOW on files, lstat on dir).
        real_dir = td / "real-replay"
        real_dir.mkdir()
        link_dir = td / "link-replay"
        link_dir.symlink_to(real_dir)
        r = run_cli(str(pcap), "--emit-replay", str(link_dir))
        assert r.returncode == 2 and "not a directory" in r.stderr
        assert list(real_dir.iterdir()) == []
        # --emit-replay on a capture without a usable handshake fails cleanly.
        empty = td / "empty.pcap"
        empty.write_bytes(fx.pcap_bytes([(1.0, fx.radiotap() + fx.beacon_frame(AP, b"X"))]))
        r = run_cli(str(empty), "--emit-replay", str(td / "r3"), "--json")
        assert r.returncode == 2 and "no usable handshake" in r.stderr
        r = run_cli(str(empty), "--json")
        assert r.returncode == 2 and json.loads(r.stdout)["overall_pass"] is False
        r = run_cli(str(empty))
        assert r.returncode == 2 and "insufficient" in r.stdout

        # Input errors -> exit 2.
        bad = td / "bad.pcap"
        bad.write_bytes(b"garbage")
        assert run_cli(str(bad)).returncode == 2
        assert run_cli(str(td / "missing.pcap")).returncode == 2
        assert run_cli().returncode == 2
        assert run_cli(str(pcap), "--scenario", "m2", "--emit-replay", str(td / "r4")).returncode == 2
        # NDJSON-with-beacon style / beacon-only pcap never crashes the parser.
        assert run_cli(str(pcap), "--scenario", "m1").returncode == 0


# -- CLI: active replay with a fake injector -------------------------------------------

FAKE_INJECTOR = r'''
import hashlib, json, sys, time
args = sys.argv[1:]
def get(flag):
    return args[args.index(flag) + 1] if flag in args else None
if "--sleep" in args:
    time.sleep(float(get("--sleep")))
info = {"argv": args, "channel": get("--channel"), "iface": get("--iface"),
        "file_arg": get("--file"), "replay_len": None, "replay_sha256": None}
fpath = get("--file")
if fpath:
    data = open(fpath, "rb").read()
    info["replay_len"] = len(data)
    info["replay_sha256"] = hashlib.sha256(data).hexdigest()
log = get("--log")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(info) + "\n")
if "--fail" in args:
    print("fake injector failing")
    sys.exit(3)
pcap = get("--pcap")
frame = get("--frame")
if pcap and frame:
    with open(pcap, "ab") as fh:
        fh.write(bytes.fromhex(frame))
print("fake injector ok")
'''


def test_active_fake_inject_command():
    hs = fx.build_4way(ap=AP, sta=STA)
    m3_mpdu = fx.data_frame(AP, STA, "ap", hs["m3"])
    m1_mpdu = fx.data_frame(AP, STA, "ap", hs["m1"])
    def pcap_record(ts, frame):
        return struct.pack("<IIII", int(ts), 0, len(frame), len(frame)) + frame

    m4_reply = pcap_record(2000, fx.radiotap() + fx.data_frame(AP, STA, "sta", hs["m4"]))
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        fake = td / "fake_inject.py"
        fake.write_text(FAKE_INJECTOR)
        log = td / "inject.log"

        def make_pcap(name):
            p = td / name
            p.write_bytes(handshake_pcap(hs, with_beacon=False))
            return p

        def template(pcap, frame_hex, extra=""):
            return (f"{sys.executable} {fake} --file {{file}} --channel {{channel}} "
                    f"--log {log} --pcap {pcap} --frame {frame_hex} {extra}")

        # Active M3 replay: fake command receives the captured M3 and appends a new M4.
        pcap = make_pcap("mon1.pcap")
        tmpl = template(pcap, m4_reply.hex())
        r = run_cli("--active", "--pcap", str(pcap), "--inject-cmd", tmpl,
                    "--channel", "6", "--json", timeout=30)
        assert r.returncode == 0, (r.returncode, r.stderr, r.stdout)
        doc = json.loads(r.stdout)
        assert doc["active"] is True and doc["scenario"] == "m3" and doc["channel"] == 6
        assert doc["ap"] == eapol.mac_str(AP) and doc["replay_counter"] == 7
        assert doc["inject"]["returncode"] == 0 and doc["inject"]["timed_out"] is False
        assert doc["inject"]["stdout"].strip() == "fake injector ok"
        assert doc["replay_frame_bytes"] == len(m3_mpdu)
        assert doc["before"]["eapol_messages"] == 4 and doc["after"]["eapol_messages"] == 5
        assert doc["new_eapol_messages"] == 1
        assert doc["observed_response"] == [{
            "msg": "M4", "direction": "STA->AP", "ts": doc["observed_response"][0]["ts"],
            "replay_counter": 7, "from_capture": True}]
        lines = [json.loads(x) for x in log.read_text().splitlines()]
        assert len(lines) == 1
        assert lines[0]["channel"] == "6" and lines[0]["iface"] is None
        assert lines[0]["replay_len"] == len(m3_mpdu)
        assert lines[0]["replay_sha256"] == hashlib.sha256(m3_mpdu).hexdigest()
        # The temp replay file is removed after the run.
        assert not Path(lines[0]["file_arg"]).exists()
        assert "fake injector ok" in doc["inject"]["stdout"]

        # Active M1 replay: the injected MPDU is M1 with a different ANonce.
        log.write_text("")
        pcap2 = make_pcap("mon2.pcap")
        frame2 = pcap_record(2100, fx.radiotap() + fx.data_frame(AP, STA, "sta", hs["m4"]))
        tmpl2 = (f"{sys.executable} {fake} --file {{file}} --channel {{channel}} --iface {{iface}} "
                 f"--log {log} --pcap {pcap2} --frame {frame2.hex()}")
        r = run_cli("--active", "--pcap", str(pcap2), "--inject-cmd", tmpl2,
                    "--channel", "11", "--iface", "en5", "--scenario", "m1", "--json")
        assert r.returncode == 0, (r.returncode, r.stderr, r.stdout)
        doc = json.loads(r.stdout)
        assert doc["scenario"] == "m1" and doc["iface"] == "en5" and doc["channel"] == 11
        assert doc["replay_frame_bytes"] == len(m1_mpdu)
        lines = [json.loads(x) for x in log.read_text().splitlines()]
        assert lines[-1]["iface"] == "en5" and lines[-1]["channel"] == "11"
        replay = m1_mpdu
        assert lines[-1]["replay_len"] == len(replay)
        assert lines[-1]["replay_sha256"] != hashlib.sha256(m1_mpdu).hexdigest()
        # {iface} without --iface is refused, as is a template without {file}.
        pcap3 = make_pcap("mon3.pcap")
        r = run_cli("--active", "--pcap", str(pcap3), "--inject-cmd",
                    f"{sys.executable} {fake} --file {{file}} --channel {{channel}} --iface {{iface}}")
        assert r.returncode == 2 and "{iface}" in r.stderr
        r = run_cli("--active", "--pcap", str(pcap3), "--inject-cmd",
                    f"{sys.executable} {fake} --channel {{channel}}")
        assert r.returncode == 2 and "{file}" in r.stderr
        r = run_cli("--active", "--pcap", str(pcap3), "--inject-cmd",
                    f"{sys.executable} {fake} {{file}} {{bogus}}")
        assert r.returncode == 2 and "placeholder" in r.stderr
        # Missing --inject-cmd / --pcap / unusable handshake capture -> exit 2.
        assert run_cli("--active", "--pcap", str(pcap3)).returncode == 2
        assert run_cli("--active", "--inject-cmd", "x {file}").returncode == 2
        nopcap = td / "nopcap.pcap"
        nopcap.write_bytes(fx.pcap_bytes([(1.0, fx.radiotap() + fx.beacon_frame(AP, b"X"))]))
        r = run_cli("--active", "--pcap", str(nopcap), "--inject-cmd",
                    f"{sys.executable} {fake} --file {{file}}")
        assert r.returncode == 2 and "no usable handshake" in r.stderr
        # --active rejects scenarios other than m3/m1 and non-positive timeouts.
        r = run_cli("--active", "--pcap", str(pcap3), "--inject-cmd",
                    f"{sys.executable} {fake} --file {{file}}", "--scenario", "gtk")
        assert r.returncode == 2
        r = run_cli("--active", "--pcap", str(pcap3), "--inject-cmd",
                    f"{sys.executable} {fake} --file {{file}}", "--timeout", "0")
        assert r.returncode == 2

        # Injector non-zero exit -> rc 1, still reports and inspects the PCAP.
        pcap4 = make_pcap("mon4.pcap")
        tmpl4 = template(pcap4, m4_reply.hex(), "--fail")
        r = run_cli("--active", "--pcap", str(pcap4), "--inject-cmd", tmpl4, "--json")
        assert r.returncode == 1
        doc = json.loads(r.stdout)
        assert doc["inject"]["returncode"] == 3 and "failing" in doc["inject"]["stdout"]
        assert doc["new_eapol_messages"] == 0 and doc["observed_response"] == []
        # Injector timeout -> rc 1 with timed_out true; elapsed stays bounded.
        pcap5 = make_pcap("mon5.pcap")
        tmpl5 = template(pcap5, m4_reply.hex(), "--sleep 10")
        start = time.monotonic()
        r = run_cli("--active", "--pcap", str(pcap5), "--inject-cmd", tmpl5,
                    "--timeout", "0.4", "--json")
        elapsed = time.monotonic() - start
        assert r.returncode == 1 and elapsed < 6.0, (r.returncode, elapsed, r.stderr)
        doc = json.loads(r.stdout)
        assert doc["inject"]["timed_out"] is True and doc["inject"]["returncode"] is None
        # Non-existent injector binary -> rc 2 with an error string.
        r = run_cli("--active", "--pcap", str(pcap5), "--inject-cmd",
                    "/nonexistent/t2u-inject {file} {channel}", "--json")
        assert r.returncode == 2
        doc = json.loads(r.stdout)
        assert doc["inject"]["returncode"] is None and doc["inject"]["stderr"]
        # Text output form.
        pcap6 = make_pcap("mon6.pcap")
        tmpl6 = (f"{sys.executable} {fake} --file {{file}} --channel {{channel}} "
                 f"--log {log} --pcap {pcap6} --frame {m4_reply.hex()}")
        r = run_cli("--active", "--pcap", str(pcap6), "--inject-cmd", tmpl6, "--channel", "1")
        assert r.returncode == 0
        assert "active replay: scenario=m3" in r.stdout and "inject: returncode=0" in r.stdout
        assert "observed: M4 STA->AP" in r.stdout

        # --iface starting with '-' is rejected, and symlink/FIFO pcap is refused without hanging.
        r = run_cli("--active", "--pcap", str(pcap6), "--inject-cmd",
                    f"{sys.executable} {fake} --file {{file}} --iface {{iface}}", "--iface", "-bad")
        assert r.returncode == 2 and "--iface" in r.stderr
        # Placeholder check rejects attribute traversal and does not double-substitute.
        r = run_cli("--active", "--pcap", str(pcap6), "--inject-cmd",
                    f"{sys.executable} {fake} {{file.__class__}} {{file}}")
        assert r.returncode == 2 and "placeholder" in r.stderr
        link_pcap = td / "link.pcap"
        link_pcap.symlink_to(pcap6)
        r = run_cli(str(link_pcap))
        assert r.returncode == 2 and "symlink" in r.stderr
        fifo = td / "cap.fifo"
        os.mkfifo(str(fifo))
        r = run_cli(str(fifo), timeout=5)
        assert r.returncode == 2
        assert not hasattr(mod, "_pass_flags")
        assert mod.substitute_command("/bin/echo {file} {channel}", "/tmp/a{channel}b", 6, None) == [
            "/bin/echo", "/tmp/a{channel}b", "6"]


# -- static C guard checks ---------------------------------------------------------------

def test_c_guard_static_checks():
    src = (ROOT / "src" / "t2u.c").read_text()
    ap = (ROOT / "src" / "t2u_ap.h").read_text()
    # Station key-install guard: an identical pairwise key is a no-op (keeps PNs,
    # does not bump install counters), and rollback to the previous key is refused.
    assert "if (w->keySet[slot] && !memcmp(w->keys[slot], key, 16)) return 0;" in src
    assert "bool rollback = w->previousPairwise.valid && !memcmp(w->previousPairwise.key, key, 16);" in src
    assert "if (invalidClock || rollback) return -1;" in src
    # Station handshake selftest: M3 retry installs once and a same-counter EAPOL is a replay.
    assert "static int pairwiseHandshakeSelftest(struct WpaSession *w, const uint8_t pmk[32])" in src
    assert "// Same EAPOL counter is a replay." in src
    assert "if (w.pairwiseInstalls != 3) goto done; // Initial, manual replacement, new PTK; no GTK/duplicate counts." in src
    # AP key-install guard: GTK reinstall with the same key is a no-op.
    assert "if (s->installed && s->groupIndex == (unsigned)index && !memcmp(s->gtk, key, 16)) return 0;" in ap
    assert "if (s->extraInstalled && s->extraGroupIndex == (unsigned)index && !memcmp(s->extraGtk, key, 16)) return 0;" in ap
    # AP pairwise RX_TX: PN reset happens only when the key actually changes.
    assert "if (sta->pairwise == 2 && memcmp(sta->ptk, key, 16)) {" in ap
    assert "sta->txPn = 0;\n        memset(sta->rxPn, 0, sizeof(sta->rxPn));" in ap
    # Dedicated C guard harness is present.
    guard = ROOT / "tests" / "test-krack-guard.c"
    assert guard.exists(), "tests/test-krack-guard.c missing"
    gsrc = guard.read_text()
    assert "pairwiseOverlapSelftest" in gsrc and "wpaSelftest" in gsrc


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in tests:
        fn()
        print(f"ok {fn.__name__}")
    print(f"{len(tests)} krack-test tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
