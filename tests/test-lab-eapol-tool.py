#!/usr/bin/env python3
"""Offline tests for scripts/t2u-eapol-tool.py (stdlib only, no USB)."""

import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-eapol-tool.py"
sys.path.insert(0, str(ROOT / "tests"))
import lab_fixtures as fx  # noqa: E402

spec = importlib.util.spec_from_file_location("t2u_eapol_tool", TOOL)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

PASS = b"correct horse battery staple"
ESSID = b"LabNet"
AP = fx.AP_DEFAULT
STA = fx.STA_DEFAULT
PMKID = bytes.fromhex("00112233445566778899aabbccddeeff")
PMKID2 = bytes.fromhex("ffeeddccbbaa99887766554433221100")


def test_pmk_and_ptk_vectors():
    # Public IEEE 802.11i PBKDF2 vector (password "password", SSID "IEEE").
    expected = bytes.fromhex(
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")
    assert mod.pmk_from_passphrase(b"password", b"IEEE") == expected
    pmk = mod.pmk_from_passphrase(PASS, ESSID)
    assert pmk == fx.wpa_pmk(PASS, ESSID)
    # 64 hex characters are a raw PMK, not a passphrase.
    assert mod.pmk_from_passphrase(pmk.hex().encode(), ESSID) == pmk
    for bad in (b"short", b"x" * 64, b"x" * 127):
        try:
            mod.pmk_from_passphrase(bad, ESSID)
            raise AssertionError("accepted invalid passphrase length")
        except mod.EapolError:
            pass

    anonce, snonce = bytes(range(32)), bytes(range(32, 64))
    ptk384 = mod.derive_ptk(pmk, AP, STA, anonce, snonce, 48)
    ptk512 = mod.derive_ptk(pmk, AP, STA, anonce, snonce, 64)
    assert ptk384 == fx.wpa_ptk(pmk, AP, STA, anonce, snonce, 384)
    assert ptk512 == fx.wpa_ptk(pmk, AP, STA, anonce, snonce, 512)
    assert ptk512[:48] == ptk384
    # Argument order must not matter: Min/Max is applied to MACs and nonces.
    assert mod.derive_ptk(pmk, STA, AP, snonce, anonce, 48) == ptk384
    assert mod.prf_sha1(pmk, b"Pairwise key expansion",
                        b"".join(sorted((AP, STA)) + sorted((anonce, snonce))), 48) == ptk384


def test_extract_full_handshake():
    hs = fx.build_4way(pmkid=PMKID)
    data = fx.pcap_bytes(fx.handshake_records(hs))
    az, stats = mod.analyze_bytes(data)
    assert stats["records"] == 5, stats
    assert stats["msg_counts"] == {"M1": 1, "M2": 1, "M3": 1, "M4": 1}, stats
    assert stats["truncated_records"] == 0 and stats["malformed_eapol"] == 0
    assert stats["linktype"] == 127 and stats["timestamps"] == "us"
    assert len(az.session_order) == 1
    sess = az.session_report(az.session_order[0])
    assert (sess["ap"], sess["sta"], sess["replay_counter"]) == (
        mod.mac_str(AP), mod.mac_str(STA), 7)
    assert sess["essid"] == ESSID.decode() and sess["essid_hex"] == ESSID.hex()
    assert sess["pmkids"] == [PMKID.hex()]
    assert sess["complete_4way"] and sess["m4_nonce_zeroed"]
    assert sess["anonces_m1"] == [hs["anonce"].hex()]
    assert sess["anonces_m3"] == [hs["anonce"].hex()]
    assert sess["snonces_m2"] == [hs["snonce"].hex()]
    m2 = [m for m in sess["messages"] if m["msg"] == "M2"][0]
    assert m2["mic"] == hs["m2"][81:97].hex()
    assert m2["eapol"] == hs["m2"].hex()

    lines, warnings, hsum = mod.extract_hashes(az)
    assert warnings == [], warnings
    pmk_line = f"WPA*01*{PMKID.hex()}*{AP.hex()}*{STA.hex()}*{ESSID.hex()}***"
    mic2 = hs["m2"][81:97].hex()
    eapol2 = hs["m2"].hex()
    line_00 = (f"WPA*02*{mic2}*{AP.hex()}*{STA.hex()}*{ESSID.hex()}"
               f"*{hs['anonce'].hex()}*{eapol2}*00")
    line_02 = (f"WPA*02*{mic2}*{AP.hex()}*{STA.hex()}*{ESSID.hex()}"
               f"*{hs['anonce'].hex()}*{eapol2}*02")
    assert lines == [pmk_line, line_00, line_02], lines
    assert hsum == {"pmkid_lines": 1, "eapol_lines": 2, "skipped_no_essid": 0,
                    "skipped_no_anonce": 0, "skipped_m4_zero_nonce": 1,
                    "skipped_m2_invalid": 0}, hsum
    for line in lines:
        assert len(line.split("*")) == 9
    # EAPOL field starts at the EAPOL version byte and carries the MIC.
    fields = line_00.split("*")
    assert fields[7] == eapol2 and fields[7][:6] == "020300"
    assert fields[8] == "00" and len(fields[6]) == 64

    # Session report JSON is serialisable and keeps raw key data out when not asked.
    report = az.build_report(with_raw=False)
    json.dumps(report)
    assert "eapol" not in report["sessions"][0]["messages"][0]
    json.dumps(az.build_report(with_raw=True))


def test_m4_nonzero_nonce_pair_01():
    hs = fx.build_4way(pmkid=PMKID, m4_nonce=fx.build_4way()["snonce"])
    az, _ = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(hs)))
    sess = az.session_report(az.session_order[0])
    assert not sess["m4_nonce_zeroed"]
    lines, warnings, hsum = mod.extract_hashes(az)
    assert warnings == []
    mp01 = [line for line in lines if line.endswith("*01")]
    assert len(mp01) == 1
    fields = mp01[0].split("*")
    assert fields[1] == "02" and fields[2] == hs["m4"][81:97].hex()
    assert fields[6] == hs["anonce"].hex() and fields[7] == hs["m4"].hex()
    assert hsum["eapol_lines"] == 3 and hsum["skipped_m4_zero_nonce"] == 0
    # hashcat-format verify: with M4 carrying SNonce the M4 MIC must verify too.
    res = mod.verify_analyzer(az, ESSID.decode(), PASS)
    assert res["valid"] and res["sessions"][0]["m4_mic"] == "valid", res


def test_verify_accept_reject():
    hs = fx.build_4way()
    az, _ = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(hs)))
    good = mod.verify_analyzer(az, ESSID.decode(), PASS)
    assert good["valid"] and good["sessions_checked"] == 1
    s = good["sessions"][0]
    assert (s["m2_mic"], s["m3_mic"], s["m4_mic"]) == ("valid", "valid", "valid"), s
    assert s["kdv"] == 2 and s["ptk_bits"] == 384

    bad = mod.verify_analyzer(az, ESSID.decode(), b"wrong password!!")
    assert not bad["valid"]
    s = bad["sessions"][0]
    assert (s["m2_mic"], s["m3_mic"], s["m4_mic"]) == ("invalid", "invalid", "invalid")
    # Raw PMK (64 hex) works as well.
    raw = mod.verify_analyzer(az, ESSID.decode(), hs["pmk"].hex())
    assert raw["valid"]
    # Wrong ESSID changes the PMK and must fail.
    wrong_essid = mod.verify_analyzer(az, "OtherNet", PASS)
    assert not wrong_essid["valid"]

    # Handshake without M4: M2/M3 verify, M4 is missing.
    hs3 = fx.build_4way()
    az3, _ = mod.analyze_bytes(fx.pcap_bytes(
        fx.handshake_records(hs3, include_m4=False)))
    res3 = mod.verify_analyzer(az3, ESSID.decode(), PASS)
    assert res3["valid"] and res3["sessions"][0]["m4_mic"] == "missing"

    # Only M2 present (no M1/M3): no ANonce -> nothing verifiable.
    recs = fx.handshake_records(hs, include_m4=False)
    only_m2 = [recs[0], recs[2]]
    azm, _ = mod.analyze_bytes(fx.pcap_bytes(only_m2))
    resm = mod.verify_analyzer(azm, ESSID.decode(), PASS)
    assert not resm["valid"] and resm["sessions"][0]["m2_mic"] == "missing"

    # M1+M2 only (no M3/M4) verifies the challenge.
    recs_by_ts = fx.handshake_records(hs, with_beacon=False, include_m4=False)[:2]
    az12, _ = mod.analyze_bytes(fx.pcap_bytes(recs_by_ts))
    res12 = mod.verify_analyzer(az12, ESSID.decode(), PASS)
    assert res12["valid"] and res12["sessions"][0]["m2_mic"] == "valid"
    assert res12["sessions"][0]["m3_mic"] == "missing"


def test_tkip_kdv1_and_unsupported_kdv3():
    hs = fx.build_4way(kdv=1, descriptor_type=254)
    az, stats = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(hs)))
    assert stats["msg_counts"] == {"M1": 1, "M2": 1, "M3": 1, "M4": 1}
    res = mod.verify_analyzer(az, ESSID.decode(), PASS)
    s = res["sessions"][0]
    assert res["valid"] and s["kdv"] == 1 and s["ptk_bits"] == 512, s
    assert (s["m2_mic"], s["m3_mic"], s["m4_mic"]) == ("valid", "valid", "valid")

    hs3 = fx.build_4way(kdv=3)
    az3, _ = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(hs3)))
    res3 = mod.verify_analyzer(az3, ESSID.decode(), PASS)
    s3 = res3["sessions"][0]
    assert not res3["valid"] and s3["m2_mic"] == "unsupported" and s3["kdv"] == 3
    assert "not supported" in s3["note"]


def test_essid_unknown_skips_and_override():
    hs = fx.build_4way(pmkid=PMKID)
    data = fx.pcap_bytes(fx.handshake_records(hs, with_beacon=False))
    az, _ = mod.analyze_bytes(data)
    lines, warnings, hsum = mod.extract_hashes(az)
    assert lines == [] and hsum["skipped_no_essid"] == 2
    assert any("ESSID unknown" in w for w in warnings)

    az2, _ = mod.analyze_bytes(data, essid_override="OtherESSID")
    assert az2.essid_for(mod.mac_str(AP), mod.mac_str(STA)) == b"OtherESSID"
    lines2, warnings2, _ = mod.extract_hashes(az2)
    assert len(lines2) == 3 and warnings2 == []
    assert lines2[0].endswith(f"*{b'OtherESSID'.hex()}***")
    assert f"*{b'OtherESSID'.hex()}*" in lines2[1]

    # Association-request SSID is used when no beacon was captured.
    recs = fx.handshake_records(hs, with_beacon=False)
    assoc = fx.assoc_req_frame(AP, STA, b"AssocNet")
    recs.insert(0, (999.0, fx.radiotap() + assoc))
    az3, _ = mod.analyze_bytes(fx.pcap_bytes(recs))
    assert az3.essid_for(mod.mac_str(AP), mod.mac_str(STA)) == b"AssocNet"
    assert len(mod.extract_hashes(az3)[0]) == 3


def test_pmkid_from_m1_and_m2():
    hs = fx.build_4way(pmkid=PMKID, m2_key_data=fx.pmkid_kde(PMKID2))
    az, _ = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(hs)))
    sess = az.session_report(az.session_order[0])
    assert sess["pmkids"] == [PMKID.hex(), PMKID2.hex()]
    lines, _, hsum = mod.extract_hashes(az)
    assert hsum["pmkid_lines"] == 2
    assert any(line.startswith(f"WPA*01*{PMKID2.hex()}*") for line in lines)

    # Duplicate PMKID in M1 and M2 collapses to one line.
    hs_dup = fx.build_4way(pmkid=PMKID, m2_key_data=fx.pmkid_kde(PMKID))
    az_dup, _ = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(hs_dup)))
    assert mod.extract_hashes(az_dup)[2]["pmkid_lines"] == 1

    # A key-data TLV claiming a length past the buffer must not crash the parser.
    assert mod.extract_pmkids(b"\xdd\x14\x00\x0f\xac\x04" + b"\x00" * 5) == []
    assert mod.extract_pmkids(b"\xdd\xff") == []
    bad = fx.build_4way(pmkid=PMKID,
                        m1_key_data=b"\xdd\x14\x00\x0f\xac\x04" + PMKID + b"\xdd\x40\x00")
    az_bad, _ = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(bad)))
    assert az_bad.session_report(az_bad.session_order[0])["pmkids"] == [PMKID.hex()]

    # PMKID inside encrypted key data (M3) is not readable and must be ignored.
    hs3 = fx.build_4way(m3_key_data=fx.pmkid_kde(PMKID2))
    az3, _ = mod.analyze_bytes(fx.pcap_bytes(fx.handshake_records(hs3)))
    assert az3.session_report(az3.session_order[0])["pmkids"] == []


def test_logoff_group_and_other_eapol():
    hs = fx.build_4way()
    recs = fx.handshake_records(hs)
    group = fx.eapol_key(fx.K_ACK | fx.K_MIC | fx.K_SECURE | fx.K_ENC_KEY_DATA | 0, 8,
                         b"\x00" * 32, b"\x22" * 24)
    recs.append((2000.0, fx.radiotap() + fx.data_frame(AP, STA, "ap", group)))
    recs.append((2000.1, fx.radiotap() + fx.data_frame(AP, STA, "sta", fx.eapol_logoff())))
    recs.append((2000.2, fx.radiotap() + fx.data_frame(AP, STA, "sta", fx.eapol_start())))
    recs.append((2000.3, fx.radiotap() + fx.data_frame(AP, STA, "sta", b"\x02\x00\x00\x00")))
    az, stats = mod.analyze_bytes(fx.pcap_bytes(recs))
    assert stats["group_key_frames"] == 1
    assert stats["eapol_logoff"] == 1 and stats["eapol_start"] == 1
    assert stats["eapol_other"] == 1
    assert stats["msg_counts"] == {"M1": 1, "M2": 1, "M3": 1, "M4": 1}
    assert len(az.logoffs) == 1 and az.logoffs[0]["ap"] == mod.mac_str(AP)
    assert len(az.group_frames) == 1
    assert len(az.session_order) == 1   # group keys do not join the 4-way session
    report = az.build_report()
    assert report["logoff"] and report["logoff"][0]["sta"] == mod.mac_str(STA)
    # Group messages never produce EAPOL hash lines.
    lines, _, _ = mod.extract_hashes(az)
    assert all(not line.endswith(("03", "04", "05")) for line in lines)


def test_malformed_and_truncation_never_crash():
    hs = fx.build_4way(pmkid=PMKID)
    mpdu = fx.data_frame(AP, STA, "ap", hs["m1"])
    full = fx.radiotap() + mpdu
    # Every cut of a full radiotap+MPDU record.
    for cut in range(len(full) + 1):
        mod.analyze_bytes(fx.pcap_bytes([(1.0, full[:cut])]))
    # Truncated EAPOL (body length says more than captured) -> malformed, skipped.
    short_m2 = fx.data_frame(AP, STA, "sta", hs["m2"][:-10])
    az, stats = mod.analyze_bytes(fx.pcap_bytes([(1.0, fx.radiotap() + short_m2)]))
    assert stats["malformed_eapol"] == 1 and stats["msg_counts"]["M2"] == 0
    # Key Data Length larger than the EAPOL-Key body -> malformed, skipped.
    bad = bytearray(fx.eapol_key(fx.K_MIC | fx.K_KEY_TYPE, 1, b"\x01" * 32, b""))
    struct.pack_into(">H", bad, 97, 300)
    badf = fx.data_frame(AP, STA, "sta", bytes(bad))
    az, stats = mod.analyze_bytes(fx.pcap_bytes([(1.0, fx.radiotap() + badf)]))
    assert stats["malformed_eapol"] == 1 and stats["msg_counts"]["M2"] == 0
    # EAPOL body shorter than the 95-byte fixed header.
    tiny = b"\x02\x03\x00\x10" + b"\x00" * 16
    az, stats = mod.analyze_bytes(fx.pcap_bytes(
        [(1.0, fx.radiotap() + fx.data_frame(AP, STA, "sta", tiny))]))
    assert stats["malformed_eapol"] == 1
    # Request/Error frames, unknown descriptor and odd flag mixes are ignored.
    for info, desc in ((fx.K_REQUEST | fx.K_ACK | fx.K_KEY_TYPE, 2),
                       (0x0400 | fx.K_MIC | fx.K_KEY_TYPE, 2),
                       (fx.K_ACK | fx.K_KEY_TYPE, 99),
                       (fx.K_ACK, 2)):
        frame = fx.eapol_key(info, 1, b"\x02" * 32, b"", descriptor_type=desc)
        az, stats = mod.analyze_bytes(fx.pcap_bytes(
            [(1.0, fx.radiotap() + fx.data_frame(AP, STA, "ap", frame))]))
        assert sum(stats["msg_counts"].values()) == 0 or info == fx.K_ACK
    # Bad pcap headers surface as EapolError (the CLI turns that into exit 2).
    for blob in (b"", b"\xd4\xc3\xb2\xa1" + b"\x00" * 10,
                 fx.pcap_bytes([], linktype=1), b"not a pcap file at all!!"):
        try:
            mod.analyze_bytes(blob)
            raise AssertionError("accepted invalid pcap")
        except mod.EapolError:
            pass
    # Truncated record header and truncated record payload are counted, not fatal.
    good = fx.pcap_bytes([(1.0, full)])
    az, stats = mod.analyze_bytes(good[:-5])
    assert stats["truncated_records"] == 1 and stats["msg_counts"]["M1"] == 0
    az, stats = mod.analyze_bytes(good + b"\x00" * 7)
    assert stats["truncated_records"] == 1
    # Oversized incl_len aborts safely.
    huge = good[:24] + struct.pack("<IIII", 1, 0, 0xFFFFFFFF, 0xFFFFFFFF) + b"\x00" * 8
    az, stats = mod.analyze_bytes(huge)
    assert stats["truncated_records"] == 1
    # Radiotap flag cases: bad FCS skipped, FCS stripped.
    bad_fcs = fx.radiotap(flags=0x40) + mpdu
    az, stats = mod.analyze_bytes(fx.pcap_bytes([(1.0, bad_fcs)]))
    assert stats["bad_fcs"] == 1 and stats["msg_counts"]["M1"] == 0
    with_fcs = fx.radiotap(flags=0x10) + mpdu + b"\xde\xad\xbe\xef"
    az, stats = mod.analyze_bytes(fx.pcap_bytes([(1.0, with_fcs)]))
    assert stats["msg_counts"]["M1"] == 1
    # Garbage radiotap length / namespace / unsupported bitmap are skipped.
    ns_rt = b"\x00\x00\x08\x00" + struct.pack("<I", 1 << 29)
    unsup_rt = b"\x00\x00\x08\x00" + struct.pack("<I", 1 << 23)
    for rt, key in ((b"\x00\x00\xff\xff\x00\x00\x00\x00", "truncated_radiotap"),
                    (ns_rt, "namespace_skipped"), (unsup_rt, "unsupported_radiotap")):
        az, stats = mod.analyze_bytes(fx.pcap_bytes([(1.0, rt + mpdu)]))
        assert sum(stats["msg_counts"].values()) == 0 and stats[key] == 1, (rt.hex(), stats)


def test_alt_pcap_formats_qos_protected_raw_and_ndjson():
    hs = fx.build_4way(pmkid=PMKID)
    recs = fx.handshake_records(hs)
    # Big-endian nanosecond PCAP.
    az, stats = mod.analyze_bytes(fx.pcap_bytes(recs, endian=">", nano=True))
    assert stats["endian"] == ">" and stats["timestamps"] == "ns"
    assert len(mod.extract_hashes(az)[0]) == 3
    # Raw 802.11 (DLT 105), no radiotap headers.
    raw_recs = []
    for ts, body in recs:
        rt_len, _ = mod.parse_radiotap(body)
        raw_recs.append((ts, body[rt_len:]))
    az, stats = mod.analyze_bytes(fx.pcap_bytes(raw_recs, linktype=105))
    assert stats["linktype"] == 105 and len(az.session_order) == 1
    assert stats["msg_counts"] == {"M1": 1, "M2": 1, "M3": 1, "M4": 1}
    assert len(mod.extract_hashes(az)[0]) == 3
    # QoS data frame (with 2-byte QoS control) still parses.
    qrecs = fx.handshake_records(hs, frame_fn=lambda e, d: fx.data_frame(AP, STA, d, e, qos=True))
    az, stats = mod.analyze_bytes(fx.pcap_bytes(qrecs))
    assert stats["msg_counts"] == {"M1": 1, "M2": 1, "M3": 1, "M4": 1}
    # Protected data frames are skipped and counted.
    precs = [(1.0, fx.radiotap() + fx.data_frame(AP, STA, "ap", hs["m1"], protected=True))]
    az, stats = mod.analyze_bytes(fx.pcap_bytes(precs))
    assert stats["protected_data"] == 1 and stats["msg_counts"]["M1"] == 0
    # IBSS/WDS data frames are ignored.
    wds = bytearray(fx.data_frame(AP, STA, "ap", hs["m1"]))
    wds[1] |= 0x03
    az, stats = mod.analyze_bytes(fx.pcap_bytes([(1.0, fx.radiotap() + bytes(wds))]))
    assert stats["msg_counts"]["M1"] == 0
    # NDJSON: beacon supplies the ESSID; frame/hex objects carry radiotap frames.
    lines = [json.dumps({"type": "beacon", "bssid": mod.mac_str(AP),
                         "ssid": ESSID.decode(), "channel": 6})]
    for i, (_, body) in enumerate(recs[1:]):
        lines.append(json.dumps({"type": "frame", "ts": 10 + i, "hex": body.hex()}))
    lines.append("{not json")
    lines.append(json.dumps({"type": "frame", "hex": "zz"}))
    az, stats = mod.analyze_bytes(("\n".join(lines) + "\n").encode())
    assert stats["linktype"] == "ndjson" and stats["ndjson_bad_lines"] == 2
    assert stats["msg_counts"] == {"M1": 1, "M2": 1, "M3": 1, "M4": 1}
    out, warnings, _ = mod.extract_hashes(az)
    assert len(out) == 3 and warnings == []
    # A raw MPDU inside a hex object works via the fallback path.
    raw_mpdu = fx.data_frame(AP, STA, "sta", hs["m2"]).hex()
    az, stats = mod.analyze_bytes((json.dumps({"type": "frame", "hex": raw_mpdu}) + "\n").encode())
    assert stats["msg_counts"]["M2"] == 1


def test_cli():
    hs = fx.build_4way(pmkid=PMKID)
    pcap = fx.pcap_bytes(fx.handshake_records(hs))
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        pcap_path = td / "cap.pcap"
        pcap_path.write_bytes(pcap)
        out_path = td / "hashes.22000"
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path),
                            "--out", str(out_path)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert r.stdout == ""
        assert stat.S_IMODE(os.stat(out_path).st_mode) == 0o600
        content = out_path.read_text().splitlines()
        assert len(content) == 3, content
        assert "sessions=1" in r.stderr and "pmkid_lines=1" in r.stderr
        assert "eapol_lines=2" in r.stderr

        # Existing 0644 file is tightened to 0600 on overwrite.
        plain = td / "plain.22000"
        plain.write_text("old\n")
        os.chmod(plain, 0o644)
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path),
                            "--out", str(plain), "--quiet"], capture_output=True, text=True)
        assert r.returncode == 0 and r.stderr == ""
        assert stat.S_IMODE(os.stat(plain).st_mode) == 0o600
        assert plain.read_text().splitlines() == content

        # Symlink output is refused and the target is untouched.
        victim = td / "victim.txt"
        victim.write_text("keep")
        link = td / "link.22000"
        link.symlink_to(victim)
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path),
                            "--out", str(link)], capture_output=True, text=True)
        assert r.returncode == 2 and "symlink" in r.stderr
        assert victim.read_text() == "keep"

        # --json emits the structured report on stdout with hash lines.
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path), "--json",
                            "--quiet"], capture_output=True, text=True)
        assert r.returncode == 0 and r.stderr == ""
        report = json.loads(r.stdout)
        assert report["pcap"] == str(pcap_path)
        assert len(report["hashes"]) == 3 and report["sessions"][0]["essid"] == ESSID.decode()
        assert report["hash_summary"]["eapol_lines"] == 2
        assert report["stats"]["msg_counts"]["M3"] == 1

        # No ESSID (no beacon) -> no lines, warning on stderr, exit 0.
        nobeacon = td / "nobeacon.pcap"
        nobeacon.write_bytes(fx.pcap_bytes(fx.handshake_records(hs, with_beacon=False)))
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(nobeacon)],
                           capture_output=True, text=True)
        assert r.returncode == 0 and r.stdout == ""
        assert "warning:" in r.stderr and "ESSID unknown" in r.stderr
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(nobeacon),
                            "--essid", "LabNet", "--quiet"], capture_output=True, text=True)
        assert r.returncode == 0 and len(r.stdout.splitlines()) == 3

        # verify: correct passphrase (from file) -> exit 0; wrong -> exit 1.
        pwfile = td / "pw.txt"
        pwfile.write_text(PASS.decode() + "\n")
        r = subprocess.run([sys.executable, str(TOOL), "verify", str(pcap_path),
                            "--essid", "LabNet", "--passphrase-file", str(pwfile),
                            "--json"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert PASS.decode() not in r.stdout and PASS.decode() not in r.stderr
        vr = json.loads(r.stdout)
        assert vr["valid"] and vr["sessions"][0]["m3_mic"] == "valid"
        r = subprocess.run([sys.executable, str(TOOL), "verify", str(pcap_path),
                            "--essid", "LabNet", "--passphrase", "wrong password!!"],
                           capture_output=True, text=True)
        assert r.returncode == 1 and "not verified" in r.stdout
        assert "wrong password!!" not in r.stdout and "wrong password!!" not in r.stderr
        # verify via --passphrase-fd (pipe).
        rfd, wfd = os.pipe()
        os.write(wfd, PASS + b"\n")
        os.close(wfd)
        try:
            r = subprocess.run([sys.executable, str(TOOL), "verify", str(pcap_path),
                                "--essid", "LabNet", "--passphrase-fd", str(rfd)],
                               capture_output=True, text=True, pass_fds=(rfd,))
        finally:
            os.close(rfd)
        assert r.returncode == 0 and "VALID" in r.stdout, (r.returncode, r.stdout, r.stderr)
        # Missing passphrase source, short passphrase and bad pcap -> exit 2.
        for extra in ([], ["--passphrase", "short"], ["--passphrase"]):
            r = subprocess.run([sys.executable, str(TOOL), "verify", str(pcap_path),
                                "--essid", "LabNet"] + extra, capture_output=True, text=True)
            assert r.returncode == 2, (extra, r.returncode, r.stderr)
        bad = td / "bad.pcap"
        bad.write_bytes(b"garbage")
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(bad)],
                           capture_output=True, text=True)
        assert r.returncode == 2 and "error:" in r.stderr
        r = subprocess.run([sys.executable, str(TOOL), "verify", str(bad), "--essid",
                            "LabNet", "--passphrase", PASS.decode()],
                           capture_output=True, text=True)
        assert r.returncode == 2 and "error:" in r.stderr
        # stdin input works.
        r = subprocess.run([sys.executable, str(TOOL), "extract", "-", "--quiet"],
                           input=pcap, capture_output=True)
        assert r.returncode == 0 and len(r.stdout.splitlines()) == 3


def _read_classic_pcap(data):
    magic = data[:4]
    fmts = {b"\xd4\xc3\xb2\xa1": ("<", 1e6, 6), b"\xa1\xb2\xc3\xd4": (">", 1e6, 6),
            b"\x4d\x3c\xb2\xa1": ("<", 1e9, 9), b"\xa1\xb2\x3c\x4d": (">", 1e9, 9)}
    endian, scale, digits = fmts[magic]
    gh = struct.unpack(endian + "IHHIIII", data[:24])
    pos = 24
    recs = []
    while pos < len(data):
        sec, frac, incl, orig = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        body = data[pos:pos + incl]
        assert len(body) == incl
        pos += incl
        recs.append((sec, frac, orig, body))
    assert pos == len(data)
    return magic, endian, scale, digits, gh, recs


def test_filtered_pcap_export_pcap_input():
    hs = fx.build_4way(pmkid=PMKID)
    hs_recs = fx.handshake_records(hs)  # beacon + M1..M4 (radiotap)
    # Non-EAPOL frames that must not be exported: management, plain IP data, protected data.
    probe = fx.radiotap() + fx.mgmt_frame(4, b"\xff" * 6, STA, b"\xff" * 6,
                                          bytes([0, 7]) + b"ProbeMe")
    ip_hdr = (bytes([0x08, 0x01]) + b"\x00\x00" + AP + STA + AP + b"\x00\x00"
              + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + b"IPDATA")
    plain_ip = fx.radiotap() + ip_hdr
    protected = fx.radiotap() + fx.data_frame(AP, STA, "ap", hs["m1"], protected=True)
    # EAPOL-Logoff is an EAPOL frame (discovered, counted as eapol_logoff): keep it.
    logoff = fx.radiotap() + fx.data_frame(AP, STA, "sta", fx.eapol_logoff())
    # Expected exported bodies in capture order: M1..M4 + logoff.
    interleaved = [hs_recs[0][1], probe, hs_recs[1][1], plain_ip, hs_recs[2][1], protected,
                   hs_recs[3][1], hs_recs[4][1], logoff]
    # Give each record a distinct timestamp (fractional) to verify exact preservation.
    timed = []
    for i, body in enumerate(interleaved):
        timed.append((1000 + i + 0.125 * (i % 4), body))
    pcap = fx.pcap_bytes([(ts, b) for ts, b in timed])
    az, stats = mod.analyze_bytes(pcap, ESSID)
    assert stats["records"] == len(timed)
    s = {body for _ts, body in hs_recs[1:]}
    s.add(logoff)
    expected = [body for _ts, body in timed if body in s]
    assert len(expected) == 5, len(expected)
    assert [r["body"] for r in az.eapol_records] == expected
    data, linktype = mod.filtered_pcap_bytes(az)
    magic, endian, scale, digits, gh, out_recs = _read_classic_pcap(data)
    assert magic == b"\xd4\xc3\xb2\xa1" and linktype == 127
    assert gh == (0xA1B2C3D4, 2, 4, 0, 0, 65535, 127), gh
    assert [r[3] for r in out_recs] == expected
    # Exact original timestamps (seconds + microseconds) preserved.
    src_by_body = {}
    for ts, body in timed:
        sec = int(ts)
        src_by_body.setdefault(body, []).append((sec, int(round((ts - sec) * 1e6))))
    assert [(r[0], r[1]) for r in out_recs] == [src_by_body[b][0] for b in expected]
    # Round-trip: the filtered capture has all four messages + logoff, and yields the same hashes.
    az2, stats2 = mod.analyze_bytes(data, ESSID)
    assert stats2["records"] == 5 and stats2["msg_counts"] == {"M1": 1, "M2": 1, "M3": 1, "M4": 1}
    assert stats2["eapol_logoff"] == 1 and stats2["protected_data"] == 0
    assert mod.extract_hashes(az2)[0] == mod.extract_hashes(az)[0]
    # Header-only export when no EAPOL frame is present (beacon only).
    az_empty, _ = mod.analyze_bytes(fx.pcap_bytes([hs_recs[0]]))
    empty_pcap, lt = mod.filtered_pcap_bytes(az_empty)
    assert lt == 127 and len(empty_pcap) == 24
    assert _read_classic_pcap(empty_pcap)[5] == []
    # Big-endian nanosecond input: header and raw timestamps are preserved.
    ns = fx.pcap_bytes([(ts, b) for ts, b in timed], endian=">", nano=True)
    az_ns, st_ns = mod.analyze_bytes(ns, ESSID)
    assert st_ns["endian"] == ">" and st_ns["timestamps"] == "ns"
    data_ns, lt_ns = mod.filtered_pcap_bytes(az_ns)
    magic_ns, endian_ns, scale_ns, _d, gh_ns, recs_ns = _read_classic_pcap(data_ns)
    assert magic_ns == b"\xa1\xb2\x3c\x4d" and endian_ns == ">" and scale_ns == 1e9 and lt_ns == 127
    assert gh_ns == (0xA1B23C4D, 2, 4, 0, 0, 65535, 127)
    assert [r[3] for r in recs_ns] == expected
    src_ns = {}
    for ts, body in timed:
        sec = int(ts)
        src_ns.setdefault(body, []).append((sec, int(round((ts - sec) * 1e9))))
    assert [(r[0], r[1]) for r in recs_ns] == [src_ns[b][0] for b in expected]
    # Raw 802.11 (DLT 105): radiotap is stripped by the input, linktype 105 is kept.
    raw_recs = [(ts, body[len(fx.radiotap()):]) for ts, body in timed
                if body in s or body in {probe, plain_ip, protected}]
    az_raw, st_raw = mod.analyze_bytes(fx.pcap_bytes(raw_recs, linktype=105), ESSID)
    assert st_raw["linktype"] == 105 and st_raw["msg_counts"]["M2"] == 1
    data_raw, lt_raw = mod.filtered_pcap_bytes(az_raw)
    _, _, _, _, gh_raw, recs_raw = _read_classic_pcap(data_raw)
    assert lt_raw == 105 and gh_raw[6] == 105
    raw_expected = [body[len(fx.radiotap()):] for ts, body in timed if body in s]
    assert [r[3] for r in recs_raw] == raw_expected


def test_filtered_pcap_export_ndjson():
    hs = fx.build_4way(pmkid=PMKID)
    recs = fx.handshake_records(hs, with_beacon=True)
    lines = [json.dumps({"type": "beacon", "bssid": mod.mac_str(AP),
                         "ssid": ESSID.decode(), "channel": 6})]
    for i, (ts, body) in enumerate(recs[1:]):
        lines.append(json.dumps({"type": "frame", "ts": 50 + i * 0.25, "hex": body.hex()}))
    # A non-EAPOL raw management frame in the same NDJSON must not be exported.
    lines.append(json.dumps({"type": "frame", "ts": 60.0,
                             "hex": (fx.radiotap() + fx.beacon_frame(AP, b"Other")).hex()}))
    az, stats = mod.analyze_bytes(("\n".join(lines) + "\n").encode(), ESSID)
    assert stats["linktype"] == "ndjson"
    data, linktype = mod.filtered_pcap_bytes(az)
    magic, endian, _scale, _d, gh, out_recs = _read_classic_pcap(data)
    assert magic == b"\xd4\xc3\xb2\xa1" and endian == "<" and linktype == 127
    assert gh == (0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
    assert [r[3] for r in out_recs] == [body for _ts, body in recs[1:]]
    assert [r[0] for r in out_recs] == [50, 50, 50, 50] and [r[1] for r in out_recs] == [0, 250000, 500000, 750000]
    # Raw MPDU hex input (no radiotap): DLT 105 with the raw frames copied verbatim.
    raw_line = json.dumps({"type": "frame", "hex": fx.data_frame(AP, STA, "sta", hs["m2"]).hex()})
    az_r, _ = mod.analyze_bytes((raw_line + "\n").encode(), ESSID)
    data_r, lt_r = mod.filtered_pcap_bytes(az_r)
    _, _, _, _, gh_r, recs_r = _read_classic_pcap(data_r)
    assert lt_r == 105 and gh_r[6] == 105 and len(recs_r) == 1
    assert recs_r[0][3] == fx.data_frame(AP, STA, "sta", hs["m2"])
    # Mixed radiotap + raw MPDU NDJSON cannot be represented by one DLT: clear error.
    mixed = "\n".join([
        json.dumps({"type": "frame", "hex": recs[1][1].hex()}),
        raw_line,
    ]) + "\n"
    az_m, _ = mod.analyze_bytes(mixed.encode(), ESSID)
    try:
        mod.filtered_pcap_bytes(az_m)
        raise AssertionError("mixed NDJSON linktypes were accepted")
    except mod.EapolError as exc:
        assert "mix linktypes" in str(exc), str(exc)
    # No EAPOL frames in NDJSON: header-only DLT 127 capture.
    only_beacon = json.dumps({"type": "frame", "hex": (fx.radiotap() + fx.beacon_frame(AP, b"X")).hex()})
    az_b, _ = mod.analyze_bytes((only_beacon + "\n").encode())
    data_b, lt_b = mod.filtered_pcap_bytes(az_b)
    assert lt_b == 127 and len(data_b) == 24 and _read_classic_pcap(data_b)[5] == []


def test_pcap_out_cli():
    hs = fx.build_4way(pmkid=PMKID)
    pcap = fx.pcap_bytes(fx.handshake_records(hs))
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        pcap_path = td / "cap.pcap"
        pcap_path.write_bytes(pcap)
        out_pcap = td / "eapol.pcap"
        hashes = td / "hashes.22000"
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path),
                            "--out", str(hashes), "--pcap-out", str(out_pcap)],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert stat.S_IMODE(os.stat(out_pcap).st_mode) == 0o600
        assert "pcap_out=4" in r.stderr and "sessions=1" in r.stderr
        magic, _e, _s, _d, gh, recs = _read_classic_pcap(out_pcap.read_bytes())
        assert magic == b"\xd4\xc3\xb2\xa1" and gh[6] == 127 and len(recs) == 4
        assert len(hashes.read_text().splitlines()) == 3
        # Existing 0644 output is tightened to 0600 on overwrite.
        out_pcap.chmod(0o644)
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path),
                            "--pcap-out", str(out_pcap), "--format", "json", "--quiet"],
                           capture_output=True, text=True)
        assert r.returncode == 0 and r.stderr == "", r.stderr
        assert stat.S_IMODE(os.stat(out_pcap).st_mode) == 0o600
        report = json.loads(r.stdout)
        assert report["pcap_out"] == {"path": str(out_pcap), "frames": 4, "linktype": 127}
        assert report["pcap_out"]["frames"] == len(report["sessions"][0]["messages"])
        # Symlink output is refused and the target is untouched.
        victim = td / "victim.pcap"
        victim.write_bytes(b"keep")
        link = td / "link.pcap"
        link.symlink_to(victim)
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path),
                            "--pcap-out", str(link)], capture_output=True, text=True)
        assert r.returncode == 2 and "symlink" in r.stderr, r.stderr
        assert victim.read_bytes() == b"keep"
        # '-' is refused for --pcap-out (and no hashes are printed).
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(pcap_path),
                            "--pcap-out", "-"], capture_output=True, text=True)
        assert r.returncode == 2 and "--pcap-out" in r.stderr and r.stdout == ""
        # NDJSON input via stdin: export works; mixed linktypes exit 2 with a clear error.
        lines = [json.dumps({"type": "frame", "ts": 1.0 + i * 0.1, "hex": body.hex()})
                 for i, (_ts, body) in enumerate(fx.handshake_records(hs, with_beacon=False))]
        ndjson_path = td / "cap.ndjson"
        ndjson_path.write_text("\n".join(lines) + "\n")
        out_ndjson = td / "from-ndjson.pcap"
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(ndjson_path),
                            "--essid", "LabNet", "--pcap-out", str(out_ndjson), "--quiet"],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        _, _, _, _, gh_n, recs_n = _read_classic_pcap(out_ndjson.read_bytes())
        assert gh_n[6] == 127 and len(recs_n) == 4
        mixed_path = td / "mixed.ndjson"
        mixed_path.write_text("\n".join(lines + [json.dumps(
            {"type": "frame", "hex": fx.data_frame(AP, STA, "sta", hs["m2"]).hex()})]) + "\n")
        r = subprocess.run([sys.executable, str(TOOL), "extract", str(mixed_path),
                            "--pcap-out", str(td / "mixed.pcap")], capture_output=True, text=True)
        assert r.returncode == 2 and "mix linktypes" in r.stderr, r.stderr


def test_replay_bucketing_pmk_whitespace_first_line_and_fifo():
    # Two handshakes between the same (AP, STA): replay=1 (wrong passphrase) followed by
    # replay=2 (valid passphrase). Verify must not let replay=1 hide replay=2, and
    # extract_hashes must not cross-pair ANonce1 with M2 from replay=2.
    hs_bad = fx.build_4way(passphrase=b"wrong-password-1", essid=ESSID, ap=AP, sta=STA,
                           replay=1, anonce=b"\x11" * 32, snonce=b"\x22" * 32)
    hs_good = fx.build_4way(passphrase=PASS, essid=ESSID, ap=AP, sta=STA,
                            replay=2, anonce=b"\x33" * 32, snonce=b"\x44" * 32)
    recs = fx.handshake_records(hs_bad, ap=AP, sta=STA, base_ts=100.0)
    recs += fx.handshake_records(hs_good, ap=AP, sta=STA, with_beacon=False, base_ts=101.0)
    az, _ = mod.analyze_bytes(fx.pcap_bytes(recs))
    vr = mod.verify_analyzer(az, ESSID.decode(), PASS)
    assert vr["valid"] is True, vr
    assert (vr["sessions"][0]["m2_mic"], vr["sessions"][0]["m3_mic"], vr["sessions"][0]["m4_mic"]) == (
        "valid", "valid", "valid"), vr
    lines, _, _ = mod.extract_hashes(az)
    m2_good_hex = hs_good["m2"].hex()
    m2_bad_hex = hs_bad["m2"].hex()
    for line in lines:
        if line.startswith("WPA*02*"):
            parts = line.split("*")
            if parts[7] == m2_good_hex:
                assert parts[6] == hs_good["anonce"].hex(), parts
            elif parts[7] == m2_bad_hex:
                assert parts[6] == hs_bad["anonce"].hex(), parts

    # Real-world R / R+1 replay counter progression still pairs and verifies.
    an, sn = b"\x55" * 32, b"\x66" * 32
    pmk = fx.wpa_pmk(PASS, ESSID)
    kck = fx.wpa_ptk(pmk, AP, STA, an, sn, 384)[:16]
    m1 = fx.eapol_key(fx.K_ACK | fx.K_KEY_TYPE, 10, an, b"")
    m2 = fx.with_mic(fx.eapol_key(fx.K_MIC | fx.K_KEY_TYPE, 10, sn, b""), kck)
    m3 = fx.with_mic(fx.eapol_key(
        fx.K_ACK | fx.K_MIC | fx.K_INSTALL | fx.K_SECURE | fx.K_ENC_KEY_DATA | fx.K_KEY_TYPE,
        11, an, b"\x11" * 24), kck)
    m4 = fx.with_mic(fx.eapol_key(fx.K_MIC | fx.K_SECURE | fx.K_KEY_TYPE, 11, b"\x00" * 32, b""), kck)
    recs_inc = [
        (1.0, fx.radiotap() + fx.beacon_frame(AP, ESSID)),
        (1.1, fx.radiotap() + fx.data_frame(AP, STA, "ap", m1)),
        (1.2, fx.radiotap() + fx.data_frame(AP, STA, "sta", m2)),
        (1.3, fx.radiotap() + fx.data_frame(AP, STA, "ap", m3)),
        (1.4, fx.radiotap() + fx.data_frame(AP, STA, "sta", m4)),
    ]
    az_inc, _ = mod.analyze_bytes(fx.pcap_bytes(recs_inc))
    vr_inc = mod.verify_analyzer(az_inc, ESSID.decode(), PASS)
    assert vr_inc["valid"] is True and vr_inc["sessions"][0]["m2_mic"] == "valid"
    assert vr_inc["sessions"][0]["m3_mic"] == "valid" and vr_inc["sessions"][0]["m4_mic"] == "valid"
    inc_lines, _, _ = mod.extract_hashes(az_inc)
    assert any(l.endswith("*00") for l in inc_lines) and any(l.endswith("*02") for l in inc_lines)

    # Whitespace inside a 64-byte hex-like passphrase must not be accepted as a raw PMK.
    spaced_pmk = (" " + pmk.hex()[:62] + " ").encode("ascii")
    try:
        mod.pmk_from_passphrase(spaced_pmk, ESSID)
        raise AssertionError("accepted whitespace in 64-byte PMK")
    except mod.EapolError:
        pass

    # --passphrase-file reads only the first line; symlink/FIFO inputs are refused without hanging.
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        pw = td / "pw.txt"
        pw.write_text(PASS.decode() + "\nsecond-line-comment\n")
        pcap = td / "hs.pcap"
        pcap.write_bytes(fx.pcap_bytes(fx.handshake_records(hs_good)))
        r = subprocess.run([sys.executable, str(TOOL), "verify", str(pcap),
                            "--essid", ESSID.decode(), "--passphrase-file", str(pw), "--json"],
                           capture_output=True, text=True, timeout=10)
        assert r.returncode == 0 and json.loads(r.stdout)["valid"] is True, r.stderr
        link = td / "link.pcap"
        link.symlink_to(pcap)
        r_l = subprocess.run([sys.executable, str(TOOL), "extract", str(link)],
                             capture_output=True, text=True, timeout=5)
        assert r_l.returncode == 2 and "symlink" in r_l.stderr
        fifo = td / "in.fifo"
        os.mkfifo(str(fifo))
        r_f = subprocess.run([sys.executable, str(TOOL), "verify", str(pcap),
                              "--essid", ESSID.decode(), "--passphrase-file", str(fifo)],
                             capture_output=True, text=True, timeout=5)
        assert r_f.returncode == 2


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in tests:
        fn()
        print(f"ok {fn.__name__}")
    print(f"{len(tests)} eapol-tool tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
