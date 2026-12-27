#!/usr/bin/env python3
"""Offline tests for scripts/t2u-wps-toolkit.py (stdlib only, no USB)."""

import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-wps-toolkit.py"
sys.path.insert(0, str(ROOT / "tests"))
import lab_fixtures as fx  # noqa: E402

spec = importlib.util.spec_from_file_location("t2u_wps_toolkit", TOOL)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

AP = mod.parse_mac("02:00:00:00:00:01")   # toolkit build defaults
STA = mod.parse_mac("02:00:00:00:00:02")
DH_P = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0"
    "598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
    "9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff", 16)


# -- independent WSC framing/crypto helpers (not imported from the tool) ------

def tlv(t, v):
    return struct.pack(">HH", t, len(v)) + v


def tlvs(*pairs):
    return b"".join(tlv(t, v) for t, v in pairs)


def wsc_ie(payload):
    return b"\xdd" + bytes([len(payload) + 4]) + b"\x00\x50\xf2\x04" + payload


def eapol_wsc(code, opcode, payload, flags=0, eap_id=1):
    lf = struct.pack(">H", len(payload)) if flags & 2 else b""
    expanded = (bytes([254]) + (0x00372A).to_bytes(3, "big") + struct.pack(">I", 1)
                + bytes([opcode, flags]) + lf + payload)
    eap_len = 4 + len(expanded)
    eap = bytes([code, eap_id]) + struct.pack(">H", eap_len) + expanded
    return b"\x02\x00" + struct.pack(">H", eap_len) + eap


def eapol_data_frame(to_ap, payload):
    if to_ap:
        hdr = b"\x08\x01\x00\x00" + AP + STA + AP + b"\x00\x00"
    else:
        hdr = b"\x08\x02\x00\x00" + STA + AP + AP + b"\x00\x00"
    return hdr + fx.LLC_EAPOL + payload


def wsc_kdf(key, label, n):
    label_b = label.encode()
    bits = struct.pack(">I", n * 8)
    out, i = b"", 1
    while len(out) < n:
        out += hmac.new(key, struct.pack(">I", i) + label_b + bits, hashlib.sha256).digest()
        i += 1
    return out[:n]


def wsc_authkey(z, nonce_e, mac_e, nonce_r):
    shared = (z % DH_P).to_bytes(192, "big")
    dhkey = hashlib.sha256(shared).digest()
    kdk = hmac.new(dhkey, nonce_e + mac_e + nonce_r, hashlib.sha256).digest()
    keys = wsc_kdf(kdk, "Wi-Fi Easy and Secure Key Derivation", 80)
    return keys[:32]


def wsc_psks(authkey, password):
    half = (len(password) + 1) // 2
    p1 = hmac.new(authkey, password[:half], hashlib.sha256).digest()[:16]
    p2 = hmac.new(authkey, password[half:], hashlib.sha256).digest()[:16]
    return p1, p2


def wsc_hash(authkey, snonce, psk, pk_e, pk_r):
    return hmac.new(authkey, snonce + psk + pk_e + pk_r, hashlib.sha256).digest()


def build_wsc_messages(z_for_hashes, pin, pk_e, pk_r, nonce_e, nonce_r, mac_e,
                       e_s1, e_s2, r_s1, r_s2, plain_secret_nonces=True):
    authkey = wsc_authkey(z_for_hashes, nonce_e, mac_e, nonce_r)
    psk1, psk2 = wsc_psks(authkey, pin.encode())
    eh1 = wsc_hash(authkey, e_s1, psk1, pk_e, pk_r)
    eh2 = wsc_hash(authkey, e_s2, psk2, pk_e, pk_r)
    rh1 = wsc_hash(authkey, r_s1, psk1, pk_e, pk_r)
    rh2 = wsc_hash(authkey, r_s2, psk2, pk_e, pk_r)
    msgs = {
        4: tlvs((0x104A, b"\x10"), (0x1022, b"\x04"), (0x1047, b"\x11" * 16),
                (0x1020, mac_e), (0x101A, nonce_e), (0x1032, pk_e)),
        5: tlvs((0x104A, b"\x10"), (0x1022, b"\x05"), (0x101A, nonce_e),
                (0x1039, nonce_r), (0x1048, b"\x22" * 16), (0x1032, pk_r)),
        7: tlvs((0x104A, b"\x10"), (0x1022, b"\x07"), (0x1039, nonce_r),
                (0x1014, eh1), (0x1015, eh2)),
        8: tlvs((0x104A, b"\x10"), (0x1022, b"\x08"), (0x101A, nonce_e),
                (0x103D, rh1), (0x103E, rh2))
           + (tlv(0x103F, r_s1) if plain_secret_nonces else b""),
        9: tlvs((0x104A, b"\x10"), (0x1022, b"\x09"), (0x1039, nonce_r),
                (0x1018, b"\x00" * 16))
           + (tlv(0x1016, e_s1) if plain_secret_nonces else b""),
        10: tlvs((0x104A, b"\x10"), (0x1022, b"\x0a"), (0x101A, nonce_e),
                 (0x1018, b"\x00" * 16))
            + (tlv(0x1040, r_s2) if plain_secret_nonces else b""),
        11: tlvs((0x104A, b"\x10"), (0x1022, b"\x0b"), (0x1039, nonce_r),
                 (0x1018, b"\x00" * 16))
            + (tlv(0x1017, e_s2) if plain_secret_nonces else b""),
        12: tlvs((0x104A, b"\x10"), (0x1022, b"\x0c"), (0x101A, nonce_e),
                 (0x1018, b"\x00" * 16)),
    }
    return msgs


def wsc_records(msgs, base_ts=2000.0):
    recs = []
    for i, mtype in enumerate(sorted(msgs)):
        enrollee = mtype in (4, 7, 9, 11)
        code = 2 if enrollee else 1
        eap = eapol_wsc(code, 4, msgs[mtype])
        recs.append((base_ts + i * 0.01, fx.radiotap() + eapol_data_frame(enrollee, eap)))
    return recs


def run_cli(*args, input_bytes=None):
    return subprocess.run([sys.executable, str(TOOL)] + list(args),
                          capture_output=True, input=input_bytes)


# -- tests ---------------------------------------------------------------------

def test_tlv_roundtrip_and_malformed():
    payload = tlvs((0x104A, b"\x10"), (0x1022, b"\x07"), (0x1045, b"LabNet"),
                   (0x1008, b"\x01\x08"), (0x101A, b""))
    parsed = mod.parse_tlvs(payload)
    assert parsed == [(0x104A, b"\x10"), (0x1022, b"\x07"), (0x1045, b"LabNet"),
                      (0x1008, b"\x01\x08"), (0x101A, b"")], parsed
    assert mod.build_tlvs(parsed) == payload
    assert mod.parse_tlvs(b"") == []
    # TLV-builder bounds.
    assert mod.build_tlv(0x104A, b"\x10") == payload[:5]
    for bad in ((0x10000, b""), (-1, b""), (0x104A, "not bytes"), (0x104A, b"x" * 0x10000)):
        try:
            mod.build_tlv(*bad)
            raise AssertionError("accepted invalid TLV")
        except mod.WscError:
            pass
    ie = mod.build_vendor_ie(payload)
    assert ie[:6] == b"\xdd" + bytes([len(payload) + 4]) + b"\x00\x50\xf2\x04"
    assert ie[6:] == payload
    assert mod.build_vendor_ie(b"") == b"\xdd\x04\x00\x50\xf2\x04"
    try:
        mod.build_vendor_ie(b"x" * 252)
        raise AssertionError("accepted oversized IE")
    except mod.WscError:
        pass
    # Malformed TLVs are rejected, never silently truncated.
    bad_cases = [
        b"\x10", b"\x10\x4a", b"\x10\x4a\x00", b"\x10\x4a\x00\x04\x10",
        b"\x10\x4a\x00\x01", payload[:-1], payload + b"\x00", payload + b"\x10\x22\x00\x02\x04",
    ]
    for bad in bad_cases:
        try:
            mod.parse_tlvs(bad)
            raise AssertionError(f"accepted malformed TLVs: {bad.hex()}")
        except mod.WscError:
            pass
    try:
        mod.parse_tlvs("not bytes")
        raise AssertionError("accepted str input")
    except mod.WscError:
        pass
    # Attribute decoding names, values and length warnings.
    assert mod.decode_attr(0x1022, b"\x07")["decoded"] == "M3"
    assert mod.decode_attr(0x1022, b"\x04")["name"] == "MSG_TYPE"
    assert mod.decode_attr(0x104A, b"\x20")["decoded"] == "2.0"
    assert mod.decode_attr(0x1012, b"\x00\x04")["decoded"] == "PushButton"
    assert mod.decode_attr(0x1008, b"\x00\x80")["decoded"] == "PushButton"
    assert "Keypad" in mod.decode_attr(0x1008, b"\x01\x08")["decoded"]
    assert mod.decode_attr(0x1020, bytes.fromhex("02aabbccdde1"))["decoded"] == "02:aa:bb:cc:dd:e1"
    assert mod.decode_attr(0x1047, b"\x01" * 16)["name"] == "UUID_E"
    assert "warning" in mod.decode_attr(0x1047, b"\x01")
    assert mod.decode_attr(0x101A, b"\x00" * 16)["name"] == "ENROLLEE_NONCE"
    assert mod.decode_attr(0x1039, b"\x00" * 16)["name"] == "REGISTRAR_NONCE"
    assert mod.decode_attr(0x1014, b"\x00" * 32)["name"] == "E_HASH1"
    assert mod.decode_attr(0x103D, b"\x00" * 32)["name"] == "R_HASH1"
    assert mod.decode_attr(0x1016, b"\x00" * 16)["name"] == "E_SNONCE1"
    assert mod.decode_attr(0x103F, b"\x00" * 16)["name"] == "R_SNONCE1"
    assert mod.decode_attr(0x1032, b"\x00" * 192)["decoded"].startswith("DH group 5")
    assert "DEGENERATE" in mod.decode_attr(0x1032, b"\x00" * 191 + b"\x01")["decoded"]
    assert mod.decode_attr(0x9999, b"ab")["name"] == "ATTR_0x9999"


def test_pin_checksum():
    # hostap wps_pin_checksum/reference PINs.
    assert mod.pin_checksum(1234567) == 0
    assert mod.check_pin("12345670")["checksum_valid"]
    assert mod.check_pin("12345670")["usable"]
    bad = mod.check_pin("12345672")
    assert not bad["checksum_valid"] and bad["checksum"] == 0 and "should be 0" in bad["note"]
    pbc = mod.check_pin("00000000")
    assert pbc["checksum_valid"] and pbc["reserved_pbc"] and not pbc["usable"]
    assert mod.check_pin("11111115")["checksum_valid"]
    assert not mod.check_pin("11111111")["checksum_valid"]
    for badpin in ("1234567", "123456789", "1234567a", "", "１２３４５６７８"):
        res = mod.check_pin(badpin)
        assert not res["checksum_valid"] and not res["usable"]
    assert mod.check_pin("１２３４５６７８")["digits"] is False  # full-width digits are not ASCII
    assert mod.check_pin("12345670")["digits"] is True
    for bad7 in (-1, 10000000):
        try:
            mod.pin_checksum(bad7)
            raise AssertionError("accepted out-of-range PIN prefix")
        except mod.WscError:
            pass
    # Independent cross-check: checksum = (10 - ((3*(d0+d2+d4+d6) + (d1+d3+d5)) % 10)) % 10.
    for p7 in list(range(0, 10000000, 97001)) + [1234567, 9999999, 1, 10]:
        digits = f"{p7:07d}"
        e = sum(int(digits[i]) for i in (0, 2, 4, 6))
        o = sum(int(digits[i]) for i in (1, 3, 5))
        assert mod.pin_checksum(p7) == (10 - ((3 * e + o) % 10)) % 10, p7
    # CLI: valid -> 0, invalid -> 1, --json structure.
    r = run_cli("pin-check", "12345670")
    assert r.returncode == 0 and b"checksum OK" in r.stdout
    r = run_cli("pin-check", "12345672", "--json")
    assert r.returncode == 1
    assert json.loads(r.stdout)["checksum"] == 0
    assert json.loads(r.stdout)["checksum_valid"] is False


def test_build_parse_roundtrip_all_messages():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        pcap_recs = []
        ts = 3000.0
        for mtype, name in enumerate(["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"]):
            out = td / f"{name}.bin"
            r = run_cli("build", name, "--transport", "data", "--out", str(out), "--quiet")
            assert r.returncode == 0, r.stderr
            assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
            frame = out.read_bytes()
            assert frame[:2] == (b"\x08\x01" if name in ("M1", "M3", "M5", "M7") else b"\x08\x02")
            assert frame[24:32] == fx.LLC_EAPOL
            pcap_recs.append((ts, fx.radiotap() + frame))
            ts += 0.01
        pcap = td / "wsc.pcap"
        pcap.write_bytes(fx.pcap_bytes(pcap_recs))
        r = run_cli("parse", str(pcap), "--json")
        assert r.returncode == 0, r.stderr
        report = json.loads(r.stdout)
        msgs = report["messages"]
        assert [m["msg_name"] for m in msgs] == ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"]
        assert report["by_message_type"] == {n: 1 for n in ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"]}
        for i, m in enumerate(msgs):
            assert m["source"] == "eapol" and m["frame_type"] == "EAP-WSC"
            assert m["opcode"] == "WSC_MSG" and m["eap_id"] == 1 and m["flags"] == 0
            assert m["ap"] == mod.mac_str(AP) and m["sta"] == mod.mac_str(STA)
            names = [a["name"] for a in m["attrs"]]
            assert names[0] == "VERSION" and names[1] == "MSG_TYPE"
            if i % 2 == 0:  # M1/M3/M5/M7: Enrollee -> Registrar
                assert m["direction"] == "STA->AP" and m["eap_code"] == "Response"
            else:
                assert m["direction"] == "AP->STA" and m["eap_code"] == "Request"
            assert m["error"] is None
        by = {m["msg_name"]: {a["name"]: a for a in m["attrs"]} for m in msgs}
        assert by["M1"]["MAC_ADDR"]["decoded"] == mod.mac_str(STA)
        assert by["M1"]["PUBLIC_KEY"]["len"] == 192
        assert by["M1"]["ENROLLEE_NONCE"]["len"] == 16
        assert by["M1"]["CONFIG_METHODS"]["decoded"] == "Display, Keypad"
        assert by["M1"]["AUTH_TYPE_FLAGS"]["decoded"] == "WPA2PSK"
        assert by["M1"]["ENCR_TYPE_FLAGS"]["decoded"] == "AES"
        assert by["M1"]["DEV_PASSWORD_ID"]["decoded"] == "Default"
        assert by["M2"]["UUID_R"]["len"] == 16 and by["M2"]["REGISTRAR_NONCE"]["len"] == 16
        assert by["M3"]["E_HASH1"]["len"] == 32 and by["M3"]["E_HASH2"]["len"] == 32
        assert by["M3"]["AUTHENTICATOR"]["len"] == 8
        assert by["M4"]["R_HASH1"]["len"] == 32 and by["M4"]["R_HASH2"]["len"] == 32
        assert "ENCR_SETTINGS" in by["M4"] and "ENCR_SETTINGS" in by["M5"]
        assert "ENCR_SETTINGS" in by["M6"] and "ENCR_SETTINGS" in by["M7"]
        assert "ENCR_SETTINGS" in by["M8"]
        assert "PUBLIC_KEY" not in by["M3"]
        # Text output decodes the same capture and prints the summary line.
        r = run_cli("parse", str(pcap))
        assert r.returncode == 0
        text = r.stdout.decode()
        assert "msg=M1" in text and "0x1014 E_HASH1" in text and "summary: 8 WSC message(s)" in text
        # Symlink output on build is refused.
        victim = td / "victim.bin"
        victim.write_bytes(b"keep")
        link = td / "link.bin"
        link.symlink_to(victim)
        r = run_cli("build", "M1", "--out", str(link))
        assert r.returncode == 2 and b"symlink" in r.stderr
        assert victim.read_bytes() == b"keep"


def test_build_options_and_transports():
    # eapol transport: hex on stdout, EAPOL/EAP/expanded header fields.
    r = run_cli("build", "M1", "--eap-id", "7", "--opcode", "start")
    assert r.returncode == 0
    frame = bytes.fromhex(r.stdout.decode().strip())
    assert frame[:2] == b"\x02\x00"
    body_len = struct.unpack_from(">H", frame, 2)[0]
    assert body_len == len(frame) - 4
    assert frame[4:6] == b"\x02\x07"  # Response, id 7
    assert struct.unpack_from(">H", frame, 6)[0] == body_len  # EAP length includes header
    assert frame[8] == 254 and frame[9:12] == b"\x00\x37\x2a"
    assert frame[12:16] == b"\x00\x00\x00\x01" and frame[16] == 1  # WSC_Start
    # Parse it back via --hex auto detection.
    r = run_cli("parse", "--hex", frame.hex(), "--json")
    assert r.returncode == 0, r.stderr
    m = json.loads(r.stdout)["messages"][0]
    assert m["msg_name"] == "M1" and m["opcode"] == "WSC_Start" and m["eap_id"] == 7
    assert m["source"] == "eapol" and m["ap"] is None

    # wsc-ie transport: M3 (nonce + hashes + authenticator) fits in one IE.
    r = run_cli("build", "M2", "--transport", "wsc-ie")  # M2 carries a 192-byte DH key
    assert r.returncode == 2 and b"too long" in r.stderr
    r = run_cli("build", "M3", "--transport", "wsc-ie", "--json",
                "--registrar-nonce", "aa" * 16, "--e-hash1", "11" * 32, "--e-hash2", "22" * 32)
    assert r.returncode == 0, r.stderr
    doc = json.loads(r.stdout)
    ie = bytes.fromhex(doc["hex"])
    assert ie[0] == 0xDD and ie[1] == len(ie) - 2 and ie[2:6] == b"\x00\x50\xf2\x04"
    assert doc["message"] == "M3" and doc["length"] == len(ie)
    r = run_cli("parse", "--hex", ie.hex(), "--json")
    m = json.loads(r.stdout)["messages"][0]
    assert m["source"] == "ie" and m["msg_name"] == "M3"
    assert {a["name"]: a for a in m["attrs"]}["REGISTRAR_NONCE"]["value"] == "aa" * 16

    # assoc-req transport is a management frame carrying SSID + WSC IE.
    r = run_cli("build", "M4", "--transport", "assoc-req", "--ssid", "WPSLab")
    assert r.returncode == 0, r.stderr
    assoc = bytes.fromhex(r.stdout.decode().strip())
    assert assoc[0] == 0x00 and assoc[1] == 0x00 and len(assoc) > 40
    r = run_cli("parse", "--hex", assoc.hex(), "--json")
    m = json.loads(r.stdout)["messages"][0]
    assert m["source"] == "ie" and m["frame_type"] == "AssocRequest"
    assert m["direction"] == "STA->AP" and m["msg_name"] == "M4"
    assert m["ap"] == mod.mac_str(AP) and m["sta"] == mod.mac_str(STA)

    # data transport parsed directly from hex as a raw 802.11 MPDU.
    r = run_cli("build", "M3", "--transport", "data", "--e-hash1", "11" * 32, "--e-hash2", "22" * 32)
    mpdu = bytes.fromhex(r.stdout.decode().strip())
    r = run_cli("parse", "--hex", mpdu.hex(), "--json")
    m = json.loads(r.stdout)["messages"][0]
    assert m["msg_name"] == "M3" and m["direction"] == "STA->AP" and m["sta"] == mod.mac_str(STA)
    # Raw MPDU inside a DLT 105 PCAP parses too.
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "raw.pcap"
        p.write_bytes(fx.pcap_bytes([(1.0, mpdu)], linktype=105))
        r = run_cli("parse", str(p), "--json")
        assert json.loads(r.stdout)["stats"]["linktype"] == 105
        assert json.loads(r.stdout)["messages"][0]["msg_name"] == "M3"

    # Fragmented flags: MF|LF adds the 2-byte total length and is parsed back.
    r = run_cli("build", "M5", "--flags", "3", "--e-s1", "cc" * 16)
    assert r.returncode == 0
    frag = bytes.fromhex(r.stdout.decode().strip())
    r = run_cli("parse", "--hex", frag.hex(), "--json")
    m = json.loads(r.stdout)["messages"][0]
    assert m["flags"] == 3 and m["fragmented"] is True and m["msg_type"] == 0x09
    assert m["total_length"] == m["payload_len"]
    assert {a["name"]: a for a in m["attrs"]}["E_SNONCE1"]["value"] == "cc" * 16
    # --attr overrides an existing attribute and appends a new one.
    r = run_cli("build", "M1", "--attr", "0x1022=03", "--attr", "0x1045=54657374", "--json")
    attrs = {a["name"]: a for a in json.loads(r.stdout)["attrs"]}
    assert attrs["MSG_TYPE"]["decoded"] == "ProbeResponse"
    assert attrs["SSID"]["value"] == b"Test".hex()
    # Bad inputs -> exit 2.
    for bad in (["build", "M9x"], ["build", "M1", "--enrollee-nonce", "00"],
                ["build", "M1", "--public-key", "00" * 10], ["build", "M1", "--e-s1", "zz"],
                ["build", "M1", "--attr", "noequals"], ["build", "M1", "--transport", "bogus"],
                ["build", "M1", "--eap-code", "9"]):
        r = run_cli(*bad)
        assert r.returncode == 2, (bad, r.returncode, r.stderr)
    # Standalone TLV hex auto-detects and parses.
    payload = tlvs((0x104A, b"\x10"), (0x1022, b"\x04"), (0x101A, b"\x33" * 16))
    r = run_cli("parse", "--hex", payload.hex(), "--json")
    m = json.loads(r.stdout)["messages"][0]
    assert m["source"] == "tlv" and m["msg_name"] == "M1"
    # Invalid message name/value types in the decoder never crash.
    for bad in (b"\x10\x22", b"\x10\x22\x00\x05\x04"):
        try:
            mod.parse_tlvs(bad)
            raise AssertionError("accepted malformed TLV")
        except mod.WscError:
            pass


def test_parse_ie_and_malformed_frames():
    # Beacon carrying a WSC IE with M1-shaped attributes.
    payload = tlvs((0x104A, b"\x10"), (0x1022, b"\x04"), (0x1047, b"\x44" * 16),
                   (0x101A, b"\x55" * 16))
    beacon = fx.beacon_frame(AP, b"LabNet", extra_ies=wsc_ie(payload))
    rec = (1.0, fx.radiotap() + beacon)
    az = mod.analyze_pcap_bytes(fx.pcap_bytes([rec]))
    assert len(az.messages) == 1
    m = az.messages[0]
    assert m["source"] == "ie" and m["frame_type"] == "Beacon" and m["msg_name"] == "M1"
    assert m["ap"] == mod.mac_str(AP)

    # Every truncation of an EAP-WSC data frame is handled without crashing.
    eap = eapol_wsc(2, 4, payload)
    frame = eapol_data_frame(True, eap)
    full = fx.radiotap() + frame
    for cut in range(len(full) + 1):
        mod.analyze_pcap_bytes(fx.pcap_bytes([(1.0, full[:cut])]))

    # Malformed TLV inside a well-framed EAP-WSC message: recorded with an error.
    bad_payload = tlvs((0x104A, b"\x10"), (0x1022, b"\x04")) + b"\x10\x1a\x00\x20\x01\x02"
    bad = fx.radiotap() + eapol_data_frame(True, eapol_wsc(2, 4, bad_payload))
    az = mod.analyze_pcap_bytes(fx.pcap_bytes([(1.0, bad)]))
    assert az.stats["tlv_errors"] == 1 and az.stats["malformed"] == 1
    assert az.messages[0]["error"] and "exceeds" in az.messages[0]["error"]
    assert az.messages[0]["msg_name"] is None

    # Truncated EAPOL body / EAP length mismatch are counted, not fatal.
    short_eapol = fx.radiotap() + eapol_data_frame(True, eap[:-3])
    az = mod.analyze_pcap_bytes(fx.pcap_bytes([(1.0, short_eapol)]))
    assert az.stats["eap_malformed"] == 1 and not az.messages
    bad_eap = bytearray(eapol_wsc(2, 4, payload))
    struct.pack_into(">H", bad_eap, 6, 500)  # EAP length beyond the EAPOL body
    az = mod.analyze_pcap_bytes(fx.pcap_bytes(
        [(1.0, fx.radiotap() + eapol_data_frame(True, bytes(bad_eap)))]))
    assert az.stats["eap_malformed"] == 1 and not az.messages

    # Non-WSC EAP, non-EAP EAPOL and protected data are ignored safely.
    non_wsc = b"\x02\x00\x00\x0a\x02\x01\x00\x06\x01\x02\x03\x04\x05\x06"
    eapol_start = b"\x02\x01\x00\x00"
    recs = [(1.0, fx.radiotap() + eapol_data_frame(True, non_wsc)),
            (1.1, fx.radiotap() + eapol_data_frame(True, eapol_start)),
            (1.2, fx.radiotap() + fx.data_frame(AP, STA, "ap", eap, protected=True))]
    az = mod.analyze_pcap_bytes(fx.pcap_bytes(recs))
    assert not az.messages and az.stats["eapol_other"] >= 1

    # Bad FCS skipped; FCS stripped; bad pcap inputs raise WscError.
    az = mod.analyze_pcap_bytes(fx.pcap_bytes([(1.0, fx.radiotap(flags=0x40) + frame)]))
    assert az.stats["bad_fcs"] == 1 and not az.messages
    az = mod.analyze_pcap_bytes(fx.pcap_bytes(
        [(1.0, fx.radiotap(flags=0x10) + frame + b"\x01\x02\x03\x04")]))
    assert len(az.messages) == 1
    for blob in (b"", b"\xd4\xc3\xb2\xa1" + b"\x00" * 8, fx.pcap_bytes([], linktype=1)):
        try:
            mod.analyze_pcap_bytes(blob)
            raise AssertionError("accepted invalid pcap")
        except mod.WscError:
            pass
    good = fx.pcap_bytes([(1.0, full)])
    az = mod.analyze_pcap_bytes(good[:-4])
    assert az.stats["truncated_records"] == 1


def test_wsc_message_type_constants():
    # WSC spec / hostap wps_defs.h values (M2D occupies 0x06).
    assert (mod.WSC_M1, mod.WSC_M2, mod.WSC_M2D, mod.WSC_M3, mod.WSC_M4) == (4, 5, 6, 7, 8)
    assert (mod.WSC_M5, mod.WSC_M6, mod.WSC_M7, mod.WSC_M8) == (9, 10, 11, 12)
    assert (mod.WSC_ACK_TYPE, mod.WSC_NACK_TYPE, mod.WSC_DONE_TYPE) == (0x0D, 0x0E, 0x0F)
    assert mod.WSC_MSG_FOR_NAME["M3"] == 7 and mod.WSC_MSG_FOR_NAME["M8"] == 12
    assert mod.WSC_OPCODES == {1: "WSC_Start", 2: "WSC_ACK", 3: "WSC_NACK",
                               4: "WSC_MSG", 5: "WSC_Done", 6: "WSC_FRAG_ACK"}
    # Commonly used attributes sit at the spec numbers.
    assert (mod.ATTR_E_HASH1, mod.ATTR_E_HASH2, mod.ATTR_R_HASH1, mod.ATTR_R_HASH2) == (
        0x1014, 0x1015, 0x103D, 0x103E)
    assert (mod.ATTR_E_SNONCE1, mod.ATTR_E_SNONCE2, mod.ATTR_ENROLLEE_NONCE,
            mod.ATTR_REGISTRAR_NONCE) == (0x1016, 0x1017, 0x101A, 0x1039)
    assert (mod.ATTR_PUBLIC_KEY, mod.ATTR_UUID_E, mod.ATTR_MAC_ADDR, mod.ATTR_CONFIG_METHODS) == (
        0x1032, 0x1047, 0x1020, 0x1008)


def test_pixie_degenerate_key_pin_vector():
    pin = "12345670"
    nonce_e, nonce_r = bytes(range(16)), bytes(range(16, 32))
    mac_e = STA
    pk_e = pow(2, 12345, DH_P).to_bytes(192, "big")
    # Registrar public key = 1: any private exponent yields shared secret 1.
    pk_r = b"\x00" * 191 + b"\x01"
    e_s1, e_s2, r_s1, r_s2 = b"\xaa" * 16, b"\xbb" * 16, b"\xcc" * 16, b"\xdd" * 16
    msgs = build_wsc_messages(1, pin, pk_e, pk_r, nonce_e, nonce_r, mac_e,
                              e_s1, e_s2, r_s1, r_s2)
    recs = [(t, fx.radiotap() + fx.data_frame(AP, STA,
                                              "sta" if (i in (4, 7, 9, 11)) else "ap", e))
            for i, (t, e) in enumerate([(2000.0, eapol_wsc(2, 4, msgs[4])),
                                        (2000.1, eapol_wsc(1, 4, msgs[5])),
                                        (2000.2, eapol_wsc(2, 4, msgs[7])),
                                        (2000.3, eapol_wsc(1, 4, msgs[8])),
                                        (2000.4, eapol_wsc(2, 4, msgs[9])),
                                        (2000.5, eapol_wsc(1, 4, msgs[10])),
                                        (2000.6, eapol_wsc(2, 4, msgs[11])),
                                        (2000.7, eapol_wsc(1, 4, msgs[12]))])]
    az = mod.analyze_pcap_bytes(fx.pcap_bytes(recs))
    assert [m["msg_name"] for m in az.messages] == ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"]
    assert len(mod.group_wsc_sessions(az.messages)) == 1

    # Correct PIN: degenerate key detected, AuthKey derived, all four hashes valid.
    res = mod.pixie_analyze(az, pin=pin)
    codes = [f["code"] for f in res["findings"]]
    assert "degenerate_public_key" in codes, codes
    s = res["sessions"][0]
    assert s["recoverable"] is True and s["authkey_derived"] is True
    assert s["pin_verified"] is True
    assert s["hash_checks"] == {"e_hash1": "valid", "e_hash2": "valid",
                                "r_hash1": "valid", "r_hash2": "valid"}, s["hash_checks"]
    assert s["secret_source"] == "registrar_public_key_one"
    assert res["recoverable"] and res["pin_verified"] is True
    assert "pin_verified" in codes

    # Wrong PIN with a different first half: all four hashes reject.
    res_bad = mod.pixie_analyze(az, pin="87654325")
    s = res_bad["sessions"][0]
    assert s["pin_verified"] is False and s["authkey_derived"] is True
    assert set(s["hash_checks"].values()) == {"invalid"}, s["hash_checks"]
    assert res_bad["pin_verified"] is False
    # Wrong last digit only ("12345678"): first half matches PSK1 hashes, second rejects.
    res_half = mod.pixie_analyze(az, pin="12345678")
    s = res_half["sessions"][0]
    assert s["pin_verified"] is False and s.get("pin_partial_match") is True
    assert s["hash_checks"] == {"e_hash1": "valid", "e_hash2": "invalid",
                                "r_hash1": "valid", "r_hash2": "invalid"}, s["hash_checks"]

    # No PIN: recoverable, verification pending.
    res_nopin = mod.pixie_analyze(az)
    s = res_nopin["sessions"][0]
    assert s["pin_verified"] is None and s["recoverable"] is True and s["authkey_derived"] is True
    assert "--pin" in s["reason"]

    # Secret nonces absent from capture: pass them via extra / CLI options.
    msgs2 = build_wsc_messages(1, pin, pk_e, pk_r, nonce_e, nonce_r, mac_e,
                               e_s1, e_s2, r_s1, r_s2, plain_secret_nonces=False)
    az2 = mod.analyze_pcap_bytes(fx.pcap_bytes(wsc_records(msgs2)))
    res_hidden = mod.pixie_analyze(az2, pin=pin)
    s = res_hidden["sessions"][0]
    assert s["pin_verified"] is None and set(s["hash_checks"].values()) == {"not_checked"}
    assert "E-S1" in s["reason"]
    res_extra = mod.pixie_analyze(az2, pin=pin, extra={"e_s1": e_s1, "e_s2": e_s2,
                                                       "r_s1": r_s1, "r_s2": r_s2})
    s = res_extra["sessions"][0]
    assert s["pin_verified"] is True and set(s["hash_checks"].values()) == {"valid"}

    # CLI round trip.
    with tempfile.TemporaryDirectory() as td:
        pcap = Path(td) / "wsc.pcap"
        pcap.write_bytes(fx.pcap_bytes(recs))
        r = run_cli("pixie", str(pcap), "--pin", pin, "--json")
        assert r.returncode == 0, r.stderr
        doc = json.loads(r.stdout)
        assert doc["pin_verified"] is True and doc["recoverable"] is True
        assert doc["sessions"][0]["hash_checks"]["e_hash1"] == "valid"
        # Private material must never be printed.
        assert bytes.fromhex(wsc_authkey(1, nonce_e, mac_e, nonce_r).hex()).hex() not in r.stdout.decode()
        assert "Wi-Fi Easy" not in r.stdout.decode()
        r = run_cli("pixie", str(pcap), "--pin", "87654325", "--json")
        assert r.returncode == 0 and json.loads(r.stdout)["pin_verified"] is False
        r = run_cli("pixie", str(pcap))  # text output
        assert r.returncode == 0 and b"recoverable=yes" in r.stdout and b"reason:" in r.stdout
        r = run_cli("pixie", str(pcap), "--pin", pin, "--strict")
        assert r.returncode == 0


def test_pixie_weak_patterns_and_dh_private():
    # Non-degenerate keys + static reuse across two sessions + reused nonce.
    nonce_e, nonce_r = b"\x01" * 16, b"\x02" * 16
    pk_e = pow(2, 111, DH_P).to_bytes(192, "big")
    pk_r = pow(2, 222, DH_P).to_bytes(192, "big")
    msgs = {
        **build_wsc_messages(1, "12345670", pk_e, pk_r, nonce_e, nonce_r, STA,
                             b"\xaa" * 16, b"\xbb" * 16, b"\xcc" * 16, b"\xdd" * 16),
    }
    # Session 1 (M1..M4), session 2 starts at M1 with new (reused) nonces.
    recs = [(2000.0 + i * 0.01, fx.radiotap() + fx.data_frame(
        AP, STA, "sta" if i in (4, 7, 9) else "ap", eapol_wsc(2 if i in (4, 7, 9) else 1, 4, msgs[i])))
        for i in (4, 5, 7, 8, 9)]
    msgs_b = build_wsc_messages(1, "12345670", pk_e, pk_r, nonce_e, nonce_r, STA,
                                b"\xaa" * 16, b"\xbb" * 16, b"\xcc" * 16, b"\xdd" * 16)
    recs_b = [(2100.0 + i * 0.01, fx.radiotap() + fx.data_frame(
        AP, STA, "sta" if i in (4, 7, 9) else "ap", eapol_wsc(2 if i in (4, 7, 9) else 1, 4, msgs_b[i])))
        for i in (4, 5, 7, 8, 9)]
    az = mod.analyze_pcap_bytes(fx.pcap_bytes(recs + recs_b))
    res = mod.pixie_analyze(az, pin="12345670")
    codes = [f["code"] for f in res["findings"]]
    assert codes.count("degenerate_public_key") == 0
    assert "static_enrollee_public_key" in codes and "static_registrar_public_key" in codes
    assert "nonce_e_reuse" in codes and "nonce_r_reuse" in codes
    assert "secret_nonce_reuse_e_s1" in codes
    assert len(res["sessions"]) == 2
    for s in res["sessions"]:
        assert s["recoverable"] is False and s["authkey_derived"] is False
        assert s["pin_verified"] is None
        assert "static DH public key reuse" in s["reason"] or "no degenerate" in s["reason"]
    assert res["recoverable"] is False and res["pin_verified"] is None
    with tempfile.TemporaryDirectory() as td:
        pcap = Path(td) / "weak.pcap"
        pcap.write_bytes(fx.pcap_bytes(recs + recs_b))
        r = run_cli("pixie", str(pcap), "--json", "--strict")
        assert r.returncode == 1
        assert json.loads(r.stdout)["recoverable"] is False

    # Zero nonces are flagged.
    zero_msgs = build_wsc_messages(1, "12345670", pk_e, pk_r, b"\x00" * 16, b"\x00" * 16, STA,
                                   b"\xaa" * 16, b"\xbb" * 16, b"\xcc" * 16, b"\xdd" * 16)
    az0 = mod.analyze_pcap_bytes(fx.pcap_bytes(wsc_records(zero_msgs)))
    res0 = mod.pixie_analyze(az0)
    codes0 = [f["code"] for f in res0["findings"]]
    assert "zero_enrollee_nonce" in codes0 and "zero_registrar_nonce" in codes0
    assert res0["sessions"][0]["authkey_derived"] is False

    # Known DH private key (--dh-private): shared secret from peer public key.
    a, b = 424242, 777777
    z = pow(pow(2, b, DH_P), a, DH_P)
    pk_r_b = pow(2, b, DH_P).to_bytes(192, "big")
    msgs_c = build_wsc_messages(z, "12345670", pk_e, pk_r_b,
                                b"\x31" * 16, b"\x32" * 16, STA,
                                b"\xaa" * 16, b"\xbb" * 16, b"\xcc" * 16, b"\xdd" * 16)
    azc = mod.analyze_pcap_bytes(fx.pcap_bytes(wsc_records(msgs_c)))
    res_no = mod.pixie_analyze(azc, pin="12345670")
    assert res_no["sessions"][0]["pin_verified"] is None
    assert res_no["sessions"][0]["recoverable"] is False
    res_dh = mod.pixie_analyze(azc, pin="12345670", dh_private=a.to_bytes(3, "big"))
    s = res_dh["sessions"][0]
    assert s["pin_verified"] is True and s["recoverable"] is True
    assert s["secret_source"] == "enrollee_private_key"
    assert set(s["hash_checks"].values()) == {"valid"}
    res_wrong_role = mod.pixie_analyze(azc, pin="12345670", dh_private=a.to_bytes(3, "big"),
                                       dh_role="registrar")
    # Registrar's private key is not `a`: Z differs and the PIN does not verify.
    assert res_wrong_role["sessions"][0]["pin_verified"] is False

    # Degenerate p-1 key and zero key are found as degenerate.
    for pk, expect in (((DH_P - 1).to_bytes(192, "big"), "enrollee_public_key_minus_one"),
                       (b"\x00" * 192, "enrollee_public_key_zero")):
        # Use the Enrollee key as the degenerate one (append to M1).
        m = dict(msgs_c)
        m[4] = tlvs((0x104A, b"\x10"), (0x1022, b"\x04"), (0x1020, STA),
                    (0x101A, b"\x31" * 16), (0x1032, pk))
        azd = mod.analyze_pcap_bytes(fx.pcap_bytes(wsc_records(m)))
        resd = mod.pixie_analyze(azd)
        assert resd["sessions"][0]["authkey_derived"] is True
        assert expect in resd["sessions"][0]["candidate_sources"], resd["sessions"][0]
        assert any(f["code"] == "degenerate_public_key" for f in resd["findings"])

    # CLI validation errors.
    with tempfile.TemporaryDirectory() as td:
        pcap = Path(td) / "x.pcap"
        pcap.write_bytes(fx.pcap_bytes(recs))
        for bad in (["pixie", str(pcap), "--pin", "1234"],
                    ["pixie", str(pcap), "--pin", "1234567a"],
                    ["pixie", str(pcap), "--e-s1", "00"],
                    ["pixie", str(pcap), "--dh-private", "01"],
                    ["pixie", str(Path(td) / "missing.pcap")],
                    ["pixie"],
                    ["parse", "--hex", "zz"],
                    ["parse", str(Path(td) / "missing.pcap")],
                    ["build", "M7", "--ssid", "x" * 33],
                    ["build", "M1", "--attr", "notanint=01"]):
            r = run_cli(*bad)
            assert r.returncode == 2, (bad, r.returncode, r.stderr)

        # assoc-req capability & listen interval are little-endian.
        r_ar = run_cli("build", "M4", "--transport", "assoc-req", "--ssid", "WPSLab")
        assert r_ar.returncode == 0, r_ar.stderr
        assoc = bytes.fromhex(r_ar.stdout.decode().strip())
        assert struct.unpack_from("<HH", assoc, 24) == (0x0411, 10)
        # --opcode frag-ack maps to WSC_FRAG_ACK (6).
        r_fa = run_cli("build", "M1", "--opcode", "frag-ack")
        assert r_fa.returncode == 0
        assert bytes.fromhex(r_fa.stdout.decode().strip())[16] == mod.OP_FRAG_ACK
        # Symlink/FIFO PCAP input refused without hanging.
        link = Path(td) / "link.pcap"
        link.symlink_to(pcap)
        assert run_cli("parse", str(link)).returncode == 2
        fifo = Path(td) / "in.fifo"
        os.mkfifo(str(fifo))
        r_fifo = subprocess.run([sys.executable, str(TOOL), "parse", str(fifo)],
                                capture_output=True, timeout=5)
        assert r_fifo.returncode == 2
        # Build rejects 190-byte DH public key (aligned with DH_LEN = 192).
        assert run_cli("build", "M1", "--public-key", "00" * 190).returncode == 2


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in tests:
        fn()
        print(f"ok {fn.__name__}")
    print(f"{len(tests)} wps-toolkit tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
