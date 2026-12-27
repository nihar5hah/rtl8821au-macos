#!/usr/bin/env python3
"""Offline tests for scripts/t2u-pcap-analyze.py (stdlib only, no USB)."""

import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "t2u-pcap-analyze.py"

spec = importlib.util.spec_from_file_location("t2u_pcap_analyze", TOOL)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

GLOBAL_LE_US = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)


def rec(body, ts=1000, frac=0):
    return struct.pack("<IIII", ts, frac, len(body), len(body)) + body


def with_fcs(frame, corrupt=False):
    crc = zlib.crc32(frame) & 0xFFFFFFFF
    if corrupt:
        crc ^= 0xFFFFFFFF
    return frame + struct.pack("<I", crc)


def make_rt(present, tsft=None, flags=None, freq=None, rssi=None, mcs=None, vht=None, extra_bytes=None):
    """Build radiotap header from present bitmap using the spec table."""
    rt = bytearray(b"\x00\x00\x00\x00" + struct.pack("<I", present))
    struct.pack_into("<H", rt, 2, 0)  # patched later
    fields = {
        0: (tsft, "<Q"),
        1: (flags, "B"),
        3: ((freq, 0x80 if (freq and freq < 3000) else 0x100) if freq else None, "<HH"),
        5: (rssi, "<b"),
    }
    sizes = {k: (a, s) for k, (a, s) in mod.RADIOTAP_FIELDS.items()}
    for bit in sorted(k for k in sizes if present & (1 << k)):
        align, size = sizes[bit]
        off = (len(rt) + align - 1) & ~(align - 1)
        while len(rt) < off:
            rt.append(0)
        val, fmt = fields.get(bit, (None, None))
        if bit == 2:
            rt.extend(b"\x04")  # RATE 2 Mbps*2 = 4
        elif bit == 19:
            rt.extend(mcs if mcs is not None else b"\x16\x00\x07")
        elif bit == 21:
            rt.extend(vht if vht is not None else bytes(range(12)))
        elif val is not None:
            rt.extend(struct.pack(fmt, *val) if isinstance(val, tuple) else struct.pack(fmt, val))
        else:
            rt.extend(b"\x00" * size)
    if extra_bytes is not None:
        off = (len(rt) + extra_bytes[0] - 1) & ~(extra_bytes[0] - 1)
        while len(rt) < off:
            rt.append(0)
        rt.extend(extra_bytes[1])
    while len(rt) % 2:
        rt.append(0)
    struct.pack_into("<H", rt, 2, len(rt))
    return bytes(rt)


def mgmt_probe(sa, ssid=b"HomeNet", da=b"\xff" * 6, bssid=b"\xff" * 6):
    return (b"\x40\x00\x00\x00" + da + sa + bssid + b"\x00\x00"
            + bytes([0, len(ssid)]) + ssid + b"\x01\x08\x82\x84\x8b\x96\x24\x30\x48\x6c")


def mgmt_beacon(bssid, ssid, dst=None, bssid_da=None):
    dst = dst or b"\xff" * 6
    src = bssid_da or bssid
    return (b"\x80\x00\x00\x00" + dst + src + bssid + b"\x00\x00"
            + b"\x00" * 8 + struct.pack("<H", 100) + struct.pack("<H", 0x0431)
            + bytes([0, len(ssid)]) + ssid)


def mgmt_deauth(src, dst, reason=7, subtype=12, protected=False):
    fc1 = 0x40 if protected else 0x00
    return bytes([(subtype << 4), fc1]) + b"\x00\x00" + dst + src + src + b"\x00\x00" + struct.pack("<H", reason)


def data_hdr(to_ds, from_ds, addr1, addr2, addr3, qos=False, htc=False, protected=False):
    fc0 = 0x08 | (0x80 if qos else 0)
    fc1 = (0x01 if to_ds else 0) | (0x02 if from_ds else 0) | (0x40 if protected else 0) | (0x80 if htc else 0)
    if to_ds and from_ds:
        addr4 = b"\xde\xad\xbe\xef\x00\x01"
        h = bytes([fc0, fc1]) + b"\x00\x00" + addr1 + addr2 + addr3 + b"\x00\x00" + addr4
    else:
        h = bytes([fc0, fc1]) + b"\x00\x00" + addr1 + addr2 + addr3 + b"\x00\x00"
    if qos:
        h += b"\x00\x00"
        if htc:
            h += b"\x00\x00\x00\x00"
    return h


def eapol_frame(to_ds, from_ds, ap, sta, key_info, descriptor=2, seq=0, eapol_type=3, qos=False, htc=False):
    da = ap if to_ds else sta
    sa = sta if to_ds else ap
    addr3 = sta if to_ds else ap
    hdr = data_hdr(to_ds, from_ds, da, sa, addr3, qos=qos, htc=htc)
    key_info_be = struct.pack(">H", key_info)
    eapol = (bytes([0x02, eapol_type]) + struct.pack(">H", 95) + bytes([descriptor])
             + key_info_be + b"\x10" + b"\x00" * 8 + struct.pack(">Q", seq)
             + b"\x00" * 32 + b"\x00\x00" + b"\x00" * 16)
    return hdr + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + eapol


def run_cli(args, stdin_data=None):
    return subprocess.run([sys.executable, str(TOOL)] + args, input=stdin_data,
                          capture_output=True)


def run_json(path, extra=None):
    r = run_cli(["--json"] + (extra or []) + [str(path)])
    assert r.returncode == 0, f"exit={r.returncode} stderr={r.stderr.decode()}"
    return json.loads(r.stdout)


def test_radiotap_layouts():
    # 1. TSFT + FLAGS + CHANNEL + RATE + DBM_SIGNAL
    present = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
    rt = make_rt(present, tsft=0x0102030405060708, flags=0x10, freq=2412, rssi=-55)
    pkt = rt + with_fcs(mgmt_probe(bytes.fromhex("020000000001"), b"NetA"))
    rl, f = mod.parse_radiotap(pkt)
    assert rl == len(rt) and f["flags"] == 0x10 and f["freq"] == 2412 and f["rssi"] == -55

    # 2. FLAGS + CHANNEL + MCS(19) without RATE, plus odd MCS offset -> VHT 2-byte align
    present2 = (1 << 1) | (1 << 3) | (1 << 19)
    rt2 = make_rt(present2, flags=0x10, freq=5745, mcs=b"\x17\x00\x2a")
    pkt2 = rt2 + with_fcs(mgmt_beacon(bytes.fromhex("001122334455"), b"HTBSS"))
    rl2, f2 = mod.parse_radiotap(pkt2)
    assert rl2 == len(rt2) and f2["freq"] == 5745 and f2["rssi"] is None

    # VHT(21) with odd alignment offset before VHT: flags(8) rate(9) channel(10..14) mcs(14..17) vht -> 18
    present_vht = (1 << 1) | (1 << 3) | (1 << 2) | (1 << 19) | (1 << 21) | (1 << 5)
    rt_vht = make_rt(present_vht, flags=0x10, freq=5180, rssi=-61)
    assert struct.unpack_from("<H", rt_vht, 2)[0] == len(rt_vht)
    pkt_vht = rt_vht + with_fcs(mgmt_probe(bytes.fromhex("020000000002"), b"VHTNet"))
    rl_v, f_v = mod.parse_radiotap(pkt_vht)
    assert rl_v == len(rt_vht) and f_v["freq"] == 5180 and f_v["rssi"] == -61

    # Explicit odd pos right before VHT: FLAGS(1)@8, RATE(1)@9, RTS(1)@10, DATA_RET(1)@11 -> pos=12? (1+1+1+1=4 -> pos=12 even).
    # Use 3 one-byte fields: RATE(3)@8, ANTENNA(11)@9, DBM_TX_POWER(10)@10 -> pos=11 (odd) -> VHT(21) aligns to 12.
    present_odd_vht = (1 << 10) | (1 << 11) | (1 << 13) | (1 << 21) | (1 << 3)
    # bit 3 CHANNEL first (8..12), then DBM_TX_POWER(10)@12, ANTENNA(11)@13, DB_ANTSIGNAL(13)@14 -> pos=15 (odd!) -> VHT at 16..28
    rt_odd = make_rt(present_odd_vht, flags=None, freq=5500, mcs=None, vht=b"\x01\x02" + b"\x03" * 10)
    assert rt_odd[15] == 0  # alignment pad byte before VHT at 16
    assert rt_odd[16:28] == b"\x01\x02" + b"\x03" * 10, (len(rt_odd), rt_odd.hex())
    pkt_odd = rt_odd + with_fcs(mgmt_probe(bytes.fromhex("020000000099"), b"OddVHT"))
    rl_o, f_o = mod.parse_radiotap(pkt_odd)
    assert rl_o == len(rt_odd) and f_o["freq"] == 5500 and f_o["rssi"] is None

    # 3. Extended present word: word0 bit31 (EXT) + FLAGS(1), word1 bit 0 -> field AFTER all present words
    ext_present0 = 0x80000000 | (1 << 1)
    ext_present1 = 0x1  # global bit 32 set in extended word
    rt_ext = bytearray(b"\x00\x00\x00\x00" + struct.pack("<II", ext_present0, ext_present1))
    while len(rt_ext) % 2:
        rt_ext.append(0)
    rt_ext.append(0x10)  # FLAGS must be read at offset 12, AFTER both present words
    struct.pack_into("<H", rt_ext, 2, len(rt_ext))
    pkt_ext = bytes(rt_ext) + with_fcs(mgmt_probe(bytes.fromhex("020000000003"), b"ExtNet"))
    rl_e, f_e = mod.parse_radiotap(pkt_ext)
    assert rl_e == len(rt_ext) and f_e["flags"] == 0x10

    # Namespace bit 29 rejected cleanly without crashing
    ns_rt = b"\x00\x00\x08\x00" + struct.pack("<I", (1 << 29) | (1 << 1)) + b"\x10"
    rl_ns, reason_ns = mod.parse_radiotap(ns_rt.ljust(8, b"\x00"))
    assert rl_ns is None and reason_ns == "namespace"

    # Version != 0 rejected as truncated_radiotap (never crash)
    bad_ver = b"\x01\x00\x08\x00\x00\x00\x00\x00"
    rl_v0, reason_v0 = mod.parse_radiotap(bad_ver)
    assert rl_v0 is None and reason_v0 == "truncated"


    # Exact t2u.c radiotapPacket layouts cross-checked with tcpdump:
    # present = 0x0b | legacy?4 | ht?1<<19 | hasSignal?1<<5 | vht?1<<21; bit2=RATE, bit3=CHANNEL.
    t2u_layouts = []
    b = bytearray(23)  # legacy + signal: 0x2f, rt_len 23
    struct.pack_into("<H", b, 2, 23); struct.pack_into("<I", b, 4, 0x0b | 4 | (1 << 5))
    b[16] = 0x10; b[17] = 12
    struct.pack_into("<H", b, 18, 2412); struct.pack_into("<H", b, 20, 0x12c); b[22] = (-48) & 0xff
    t2u_layouts.append(bytes(b))
    b = bytearray(26)  # HT + signal: MCS at 23..26
    struct.pack_into("<H", b, 2, 26); struct.pack_into("<I", b, 4, 0x0b | (1 << 19) | (1 << 5))
    b[16] = 0x10; struct.pack_into("<H", b, 18, 5180); struct.pack_into("<H", b, 20, 0x140)
    b[22] = (-42) & 0xff; b[23:26] = b"\x16\x00\x07"
    t2u_layouts.append(bytes(b))
    b = bytearray(34)  # VHT no signal: VHT at 22..34
    struct.pack_into("<H", b, 2, 34); struct.pack_into("<I", b, 4, 0x0b | (1 << 21))
    b[16] = 0x10; struct.pack_into("<H", b, 18, 5745); struct.pack_into("<H", b, 20, 0x140)
    t2u_layouts.append(bytes(b))
    for rt_b, exp_freq in zip(t2u_layouts, (2412, 5180, 5745)):
        rl_x, f_x = mod.parse_radiotap(rt_b)
        assert rl_x == len(rt_b) and f_x["freq"] == exp_freq, (rl_x, f_x)

    # Integration of all valid layout packets
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "layouts.pcap"
        p.write_bytes(GLOBAL_LE_US + rec(pkt, 10, 0) + rec(pkt2, 11, 0) + rec(pkt_vht, 12, 0) + rec(pkt_ext, 13, 0))
        s = run_json(p)
        assert s["records"] == 4 and s["truncated_radiotap"] == 0
        assert s["beacons"] == 1 and s["probe_requests"] == 3 and s["client_count"] == 3

        # tcpdump cross-check on radiotap layout + FCS
        if shutil.which("tcpdump"):
            r = subprocess.run(["tcpdump", "-nn", "-r", str(p)], capture_output=True, text=True)
            assert r.returncode == 0, f"tcpdump failed: {r.stderr}"
            lines = [l for l in r.stdout.splitlines() if l.strip()]
            assert len(lines) == 4, f"tcpdump listed {len(lines)} packets, expected 4: {r.stdout}"


def test_inventory_and_rssi():
    m1 = bytes.fromhex("02000000aa01")
    m2 = bytes.fromhex("02000000aa02")
    m3 = bytes.fromhex("02000000aa03")
    mcast_sa = bytes.fromhex("01005e000001")
    bcast_sa = b"\xff" * 6

    present = (1 << 1) | (1 << 3) | (1 << 5)
    pkts = [
        make_rt(present, flags=0x10, freq=2412, rssi=-40) + with_fcs(mgmt_probe(m1, b"Alpha")),
        make_rt(present, flags=0x10, freq=2412, rssi=-70) + with_fcs(mgmt_probe(m1, b"Alpha")),  # dedup SSID
        make_rt(present, flags=0x10, freq=2437, rssi=-55) + with_fcs(mgmt_probe(m1, b"Beta")),
        make_rt(present, flags=0x10, freq=2437, rssi=-62) + with_fcs(mgmt_probe(m2, b"Gamma")),
        make_rt(present, flags=0x10, freq=2437, rssi=-50) + with_fcs(mgmt_probe(m2, b"Delta")),
        make_rt(present, flags=0x10, freq=2462, rssi=-80) + with_fcs(mgmt_probe(m3, b"HomeNet")),
        make_rt(present, flags=0x10, freq=2462, rssi=-20) + with_fcs(mgmt_probe(mcast_sa, b"MulticastProbe")),
        make_rt(present, flags=0x10, freq=2462, rssi=-30) + with_fcs(mgmt_probe(bcast_sa, b"BroadcastProbe")),
    ]
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "probes.pcap"
        body = GLOBAL_LE_US
        for i, pk in enumerate(pkts):
            body += rec(pk, ts=100 + i, frac=500000)
        # Append client ToDS data frame (subtype 2 data, ToDS=1) from m3 to AP
        tods = data_hdr(1, 0, bytes.fromhex("aabbccddeeff"), m3, bytes.fromhex("aabbccddeeff")) + b"\x08\x06\x00\x00"
        body += rec(make_rt(present, flags=0x10, freq=2462, rssi=-60) + with_fcs(tods), ts=200, frac=0)
        p.write_bytes(body)

        s = run_json(p)
        assert s["client_count"] == 3, s["clients"]
        by_mac = {c["mac"]: c for c in s["clients"]}
        assert "01:00:5e:00:00:01" not in by_mac and "ff:ff:ff:ff:ff:ff" not in by_mac
        c1 = by_mac["02:00:00:00:aa:01"]
        assert c1["probes"] == 3 and c1["ssids"] == ["Alpha", "Beta"], c1
        assert (c1["rssi_min"], c1["rssi_max"]) == (-70, -40)
        assert abs(c1["rssi_avg"] - (-165 / 3)) < 0.01
        c3 = by_mac["02:00:00:00:aa:03"]
        assert c3["probes"] == 1 and c3["data_frames"] == 1 and c3["frames"] == 2
        assert c3["rssi_min"] == -80 and c3["rssi_max"] == -60 and c3["rssi_avg"] == -70.0
        assert c3["first_ts"] == 105.5 and c3["last_ts"] == 200.0, (c3["first_ts"], c3["last_ts"])

        # CSV output
        csv_path = Path(td) / "clients.csv"
        r = run_cli(["--csv-devices", str(csv_path), "--json", str(p)])
        assert r.returncode == 0
        with csv_path.open() as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == 3
        assert list(rows[0].keys()) == ["mac", "probes", "ssids", "first_ts", "last_ts", "rssi_min", "rssi_avg", "rssi_max"]
        r1 = [row for row in rows if row["mac"] == "02:00:00:00:aa:01"][0]
        assert r1["probes"] == "3" and r1["ssids"] == "Alpha;Beta" and r1["rssi_min"] == "-70"

        # NDJSON mode
        r_nd = run_cli(["--ndjson", str(p)])
        objs = [json.loads(line) for line in r_nd.stdout.decode().splitlines()]
        assert objs[-1]["type"] == "summary" and objs[-1]["client_count"] == 3

        # stdin mode
        r_std = run_cli(["--json", "-"], stdin_data=p.read_bytes())
        assert r_std.returncode == 0 and json.loads(r_std.stdout)["client_count"] == 3

        # CSV formula neutralization and symlink refusal (O_NOFOLLOW)
        p_csv = Path(td) / "formula.pcap"
        p_csv.write_bytes(
            GLOBAL_LE_US + rec(make_rt(present, flags=0x10, freq=2412, rssi=-70)
                               + with_fcs(mgmt_probe(m1, b"=CMD|' /C calc'!A0")), ts=100, frac=0)
        )
        formula_csv = Path(td) / "formula.csv"
        assert run_cli(["--csv-devices", str(formula_csv), "--json", str(p_csv)]).returncode == 0
        with formula_csv.open() as f:
            row = next(csv.DictReader(f))
        assert row["ssids"] == "'=CMD|' /C calc'!A0" and row["rssi_min"] == "-70", row

        target = Path(td) / "real.csv"
        target.write_text("keep")
        sym = Path(td) / "sym.csv"
        os.symlink(target, sym)
        assert run_cli(["--csv-devices", str(sym), "--json", str(p_csv)]).returncode == 2
        assert target.read_text() == "keep"


def test_deauth_bursts():
    ap = bytes.fromhex("0011223344aa")
    sta = bytes.fromhex("02000000bb01")
    present = (1 << 1) | (1 << 3)
    rt = make_rt(present, flags=0x10, freq=2437)
    pkt_d = rt + with_fcs(mgmt_deauth(ap, sta, reason=7))

    def burst_times(times):
        pcap = GLOBAL_LE_US + b"".join(rec(pkt_d, ts=int(t), frac=int(round((t - int(t)) * 1e6))) for t in times)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "d.pcap"
            p.write_bytes(pcap)
            return run_json(p)["anomalies"]["deauth_bursts"]

    assert burst_times([100 + i * 0.15 for i in range(12)]) != []
    b = burst_times([100 + i * 0.15 for i in range(12)])[0]
    assert b["source"] == "00:11:22:33:44:aa" and b["target"] == "02:00:00:00:bb:01"
    assert b["count"] == 12 and 7 in b["reason_codes"] and 1.6 < b["window_span"] < 2.0
    assert burst_times([100 + i for i in range(3)]) == []
    assert burst_times([100 + i * (60 / 11) for i in range(12)]) == []
    # Exactly threshold (10) is NOT exceeding -> no burst; 11 -> burst
    assert burst_times([100.0 + i * 0.1 for i in range(10)]) == []
    assert len(burst_times([100.0 + i * 0.1 for i in range(11)])) == 1
    # Custom threshold=2
    pcap = GLOBAL_LE_US + b"".join(rec(pkt_d, ts=100, frac=i * 1000) for i in range(3))
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "d2.pcap"
        p.write_bytes(pcap)
        s = run_json(p, ["--deauth-threshold", "2"])
        assert len(s["anomalies"]["deauth_bursts"]) == 1

    # Protected deauth must not decode CCMP IV bytes 24..25 as reason codes
    pkt_prot = rt + with_fcs(mgmt_deauth(ap, sta, reason=0x1234, protected=True))
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "d_prot.pcap"
        p.write_bytes(GLOBAL_LE_US + b"".join(rec(pkt_prot, ts=100, frac=i * 1000) for i in range(3)))
        bursts = run_json(p, ["--deauth-threshold", "2"])["anomalies"]["deauth_bursts"]
        assert len(bursts) == 1 and bursts[0]["reason_codes"] == [], bursts


def test_beacon_anomalies_and_bad_fcs():
    bssid = bytes.fromhex("001122334499")
    present = (1 << 1) | (1 << 3)
    rt24 = make_rt(present, flags=0x10, freq=2437)
    rt5180 = make_rt(present, flags=0x10, freq=5180)

    pkts = []
    for i in range(4):
        pkts.append(rt24 + with_fcs(mgmt_beacon(bssid, f"ChurnSSID{i}".encode())))
    # Churn SSID only in a BADFCS beacon -> must be skipped
    bad_frame = mgmt_beacon(bssid, b"BadFCSOnlySSID")
    bad_rt = make_rt(present, flags=0x10 | 0x40, freq=2437)
    pkts.append(bad_rt + with_fcs(bad_frame, corrupt=True))
    # Multi-channel beacons: 2437 has 4, 5180 has 5 (> default min 3 -> flagged)
    for _ in range(5):
        pkts.append(rt5180 + with_fcs(mgmt_beacon(bssid, b"ChurnSSID0")))
    # Shared SSID group across 10 distinct BSSIDs
    for i in range(10):
        b = bytes.fromhex(f"02000011{i:04x}")
        pkts.append(rt24 + with_fcs(mgmt_beacon(b, b"SharedISPSSID")))

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "beacons.pcap"
        p.write_bytes(GLOBAL_LE_US + b"".join(rec(pk, ts=100 + i, frac=0) for i, pk in enumerate(pkts)))
        s = run_json(p)
        assert s["bad_fcs"] == 1

        churn = s["anomalies"]["ssid_bssid_churn"]
        assert len(churn) == 1 and churn[0]["bssid"] == "00:11:22:33:44:99"
        assert churn[0]["ssid_count"] == 4 and "BadFCSOnlySSID" not in churn[0]["ssids"]

        hops = s["anomalies"]["bssid_channel_hop"]
        assert len(hops) == 1 and hops[0]["bssid"] == "00:11:22:33:44:99"
        by_freq = {c["freq"]: c for c in hops[0]["channels"]}
        assert by_freq[2437]["beacons"] == 4 and by_freq[2437]["channel"] == 6
        assert by_freq[5180]["beacons"] == 5 and by_freq[5180]["channel"] == 36
        assert hops[0]["flagged"] is True

        shared = s["anomalies"]["shared_ssid_bssid_count"]
        assert len(shared) == 1 and shared[0]["ssid"] == "SharedISPSSID"
        assert shared[0]["bssid_count"] == 10 and shared[0]["type"] == "shared_ssid_bssid_count"

        # Threshold boundary checks: min-beacons-per-channel=10 -> not flagged
        s2 = run_json(p, ["--min-beacons-per-channel", "10"])
        assert s2["anomalies"]["bssid_channel_hop"][0]["flagged"] is False
        s3 = run_json(p, ["--clone-bssid-max", "20"])
        assert s3["anomalies"]["shared_ssid_bssid_count"] == []


def test_eapol_sessions():
    ap_a = bytes.fromhex("0011223344a0")
    sta_a = bytes.fromhex("02000000c0a1")
    ap_b = bytes.fromhex("0011223344b0")
    sta_b = bytes.fromhex("02000000c0b2")

    K_ACK, K_MIC, K_INSTALL, K_SECURE, K_TYPE = 0x0080, 0x0100, 0x0040, 0x0200, 0x0008
    frames = [
        # Session A complete 4-way: downlink M1, uplink M2, downlink M3, uplink M4
        eapol_frame(0, 1, ap_a, sta_a, K_TYPE | K_ACK),                       # M1
        eapol_frame(1, 0, ap_a, sta_a, K_TYPE | K_MIC),                        # M2 (Secure=0)
        eapol_frame(0, 1, ap_a, sta_a, K_TYPE | K_ACK | K_MIC | K_INSTALL),    # M3
        eapol_frame(1, 0, ap_a, sta_a, K_TYPE | K_MIC | K_SECURE),             # M4
        # Session B partial 2-way + group key
        eapol_frame(0, 1, ap_b, sta_b, K_TYPE | K_ACK),
        eapol_frame(1, 0, ap_b, sta_b, K_TYPE | K_MIC),
        eapol_frame(0, 1, ap_b, sta_b, K_ACK | K_MIC),  # group key
        # EAPOL-Logoff (type 2) must NOT be counted as EAPOL-Key (type 3)
        eapol_frame(0, 1, ap_b, sta_b, K_TYPE | K_ACK | K_MIC | K_INSTALL, eapol_type=2),
        # QoS + HT Control (4 extra header bytes) carrying a valid M1 for session C
        eapol_frame(0, 1, ap_b, bytes.fromhex("02000000c0c3"), K_TYPE | K_ACK, qos=True, htc=True),
    ]

    present = (1 << 1) | (1 << 3)
    rt = make_rt(present, flags=0x10, freq=2412)
    pkts = [rt + with_fcs(fr) for fr in frames]  # all with FCS trailer in pcap

    # Protected bit + radiotap WEP flag -> encrypted_data only, not EAPOL
    enc_data = data_hdr(1, 0, ap_a, sta_a, ap_a, protected=True) + b"\x88\x8e\x00\x00" + b"\x00" * 60
    pkts.append(make_rt(present, flags=0x04 | 0x10, freq=2412) + with_fcs(enc_data))
    # Protected bit WITHOUT radiotap WEP flag (and FCS flag set) -> still encrypted_data, not M1.
    pkts.append(make_rt(present, flags=0x10, freq=2412) + with_fcs(enc_data))
    # Protected bit with no radiotap FLAGS field at all -> still encrypted_data.
    pkts.append(make_rt(0, flags=None) + enc_data)

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "eapol.pcap"
        p.write_bytes(GLOBAL_LE_US + b"".join(rec(pk, ts=500, frac=i) for i, pk in enumerate(pkts)))
        s = run_json(p)
        e = s["eapol"]
        assert e["complete_4way"] == 1, e
        assert e["partial_4way"] == 2 and e["two_way_pair"] == 2, e  # session A also contains M1&M2; session C has M1 only
        assert e["group_key_frames"] == 1, e
        assert e["encrypted_data"] == 3, e
        assert e["m1"] == 3 and e["m2"] == 2 and e["m3"] == 1 and e["m4"] == 1, e
        assert s["complete_4way"] == 1 and s["group_key_frames"] == 1


def test_protected_data_radiotap_wep_only():
    # Radiotap WEP flag alone (Protected Frame bit clear) still counts as encrypted_data.
    ap = bytes.fromhex("0011223344a0")
    sta = bytes.fromhex("02000000c0a1")
    plaintext_m1 = eapol_frame(0, 1, ap, sta, 0x0080 | 0x0008)
    present = (1 << 1) | (1 << 3)
    pk = make_rt(present, flags=0x04 | 0x10, freq=2412) + with_fcs(plaintext_m1)
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "wep-rt.pcap"
        p.write_bytes(GLOBAL_LE_US + rec(pk))
        e = run_json(p)["eapol"]
        assert e["encrypted_data"] == 1 and e["m1"] == 0, e


def test_regular_file_hardening():
    ap = bytes.fromhex("0011223344a0")
    sta = bytes.fromhex("02000000c0a1")
    pk = make_rt((1 << 3), flags=None) + with_fcs(mgmt_probe(sta, b"Net"))
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        pcap = td / "in.pcap"
        pcap.write_bytes(GLOBAL_LE_US + rec(pk))
        victim = td / "victim"
        victim.write_bytes(b"keep")
        link = td / "out.csv"
        link.symlink_to(victim)
        for out_arg in ("--csv-devices", "--devices-json"):
            r = run_cli([str(pcap), out_arg, str(link)])
            assert r.returncode == 2, (out_arg, r.returncode, r.stderr)
        assert victim.read_bytes() == b"keep"

        # Symlink and FIFO inputs refused without hanging.
        in_link = td / "in-link.pcap"
        in_link.symlink_to(pcap)
        r = run_cli([str(in_link)])
        assert r.returncode == 2 and b"cannot read pcap" in r.stderr, (r.returncode, r.stderr)
        fifo = td / "in.fifo"
        os.mkfifo(str(fifo))
        r = subprocess.run([sys.executable, str(TOOL), str(fifo)],
                           capture_output=True, timeout=5)
        assert r.returncode == 2 and b"cannot read pcap" in r.stderr, (r.returncode, r.stderr)
        # FIFO output also refused without hanging.
        out_fifo = td / "out.fifo"
        os.mkfifo(str(out_fifo))
        r = subprocess.run([sys.executable, str(TOOL), str(pcap), "--devices-json", str(out_fifo)],
                           capture_output=True, timeout=5)
        assert r.returncode == 2, (r.returncode, r.stderr)


def test_truncated_linktype_empty_and_bigendian():
    m1 = bytes.fromhex("02000000aa01")
    present = (1 << 1) | (1 << 3) | (1 << 5)
    good_pkt = make_rt(present, flags=0x10, freq=2412, rssi=-50) + with_fcs(mgmt_probe(m1, b"OK"))

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # 1. Corrupt/truncated final packet (incl_len claims 500, only 50 bytes present)
        p_trunc = td / "trunc.pcap"
        p_trunc.write_bytes(GLOBAL_LE_US + rec(good_pkt, 10, 0)
                            + struct.pack("<IIII", 11, 0, 500, 500) + b"x" * 50)
        s = run_json(p_trunc)
        assert s["records"] == 1 and s["truncated_records"] == 1 and s["client_count"] == 1

        # incl_len > 4 MiB cap -> counted and clean exit
        p_cap = td / "cap.pcap"
        p_cap.write_bytes(GLOBAL_LE_US + struct.pack("<IIII", 11, 0, 5 * 1024 * 1024, 5 * 1024 * 1024) + b"y" * 10)
        s_cap = run_json(p_cap)
        assert s_cap["truncated_records"] == 1 and s_cap["records"] == 0

        # 2. Non-127 linktype -> exit 2 with clear stderr
        p_badlt = td / "eth.pcap"
        p_badlt.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        r = run_cli(["--json", str(p_badlt)])
        assert r.returncode == 2 and b"linktype" in r.stderr

        # 3. Empty pcap (24-byte header only) -> exit 0, zero counts
        p_empty = td / "empty.pcap"
        p_empty.write_bytes(GLOBAL_LE_US)
        s_empty = run_json(p_empty)
        assert s_empty["records"] == 0 and s_empty["client_count"] == 0 and s_empty["complete_4way"] == 0
        # Also human-readable report runs cleanly
        r_txt = run_cli([str(p_empty)])
        assert r_txt.returncode == 0 and b"Summary" in r_txt.stdout and b"EAPOL" in r_txt.stdout

        # 4. Big-endian microsecond & nanosecond magics + LE ns magic
        for magic_bytes, endian, frac_scale in [
            (b"\xa1\xb2\xc3\xd4", ">", 1e-6),
            (b"\xa1\xb2\x3c\x4d", ">", 1e-9),
            (b"\x4d\x3c\xb2\xa1", "<", 1e-9),
        ]:
            gh = magic_bytes + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, 127)
            ph = struct.pack(endian + "IIII", 12, 250000000 if frac_scale == 1e-9 else 250000, len(good_pkt), len(good_pkt))
            pn = td / f"magic_{magic_bytes.hex()}.pcap"
            pn.write_bytes(gh + ph + good_pkt)
            sn = run_json(pn)
            assert sn["client_count"] == 1 and abs(sn["clients"][0]["first_ts"] - 12.25) < 1e-6, (magic_bytes, sn["clients"])


def test_key_rekey_ext_ns_csv_and_nan_window():
    # descriptor_type != 2 must be rejected even when K_KEY_TYPE is clear.
    assert mod.classify_key_frame(mod.K_ACK, 254) is None
    # Rekey M2 sets Secure=1 with non-zero SNonce; M4 sets Secure=1 with zero nonce.
    assert mod.classify_key_frame(mod.K_MIC | mod.K_SECURE | mod.K_KEY_TYPE, 2, b"\x01" + b"\x00" * 31) == "M2"
    assert mod.classify_key_frame(mod.K_MIC | mod.K_SECURE | mod.K_KEY_TYPE, 2, b"\x00" * 32) == "M4"

    # Namespace bit 29 in an extended present word must be rejected.
    rt_ext_ns = struct.pack("<BBHII", 0, 0, 12, 0x80000000, 1 << 29)
    assert mod.parse_radiotap(rt_ext_ns) == (None, "namespace")

    # _csv_cell neutralizes leading whitespace + formula char and leading newline.
    assert mod._csv_cell("  =1+1") == "'  =1+1"
    assert mod._csv_cell("\n=CMD") == "'\n=CMD"

    # Protected deauth burst tracks protected_count separately.
    ap = bytes.fromhex("0011223344aa")
    sta = bytes.fromhex("02000000bb01")
    rt = make_rt((1 << 1) | (1 << 3), flags=0x10, freq=2437)
    pkt_prot = rt + with_fcs(mgmt_deauth(ap, sta, reason=7, protected=True))
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "p.pcap"
        p.write_bytes(GLOBAL_LE_US + b"".join(rec(pkt_prot, ts=100, frac=i * 1000) for i in range(3)))
        s = run_json(p, ["--deauth-threshold", "2"])
        b = s["anomalies"]["deauth_bursts"][0]
        assert b["protected_count"] == 3 and b["unprotected_count"] == 0, b

    # NaN window rejected.
    r = run_cli(["--window", "nan", "-"], stdin_data=GLOBAL_LE_US)
    assert r.returncode == 2


def main():
    # Ensure script is executable for standalone runs
    if not os.access(TOOL, os.X_OK):
        os.chmod(TOOL, 0o755)
    test_radiotap_layouts()
    test_inventory_and_rssi()
    test_deauth_bursts()
    test_beacon_anomalies_and_bad_fcs()
    test_eapol_sessions()
    test_protected_data_radiotap_wep_only()
    test_regular_file_hardening()
    test_truncated_linktype_empty_and_bigendian()
    test_key_rekey_ext_ns_csv_and_nan_window()
    print("All test-pcap-analyze tests passed.")


if __name__ == "__main__":
    main()
