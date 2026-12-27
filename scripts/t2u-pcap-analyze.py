#!/usr/bin/env python3
"""Passive wireless inventory and anomaly analysis for t2u monitor DLT 127 PCAPs.

Offline stdlib-only analysis: client probe harvest, deauth/disassoc bursts,
BSSID SSID churn, shared-SSID and channel observations, and EAPOL 4-way
completeness counting. Never decrypts, transmits, or extracts password hashes.
"""

import argparse
import csv
from collections import defaultdict
import errno
import fcntl
import io
import json
import math
import os
import stat
import struct
import sys
import zlib

MAX_INCL_LEN = 4 * 1024 * 1024
MAX_CLIENTS = 4096
MAX_BSSIDS = 4096
MAX_SSIDS_PER_BSSID = 64
MAX_SSIDS_GLOBAL = 4096
MAX_FREQS_PER_BSSID = 64
MAX_DEAUTH_PAIRS = 4096
MAX_DEAUTH_EVENTS_PER_PAIR = 1024
MAX_SESSIONS = 4096
EAPOL_LLC = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"

# Small built-in OUI table for common vendors seen in probe requests.
OUI_VENDORS = {
    "00:03:93": "Apple", "00:0A:27": "Apple", "00:17:F2": "Apple", "00:1B:63": "Apple",
    "00:1E:C2": "Apple", "00:25:00": "Apple", "3C:22:FB": "Apple", "A4:5E:60": "Apple",
    "AC:BC:32": "Apple", "F0:18:98": "Apple",
    "00:00:F0": "Samsung", "00:12:FB": "Samsung", "00:1D:25": "Samsung", "34:23:BA": "Samsung",
    "5C:0A:5B": "Samsung", "E8:50:8B": "Samsung",
    "00:1B:21": "Intel", "00:21:6A": "Intel", "3C:F8:62": "Intel", "7C:7A:91": "Intel",
    "9C:B6:D0": "Intel",
    "24:0A:C4": "Espressif", "30:AE:A4": "Espressif", "3C:71:BF": "Espressif",
    "84:F3:EB": "Espressif", "A4:CF:12": "Espressif",
    "3C:5A:B4": "Google", "54:60:09": "Google", "F4:F5:D8": "Google",
    "44:65:0D": "Amazon", "68:37:E9": "Amazon", "74:C2:46": "Amazon",
    "00:00:0C": "Cisco", "00:1A:A1": "Cisco", "00:25:45": "Cisco",
    "00:27:19": "TP-Link", "50:C7:BF": "TP-Link", "A4:2B:B0": "TP-Link",
    "00:14:6C": "Netgear", "00:1F:33": "Netgear", "20:4E:7F": "Netgear",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "00:E0:FC": "Huawei", "28:6C:07": "Xiaomi", "64:B4:73": "Xiaomi", "78:11:DC": "Xiaomi",
    "00:E0:4C": "Realtek", "00:0C:E7": "MediaTek",
    "00:15:6D": "Ubiquiti", "04:18:D6": "Ubiquiti", "24:A4:3C": "Ubiquiti",
    "78:8A:20": "Ubiquiti", "F0:9F:C2": "Ubiquiti",
    "00:13:92": "Ruckus", "00:0B:86": "Aruba", "24:DE:C6": "Aruba", "6C:F3:7F": "Aruba",
    "00:10:18": "Broadcom", "00:1B:FC": "ASUS", "2C:FD:A1": "ASUS",
    "00:1B:11": "D-Link", "14:D6:4D": "D-Link",
    "00:0D:3A": "Microsoft", "00:12:5A": "Microsoft", "28:18:78": "Microsoft", "7C:1E:52": "Microsoft",
    "00:13:A9": "Sony", "00:1D:BA": "Sony", "00:1C:62": "LG", "00:1E:75": "LG",
}

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

# bit: (alignment bytes, size bytes) — official radiotap table (matches t2u.c)
RADIOTAP_FIELDS = {
    0: (8, 8),    # TSFT
    1: (1, 1),    # FLAGS
    2: (1, 1),    # RATE (official bit 2; t2u.c writes rate byte at offset 17 for legacy)
    3: (2, 4),    # CHANNEL (official bit 3; t2u.c writes freq/flags at offset 18)
    4: (2, 2),    # FHSS
    5: (1, 1),    # DBM_SIGNAL
    6: (1, 1),    # DBM_NOISE
    7: (2, 2),    # LOCK_QUALITY
    8: (2, 2),    # TX_ATTENUATION
    9: (2, 2),    # DB_TX_ATTENUATION
    10: (1, 1),   # DBM_TX_POWER
    11: (1, 1),   # ANTENNA
    12: (1, 1),   # DB_ANTSIGNAL
    13: (1, 1),   # DB_ANTNOISE
    14: (2, 2),   # RX_FLAGS
    15: (2, 2),   # TX_FLAGS
    16: (1, 1),   # RTS_RETRIES
    17: (1, 1),   # DATA_RETRIES
    18: (4, 8),   # XCHANNEL
    19: (1, 3),   # MCS
    20: (4, 8),   # AMPDU_STATUS
    21: (2, 12),  # VHT
    22: (8, 12),  # TIMESTAMP
}

FLAG_F_WEP = 0x04
FLAG_F_FCS = 0x10
FLAG_F_BADFCS = 0x40

K_ACK = 0x0080
K_MIC = 0x0100
K_INSTALL = 0x0040
K_SECURE = 0x0200
K_KEY_TYPE = 0x0008
K_REQUEST = 0x0800


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def vendor_for_mac(mac):
    """Classify a lowercase MAC with the small OUI table; None when unknown."""
    if not mac or len(mac) < 8:
        return None
    try:
        first = int(mac[0:2], 16)
    except ValueError:
        return None
    if first & 0x02:
        return "Locally administered"
    return OUI_VENDORS.get(mac[:8].upper())


def is_unicast(mac):
    return bool(mac) and len(mac) == 6 and not (mac[0] & 1)


def freq_to_channel(freq):
    if freq is None:
        return None
    if freq == 2484:
        return 14
    if 2407 < freq < 2500:
        return (freq - 2407) // 5
    if freq >= 5000:
        return (freq - 5000) // 5
    return None


def parse_radiotap(data):
    """Return (radiotap_length, fields) or (None, reason).

    reason is one of: 'truncated', 'namespace', 'unsupported'.
    Fields returned: flags (int|None), freq (int|None), rssi (int|None).
    """
    if len(data) < 8 or data[0] != 0:
        return None, "truncated"
    rt_len = struct.unpack_from("<H", data, 2)[0]
    if rt_len < 8 or rt_len > len(data):
        return None, "truncated"

    words = []
    off = 4
    while True:
        if off + 4 > rt_len:
            return None, "truncated"
        w = struct.unpack_from("<I", data, off)[0]
        words.append(w)
        off += 4
        if not (w & 0x80000000):
            break
        if len(words) > 16:
            return None, "truncated"

    # Namespace bits 29/30 in the radiotap namespace word are not emitted by t2u.
    if words[0] & ((1 << 29) | (1 << 30)):
        return None, "namespace"

    present = []
    for w_idx, w in enumerate(words):
        for b in range(32):
            g = w_idx * 32 + b
            if not (w & (1 << b)):
                continue
            if b == 31:  # EXT chain bit, not a field
                continue
            if b in (29, 30):
                return None, "namespace"
            if 23 <= g <= 28:
                return None, "unsupported"
            # Bits >= 32 are trailing extended fields; their data offsets lie after
            # all known fields <= 22, so known fields above are unaffected.
            if g >= 32:
                continue
            if g not in RADIOTAP_FIELDS:
                return None, "unsupported"
            present.append(g)
    present.sort()

    pos = off
    fields = {"flags": None, "freq": None, "rssi": None}
    for g in present:
        align, size = RADIOTAP_FIELDS[g]
        pos = (pos + align - 1) & ~(align - 1)
        if pos + size > rt_len:
            return None, "truncated"
        if g == 1:
            fields["flags"] = data[pos]
        elif g == 3:
            fields["freq"] = struct.unpack_from("<H", data, pos)[0]
        elif g == 5:
            fields["rssi"] = struct.unpack_from("<b", data, pos)[0]
        pos += size

    return rt_len, fields


def find_tag_ssid(payload):
    """Find 802.11 tagged SSID (tag 0) in tag bytes; returns raw bytes or None."""
    i = 0
    n = len(payload)
    while i + 2 <= n:
        tag, length = payload[i], payload[i + 1]
        i += 2
        if i + length > n:
            break
        if tag == 0:
            return payload[i:i + length]
        i += length
    return None


def decode_ssid(raw):
    if raw is None or not raw or not any(raw):
        return None  # wildcard / hidden
    return raw.decode("utf-8", errors="replace")


def classify_key_frame(key_info, descriptor_type, key_nonce=None):
    """Return ('M1'|'M2'|'M3'|'M4'|'group'|None)."""
    if key_info & K_REQUEST:
        return None
    if descriptor_type != 2:
        return None
    if not (key_info & K_KEY_TYPE):
        return "group"
    ack = bool(key_info & K_ACK)
    mic = bool(key_info & K_MIC)
    install = bool(key_info & K_INSTALL)
    secure = bool(key_info & K_SECURE)
    if ack and not mic:
        return "M1"
    if ack and mic and install:
        return "M3"
    if not ack and mic:
        if secure:
            # During PTK rekeying both M2 and M4 set Secure=1; M2 carries a non-zero SNonce.
            if key_nonce is not None and any(key_nonce):
                return "M2"
            return "M4"
        return "M2"
    return None


class Analyzer:
    def __init__(self, opts, pcap_name="-"):
        self.opts = opts
        self.pcap_name = pcap_name
        self.records = 0
        self.truncated_records = 0
        self.truncated_radiotap = 0
        self.unsupported_radiotap = 0
        self.namespace_skipped = 0
        self.bad_fcs = 0
        self.encrypted_data = 0
        self.beacons = 0
        self.probe_requests = 0
        self.deauth_frames = 0
        self.disassoc_frames = 0
        self.protected_deauth_frames = 0
        self.eapol_frames = 0
        self.group_key_frames = 0
        self.msg_counts = {"M1": 0, "M2": 0, "M3": 0, "M4": 0}

        self.clients = {}  # mac -> dict
        self.deauth_events = defaultdict(list)  # (src, dst) -> [(ts, reason)]
        self.bssid_ssids = defaultdict(set)
        self.ssid_bssids = defaultdict(set)
        self.bssid_freq_beacons = defaultdict(lambda: defaultdict(int))
        self.sessions = defaultdict(set)  # (bssid, sta) -> set of M names
        self._noted = set()

    def _note_once(self, key, msg):
        if key not in self._noted:
            self._noted.add(key)
            print(msg, file=sys.stderr)

    def _touch_client(self, mac, ts, rssi, is_probe):
        key = mac_str(mac)
        c = self.clients.get(key)
        if c is None:
            if len(self.clients) >= MAX_CLIENTS:
                return None
            c = {
                "mac": key, "probes": 0, "data_frames": 0, "frames": 0,
                "ssids": set(), "first_ts": ts, "last_ts": ts,
                "rssi_min": None, "rssi_max": None, "rssi_sum": 0, "rssi_n": 0,
            }
            self.clients[key] = c
        if ts < c["first_ts"]:
            c["first_ts"] = ts
        if ts > c["last_ts"]:
            c["last_ts"] = ts
        c["frames"] += 1
        if is_probe:
            c["probes"] += 1
        else:
            c["data_frames"] += 1
        if rssi is not None:
            c["rssi_min"] = rssi if c["rssi_min"] is None else min(c["rssi_min"], rssi)
            c["rssi_max"] = rssi if c["rssi_max"] is None else max(c["rssi_max"], rssi)
            c["rssi_sum"] += rssi
            c["rssi_n"] += 1
        return c

    def feed(self, ts, data):
        self.records += 1
        rt_len, fields = parse_radiotap(data)
        if rt_len is None:
            if fields == "truncated":
                self.truncated_radiotap += 1
            elif fields == "namespace":
                self.namespace_skipped += 1
                self._note_once(
                    "ns", "vendor/radiotap namespace present not supported (frames skipped)")
            else:
                self.unsupported_radiotap += 1
                self._note_once(
                    "unsup", "unsupported radiotap present fields > 22 (frames skipped)")
            return

        flags = fields["flags"] or 0
        rssi = fields["rssi"]
        freq = fields["freq"]
        frame = data[rt_len:]

        if flags & FLAG_F_BADFCS:
            self.bad_fcs += 1
            return  # skip bad-FCS frames from inventory, beacons, and anomalies

        if flags & FLAG_F_FCS:
            if len(frame) < 4:
                return
            frame = frame[:-4]

        if len(frame) < 2:
            return
        ftype = (frame[0] >> 2) & 0x3
        subtype = (frame[0] >> 4) & 0xF

        if ftype == 0:  # Management
            if len(frame) < 22:
                return
            da, sa, bssid = frame[4:10], frame[10:16], frame[16:22]
            if subtype == 4:  # Probe Request
                self.probe_requests += 1
                if is_unicast(sa):
                    ssid = decode_ssid(find_tag_ssid(frame[24:]) if len(frame) >= 24 else None)
                    client = self._touch_client(sa, ts, rssi, True)
                    if client is not None and ssid is not None and len(client["ssids"]) < MAX_SSIDS_PER_BSSID:
                        client["ssids"].add(ssid)
            elif subtype == 8:  # Beacon
                self.beacons += 1
                bmac = mac_str(bssid)
                ssid = decode_ssid(find_tag_ssid(frame[36:]) if len(frame) >= 36 else None)
                if ssid is not None:
                    if bmac in self.bssid_ssids or len(self.bssid_ssids) < MAX_BSSIDS:
                        sset = self.bssid_ssids[bmac]
                        if ssid in sset or len(sset) < MAX_SSIDS_PER_BSSID:
                            sset.add(ssid)
                    if ssid in self.ssid_bssids or len(self.ssid_bssids) < MAX_SSIDS_GLOBAL:
                        bset = self.ssid_bssids[ssid]
                        if bmac in bset or len(bset) < MAX_BSSIDS:
                            bset.add(bmac)
                if freq is not None and (bmac in self.bssid_freq_beacons or len(self.bssid_freq_beacons) < MAX_BSSIDS):
                    fmap = self.bssid_freq_beacons[bmac]
                    if freq in fmap or len(fmap) < MAX_FREQS_PER_BSSID:
                        fmap[freq] += 1
            elif subtype in (10, 12):  # Disassoc (10) / Deauth (12)
                src, dst = sa, da
                is_prot = bool(frame[1] & 0x40)
                reason = (
                    None if is_prot or len(frame) < 26
                    else struct.unpack_from("<H", frame, 24)[0]
                )
                pair = (src, dst)
                if pair in self.deauth_events or len(self.deauth_events) < MAX_DEAUTH_PAIRS:
                    elist = self.deauth_events[pair]
                    if len(elist) < MAX_DEAUTH_EVENTS_PER_PAIR:
                        elist.append((ts, reason, subtype, is_prot))
                if is_prot:
                    self.protected_deauth_frames += 1
                if subtype == 12:
                    self.deauth_frames += 1
                else:
                    self.disassoc_frames += 1
            return

        if ftype != 2 or len(frame) < 24:  # Data frames only below
            return

        ds = frame[1] & 3
        hdr_len = (
            24
            + (6 if ds == 3 else 0)
            + (2 if (frame[0] & 0x80) else 0)
            + (4 if (frame[0] & 0x80) and (frame[1] & 0x80) else 0)
        )
        da, sa = frame[4:10], frame[10:16]
        if ds == 1:  # ToDS: client -> AP
            if is_unicast(sa):
                self._touch_client(sa, ts, rssi, False)
            bssid, sta = da, sa
        elif ds == 2:  # FromDS: AP -> client
            bssid, sta = sa, da
        elif ds == 0:  # IBSS
            bssid = frame[16:22] if len(frame) >= 22 else None
            sta = sa if is_unicast(sa) else None
        else:
            bssid, sta = None, None

        if (frame[1] & 0x40) or (flags & FLAG_F_WEP):
            self.encrypted_data += 1
            return

        if len(frame) < hdr_len + len(EAPOL_LLC):
            return
        if frame[hdr_len:hdr_len + len(EAPOL_LLC)] != EAPOL_LLC:
            return
        off = hdr_len + len(EAPOL_LLC)
        if len(frame) < off + 7:
            return
        eapol_type = frame[off + 1]
        if eapol_type != 3:  # IEEE802_1X_TYPE_EAPOL_KEY = 3
            return
        descriptor_type = frame[off + 4]
        key_info = struct.unpack_from(">H", frame, off + 5)[0]
        key_nonce = frame[off + 17:off + 49] if len(frame) >= off + 49 else None
        kind = classify_key_frame(key_info, descriptor_type, key_nonce)
        if kind is None:
            return
        self.eapol_frames += 1
        if kind == "group":
            self.group_key_frames += 1
            return
        self.msg_counts[kind] += 1
        if bssid is not None and sta is not None and is_unicast(sta):
            skey = (bssid, sta)
            if skey in self.sessions or len(self.sessions) < MAX_SESSIONS:
                self.sessions[skey].add(kind)

    def finalize(self):
        # Deauth/disassoc bursts per (source, target)
        deauth_bursts = []
        for (src, dst), events in sorted(self.deauth_events.items(), key=lambda kv: (kv[0][0], kv[0][1])):
            events.sort(key=lambda e: e[0])
            ts = [e[0] for e in events]
            n = len(ts)
            i = 0
            while i < n:
                j = i
                while j < n and ts[j] - ts[i] <= self.opts.window + 1e-9:
                    j += 1
                if j - i > self.opts.deauth_threshold:
                    burst_ev = events[i:j]
                    reasons = sorted({e[1] for e in burst_ev if e[1] is not None})
                    subtypes = sorted({e[2] for e in burst_ev})
                    prot_count = sum(1 for e in burst_ev if e[3])
                    deauth_bursts.append({
                        "type": "deauth_burst",
                        "source": mac_str(src),
                        "target": mac_str(dst),
                        "count": j - i,
                        "protected_count": prot_count,
                        "unprotected_count": (j - i) - prot_count,
                        "window_span": round(ts[j - 1] - ts[i], 6),
                        "start_ts": ts[i],
                        "end_ts": ts[j - 1],
                        "window_seconds": self.opts.window,
                        "reason_codes": reasons,
                        "subtypes": subtypes,
                    })
                    i = j
                else:
                    i += 1

        ssid_churn = []
        for bssid, ssids in sorted(self.bssid_ssids.items()):
            if len(ssids) > self.opts.ssid_diversity:
                ssid_churn.append({
                    "type": "ssid_bssid_churn",
                    "bssid": bssid,
                    "ssid_count": len(ssids),
                    "ssids": sorted(ssids),
                })

        shared_ssids = []
        for ssid, bssids in sorted(self.ssid_bssids.items()):
            if len(bssids) > self.opts.clone_bssid_max:
                shared_ssids.append({
                    "type": "shared_ssid_bssid_count",
                    "ssid": ssid,
                    "bssid_count": len(bssids),
                    "bssids": sorted(bssids),
                    "note": "informational shared SSID count, not an automatic accusation",
                })

        channel_hops = []
        for bssid, freq_map in sorted(self.bssid_freq_beacons.items()):
            if len(freq_map) <= 1:
                continue
            primary_freq = sorted(freq_map.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            channels = [
                {"freq": f, "channel": freq_to_channel(f), "beacons": freq_map[f]}
                for f in sorted(freq_map)
            ]
            flagged = any(
                f != primary_freq and cnt > self.opts.min_beacons_per_channel
                for f, cnt in freq_map.items()
            )
            channel_hops.append({
                "type": "bssid_channel_hop",
                "bssid": bssid,
                "channels": channels,
                "primary_freq": primary_freq,
                "flagged": flagged,
                "note": "informational: hopping capture can observe cross-talk",
            })

        complete_4way = sum(1 for s in self.sessions.values() if len(s) == 4)
        two_way_pair = sum(
            1 for s in self.sessions.values() if ("M1" in s and "M2" in s) or ("M3" in s and "M4" in s))
        partial_4way = sum(1 for s in self.sessions.values() if len(s) < 4)

        clients_out = []
        for mac in sorted(self.clients):
            c = self.clients[mac]
            ssids = sorted(c["ssids"])
            rssi_avg = round(c["rssi_sum"] / c["rssi_n"], 2) if c["rssi_n"] else None
            clients_out.append({
                "mac": c["mac"],
                "vendor": vendor_for_mac(c["mac"]),
                "probes": c["probes"],
                "data_frames": c["data_frames"],
                "frames": c["frames"],
                "ssids": ssids,
                "ssid_count": len(ssids),
                "first_ts": c["first_ts"],
                "last_ts": c["last_ts"],
                "rssi_min": c["rssi_min"],
                "rssi_avg": rssi_avg,
                "rssi_max": c["rssi_max"],
            })

        eapol_summary = {
            "frames": self.eapol_frames,
            "encrypted_data": self.encrypted_data,
            "m1": self.msg_counts["M1"],
            "m2": self.msg_counts["M2"],
            "m3": self.msg_counts["M3"],
            "m4": self.msg_counts["M4"],
            "group_key_frames": self.group_key_frames,
            "sessions": len(self.sessions),
            "complete_4way": complete_4way,
            "two_way_pair": two_way_pair,
            "partial_4way": partial_4way,
        }

        summary = {
            "type": "summary",
            "pcap": self.pcap_name,
            "records": self.records,
            "truncated_records": self.truncated_records,
            "truncated_radiotap": self.truncated_radiotap,
            "unsupported_radiotap": self.unsupported_radiotap,
            "namespace_skipped": self.namespace_skipped,
            "bad_fcs": self.bad_fcs,
            "probe_requests": self.probe_requests,
            "beacons": self.beacons,
            "deauth_frames": self.deauth_frames,
            "disassoc_frames": self.disassoc_frames,
            "protected_deauth_frames": self.protected_deauth_frames,
            "client_count": len(clients_out),
            "clients": clients_out,
            "anomaly_count": len(deauth_bursts) + len(ssid_churn) + len(shared_ssids) + len(channel_hops),
            "anomalies": {
                "deauth_bursts": deauth_bursts,
                "ssid_bssid_churn": ssid_churn,
                "shared_ssid_bssid_count": shared_ssids,
                "bssid_channel_hop": channel_hops,
            },
            "eapol": eapol_summary,
            # Convenience top-level mirrors for the main diagnostic counters:
            "complete_4way": complete_4way,
            "two_way_pair": two_way_pair,
            "partial_4way": partial_4way,
            "group_key_frames": self.group_key_frames,
        }
        anomalies = deauth_bursts + ssid_churn + shared_ssids + channel_hops
        return summary, anomalies


def iter_pcap_records(stream):
    """Yield (ts, raw_record_bytes) from a binary stream.

    Returns via StopIteration value / sets stats on `stats` dict.
    Raises ValueError on invalid header or non-127 linktype.
    """
    gh = stream.read(24)
    if len(gh) < 24:
        raise ValueError("truncated or empty pcap global header (need 24 bytes)")
    magic = gh[:4]
    if magic not in PCAP_MAGICS:
        raise ValueError(f"unrecognized pcap magic: {magic.hex()}")
    endian, is_ns = PCAP_MAGICS[magic]
    _, _, _, _, _, network = struct.unpack(endian + "HHIIII", gh[4:24])
    if network != 127:
        raise ValueError(f"unsupported pcap linktype {network} (expected 127 DLT_IEEE802_11_RADIO)")

    stats = {"truncated_records": 0, "endian": endian, "is_ns": is_ns}
    return _record_gen(stream, endian, is_ns, stats), stats


def _record_gen(stream, endian, is_ns, stats):
    while True:
        hdr = stream.read(16)
        if not hdr:
            return
        if len(hdr) < 16:
            stats["truncated_records"] += 1
            return
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", hdr)
        if incl_len > MAX_INCL_LEN:
            stats["truncated_records"] += 1
            return
        body = stream.read(incl_len)
        if len(body) < incl_len:
            stats["truncated_records"] += 1
            return
        frac_scale = 1e-9 if is_ns else 1e-6
        digits = 9 if is_ns else 6
        ts = round(ts_sec + ts_frac * frac_scale, digits)
        yield ts, body


def analyze_stream(stream, opts, pcap_name="-"):
    gen, stats = iter_pcap_records(stream)
    az = Analyzer(opts, pcap_name)
    for ts, body in gen:
        az.feed(ts, body)
    az.truncated_records = stats["truncated_records"]
    return az.finalize()


def _csv_cell(val):
    s = "" if val is None else str(val)
    prefixes = ("=", "+", "-", "@", "\t", "\r", "\n")
    return "'" + s if s[:1] in prefixes or s.lstrip(" ")[:1] in prefixes else s


def _open_regular_output(path, mode=0o644):
    flags = os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags, mode)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular output path: {path}")
        os.ftruncate(fd, 0)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return fd
    except Exception:
        os.close(fd)
        raise


def _open_regular_input(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular input path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return fd
    except Exception:
        os.close(fd)
        raise


def write_csv_devices(path, clients):
    fields = ["mac", "probes", "ssids", "first_ts", "last_ts", "rssi_min", "rssi_avg", "rssi_max"]
    fd = _open_regular_output(path)
    try:
        f = os.fdopen(fd, "w", newline="", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with f:
        w = csv.writer(f)
        w.writerow(fields)
        for c in clients:
            w.writerow([
                _csv_cell(c["mac"]), c["probes"], _csv_cell(";".join(c["ssids"])),
                f"{c['first_ts']:.6f}" if c["first_ts"] is not None else "",
                f"{c['last_ts']:.6f}" if c["last_ts"] is not None else "",
                "" if c["rssi_min"] is None else c["rssi_min"],
                "" if c["rssi_avg"] is None else f"{c['rssi_avg']:.2f}",
                "" if c["rssi_max"] is None else c["rssi_max"],
            ])


def print_text_report(summary):
    print("== Summary ==")
    print(f"PCAP: {summary['pcap']}  records: {summary['records']}  "
          f"clients: {summary['client_count']}  anomalies: {summary['anomaly_count']}")
    print(f"Truncated records: {summary['truncated_records']}  "
          f"truncated radiotap: {summary['truncated_radiotap']}  bad FCS: {summary['bad_fcs']}  "
          f"encrypted data skipped: {summary['eapol']['encrypted_data']}")
    print(f"Probes: {summary['probe_requests']}  beacons: {summary['beacons']}  "
          f"deauth: {summary['deauth_frames']}  disassoc: {summary['disassoc_frames']}")

    print("\n== Anomalies ==")
    a = summary["anomalies"]
    print(f"Deauth/disassoc bursts ({len(a['deauth_bursts'])}):")
    for b in a["deauth_bursts"]:
        print(f"  {b['source']} -> {b['target']}: {b['count']} frames in {b['window_span']:.3f}s "
              f"reasons={b['reason_codes']}")
    print(f"SSID diversity churn ({len(a['ssid_bssid_churn'])}):")
    for s in a["ssid_bssid_churn"]:
        print(f"  {s['bssid']}: {s['ssid_count']} SSIDs: {', '.join(s['ssids'])}")
    print(f"Shared SSID BSSID groups (informational) ({len(a['shared_ssid_bssid_count'])}):")
    for s in a["shared_ssid_bssid_count"]:
        print(f"  SSID '{s['ssid']}': {s['bssid_count']} BSSIDs")
    print(f"Multi-channel beacons ({len(a['bssid_channel_hop'])}):")
    for h in a["bssid_channel_hop"]:
        chans = ", ".join(f"{c['freq']}MHz(ch {c['channel']}):{c['beacons']}" for c in h["channels"])
        flag = "flagged" if h["flagged"] else "low-count/secondary below threshold"
        print(f"  {h['bssid']}: {chans} [{flag}]")

    print("\n== Clients probed with SSID count ==")
    print(f"{'MAC':17} {'Probes':>6} {'Frames':>6} {'SSIDs':>5} {'RSSI min/avg/max':>20}  SSID list")
    for c in summary["clients"]:
        rssi = (f"{c['rssi_min']}/{c['rssi_avg']}/{c['rssi_max']}"
                if c["rssi_min"] is not None else "n/a")
        print(f"{c['mac']:17} {c['probes']:6d} {c['frames']:6d} {c['ssid_count']:5d} "
              f"{rssi:>20}  {', '.join(c['ssids'])}")

    e = summary["eapol"]
    print("\n== EAPOL sessions complete/partial count ==")
    print(f"EAPOL-Key frames: {e['frames']} (M1={e['m1']} M2={e['m2']} M3={e['m3']} M4={e['m4']}), "
          f"group_key_frames={e['group_key_frames']}")
    print(f"complete_4way={e['complete_4way']}  two_way_pair={e['two_way_pair']}  "
          f"partial_4way={e['partial_4way']} (sessions={e['sessions']})")


def run_self_test():
    assert freq_to_channel(2412) == 1 and freq_to_channel(2484) == 14 and freq_to_channel(5180) == 36
    assert classify_key_frame(K_ACK | K_KEY_TYPE, 2) == "M1"
    assert classify_key_frame(K_MIC | K_KEY_TYPE, 2) == "M2"
    assert classify_key_frame(K_MIC | K_SECURE | K_KEY_TYPE, 2) == "M4"
    assert classify_key_frame(K_ACK | K_MIC | K_INSTALL | K_KEY_TYPE, 2) == "M3"
    assert classify_key_frame(K_ACK, 2) == "group"
    assert classify_key_frame(K_ACK | K_KEY_TYPE, 254) is None

    # Extended present word (bit 31 + bit 0) -> TSFT placed after all present words
    rt = (struct.pack("<HHII", 0, 24, 0x80000001, 0)
          + struct.pack("<Q", 123456) + b"\x00" * 0)
    rt = rt.ljust(24, b"\x00")
    body = b"\x40\x00\x00\x00" + b"\xff" * 6 + b"\x11\x22\x33\x44\x55\x66" + b"\xff" * 6
    body += b"\x00\x06MySSID"
    rt_len, fields = parse_radiotap(rt + body)
    assert rt_len == 24 and fields["flags"] is None, (rt_len, fields)

    # Probe request with FCS + DBM_SIGNAL (-42) + CHANNEL(2437)
    body = b"\x40\x00\x00\x00" + b"\xff" * 6 + bytes.fromhex("aabbccddeeff") + b"\xff" * 6 + b"\x00\x00"
    body += b"\x00\x04Test"
    fcs = struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
    present = (1 << 1) | (1 << 3) | (1 << 5)
    # Offsets: FLAGS at 8, pad 9, CHANNEL freq/flags at 10..14, DBM_SIGNAL at 14, pad 15
    rt = b"\x00\x00\x10\x00" + struct.pack("<I", present) + bytes([0x10, 0]) + struct.pack("<HH", 2437, 0x80) + struct.pack("<b", -42) + b"\x00"
    assert len(rt) == 16
    pkt = rt + body + fcs

    opts = argparse.Namespace(deauth_threshold=10, window=10.0, ssid_diversity=3,
                              clone_bssid_max=8, min_beacons_per_channel=3)
    gh = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
    ph = struct.pack("<IIII", 100, 250000, len(pkt), len(pkt))
    summary, _ = analyze_stream(io.BytesIO(gh + ph + pkt), opts, "self-test")
    assert summary["records"] == 1 and summary["truncated_records"] == 0
    c = summary["clients"][0]
    assert c["mac"] == "aa:bb:cc:dd:ee:ff" and c["rssi_min"] == -42 and c["ssids"] == ["Test"]

    # Bad FCS flag skipped (FLAGS is at radiotap offset 8)
    pkt_bad = pkt[:8] + bytes([pkt[8] | FLAG_F_BADFCS]) + pkt[9:]
    summary2, _ = analyze_stream(io.BytesIO(gh + ph + pkt_bad), opts, "self-test")
    assert summary2["bad_fcs"] == 1 and summary2["client_count"] == 0

    # Protected Frame bit without radiotap WEP flag still counts as encrypted_data.
    prot = bytes.fromhex("08410000") + b"\x11" * 6 + b"\x22" * 6 + b"\x11" * 6 + b"\x00\x00"
    prot += b"\x88\x8e" + b"\x00" * 64
    rt_prot = b"\x00\x00" + struct.pack("<H", 12) + struct.pack("<I", 1 << 1) + b"\x10\x00\x00\x00"  # FLAGS=0x10
    summary3, _ = analyze_stream(io.BytesIO(gh + struct.pack("<IIII", 101, 0, len(rt_prot + prot), len(rt_prot + prot)) + rt_prot + prot), opts, "self-test")
    assert summary3["eapol"]["encrypted_data"] == 1 and summary3["eapol"]["m1"] == 0, summary3["eapol"]
    return True


def write_devices_json(path, clients):
    fields = ["mac", "vendor", "probes", "data_frames", "frames", "ssids", "ssid_count",
              "first_ts", "last_ts", "rssi_min", "rssi_avg", "rssi_max"]
    out = [{k: c.get(k) for k in fields} for c in clients]
    fd = _open_regular_output(path)
    try:
        f = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with f:
        json.dump(out, f, indent=2)
        f.write("\n")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("pcap", nargs="?", help="input PCAP path, or - for stdin")
    p.add_argument("--json", action="store_true", help="print JSON summary to stdout")
    p.add_argument("--ndjson", action="store_true", help="emit anomaly JSON objects then summary object")
    p.add_argument("--csv-devices", metavar="PATH", help="write client inventory CSV to PATH")
    p.add_argument("--devices-json", metavar="PATH", help="write client inventory JSON list to PATH")
    p.add_argument("--deauth-threshold", type=int, default=10, help="burst count threshold (>=1, default 10)")
    p.add_argument("--window", type=float, default=10.0, help="sliding window seconds (>0, default 10.0)")
    p.add_argument("--ssid-diversity", type=int, default=3, help="max SSIDs per BSSID before churn (>=1, default 3)")
    p.add_argument("--clone-bssid-max", type=int, default=8, help="max BSSIDs per SSID before reporting (>=1, default 8)")
    p.add_argument("--min-beacons-per-channel", type=int, default=3, help="min secondary-channel beacons to flag (>=1, default 3)")
    p.add_argument("--self-test", action="store_true", help="run embedded pure-function self-tests and exit")
    args = p.parse_args(argv)

    if args.self_test:
        run_self_test()
        print("self-test OK")
        return 0

    if not args.pcap:
        p.error("pcap path or '-' is required (unless --self-test)")
    for name, val in (("--deauth-threshold", args.deauth_threshold),
                      ("--ssid-diversity", args.ssid_diversity),
                      ("--clone-bssid-max", args.clone_bssid_max),
                      ("--min-beacons-per-channel", args.min_beacons_per_channel)):
        if val < 1:
            p.error(f"{name} must be >= 1")
    if not math.isfinite(args.window) or args.window <= 0:
        p.error("--window must be finite and > 0")

    try:
        if args.pcap == "-":
            summary, anomalies = analyze_stream(sys.stdin.buffer, args, "<stdin>")
        else:
            fd = _open_regular_input(args.pcap)
            with os.fdopen(fd, "rb") as f:
                summary, anomalies = analyze_stream(f, args, args.pcap)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read pcap: {exc}", file=sys.stderr)
        return 2

    if args.csv_devices:
        try:
            write_csv_devices(args.csv_devices, summary["clients"])
        except OSError as exc:
            print(f"error: cannot write CSV: {exc}", file=sys.stderr)
            return 2

    if args.devices_json:
        try:
            write_devices_json(args.devices_json, summary["clients"])
        except OSError as exc:
            print(f"error: cannot write devices JSON: {exc}", file=sys.stderr)
            return 2

    if args.ndjson:
        for ev in anomalies:
            print(json.dumps(ev))
        print(json.dumps(summary))
    elif args.json:
        print(json.dumps(summary, indent=2))
    else:
        print_text_report(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
