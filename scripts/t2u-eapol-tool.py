#!/usr/bin/env python3
"""EAPOL 4-way handshake / PMKID capture, hashcat 22000 export and offline verify.

Stdlib-only, offline. Reads classic PCAP (DLT 127 Radiotap or DLT 105 raw
802.11; little or big endian; microsecond or nanosecond timestamps) or t2u
`--json` NDJSON (`beacon` objects for ESSID discovery and any object carrying
a hex `frame`/`hex` payload). Extracts 802.11 Data frames with LLC/SNAP
802.1X (aa aa 03 00 00 00 88 8e) and EAPOL-Key frames, classifies M1-M4,
groups sessions per (AP BSSID, STA MAC, key replay counter), extracts PMKIDs
from unencrypted key data, and exports hashcat mode 22000 lines.

Hashcat 22000 lines (file format verified against hcxpcapngtool):
  PMKID: WPA*01*<PMKID>*<APMAC>*<STAMAC>*<ESSID>***
  EAPOL: WPA*02*<MIC>*<APMAC>*<STAMAC>*<ESSID>*<ANONCE>*<EAPOL>*<MP>
All hex fields are lowercase without separators. MAC order is AP then STA.
<ANONCE> is the external nonce not present in the EAPOL frame; <EAPOL> is the
full 802.1X frame starting at the EAPOL version byte (4-byte EAPOL header +
EAPOL-Key body, MIC included). <MP> is the hcxtools bitmask message pair:

  00 = M1+M2, EAPOL from M2 (ANonce from M1)            challenge  [emitted]
  02 = M2+M3, EAPOL from M2 (ANonce from M3)            authorized [emitted]
  01 = M1+M4, EAPOL from M4 (ANonce from M1)            authorized [emitted
       only when M4 carries a non-zero nonce; M4 usually zeroes it, in which
       case hashcat cannot reconstruct both nonces and the line is skipped]
  03 = M2+M3, EAPOL from M3; 04 = M3+M4 EAPOL from M3; 05 = M3+M4 EAPOL from
       M4.  These are the hcxtools `--all` variants and are not emitted here.

PMKID and EAPOL lines are skipped with a warning when the ESSID is unknown
(hashcat needs the ESSID to derive the PMK); pass --essid to supply it.
`verify` derives PMK/PTK and checks M2/M3/M4 MICs without printing key
material. KDV 2 (HMAC-SHA1-128, CCMP) and KDV 1 (HMAC-MD5, TKIP) are
supported; KDV 3 (AES-128-CMAC) needs AES and is reported unsupported.

`extract --pcap-out FILE` also writes a classic PCAP (mode 0600, O_NOFOLLOW,
never '-') holding only the original EAPOL-bearing capture records in capture
order with their frame bytes (radiotap/802.11 header included) intact. PCAP
input keeps its global header, linktype and exact timestamps; NDJSON input
yields a little-endian microsecond PCAP with DLT 127 (radiotap) or 105 (raw
MPDU) chosen from the EAPOL frames, and mixed-linktype NDJSON is rejected.
"""

import argparse
import errno
import fcntl
import hashlib
import hmac
import json
import os
import stat
import struct
import sys

MAX_INCL_LEN = 4 * 1024 * 1024
EAPOL_LLC = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
PMKID_KDE_PREFIX = b"\x00\x0f\xac\x04"

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}
DLT_IEEE802_11_RADIO = 127
DLT_IEEE802_11 = 105

# bit: (alignment bytes, size bytes) -- official radiotap table, matches t2u.c.
RADIOTAP_FIELDS = {
    0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1), 6: (1, 1),
    7: (2, 2), 8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1),
    14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1), 18: (4, 8), 19: (1, 3),
    20: (4, 8), 21: (2, 12), 22: (8, 12),
}
FLAG_F_FCS = 0x10
FLAG_F_BADFCS = 0x40

# EAPOL-Key Key Information bits (IEEE 802.11-2020 12.7.2 / hostap wpa_common.h).
K_VERSION_MASK = 0x0007
K_KEY_TYPE = 0x0008      # 1 = Pairwise, 0 = Group
K_INSTALL = 0x0040
K_ACK = 0x0080
K_MIC = 0x0100
K_SECURE = 0x0200
K_ERROR = 0x0400
K_REQUEST = 0x0800
K_ENC_KEY_DATA = 0x1000

EAPOL_KEY_FIXED_LEN = 95  # EAPOL-Key body after the 4-byte EAPOL header
EAPOL_HDR_LEN = 4
EAPOL_MIC_OFFSET = 81
EAPOL_KEY_DATA_LEN_OFFSET = 97

# Hashcat 22000 message pair values (bits 2..0), hcxtools convention.
MP_M1M2_E2 = 0x00
MP_M1M4_E4 = 0x01
MP_M2M3_E2 = 0x02

# EAPOL-Key descriptor types.
DESC_RSN = 2
DESC_WPA = 254

KDV_NAMES = {0: "AKM-defined", 1: "HMAC-MD5/RC4 (TKIP)", 2: "HMAC-SHA1-128 (CCMP)",
             3: "AES-128-CMAC"}


class EapolError(Exception):
    pass


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def parse_mac(text):
    parts = text.replace("-", ":").split(":")
    if len(parts) != 6:
        raise EapolError(f"invalid MAC address: {text}")
    try:
        out = bytes(int(p, 16) for p in parts)
    except ValueError:
        raise EapolError(f"invalid MAC address: {text}")
    if any(len(p) not in (1, 2) for p in parts):
        raise EapolError(f"invalid MAC address: {text}")
    return out


def is_unicast(mac):
    return bool(mac) and len(mac) == 6 and not (mac[0] & 1)


def open_regular_output(path, mode=0o600, binary=False):
    if not path or path == "-":
        raise EapolError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EapolError(f"refusing symlink output path: {path}")
        if exc.errno == errno.ENXIO:
            raise EapolError(f"refusing non-regular output path (FIFO/device): {path}")
        raise EapolError(f"cannot open output {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EapolError(f"refusing non-regular output path: {path}")
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        if binary:
            return os.fdopen(fd, "wb")
        return os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def open_regular_input(path):
    if not path:
        raise EapolError("invalid input file path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EapolError(f"refusing symlink input path: {path}")
        if exc.errno == errno.ENXIO:
            raise EapolError(f"refusing non-regular input path (FIFO/device): {path}")
        raise EapolError(f"cannot read input {path}: {exc.strerror or exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EapolError(f"refusing non-regular input path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def parse_radiotap(data):
    """Return (radiotap_length, fields) or (None, reason)."""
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
    if words[0] & ((1 << 29) | (1 << 30)):
        return None, "namespace"
    present = []
    for w_idx, w in enumerate(words):
        for b in range(32):
            g = w_idx * 32 + b
            if not (w & (1 << b)) or b == 31:
                continue
            if g in (29, 30):
                return None, "namespace"
            if 23 <= g <= 28 or g not in RADIOTAP_FIELDS:
                if g >= 32:
                    continue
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


def freq_to_channel(freq):
    if freq is None:
        return None
    if freq == 2484:
        return 14
    if 2407 < freq < 2500:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    return None


def iter_ies(tags):
    """Yield (tag, value) for well-formed 802.11 information elements.

    Stops silently at the first truncated element; never raises.
    """
    i, n = 0, len(tags)
    while i + 2 <= n:
        tag, length = tags[i], tags[i + 1]
        i += 2
        if i + length > n:
            return
        yield tag, tags[i:i + length]
        i += length


def find_ssid(tags):
    for tag, value in iter_ies(tags):
        if tag == 0:
            if not value or not any(value):
                return None
            return value
    return None


def parse_key_data_tlvs(data):
    """Yield (id, value) for EAPOL-Key Data KDEs; stops at truncation."""
    i, n = 0, len(data)
    while i + 2 <= n:
        kid, klen = data[i], data[i + 1]
        i += 2
        if i + klen > n:
            return
        yield kid, data[i:i + klen]
        i += klen


def extract_pmkids(key_data):
    out = []
    for kid, value in parse_key_data_tlvs(key_data):
        if kid == 0xDD and len(value) == 20 and value[:4] == PMKID_KDE_PREFIX:
            pmkid = bytes(value[4:20])
            if any(pmkid) and pmkid not in out:
                out.append(pmkid)
    return out


def classify_key_frame(key_info, descriptor_type):
    """Return 'M1'|'M2'|'M3'|'M4'|'group'|None."""
    if key_info & K_REQUEST or key_info & K_ERROR:
        return None
    if descriptor_type not in (DESC_RSN, DESC_WPA):
        return None
    if not (key_info & K_KEY_TYPE):
        return "group"
    ack = bool(key_info & K_ACK)
    mic = bool(key_info & K_MIC)
    install = bool(key_info & K_INSTALL)
    secure = bool(key_info & K_SECURE)
    if ack and not mic and not install and not secure:
        return "M1"
    if not ack and mic and not secure:
        return "M2"
    if ack and mic and (install or secure):
        return "M3"
    if not ack and mic and secure:
        return "M4"
    return None


class EapolMessage:
    """One parsed EAPOL-Key frame from an 802.11 Data frame."""

    def __init__(self, **kw):
        self.__dict__.update(kw)

    def to_dict(self, with_raw=True):
        d = {
            "msg": self.msg,
            "direction": "AP->STA" if self.direction == "ap" else "STA->AP",
            "ts": self.ts,
            "frame_no": self.frame_no,
            "ap": self.ap,
            "sta": self.sta,
            "replay_counter": self.replay,
            "nonce": self.nonce.hex(),
            "nonce_zeroed": not any(self.nonce),
            "mic": self.mic.hex(),
            "mic_zeroed": not any(self.mic),
            "key_info": f"0x{self.key_info:04x}",
            "key_descriptor_version": self.kdv,
            "key_descriptor_type": self.descriptor_type,
            "key_length": self.key_length,
            "key_data_len": len(self.key_data),
            "encrypted_key_data": bool(self.key_info & K_ENC_KEY_DATA),
            "pairwise": bool(self.key_info & K_KEY_TYPE),
            "install": bool(self.key_info & K_INSTALL),
            "ack": bool(self.key_info & K_ACK),
            "mic_flag": bool(self.key_info & K_MIC),
            "secure": bool(self.key_info & K_SECURE),
            "pmkids": [p.hex() for p in self.pmkids],
            "eapol_len": len(self.eapol),
        }
        if with_raw:
            d["eapol"] = self.eapol.hex()
            d["key_data"] = self.key_data.hex()
            d["raw_frame"] = self.raw_frame.hex()
            d["channel"] = self.channel
            d["freq"] = self.freq
        return d


class EapolAnalyzer:
    """Incremental parser for 802.11 monitor frames with EAPOL-Key messages."""

    def __init__(self, essid_override=None):
        if isinstance(essid_override, str):
            essid_override = essid_override.encode("utf-8")
        self.essid_override = essid_override
        self.stats = {
            "records": 0,
            "truncated_records": 0,
            "linktype": None,
            "endian": None,
            "timestamps": None,
            "truncated_radiotap": 0,
            "unsupported_radiotap": 0,
            "namespace_skipped": 0,
            "bad_fcs": 0,
            "data_frames": 0,
            "protected_data": 0,
            "eapol_frames": 0,
            "eapol_key_frames": 0,
            "eapol_logoff": 0,
            "eapol_start": 0,
            "eapol_other": 0,
            "group_key_frames": 0,
            "malformed_eapol": 0,
            "unknown_key_frames": 0,
            "ndjson_lines": 0,
            "ndjson_bad_lines": 0,
            "msg_counts": {"M1": 0, "M2": 0, "M3": 0, "M4": 0},
        }
        self.bssid_ssids = {}     # bssid str -> set of ssid bytes
        self.assoc_ssids = {}     # (bssid str, sta str) -> set of ssid bytes
        self.sessions = {}        # (ap str, sta str, replay int) -> session dict
        self.session_order = []
        self.logoffs = []         # [{ts, ap, sta}]
        self.starts = []
        self.group_frames = []
        self.all_messages = []
        self._frame_no = 0
        self.eapol_records = []   # original capture records carrying an EAPOL LLC frame
        self.capture_format = None  # {"kind": "pcap", ...} or {"kind": "ndjson"}
        self._current_capture = None
        self._current_is_eapol = False

    # -- ESSID bookkeeping -------------------------------------------------
    def _record_bssid_ssid(self, bssid, ssid):
        if bssid is None or not ssid or not any(ssid):
            return
        self.bssid_ssids.setdefault(mac_str(bssid), set()).add(ssid)

    def _record_assoc_ssid(self, bssid, sta, ssid):
        if bssid is None or sta is None or not ssid or not any(ssid):
            return
        self.assoc_ssids.setdefault((mac_str(bssid), mac_str(sta)), set()).add(ssid)

    def essid_for(self, ap, sta):
        if self.essid_override is not None:
            return self.essid_override
        for ssid in sorted(self.assoc_ssids.get((ap, sta), ())):
            return ssid
        for ssid in sorted(self.bssid_ssids.get(ap, ())):
            return ssid
        return None

    # -- frame entry points ------------------------------------------------
    def _finish_capture_record(self):
        cap = self._current_capture
        if self._current_is_eapol and cap is not None:
            self.eapol_records.append(cap)
        self._current_capture = None
        self._current_is_eapol = False

    def feed_capture_frame(self, ts, body, linktype, raw_ts=None):
        self.stats["records"] += 1
        self._frame_no += 1
        self._current_capture = {"ts": ts, "body": body, "linktype": linktype,
                                 "raw_ts": raw_ts, "frame_no": self._frame_no}
        self._current_is_eapol = False
        try:
            freq = None
            if linktype == DLT_IEEE802_11_RADIO:
                rt_len, fields = parse_radiotap(body)
                if rt_len is None:
                    key = {"truncated": "truncated_radiotap", "namespace": "namespace_skipped"}.get(
                        fields, "unsupported_radiotap")
                    self.stats[key] += 1
                    return
                flags = fields["flags"] or 0
                freq = fields["freq"]
                frame = body[rt_len:]
                if flags & FLAG_F_BADFCS:
                    self.stats["bad_fcs"] += 1
                    return
                if flags & FLAG_F_FCS:
                    if len(frame) < 4:
                        return
                    frame = frame[:-4]
            else:
                frame = body
            self._feed_mpdu(ts, frame, freq)
        finally:
            self._finish_capture_record()

    def feed_raw(self, ts, data, allow_raw_fallback=False):
        """Feed a frame that may or may not carry a radiotap header."""
        self._frame_no += 1
        self.stats["records"] += 1
        rt_len, fields = parse_radiotap(data)
        if rt_len is not None:
            self._current_capture = {"ts": ts, "body": data, "linktype": DLT_IEEE802_11_RADIO,
                                     "raw_ts": None, "frame_no": self._frame_no}
        elif allow_raw_fallback and len(data) >= 24:
            self._current_capture = {"ts": ts, "body": data, "linktype": DLT_IEEE802_11,
                                     "raw_ts": None, "frame_no": self._frame_no}
        else:
            self._current_capture = None
        self._current_is_eapol = False
        try:
            if rt_len is not None:
                flags = fields["flags"] or 0
                if flags & FLAG_F_BADFCS:
                    self.stats["bad_fcs"] += 1
                    return
                frame = data[rt_len:]
                if flags & FLAG_F_FCS:
                    if len(frame) < 4:
                        return
                    frame = frame[:-4]
                self._feed_mpdu(ts, frame, fields["freq"])
            elif allow_raw_fallback and len(data) >= 24:
                self._feed_mpdu(ts, data, None)
        finally:
            self._finish_capture_record()

    def feed_ndjson_line(self, raw_line):
        line = raw_line.strip()
        if not line:
            return
        self.stats["ndjson_lines"] += 1
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.stats["ndjson_bad_lines"] += 1
            return
        if not isinstance(obj, dict):
            self.stats["ndjson_bad_lines"] += 1
            return
        if obj.get("type") == "beacon":
            try:
                bssid = parse_mac(str(obj.get("bssid", "")))
            except EapolError:
                bssid = None
            ssid = obj.get("ssid")
            if bssid is not None and isinstance(ssid, str) and ssid:
                self._record_bssid_ssid(bssid, ssid.encode("utf-8", errors="replace"))
        data = obj.get("frame") or obj.get("hex")
        if isinstance(data, str):
            try:
                raw = bytes.fromhex(data)
            except ValueError:
                self.stats["ndjson_bad_lines"] += 1
                return
            try:
                ts = float(obj.get("ts", obj.get("timestamp", 0)))
            except (TypeError, ValueError):
                ts = 0.0
            self.feed_raw(ts, raw, allow_raw_fallback=True)

    # -- 802.11 parsing ----------------------------------------------------
    def _feed_mpdu(self, ts, frame, freq):
        if len(frame) < 2:
            return
        ftype = (frame[0] >> 2) & 0x3
        subtype = (frame[0] >> 4) & 0xF
        if ftype == 0:
            self._feed_mgmt(frame, subtype)
            return
        if ftype != 2 or len(frame) < 24:
            return
        self._feed_data(ts, frame, subtype, freq)

    def _feed_mgmt(self, frame, subtype):
        if len(frame) < 24:
            return
        if subtype in (8, 5) and len(frame) >= 36:      # Beacon / Probe Response
            self._record_bssid_ssid(frame[16:22], find_ssid(frame[36:]))
        elif subtype == 0 and len(frame) >= 28:         # Association Request
            self._record_assoc_ssid(frame[16:22], frame[10:16], find_ssid(frame[28:]))
        elif subtype == 2 and len(frame) >= 34:         # Reassociation Request
            self._record_assoc_ssid(frame[16:22], frame[10:16], find_ssid(frame[34:]))

    def _feed_data(self, ts, frame, subtype, freq):
        self.stats["data_frames"] += 1
        ds = frame[1] & 0x3
        if ds == 0:
            bssid, sta, direction = frame[16:22], frame[10:16], "sta"
        elif ds == 1:   # ToDS: STA -> AP
            bssid, sta, direction = frame[4:10], frame[10:16], "sta"
        elif ds == 2:   # FromDS: AP -> STA
            bssid, sta, direction = frame[10:16], frame[4:10], "ap"
        else:           # WDS: no infrastructure 4-way handshake
            return
        if not is_unicast(sta) or not is_unicast(bssid):
            return
        hdr_len = 24 + (6 if ds == 3 else 0)
        qos = subtype & 0x8
        if qos:
            if len(frame) < hdr_len + 2:
                return
            qos_ctl = frame[hdr_len]
            if qos_ctl & 0x80:   # A-MSDU: payload is not a plain LLC frame
                return
            hdr_len += 2
            if frame[1] & 0x80:  # +HTC/Order (FC flags bit 7), 4-byte HT Control
                hdr_len += 4
        if frame[1] & 0x40:      # Protected: EAPOL is not visible
            self.stats["protected_data"] += 1
            return
        if len(frame) < hdr_len + len(EAPOL_LLC) + EAPOL_HDR_LEN:
            return
        if frame[hdr_len:hdr_len + len(EAPOL_LLC)] != EAPOL_LLC:
            return
        eapol_off = hdr_len + len(EAPOL_LLC)
        self._current_is_eapol = True
        self._feed_eapol(ts, frame, eapol_off, bssid, sta, direction, freq)

    def _feed_eapol(self, ts, frame, off, bssid, sta, direction, freq):
        self.stats["eapol_frames"] += 1
        eapol_ver, eapol_type = frame[off], frame[off + 1]
        body_len = struct.unpack_from(">H", frame, off + 2)[0]
        ap, sta_s = mac_str(bssid), mac_str(sta)
        if eapol_type == 2:      # EAPOL-Logoff
            self.stats["eapol_logoff"] += 1
            self.logoffs.append({"ts": ts, "ap": ap, "sta": sta_s,
                                 "direction": "AP->STA" if direction == "ap" else "STA->AP"})
            return
        if eapol_type == 1:      # EAPOL-Start
            self.stats["eapol_start"] += 1
            self.starts.append({"ts": ts, "ap": ap, "sta": sta_s})
            return
        if eapol_type != 3:      # EAPOL-Key only below
            self.stats["eapol_other"] += 1
            return
        if body_len < EAPOL_KEY_FIXED_LEN or off + EAPOL_HDR_LEN + body_len > len(frame):
            self.stats["malformed_eapol"] += 1
            return
        self.stats["eapol_key_frames"] += 1
        body = frame[off + EAPOL_HDR_LEN:off + EAPOL_HDR_LEN + body_len]
        descriptor_type = body[0]
        key_info = struct.unpack_from(">H", body, 1)[0]
        key_length = struct.unpack_from(">H", body, 3)[0]
        replay = struct.unpack_from(">Q", body, 5)[0]
        nonce = bytes(body[13:45])
        mic = bytes(body[77:93])
        key_data_len = struct.unpack_from(">H", body, 93)[0]
        if key_data_len > body_len - EAPOL_KEY_FIXED_LEN:
            self.stats["malformed_eapol"] += 1
            return
        key_data = bytes(body[95:95 + key_data_len])
        kind = classify_key_frame(key_info, descriptor_type)
        if kind is None:
            self.stats["unknown_key_frames"] += 1
            return
        encrypted = bool(key_info & K_ENC_KEY_DATA)
        pmkids = [] if encrypted else extract_pmkids(key_data)
        msg = EapolMessage(
            msg=kind, ts=ts, frame_no=self._frame_no, ap=ap, sta=sta_s,
            ap_bytes=bytes(bssid), sta_bytes=bytes(sta), direction=direction,
            eapol_version=eapol_ver, descriptor_type=descriptor_type,
            key_info=key_info, key_length=key_length, replay=replay, nonce=nonce,
            mic=mic, key_data=key_data, pmkids=pmkids, kdv=key_info & K_VERSION_MASK,
            eapol=bytes(frame[off:off + EAPOL_HDR_LEN + body_len]),
            raw_frame=bytes(frame), channel=freq_to_channel(freq), freq=freq,
        )
        if kind == "group":
            self.stats["group_key_frames"] += 1
            self.group_frames.append(msg)
            self.all_messages.append(msg)
            return
        self.stats["msg_counts"][kind] += 1
        self.all_messages.append(msg)
        key = (ap, sta_s)
        sess = self.sessions.get(key)
        if sess is None:
            sess = {"ap": ap, "sta": sta_s, "replay": replay, "messages": [],
                    "first_ts": ts, "last_ts": ts, "replays": []}
            self.sessions[key] = sess
            self.session_order.append(key)
        if replay not in sess.setdefault("replays", []):
            sess["replays"].append(replay)
        if len(sess["messages"]) < 64:
            sess["messages"].append(msg)
        sess["first_ts"] = min(sess["first_ts"], ts)
        sess["last_ts"] = max(sess["last_ts"], ts)

    # -- reporting ---------------------------------------------------------
    def session_report(self, key, with_raw=True):
        sess = self.sessions[key]
        msgs = sess["messages"]
        essid = self.essid_for(sess["ap"], sess["sta"])
        by = {m: [x for x in msgs if x.msg == m] for m in ("M1", "M2", "M3", "M4")}
        anonces_m1 = []
        for m in by["M1"]:
            if any(m.nonce) and m.nonce not in anonces_m1:
                anonces_m1.append(m.nonce)
        anonces_m3 = []
        for m in by["M3"]:
            if any(m.nonce) and m.nonce not in anonces_m3:
                anonces_m3.append(m.nonce)
        snonces_m2 = []
        for m in by["M2"]:
            if any(m.nonce) and m.nonce not in snonces_m2:
                snonces_m2.append(m.nonce)
        pmkids = []
        for m in msgs:
            for p in m.pmkids:
                if p not in pmkids:
                    pmkids.append(p)
        return {
            "ap": sess["ap"],
            "sta": sess["sta"],
            "replay_counter": sess["replay"],
            "first_ts": sess["first_ts"],
            "last_ts": sess["last_ts"],
            "essid": essid.decode("utf-8", errors="replace") if essid is not None else None,
            "essid_hex": essid.hex() if essid is not None else None,
            "messages_seen": [m.msg for m in msgs],
            "counts": {k: len(v) for k, v in by.items()},
            "complete_4way": all(by[m] for m in ("M1", "M2", "M3", "M4")),
            "anonces_m1": [n.hex() for n in anonces_m1],
            "anonces_m3": [n.hex() for n in anonces_m3],
            "snonces_m2": [n.hex() for n in snonces_m2],
            "m4_nonce_zeroed": bool(by["M4"]) and all(not any(m.nonce) for m in by["M4"]),
            "anonce_mismatch": bool(anonces_m1 and anonces_m3 and
                                    not set(anonces_m1) & set(anonces_m3)),
            "pmkids": [p.hex() for p in pmkids],
            "messages": [m.to_dict(with_raw) for m in msgs],
        }

    def build_report(self, with_raw=True):
        sessions = [self.session_report(k, with_raw) for k in self.session_order]
        stats = dict(self.stats)
        logoff_events = [{"ts": e["ts"], "ap": e["ap"], "sta": e["sta"]} for e in self.logoffs]
        return {"stats": stats, "sessions": sessions, "logoff": logoff_events}


def _pcap_stream(stream):
    """Return (generator, stats, meta) for a classic PCAP stream.

    The generator yields (ts, body, linktype, (ts_sec, ts_frac)); meta keeps the
    raw global header and format details for the filtered-PCAP export.
    """
    gh = stream.read(24)
    if len(gh) < 24:
        raise EapolError("truncated or empty pcap global header (need 24 bytes)")
    magic = gh[:4]
    if magic not in PCAP_MAGICS:
        raise EapolError(f"unrecognized pcap magic: {magic.hex()}")
    endian, is_ns = PCAP_MAGICS[magic]
    _, _, _, _, _, network = struct.unpack(endian + "HHIIII", gh[4:24])
    if network not in (DLT_IEEE802_11_RADIO, DLT_IEEE802_11):
        raise EapolError(
            f"unsupported pcap linktype {network} (expected 127 radiotap or 105 raw 802.11)")
    stats = {"truncated_records": 0, "linktype": network, "endian": endian,
             "timestamps": "ns" if is_ns else "us"}
    meta = {"kind": "pcap", "global_header": gh, "endian": endian, "nano": is_ns,
            "linktype": network}
    return _pcap_gen(stream, endian, is_ns, network, stats), stats, meta


def iter_pcap_records(stream):
    """Yield (ts, body, linktype) from a classic PCAP stream."""
    gen, stats, _meta = _pcap_stream(stream)
    return ((ts, body, linktype) for ts, body, linktype, _raw_ts in gen), stats


def _pcap_gen(stream, endian, is_ns, network, stats):
    scale = 1e-9 if is_ns else 1e-6
    digits = 9 if is_ns else 6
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
        yield round(ts_sec + ts_frac * scale, digits), body, network, (ts_sec, ts_frac)


def _looks_like_ndjson(stream):
    try:
        head = stream.peek(4096)
    except (AttributeError, OSError):
        try:
            pos = stream.tell()
            head = stream.read(4096)
            stream.seek(pos)
        except (AttributeError, OSError):
            return False
    return head.lstrip()[:1] == b"{"


def analyze_stream(stream, essid_override=None, pcap_name="-"):
    """Parse a PCAP or NDJSON stream. Returns (analyzer, stats)."""
    az = EapolAnalyzer(essid_override)
    if _looks_like_ndjson(stream):
        az.capture_format = {"kind": "ndjson"}
        for raw_line in stream:
            az.feed_ndjson_line(raw_line)
        az.stats["linktype"] = "ndjson"
        return az, az.stats
    gen, stats, meta = _pcap_stream(stream)
    az.capture_format = meta
    az.stats["linktype"] = stats["linktype"]
    az.stats["endian"] = stats["endian"]
    az.stats["timestamps"] = stats["timestamps"]
    for ts, body, linktype, raw_ts in gen:
        az.feed_capture_frame(ts, body, linktype, raw_ts=raw_ts)
    az.stats["truncated_records"] = stats["truncated_records"]
    return az, az.stats


def analyze_bytes(data, essid_override=None, pcap_name="-"):
    import io
    return analyze_stream(io.BytesIO(data), essid_override, pcap_name)


# -- filtered PCAP export ----------------------------------------------------

def _ts_to_sec_frac(ts, scale):
    try:
        ts = float(ts)
    except (TypeError, ValueError):
        ts = 0.0
    if ts != ts or ts in (float("inf"), float("-inf")) or ts < 0:
        ts = 0.0
    sec = int(ts)
    frac = int(round((ts - sec) * scale))
    if frac >= scale:
        sec += 1
        frac = 0
    return sec, frac


def filtered_pcap_bytes(az):
    """Build a classic PCAP with only the original EAPOL-bearing capture records.

    PCAP input keeps its original global header (magic, endianness, timestamp
    resolution, snaplen, linktype) and exact record timestamps; frame bytes are
    copied verbatim (radiotap/802.11 header included) in capture order. NDJSON
    input emits a little-endian microsecond PCAP whose linktype is 127 when the
    EAPOL frames carry radiotap and 105 when they are raw 802.11 MPDUs; mixed
    NDJSON input is rejected. With no EAPOL frames the output is a header-only
    PCAP (linktype from the input PCAP, or 127 for NDJSON).
    """
    recs = az.eapol_records
    meta = az.capture_format or {}
    if meta.get("kind") == "pcap":
        header = meta["global_header"]
        endian = meta["endian"]
        scale = 1_000_000_000 if meta["nano"] else 1_000_000
        out = bytearray(header)
        for rec in recs:
            raw_ts = rec.get("raw_ts")
            if raw_ts is not None:
                sec, frac = raw_ts
            else:
                sec, frac = _ts_to_sec_frac(rec.get("ts"), scale)
            body = rec["body"]
            out += struct.pack(endian + "IIII", sec, frac, len(body), len(body)) + body
        return bytes(out), meta["linktype"]
    links = sorted({rec["linktype"] for rec in recs})
    if len(links) > 1:
        raise EapolError("cannot export NDJSON input to one PCAP: EAPOL frames mix linktypes " +
                         ", ".join(str(x) for x in links) +
                         " (radiotap 127 and raw 802.11 105); split the input first")
    linktype = links[0] if links else DLT_IEEE802_11_RADIO
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for rec in recs:
        sec, frac = _ts_to_sec_frac(rec.get("ts"), 1_000_000)
        body = rec["body"]
        out += struct.pack("<IIII", sec, frac, len(body), len(body)) + body
    return bytes(out), linktype


# -- hashcat 22000 export ----------------------------------------------------

def pmkid_line(pmkid, ap_bytes, sta_bytes, essid):
    return f"WPA*01*{pmkid.hex()}*{ap_bytes.hex()}*{sta_bytes.hex()}*{essid.hex()}***"


def eapol_line(mic, ap_bytes, sta_bytes, essid, anonce, eapol, mp):
    return (f"WPA*02*{mic.hex()}*{ap_bytes.hex()}*{sta_bytes.hex()}*{essid.hex()}"
            f"*{anonce.hex()}*{eapol.hex()}*{mp:02x}")


def _group_msgs_by_replay(msgs, replay_key="replay"):
    buckets = {}
    order = []
    for m in msgs:
        r = m.replay if replay_key == "replay" else m["replay_counter"]
        if r not in buckets:
            buckets[r] = {"M1": [], "M2": [], "M3": [], "M4": []}
            order.append(r)
        kind = m.msg if replay_key == "replay" else m["msg"]
        if kind in buckets[r]:
            buckets[r][kind].append(m)
    return buckets, order


def extract_hashes(az):
    """Build hashcat 22000 lines from an analyzed capture.

    Returns (lines, warnings, summary). Lines are deduplicated in first-seen
    order. Session pairing follows hcxtools: M1/M3 carry ANonce, M2 carries
    SNonce + MIC and supplies the EAPOL frame for pairs 00 and 02; M4 supplies
    the EAPOL frame for pair 01 only when its nonce is non-zero. Messages are
    matched within the same replay counter (with R/R+1 pairing only when the
    adjacent counter holds no competing M1/M2).
    """
    lines, warnings = [], []
    seen = set()
    summary = {"pmkid_lines": 0, "eapol_lines": 0, "skipped_no_essid": 0,
               "skipped_no_anonce": 0, "skipped_m4_zero_nonce": 0,
               "skipped_m2_invalid": 0}

    def add(line, kind):
        if line in seen:
            return
        seen.add(line)
        lines.append(line)
        summary[kind] += 1

    for key in az.session_order:
        sess = az.sessions[key]
        msgs = sess["messages"]
        ap, sta = sess["ap"], sess["sta"]
        ap_b = parse_mac(ap)
        sta_b = parse_mac(sta)
        essid = az.essid_for(ap, sta)

        pmkids = []
        for m in msgs:
            for p in m.pmkids:
                if p not in pmkids:
                    pmkids.append(p)
        if pmkids and essid is None:
            summary["skipped_no_essid"] += 1
            warnings.append(f"skipping {len(pmkids)} PMKID line(s) for {ap}/{sta}: "
                            "ESSID unknown; pass --essid")
        elif pmkids:
            for p in pmkids:
                add(pmkid_line(p, ap_b, sta_b, essid), "pmkid_lines")

        buckets, replay_order = _group_msgs_by_replay(msgs, replay_key="replay")
        for r in replay_order:
            by = buckets[r]
            anonces_m1, anonces_m3 = [], []
            for m in by["M1"]:
                if any(m.nonce) and m.nonce not in anonces_m1:
                    anonces_m1.append(m.nonce)
            for m in by["M3"]:
                if any(m.nonce) and m.nonce not in anonces_m3:
                    anonces_m3.append(m.nonce)
            if not anonces_m3 and (r + 1) in buckets:
                nxt = buckets[r + 1]
                if not nxt["M1"] and not nxt["M2"]:
                    for m in nxt["M3"]:
                        if any(m.nonce) and m.nonce not in anonces_m3:
                            anonces_m3.append(m.nonce)
            m2_valid = [m for m in by["M2"] if any(m.mic) and any(m.nonce)]
            if by["M2"] and not m2_valid:
                summary["skipped_m2_invalid"] += 1
                warnings.append(f"skipping M2-based EAPOL lines for {ap}/{sta} replay "
                                f"{r}: M2 has a zero MIC or nonce")
            if m2_valid and essid is None:
                summary["skipped_no_essid"] += 1
                warnings.append(f"skipping EAPOL lines for {ap}/{sta} replay {r}: "
                                "ESSID unknown; pass --essid")
            elif m2_valid:
                candidates = anonces_m1 + [n for n in anonces_m3 if n not in anonces_m1]
                if not candidates:
                    summary["skipped_no_anonce"] += 1
                    warnings.append(f"skipping EAPOL lines for {ap}/{sta} replay {r}: "
                                    "no non-zero ANonce in M1/M3")
                for m2 in m2_valid:
                    for anonce in anonces_m1:
                        add(eapol_line(m2.mic, ap_b, sta_b, essid, anonce, m2.eapol, MP_M1M2_E2),
                            "eapol_lines")
                    for anonce in anonces_m3:
                        add(eapol_line(m2.mic, ap_b, sta_b, essid, anonce, m2.eapol, MP_M2M3_E2),
                            "eapol_lines")
            # M1+M4, EAPOL from M4: only usable when the client put SNonce in M4.
            m4_nonzero = [m for m in by["M4"] if any(m.nonce) and any(m.mic)]
            if by["M4"] and not m4_nonzero:
                summary["skipped_m4_zero_nonce"] += 1
            m4_anonces = list(anonces_m1)
            for m in anonces_m3:
                if m not in m4_anonces:
                    m4_anonces.append(m)
            if not m4_anonces and (r - 1) in buckets and not buckets[r - 1]["M4"]:
                for m in buckets[r - 1]["M1"]:
                    if any(m.nonce) and m.nonce not in m4_anonces:
                        m4_anonces.append(m.nonce)
            if m4_nonzero and essid is not None:
                for m4 in m4_nonzero:
                    for anonce in m4_anonces:
                        add(eapol_line(m4.mic, ap_b, sta_b, essid, anonce, m4.eapol, MP_M1M4_E4),
                            "eapol_lines")
            elif m4_nonzero and essid is None:
                summary["skipped_no_essid"] += 1
                warnings.append(f"skipping M1+M4 line(s) for {ap}/{sta} replay {r}: "
                                "ESSID unknown; pass --essid")

    return lines, warnings, summary


# -- PMK / PTK / MIC verification -------------------------------------------

def pmk_from_passphrase(passphrase, essid):
    """PMK = PBKDF2-HMAC-SHA1(passphrase, essid, 4096, 32). 64-hex = raw PMK."""
    if isinstance(essid, str):
        essid = essid.encode("utf-8")
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    if len(passphrase) == 64:
        try:
            s = passphrase.decode("ascii")
        except UnicodeDecodeError:
            s = ""
        if s and all(c in "0123456789abcdefABCDEF" for c in s):
            return bytes.fromhex(s)
    if len(passphrase) < 8 or len(passphrase) > 63:
        raise EapolError("passphrase must be 8..63 bytes (or 64 hex characters for a raw PMK)")
    return hashlib.pbkdf2_hmac("sha1", passphrase, essid, 4096, 32)


def prf_sha1(key, label, data, length):
    """IEEE 802.11i SHA1 PRF (hostap sha1_prf): HMAC-SHA1(K, A || 0x00 || B || i)."""
    if isinstance(label, str):
        label = label.encode("ascii")
    out = b""
    counter = 0
    while len(out) < length:
        if counter > 255:
            raise EapolError("PRF output too long")
        out += hmac.new(key, label + b"\x00" + data + bytes([counter]), hashlib.sha1).digest()
        counter += 1
    return out[:length]


def derive_ptk(pmk, ap_bytes, sta_bytes, anonce, snonce, ptk_len=48):
    """PTK = PRF-X(PMK, "Pairwise key expansion", Min/Max(AA,SA) || Min/Max(ANonce,SNonce))."""
    if len(pmk) != 32 or len(ap_bytes) != 6 or len(sta_bytes) != 6:
        raise EapolError("invalid PMK or MAC length")
    if len(anonce) != 32 or len(snonce) != 32:
        raise EapolError("invalid nonce length")
    addr_lo, addr_hi = sorted((ap_bytes, sta_bytes))
    nonce_lo, nonce_hi = sorted((anonce, snonce))
    data = addr_lo + addr_hi + nonce_lo + nonce_hi
    return prf_sha1(pmk, b"Pairwise key expansion", data, ptk_len)


def ptk_bits_for(kdv, descriptor_type):
    return 512 if (kdv == 1 or descriptor_type == DESC_WPA) else 384


def eapol_mic(kck, eapol, kdv):
    """Return the 16-byte MIC for an EAPOL frame, or None when unsupported."""
    if len(eapol) < 99 or len(kck) < 16:
        return None
    buf = bytearray(eapol)
    buf[EAPOL_MIC_OFFSET:EAPOL_MIC_OFFSET + 16] = b"\x00" * 16
    key = bytes(kck[:16])
    if kdv == 2:
        return hmac.new(key, bytes(buf), hashlib.sha1).digest()[:16]
    if kdv == 1:
        try:
            return hmac.new(key, bytes(buf), hashlib.md5).digest()
        except ValueError:
            return None
    return None


def verify_session(sess_report, essid, passphrase):
    """Verify M2/M3/M4 MICs for one analyzed session. Returns a dict."""
    ap_b = parse_mac(sess_report["ap"])
    sta_b = parse_mac(sess_report["sta"])
    pmk = pmk_from_passphrase(passphrase, essid)
    msgs = sess_report["messages"]
    buckets, replay_order = _group_msgs_by_replay(msgs, replay_key="replay_counter")

    result = {"ap": sess_report["ap"], "sta": sess_report["sta"],
              "replay_counter": sess_report["replay_counter"],
              "m2_mic": "missing", "m3_mic": "missing", "m4_mic": "missing",
              "kdv": None, "ptk_bits": None, "valid": False, "note": None}

    def check(msg_dict, anonce, snonce):
        kdv = msg_dict["key_descriptor_version"]
        desc = msg_dict["key_descriptor_type"]
        bits = ptk_bits_for(kdv, desc)
        ptk = derive_ptk(pmk, ap_b, sta_b, anonce, snonce, bits // 8)
        mic = bytes.fromhex(msg_dict["mic"])
        if not any(mic):
            return "missing", kdv, bits
        if kdv not in (1, 2):
            return "unsupported", kdv, bits
        calc = eapol_mic(ptk[:16], bytes.fromhex(msg_dict["eapol"]), kdv)
        if calc is None:
            return "unsupported", kdv, bits
        return ("valid" if hmac.compare_digest(calc, mic) else "invalid"), kdv, bits

    def _merge(cur, new):
        rank = {"missing": 0, "invalid": 1, "unsupported": 2, "valid": 3}
        return new if rank.get(new, 0) > rank.get(cur, 0) else cur

    def _nonces(items):
        out = []
        for m in items:
            n = bytes.fromhex(m["nonce"])
            if any(n) and n not in out:
                out.append(n)
        return out

    any_valid = False
    kdvs, bitss = [], []

    for r in replay_order:
        by = buckets[r]
        anonces_m1 = _nonces(by["M1"])
        anonces_m3 = _nonces(by["M3"])
        snonces_m2 = _nonces(by["M2"])

        m2_anonces = list(anonces_m1)
        for n in anonces_m3:
            if n not in m2_anonces:
                m2_anonces.append(n)
        if (r + 1) in buckets:
            nxt = buckets[r + 1]
            if not nxt["M1"] and not nxt["M2"]:
                for n in _nonces(nxt["M3"]):
                    if n not in m2_anonces:
                        m2_anonces.append(n)

        if by["M2"] and snonces_m2 and m2_anonces:
            for m2 in by["M2"]:
                sn = bytes.fromhex(m2["nonce"])
                if not any(sn):
                    continue
                for anonce in m2_anonces:
                    st, kdv, bits = check(m2, anonce, sn)
                    result["m2_mic"] = _merge(result["m2_mic"], st)
                    kdvs.append(kdv)
                    bitss.append(bits)
                    any_valid = any_valid or st == "valid"

        m3_snonces = list(snonces_m2)
        if not m3_snonces and (r - 1) in buckets:
            prev = buckets[r - 1]
            if not prev["M3"] and not prev["M4"]:
                m3_snonces = _nonces(prev["M2"])
        if by["M3"] and m3_snonces:
            for m3 in by["M3"]:
                anonce = bytes.fromhex(m3["nonce"])
                if not any(anonce):
                    continue
                for sn in m3_snonces:
                    st, kdv, bits = check(m3, anonce, sn)
                    result["m3_mic"] = _merge(result["m3_mic"], st)
                    kdvs.append(kdv)
                    bitss.append(bits)
                    any_valid = any_valid or st == "valid"

        if by["M4"]:
            m4_anonces = list(anonces_m1)
            for n in anonces_m3:
                if n not in m4_anonces:
                    m4_anonces.append(n)
            m4_snonces = list(snonces_m2)
            if (r - 1) in buckets and not buckets[r - 1]["M4"]:
                prev = buckets[r - 1]
                for n in _nonces(prev["M1"]):
                    if n not in m4_anonces:
                        m4_anonces.append(n)
                if not m4_snonces:
                    m4_snonces = _nonces(prev["M2"])
            for m4 in by["M4"]:
                cands_s = list(m4_snonces)
                n4 = bytes.fromhex(m4["nonce"])
                if not cands_s and any(n4):
                    cands_s = [n4]
                if not cands_s or not m4_anonces:
                    continue
                for anonce in m4_anonces:
                    for sn in cands_s:
                        st, kdv, bits = check(m4, anonce, sn)
                        result["m4_mic"] = _merge(result["m4_mic"], st)
                        kdvs.append(kdv)
                        bitss.append(bits)
                        any_valid = any_valid or st == "valid"

    if kdvs:
        result["kdv"] = kdvs[0]
        result["ptk_bits"] = bitss[0]
        if result["kdv"] not in (1, 2):
            result["note"] = ("key descriptor version %d MIC (%s) is not supported by this "
                              "stdlib-only tool" % (result["kdv"], KDV_NAMES.get(result["kdv"], "?")))
    else:
        result["note"] = "no verifiable M2/M3/M4 message (need M2/M3/M4 with nonces)"
    result["valid"] = any_valid
    return result


def verify_analyzer(az, essid, passphrase):
    sessions = []
    for key in az.session_order:
        sessions.append(verify_session(az.session_report(key, with_raw=True), essid, passphrase))
    return {"essid": essid, "sessions": sessions,
            "valid": any(s["valid"] for s in sessions),
            "sessions_checked": len(sessions)}


# -- passphrase input --------------------------------------------------------

def read_passphrase(args):
    sources = [bool(args.passphrase is not None), bool(args.passphrase_file),
               args.passphrase_fd is not None]
    if sum(sources) != 1:
        raise EapolError("give exactly one of --passphrase, --passphrase-file, --passphrase-fd")
    if args.passphrase is not None:
        return args.passphrase.encode("utf-8")
    if args.passphrase_file:
        try:
            with open_regular_input(args.passphrase_file) as fh:
                data = fh.read(4096)
        except OSError as exc:
            raise EapolError(f"cannot read passphrase file: {exc.strerror or exc}")
    else:
        if args.passphrase_fd < 0:
            raise EapolError("--passphrase-fd must be >= 0")
        chunks, total = [], 0
        while total < 4096:
            try:
                chunk = os.read(args.passphrase_fd, 4096 - total)
            except OSError as exc:
                raise EapolError(f"cannot read passphrase fd: {exc.strerror or exc}")
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
    return data.split(b"\n", 1)[0].split(b"\r", 1)[0]


# -- text output -------------------------------------------------------------

def format_text_summary(report):
    s = report["stats"]
    lines = []
    lines.append(f"PCAP: {report.get('pcap', '-')}  records: {s['records']}  "
                 f"linktype: {s['linktype']}  sessions: {len(report['sessions'])}")
    lines.append("EAPOL-Key messages: " + " ".join(
        f"{k}={v}" for k, v in s["msg_counts"].items()) +
        f" group={s['group_key_frames']}  malformed={s['malformed_eapol']}  "
        f"bad_fcs={s['bad_fcs']}  protected_data={s['protected_data']}")
    lines.append(f"EAPOL-Logoff frames: {s['eapol_logoff']}  EAPOL-Start: {s['eapol_start']}")
    if s.get("ndjson_lines"):
        lines.append(f"NDJSON lines: {s['ndjson_lines']}  bad: {s['ndjson_bad_lines']}")
    for sess in report["sessions"]:
        essid = sess["essid"] if sess["essid"] is not None else "?"
        lines.append(f"  {sess['ap']} <-> {sess['sta']} replay={sess['replay_counter']} "
                     f"msgs={','.join(sess['messages_seen'])} essid='{essid}' "
                     f"pmkids={len(sess['pmkids'])}")
        for m in sess["messages"]:
            lines.append(
                f"    {m['msg']} {m['direction']} ts={m['ts']} kdv={m['key_descriptor_version']} "
                f"key_info=0x{int(m['key_info'], 16):04x} nonce={'0' * 64 if m['nonce_zeroed'] else m['nonce'][:16] + '..'} "
                f"mic={'(zero)' if m['mic_zeroed'] else m['mic'][:16] + '..'} "
                f"kdlen={m['key_data_len']}" +
                (f" pmkid={m['pmkids'][0]}" if m["pmkids"] else ""))
    if s["eapol_logoff"]:
        for ev in report["logoff"][:8]:
            lines.append(f"  logoff ts={ev['ts']} ap={ev['ap']} sta={ev['sta']}")
    return lines


def format_verify_text(result):
    lines = [f"ESSID: '{result['essid']}'  sessions checked: {result['sessions_checked']}  "
             f"valid: {'yes' if result['valid'] else 'no'}"]
    for s in result["sessions"]:
        lines.append(
            f"  {s['ap']} <-> {s['sta']} replay={s['replay_counter']} "
            f"kdv={s['kdv']} ptk={s['ptk_bits']} "
            f"M2={s['m2_mic']} M3={s['m3_mic']} M4={s['m4_mic']} -> "
            f"{'VALID' if s['valid'] else 'not verified'}")
        if s.get("note") and not s["valid"]:
            lines.append(f"    note: {s['note']}")
    return lines


# -- command line ------------------------------------------------------------

def load_analyzer(path, essid=None):
    if path == "-":
        return analyze_stream(sys.stdin.buffer, essid, "<stdin>")
    try:
        with open_regular_input(path) as fh:
            return analyze_stream(fh, essid, path)
    except EapolError:
        raise
    except OSError as exc:
        raise EapolError(f"cannot read input {path}: {exc.strerror or exc}")


def cmd_extract(args):
    fmt = "json" if args.json else args.format
    essid = args.essid.encode("utf-8") if args.essid is not None else None
    az, _ = load_analyzer(args.pcap, essid)
    report = az.build_report(with_raw=(fmt == "json"))
    report["pcap"] = args.pcap
    hashes, warnings, hsum = extract_hashes(az)
    report["hashes"] = hashes
    report["hash_summary"] = hsum
    report["warnings"] = warnings

    pcap_out_info = None
    if args.pcap_out is not None:
        if args.pcap_out in ("", "-"):
            print("error: --pcap-out requires a regular file path (never '-')", file=sys.stderr)
            return 2
        pcap_bytes, linktype = filtered_pcap_bytes(az)
        try:
            with open_regular_output(args.pcap_out, 0o600, binary=True) as out:
                out.write(pcap_bytes)
        except EapolError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        pcap_out_info = {"path": args.pcap_out, "frames": len(az.eapol_records),
                         "linktype": linktype}
    report["pcap_out"] = pcap_out_info

    if fmt == "json":
        payload = json.dumps(report, indent=2) + "\n"
    else:
        payload = "".join(line + "\n" for line in hashes)

    if args.out and args.out != "-":
        try:
            with open_regular_output(args.out, 0o600) as out:
                out.write(payload)
        except EapolError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(payload)

    if not args.quiet:
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        s = report["stats"]
        extra = ""
        if pcap_out_info is not None:
            extra = f" pcap_out={pcap_out_info['frames']}"
        print(f"summary: records={s['records']} sessions={len(report['sessions'])} "
              f"M1={s['msg_counts']['M1']} M2={s['msg_counts']['M2']} "
              f"M3={s['msg_counts']['M3']} M4={s['msg_counts']['M4']} "
              f"pmkid_lines={hsum['pmkid_lines']} eapol_lines={hsum['eapol_lines']} "
              f"logoff={s['eapol_logoff']} skipped_no_essid={hsum['skipped_no_essid']}{extra}",
              file=sys.stderr)
    return 0


def cmd_verify(args):
    if args.essid is None or args.essid == "":
        raise EapolError("--essid is required for verify")
    passphrase = read_passphrase(args)
    essid = args.essid.encode("utf-8")
    # Length check happens before parsing so an empty file fails cleanly.
    pmk_from_passphrase(passphrase, essid)
    az, _ = load_analyzer(args.pcap, essid)
    result = verify_analyzer(az, args.essid, passphrase)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for line in format_verify_text(result):
            print(line)
    return 0 if result["valid"] else 1


def build_parser():
    p = argparse.ArgumentParser(
        description="EAPOL 4-way handshake / PMKID capture, hashcat 22000 export and verify",
        epilog=("hashcat 22000 lines: WPA*01*PMKID*AP*STA*ESSID*** and "
                "WPA*02*MIC*AP*STA*ESSID*ANONCE*EAPOL*MP with MP 00 = M1+M2 (EAPOL from M2), "
                "02 = M2+M3 (EAPOL from M2, ANonce from M3), 01 = M1+M4 (EAPOL from M4, only "
                "when the M4 nonce is non-zero). Lines without a known ESSID are skipped."))
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("extract", help="extract hashcat 22000 lines or a JSON report")
    e.add_argument("pcap", help="PCAP (DLT 127/105), NDJSON, or - for stdin")
    e.add_argument("--out", metavar="FILE", help="write output to FILE (mode 0600, O_NOFOLLOW)")
    e.add_argument("--pcap-out", metavar="FILE",
                   help="also write a filtered classic PCAP with only the original EAPOL-bearing "
                        "frames in capture order (same DLT as input; mode 0600, O_NOFOLLOW; never '-')")
    e.add_argument("--format", choices=("hashcat", "json"), default="hashcat")
    e.add_argument("--essid", help="override ESSID for every session (UTF-8)")
    e.add_argument("--json", action="store_true", help="alias for --format json")
    e.add_argument("--quiet", action="store_true", help="suppress stderr summary/warnings")
    e.set_defaults(func=cmd_extract)

    v = sub.add_parser("verify", help="verify M2/M3/M4 MICs for a passphrase")
    v.add_argument("pcap", help="PCAP (DLT 127/105), NDJSON, or - for stdin")
    v.add_argument("--essid", required=True, help="network ESSID (UTF-8)")
    v.add_argument("--passphrase", help="WPA passphrase (8..63 bytes) or 64-hex PMK")
    v.add_argument("--passphrase-file", metavar="FILE", help="read passphrase from first line")
    v.add_argument("--passphrase-fd", type=int, metavar="N", help="read passphrase from fd N")
    v.add_argument("--json", action="store_true", help="print JSON result")
    v.set_defaults(func=cmd_verify)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except EapolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
