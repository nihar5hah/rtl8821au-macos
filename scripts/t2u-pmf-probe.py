#!/usr/bin/env python3
"""PMF (802.11w) capability probe and passive enforcement analyzer.

Stdlib-only. Passively parses RSN capabilities (MFPC/MFPR), group management
(BIP) cipher and RSNXE from beacons/probe responses/association frames, parses
SA Query action frames, and counts protected vs unprotected teardown/action
frames. Active mode emits raw unprotected Deauthentication MPDUs (reason 7) for
offline inspection or injection via a user-supplied shell-split --inject-cmd
template ({file} and {channel} placeholders). Active injection only executes
when --active is given without --dry-run; default is dry-run.
"""

import argparse
from collections import Counter, defaultdict
import errno
import fcntl
import json
import os
import shlex
import stat
import struct
import subprocess
import sys

MAX_INCL_LEN = 4 * 1024 * 1024
MAX_BSS = 8192
MAX_EVENTS = 200_000

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

RADIOTAP_FIELDS = {
    0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1), 6: (1, 1),
    7: (2, 2), 8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1),
    14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1), 18: (4, 8), 19: (1, 3),
    20: (4, 8), 21: (2, 12), 22: (8, 12),
}
FLAG_F_FCS = 0x10
FLAG_F_BADFCS = 0x40

RSN_CAP_MFPR = 0x0040
RSN_CAP_MFPC = 0x0080
CAP_PRIVACY = 0x0010
RSNXE_SAE_H2E = 0x20

OUI_WFA_RSN = b"\x00\x0f\xac"
EID_SSID = 0
EID_DS_PARAMS = 3
EID_RSN = 48
EID_RSNXE = 244

CATEGORY_SA_QUERY = 8
SA_QUERY_REQUEST = 0
SA_QUERY_RESPONSE = 1

# Action categories that require protection on PMF-enabled links (robust mgmt).
ROBUST_ACTION_CATEGORIES = {0, 1, 2, 3, 5, 6, 8, 9, 10, 12, 13, 14, 16, 17, 18, 19}

CIPHER_NAMES = {
    1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 6: "BIP-CMAC-128",
    8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256", 11: "BIP-GMAC-128",
    12: "BIP-GMAC-256", 13: "BIP-CMAC-256",
}
BIP_TYPES = {6, 11, 12, 13}
AKM_NAMES = {
    1: "802.1X", 2: "PSK", 4: "FT-PSK", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE",
    18: "OWE", 24: "SAE-EXT-KEY",
}

DEFAULT_INJECT_CMD = "./build/t2u inject ./references/rtw88/firmware/rtw8821a_fw.bin {channel} {file}"


class ProbeError(Exception):
    pass


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def parse_mac(text):
    parts = str(text).strip().split(":")
    if len(parts) != 6:
        raise ValueError(f"invalid MAC address: {text!r}")
    vals = []
    for p in parts:
        if not (1 <= len(p) <= 2):
            raise ValueError(f"invalid MAC address: {text!r}")
        v = int(p, 16)
        vals.append(v)
    return bytes(vals)


def valid_tx_channel(ch):
    return (1 <= ch <= 13) or (36 <= ch <= 48 and ch % 4 == 0) or (149 <= ch <= 165 and ch % 4 == 1)


def open_regular_output(path, mode=0o600, binary=False):
    if not path or path == "-":
        raise ProbeError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ProbeError(f"refusing symlink output path: {path}")
        raise ProbeError(f"cannot open output {path}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProbeError(f"refusing non-regular output path: {path}")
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


def open_regular_input(path, binary=True):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ProbeError(f"refusing symlink input path: {path}")
        raise ProbeError(f"cannot open input {path}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProbeError(f"refusing non-regular input path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        kwargs = {} if binary else {"encoding": "utf-8", "errors": "replace"}
        return os.fdopen(fd, "rb" if binary else "r", **kwargs)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def parse_radiotap(data):
    if len(data) < 8 or data[0] != 0:
        return None, "truncated"
    rt_len = struct.unpack_from("<H", data, 2)[0]
    if rt_len < 8 or rt_len > len(data):
        return None, "truncated"
    words = []
    off = 4
    while True:
        if off + 4 > rt_len or len(words) >= 16:
            return None, "truncated"
        w = struct.unpack_from("<I", data, off)[0]
        words.append(w)
        off += 4
        if not (w & 0x80000000):
            break
    if words[0] & ((1 << 29) | (1 << 30)):
        return None, "namespace"
    present = []
    for w_idx, w in enumerate(words):
        for b in range(32):
            g = w_idx * 32 + b
            if g != 31 and (w & (1 << b)):
                present.append(g)
    present.sort()
    pos = off
    fields = {"flags": 0, "freq": None, "rssi": None}
    for g in present:
        spec = RADIOTAP_FIELDS.get(g)
        if spec is None or g >= 32:
            break
        align, size = spec
        pos = (pos + align - 1) & ~(align - 1)
        if pos + size > rt_len:
            break
        if g == 1:
            fields["flags"] = data[pos]
        elif g == 3:
            fields["freq"] = struct.unpack_from("<H", data, pos)[0]
        elif g == 5:
            fields["rssi"] = struct.unpack_from("<b", data, pos)[0]
        pos += size
    return rt_len, fields


def strip_radiotap(pkt):
    rt_len, fields = parse_radiotap(pkt)
    if rt_len is None:
        return None, fields
    flags = fields["flags"]
    if flags & FLAG_F_BADFCS:
        return None, "bad_fcs"
    frame = pkt[rt_len:]
    if flags & FLAG_F_FCS:
        if len(frame) < 4:
            return None, "truncated_fcs"
        frame = frame[:-4]
    return frame, fields


def iter_pcap_records(stream, stats=None):
    if stats is None:
        stats = Counter()
    gh = stream.read(24)
    if len(gh) < 24:
        raise ProbeError("truncated PCAP global header")
    if gh[:4] not in PCAP_MAGICS:
        raise ProbeError("not a classic PCAP file")
    endian, is_ns = PCAP_MAGICS[gh[:4]]
    _maj, _min, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHiIII", gh[4:24])
    if linktype not in (105, 127):
        raise ProbeError(f"unsupported PCAP linktype {linktype}")
    scale = 1e-9 if is_ns else 1e-6
    count = 0
    while count < 5_000_000:
        hdr = stream.read(16)
        if not hdr:
            break
        if len(hdr) < 16:
            stats["truncated_records"] += 1
            break
        ts_sec, ts_frac, incl_len, _orig = struct.unpack(endian + "IIII", hdr)
        if incl_len > MAX_INCL_LEN:
            stats["oversized_records"] += 1
            break
        body = stream.read(incl_len)
        if len(body) < incl_len:
            stats["truncated_records"] += 1
            break
        count += 1
        stats["records"] += 1
        ts = round(ts_sec + ts_frac * scale, 9)
        if linktype == 127:
            mpdu, fields = strip_radiotap(body)
            if mpdu is None:
                stats[fields] += 1
                continue
            yield ts, mpdu, fields
        else:
            if len(body) < 2:
                continue
            yield ts, body, {"freq": None, "flags": 0}


def _decode_hex_field(obj):
    for key in ("frame_hex", "frame", "mpdu", "data", "raw", "hex"):
        val = obj.get(key)
        if isinstance(val, str):
            s = val.strip().replace(":", "").replace(" ", "").replace("\t", "")
            if s.startswith("0x"):
                s = s[2:]
            if not s or len(s) % 2 or len(s) > MAX_INCL_LEN * 2:
                continue
            try:
                return bytes.fromhex(s)
            except ValueError:
                continue
    return None


def frame_from_ndjson_obj(obj):
    if not isinstance(obj, dict):
        return None
    data = _decode_hex_field(obj)
    if data is None:
        return None
    ts = obj.get("ts", obj.get("timestamp", obj.get("time", 0.0)))
    try:
        ts = float(ts)
    except (TypeError, ValueError):
        ts = 0.0
    linktype = obj.get("linktype", obj.get("dlt"))
    if linktype == 105 or obj.get("radiotap") is False:
        return ts, data
    is_rt = linktype == 127 or obj.get("radiotap") is True
    if not is_rt and data and data[0] == 0 and len(data) >= 8:
        rt_len = struct.unpack_from("<H", data, 2)[0]
        is_rt = 8 <= rt_len <= len(data) and (data[rt_len] & 0x03) == 0
    if is_rt:
        mpdu, _ = strip_radiotap(data)
        return (ts, mpdu) if mpdu is not None else None
    return ts, data


def iter_ndjson_records(stream, stats=None):
    if stats is None:
        stats = Counter()
    import io
    text = io.TextIOWrapper(stream, encoding="utf-8", errors="replace")
    try:
        for line in text:
            line = line.strip()
            if not line:
                continue
            stats["ndjson_lines"] += 1
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                stats["ndjson_errors"] += 1
                continue
            if isinstance(obj, dict) and obj.get("type") == "beacon" and "frame" not in obj and "frame_hex" not in obj:
                # t2u scan NDJSON summary object (no raw frame bytes).
                yield -1.0, obj, {"scan_json": True}
                continue
            res = frame_from_ndjson_obj(obj)
            if res is None:
                stats["ndjson_nonframe"] += 1
                continue
            yield res[0], res[1], {"freq": None, "flags": 0}
    finally:
        text.detach()


def feed_auto_file(auditor, path):
    """Feed a PCAP or NDJSON file (auto-detected by magic) into auditor."""
    if path == "-":
        stream = sys.stdin.buffer
        head = stream.peek(4)[:4] if hasattr(stream, "peek") else stream.read(4)
        if head in PCAP_MAGICS:
            it = iter_pcap_records(stream, auditor.stats)
        else:
            # Recombine buffered head when stream had no peek.
            import io
            data = (head if isinstance(head, bytes) else b"") + stream.read()
            it = iter_ndjson_records(io.BytesIO(data), auditor.stats)
        for ts, frame, info in it:
            if info.get("scan_json"):
                auditor.feed_scan_json(frame)
            else:
                auditor.feed_frame(ts, frame, info.get("freq"))
        return
    with open_regular_input(path, binary=True) as fh:
        head = fh.read(4)
        fh.seek(0)
        if head in PCAP_MAGICS:
            for ts, frame, info in iter_pcap_records(fh, auditor.stats):
                auditor.feed_frame(ts, frame, info.get("freq"))
        else:
            for ts, frame, info in iter_ndjson_records(fh, auditor.stats):
                if info.get("scan_json"):
                    auditor.feed_scan_json(frame)
                else:
                    auditor.feed_frame(ts, frame, info.get("freq"))


def iter_ies(buf):
    pos = 0
    n = len(buf)
    while pos + 2 <= n:
        eid, elen = buf[pos], buf[pos + 1]
        pos += 2
        if pos + elen > n:
            return
        yield eid, buf[pos:pos + elen]
        pos += elen


def parse_rsn_ie(body):
    """Parse RSN IE body (tag 48), tolerating a leading 48,len TLV wrapper."""
    if len(body) >= 2 and body[0] == EID_RSN and len(body) == body[1] + 2:
        body = body[2:]
    res = {
        "valid": False, "truncated": False, "version": None,
        "group_cipher_type": None, "group_cipher": None,
        "pairwise_types": [], "pairwise_ciphers": [],
        "akm_types": [], "akms": [],
        "capabilities": 0, "mfpc": False, "mfpr": False,
        "pmkid_count": None,
        "group_mgmt_cipher_type": None, "group_mgmt_cipher": None, "bip_present": False,
    }
    if len(body) < 2:
        res["truncated"] = True
        return res
    ver = struct.unpack_from("<H", body, 0)[0]
    res["version"] = ver
    if ver != 1:
        return res
    pos = 2
    if pos + 4 > len(body):
        res["truncated"] = True
        return res
    gtype = body[pos + 3]
    res["group_cipher_type"] = gtype
    res["group_cipher"] = CIPHER_NAMES.get(gtype, f"0x{gtype:02x}")
    pos += 4

    if pos + 2 > len(body):
        res["truncated"] = True
        return res
    pw_count = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    for _ in range(min(pw_count, 1024)):
        if pos + 4 > len(body):
            res["truncated"] = True
            return res
        t = body[pos + 3]
        res["pairwise_types"].append(t)
        res["pairwise_ciphers"].append(CIPHER_NAMES.get(t, f"0x{t:02x}"))
        pos += 4

    if pos + 2 > len(body):
        res["truncated"] = True
        return res
    akm_count = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    for _ in range(min(akm_count, 1024)):
        if pos + 4 > len(body):
            res["truncated"] = True
            return res
        if body[pos:pos + 3] == OUI_WFA_RSN:
            t = body[pos + 3]
            res["akm_types"].append(t)
            res["akms"].append(AKM_NAMES.get(t, f"0x{t:02x}"))
        else:
            res["akms"].append(f"{body[pos:pos + 3].hex()}:{body[pos + 3]:02x}")
        pos += 4

    if pos + 2 > len(body):
        res["truncated"] = True
        res["valid"] = True  # RSN without caps is legal (MFPC/MFPR default 0).
        return res
    caps = struct.unpack_from("<H", body, pos)[0]
    res["capabilities"] = caps
    res["mfpc"] = bool(caps & RSN_CAP_MFPC)
    res["mfpr"] = bool(caps & RSN_CAP_MFPR)
    pos += 2

    if pos + 2 <= len(body):
        pmkid_count = struct.unpack_from("<H", body, pos)[0]
        res["pmkid_count"] = pmkid_count
        pos += 2 + pmkid_count * 16
        if pos + 4 <= len(body):
            mtype = body[pos + 3]
            res["group_mgmt_cipher_type"] = mtype
            res["group_mgmt_cipher"] = CIPHER_NAMES.get(mtype, f"0x{mtype:02x}") if body[pos:pos + 3] == OUI_WFA_RSN else f"{body[pos:pos + 3].hex()}:{mtype:02x}"
            res["bip_present"] = (mtype in BIP_TYPES) and (body[pos:pos + 3] == OUI_WFA_RSN)
    res["valid"] = True
    return res


def classify_pmf(rsn_present, mfpc, mfpr):
    if not rsn_present or (not mfpc and not mfpr):
        return "off"
    if mfpr and not mfpc:
        return "inconsistent"
    if mfpr and mfpc:
        return "required"
    return "capable"


def parse_sa_query(frame):
    """Parse Category 8 (SA Query) action frames; return dict or None."""
    if len(frame) < 26 or (frame[0] & 0xFC) != 0xD0:
        return None
    if frame[24] != CATEGORY_SA_QUERY:
        return None
    action = frame[25]
    kind = "request" if action == SA_QUERY_REQUEST else ("response" if action == SA_QUERY_RESPONSE else "other")
    tid = struct.unpack_from("<H", frame, 26)[0] if len(frame) >= 28 else None
    da, sa, bssid = mac_str(frame[4:10]), mac_str(frame[10:16]), mac_str(frame[16:22])
    sender_is_ap = sa == frame[16:22]
    ap = bssid if sender_is_ap else da
    sta = da if sender_is_ap else sa
    return {
        "category": CATEGORY_SA_QUERY,
        "action": action,
        "kind": kind,
        "transaction_id": tid,
        "malformed": (kind in ("request", "response") and tid is None),
        "protected": bool(frame[1] & 0x40),
        "sa": sa, "da": da, "bssid": bssid, "ap": ap, "sta": sta,
    }


def build_deauth_frame(src, dst, bssid, reason=7, seq=0, protected=False):
    """Build a raw 802.11 Deauthentication MPDU (no radiotap, no FCS)."""
    if len(src) != 6 or len(dst) != 6 or len(bssid) != 6:
        raise ValueError("MAC addresses must be 6 bytes")
    fc0 = (12 << 4) | 0x00  # management subtype 12 = 0xC0
    fc1 = 0x40 if protected else 0x00
    hdr = bytes([fc0, fc1]) + b"\x00\x00" + dst + src + bssid + struct.pack("<H", (seq & 0xFFF) << 4)
    return hdr + struct.pack("<H", reason & 0xFFFF)


def build_sa_query_request(src, dst, bssid, transaction_id=0x1001, protected=False, seq=0):
    """Build SA Query Request action MPDU (Category 8, Action 0, 16-bit TID)."""
    fc1 = 0x40 if protected else 0x00
    hdr = bytes([0xD0, fc1]) + b"\x00\x00" + dst + src + bssid + struct.pack("<H", (seq & 0xFFF) << 4)
    return hdr + bytes([CATEGORY_SA_QUERY, SA_QUERY_REQUEST]) + struct.pack("<H", transaction_id & 0xFFFF)


def make_inject_argv(template, file_path, channel):
    try:
        tokens = shlex.split(template)
    except ValueError as exc:
        raise ProbeError(f"cannot parse --inject-cmd: {exc}") from None
    if not tokens:
        raise ProbeError("empty --inject-cmd template")
    has_file = any("{file}" in t for t in tokens)
    has_ch = any("{channel}" in t for t in tokens)
    argv = [t.replace("{file}", str(file_path)).replace("{channel}", str(channel)) for t in tokens]
    if not has_ch:
        argv.append(str(channel))
    if not has_file:
        argv.append(str(file_path))
    return argv


class PmfAuditor:
    def __init__(self, window=1.0):
        self.window = window
        self.bss = {}
        self.stats = Counter()
        self.protected_counts = defaultdict(Counter)
        self.unprotected_counts = defaultdict(Counter)
        self.teardown_events = []  # unprotected deauth/disassoc: (ts, bssid, kind, src, dst)
        self.sa_queries = []  # (ts, parsed dict)
        self.findings_extra = []

    def feed_scan_json(self, obj):
        bssid = str(obj.get("bssid", "")).lower()
        if not bssid:
            return
        pmf = str(obj.get("pmf", "none")).lower()
        mfpc = pmf in ("capable", "required")
        mfpr = pmf == "required"
        sec = str(obj.get("security", ""))
        self._update_bss(
            bssid, ssid=str(obj.get("ssid", "")), channel=obj.get("channel"),
            rsn_present=(sec not in ("", "Open", "WEP")), mfpc=mfpc, mfpr=mfpr,
            source="ndjson-scan", privacy=bool(obj.get("privacy", False)),
        )

    def _update_bss(self, bssid, ssid=None, channel=None, rsn_present=False, mfpc=False, mfpr=False,
                    source="pcap", privacy=False, group_type=None, group_name=None, bip=False,
                    rsnxe_present=False, rsnxe_hex="", sae_h2e=False, caps=0, akms=None,
                    pairwise=None, gtype=None):
        entry = self.bss.get(bssid)
        if entry is None:
            if len(self.bss) >= MAX_BSS:
                return None
            entry = {
                "bssid": bssid, "ssid": ssid or "", "channel": channel,
                "rsn_present": rsn_present, "mfpc": mfpc, "mfpr": mfpr,
                "pmf": classify_pmf(rsn_present, mfpc, mfpr),
                "group_mgmt_cipher_type": group_type, "group_mgmt_cipher": group_name,
                "bip_present": bip, "rsnxe_present": rsnxe_present, "rsnxe_hex": rsnxe_hex,
                "sae_h2e": sae_h2e, "capabilities": caps, "akm_types": akms or [],
                "pairwise_types": pairwise or [], "group_cipher_type": gtype,
                "privacy": privacy, "sources": [], "frames": 0,
                "beacons": 0, "probe_responses": 0, "assoc_frames": 0,
            }
            self.bss[bssid] = entry
        entry["frames"] += 1
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if ssid:
            entry["ssid"] = ssid
        if channel is not None:
            entry["channel"] = channel
        if rsn_present:
            prev_mfpc = entry["mfpc"] if entry["rsn_present"] else mfpc
            if entry["rsn_present"] and prev_mfpc != mfpc:
                entry.setdefault("_mfpc_changed", True)
            entry["rsn_present"] = True
            entry["mfpc"] = mfpc
            entry["mfpr"] = mfpr
            entry["capabilities"] = caps
            entry["akm_types"] = akms or []
            entry["pairwise_types"] = pairwise or []
            if group_type is not None:
                entry["group_mgmt_cipher_type"] = group_type
                entry["group_mgmt_cipher"] = group_name
                entry["bip_present"] = bip
        entry["privacy"] = entry["privacy"] or privacy
        if rsnxe_present:
            entry["rsnxe_present"] = True
            entry["rsnxe_hex"] = rsnxe_hex
            entry["sae_h2e"] = sae_h2e
        entry["pmf"] = classify_pmf(entry["rsn_present"], entry["mfpc"], entry["mfpr"])
        return entry

    def feed_frame(self, ts, frame, freq=None):
        self.stats["frames"] += 1
        try:
            self._feed_frame(ts, frame, freq)
        except (IndexError, struct.error, ValueError):
            self.stats["parse_errors"] += 1

    def _feed_frame(self, ts, frame, freq):
        if len(frame) < 22 or ((frame[0] >> 2) & 3) != 0:
            return
        subtype = (frame[0] >> 4) & 0xF
        da, sa, bssid_b = frame[4:10], frame[10:16], frame[16:22]
        bssid = mac_str(bssid_b)
        protected = bool(frame[1] & 0x40)

        if subtype in (8, 5, 0, 1, 3):  # Beacon, ProbeResp, AssocReq, AssocResp, ReassocResp
            if subtype == 8:
                self.stats["beacons"] += 1
            elif subtype == 5:
                self.stats["probe_responses"] += 1
            if subtype == 8 or subtype == 5:
                if len(frame) < 36:
                    return
                cap_info = struct.unpack_from("<H", frame, 34)[0]
                ie_off = 36
            elif subtype == 0:
                if len(frame) < 28:
                    return
                cap_info = struct.unpack_from("<H", frame, 24)[0]
                ie_off = 28
            else:  # AssocResp / ReassocResp: cap(2)+status(2)+aid(2)
                if len(frame) < 30:
                    return
                cap_info = struct.unpack_from("<H", frame, 24)[0]
                ie_off = 30

            ssid = ""
            channel = None
            rsn = None
            rsnxe_present = False
            rsnxe_hex = ""
            sae_h2e = False
            if freq is not None:
                if freq == 2484:
                    channel = 14
                elif 2407 < freq < 2500:
                    channel = (freq - 2407) // 5
                elif freq >= 5000:
                    channel = (freq - 5000) // 5
            for eid, body in iter_ies(frame[ie_off:]):
                if eid == EID_SSID and body:
                    ssid = body.decode("utf-8", errors="replace")
                elif eid == EID_DS_PARAMS and body:
                    channel = body[0]
                elif eid == EID_RSN:
                    parsed = parse_rsn_ie(body)
                    if parsed["valid"] or parsed["capabilities"]:
                        rsn = parsed
                elif eid == EID_RSNXE:
                    rsnxe_present = True
                    rsnxe_hex = body.hex()
                    sae_h2e = bool(body[0] & RSNXE_SAE_H2E) if body else False

            if subtype == 0:
                # Do not feed client Association Request RSN IEs into AP BSS state.
                self.stats["assoc_requests"] += 1
                if bssid in self.bss:
                    self.bss[bssid]["assoc_frames"] += 1
                return
            rsn_present = rsn is not None
            mfpc = rsn["mfpc"] if rsn else False
            mfpr = rsn["mfpr"] if rsn else False
            source = {8: "beacon", 5: "probe_resp", 1: "assoc_resp", 3: "reassoc_resp"}[subtype]
            entry = self._update_bss(
                bssid, ssid=ssid, channel=channel, rsn_present=rsn_present,
                mfpc=mfpc, mfpr=mfpr, source=source, privacy=bool(cap_info & CAP_PRIVACY),
                group_type=rsn["group_mgmt_cipher_type"] if rsn else None,
                group_name=rsn["group_mgmt_cipher"] if rsn else None,
                bip=rsn["bip_present"] if rsn else False,
                rsnxe_present=rsnxe_present, rsnxe_hex=rsnxe_hex, sae_h2e=sae_h2e,
                caps=rsn["capabilities"] if rsn else 0,
                akms=rsn["akm_types"] if rsn else [],
                pairwise=rsn["pairwise_types"] if rsn else [],
                gtype=rsn["group_cipher_type"] if rsn else None,
            )
            if entry is not None:
                if subtype == 8:
                    entry["beacons"] += 1
                elif subtype == 5:
                    entry["probe_responses"] += 1
                else:
                    entry["assoc_frames"] += 1
            return

        # Teardown and Action frames.
        if subtype in (10, 12):
            kind = "disassoc" if subtype == 10 else "deauth"
            if protected:
                self.protected_counts[bssid][kind] += 1
            else:
                self.unprotected_counts[bssid][kind] += 1
                if len(self.teardown_events) < MAX_EVENTS:
                    self.teardown_events.append((ts, bssid, kind, mac_str(sa), mac_str(da)))
            return

        if subtype == 13:
            cat = frame[24] if len(frame) > 24 else None
            sq = parse_sa_query(frame)
            if sq is not None:
                self.stats["sa_query_frames"] += 1
                sq["ts"] = ts
                if len(self.sa_queries) < MAX_EVENTS:
                    self.sa_queries.append((ts, sq))
                if not protected:
                    self.unprotected_counts[sq["bssid"]]["sa_query"] += 1
                else:
                    self.protected_counts[sq["bssid"]]["sa_query"] += 1
                return
            key = "action_robust" if cat in ROBUST_ACTION_CATEGORIES else "action_nonrobust"
            if protected:
                self.protected_counts[bssid][key] += 1
            else:
                self.unprotected_counts[bssid][key] += 1
            return

    def finalize(self, active_result=None):
        # SA Query correlation after unprotected teardown events.
        sq_by_bss = defaultdict(list)
        for ts, sq in self.sa_queries:
            sq_by_bss[sq["bssid"]].append((ts, sq))
        for b in sq_by_bss.values():
            b.sort(key=lambda x: x[0])

        sq_response_total = sum(1 for _ts, s in self.sa_queries if s["kind"] == "response")
        sq_request_total = sum(1 for _ts, s in self.sa_queries if s["kind"] == "request")

        bss_reports = []
        findings = list(self.findings_extra)
        sa_after_teardown = 0
        resp_after_teardown = 0
        for bssid in sorted(self.bss):
            b = self.bss[bssid]
            pmf = b["pmf"]
            if pmf == "off":
                sev = "medium" if b["rsn_present"] or b["privacy"] else "low"
                findings.append({"bssid": bssid, "code": "pmf_off", "severity": sev,
                                 "message": f"BSS {bssid} has PMF off (MFPC=0, MFPR=0)"})
            elif pmf == "inconsistent":
                findings.append({"bssid": bssid, "code": "mfpr_without_mfpc", "severity": "high",
                                 "message": f"BSS {bssid} advertises inconsistent RSN capabilities (MFPR=1, MFPC=0)"})
            elif pmf == "capable":
                findings.append({"bssid": bssid, "code": "mfpc_without_mfpr", "severity": "medium",
                                 "message": f"BSS {bssid} has MFPC set but MFPR not set (PMF optional, not required)"})
            if b["mfpc"] and not b["bip_present"]:
                findings.append({"bssid": bssid, "code": "pmf_missing_bip", "severity": "low",
                                 "message": f"BSS {bssid} advertises MFPC without a valid BIP group management cipher"})
            if (8 in b["akm_types"] or 9 in b["akm_types"]) and pmf != "required":
                findings.append({"bssid": bssid, "code": "sae_without_pmf_required", "severity": "high",
                                 "message": f"BSS {bssid} advertises SAE without PMF required (WPA3 mandates MFPC=1, MFPR=1)"})
            if b.get("_mfpc_changed"):
                findings.append({"bssid": bssid, "code": "inconsistent_pmf_advertisement", "severity": "medium",
                                 "message": f"BSS {bssid} beacons/assoc frames disagree on MFPC bit"})

            unp = dict(self.unprotected_counts.get(bssid, {}))
            prt = dict(self.protected_counts.get(bssid, {}))
            teardown_n = unp.get("deauth", 0) + unp.get("disassoc", 0)
            if teardown_n:
                findings.append({
                    "bssid": bssid, "code": "unprotected_teardown_observed",
                    "severity": "info" if pmf == "required" else "medium",
                    "message": f"{teardown_n} unprotected deauth/disassoc frames observed for {bssid} (BSS PMF={pmf})",
                })

            # Correlation of unprotected teardown with SA Query within window.
            evs = [e for e in self.teardown_events if e[1] == bssid]
            sq_list = sq_by_bss.get(bssid, [])
            bss_after = 0
            bss_resp_after = 0
            if evs and sq_list:
                from bisect import bisect_left
                sq_times = [x[0] for x in sq_list]
                matched_indices = set()
                matched_resp_indices = set()
                for t0, _b, _k, _src, _dst in evs:
                    lo = t0 - 0.05
                    hi = t0 + self.window
                    for idx in range(bisect_left(sq_times, lo), len(sq_list)):
                        ts2, sq2 = sq_list[idx]
                        if ts2 > hi:
                            break
                        if idx not in matched_indices:
                            matched_indices.add(idx)
                            bss_after += 1
                        if sq2["kind"] == "response" and idx not in matched_resp_indices:
                            matched_resp_indices.add(idx)
                            bss_resp_after += 1
            sa_after_teardown += bss_after
            resp_after_teardown += bss_resp_after
            mfpc_evidence = bool(b["mfpc"] and (bss_resp_after > 0 or bss_after > 0))
            bss_reports.append({
                **{k: v for k, v in b.items() if not k.startswith("_")},
                "unprotected_mgmt_counts": unp,
                "protected_mgmt_counts": prt,
                "sa_query_correlation": {
                    "sa_queries_after_unprotected_teardown": bss_after,
                    "teardowns_followed_by_sa_query_response": bss_resp_after,
                    "mfpc_enforcement_indicated": mfpc_evidence,
                },
            })

        summary = {
            "bss_count": len(self.bss),
            "pmf_state_counts": dict(sorted(Counter(b["pmf"] for b in self.bss.values()).items())),
            "beacons": self.stats["beacons"],
            "probe_responses": self.stats["probe_responses"],
            "sa_query_frames": len(self.sa_queries),
            "sa_query_requests": sq_request_total,
            "sa_query_responses": sq_response_total,
            "unprotected_deauth_total": sum(c.get("deauth", 0) for c in self.unprotected_counts.values()),
            "unprotected_disassoc_total": sum(c.get("disassoc", 0) for c in self.unprotected_counts.values()),
            "protected_deauth_total": sum(c.get("deauth", 0) for c in self.protected_counts.values()),
            "protected_disassoc_total": sum(c.get("disassoc", 0) for c in self.protected_counts.values()),
            "sa_queries_after_unprotected_teardown": sa_after_teardown,
            "risk_finding_count": len(findings),
        }
        report = {
            "summary": summary,
            "risk_findings": findings,
            "bss": bss_reports,
        }
        if active_result is not None:
            report["active"] = active_result
        return report


def run_active(args, p):
    if args.channel is None or not valid_tx_channel(args.channel):
        p.error("--active requires --channel N on a TX-allowed channel (1-13, 36-48, 149-165)")
    if not args.bssid or not args.client:
        p.error("--active requires --bssid MAC and --client MAC")
    try:
        ap = parse_mac(args.bssid)
        client = parse_mac(args.client)
    except (ValueError, TypeError) as exc:
        p.error(str(exc))
        return None
    if (ap[0] & 1) or (client[0] & 1):
        p.error("--bssid and --client must be unicast MAC addresses")

    direction = args.direction
    if args.spoof == "ap":
        direction = "ap-to-sta"
    elif args.spoof == "sta":
        direction = "sta-to-ap"

    if direction == "ap-to-sta":
        src, dst = ap, client
    else:
        src, dst = client, ap

    frame = build_deauth_frame(src, dst, ap, reason=args.reason, seq=args.seq, protected=False)
    emit_dir = args.emit_dir or "pmf-probe-emit"
    try:
        os.makedirs(emit_dir, mode=0o700, exist_ok=True)
        st = os.lstat(emit_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ProbeError(f"emit-dir is not a directory: {emit_dir}")
        os.chmod(emit_dir, 0o700)
        out_path = os.path.join(emit_dir, f"pmf-deauth-{direction}.bin")
        with open_regular_output(out_path, 0o600, binary=True) as fh:
            fh.write(frame)
        # Also emit an SA Query Request probe companion for active association-state checks.
        sq_path = os.path.join(emit_dir, "pmf-sa-query-request.bin")
        sq_frame = build_sa_query_request(src, dst, ap, transaction_id=args.transaction_id, protected=False)
        with open_regular_output(sq_path, 0o600, binary=True) as fh:
            fh.write(sq_frame)
    except OSError as exc:
        raise ProbeError(f"cannot write emit files: {exc}") from None

    template = args.inject_cmd or DEFAULT_INJECT_CMD
    planned_cmds = [
        make_inject_argv(template, out_path, args.channel),
        make_inject_argv(template, sq_path, args.channel),
    ]
    if any(not c for c in planned_cmds):
        raise ProbeError("empty --inject-cmd template")
    execute = bool(args.active and not args.dry_run)
    runs = []
    for argv in planned_cmds:
        if execute:
            try:
                proc = subprocess.run(argv, shell=False, capture_output=True, timeout=args.timeout)
                runs.append({
                    "command": argv, "executed": True, "returncode": proc.returncode,
                    "timed_out": False,
                    "stdout_tail": proc.stdout[-512:].decode("utf-8", errors="replace"),
                    "stderr_tail": proc.stderr[-512:].decode("utf-8", errors="replace"),
                })
            except subprocess.TimeoutExpired as exc:
                runs.append({
                    "command": argv, "executed": True, "returncode": None, "timed_out": True,
                    "stdout_tail": "", "stderr_tail": f"timeout after {exc.timeout}s",
                })
            except OSError as exc:
                runs.append({
                    "command": argv, "executed": True, "returncode": None, "timed_out": False,
                    "stdout_tail": "", "stderr_tail": str(exc),
                })
        else:
            runs.append({"command": argv, "executed": False, "dry_run": True})

    return {
        "dry_run": not execute,
        "executed": execute,
        "direction": direction,
        "reason": args.reason,
        "channel": args.channel,
        "bssid": mac_str(ap),
        "client": mac_str(client),
        "deauth_file": out_path,
        "sa_query_file": sq_path,
        "deauth_len": len(frame),
        "inject_cmd_template": template,
        "runs": runs,
    }


def render_human(report):
    s = report["summary"]
    lines = [
        "PMF Capability Probe",
        f"  BSS={s['bss_count']} PMF states={s['pmf_state_counts']}",
        f"  SA Query: total={s['sa_query_frames']} req={s['sa_query_requests']} resp={s['sa_query_responses']} after_unprot_teardown={s['sa_queries_after_unprotected_teardown']}",
        f"  unprotected deauth={s['unprotected_deauth_total']} disassoc={s['unprotected_disassoc_total']}; "
        f"protected deauth={s['protected_deauth_total']} disassoc={s['protected_disassoc_total']}",
    ]
    for b in report["bss"]:
        lines.append(
            f"  {b['bssid']} ssid={b['ssid']!r} ch={b['channel']} pmf={b['pmf']} "
            f"mfpc={b['mfpc']} mfpr={b['mfpr']} bip={b['group_mgmt_cipher']} rsnxe={b['rsnxe_present']} "
            f"sa_query_evidence={b['sa_query_correlation']['mfpc_enforcement_indicated']}"
        )
    if report["risk_findings"]:
        lines.append("Risk findings:")
        for f in report["risk_findings"]:
            lines.append(f"  [{f['severity']}] {f['code']}: {f['message']}")
    if "active" in report:
        a = report["active"]
        lines.append(f"Active mode: dry_run={a['dry_run']} executed={a['executed']} direction={a['direction']} file={a['deauth_file']}")
        for r in a["runs"]:
            lines.append("  planned: " + shlex.join(r["command"]) if not r["executed"] else f"  ran rc={r.get('returncode')} timeout={r.get('timed_out')}: {shlex.join(r['command'])}")
    return "\n".join(lines) + "\n"


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("input", nargs="?", help="monitor PCAP or NDJSON capture (auto-detected)")
    p.add_argument("--frames", metavar="NDJSON", help="monitor NDJSON frames path (or pass as positional input)")
    p.add_argument("--active", action="store_true", help="emit and (unless --dry-run) inject teardown/SA Query probes")
    p.add_argument("--dry-run", action="store_true", help="never execute injection; print planned commands only")
    p.add_argument("--inject-cmd", metavar="CMD", help="inject command template with {file}/{channel} (shlex split, no shell)")
    p.add_argument("--emit-dir", metavar="DIR", help="directory for raw MPDU files (default ./pmf-probe-emit)")
    p.add_argument("--channel", type=int, help="RF channel for active probe (TX-allowed channels)")
    p.add_argument("--bssid", help="AP BSSID MAC (active mode)")
    p.add_argument("--client", help="client STA MAC (active mode)")
    p.add_argument("--direction", choices=("ap-to-sta", "sta-to-ap"), default="ap-to-sta", help="spoofed deauth direction")
    p.add_argument("--spoof", choices=("ap", "sta"), help="alias for direction: ap -> ap-to-sta, sta -> sta-to-ap")
    p.add_argument("--reason", type=int, default=7, help="deauth reason code (default 7 = Class 3 frame)")
    p.add_argument("--seq", type=int, default=1, help="sequence number for injected frames")
    p.add_argument("--transaction-id", type=int, default=0x1001, help="SA Query transaction ID")
    p.add_argument("--timeout", type=float, default=15.0, help="per-inject subprocess timeout seconds (>0)")
    p.add_argument("--window", type=float, default=1.0, help="seconds after teardown to correlate SA Query (>0)")
    p.add_argument("--json", action="store_true", help="print JSON summary/report to stdout")
    p.add_argument("--json-out", metavar="PATH", help="write JSON report to PATH (0600, O_NOFOLLOW)")
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if not (0 <= args.reason <= 65535) or not (0 <= args.seq <= 4095) or not (0 <= args.transaction_id <= 65535):
        p.error("--reason (0..65535), --seq (0..4095) or --transaction-id (0..65535) out of range")
    if args.timeout <= 0 or args.window <= 0:
        p.error("--timeout and --window must be > 0")
    if not args.active and args.emit_dir:
        p.error("--emit-dir for probe emission requires --active (use --dry-run with --active for safe emission)")

    try:
        active_result = run_active(args, p) if args.active else None
        auditor = PmfAuditor(window=args.window)
        if args.input:
            feed_auto_file(auditor, args.input)
        if args.frames and args.frames != args.input:
            with open_regular_input(args.frames, binary=True) as fh:
                for ts, frame, info in iter_ndjson_records(fh, auditor.stats):
                    if info.get("scan_json"):
                        auditor.feed_scan_json(frame)
                    else:
                        auditor.feed_frame(ts, frame, info.get("freq"))
        report = auditor.finalize(active_result=active_result)
        if args.json_out:
            with open_regular_output(args.json_out, 0o600) as fh:
                json.dump(report, fh, indent=2)
                fh.write("\n")
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            sys.stdout.write(render_human(report))
        if active_result and active_result.get("executed"):
            if any(r.get("timed_out") or r.get("returncode") != 0 for r in active_result.get("runs", ())):
                return 1
        return 0
    except ProbeError as exc:
        print(f"t2u-pmf-probe: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"t2u-pmf-probe: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
