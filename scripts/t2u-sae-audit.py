#!/usr/bin/env python3
"""WPA3/SAE capture analysis: commit/confirm parsing, timing, and downgrade audit.

Stdlib-only offline analyzer for classic PCAP (DLT 127 radiotap and DLT 105 raw
802.11, little/big endian, micro/nanosecond timestamps) and/or NDJSON monitor
frames. Extracts SAE Authentication frames (algorithm 3), parses Commit (seq 1),
Confirm (seq 2) and Anti-Clogging Token Container (seq 3 / ext IE 93) bodies,
measures commit-to-confirm deltas per (AP BSSID, STA MAC) session, and correlates
beacon/association RSN AKMs to spot WPA2/WPA3 transition-mode downgrade risk.
"""

import argparse
from collections import Counter, defaultdict
import csv
import errno
import fcntl
import io
import json
import os
import stat
import struct
import sys

MAX_INCL_LEN = 4 * 1024 * 1024
MAX_SESSIONS = 8192
MAX_DELTAS_PER_SESSION = 4096
MAX_LIST_PER_SESSION = 4096
MAX_PCAP_RECORDS = 5_000_000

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

OUI_WFA_RSN = b"\x00\x0f\xac"
EID_SSID = 0
EID_RSN = 48
EID_EXTENSION = 255
EID_EXT_ANTI_CLOGGING_TOKEN = 93

STATUS_SUCCESS = 0
STATUS_ANTI_CLOGGING_TOKEN_REQ = 76
STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED = 77
STATUS_SAE_HASH_TO_ELEMENT = 126

# Candidate (scalar_len, element_len) pairs per finite cyclic group.
# 19 (P-256): 32/64. 20 (P-384): 48/96 standard (32/96 also accepted).
# 21: 48/128 per group table (66/132 P-521 also accepted).
GROUP_SPECS = {
    19: ((32, 64),),
    20: ((48, 96), (32, 96)),
    21: ((48, 128), (66, 132)),
}
CONFIRM_LENGTHS = (32, 48, 66)


class AuditError(Exception):
    pass


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def open_regular_output(path, mode=0o600):
    if not path or path == "-":
        raise AuditError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AuditError(f"refusing symlink output path: {path}")
        if exc.errno == errno.ENXIO:
            raise AuditError(f"refusing non-regular output path: {path}")
        raise AuditError(f"cannot open output {path}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"refusing non-regular output path: {path}")
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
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
            raise AuditError(f"refusing symlink input path: {path}")
        raise AuditError(f"cannot open input {path}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditError(f"refusing non-regular input path: {path}")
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
    """Return (rt_len, fields_dict) or (None, reason)."""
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
            if g == 31 or not (w & (1 << b)):
                continue
            present.append(g)
    present.sort()
    pos = off
    fields = {"flags": 0, "freq": None, "rssi": None}
    for g in present:
        spec = RADIOTAP_FIELDS.get(g)
        if spec is None or g >= 32:
            # Unknown trailing field: rt_len is authoritative for frame offset.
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
    """Return (mpdu, fields) or (None, reason)."""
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
    """Yield (ts_seconds, mpdu_bytes, info_dict) from DLT 127 or DLT 105 PCAP."""
    if stats is None:
        stats = Counter()
    gh = stream.read(24)
    if len(gh) < 24:
        raise AuditError("truncated PCAP global header (need 24 bytes)")
    magic = gh[:4]
    if magic not in PCAP_MAGICS:
        raise AuditError(f"unrecognized PCAP magic: {magic.hex()}")
    endian, is_ns = PCAP_MAGICS[magic]
    _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHiIII", gh[4:24])
    if linktype not in (105, 127):
        raise AuditError(f"unsupported PCAP linktype {linktype} (expected 127 or 105)")
    scale = 1e-9 if is_ns else 1e-6
    count = 0
    while count < MAX_PCAP_RECORDS:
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
                stats["short_frames"] += 1
                continue
            yield ts, body, {"flags": 0, "freq": None, "rssi": None, "linktype": 105}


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
    """Return (ts, mpdu) from an NDJSON monitor object, or None."""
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


def iter_ndjson_frames(stream, stats=None):
    if stats is None:
        stats = Counter()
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
            res = frame_from_ndjson_obj(obj)
            if res is None:
                stats["ndjson_nonframe"] += 1
                continue
            yield res[0], res[1], {"source": "ndjson", "freq": None, "flags": 0}
    finally:
        text.detach()


def iter_ies(buf):
    """Yield (eid, body) for well-bounded TLV information elements."""
    pos = 0
    n = len(buf)
    while pos + 2 <= n:
        eid, elen = buf[pos], buf[pos + 1]
        pos += 2
        if pos + elen > n:
            return
        yield eid, buf[pos:pos + elen]
        pos += elen


def ies_fully_valid(buf):
    pos = 0
    n = len(buf)
    while pos < n:
        if pos + 2 > n:
            return False
        elen = buf[pos + 1]
        pos += 2
        if pos + elen > n:
            return False
        pos += elen
    return True


def find_token_in_ies(buf):
    """Find Anti-Clogging Token Container IE (255, len, ext_id=93, token) in a TLV IE buffer."""
    for eid, body in iter_ies(buf):
        if eid == EID_EXTENSION and len(body) >= 1 and body[0] == EID_EXT_ANTI_CLOGGING_TOKEN:
            return body[1:]
    return None


def parse_rsn_akms(rsn_body):
    """Return (akm_type_list, capabilities_or_None) from RSN IE body (tag 48)."""
    if len(rsn_body) < 2 or struct.unpack_from("<H", rsn_body, 0)[0] != 1:
        return [], None
    pos = 2 + 4  # version + group cipher
    if pos + 2 > len(rsn_body):
        return [], None
    pw_count = struct.unpack_from("<H", rsn_body, pos)[0]
    pos += 2 + pw_count * 4
    if pos + 2 > len(rsn_body) or pos > len(rsn_body):
        return [], None
    akm_count = struct.unpack_from("<H", rsn_body, pos)[0]
    pos += 2
    akms = []
    for _ in range(min(akm_count, 256)):
        if pos + 4 > len(rsn_body):
            return akms, None
        if rsn_body[pos:pos + 3] == OUI_WFA_RSN:
            akms.append(rsn_body[pos + 3])
        pos += 4
    caps = None
    if pos + 2 <= len(rsn_body):
        caps = struct.unpack_from("<H", rsn_body, pos)[0]
    return akms, caps


def parse_sae_commit_body(body):
    """Parse SAE Commit payload starting at Finite Cyclic Group ID (after status).

    Supports standard wire encoding (implicit-length anti-clogging token before
    scalar, or trailing IEs) plus explicit LE16 token-length-prefixed bodies.
    Returned dict is JSON-serializable.
    """
    res = {
        "kind": "sae_commit",
        "malformed": False,
        "reason": None,
        "group_id": None,
        "group_id_raw": None,
        "h2e_group_bit": False,
        "token_len": 0,
        "token_hex": "",
        "scalar_len": 0,
        "scalar_hex": None,
        "element_len": 0,
        "element_hex": None,
        "status_only": False,
        "container_token_len": 0,
    }
    if len(body) < 2:
        res["malformed"] = True
        res["reason"] = "truncated_group_id"
        return res

    raw_group = struct.unpack_from("<H", body, 0)[0]
    group_id = raw_group & 0x7FFF
    res["group_id"] = group_id
    res["group_id_raw"] = raw_group
    res["h2e_group_bit"] = bool(raw_group & 0x8000)
    h2e = res["h2e_group_bit"]
    rest = body[2:]

    specs = GROUP_SPECS.get(group_id)
    if specs is None:
        # Status-only group rejection still carries the group ID.
        if len(rest) == 0 or ies_fully_valid(rest):
            res["status_only"] = len(rest) == 0
            container_token = find_token_in_ies(rest) if rest else None
            if container_token is not None:
                res["container_token_len"] = len(container_token)
                res["token_hex"] = container_token.hex()
                res["token_len"] = len(container_token)
            return res
        res["malformed"] = True
        res["reason"] = "unsupported_group"
        return res

    def fill(scalar, elem, token=b"", status_only=False):
        res["scalar_hex"] = scalar.hex() if scalar is not None else None
        res["scalar_len"] = len(scalar) if scalar is not None else 0
        res["element_hex"] = elem.hex() if elem is not None else None
        res["element_len"] = len(elem) if elem is not None else 0
        res["token_hex"] = token.hex()
        res["token_len"] = len(token)
        res["status_only"] = status_only

    # 1) Exact scalar + element (no inline token, no IEs).
    for slen, elen in specs:
        need = slen + elen
        if len(rest) == need:
            fill(rest[:slen], rest[slen:need])
            return res

    # 2) Explicit LE16 anti-clogging token length + token + scalar + element.
    for slen, elen in specs:
        need = slen + elen
        if len(rest) >= 2 + need:
            tlen = struct.unpack_from("<H", rest, 0)[0]
            end = 2 + tlen
            if tlen == len(rest) - 2 - need and end + need == len(rest):
                token = rest[2:end]
                fill(rest[end:end + slen], rest[end + slen:end + need], token)
                return res
            if tlen >= 16 and end + need <= len(rest) and (
                end + need == len(rest) or ies_fully_valid(rest[end + need:])
            ):
                if end + need < len(rest):
                    container_token = find_token_in_ies(rest[end + need:])
                    if container_token is not None:
                        res["container_token_len"] = len(container_token)
                token = rest[2:end]
                fill(rest[end:end + slen], rest[end + slen:end + need], token)
                return res

    # 3) Scalar + element followed by valid TLV IEs (Password ID, Rejected
    # Groups, Anti-Clogging Token Container, AKM selector).
    for slen, elen in specs:
        need = slen + elen
        if len(rest) > need and ies_fully_valid(rest[need:]):
            container_token = find_token_in_ies(rest[need:])
            if container_token is not None:
                res["container_token_len"] = len(container_token)
            token = container_token or b""
            fill(rest[:slen], rest[slen:need], token)
            return res

    # 4) Standard implicit-length anti-clogging token before scalar (H&P only).
    for slen, elen in specs:
        need = slen + elen
        tlen = len(rest) - need
        if not h2e and tlen >= 16:
            token = rest[:tlen]
            fill(rest[tlen:tlen + slen], rest[tlen + slen:tlen + slen + elen], token)
            return res

    if len(rest) == 0:
        res["status_only"] = True
        return res
    if len(rest) < min(s + e for s, e in specs):
        res["malformed"] = True
        res["reason"] = "truncated_commit"
    else:
        res["malformed"] = True
        res["reason"] = "invalid_commit_length"
    return res


def parse_sae_confirm_body(body):
    """Parse SAE Confirm payload after the 3 fixed auth fields.

    802.11 defines send-confirm as a 2-byte little-endian counter followed by
    the confirm scalar (32/48/66 bytes for groups 19/20/21), then optional IEs.
    """
    res = {
        "kind": "sae_confirm",
        "malformed": False,
        "reason": None,
        "send_confirm_counter": None,
        "send_confirm_len": 0,
        "send_confirm_hex": None,
    }
    if len(body) < 2:
        res["malformed"] = True
        res["reason"] = "truncated_confirm"
        return res
    res["send_confirm_counter"] = struct.unpack_from("<H", body, 0)[0]
    scalar = body[2:]
    for length in CONFIRM_LENGTHS:
        if length > len(scalar):
            continue
        tail = scalar[length:]
        if not tail or ies_fully_valid(tail):
            res["send_confirm_len"] = length
            res["send_confirm_hex"] = scalar[:length].hex()
            return res
    res["malformed"] = True
    res["reason"] = ("truncated_confirm" if len(scalar) < min(CONFIRM_LENGTHS)
                     else "invalid_confirm_length")
    return res


def parse_auth_frame(frame, ts=0.0):
    """Parse an 802.11 MPDU Authentication frame; return dict or None."""
    if len(frame) < 2 or (frame[0] >> 2) & 3 != 0 or (frame[0] >> 4) & 0xF != 11:
        return None
    da, sa, bssid = frame[4:10], frame[10:16], frame[16:22]
    res = {
        "kind": "auth",
        "sae": False,
        "ts": ts,
        "da": mac_str(da),
        "sa": mac_str(sa),
        "bssid": mac_str(bssid),
        "retry_bit": bool(frame[1] & 0x08),
        "protected": bool(frame[1] & 0x40),
        "malformed": False,
        "reason": None,
    }
    if len(frame) < 30:
        res["malformed"] = True
        res["reason"] = "truncated_auth_fixed"
        return res
    alg, seq, status = struct.unpack_from("<HHH", frame, 24)
    res.update({"alg": alg, "seq": seq, "status": status})
    if alg != 3:
        return res
    res["sae"] = True
    h2e_status = status in (STATUS_SAE_HASH_TO_ELEMENT, STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED)
    body = frame[30:]
    if seq == 1:
        # Non-success Commit replies (e.g. anti-clogging token required, group not
        # supported, H2E required) legitimately omit scalar and element.
        if status != STATUS_SUCCESS and len(body) >= 2:
            gid = struct.unpack_from("<H", body, 0)[0] & 0x7FFF
            need_min = min((s + e for s, e in GROUP_SPECS.get(gid, ((32, 64),))), default=96)
            tail = body[2:]
            if len(tail) < need_min or ies_fully_valid(tail):
                tok = find_token_in_ies(tail) if ies_fully_valid(tail) else None
                if tok is None and len(tail) >= 16 and not tail.startswith(b"\xff"):
                    tok = tail
                tok = tok or b""
                raw_group = struct.unpack_from("<H", body, 0)[0]
                parsed = {
                    "kind": "sae_commit", "malformed": False, "reason": None,
                    "group_id": gid, "group_id_raw": raw_group,
                    "h2e_group_bit": bool(raw_group & 0x8000),
                    "token_len": len(tok), "token_hex": tok.hex(),
                    "scalar_len": 0, "scalar_hex": None, "element_len": 0, "element_hex": None,
                    "status_only": True, "container_token_len": 0,
                }
            else:
                parsed = parse_sae_commit_body(body)
        else:
            parsed = parse_sae_commit_body(body)
        parsed["h2e"] = bool(parsed.get("h2e_group_bit") or h2e_status)
        parsed["status"] = status
        parsed["seq"] = seq
        if status != STATUS_SUCCESS and parsed.get("scalar_hex") is None and not parsed["malformed"]:
            parsed["status_only"] = True
        res.update(parsed)
        return res
    if seq == 2:
        parsed = parse_sae_confirm_body(body)
        parsed["h2e"] = h2e_status
        parsed["status"] = status
        parsed["seq"] = seq
        res.update(parsed)
        return res
    if seq == 3:
        # Anti-Clogging Token Container transaction (802.11 seq 3): token may be
        # carried in ext IE 93, LE16 length prefix, or raw body.
        token = find_token_in_ies(body) if ies_fully_valid(body) else None
        if token is None and len(body) >= 2 and struct.unpack_from("<H", body, 0)[0] == len(body) - 2:
            token = body[2:]
        if token is None:
            token = body
        res.update({
            "kind": "sae_token_container",
            "seq": seq,
            "status": status,
            "h2e": False,
            "token_len": len(token),
            "token_hex": token.hex(),
        })
        return res
    res.update({"kind": "sae_other", "seq": seq, "status": status, "h2e": h2e_status})
    return res


def _timing_stats(values):
    if not values:
        return {"count": 0, "min": None, "avg": None, "max": None}
    return {
        "count": len(values),
        "min": round(min(values), 6),
        "avg": round(sum(values) / len(values), 6),
        "max": round(max(values), 6),
    }


class SaeAuditor:
    def __init__(self):
        self.stats = Counter()
        self.sessions = {}
        self.bss = {}  # bssid -> {ssid, akms, transition_mode, mfpc, mfpr}
        self.global_deltas_ms = []
        self.group_histogram = Counter()
        self.downgrade_findings = []

    def _session(self, bssid, sta, ts):
        key = (bssid, sta)
        s = self.sessions.get(key)
        if s is not None:
            return s
        if len(self.sessions) >= MAX_SESSIONS:
            self.stats["session_cap_dropped"] += 1
            return None
        s = {
            "bssid": bssid,
            "sta": sta,
            "first_ts": ts,
            "last_ts": ts,
            "commit_count": 0,
            "confirm_count": 0,
            "token_container_count": 0,
            "anti_clogging_events": 0,
            "deltas_ms": [],
            "commit_times": [],
            "confirm_times": [],
            "_unpaired_commits": defaultdict(list),  # sender_mac -> [(ts, scalar_hex, group_id)]
            "_seen_commit_keys": set(),
            "groups_offered": Counter(),
            "groups_accepted": set(),
            "status_codes": Counter(),
            "h2e": False,
            "h2e_count": 0,
            "retries": 0,
            "duplicate_commits": 0,
            "retry_bit_commits": 0,
            "malformed_count": 0,
            "malformed_reasons": [],
            "sta_assoc_akms": set(),
            "open_auth_success": False,
        }
        self.sessions[key] = s
        return s

    def feed_frame(self, ts, frame):
        self.stats["frames"] += 1
        try:
            self._feed_frame(ts, frame)
        except (IndexError, struct.error, ValueError):
            # Never crash on a malformed frame.
            self.stats["parse_exceptions"] += 1

    def _feed_frame(self, ts, frame):
        if len(frame) < 2:
            return
        ftype = (frame[0] >> 2) & 3
        if ftype != 0 or len(frame) < 22:
            return
        subtype = (frame[0] >> 4) & 0xF
        da, sa, bssid_b = frame[4:10], frame[10:16], frame[16:22]
        bssid = mac_str(bssid_b)

        if subtype in (8, 5):  # Beacon / Probe Response
            if len(frame) < 36:
                return
            info = self.bss.get(bssid)
            if info is None:
                if len(self.bss) >= MAX_SESSIONS:
                    self.stats["bss_cap_dropped"] += 1
                    return
                info = {"bssid": bssid, "ssid": "", "akms": [], "transition_mode": False,
                        "mfpc": False, "mfpr": False}
                self.bss[bssid] = info
            akms = list(info["akms"])
            mfpc, mfpr = info["mfpc"], info["mfpr"]
            for eid, body in iter_ies(frame[36:]):
                if eid == EID_SSID and body:
                    info["ssid"] = body.decode("utf-8", errors="replace")
                elif eid == EID_RSN:
                    r_akms, caps = parse_rsn_akms(body)
                    if r_akms:
                        akms = r_akms
                    if caps is not None:
                        mfpc = bool(caps & RSN_CAP_MFPC)
                        mfpr = bool(caps & RSN_CAP_MFPR)
            info["akms"] = akms
            info["mfpc"] = mfpc
            info["mfpr"] = mfpr
            info["transition_mode"] = (2 in akms and 8 in akms)
            return

        if subtype == 0 and len(frame) >= 28:  # Association Request
            # STA -> AP: SA is STA, BSSID is AP.
            for eid, body in iter_ies(frame[28:]):
                if eid == EID_RSN:
                    akms, _ = parse_rsn_akms(body)
                    if akms:
                        s = self.sessions.get((bssid, mac_str(sa)))
                        if s is not None:
                            s["sta_assoc_akms"] = set(akms)
            return

        auth = parse_auth_frame(frame, ts)
        if auth is None:
            return
        self.stats["auth_frames"] += 1

        # Attribute session AP/STA: sender is AP when SA == BSSID field.
        sender_is_ap = sa == bssid_b
        ap_mac = bssid_b if sender_is_ap else da
        sta_mac = da if sender_is_ap else sa
        ap_str, sta_str = mac_str(ap_mac), mac_str(sta_mac)
        if (frame[4] & 1) and not sender_is_ap:
            # Broadcast deauth-like DA isn't expected on auth; fallback to addr3.
            ap_str, sta_str = bssid, mac_str(sa if not sender_is_ap else da)

        if not auth.get("sae"):
            if auth.get("alg") == 0 and auth.get("seq") == 2 and auth.get("status") == 0:
                s = self.sessions.get((ap_str, sta_str))
                if s is not None:
                    s["open_auth_success"] = True
            return

        self.stats["sae_frames"] += 1
        s = self._session(ap_str, sta_str, ts)
        if s is None:
            return
        s["last_ts"] = max(s["last_ts"], ts)
        s["first_ts"] = min(s["first_ts"], ts)
        status = auth.get("status")
        if status is not None:
            s["status_codes"][str(status)] += 1
        if auth.get("h2e"):
            s["h2e"] = True
            s["h2e_count"] += 1
        if auth["malformed"]:
            s["malformed_count"] += 1
            reason = auth.get("reason") or "malformed"
            if reason not in s["malformed_reasons"] and len(s["malformed_reasons"]) < 32:
                s["malformed_reasons"].append(reason)
            self.stats["malformed_sae"] += 1

        kind = auth["kind"]
        sender_mac = mac_str(sa)
        if kind == "sae_commit":
            s["commit_count"] += 1
            if len(s["commit_times"]) < MAX_LIST_PER_SESSION:
                s["commit_times"].append(round(ts, 9))
            gid = auth.get("group_id")
            if gid is not None:
                self.group_histogram[str(gid)] += 1
                s["groups_offered"][str(gid)] += 1
            if status == STATUS_SUCCESS and gid is not None and sender_is_ap:
                s["groups_accepted"].add(gid)
            if auth.get("token_len") or auth.get("status") == STATUS_ANTI_CLOGGING_TOKEN_REQ or auth.get("container_token_len"):
                s["anti_clogging_events"] += 1
            if not auth["malformed"] and auth.get("scalar_hex") is not None:
                lst = s["_unpaired_commits"][sender_mac]
                if len(lst) >= MAX_LIST_PER_SESSION:
                    lst.pop(0)
                lst.append((ts, auth["scalar_hex"], gid))
            dup_key = (sender_mac, gid, auth.get("scalar_hex"))
            if auth.get("scalar_hex") is not None and dup_key in s["_seen_commit_keys"]:
                s["duplicate_commits"] += 1
                s["retries"] += 1
            if auth.get("scalar_hex") is not None and len(s["_seen_commit_keys"]) < MAX_LIST_PER_SESSION:
                s["_seen_commit_keys"].add(dup_key)
            if auth.get("retry_bit"):
                s["retry_bit_commits"] += 1
        elif kind == "sae_confirm":
            s["confirm_count"] += 1
            if len(s["confirm_times"]) < MAX_LIST_PER_SESSION:
                s["confirm_times"].append(round(ts, 9))
            # Pair with the most recent earlier commit from the other peer.
            best_ts = None
            best_sender = None
            for other_sender, lst in s["_unpaired_commits"].items():
                if other_sender == sender_mac or not lst:
                    continue
                cand_ts = lst[-1][0]
                if cand_ts <= ts and (best_ts is None or cand_ts > best_ts):
                    best_ts = cand_ts
                    best_sender = other_sender
            if best_ts is not None and best_sender is not None:
                s["_unpaired_commits"][best_sender].pop()
                delta_ms = (ts - best_ts) * 1000.0
                if delta_ms >= -1e-6:
                    delta_ms = max(0.0, round(delta_ms, 6))
                    if len(s["deltas_ms"]) < MAX_DELTAS_PER_SESSION:
                        s["deltas_ms"].append(round(delta_ms, 6))
                    if len(self.global_deltas_ms) < MAX_DELTAS_PER_SESSION * 64:
                        self.global_deltas_ms.append(round(delta_ms, 6))
        elif kind == "sae_token_container":
            s["token_container_count"] += 1
            s["anti_clogging_events"] += 1

    def _session_report(self, s):
        bssid_info = self.bss.get(s["bssid"], {})
        transition = bool(bssid_info.get("transition_mode"))
        akms = s["sta_assoc_akms"]
        reasons = []
        if transition and akms and 2 in akms and 8 not in akms:
            reasons.append("sta_selected_psk_not_sae_on_transition_ap")
        elif transition and akms and 2 in akms:
            reasons.append("psk_advertised_alongside_sae_in_sta_assoc")
        if transition and s["open_auth_success"] and s["commit_count"] > 0:
            reasons.append("open_auth_succeeded_after_sae_on_transition_ap")
        downgrade = bool(reasons)
        g_offered = {k: s["groups_offered"][k] for k in sorted(s["groups_offered"], key=lambda x: int(x))}
        return {
            "bssid": s["bssid"],
            "sta": s["sta"],
            "ssid": bssid_info.get("ssid", ""),
            "first_ts": round(s["first_ts"], 9),
            "last_ts": round(s["last_ts"], 9),
            "commit_count": s["commit_count"],
            "confirm_count": s["confirm_count"],
            "commit_timestamps": s["commit_times"],
            "confirm_timestamps": s["confirm_times"],
            "token_container_count": s["token_container_count"],
            "anti_clogging_events": s["anti_clogging_events"],
            "deltas_ms": s["deltas_ms"],
            "timing_ms": _timing_stats(s["deltas_ms"]),
            "groups_offered": g_offered,
            "groups_accepted": sorted(s["groups_accepted"]),
            "status_codes": dict(sorted(s["status_codes"].items(), key=lambda kv: int(kv[0]))),
            "h2e": s["h2e"],
            "h2e_count": s["h2e_count"],
            "retries": s["retries"],
            "duplicate_commits": s["duplicate_commits"],
            "retry_bit_commits": s["retry_bit_commits"],
            "malformed_count": s["malformed_count"],
            "malformed_reasons": s["malformed_reasons"],
            "ap_transition_mode": transition,
            "ap_akms": bssid_info.get("akms", []),
            "sta_assoc_akms": sorted(akms),
            "downgrade_suspicion": downgrade,
            "downgrade_reasons": reasons,
        }

    def finalize(self):
        sessions = []
        downgrade_findings = []
        for key in sorted(self.sessions):
            rep = self._session_report(self.sessions[key])
            sessions.append(rep)
            if rep["downgrade_suspicion"]:
                downgrade_findings.append({
                    "bssid": rep["bssid"],
                    "sta": rep["sta"],
                    "ssid": rep["ssid"],
                    "reasons": rep["downgrade_reasons"],
                    "message": (
                        f"Transition-mode downgrade suspicion on AP {rep['bssid']} "
                        f"for STA {rep['sta']}: {', '.join(rep['downgrade_reasons'])}"
                    ),
                })
        for bssid, info in sorted(self.bss.items()):
            if info.get("transition_mode") and not (info.get("mfpc") and info.get("mfpr")):
                downgrade_findings.append({
                    "bssid": bssid,
                    "sta": None,
                    "ssid": info.get("ssid", ""),
                    "reasons": ["transition_ap_without_mandatory_pmf"],
                    "message": f"Transition-mode BSS {bssid} advertises PSK+SAE without MFPC+MFPR",
                })

        summary = {
            "records": self.stats.get("records", 0),
            "frames": self.stats["frames"],
            "auth_frames": self.stats["auth_frames"],
            "sae_frames": self.stats["sae_frames"],
            "malformed_sae": self.stats["malformed_sae"],
            "truncated_records": self.stats["truncated_records"],
            "bad_fcs": self.stats["bad_fcs"],
            "session_count": len(sessions),
            "bss_count": len(self.bss),
            "transition_mode_bss_count": sum(1 for b in self.bss.values() if b["transition_mode"]),
            "group_histogram": {k: self.group_histogram[k] for k in sorted(self.group_histogram, key=int)},
            "timing_ms": _timing_stats(self.global_deltas_ms),
            "downgrade_suspicions": sum(1 for s in sessions if s["downgrade_suspicion"]),
            "downgrade_findings": len(downgrade_findings),
        }
        return {
            "summary": summary,
            "sessions": sessions,
            "downgrade_findings": downgrade_findings,
        }


def analyze_files(pcap_path=None, ndjson_path=None):
    auditor = SaeAuditor()
    stats = auditor.stats
    if pcap_path:
        if pcap_path == "-":
            for ts, mpdu, _info in iter_pcap_records(sys.stdin.buffer, stats):
                auditor.feed_frame(ts, mpdu)
        else:
            with open_regular_input(pcap_path, binary=True) as fh:
                for ts, mpdu, _info in iter_pcap_records(fh, stats):
                    auditor.feed_frame(ts, mpdu)
    if ndjson_path:
        if ndjson_path == "-":
            for ts, mpdu, _info in iter_ndjson_frames(sys.stdin.buffer, stats):
                auditor.feed_frame(ts, mpdu)
        else:
            with open_regular_input(ndjson_path, binary=True) as fh:
                for ts, mpdu, _info in iter_ndjson_frames(fh, stats):
                    auditor.feed_frame(ts, mpdu)
    return auditor, auditor.finalize()


CSV_FIELDS = [
    "bssid", "sta", "ssid", "commit_count", "confirm_count", "timing_min_ms",
    "timing_avg_ms", "timing_max_ms", "timing_count", "groups_offered",
    "groups_accepted", "h2e", "retries", "duplicate_commits", "anti_clogging_events",
    "token_container_count", "malformed_count", "malformed_reasons",
    "ap_transition_mode", "downgrade_suspicion", "downgrade_reasons",
]


def _csv_safe(val):
    s = "" if val is None else str(val)
    if s.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + s
    return s


def write_csv(path, sessions):
    with open_regular_output(path, 0o600) as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        w.writeheader()
        for s in sessions:
            w.writerow({
                "bssid": _csv_safe(s["bssid"]),
                "sta": _csv_safe(s["sta"]),
                "ssid": _csv_safe(s["ssid"]),
                "commit_count": s["commit_count"],
                "confirm_count": s["confirm_count"],
                "timing_min_ms": s["timing_ms"]["min"] if s["timing_ms"]["min"] is not None else "",
                "timing_avg_ms": s["timing_ms"]["avg"] if s["timing_ms"]["avg"] is not None else "",
                "timing_max_ms": s["timing_ms"]["max"] if s["timing_ms"]["max"] is not None else "",
                "timing_count": s["timing_ms"]["count"],
                "groups_offered": _csv_safe(" ".join(f"{k}:{v}" for k, v in s["groups_offered"].items())),
                "groups_accepted": _csv_safe(" ".join(str(g) for g in s["groups_accepted"])),
                "h2e": int(s["h2e"]),
                "retries": s["retries"],
                "duplicate_commits": s["duplicate_commits"],
                "anti_clogging_events": s["anti_clogging_events"],
                "token_container_count": s["token_container_count"],
                "malformed_count": s["malformed_count"],
                "malformed_reasons": _csv_safe(" ".join(s["malformed_reasons"])),
                "ap_transition_mode": int(s["ap_transition_mode"]),
                "downgrade_suspicion": int(s["downgrade_suspicion"]),
                "downgrade_reasons": _csv_safe(" ".join(s["downgrade_reasons"])),
            })


def render_human(report, summary_only=False):
    s = report["summary"]
    t = s["timing_ms"]
    lines = [
        "SAE Audit Summary",
        f"  frames={s['frames']} auth={s['auth_frames']} sae={s['sae_frames']} "
        f"malformed_sae={s['malformed_sae']} truncated_records={s['truncated_records']}",
        f"  sessions={s['session_count']} transition_mode_bss={s['transition_mode_bss_count']}",
        "  group histogram: " + (", ".join(f"{k}={v}" for k, v in s["group_histogram"].items()) or "none"),
        (
            f"  commit-to-confirm ms: count={t['count']} min={t['min']} avg={t['avg']} max={t['max']}"
        ),
        f"  downgrade suspicions: sessions={s['downgrade_suspicions']} findings={s['downgrade_findings']}",
    ]
    if not summary_only:
        for sess in report["sessions"]:
            st = sess["timing_ms"]
            lines.append(
                f"  {sess['bssid']} <-> {sess['sta']} commits={sess['commit_count']} "
                f"confirms={sess['confirm_count']} delta_ms=[min={st['min']} avg={st['avg']} max={st['max']} n={st['count']}] "
                f"groups={sess['groups_offered']} accepted={sess['groups_accepted']} h2e={sess['h2e']} "
                f"retries={sess['retries']} transition={sess['ap_transition_mode']} "
                f"malformed={sess['malformed_count']} downgrade={sess['downgrade_suspicion']}"
            )
    if report["downgrade_findings"]:
        lines.append("Downgrade findings:")
        for d in report["downgrade_findings"]:
            lines.append(f"  - {d['message']}")
    return "\n".join(lines) + "\n"


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("file", nargs="?", help="input PCAP (DLT 127 or 105); '-' for stdin")
    p.add_argument("--frames", metavar="NDJSON", help="input NDJSON monitor frames path ('-' for stdin)")
    p.add_argument("--json", action="store_true", help="print full JSON report to stdout")
    p.add_argument("--json-out", metavar="PATH", help="also write JSON report to PATH (0600, O_NOFOLLOW)")
    p.add_argument("--csv", metavar="PATH", help="write per-session CSV to PATH")
    p.add_argument("--summary", action="store_true", help="print only the human summary block")
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if not args.file and not args.frames:
        p.error("an input PCAP FILE or --frames NDJSON is required")
    try:
        _auditor, report = analyze_files(args.file, args.frames)
        if args.csv:
            write_csv(args.csv, report["sessions"])
        if args.json_out:
            with open_regular_output(args.json_out, 0o600) as fh:
                json.dump(report, fh, indent=2)
                fh.write("\n")
        if args.json:
            print(json.dumps(report, indent=2))
            if args.summary:
                sys.stderr.write(render_human(report, summary_only=True))
        else:
            sys.stdout.write(render_human(report, summary_only=args.summary))
        return 0
    except AuditError as exc:
        print(f"t2u-sae-audit: error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"t2u-sae-audit: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
