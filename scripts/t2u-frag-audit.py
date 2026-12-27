#!/usr/bin/env python3
"""802.11 fragmentation / aggregation conformance builder and monitor analyzer.

Stdlib-only. Pure builders produce fragmented 802.11 Data/QoS Data MPDUs (More
Fragments FC bit 0x0400 in LE16 Frame Control, 12-bit sequence + 4-bit fragment
number in Sequence Control), A-MPDU aggregates (4-byte IEEE 802.11-2020 §9.7.3.2
delimiters: 12-bit LE length in bits 4..15, CRC-8 poly 0x07 reflected 0xE0 / init
0xFF / final XOR 0xFF, signature 0x4E, and 4-byte alignment padding) and A-MSDU
subframe payloads (14-byte DA/SA/Length header + 4-byte subframe alignment
padding except the last subframe).

Analyzer ingests classic PCAP (DLT 127 radiotap or DLT 105 raw 802.11) and tracks
reassembly per (transmitter, sequence number) to flag sequence gaps, overlapping
or conflicting duplicates, mixed protected+unprotected fragments, MF=0/last
fragment mismatches, and A-MSDU anomalies (A-MSDU inside non-QoS frames, malformed
A-MSDU subframes, plaintext A-MSDU mixing).
"""

import argparse
from collections import Counter
import errno
import fcntl
import hashlib
import io
import json
import os
import stat
import struct
import sys

MAX_INCL_LEN = 4 * 1024 * 1024
MAX_FRAME_SIZE = 4056
MAX_ACTIVE_REASSEMBLY = 8192
MAX_PROTECTED_TAS = 8192
MAX_REASSEMBLED_BYTES = 1024 * 1024
MAX_ANOMALIES = 50_000
REASSEMBLY_TIMEOUT = 2.0

FC_MORE_FRAG = 0x0400
FC_RETRY = 0x0800
FC_PROTECTED = 0x4000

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

SNAP_LLC = b"\xaa\xaa\x03"


class FragError(Exception):
    pass


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def parse_mac(val):
    if isinstance(val, (bytes, bytearray)):
        if len(val) != 6:
            raise ValueError("MAC must be 6 bytes")
        return bytes(val)
    parts = str(val).strip().split(":")
    if len(parts) != 6:
        raise ValueError(f"invalid MAC: {val!r}")
    out = bytearray()
    for p in parts:
        if not 1 <= len(p) <= 2:
            raise ValueError(f"invalid MAC: {val!r}")
        v = int(p, 16)
        out.append(v)
    return bytes(out)


def open_regular_output(path, mode=0o600, binary=False):
    if not path or path == "-":
        raise FragError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FragError(f"refusing symlink output path: {path}")
        raise FragError(f"cannot open output {path}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FragError(f"refusing non-regular output path: {path}")
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8"}))
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def open_regular_input(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FragError(f"refusing symlink input path: {path}")
        raise FragError(f"cannot open input {path}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FragError(f"refusing non-regular input path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def write_regular_bytes(path, data, mode=0o600):
    with open_regular_output(path, mode=mode, binary=True) as fh:
        fh.write(data)


# ---------------------------------------------------------------------------
# Pure builders
# ---------------------------------------------------------------------------

def build_fragment_mpdu(payload, seq_num, frag_num, more_fragments,
                        addr1, addr2, addr3, qos=False, protected=False,
                        retry=False, to_ds=False, from_ds=False,
                        duration=0, amsdu=False, subtype=None):
    """Build one raw 802.11 Data or QoS Data MPDU fragment (no radiotap/FCS).

    Frame Control LE16 More Fragments = 0x0400; Sequence Control LE16 =
    ((seq_num & 0xFFF) << 4) | (frag_num & 0xF).
    """
    a1, a2, a3 = parse_mac(addr1), parse_mac(addr2), parse_mac(addr3)
    if subtype is None:
        subtype = 8 if qos else 0
    fc = 0x0008 | ((subtype & 0xF) << 4)
    if to_ds:
        fc |= 0x0001
    if from_ds:
        fc |= 0x0002
    if more_fragments:
        fc |= FC_MORE_FRAG
    if retry:
        fc |= FC_RETRY
    if protected:
        fc |= FC_PROTECTED
    seq_ctrl = ((seq_num & 0xFFF) << 4) | (frag_num & 0xF)
    hdr = struct.pack("<HH", fc, duration & 0x7FFF) + a1 + a2 + a3 + struct.pack("<H", seq_ctrl)
    if (subtype & 8) or qos:
        qos_ctrl = 0x80 if amsdu else 0x00  # A-MSDU Present is bit 7 of QoS Control byte 0
        hdr += bytes([qos_ctrl, 0x00])
    return hdr + bytes(payload)


def fragment_frame(payload, seq_num, frag_num, more_fragments, addr1, addr2, addr3, **kw):
    """Alias for build_fragment_mpdu."""
    return build_fragment_mpdu(payload, seq_num, frag_num, more_fragments, addr1, addr2, addr3, **kw)


def build_fragments(msdu, seq_num=0, addr1=b"\x02\x00\x00\x00\x00\x01",
                    addr2=b"\x02\x00\x00\x00\x00\x02", addr3=b"\x02\x00\x00\x00\x00\x03",
                    frag_size=512, qos=False, protected=False, to_ds=False,
                    from_ds=False, amsdu=False):
    """Split an MSDU payload into even-sized non-final fragments (except last)."""
    if frag_size < 2:
        raise ValueError("frag_size must be >= 2")
    chunk = (frag_size // 2) * 2  # always even
    data = bytes(msdu)
    n = len(data)
    out = []
    start = 0
    frag_idx = 0
    if n == 0:
        return [build_fragment_mpdu(b"", seq_num, 0, False, addr1, addr2, addr3,
                                    qos=qos, protected=protected, to_ds=to_ds,
                                    from_ds=from_ds, amsdu=amsdu)]
    while start < n:
        end = min(n, start + chunk)
        mf = end < n
        out.append(build_fragment_mpdu(
            data[start:end], seq_num, frag_idx, mf, addr1, addr2, addr3,
            qos=qos, protected=protected, to_ds=to_ds, from_ds=from_ds, amsdu=amsdu,
        ))
        start = end
        frag_idx += 1
    return out


AMPDU_SIGNATURE = 0x4E


def ampdu_crc8(data):
    """IEEE 802.11-2020 A-MPDU delimiter CRC-8: poly x^8 + x^2 + x + 1
    (reflected 0xE0), init 0xFF, LSB-first, final XOR 0xFF over bytes 0..1."""
    crc = 0xFF
    for b in data:
        crc ^= b & 0xFF
        for _ in range(8):
            if crc & 1:
                crc = ((crc >> 1) ^ 0xE0) & 0xFF
            else:
                crc = (crc >> 1) & 0xFF
    return crc ^ 0xFF


def build_ampdu_delimiter(length):
    """Build 4-byte IEEE 802.11-2020 §9.7.3.2 A-MPDU delimiter:
    bits 0..3 EOF/reserved, bits 4..15 12-bit LE length, CRC-8(1), signature 0x4E(1)."""
    if length < 0 or length > 0xFFF:
        raise ValueError("A-MPDU delimiter length out of 12-bit range")
    first2 = struct.pack("<H", (length & 0xFFF) << 4)
    return first2 + bytes([ampdu_crc8(first2), AMPDU_SIGNATURE])


def build_ampdu(mpdu_list):
    """Aggregate MPDUs with 4-byte delimiters and 0..3 zero pad bytes per MPDU
    so every subsequent delimiter is 4-byte aligned."""
    out = bytearray()
    for mpdu in mpdu_list:
        m = bytes(mpdu)
        if len(m) > 0xFFF:
            raise ValueError("MPDU exceeds A-MPDU delimiter 12-bit length")
        out += build_ampdu_delimiter(len(m))
        out += m
        pad = (-len(m)) % 4
        out += b"\x00" * pad
    return bytes(out)


def parse_ampdu(buf):
    """Parse an A-MPDU buffer built by build_ampdu. Returns (mpdus, errors)."""
    mpdus = []
    errors = []
    pos = 0
    n = len(buf)
    while pos < n:
        if pos + 4 > n:
            errors.append("trailing_bytes_after_last_delimiter")
            break
        b0, b1, crc, sig = buf[pos:pos + 4]
        if sig != AMPDU_SIGNATURE:
            errors.append(f"bad_delimiter_signature_at_{pos}")
        calc = ampdu_crc8(buf[pos:pos + 2])
        if crc != calc:
            errors.append(f"bad_delimiter_crc_at_{pos}")
        length = struct.unpack_from("<H", buf, pos)[0] >> 4
        pos += 4
        if pos + length > n:
            errors.append("truncated_ampdu_mpdu")
            break
        mpdus.append(buf[pos:pos + length])
        pos += length + ((-length) % 4)
    return mpdus, errors


def build_amsdu(subframes):
    """Build A-MSDU payload bytes from [(da, sa, payload), ...].

    Each subframe has a 14-byte header (DA 6, SA 6, Length BE16) and is padded
    with 0..3 zero bytes to a 4-byte boundary, except the final subframe.
    """
    subs = list(subframes)
    out = bytearray()
    for i, item in enumerate(subs):
        da, sa, payload = item
        da_b, sa_b = parse_mac(da), parse_mac(sa)
        p = bytes(payload)
        if len(p) > 0xFFFF:
            raise ValueError("A-MSDU subframe payload exceeds 65535 bytes")
        out += da_b + sa_b + struct.pack(">H", len(p)) + p
        if i != len(subs) - 1:
            pad = (-(14 + len(p))) % 4
            out += b"\x00" * pad
    return bytes(out)


def build_amsdu_mpdu(subframes, addr1, addr2, addr3, seq_num=0, protected=False):
    """Wrap an A-MSDU payload inside an 802.11 QoS Data MPDU (A-MSDU Present bit)."""
    payload = build_amsdu(subframes)
    return build_fragment_mpdu(payload, seq_num, 0, False, addr1, addr2, addr3,
                               qos=True, protected=protected, amsdu=True)


def parse_amsdu_subframes(buf):
    """Return (list_of_(da, sa, payload), errors_list)."""
    subs = []
    errors = []
    pos = 0
    n = len(buf)
    while pos < n:
        rem = n - pos
        if rem < 14:
            if all(b == 0 for b in buf[pos:]):
                break
            errors.append("truncated_amsdu_subframe_header")
            break
        length = struct.unpack_from(">H", buf, pos + 12)[0]
        end = pos + 14 + length
        if end > n:
            errors.append("truncated_amsdu_subframe_payload")
            break
        subs.append((buf[pos:pos + 6], buf[pos + 6:pos + 12], buf[pos + 14:end]))
        if end == n:
            pos = end
            break
        pad = (-(14 + length)) % 4
        if n - end <= 3 and all(b == 0 for b in buf[end:]):
            pos = n
        elif end + pad <= n and buf[end:end + pad] == b"\x00" * pad:
            pos = end + pad
        else:
            pos = end
    return subs, errors


# ---------------------------------------------------------------------------
# PCAP / NDJSON input helpers
# ---------------------------------------------------------------------------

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


def iter_pcap_frames(stream, stats):
    gh = stream.read(24)
    if len(gh) < 24:
        raise FragError("truncated PCAP global header")
    if gh[:4] not in PCAP_MAGICS:
        raise FragError("unrecognized PCAP magic")
    endian, is_ns = PCAP_MAGICS[gh[:4]]
    _maj, _min, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHiIII", gh[4:24])
    if linktype not in (105, 127):
        raise FragError(f"unsupported PCAP linktype {linktype} (expected 127 or 105)")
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
            yield ts, mpdu
        else:
            yield ts, body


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


def iter_ndjson_frames(stream, stats):
    text = io.TextIOWrapper(stream, encoding="utf-8", errors="replace")
    try:
        for line in text:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                stats["ndjson_errors"] += 1
                continue
            if not isinstance(obj, dict):
                continue
            data = _decode_hex_field(obj)
            if data is None:
                continue
            ts = obj.get("ts", obj.get("timestamp", obj.get("time", 0.0)))
            try:
                ts = float(ts)
            except (TypeError, ValueError):
                ts = 0.0
            linktype = obj.get("linktype", obj.get("dlt"))
            is_rt = linktype == 127 or obj.get("radiotap") is True
            if not is_rt and linktype != 105 and data and data[0] == 0 and len(data) >= 8:
                rt_len = struct.unpack_from("<H", data, 2)[0]
                is_rt = 8 <= rt_len <= len(data)
            if is_rt:
                mpdu, _ = strip_radiotap(data)
                if mpdu is not None:
                    yield ts, mpdu
            else:
                yield ts, data
    finally:
        text.detach()


# ---------------------------------------------------------------------------
# Reassembly & anomaly analyzer
# ---------------------------------------------------------------------------

class FragAuditor:
    def __init__(self):
        self.stats = Counter()
        self.active = {}  # (ta_mac_str, seq) -> state dict
        self.anomalies = []
        self.anomaly_counts = Counter()
        self.protected_tas = set()

    def _anomaly(self, code, severity, ts, ta, seq, frag=None, detail=""):
        self.anomaly_counts[code] += 1
        if len(self.anomalies) < MAX_ANOMALIES:
            self.anomalies.append({
                "code": code,
                "type": code,
                "severity": severity,
                "ts": round(ts, 9) if ts is not None else None,
                "transmitter": ta,
                "sequence": seq,
                "fragment": frag,
                "detail": detail,
            })

    def _expire(self, now_ts):
        stale = [k for k, st in self.active.items() if now_ts - st["last_ts"] > REASSEMBLY_TIMEOUT]
        for k in stale:
            self.stats["expired_reassemblies"] += 1
            del self.active[k]

    def feed_frame(self, ts, frame):
        self.stats["frames"] += 1
        try:
            self._feed_frame(ts, frame)
        except (IndexError, struct.error, ValueError):
            self.stats["parse_errors"] += 1

    def _feed_frame(self, ts, frame):
        if len(frame) < 24 or ((frame[0] >> 2) & 3) != 2:
            return
        self.stats["data_frames"] += 1
        fc = struct.unpack_from("<H", frame, 0)[0]
        subtype = (frame[0] >> 4) & 0xF
        ds = frame[1] & 3
        protected = bool(fc & FC_PROTECTED)
        mf = bool(fc & FC_MORE_FRAG)
        retry = bool(fc & FC_RETRY)
        seq_ctrl = struct.unpack_from("<H", frame, 22)[0]
        seq = (seq_ctrl >> 4) & 0xFFF
        frag_num = seq_ctrl & 0xF
        ta = mac_str(frame[10:16])
        da = mac_str(frame[4:10])

        qos = bool(subtype & 8)
        hdr_len = 30 if ds == 3 else 24
        qos_off = hdr_len
        if qos:
            hdr_len += 2
            if fc & 0x8000:  # Order / HTC present on QoS Data
                hdr_len += 4
        if len(frame) < hdr_len:
            self._anomaly("truncated_data_header", "medium", ts, ta, seq, frag_num,
                          f"len={len(frame)} < header={hdr_len}")
            return

        if protected:
            if len(self.protected_tas) < MAX_PROTECTED_TAS:
                self.protected_tas.add(ta)
            # Encrypted payload cannot be inspected for inner A-MSDU structure;
            # fragment-level flags (MF, seq, protected) are still checked below.
        else:
            payload = frame[hdr_len:]
            amsdu_present = qos and bool(frame[qos_off] & 0x80)
            if amsdu_present:
                self.stats["amsdu_frames"] += 1
                subs, errs = parse_amsdu_subframes(payload)
                if errs:
                    self._anomaly("amsdu_malformed", "medium", ts, ta, seq, frag_num,
                                  "; ".join(errs))
                if ta in self.protected_tas:
                    self._anomaly("plaintext_amsdu_on_protected_link", "medium", ts, ta, seq,
                                  frag_num, f"unprotected A-MSDU with {len(subs)} subframes after protected traffic")
                else:
                    self._anomaly("plaintext_amsdu", "info", ts, ta, seq, frag_num,
                                  f"unprotected A-MSDU with {len(subs)} subframes")
            elif not qos and len(payload) >= 22 and payload[14:17] == SNAP_LLC:
                inner_len = struct.unpack_from(">H", payload, 12)[0]
                if inner_len >= 8 and 14 + inner_len <= len(payload):
                    self.stats["amsdu_in_non_qos"] += 1
                    self._anomaly("amsdu_in_non_qos", "high", ts, ta, seq, frag_num,
                                  "non-QoS data frame carries A-MSDU subframe header + inner LLC SNAP")

        if not mf and frag_num == 0:
            return  # ordinary unfragmented MPDU

        self.stats["fragmented_frames"] += 1
        self._expire(ts)
        key = (ta, seq)
        st = self.active.get(key)
        expected = None
        if st is None:
            if len(self.active) >= MAX_ACTIVE_REASSEMBLY:
                oldest_key = next(iter(self.active))
                self.stats["evicted_reassemblies"] += 1
                del self.active[oldest_key]
            st = {
                "frags": {},  # frag_num -> (payload, mf, protected)
                "protected_modes": set(),
                "last_ts": ts,
                "first_ts": ts,
                "seen_mf0": False,
            }
            self.active[key] = st
            if frag_num != 0:
                self._anomaly("orphan_fragment", "high", ts, ta, seq, frag_num,
                              "fragment >0 arrived with no prior fragment 0 for (transmitter, sequence)")
        else:
            st["last_ts"] = ts
            expected = max(st["frags"].keys()) + 1 if st["frags"] else 0

        st["protected_modes"].add(protected)
        if len(st["protected_modes"]) > 1 and not st.get("mixed_reported"):
            self._anomaly("mixed_protected_unprotected_fragments", "high", ts, ta, seq,
                          frag_num, "reassembly mixes Protected-bit=1 and Protected-bit=0 fragments")
            st["mixed_reported"] = True

        if st["seen_mf0"]:
            self._anomaly("fragment_after_last", "high", ts, ta, seq, frag_num,
                          "fragment arrived after a More-Fragments=0 fragment in the same sequence")

        if frag_num in st["frags"]:
            old_payload, old_mf, old_prot = st["frags"][frag_num]
            if old_payload == bytes(frame[hdr_len:]) and old_mf == mf and old_prot == protected:
                self.stats["duplicate_fragments"] += 1
                self._anomaly("duplicate_fragment", "info" if retry else "medium", ts, ta, seq,
                              frag_num, f"identical fragment {frag_num} repeated (retry={retry})")
            else:
                self.stats["overlapping_fragments"] += 1
                self._anomaly("overlapping_fragment", "high", ts, ta, seq, frag_num,
                              f"conflicting/overlapping retransmission of fragment {frag_num}")
        else:
            if expected is not None and frag_num > expected:
                self.stats["sequence_gaps"] += 1
                self._anomaly("fragment_sequence_gap", "high", ts, ta, seq, frag_num,
                              f"fragment sequence gap: expected fragment {expected}, got {frag_num}")
            if not mf:
                # MF=0 terminal fragment must match expected next fragment index and must
                # not be fragment 0 when earlier MF=1 fragments are already buffered.
                if frag_num != expected or (frag_num == 0 and st["frags"]):
                    self.stats["last_fragment_mismatch"] += 1
                    self._anomaly("last_fragment_mismatch", "high", ts, ta, seq, frag_num,
                                  f"MF=0 fragment number {frag_num} mismatches expected {expected}")
            st["frags"][frag_num] = (bytes(frame[hdr_len:]), mf, protected)
            if not mf:
                st["seen_mf0"] = True

        # Reassembly completeness check.
        mf0_nums = sorted(fn for fn, rec in st["frags"].items() if not rec[1])
        if mf0_nums:
            last_fn = mf0_nums[0]
            if len(mf0_nums) > 1:
                self._anomaly("multiple_last_fragments", "medium", ts, ta, seq, frag_num,
                              f"multiple MF=0 fragments {mf0_nums} for same sequence")
            if (all(n in st["frags"] for n in range(0, last_fn + 1))
                    and max(st["frags"].keys()) == last_fn):
                total_len = sum(len(st["frags"][n][0]) for n in range(last_fn + 1))
                if total_len > MAX_REASSEMBLED_BYTES:
                    self._anomaly("oversized_reassembly", "medium", ts, ta, seq, frag_num,
                                  f"reassembled MSDU {total_len}B exceeds cap")
                else:
                    self.stats["reassembled_msdu"] += 1
                del self.active[key]

    def finalize(self):
        incomplete = len(self.active)
        summary = {
            "frames": self.stats["frames"],
            "records": self.stats["records"],
            "truncated_records": self.stats["truncated_records"],
            "data_frames": self.stats["data_frames"],
            "fragmented_frames": self.stats["fragmented_frames"],
            "reassembled_msdu": self.stats["reassembled_msdu"],
            "incomplete_reassemblies": incomplete,
            "expired_reassemblies": self.stats["expired_reassemblies"],
            "duplicate_fragments": self.stats["duplicate_fragments"],
            "overlapping_fragments": self.stats["overlapping_fragments"],
            "sequence_gaps": self.stats["sequence_gaps"],
            "amsdu_frames": self.stats["amsdu_frames"],
            "amsdu_in_non_qos": self.stats["amsdu_in_non_qos"],
            "anomaly_count": sum(self.anomaly_counts.values()),
            "anomaly_counts": dict(sorted(self.anomaly_counts.items())),
        }
        return {"summary": summary, "anomalies": self.anomalies}


def analyze_path(path, frames_path=None):
    auditor = FragAuditor()
    if path:
        if path == "-":
            for ts, mpdu in iter_pcap_frames(sys.stdin.buffer, auditor.stats):
                auditor.feed_frame(ts, mpdu)
        else:
            with open_regular_input(path) as fh:
                for ts, mpdu in iter_pcap_frames(fh, auditor.stats):
                    auditor.feed_frame(ts, mpdu)
    if frames_path:
        if frames_path == "-":
            for ts, mpdu in iter_ndjson_frames(sys.stdin.buffer, auditor.stats):
                auditor.feed_frame(ts, mpdu)
        else:
            with open_regular_input(frames_path) as fh:
                for ts, mpdu in iter_ndjson_frames(fh, auditor.stats):
                    auditor.feed_frame(ts, mpdu)
    return auditor.finalize()


def _deterministic_payload(size, label):
    seed = label.encode("utf-8", errors="replace")
    out = bytearray()
    ctr = 0
    while len(out) < size:
        out += hashlib.sha256(seed + struct.pack("<I", ctr)).digest()
        ctr += 1
    return bytes(out[:size])


def build_test_set(out_dir, ssid="FragLab", count=1, frag_size=512, payload_size=1200, seq_base=0x120):
    if count < 1 or count > 10000:
        raise ValueError("count must be between 1 and 10000")
    if not (2 <= frag_size <= 4096) or not (0 <= payload_size <= 65535):
        raise ValueError("frag_size must be 2..4096 and payload_size 0..65535")
    try:
        os.makedirs(out_dir, mode=0o700, exist_ok=True)
        st = os.lstat(out_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise FragError(f"--out is not a directory: {out_dir}")
        os.chmod(out_dir, 0o700)
    except OSError as exc:
        raise FragError(f"cannot create --out directory: {exc}") from None

    a1 = b"\x02\x00\x00\x00\x10\x01"
    a2 = b"\x02\x00\x00\x00\x10\x02"
    a3 = b"\x02\x00\x00\x00\x10\x03"
    groups = []
    written = []
    base_payload = _deterministic_payload(payload_size, ssid)

    def emit(name, data, meta):
        full = os.path.join(out_dir, name)
        write_regular_bytes(full, data, mode=0o600)
        written.append(name)
        entry = {"file": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        entry.update(meta)
        return entry

    for i in range(count):
        seq = (seq_base + i) & 0xFFF
        payload = base_payload
        frags = build_fragments(payload, seq_num=seq, addr1=a1, addr2=a2, addr3=a3,
                                frag_size=frag_size)
        frag_files = []
        for j, fbytes in enumerate(frags):
            name = f"frag-{i:04d}-{j:02d}.bin"
            frag_files.append(emit(name, fbytes, {
                "kind": "fragment", "seq": seq, "frag": j,
                "more_fragments": j < len(frags) - 1, "group": i,
            })["file"])
        groups.append({
            "kind": "fragmented_msdu", "index": i, "seq": seq, "ssid_label": ssid,
            "files": frag_files, "msdu_len": len(payload), "frag_count": len(frags),
        })

        # A-MPDU aggregate of 3 small data MPDUs with varying lengths.
        sub_mpdus = []
        for k in range(3):
            body = payload[(k * 37) % max(1, len(payload)):] if payload else b""
            trim = (17, 62, 131)[k] % (len(body) + 1) if body else 0
            part = body[:trim]
            sub_mpdus.append(build_fragment_mpdu(part, seq_num=(seq + k) & 0xFFF, frag_num=0,
                                                 more_fragments=False, addr1=a1, addr2=a2, addr3=a3))
        ampdu = build_ampdu(sub_mpdus)
        aname = f"ampdu-{i:04d}.bin"
        emit(aname, ampdu, {"kind": "ampdu_aggregate", "mpdu_count": len(sub_mpdus), "group": i})
        groups.append({
            "kind": "ampdu_aggregate", "index": i, "file": aname, "mpdu_count": len(sub_mpdus),
            "note": "A-MPDU aggregate with delimiters and padding (multi-MPDU block, not a single MPDU)",
        })

        # A-MSDU in a QoS Data MPDU (two unpadded/padded subframes).
        subframes = [
            (a1, a2, payload[:23]),
            (a1, a2, payload[23:80]),
        ]
        amsdu_mpdu = build_amsdu_mpdu(subframes, a1, a2, a3, seq_num=seq)
        sname = f"amsdu-{i:04d}.bin"
        emit(sname, amsdu_mpdu, {"kind": "amsdu_mpdu", "seq": seq, "group": i})
        groups.append({
            "kind": "amsdu_mpdu", "index": i, "file": sname, "seq": seq,
            "subframe_count": len(subframes), "subframe_payload_lens": [len(x[2]) for x in subframes],
        })

    manifest = {
        "ssid": ssid,
        "count": count,
        "frag_size": frag_size,
        "payload_size": payload_size,
        "file_mode": "0600",
        "file_count": len(written),
        "groups": groups,
    }
    with open_regular_output(os.path.join(out_dir, "manifest.json"), 0o600) as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    return manifest


def render_human(report):
    s = report["summary"]
    lines = [
        "Fragmentation / Aggregation Audit",
        f"  frames={s['frames']} data={s['data_frames']} fragmented={s['fragmented_frames']} "
        f"reassembled={s['reassembled_msdu']} incomplete={s['incomplete_reassemblies']} expired={s['expired_reassemblies']}",
        f"  anomalies={s['anomaly_count']}: "
        + (", ".join(f"{k}={v}" for k, v in s["anomaly_counts"].items()) or "none"),
    ]
    for a in report["anomalies"][:200]:
        lines.append(f"  [{a['severity']}] {a['code']} ta={a['transmitter']} seq={a['sequence']} frag={a['fragment']}: {a['detail']}")
    if len(report["anomalies"]) > 200:
        lines.append(f"  ... {len(report['anomalies']) - 200} more anomalies (use --json for all)")
    return "\n".join(lines) + "\n"


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="mode", required=True)

    pa = sub.add_parser("analyze", help="analyze monitor PCAP for fragmentation/A-MSDU conformance issues")
    pa.add_argument("file", nargs="?", help="PCAP file (DLT 127 or DLT 105), '-' for stdin")
    pa.add_argument("--frames", metavar="NDJSON", help="additional/alternative NDJSON monitor frames file")
    pa.add_argument("--json", action="store_true", help="print JSON report to stdout")
    pa.add_argument("--json-out", metavar="PATH", help="write JSON report to PATH (0600, O_NOFOLLOW)")

    pb = sub.add_parser("build", help="generate raw MPDU fragment/A-MPDU/A-MSDU test files + manifest.json")
    pb.add_argument("--out", "--emit-dir", dest="out", required=True, help="output directory")
    pb.add_argument("--ssid", default="FragLab", help="SSID/label used to seed deterministic payload")
    pb.add_argument("--count", type=int, default=1, help="number of test groups to generate (default 1)")
    pb.add_argument("--frag-size", type=int, default=512, help="non-final fragment payload size (rounded even)")
    pb.add_argument("--payload-size", type=int, default=1200, help="MSDU payload length in bytes")
    pb.add_argument("--json", action="store_true", help="print manifest JSON to stdout")
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    try:
        if args.mode == "analyze":
            if not args.file and not args.frames:
                p.error("analyze requires PCAP FILE or --frames NDJSON")
            report = analyze_path(args.file, args.frames)
            if args.json_out:
                with open_regular_output(args.json_out, 0o600) as fh:
                    json.dump(report, fh, indent=2)
                    fh.write("\n")
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                sys.stdout.write(render_human(report))
            return 0
        manifest = build_test_set(
            args.out, ssid=args.ssid, count=args.count, frag_size=args.frag_size,
            payload_size=args.payload_size,
        )
        if args.json:
            print(json.dumps(manifest, indent=2))
        else:
            print(f"wrote {manifest['file_count']} raw files + manifest.json to {args.out}")
        return 0
    except (FragError, ValueError, OSError) as exc:
        print(f"t2u-frag-audit: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
