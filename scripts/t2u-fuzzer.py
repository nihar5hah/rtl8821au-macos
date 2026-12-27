#!/usr/bin/env python3
"""Deterministic 802.11 protocol fuzzing harness (corpus mutator + runner).

Stdlib-only. Builds seed frames (Beacon, Probe Req/Resp, Auth, Assoc Req/Resp,
Reassoc Req/Resp, Deauth/Disassoc, WNM/BTM/SA Query Action, QoS Data + LLC/EAPOL,
RTS, CTS) and applies seeded mutators (bit flips, truncation, IE length/id
corruption, duplicate/conflicting IEs, SSID >32, Supported Rates count mismatch,
EAPOL length/type corruption, key/cipherfield corruption, random body fuzz,
sequence/fragment boundary values). Every emitted MPDU is bounded to
[MIN_FRAME_BYTES, MAX_FRAME_BYTES] = [10, 4056] bytes so files are directly usable
with `t2u inject` (which enforces 10..4056 raw MPDU bytes).

Execution is dry-run by default. Hardware injection only happens when
--inject-cmd is explicitly supplied AND --dry-run is not passed. Commands are
shlex-split and run with shell=False under a per-case --timeout.

Optional feedback mode (--monitor-cmd CMD or --monitor-script PATH) runs a
bounded monitor capture after each injection, parses the resulting PCAP (DLT
127 radiotap or 105 raw 802.11) with a stdlib parser, and stores response
counts (probe response, auth, assoc response, deauth/disassoc, action, ACK/CTS,
data), beacon counts, malformed-length counts and anomalies (beacon flood,
malformed lengths) under each case's "feedback". --feedback-pcap-dir keeps the
per-case captures (0600); otherwise they go to a private temp dir and are
removed after parsing. --dry-run (or no --inject-cmd) prints both the inject
and monitor plans without running either.
"""

import argparse
from collections import Counter
import errno
import fcntl
import hashlib
import json
import os
import random
import shlex
import signal
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

MIN_FRAME_BYTES = 10
MAX_FRAME_BYTES = 4056
DEFAULT_SEED = 0x8821
DEFAULT_INJECT_CMD = "./build/t2u inject ./references/rtw88/firmware/rtw8821a_fw.bin {channel} {file}"

OUI_WFA_RSN = b"\x00\x0f\xac"
LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"

BSSID_LAB = bytes.fromhex("021122334455")
STA_A = bytes.fromhex("02aabbccd001")
STA_B = bytes.fromhex("02aabbccd002")
BCAST = b"\xff" * 6


class FuzzerError(Exception):
    pass


def open_regular_output(path, mode=0o600, binary=False):
    if not path or path == "-":
        raise FuzzerError("invalid output file path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FuzzerError(f"refusing symlink output path: {path}")
        if exc.errno == errno.ENXIO:
            raise FuzzerError(f"refusing non-regular output path: {path}")
        raise FuzzerError(f"cannot open output {path}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FuzzerError(f"refusing non-regular output path: {path}")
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
            raise FuzzerError(f"refusing symlink input path: {path}") from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise FuzzerError(f"refusing non-regular input path: {path}")
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise


def write_json(path, obj, mode=0o600):
    with open_regular_output(path, mode=mode, binary=False) as fh:
        json.dump(obj, fh, indent=2)
        fh.write("\n")


def _validate_output_path(path):
    if not path or path == "-":
        raise FuzzerError("invalid output file path")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise FuzzerError(f"cannot stat output path {path}: {exc.strerror or exc}") from None
    if stat.S_ISLNK(st.st_mode):
        raise FuzzerError(f"refusing symlink output path: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise FuzzerError(f"refusing non-regular output path: {path}")


# ---------------------------------------------------------------------------
# Seed frame builders
# ---------------------------------------------------------------------------

def mgmt_header(fc0, da, sa, bssid, seq=0x123, fc1=0):
    return bytes([fc0, fc1]) + b"\x00\x00" + da + sa + bssid + struct.pack("<H", seq << 4)


def ie(eid, body):
    return bytes([eid, len(body) & 0xFF]) + body


def make_rsn_ie(akms=(2,), pairwise=(4,), caps=0x0000, gmgmt=6):
    body = bytearray(struct.pack("<H", 1))
    body += OUI_WFA_RSN + b"\x04"
    body += struct.pack("<H", len(pairwise))
    for p in pairwise:
        body += OUI_WFA_RSN + bytes([p])
    body += struct.pack("<H", len(akms))
    for a in akms:
        body += OUI_WFA_RSN + bytes([a])
    body += struct.pack("<H", caps)
    body += struct.pack("<H", 0)  # PMKID count
    if gmgmt is not None:
        body += OUI_WFA_RSN + bytes([gmgmt])
    return ie(48, bytes(body))


def base_ies(ssid=b"FuzzLab", channel=6, include_rsn=True):
    rates = b"\x82\x84\x8b\x96\x0c\x12\x18\x24"
    ext_rates = b"\x30\x48\x60\x6c"
    out = bytearray()
    out += ie(0, ssid)
    out += ie(1, rates)
    out += ie(3, bytes([channel & 0xFF]))
    out += ie(5, b"\x01\x03\x00\x00\x00")  # TIM
    out += ie(50, ext_rates)
    if include_rsn:
        out += make_rsn_ie()
    # HT Capabilities (45), HT Operation (61)
    out += ie(45, b"\x01\x00\x00\x00\xff\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    return bytes(out)


def build_beacon(ssid=b"FuzzLab", bssid=BSSID_LAB, channel=6, include_rsn=True):
    hdr = mgmt_header(0x80, BCAST, bssid, bssid)
    fixed = struct.pack("<QHH", 0x1122334455667788, 100, 0x0431)
    return hdr + fixed + base_ies(ssid, channel, include_rsn)


def build_probe_req(ssid=b"FuzzLab", sta=STA_A):
    hdr = mgmt_header(0x40, BCAST, sta, BCAST)
    return hdr + ie(0, ssid) + ie(1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24")


def build_probe_resp(ssid=b"FuzzLab", bssid=BSSID_LAB, channel=6):
    hdr = mgmt_header(0x50, STA_A, bssid, bssid)
    fixed = struct.pack("<QHH", 123456789, 100, 0x0411)
    return hdr + fixed + base_ies(ssid, channel, include_rsn=True)


def build_auth(sta=STA_A, bssid=BSSID_LAB, alg=3, seq=1, status=0, extra=b""):
    da = bssid if sta != BSSID_LAB else sta
    hdr = mgmt_header(0xB0, da, sta, bssid)
    fixed = struct.pack("<HHH", alg, seq, status)
    if alg == 3 and seq == 1:
        fixed += struct.pack("<H", 19) + bytes(range(1, 33)) + bytes(range(1, 65))
    elif alg == 3 and seq == 2:
        # SAE Confirm: LE16 send-confirm counter followed by the confirm scalar.
        fixed += struct.pack("<H", 1) + bytes(range(1, 33))
    return hdr + fixed + extra


def build_assoc_req(sta=STA_A, bssid=BSSID_LAB, reassoc=False):
    hdr = mgmt_header(0x20 if reassoc else 0x00, bssid, sta, bssid)
    fixed = struct.pack("<HH", 0x0431, 1)
    if reassoc:
        fixed += bssid  # current AP address
    return hdr + fixed + base_ies(b"FuzzLab", 6, True) + ie(7, b"\x47\x02\x00")


def build_assoc_resp(bssid=BSSID_LAB, status=0, reassoc=False):
    hdr = mgmt_header(0x30 if reassoc else 0x10, STA_A, bssid, bssid)
    fixed = struct.pack("<HHH", 0x0411, status, 1)
    ies = ie(1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
    return hdr + fixed + ies


def build_deauth_or_disassoc(subtype=12, src=BSSID_LAB, dst=STA_A, bssid=BSSID_LAB, reason=7, protected=False):
    fc1 = 0x40 if protected else 0x00
    hdr = mgmt_header(subtype << 4, dst, src, bssid, fc1=fc1)
    return hdr + struct.pack("<H", reason) + ie(76, b"\x00" * 16)


def build_action(kind="sa_query_req"):
    hdr = mgmt_header(0xD0, STA_A, BSSID_LAB, BSSID_LAB)
    if kind == "sa_query_req":
        return hdr + bytes([8, 0]) + struct.pack("<H", 0x4242)
    if kind == "sa_query_resp":
        return hdr + bytes([8, 1]) + struct.pack("<H", 0x4242)
    if kind == "btm_req":
        # Category 10 (WNM), Action 7 (BTM Request), Dialog Token, Mode, Disassociation Timer (2), Validity Interval
        neighbor = BSSID_LAB + struct.pack("<I", 0x00010103) + bytes([36, 36, 7])
        candidate = ie(52, neighbor)
        return hdr + bytes([10, 7, 1, 0x11]) + struct.pack("<H", 200) + bytes([10]) + candidate
    if kind == "wnm_notif":
        return hdr + bytes([10, 4, 0x00, 0x01]) + ie(0, b"WNM")
    return hdr + bytes([8, 1, 0, 0])


def build_qos_eapol(msg="m1", bssid=BSSID_LAB, sta=STA_A):
    if msg == "m2":
        # ToDS QoS Data (STA -> AP): addr1=RA=BSSID, addr2=TA=STA, addr3=DA=BSSID
        hdr = mgmt_header(0x88, bssid, sta, bssid, fc1=0x01) + b"\x00\x00"
    else:
        # FromDS QoS Data (AP -> STA): addr1=DA=STA, addr2=SA=BSSID/AP, addr3=BSSID
        hdr = mgmt_header(0x88, sta, bssid, bssid, fc1=0x02) + b"\x00\x00"
    key_info = 0x008A if msg == "m1" else (0x010A if msg == "m2" else 0x13CA)
    key_len = 16 if msg != "m2" else 16
    # EAPOL-Key fixed body: descriptor type(1), key info(2), key length(2),
    # replay(8), nonce(32), IV(16), RSC(8), ID(8), MIC(16), key data len(2).
    body = (
        bytes([2]) + struct.pack(">H", key_info) + struct.pack(">H", key_len)
        + struct.pack(">Q", 1) + b"\x00" * 32 + b"\x00" * 16
        + b"\x00" * 8 + b"\x00" * 8 + b"\x00" * 16 + struct.pack(">H", 0)
    )
    assert len(body) == 95
    eapol = bytes([2, 3]) + struct.pack(">H", 95) + body
    return hdr + LLC_EAPOL + eapol


def build_rts(src=STA_A, dst=BSSID_LAB):
    # Control subtype 11 (RTS), FC = 0xB4, Duration(2) + RA(6) + TA(6) = 16 bytes
    return b"\xb4\x00" + struct.pack("<H", 240) + dst + src


def build_cts(ra=STA_A):
    # Control subtype 12 (CTS), FC = 0xC4, Duration(2) + RA(6) = 10 bytes
    return b"\xc4\x00" + struct.pack("<H", 200) + ra


def seed_corpus():
    """Return list of (name, bytes) template frames covering all frame classes."""
    return [
        ("beacon", build_beacon()),
        ("beacon_open", build_beacon(ssid=b"OpenLab", include_rsn=False)),
        ("probe_req", build_probe_req()),
        ("probe_resp", build_probe_resp()),
        ("auth_open", build_auth(alg=0, seq=1, status=0)),
        ("auth_sae_commit", build_auth(alg=3, seq=1, status=0)),
        ("auth_sae_confirm", build_auth(alg=3, seq=2, status=0)),
        ("assoc_req", build_assoc_req()),
        ("assoc_resp", build_assoc_resp()),
        ("reassoc_req", build_assoc_req(reassoc=True)),
        ("reassoc_resp", build_assoc_resp(reassoc=True)),
        ("deauth", build_deauth_or_disassoc(12, reason=7)),
        ("deauth_protected", build_deauth_or_disassoc(12, reason=6, protected=True)),
        ("disassoc", build_deauth_or_disassoc(10, reason=8)),
        ("action_sa_query_req", build_action("sa_query_req")),
        ("action_sa_query_resp", build_action("sa_query_resp")),
        ("action_btm_req", build_action("btm_req")),
        ("action_wnm_notif", build_action("wnm_notif")),
        ("qos_data_eapol_m1", build_qos_eapol("m1")),
        ("qos_data_eapol_m2", build_qos_eapol("m2")),
        ("qos_data_eapol_m3", build_qos_eapol("m3")),
        ("rts", build_rts()),
        ("cts", build_cts()),
    ]


# ---------------------------------------------------------------------------
# Mutators (each takes (frame_bytes, rng) and returns bounded bytes)
# ---------------------------------------------------------------------------

def _bound(buf, rng=None, min_len=MIN_FRAME_BYTES, max_len=MAX_FRAME_BYTES):
    b = bytes(buf)
    if len(b) < min_len:
        # Pad deterministically to minimum injectable length (not with 0x00 only).
        pad_len = min_len - len(b)
        if rng is not None:
            b += bytes(rng.getrandbits(8) for _ in range(pad_len))
        else:
            b += bytes((i & 0xFF) for i in range(pad_len))
    if len(b) > max_len:
        b = b[:max_len]
    return b


def find_ie_offsets(frame):
    """Yield (tag_pos, len_pos, body_pos, length) for management body IEs."""
    if len(frame) < 24:
        return []
    subtype = (frame[0] >> 4) & 0xF
    fixed_len = {8: 12, 5: 12, 0: 4, 1: 6, 2: 10, 3: 6, 4: 0, 11: 6}.get(subtype, 0)
    pos = 24 + fixed_len
    out = []
    while pos + 2 <= len(frame):
        length = frame[pos + 1]
        out.append((pos, pos + 1, pos + 2, length))
        if pos + 2 + length > len(frame):
            break
        pos += 2 + length
    return out


def mutate_bit_flip(frame, rng):
    b = bytearray(frame)
    if not b:
        b = bytearray(_bound(b, rng))
    for _ in range(rng.randint(1, 4)):
        idx = rng.randrange(len(b))
        b[idx] ^= 1 << rng.randrange(8)
    return _bound(b, rng)


def mutate_truncate(frame, rng):
    if len(frame) <= MIN_FRAME_BYTES:
        return _bound(frame, rng)
    cut = rng.randint(MIN_FRAME_BYTES, len(frame) - 1)
    return bytes(frame[:cut])


def mutate_ie_len(frame, rng):
    offsets = find_ie_offsets(frame)
    if not offsets:
        return mutate_body_fuzz(frame, rng)
    tag_pos, len_pos, _body_pos, _orig_len = rng.choice(offsets)
    b = bytearray(frame)
    mode = rng.choice(("zero_len", "oversize_255", "oversize_plus", "id_corrupt", "trunc_ie_body"))
    if mode == "zero_len":
        b[len_pos] = 0
    elif mode == "oversize_255":
        b[len_pos] = 255
    elif mode == "oversize_plus":
        b[len_pos] = min(255, b[len_pos] + rng.randint(40, 200))
    elif mode == "id_corrupt":
        b[tag_pos] = rng.choice([0, 1, 48, 221, 255])
    else:
        b[len_pos] = 250
        b = b[:min(len(b), tag_pos + 4)]
    return _bound(b, rng)


def mutate_ie_duplicate(frame, rng):
    offsets = find_ie_offsets(frame)
    b = bytearray(frame)
    if not offsets:
        b += ie(48, b"\x01\x00")
        return _bound(b, rng)
    tag_pos, _len_pos, body_pos, length = rng.choice(offsets)
    end = min(len(b), body_pos + length)
    first_ie = bytes(b[tag_pos:end])
    mode = rng.choice(("duplicate", "conflict_ssid", "conflict_channel", "conflict_rsn"))
    if mode == "duplicate":
        b = b[:end] + first_ie + b[end:]
    elif mode == "conflict_ssid":
        conflict = ie(0, b"EvilConflictSSID")
        b = b[:end] + conflict + b[end:]
    elif mode == "conflict_channel":
        conflict = ie(3, bytes([rng.choice([1, 36, 149, 165])]))
        b = b[:end] + conflict + b[end:]
    else:
        conflict = make_rsn_ie(akms=(8,), pairwise=(4,), caps=0x00C0)
        b = b[:end] + conflict + b[end:]
    return _bound(b, rng)


def mutate_ssid_length(frame, rng):
    offsets = find_ie_offsets(frame)
    b = bytearray(frame)
    target = None
    for tag_pos, len_pos, body_pos, length in offsets:
        if frame[tag_pos] == 0:
            target = (tag_pos, len_pos, body_pos, length)
            break
    if target is None:
        target = (24, 25, 26, 0)
    _tag_pos, len_pos, body_pos, length = target
    new_len = rng.choice([33, 34, 64, 128, 255])
    new_body = bytes((65 + (i % 26)) for i in range(new_len))
    new_ie = bytes([0, new_len]) + new_body
    old_end = min(len(b), body_pos + length)
    b = b[:target[0]] + new_ie + b[old_end:]
    return _bound(b, rng)


def mutate_rate_count(frame, rng):
    offsets = find_ie_offsets(frame)
    b = bytearray(frame)
    rate_ie = None
    for tag_pos, len_pos, body_pos, length in offsets:
        if frame[tag_pos] == 1:
            rate_ie = (tag_pos, len_pos, body_pos, length)
            break
    if rate_ie is None:
        tag_pos, len_pos, body_pos, length = 24, 25, 26, 8
        new_ie = bytes([1, rng.choice([0, 9, 12, 255])]) + bytes([0x82] * rng.randint(0, 8))
        b = b[:tag_pos] + new_ie + b[min(len(b), body_pos + 2):]
        return _bound(b, rng)
    tag_pos, len_pos, body_pos, length = rate_ie
    mode = rng.choice(("len_vs_body", "count_too_high", "count_zero_extra"))
    if mode == "len_vs_body":
        b[len_pos] = rng.choice([0, 1, 30, 255])
    elif mode == "count_too_high":
        extra = b"\x0c\x12\x18\x24\x30\x48\x60\x6c"
        b = b[:body_pos + length] + extra + b[body_pos + length:]
        b[len_pos] = min(255, length + rng.randint(1, 20))
    else:
        # Declared IE length small but body follows non-rate bytes to confuse parsers.
        b[len_pos] = 0
        b[body_pos:body_pos] = bytes(rng.getrandbits(8) for _ in range(16))
    return _bound(b, rng)


def find_eapol_offset(frame):
    idx = frame.find(LLC_EAPOL)
    return idx + len(LLC_EAPOL) if idx >= 0 else None


def mutate_eapol(frame, rng):
    off = find_eapol_offset(frame)
    b = bytearray(frame)
    if off is None or len(b) < off + 7:
        # Force a tiny EAPOL frame onto a QoS data header.
        hdr = bytes(frame[:24]) if len(frame) >= 24 else bytes([0x88, 0x02]) + b"\x00" * 22
        b = bytearray(hdr + LLC_EAPOL + bytes([2, 3, 0, 95, 2]))
        off = len(b) - 5
    mode = rng.choice(("len_ffff", "len_zero", "type_invalid", "trunc_eapol", "version_keyinfo"))
    if mode == "len_ffff":
        b[off + 2:off + 4] = b"\xff\xff"
    elif mode == "len_zero":
        b[off + 2:off + 4] = b"\x00\x00"
        b = b[:off + 4]
    elif mode == "type_invalid":
        b[off + 1] = rng.choice([0x00, 0x04, 0xFF])
        b[off + 4] = rng.choice([0x00, 0xFF])
    elif mode == "trunc_eapol":
        b = b[:rng.randint(MIN_FRAME_BYTES, off + rng.randint(1, 7))]
    else:
        b[off] = rng.choice([0, 1, 3, 0xFF])
        b[off + 5:off + 7] = struct.pack(">H", rng.choice([0xFFFF, 0x8000, 0x7FFF, 0]))
    return _bound(b, rng)


def mutate_key_invalid(frame, rng):
    """Corrupt Protected-bit/cipher fields, RSN cipher suites, or WEP Key IDs."""
    b = bytearray(frame)
    mode = rng.choice(("protected_short", "wep_keyid", "rsn_cipher_oui", "pmf_flag_mismatch"))
    if mode == "protected_short":
        if len(b) >= 2:
            b[1] |= 0x40
        b = b[:rng.randint(MIN_FRAME_BYTES, max(MIN_FRAME_BYTES, min(len(b), 28)))]
    elif mode == "wep_keyid":
        if len(b) >= 2:
            b[1] |= 0x40
        iv = bytes([rng.getrandbits(8), rng.getrandbits(8), rng.choice([0x40, 0x80, 0xC0])])
        b = b[:24] + iv + bytes(rng.getrandbits(8) for _ in range(rng.randint(4, 32)))
    elif mode == "rsn_cipher_oui":
        for i in range(0, len(b) - 4):
            if b[i] == OUI_WFA_RSN[0] and b[i:i + 3] == OUI_WFA_RSN and i + 3 < len(b):
                b[i + 3] = rng.choice([0, 2, 6, 15, 255])
                break
        if len(b) >= 2:
            b[1] |= 0x40
    else:
        # Set protected bit on robust action/deauth frames while leaving plaintext body.
        if len(b) >= 2:
            b[1] |= 0x40
        b += bytes(rng.getrandbits(8) for _ in range(8))  # bogus MIC
    return _bound(b, rng)


def mutate_body_fuzz(frame, rng):
    b = bytearray(frame)
    n = rng.randint(8, 256)
    body = bytes(rng.getrandbits(8) for _ in range(n))
    mode = rng.choice(("append", "overwrite", "insert"))
    pos = rng.randint(0, len(b))
    if mode == "append":
        b += body
    elif mode == "insert":
        b = b[:pos] + body + b[pos:]
    else:
        end = min(len(b), pos + len(body))
        b[pos:end] = body[:end - pos]
        if pos + len(body) > len(b):
            b += body[len(b) - pos:]
    return _bound(b, rng)


def mutate_seq_frag(frame, rng):
    if len(frame) < 24:
        b = bytearray(frame)
        b += bytes([rng.getrandbits(8) for _ in range(24 - len(b))])
    else:
        b = bytearray(frame)
    seq_ctrl = rng.choice([0xFFFF, 0xFFF0, 0x000F, 0x001F, 0x0000, 0x123F, 0xABC1])
    b[22:24] = struct.pack("<H", seq_ctrl)
    if rng.random() < 0.5:
        b[1] |= 0x04  # More Fragments
    if rng.random() < 0.5:
        b[1] |= 0x08  # Retry
    return _bound(b, rng)


MUTATORS = [
    ("bit_flip", mutate_bit_flip),
    ("truncate", mutate_truncate),
    ("ie_len_corrupt", mutate_ie_len),
    ("ie_duplicate_conflict", mutate_ie_duplicate),
    ("ssid_oversize", mutate_ssid_length),
    ("rate_count_mismatch", mutate_rate_count),
    ("eapol_corrupt", mutate_eapol),
    ("key_invalid", mutate_key_invalid),
    ("body_fuzz", mutate_body_fuzz),
    ("seq_frag_boundary", mutate_seq_frag),
]


# ---------------------------------------------------------------------------
# Corpus generation
# ---------------------------------------------------------------------------

def generate_corpus(out_dir, iterations=50, seed=DEFAULT_SEED):
    if iterations < 1 or iterations > 100000:
        raise ValueError("iterations must be between 1 and 100000")
    try:
        os.makedirs(out_dir, mode=0o700, exist_ok=True)
        st = os.lstat(out_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise FuzzerError(f"--out is not a directory: {out_dir}")
        os.chmod(out_dir, 0o700)
    except OSError as exc:
        raise FuzzerError(f"cannot create output directory: {exc}") from None

    rng = random.Random(seed)
    seeds = seed_corpus()
    cases = []

    # Emit one clean unmutated baseline case per seed template first (bounded by iterations
    # so small iterations still cover every mutator deterministically).
    total_cases = max(iterations, len(seeds) + len(MUTATORS))
    plan = []
    for idx, (name, frame) in enumerate(seeds):
        plan.append(("baseline", name, frame, idx))
    for m_idx, (m_name, _fn) in enumerate(MUTATORS):
        src_name, frame = seeds[(m_idx * 2) % len(seeds)]
        plan.append((m_name, src_name, frame, m_idx))
    while len(plan) < total_cases:
        s_idx = rng.randrange(len(seeds))
        m_idx = rng.randrange(len(MUTATORS))
        m_name, _fn = MUTATORS[m_idx]
        src_name, frame = seeds[s_idx]
        plan.append((m_name, src_name, frame, s_idx))

    mutator_map = dict(MUTATORS)
    for case_idx, (m_name, src_name, frame, _si) in enumerate(plan):
        if m_name == "baseline":
            body = _bound(frame, rng)
        else:
            body = _bound(mutator_map[m_name](frame, rng), rng)
        assert MIN_FRAME_BYTES <= len(body) <= MAX_FRAME_BYTES, (m_name, len(body))
        bin_name = f"corpus-{case_idx:05d}.bin"
        meta_name = f"corpus-{case_idx:05d}.json"
        bin_path = os.path.join(out_dir, bin_name)
        meta_path = os.path.join(out_dir, meta_name)
        with open_regular_output(bin_path, mode=0o600, binary=True) as fh:
            fh.write(body)
        meta = {
            "index": case_idx,
            "file": bin_name,
            "seed": seed,
            "mutator": m_name,
            "frame_type": src_name,
            "length": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        write_json(meta_path, meta, mode=0o600)
        cases.append(meta)

    manifest = {
        "seed": seed,
        "iterations_requested": iterations,
        "case_count": len(cases),
        "min_frame_bytes": MIN_FRAME_BYTES,
        "max_frame_bytes": MAX_FRAME_BYTES,
        "mutators": [name for name, _ in MUTATORS],
        "frame_types": sorted({c["frame_type"] for c in cases}),
        "cases": cases,
    }
    write_json(os.path.join(out_dir, "manifest.json"), manifest, mode=0o600)
    return manifest


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def make_inject_argv(template, file_path, channel):
    try:
        tokens = shlex.split(template)
    except ValueError as exc:
        raise FuzzerError(f"cannot parse --inject-cmd: {exc}") from None
    if not tokens:
        raise FuzzerError("empty --inject-cmd template")
    has_file = any("{file}" in t for t in tokens)
    has_ch = any("{channel}" in t for t in tokens)
    argv = [t.replace("{file}", str(file_path)).replace("{channel}", str(channel)) for t in tokens]
    if not has_ch:
        argv.append(str(channel))
    if not has_file:
        argv.append(str(file_path))
    return argv


# ---------------------------------------------------------------------------
# Feedback monitor (optional): bounded capture + stdlib 802.11 response parser
# ---------------------------------------------------------------------------

DLT_IEEE802_11_RADIO = 127
DLT_IEEE802_11 = 105
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}
FEEDBACK_MIN_SECONDS = 0.2
FEEDBACK_MAX_SECONDS = 10.0
BEACON_FLOOD_MIN = 20
BEACON_FLOOD_RATE = 20.0  # beacons per second
FEEDBACK_MAX_RECORD = 4 * 1024 * 1024
RADIOTAP_FIELDS = {
    0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1), 6: (1, 1),
    7: (2, 2), 8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1),
    14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1), 18: (4, 8), 19: (1, 3),
    20: (4, 8), 21: (2, 12), 22: (8, 12),
}
FLAG_F_FCS = 0x10
FLAG_F_BADFCS = 0x40
FEEDBACK_COUNTERS = (
    "probe_response", "probe_request", "auth", "assoc_response", "assoc_request",
    "reassoc_response", "reassoc_request", "deauth", "disassoc", "action",
    "ack", "cts", "rts", "data", "beacon", "management_other", "control_other",
)
RESPONSE_COUNTERS = ("probe_response", "auth", "assoc_response", "reassoc_response",
                     "deauth", "disassoc", "action", "ack", "cts", "data")


def format_feedback_seconds(seconds):
    return f"{seconds:g}"


def make_monitor_argv(template, out_path, seconds, channel):
    try:
        tokens = shlex.split(template)
    except ValueError as exc:
        raise FuzzerError(f"cannot parse --monitor-cmd: {exc}") from None
    if not tokens:
        raise FuzzerError("empty --monitor-cmd template")
    if not any("{out}" in t for t in tokens):
        raise FuzzerError("--monitor-cmd template must contain {out}")
    sec_text = format_feedback_seconds(seconds)
    argv = []
    for token in tokens:
        argv.append(token.replace("{out}", str(out_path)).replace("{seconds}", sec_text)
                       .replace("{channel}", str(channel)))
    return argv


def parse_radiotap_header(data):
    """Return (rt_len, flags) for a valid radiotap header, else None."""
    if len(data) < 8 or data[0] != 0:
        return None
    rt_len = struct.unpack_from("<H", data, 2)[0]
    if rt_len < 8 or rt_len > len(data):
        return None
    words = []
    off = 4
    while True:
        if off + 4 > rt_len:
            return None
        w = struct.unpack_from("<I", data, off)[0]
        words.append(w)
        off += 4
        if not (w & 0x80000000):
            break
        if len(words) > 16:
            return None
    if words[0] & ((1 << 29) | (1 << 30)):
        return None
    present = []
    for w_idx, w in enumerate(words):
        for b in range(32):
            if not (w & (1 << b)) or b == 31:
                continue
            g = w_idx * 32 + b
            if g in (29, 30):
                return None
            if g not in RADIOTAP_FIELDS:
                if g >= 32:
                    continue
                return None
            present.append(g)
    present.sort()
    pos = off
    flags = 0
    for g in present:
        align, size = RADIOTAP_FIELDS[g]
        pos = (pos + align - 1) & ~(align - 1)
        if pos + size > rt_len:
            return None
        if g == 1:
            flags = data[pos]
        pos += size
    return rt_len, flags


def _check_ies(mpdu, offset, state):
    pos, n = offset, len(mpdu)
    while pos + 2 <= n:
        length = mpdu[pos + 1]
        pos += 2
        if pos + length > n:
            state["malformed"] += 1
            state["ie_truncated"] += 1
            return
        pos += length


def _classify_mpdu(mpdu, counts, state):
    if len(mpdu) < 2:
        state["malformed"] += 1
        return
    ftype = (mpdu[0] >> 2) & 0x3
    subtype = (mpdu[0] >> 4) & 0xF
    if ftype == 0:
        state["mgmt_frames"] += 1
        if len(mpdu) < 24:
            state["malformed"] += 1
            return
        fixed_end = {8: 36, 5: 36, 11: 30, 1: 30, 3: 30, 12: 26, 10: 26, 13: 26, 14: 26,
                     4: 24, 0: 28, 2: 34}.get(subtype, 24)
        if len(mpdu) < fixed_end:
            state["malformed"] += 1
            return
        if subtype in (8, 5, 4, 0, 2, 1, 3):
            _check_ies(mpdu, fixed_end, state)
        if subtype == 8:
            counts["beacon"] += 1
            state["beacons"] += 1
        elif subtype == 5:
            counts["probe_response"] += 1
        elif subtype == 4:
            counts["probe_request"] += 1
        elif subtype == 11:
            counts["auth"] += 1
        elif subtype == 0:
            counts["assoc_request"] += 1
        elif subtype == 1:
            counts["assoc_response"] += 1
        elif subtype == 2:
            counts["reassoc_request"] += 1
        elif subtype == 3:
            counts["reassoc_response"] += 1
        elif subtype == 12:
            counts["deauth"] += 1
        elif subtype == 10:
            counts["disassoc"] += 1
        elif subtype in (13, 14):
            counts["action"] += 1
        else:
            counts["management_other"] += 1
    elif ftype == 1:
        state["ctrl_frames"] += 1
        if len(mpdu) < 10:
            state["malformed"] += 1
            return
        if subtype == 12:
            counts["cts"] += 1
        elif subtype == 13:
            counts["ack"] += 1
        elif subtype == 11:
            if len(mpdu) < 16:
                state["malformed"] += 1
                return
            counts["rts"] += 1
        else:
            counts["control_other"] += 1
    elif ftype == 2:
        if len(mpdu) < 24:
            state["malformed"] += 1
            return
        counts["data"] += 1
    else:
        counts["management_other"] += 1


def parse_feedback_pcap(path, window_seconds=None):
    """Parse a DLT 127/105 classic PCAP into response counts and anomalies."""
    counts = {k: 0 for k in FEEDBACK_COUNTERS}
    state = {"malformed": 0, "beacons": 0, "bad_fcs": 0, "truncated_records": 0,
             "ie_truncated": 0, "mgmt_frames": 0, "ctrl_frames": 0}
    result = {
        "capture": str(path), "linktype": None, "records": 0, "parsed_frames": 0,
        "counts": counts, "response_frames": 0, "beacons": 0, "malformed": 0,
        "bad_fcs": 0, "truncated_records": 0, "window_seconds": None,
        "anomalies": [], "parse_error": None,
    }
    timestamps = []
    try:
        fh = open_regular_input(path)
    except (OSError, FuzzerError) as exc:
        result["parse_error"] = f"capture unreadable: {getattr(exc, 'strerror', None) or exc}"
        result["anomalies"].append("capture_unreadable")
        return result
    with fh:
        gh = fh.read(24)
        if len(gh) < 24:
            result["parse_error"] = "truncated or empty pcap global header"
            result["anomalies"].append("pcap_unreadable")
            return result
        magic = gh[:4]
        if magic not in PCAP_MAGICS:
            result["parse_error"] = f"unrecognized pcap magic: {magic.hex()}"
            result["anomalies"].append("pcap_unreadable")
            return result
        endian, is_ns = PCAP_MAGICS[magic]
        _, _, _, _, _, network = struct.unpack(endian + "HHIIII", gh[4:24])
        result["linktype"] = network
        if network not in (DLT_IEEE802_11_RADIO, DLT_IEEE802_11):
            result["parse_error"] = f"unsupported pcap linktype {network} (need 127 or 105)"
            result["anomalies"].append("pcap_unsupported_linktype")
            return result
        scale = 1e-9 if is_ns else 1e-6
        while True:
            hdr = fh.read(16)
            if not hdr:
                break
            if len(hdr) < 16:
                state["truncated_records"] += 1
                break
            ts_sec, ts_frac, incl_len, _orig = struct.unpack(endian + "IIII", hdr)
            if incl_len > FEEDBACK_MAX_RECORD:
                state["truncated_records"] += 1
                break
            body = fh.read(incl_len)
            if len(body) < incl_len:
                state["truncated_records"] += 1
                break
            result["records"] += 1
            timestamps.append(ts_sec + ts_frac * scale)
            if network == DLT_IEEE802_11_RADIO:
                rt = parse_radiotap_header(body)
                if rt is None:
                    state["malformed"] += 1
                    continue
                rt_len, flags = rt
                if flags & FLAG_F_BADFCS:
                    state["bad_fcs"] += 1
                    continue
                mpdu = body[rt_len:]
                if flags & FLAG_F_FCS:
                    if len(mpdu) < 4:
                        state["malformed"] += 1
                        continue
                    mpdu = mpdu[:-4]
            else:
                mpdu = body
            _classify_mpdu(mpdu, counts, state)
            result["parsed_frames"] += 1
    result["beacons"] = state["beacons"]
    result["malformed"] = state["malformed"]
    result["bad_fcs"] = state["bad_fcs"]
    result["truncated_records"] = state["truncated_records"]
    result["response_frames"] = sum(counts[k] for k in RESPONSE_COUNTERS)
    span = (max(timestamps) - min(timestamps)) if len(timestamps) >= 2 else 0.0
    window = span if span > 0 else (window_seconds if window_seconds and window_seconds > 0 else None)
    result["window_seconds"] = round(window, 6) if window else None
    anomalies = result["anomalies"]
    if state["beacons"] >= BEACON_FLOOD_MIN and window:
        rate = state["beacons"] / window
        if rate >= BEACON_FLOOD_RATE:
            anomalies.append(f"beacon_flood: {state['beacons']} beacons in {window:.2f}s ({rate:.1f}/s)")
    if state["malformed"]:
        anomalies.append(f"malformed_lengths: {state['malformed']} frame(s) with truncated header/IE length")
    if state["truncated_records"]:
        anomalies.append(f"truncated_capture_records: {state['truncated_records']}")
    if state["bad_fcs"]:
        anomalies.append(f"bad_fcs: {state['bad_fcs']} frame(s)")
    return result


def classify_result(returncode, timed_out):
    if timed_out:
        return "timeout"
    if returncode is None:
        return "error"
    if returncode < 0:
        return "crash"
    if returncode != 0:
        return "nonzero_exit"
    return "ok"


def signal_name(sig_num):
    try:
        return signal.Signals(sig_num).name
    except (ValueError, TypeError):
        return f"SIG{sig_num}"


def run_corpus(manifest, out_dir, inject_cmd, channel=6, timeout=2.0, dry_run=True, report_path=None,
               monitor_cmd=None, monitor_script=None, feedback_seconds=1.0, feedback_timeout=10.0,
               feedback_pcap_dir=None):
    if timeout <= 0:
        raise FuzzerError("timeout must be > 0")
    if channel < 1 or channel > 233:
        raise FuzzerError("channel out of range (1..233)")
    if report_path is not None:
        _validate_output_path(report_path)
        _validate_output_path(str(report_path) + ".jsonl")
    feedback_enabled = monitor_cmd is not None or monitor_script is not None
    if feedback_enabled:
        if not (FEEDBACK_MIN_SECONDS <= feedback_seconds <= FEEDBACK_MAX_SECONDS):
            raise FuzzerError("feedback-seconds must be between 0.2 and 10")
        if feedback_timeout <= 0:
            raise FuzzerError("feedback-timeout must be > 0")
        if monitor_cmd is not None:
            # Validate template/placeholders before running any case.
            make_monitor_argv(monitor_cmd, "capture.pcap", feedback_seconds, channel)

    kept_dir = None
    tmp_dir = None
    if feedback_enabled and not dry_run:
        if feedback_pcap_dir:
            try:
                os.makedirs(feedback_pcap_dir, mode=0o700, exist_ok=True)
                st = os.lstat(feedback_pcap_dir)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise FuzzerError(f"--feedback-pcap-dir is not a directory: {feedback_pcap_dir}")
                os.chmod(feedback_pcap_dir, 0o700)
            except OSError as exc:
                raise FuzzerError(f"cannot create feedback pcap dir: {exc}") from None
            kept_dir = feedback_pcap_dir
        else:
            tmp_dir = tempfile.mkdtemp(prefix="t2u-fuzz-feedback-")
    planned_dir = feedback_pcap_dir or os.path.join(tempfile.gettempdir(), "t2u-fuzz-feedback")

    results = []
    counts = Counter()
    try:
        for case in manifest["cases"]:
            bin_path = os.path.join(out_dir, case["file"])
            # Defend against tampered manifest paths.
            real_case = os.path.realpath(bin_path)
            if os.path.dirname(real_case) != os.path.realpath(out_dir):
                raise FuzzerError(f"manifest case escapes out_dir: {case['file']}")
            argv = make_inject_argv(inject_cmd or DEFAULT_INJECT_CMD, bin_path, channel)
            entry = {
                "index": case["index"],
                "file": case["file"],
                "frame_type": case["frame_type"],
                "mutator": case["mutator"],
                "seed": case["seed"],
                "command": argv,
                "dry_run": dry_run,
            }
            if dry_run:
                entry.update({
                    "classification": "dry_run",
                    "returncode": None,
                    "signal": None,
                    "signal_name": None,
                    "stdout_sha256": None,
                    "stderr_sha256": None,
                    "duration_s": 0.0,
                })
            else:
                t0 = time.monotonic()
                try:
                    proc = subprocess.run(argv, shell=False, capture_output=True, timeout=timeout)
                    dur = time.monotonic() - t0
                    rc = proc.returncode
                    sig = -rc if rc < 0 else None
                    entry.update({
                        "classification": classify_result(rc, False),
                        "returncode": rc,
                        "signal": sig,
                        "signal_name": signal_name(sig) if sig is not None else None,
                        "stdout_sha256": hashlib.sha256(proc.stdout).hexdigest(),
                        "stderr_sha256": hashlib.sha256(proc.stderr).hexdigest(),
                        "stdout_len": len(proc.stdout),
                        "stderr_len": len(proc.stderr),
                        "stderr_tail": proc.stderr[-256:].decode("utf-8", errors="replace"),
                        "duration_s": round(dur, 6),
                        "timed_out": False,
                    })
                except subprocess.TimeoutExpired as exc:
                    dur = time.monotonic() - t0
                    out_b = exc.stdout or b""
                    err_b = exc.stderr or b""
                    entry.update({
                        "classification": "timeout",
                        "returncode": None,
                        "signal": None,
                        "signal_name": None,
                        "stdout_sha256": hashlib.sha256(out_b).hexdigest(),
                        "stderr_sha256": hashlib.sha256(err_b).hexdigest(),
                        "stdout_len": len(out_b),
                        "stderr_len": len(err_b),
                        "stderr_tail": err_b[-256:].decode("utf-8", errors="replace"),
                        "duration_s": round(dur, 6),
                        "timed_out": True,
                        "timeout_limit_s": timeout,
                    })
                except OSError as exc:
                    dur = time.monotonic() - t0
                    entry.update({
                        "classification": "spawn_error",
                        "returncode": None,
                        "signal": None,
                        "signal_name": None,
                        "stdout_sha256": hashlib.sha256(b"").hexdigest(),
                        "stderr_sha256": hashlib.sha256(str(exc).encode()).hexdigest(),
                        "stderr_tail": str(exc)[:256],
                        "duration_s": round(dur, 6),
                        "timed_out": False,
                        "error": str(exc),
                    })

            if feedback_enabled:
                index = case["index"]
                if kept_dir:
                    out_path = os.path.join(kept_dir, f"case-{index:05d}.pcap")
                elif tmp_dir:
                    out_path = os.path.join(tmp_dir, f"case-{index:05d}.pcap")
                else:
                    out_path = os.path.join(planned_dir, f"case-{index:05d}.pcap")
                if monitor_script is not None:
                    mon_argv = [sys.executable, monitor_script, str(channel),
                                format_feedback_seconds(feedback_seconds), str(out_path)]
                else:
                    mon_argv = make_monitor_argv(monitor_cmd, out_path, feedback_seconds, channel)
                fb = {"monitor_command": mon_argv, "pcap_out": out_path if kept_dir else None}
                if dry_run:
                    fb["dry_run"] = True
                    entry["feedback"] = fb
                else:
                    fb["dry_run"] = False
                    path_error = None
                    try:
                        lst = os.lstat(out_path)
                        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                            path_error = f"refusing non-regular feedback capture path: {out_path}"
                        else:
                            os.unlink(out_path)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        path_error = f"cannot prepare feedback capture path: {exc.strerror or exc}"
                    if path_error is not None:
                        fb.update({
                            "monitor_returncode": None, "monitor_timed_out": False,
                            "monitor_error": path_error, "capture": out_path,
                            "linktype": None, "records": 0, "parsed_frames": 0,
                            "counts": {k: 0 for k in FEEDBACK_COUNTERS},
                            "response_frames": 0, "beacons": 0, "malformed": 0,
                            "bad_fcs": 0, "truncated_records": 0, "window_seconds": None,
                            "anomalies": ["capture_path_refused"], "parse_error": path_error,
                        })
                    else:
                        t_m0 = time.monotonic()
                        mrc = None
                        m_timed_out = False
                        m_stderr = b""
                        m_error = None
                        try:
                            mproc = subprocess.run(mon_argv, shell=False, capture_output=True,
                                                   timeout=feedback_timeout)
                            mrc = mproc.returncode
                            m_stderr = mproc.stderr or b""
                        except subprocess.TimeoutExpired as exc:
                            m_timed_out = True
                            m_stderr = exc.stderr or b""
                        except OSError as exc:
                            m_error = str(exc)
                        m_dur = time.monotonic() - t_m0
                        fb.update({
                            "monitor_returncode": mrc,
                            "monitor_timed_out": m_timed_out,
                            "monitor_duration_s": round(m_dur, 6),
                            "monitor_stderr_tail": m_stderr[-256:].decode("utf-8", errors="replace"),
                        })
                        if m_error is not None:
                            fb["monitor_error"] = m_error
                        capture_error = None
                        try:
                            lst = os.lstat(out_path)
                            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                                capture_error = f"capture is not a regular file: {out_path}"
                            else:
                                os.chmod(out_path, 0o600)
                        except FileNotFoundError:
                            capture_error = "monitor command produced no capture file"
                        except OSError as exc:
                            capture_error = f"cannot stat capture: {exc.strerror or exc}"
                        if capture_error is None:
                            fb.update(parse_feedback_pcap(out_path, window_seconds=feedback_seconds))
                        else:
                            fb.update({
                                "capture": out_path, "linktype": None, "records": 0,
                                "parsed_frames": 0, "counts": {k: 0 for k in FEEDBACK_COUNTERS},
                                "response_frames": 0, "beacons": 0, "malformed": 0,
                                "bad_fcs": 0, "truncated_records": 0, "window_seconds": None,
                                "anomalies": ["capture_missing"], "parse_error": capture_error,
                            })
                            fb["capture_error"] = capture_error
                        if not kept_dir:
                            try:
                                os.unlink(out_path)
                            except OSError:
                                pass
                            fb["pcap_out"] = None
                    entry["feedback"] = fb
            counts[entry["classification"]] += 1
            results.append(entry)
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    jsonl_path = None
    if report_path:
        jsonl_path = str(report_path) + ".jsonl"
        with open_regular_output(jsonl_path, mode=0o600, binary=False) as jf:
            for r in results:
                jf.write(json.dumps(r, sort_keys=True) + "\n")

    anomaly_cases = sum(1 for r in results
                        if r.get("feedback", {}).get("anomalies"))
    report = {
        "dry_run": dry_run,
        "inject_cmd": inject_cmd or DEFAULT_INJECT_CMD,
        "channel": channel,
        "timeout_s": timeout,
        "feedback_enabled": feedback_enabled,
        "monitor_cmd": monitor_cmd,
        "monitor_script": monitor_script,
        "feedback_seconds": feedback_seconds if feedback_enabled else None,
        "feedback_timeout": feedback_timeout if feedback_enabled else None,
        "feedback_pcap_dir": feedback_pcap_dir if feedback_enabled else None,
        "feedback_anomaly_cases": anomaly_cases,
        "total_cases": len(results),
        "classification_counts": dict(sorted(counts.items())),
        "jsonl_path": jsonl_path,
        "results": results,
    }
    if report_path:
        write_json(report_path, report, mode=0o600)
    return report


def valid_tx_channel(ch):
    return (1 <= ch <= 13) or (36 <= ch <= 48 and ch % 4 == 0) or (149 <= ch <= 165 and ch % 4 == 1)


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", default="fuzz-corpus", help="output directory for corpus-*.bin/.json + manifest.json")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED, help="PRNG seed (default 0x8821)")
    p.add_argument("--iterations", type=int, default=50, help="approximate corpus case count (>= 23 templates)")
    p.add_argument("--inject-cmd", metavar="CMD", help="command template with {file}/{channel} (shlex-split, shell=False)")
    p.add_argument("--channel", type=int, default=6, help="channel argument passed to {channel} (TX-allowed 1-13, 36-48, 149-165)")
    p.add_argument("--timeout", type=float, default=2.0, help="per-case timeout seconds (>0)")
    p.add_argument("--report", metavar="PATH", help="write JSON summary report to PATH and per-case JSONL to PATH.jsonl")
    p.add_argument("--dry-run", action="store_true", help="generate corpus and print plan without executing anything")
    p.add_argument("--allow-dfs-or-non-tx-channel", action="store_true", help="allow non-standard channels in dry-run planning")
    p.add_argument("--monitor-cmd", metavar="CMD",
                   help="feedback monitor template with {out}/{seconds}/{channel} (shlex-split, shell=False; "
                        "must contain {out}); enables per-case feedback capture")
    p.add_argument("--monitor-script", metavar="PATH",
                   help="convenience feedback monitor: python3 PATH CHANNEL SECONDS OUT")
    p.add_argument("--feedback-seconds", type=float, default=1.0,
                   help="capture window passed to {seconds} (0.2..10, default 1.0; t2u monitor requires whole seconds)")
    p.add_argument("--feedback-timeout", type=float, default=10.0,
                   help="per-monitor-command timeout seconds (default 10)")
    p.add_argument("--feedback-pcap-dir", metavar="DIR",
                   help="keep per-case feedback captures as case-NNNNN.pcap (0600) in DIR")
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if args.seed < 0 or args.seed > (1 << 63) - 1:
        p.error("--seed must be in 0..2^63-1")
    if args.iterations < 1 or args.iterations > 100000:
        p.error("--iterations must be 1..100000")
    if args.timeout <= 0:
        p.error("--timeout must be > 0")
    if not valid_tx_channel(args.channel) and not args.allow_dfs_or_non_tx_channel:
        # Channel restrictions apply to actual TX; dry-run planning also warns on non-TX channels.
        if args.inject_cmd and not args.dry_run:
            p.error("--channel is not a TX-allowed channel (1-13, 36-48, 149-165)")

    if args.monitor_cmd and args.monitor_script:
        p.error("give at most one of --monitor-cmd and --monitor-script")
    if not (FEEDBACK_MIN_SECONDS <= args.feedback_seconds <= FEEDBACK_MAX_SECONDS):
        p.error("--feedback-seconds must be between 0.2 and 10")
    if args.feedback_timeout <= 0:
        p.error("--feedback-timeout must be > 0")
    monitor_cmd = args.monitor_cmd
    if args.feedback_pcap_dir and monitor_cmd is None and not args.monitor_script:
        p.error("--feedback-pcap-dir requires --monitor-cmd or --monitor-script")
    if monitor_cmd is not None:
        try:
            make_monitor_argv(monitor_cmd, "capture.pcap", args.feedback_seconds, args.channel)
        except FuzzerError as exc:
            p.error(str(exc))

    dry_run = bool(args.dry_run or not args.inject_cmd)
    try:
        manifest = generate_corpus(args.out, iterations=args.iterations, seed=args.seed)
        report = run_corpus(
            manifest, args.out, inject_cmd=args.inject_cmd, channel=args.channel,
            timeout=args.timeout, dry_run=dry_run, report_path=args.report,
            monitor_cmd=monitor_cmd, monitor_script=args.monitor_script,
            feedback_seconds=args.feedback_seconds,
            feedback_timeout=args.feedback_timeout, feedback_pcap_dir=args.feedback_pcap_dir,
        )
        print(
            f"corpus: {manifest['case_count']} cases in {args.out} "
            f"(seed={args.seed}, mutators={len(MUTATORS)})"
        )
        print(f"runner: dry_run={dry_run} counts={report['classification_counts']}")
        if report["feedback_enabled"]:
            print(f"feedback: seconds={args.feedback_seconds:g} anomaly_cases={report['feedback_anomaly_cases']}")
        if report["jsonl_path"]:
            print(f"reports: {args.report} and {report['jsonl_path']}")
        if dry_run:
            for r in report["results"][:10]:
                print("  plan: " + shlex.join(r["command"]))
                if r.get("feedback"):
                    print("  monitor: " + shlex.join(r["feedback"]["monitor_command"]))
            if len(report["results"]) > 10:
                print(f"  ... {len(report['results']) - 10} more planned commands (not executed)")
        return 0
    except (FuzzerError, ValueError, OSError) as exc:
        print(f"t2u-fuzzer: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
